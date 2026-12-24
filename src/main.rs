use std::{
    collections::BinaryHeap,
    env, fs, io,
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::PathBuf,
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const TOP_RESULTS: usize = 10;
const DEFAULT_CONCURRENCY: usize = 128;

#[derive(Debug)]
struct Config {
    file: Option<PathBuf>,
    max_latency: Duration,
    count: u32,
    concurrency: usize,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = parse_args()?;
    let input_file = match &config.file {
        Some(file) => file.clone(),
        None => default_input_file()?,
    };
    let contents = fs::read_to_string(&input_file).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "could not read '{}': {error}; put ips.txt next to the executable or pass -f PATH",
                input_file.display()
            ),
        )
    })?;
    let ranges = parse_ranges(&contents)?;
    let address_count: u64 = ranges.iter().map(|(start, end)| end - start).sum();

    println!(
        "Checking {address_count} IPv4 addresses on TCP/443; {} attempt(s) each, \
         cutoff {}, concurrency {}",
        config.count,
        format_duration(config.max_latency),
        config.concurrency
    );

    let started = Instant::now();
    let results = scan(&ranges, &config)?;
    let elapsed = started.elapsed();

    if results.is_empty() {
        println!("No successful TCP connections below the latency limit.");
        return Ok(());
    }

    println!("\nTop {TOP_RESULTS} lowest average latencies:");
    println!("{:<16} {:>12} {:>12}", "IP", "AVG", "SUCCESSES");
    for (latency, ip, successes) in results {
        println!(
            "{ip:<16} {:>10.3} ms {:>5}/{}",
            latency.as_secs_f64() * 1_000.0,
            successes,
            config.count
        );
    }
    println!("\nFinished in {}.", format_duration(elapsed));
    Ok(())
}

fn parse_args() -> Result<Config, String> {
    let mut args = env::args().skip(1);
    let mut file = None;
    let mut max_latency = Duration::from_millis(100);
    let mut count = 4_u32;
    let mut concurrency = DEFAULT_CONCURRENCY;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: tcp-ping [OPTIONS]\n\
                     \n\
                     Options:\n\
                     \t-f, --file PATH             IPv4/CIDR input file (default: ips.txt)\n\
                     \t-t, --max-latency DURATION  Timeout and result cutoff (default: 100ms)\n\
                     \t-c COUNT                    TCP attempts per address (default: 4)\n\
                     \t-j, --concurrency COUNT     Simultaneous attempts (default: 128)\n\
                     \t-h, --help                  Show this help"
                );
                std::process::exit(0);
            }
            "-f" | "--file" => {
                file = Some(
                    args.next()
                        .ok_or_else(|| format!("{arg} requires a path"))?
                        .into(),
                );
            }
            "-t" | "--max-latency" => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("{arg} requires a duration"))?;
                max_latency = parse_duration(&value)?;
            }
            "-c" => {
                let value = args
                    .next()
                    .ok_or_else(|| "-c requires an attempt count".to_string())?;
                count = value
                    .parse()
                    .map_err(|_| format!("invalid attempt count: {value}"))?;
                if count == 0 || count > 1_000 {
                    return Err("attempt count must be between 1 and 1000".into());
                }
            }
            "-j" | "--concurrency" => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("{arg} requires a count"))?;
                concurrency = value
                    .parse()
                    .map_err(|_| format!("invalid concurrency: {value}"))?;
                if concurrency == 0 || concurrency > 4_096 {
                    return Err("concurrency must be between 1 and 4096".into());
                }
            }
            _ => return Err(format!("unknown option: {arg}")),
        }
    }

    Ok(Config {
        file,
        max_latency,
        count,
        concurrency,
    })
}

fn default_input_file() -> Result<PathBuf, io::Error> {
    let cwd_file = env::current_dir()?.join("ips.txt");
    if cwd_file.is_file() {
        return Ok(cwd_file);
    }

    if let Some(executable_file) = env::current_exe()?.parent().map(|dir| dir.join("ips.txt")) {
        if executable_file.is_file() {
            return Ok(executable_file);
        }
    }

    Ok(cwd_file)
}

fn parse_duration(value: &str) -> Result<Duration, String> {
    let (number, multiplier) = if let Some(number) = value.strip_suffix("ms") {
        (number, 1_u64)
    } else if let Some(number) = value.strip_suffix('s') {
        (number, 1_000)
    } else {
        return Err(format!(
            "invalid duration '{value}'; use a value such as 100ms or 2s"
        ));
    };
    let amount: u64 = number
        .parse()
        .map_err(|_| format!("invalid duration: {value}"))?;
    let millis = amount
        .checked_mul(multiplier)
        .filter(|millis| *millis > 0)
        .ok_or_else(|| format!("duration must be greater than zero: {value}"))?;
    Ok(Duration::from_millis(millis))
}

fn parse_ranges(input: &str) -> Result<Vec<(u64, u64)>, String> {
    let mut ranges = Vec::new();
    for (index, line) in input.lines().enumerate() {
        let item = line.split('#').next().unwrap_or_default().trim();
        if item.is_empty() {
            continue;
        }
        let (address, prefix) = match item.split_once('/') {
            Some((address, prefix)) => (
                address,
                prefix
                    .parse::<u8>()
                    .map_err(|_| format!("line {}: invalid CIDR prefix in '{item}'", index + 1))?,
            ),
            None => (item, 32),
        };
        let address: Ipv4Addr = address
            .parse()
            .map_err(|_| format!("line {}: invalid IPv4 address in '{item}'", index + 1))?;
        if prefix > 32 {
            return Err(format!(
                "line {}: CIDR prefix must be 0 through 32",
                index + 1
            ));
        }

        let size = 1_u64 << (32 - prefix);
        let start = u64::from(u32::from(address)) & !(size - 1);
        ranges.push((start, start + size));
    }

    if ranges.is_empty() {
        return Err("input file contains no IPv4 addresses or CIDR ranges".into());
    }

    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    Ok(merged)
}

fn scan(
    ranges: &[(u64, u64)],
    config: &Config,
) -> Result<Vec<(Duration, Ipv4Addr, u32)>, io::Error> {
    let total: u64 = ranges.iter().map(|(start, end)| end - start).sum();
    let workers = config.concurrency.min(total as usize);
    let (sender, receiver) = mpsc::sync_channel::<Ipv4Addr>(workers.saturating_mul(2).max(1));
    let receiver = Arc::new(Mutex::new(receiver));
    let best = Arc::new(Mutex::new(BinaryHeap::<(Duration, Ipv4Addr, u32)>::new()));
    let attempts = config.count;
    let timeout = config.max_latency;

    thread::scope(|scope| -> Result<(), io::Error> {
        for _ in 0..workers {
            let receiver = Arc::clone(&receiver);
            let best = Arc::clone(&best);
            scope.spawn(move || loop {
                let next = receiver.lock().expect("receiver mutex poisoned").recv();
                let ip = match next {
                    Ok(ip) => ip,
                    Err(_) => break,
                };
                if let Some((latency, successes)) = probe(ip, attempts, timeout) {
                    let mut best = best.lock().expect("results mutex poisoned");
                    let candidate = (latency, ip, successes);
                    if best.len() < TOP_RESULTS {
                        best.push(candidate);
                    } else if best.peek().is_some_and(|worst| candidate < *worst) {
                        best.pop();
                        best.push(candidate);
                    }
                }
            });
        }

        for &(start, end) in ranges {
            for raw_ip in start..end {
                sender
                    .send(Ipv4Addr::from(raw_ip as u32))
                    .map_err(|_| io::Error::other("all scan workers stopped"))?;
            }
        }
        drop(sender);
        Ok(())
    })?;

    let mut results: Vec<_> = Arc::try_unwrap(best)
        .expect("all scan workers have stopped")
        .into_inner()
        .expect("results mutex poisoned")
        .into_iter()
        .collect();
    results.sort_unstable();
    Ok(results)
}

fn probe(ip: Ipv4Addr, count: u32, timeout: Duration) -> Option<(Duration, u32)> {
    let address = SocketAddr::from((ip, 443));
    let mut total_nanos = 0_u128;
    let mut successes = 0_u32;

    for _ in 0..count {
        let started = Instant::now();
        if TcpStream::connect_timeout(&address, timeout).is_ok() {
            let elapsed = started.elapsed();
            if elapsed < timeout {
                total_nanos += elapsed.as_nanos();
                successes += 1;
            }
        }
    }

    if successes == 0 {
        return None;
    }
    let average = Duration::from_nanos((total_nanos / u128::from(successes)) as u64);
    (average < timeout).then_some((average, successes))
}

fn format_duration(duration: Duration) -> String {
    if duration.as_secs() > 0 {
        format!("{:.3}s", duration.as_secs_f64())
    } else {
        format!("{}ms", duration.as_millis())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_merges_cidrs_and_single_addresses() {
        let ranges = parse_ranges("192.0.2.3/31\n192.0.2.4/31\n192.0.2.9\n# ignored\n").unwrap();
        assert_eq!(
            ranges,
            vec![
                (u64::from(0xc000_0202_u32), u64::from(0xc000_0206_u32)),
                (u64::from(0xc000_0209_u32), u64::from(0xc000_020a_u32))
            ]
        );
    }

    #[test]
    fn rejects_invalid_cidr_prefix() {
        assert!(parse_ranges("192.0.2.1/33").is_err());
    }

    #[test]
    fn parses_latency_units() {
        assert_eq!(parse_duration("100ms").unwrap(), Duration::from_millis(100));
        assert_eq!(parse_duration("2s").unwrap(), Duration::from_secs(2));
        assert!(parse_duration("0ms").is_err());
    }
}
