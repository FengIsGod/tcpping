use std::{
    collections::BinaryHeap,
    env, fs,
    io::{self, Read},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::PathBuf,
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const TOP_RESULTS: usize = 10;
const DEFAULT_CONCURRENCY: usize = 128;
const MIN_IPS_PER_SUBNET: u64 = 3;
const MAX_IPS_PER_SUBNET: u64 = 5;

#[derive(Debug)]
struct Config {
    file: Option<PathBuf>,
    max_latency: Duration,
    count: u32,
    success_rate: f64,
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
    let ips = sample_ips_per_subnet(&ranges)?;

    println!(
        "Checking {} sampled IPv4 addresses on TCP/443 (3-5 per /24); \
         {} attempt(s) each, minimum success rate {:.0}%, cutoff {}, concurrency {}",
        ips.len(),
        config.count,
        config.success_rate * 100.0,
        format_duration(config.max_latency),
        config.concurrency
    );

    let started = Instant::now();
    let results = scan(&ips, &config)?;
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
    let mut success_rate = 1.0_f64;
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
                     \t-s RATE                     Minimum success rate 0-1 (default: 1, 100%)\n\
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
            "-s" => {
                let value = args
                    .next()
                    .ok_or_else(|| "-s requires a success rate from 0 to 1".to_string())?;
                success_rate = parse_success_rate(&value)?;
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
        success_rate,
        concurrency,
    })
}

fn parse_success_rate(value: &str) -> Result<f64, String> {
    let rate: f64 = value
        .parse()
        .map_err(|_| format!("invalid success rate: {value}; use a value from 0 to 1"))?;
    if !rate.is_finite() || !(0.0..=1.0).contains(&rate) {
        return Err(format!(
            "success rate must be between 0 and 1, got: {value}"
        ));
    }
    Ok(rate)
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

fn sample_ips_per_subnet(ranges: &[(u64, u64)]) -> Result<Vec<Ipv4Addr>, io::Error> {
    let mut seed = [0_u8; 8];
    fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let mut random = Random::new(u64::from_ne_bytes(seed));
    Ok(sample_ips_per_subnet_with_rng(ranges, &mut random))
}

fn sample_ips_per_subnet_with_rng(ranges: &[(u64, u64)], random: &mut Random) -> Vec<Ipv4Addr> {
    let mut samples = Vec::new();
    let mut current_subnet = None;
    let mut subnet_ranges = Vec::new();

    for &(start, end) in ranges {
        let mut address = start;
        while address < end {
            let subnet = address & !255;
            let subnet_end = (subnet + 256).min(end);
            if current_subnet.is_some_and(|current| current != subnet) {
                append_subnet_samples(
                    current_subnet.expect("subnet was checked above"),
                    &subnet_ranges,
                    &mut samples,
                    random,
                );
                subnet_ranges.clear();
            }
            current_subnet = Some(subnet);
            subnet_ranges.push((address - subnet, subnet_end - subnet));
            address = subnet_end;
        }
    }

    if let Some(subnet) = current_subnet {
        append_subnet_samples(subnet, &subnet_ranges, &mut samples, random);
    }
    samples
}

fn append_subnet_samples(
    subnet: u64,
    ranges: &[(u64, u64)],
    samples: &mut Vec<Ipv4Addr>,
    random: &mut Random,
) {
    let total: u64 = ranges.iter().map(|(start, end)| end - start).sum();
    let count =
        (MIN_IPS_PER_SUBNET + random.below(MAX_IPS_PER_SUBNET - MIN_IPS_PER_SUBNET + 1)).min(total);
    for area in 0..count {
        let area_start = area * total / count;
        let area_end = (area + 1) * total / count;
        let target = area_start + random.below(area_end - area_start);
        let mut offset = target;
        for &(start, end) in ranges {
            let range_size = end - start;
            if offset < range_size {
                samples.push(Ipv4Addr::from((subnet + start + offset) as u32));
                break;
            }
            offset -= range_size;
        }
    }
}

struct Random(u64);

impl Random {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value >> 12;
        value ^= value << 25;
        value ^= value >> 27;
        self.0 = value;
        value.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, upper: u64) -> u64 {
        let threshold = upper.wrapping_neg() % upper;
        loop {
            let value = self.next();
            if value >= threshold {
                return value % upper;
            }
        }
    }
}

fn scan(ips: &[Ipv4Addr], config: &Config) -> Result<Vec<(Duration, Ipv4Addr, u32)>, io::Error> {
    let workers = config.concurrency.min(ips.len());
    let (sender, receiver) = mpsc::sync_channel::<Ipv4Addr>(workers.saturating_mul(2).max(1));
    let receiver = Arc::new(Mutex::new(receiver));
    let best = Arc::new(Mutex::new(BinaryHeap::<(Duration, Ipv4Addr, u32)>::new()));
    let attempts = config.count;
    let minimum_success_rate = config.success_rate;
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
                    if !meets_success_rate(successes, attempts, minimum_success_rate) {
                        continue;
                    }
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

        for &ip in ips {
            sender
                .send(ip)
                .map_err(|_| io::Error::other("all scan workers stopped"))?;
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

fn meets_success_rate(successes: u32, attempts: u32, minimum: f64) -> bool {
    f64::from(successes) / f64::from(attempts) >= minimum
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
    use std::collections::HashSet;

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
    fn samples_three_to_five_unique_addresses_from_each_subnet() {
        let ranges = parse_ranges("192.0.2.0/23").unwrap();
        let mut random = Random::new(12345);
        let samples = sample_ips_per_subnet_with_rng(&ranges, &mut random);
        for subnet in [2, 3] {
            let subnet_samples: Vec<_> = samples
                .iter()
                .filter(|ip| ip.octets()[2] == subnet)
                .collect();
            let count = subnet_samples.len();
            assert!((3..=5).contains(&count));
            let occupied_areas: HashSet<_> = subnet_samples
                .iter()
                .map(|ip| usize::from(ip.octets()[3]) * count / 256)
                .collect();
            assert_eq!(occupied_areas.len(), count);
        }
        assert_eq!(samples.iter().collect::<HashSet<_>>().len(), samples.len());
    }

    #[test]
    fn samples_only_available_ips_from_sparse_subnet_ranges() {
        let ranges =
            parse_ranges("192.0.2.1\n192.0.2.5\n192.0.2.9\n192.0.2.13\n192.0.2.17\n").unwrap();
        let mut random = Random::new(67890);
        let samples = sample_ips_per_subnet_with_rng(&ranges, &mut random);
        assert!((3..=5).contains(&samples.len()));
        let available: HashSet<Ipv4Addr> = [
            "192.0.2.1".parse().unwrap(),
            "192.0.2.5".parse().unwrap(),
            "192.0.2.9".parse().unwrap(),
            "192.0.2.13".parse().unwrap(),
            "192.0.2.17".parse().unwrap(),
        ]
        .into_iter()
        .collect();
        assert!(samples.iter().all(|ip| available.contains(ip)));
        assert_eq!(samples.iter().collect::<HashSet<_>>().len(), samples.len());
    }

    #[test]
    fn parses_latency_units() {
        assert_eq!(parse_duration("100ms").unwrap(), Duration::from_millis(100));
        assert_eq!(parse_duration("2s").unwrap(), Duration::from_secs(2));
        assert!(parse_duration("0ms").is_err());
    }

    #[test]
    fn parses_success_rate_between_zero_and_one() {
        assert_eq!(parse_success_rate("1").unwrap(), 1.0);
        assert_eq!(parse_success_rate("0.75").unwrap(), 0.75);
        assert_eq!(parse_success_rate("0").unwrap(), 0.0);
        assert!(parse_success_rate("-0.1").is_err());
        assert!(parse_success_rate("1.1").is_err());
        assert!(parse_success_rate("NaN").is_err());
    }

    #[test]
    fn filters_results_by_minimum_success_rate() {
        assert!(meets_success_rate(4, 4, 1.0));
        assert!(!meets_success_rate(3, 4, 1.0));
        assert!(meets_success_rate(3, 4, 0.75));
        assert!(!meets_success_rate(2, 4, 0.75));
    }
}
