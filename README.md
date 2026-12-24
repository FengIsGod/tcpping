# tcp-ping

Check sampled IPv4 addresses from CIDR ranges by timing TCP connections to port 443.
The program prints up to the 10 addresses with the lowest average successful
connection latency below the configured limit.

The scanner splits the available addresses in each `/24` into 3–5 equal-sized
areas, then randomly chooses one address from each area. This keeps samples
spread across the subnet instead of clustered together. A subnet with fewer
than three listed addresses scans all of its available addresses.

```sh
cargo run --release -- --file ips.txt --max-latency 100ms -c 3
```

Input files contain one IPv4 address or CIDR per line. Blank lines and lines
starting with `#` are ignored. The included `ips.txt` shows the supplied ranges.
The default input is `ips.txt` in the current directory, or next to the
executable. The GitHub Actions artifact includes both the executable and
`ips.txt`; extract both files together, then run `./tcp-ping`.

Options:

- `-f, --file PATH`: input file (default: `ips.txt`)
- `-t, --max-latency DURATION`: per-connection timeout and result cutoff
  (default: `100ms`; accepts values such as `250ms` or `2s`)
- `-c COUNT`: number of TCP connection attempts per address (default: `4`)
- `-s RATE`: minimum successful-attempt rate from `0` to `1` (default: `1`,
  requiring 100% of attempts to succeed; for example, `-s 0.75` requires 75%)
- `-j, --concurrency COUNT`: maximum simultaneous connection attempts
  (default: `128`)

Latency is averaged over successful TCP handshakes; the result includes the
number of successful attempts. Failed or timed-out attempts are not included
in the average. The latency limit applies to both individual connection
timeouts and the final average.

Only scan address ranges you are authorized to test. Large CIDR ranges can
generate substantial network traffic and take a long time to check.
