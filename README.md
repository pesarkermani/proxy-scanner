# Proxy Scanner + Tester

Scans IP ranges for open proxy ports (TCP connect), tests each candidate as
an HTTP / SOCKS5 proxy (204 check + GeoIP lookup), writes the working ones
to files and posts them to a Telegram channel.

![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)

## How it works

1. You enter IP ranges (CIDR, `start-end`, single IP, comma-separated) and
   ports (or accept the ~100 default ports).
2. **Scan:** 1000 concurrent TCP connects find open ports
   (`scan_results.txt`).
3. **Test:** each open port is tried as both an `http://` and a `socks5://`
   proxy — a proxy counts as working only if it returns HTTP 204 from
   `https://www.gstatic.com/generate_204`. GeoIP comes from `api.ip.sb`.
4. **Output:** working proxies are written to `working_proxies.txt`
   (renamed with location, latency and channel tag) and posted to the
   configured Telegram channel, one message per proxy.

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env   # then fill in BOT_TOKEN and CHANNEL_ID
python proxy_scanner.py
```

Without `BOT_TOKEN`/`CHANNEL_ID` the Telegram posting is disabled and the
tool still scans, tests and writes the files.

## Safety limits

- At most **1,000,000 IPs** per scan and **10,000,000** total
  (IPs × ports) checks — a `/0` or `/8` is refused instead of running
  for days.
- Reversed ranges (`10.0.0.50-10.0.0.1`, `192.168.1.50-10`) are accepted
  and scanned in the right order instead of silently matching nothing.

## Notes

- Scanning 1000 ports concurrently needs many open file descriptors —
  raise the limit first if you see connection errors (e.g. `ulimit -n 65535`).
- Only scan address space you are allowed to scan. The tool only opens
  TCP connections and makes plain HTTP requests; it sends nothing else.
- No telemetry: the only network traffic is the port scans, the 204/GeoIP
  checks and the Telegram posts you configured.

## License

Released under the [MIT License](LICENSE).
