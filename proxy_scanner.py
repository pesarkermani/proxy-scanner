"""Proxy Scanner + Tester.

Scans IP ranges for open proxy ports (TCP connect), tests each candidate
as an HTTP / SOCKS5 proxy (204 check + GeoIP), writes working proxies to
files and posts them to a Telegram channel.

Configuration is via environment variables (see .env.example):
BOT_TOKEN, CHANNEL_ID, CHANNEL_NAME.
"""

import asyncio
from asyncio import Queue
import ipaddress
import os
import re
import time
import sys
import logging
from pathlib import Path
from urllib.parse import urlparse, quote
from concurrent.futures import ThreadPoolExecutor

import aiohttp
from aiohttp import ClientTimeout
from aiohttp_socks import ProxyConnector
from tqdm import tqdm

BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
CHANNEL_ID = os.environ.get("CHANNEL_ID", "")

CHANNEL_NAME      = os.environ.get("CHANNEL_NAME", "NamazVPN")
if getattr(sys, 'frozen', False):
    BASE_DIR = Path(sys.executable).parent
else:
    BASE_DIR = Path(__file__).parent

SCAN_EXPORT_FILE  = BASE_DIR / "scan_results.txt"
PROXY_EXPORT_FILE = BASE_DIR / "working_proxies.txt"

TEST_URL          = "https://www.gstatic.com/generate_204"
GEOIP_URL         = "https://api.ip.sb/geoip"
TEST_TIMEOUT      = 10
SCAN_CONCURRENCY  = 1000
TEST_CONCURRENCY  = 25
TCP_TIMEOUT       = 2.0
DISK_BUF_SIZE     = 500  # lines buffered per disk flush (1 = one open/write/close per line)

SCAN_QUEUE_MAX    = 10_000
TEST_QUEUE_MAX    = 2_000
MAX_IP_COUNT      = 1_000_000   # safety cap: larger ranges are refused at the prompt
MAX_SCAN_TASKS    = 10_000_000  # safety cap on IPs x ports (enforced before scanning)

_DONE = object()

DEFAULT_PORTS = list(dict.fromkeys([
    1080, 1081, 1082, 1083, 1084, 1085, 1090,
    4145, 4153,
    1010, 1011, 1012, 1013, 1025, 1099, 1194,
    80, 8080, 8081, 8082, 8083, 8085, 8888, 8899, 8118,
    3128, 3129, 3130, 6588,
    8008, 8088, 8090, 8181, 8880,
    443, 8443, 4443, 8444, 9443,
    10808, 10809, 10810, 2080, 2081, 2082, 2083, 2086, 2087, 2095, 2096,
    7890, 7891, 7892, 7893, 7070, 7071,
    8388, 8389, 8390,
    9050, 9051, 9150, 9151,
    4480, 5566, 6060, 6600, 6666, 8000, 9000, 9080, 9090, 9999,
    10080, 11080, 18080, 20000, 20808, 41080, 43080, 50000, 51080, 54321, 65080,
]))

ALL_SCHEMES = ["http", "socks5"]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


def country_flag(cc: str) -> str:
    if not cc or len(cc) != 2:
        return "🏳️"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc.upper())


def rename_config(proxy_url: str, ip: str, city: str, country: str,
                  flag: str, delay_ms: float) -> str:
    if flag and country and city:
        location = f"{flag}{country}, {city}"
    elif flag and country:
        location = f"{flag}{country}"
    elif country and city:
        location = f"{country}, {city}"
    elif country:
        location = country
    elif ip:
        location = ip
    else:
        location = "Unknown"

    channel = CHANNEL_NAME if CHANNEL_NAME.startswith("@") else f"@{CHANNEL_NAME}"
    tag     = f"{location} | IP: {ip or 'N/A'} | ping:{delay_ms}ms | {channel}"

    base = proxy_url.split("#")[0]
    base = re.sub(r'^socks5://', 'socks://', base, flags=re.IGNORECASE)

    return f"{base}#{quote(tag, safe='')}"


def build_proxy_urls(ip: str, port: int) -> list[str]:
    return [f"{scheme}://{ip}:{port}" for scheme in ALL_SCHEMES]


class DiskWriter:
    def __init__(self, path: Path, buf_size: int = DISK_BUF_SIZE):
        self._path = path
        self._buf: list[str] = []
        self._buf_size = buf_size
        self._pool = ThreadPoolExecutor(max_workers=1)
        self._lock = asyncio.Lock()

    async def write(self, line: str):
        async with self._lock:
            self._buf.append(line)
            if len(self._buf) >= self._buf_size:
                await self._flush()

    async def _flush(self):
        if not self._buf:
            return
        chunk = "\n".join(self._buf) + "\n"
        self._buf.clear()
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(self._pool, self._write_sync, chunk)

    def _write_sync(self, data: str):
        with open(self._path, "a", encoding="utf-8") as f:
            f.write(data)

    async def close(self):
        async with self._lock:
            await self._flush()
        self._pool.shutdown(wait=True)


class Stats:
    def __init__(self):
        self._data = {
            "scanned": 0, "open": 0,
            "candidates": 0, "tested": 0,
            "working": 0, "failed": 0,
        }
        self._lock = asyncio.Lock()

    async def inc(self, key: str, amount: int = 1):
        async with self._lock:
            self._data[key] = self._data.get(key, 0) + amount

    def get(self, key: str) -> int:
        return self._data.get(key, 0)

    @property
    def snapshot(self) -> dict:
        return dict(self._data)


def parse_ip_range(user_input: str):
    for part in user_input.split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            try:
                network = ipaddress.ip_network(part, strict=False)
                yield from (str(h) for h in network.hosts())
                continue
            except ValueError:
                pass
        if "-" in part:
            halves = part.split("-", 1)
            try:
                start = ipaddress.ip_address(halves[0].strip())
                end   = ipaddress.ip_address(halves[1].strip())
                if int(start) > int(end):
                    start, end = end, start
                cur   = int(start)
                while cur <= int(end):
                    yield str(ipaddress.ip_address(cur))
                    cur += 1
                continue
            except ValueError:
                pass
            match = re.match(r'^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$', part)
            if match:
                prefix, s, e = match.group(1), int(match.group(2)), int(match.group(3))
                if s > e:
                    s, e = e, s
                for i in range(s, e + 1):
                    yield f"{prefix}{i}"
                continue
        try:
            yield str(ipaddress.ip_address(part))
        except ValueError:
            print(f"  [WARN] Could not parse: {part!r}")


def count_ips(user_input: str) -> int:
    count = 0
    for part in user_input.split(","):
        part = part.strip()
        if not part:
            continue
        if "/" in part:
            try:
                network = ipaddress.ip_network(part, strict=False)
                count += (network.num_addresses - 2) if network.prefixlen < 31 else network.num_addresses
                continue
            except ValueError:
                pass
        if "-" in part:
            halves = part.split("-", 1)
            try:
                start = ipaddress.ip_address(halves[0].strip())
                end   = ipaddress.ip_address(halves[1].strip())
                if int(start) > int(end):
                    start, end = end, start
                count += int(end) - int(start) + 1
                continue
            except ValueError:
                pass
            match = re.match(r'^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$', part)
            if match:
                s, e = int(match.group(2)), int(match.group(3))
                if s > e:
                    s, e = e, s
                count += e - s + 1
                continue
        try:
            ipaddress.ip_address(part)
            count += 1
        except ValueError:
            pass
    return count


def parse_ports(user_input: str) -> list[int]:
    ports = set()
    for part in user_input.split(","):
        part = part.strip()
        if "-" in part:
            try:
                s, e = part.split("-", 1)
                si, ei = int(s.strip()), int(e.strip())
                if si > ei:
                    si, ei = ei, si
                for p in range(si, ei + 1):
                    if 1 <= p <= 65535:
                        ports.add(p)
            except ValueError:
                print(f"[WARN] Invalid range {part!r}")
        else:
            try:
                p = int(part)
                if 1 <= p <= 65535:
                    ports.add(p)
            except ValueError:
                print(f"[WARN] Invalid port {part!r}")
    return sorted(ports) if ports else DEFAULT_PORTS


async def producer(ip_input: str, ports: list[int], scan_q: Queue):
    for ip in parse_ip_range(ip_input):
        for port in ports:
            await scan_q.put((ip, port))
    for _ in range(SCAN_CONCURRENCY):
        await scan_q.put(_DONE)


async def scanner_worker(scan_q, test_q, scan_writer, stats, scan_pbar, scan_stat):
    while True:
        item = await scan_q.get()
        if item is _DONE:
            scan_q.task_done()
            return
        ip, port = item
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=TCP_TIMEOUT
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            await stats.inc("open")
            await scan_writer.write(f"{ip}:{port}")
            for url in build_proxy_urls(ip, port):
                await test_q.put(url)
                await stats.inc("candidates")
        except (asyncio.TimeoutError, OSError):
            pass
        except Exception as exc:
            logger.debug("Scanner error on %s:%d — %r", ip, port, exc)
        finally:
            await stats.inc("scanned")
            scan_pbar.update(1)
            scan_stat.set_description_str(
                f"   Open={stats.get('open'):<6} "
                f"Q_scan={scan_q.qsize():<7} "
                f"Q_test={test_q.qsize():<6} "
                f"Last={ip}:{port}"
            )
            scan_stat.refresh()
            scan_q.task_done()


async def fetch_geoip(session: aiohttp.ClientSession) -> dict | None:
    try:
        async with session.get(GEOIP_URL, timeout=ClientTimeout(total=8)) as resp:
            if resp.status == 200:
                return await resp.json()
    except Exception:
        pass
    return None


async def fetch_geoip_via_http(proxy_url: str) -> dict | None:
    try:
        async with aiohttp.ClientSession(timeout=ClientTimeout(total=8)) as s:
            async with s.get(GEOIP_URL, proxy=proxy_url) as resp:
                if resp.status == 200:
                    return await resp.json()
    except Exception:
        pass
    return None


async def test_single_proxy(proxy_url: str) -> dict | None:
    parsed = urlparse(proxy_url)
    scheme = parsed.scheme.lower()
    server_ip = parsed.hostname
    tout = ClientTimeout(total=TEST_TIMEOUT)

    try:
        if scheme == "socks5":
            connector = ProxyConnector.from_url(proxy_url)
            t0 = time.monotonic()
            async with aiohttp.ClientSession(connector=connector, timeout=tout) as s:
                async with s.get(TEST_URL) as resp:
                    if resp.status != 204:
                        return None
                latency = round((time.monotonic() - t0) * 1000)
                geo = await fetch_geoip(s)
            info = geo or {}
            return {
                "proxy": proxy_url, "type": scheme,
                "latency_ms": latency,
                "ip": server_ip,
                "exit_ip": info.get("ip", server_ip),
                "city": info.get("city", ""),
                "country": info.get("country", ""),
                "country_code": info.get("country_code", ""),
            }

        elif scheme == "http":
            conn = aiohttp.TCPConnector()
            t0 = time.monotonic()
            async with aiohttp.ClientSession(connector=conn, timeout=tout) as s:
                async with s.get(TEST_URL, proxy=proxy_url) as resp:
                    if resp.status != 204:
                        return None
                latency = round((time.monotonic() - t0) * 1000)
            geo = await fetch_geoip_via_http(proxy_url)
            info = geo or {}
            return {
                "proxy": proxy_url, "type": scheme,
                "latency_ms": latency,
                "ip": server_ip,
                "exit_ip": info.get("ip", server_ip),
                "city": info.get("city", ""),
                "country": info.get("country", ""),
                "country_code": info.get("country_code", ""),
            }

    except Exception as exc:
        logger.debug("Tester error on %s — %r", proxy_url, exc)
        return None
    return None


async def send_to_telegram(result: dict):
    if not BOT_TOKEN or not CHANNEL_ID or BOT_TOKEN == "YOUR_BOT_TOKEN_HERE":
        logger.warning("⚠️  Telegram disabled (no BOT_TOKEN or CHANNEL_ID)")
        return

    proxy_url = result.get("proxy", "")
    parsed = urlparse(proxy_url)
    scheme = parsed.scheme.lower()
    ip      = result.get("ip") or "N/A"
    exit_ip = result.get("exit_ip") or ip
    port = parsed.port or "N/A"
    latency = result.get("latency_ms", "N/A")

    flag = result.get("flag", "🏳️")
    country = result.get("country") or "N/A"
    city = result.get("city") or "N/A"

    if country != "N/A" and city != "N/A":
        location_line = f"{flag} {country}, {city}"
    elif country != "N/A":
        location_line = f"{flag} {country}"
    else:
        location_line = "N/A"

    title = "HTTP Proxy" if scheme == "http" else "SOCKS5 Proxy"
    renamed = result.get("renamed", proxy_url)
    text = (
        f"──────── {title} ────────\n\n"
        f"🔗 <code>{renamed}</code>\n\n"
        f"🖥 <code>{ip}</code>\n"
        f"🔌 <code>{port}</code>\n\n"
        f"📍 {location_line}\n"
        f"⏱ {latency}ms\n\n"
        f"📢 @{CHANNEL_NAME.lstrip('@')}"
    )

    api_url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": CHANNEL_ID,
        "text": text,
        "parse_mode": "HTML",
    }

    try:
        if scheme == "socks5":
            connector = ProxyConnector.from_url(proxy_url)
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.post(
                    api_url, json=payload,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    if resp.status == 200:
                        logger.info(f"✅ Telegram sent: {ip}:{port} ({scheme})")
                    else:
                        body = await resp.text()
                        logger.warning(f"❌ Telegram failed ({resp.status}): {body[:100]}")
        else:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    api_url, json=payload, proxy=proxy_url,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    if resp.status == 200:
                        logger.info(f"✅ Telegram sent: {ip}:{port} ({scheme})")
                    else:
                        body = await resp.text()
                        logger.warning(f"❌ Telegram failed ({resp.status}): {body[:100]}")
    except Exception as e:
        logger.warning(f"❌ Telegram error for {ip}:{port}: {e}")


_bg_tasks: set = set()


async def tester_worker(test_q, proxy_writer, stats, results,
                        test_pbar, test_stat, print_lock):
    while True:
        item = await test_q.get()
        if item is _DONE:
            test_q.task_done()
            return
        proxy_url = item
        await stats.inc("tested")
        test_pbar.update(1)

        result = await test_single_proxy(proxy_url)
        if result:
            await stats.inc("working")
            results.append(result)

            cc   = result.get("country_code", "??")
            flag = country_flag(cc)
            lat  = result["latency_ms"]
            city = result.get("city") or "?"
            country = result.get("country") or "?"
            ip      = result.get("ip", "")
            exit_ip = result.get("exit_ip", ip)

            renamed = rename_config(
                proxy_url, exit_ip, result.get("city", ""),
                result.get("country", ""), flag, lat
            )
            result["renamed"] = renamed
            result["flag"]    = flag

            parsed = urlparse(proxy_url)
            scheme = parsed.scheme.lower()
            port = parsed.port
            result["port"] = port

            title = "HTTP Proxy" if scheme == "http" else "SOCKS5 Proxy"
            output_block = (
                f"── {title} ──\n"
                f"URL: {renamed}\n"
                f"Server: {ip}\n"
                f"Port: {port}\n"
                f"Latency: {lat}ms\n"
                f"Location: {flag} {country}, {city}"
            )

            await proxy_writer.write(output_block)

            w = stats.get("working")
            async with print_lock:
                tqdm.write(
                    f"  ✅ [{w}] {flag} {country}, {city}  ⏱ {lat}ms  "
                    f"[{result['type']}]  IP: {ip}:{port}"
                )
                tqdm.write(f"       {renamed}")

            test_stat.set_description_str(
                f"   ✅ Working={w:<5} "
                f"| Last: {flag}{city} | {result['type']} | {lat}ms"
            )
            test_stat.refresh()

            task = asyncio.create_task(send_to_telegram(result))
            _bg_tasks.add(task)
            task.add_done_callback(_bg_tasks.discard)
        else:
            await stats.inc("failed")

        test_q.task_done()


async def run_pipeline(ip_input: str, ports: list[int], total_tasks: int):
    scan_q = Queue(maxsize=SCAN_QUEUE_MAX)
    test_q = Queue(maxsize=TEST_QUEUE_MAX)

    stats   = Stats()
    results: list[dict] = []
    print_lock = asyncio.Lock()

    for f in (SCAN_EXPORT_FILE, PROXY_EXPORT_FILE):
        if f.exists():
            f.unlink()

    scan_writer  = DiskWriter(SCAN_EXPORT_FILE)
    proxy_writer = DiskWriter(PROXY_EXPORT_FILE)

    scan_pbar = tqdm(
        total=total_tasks, desc="🔍 Scanning", unit="chk", colour="cyan",
        bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}]",
        ncols=120, position=0,
    )
    scan_stat = tqdm(
        total=0, desc="   Waiting...", bar_format="{desc}",
        ncols=120, position=1,
    )
    test_pbar = tqdm(
        total=0, desc="🧪 Testing ", unit="url", colour="green",
        bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}]",
        ncols=120, position=2,
    )
    test_stat = tqdm(
        total=0, desc="   Waiting for open ports...", bar_format="{desc}",
        ncols=120, position=3,
    )

    prod_task = asyncio.create_task(producer(ip_input, ports, scan_q))

    scanner_tasks = [
        asyncio.create_task(
            scanner_worker(scan_q, test_q, scan_writer, stats, scan_pbar, scan_stat)
        )
        for _ in range(SCAN_CONCURRENCY)
    ]

    tester_tasks = [
        asyncio.create_task(
            tester_worker(test_q, proxy_writer, stats, results,
                          test_pbar, test_stat, print_lock)
        )
        for _ in range(TEST_CONCURRENCY)
    ]

    prod_done = False
    all_scanners_done = False

    async def update_test_total():
        while not prod_done or not all_scanners_done:
            await asyncio.sleep(0.5)
            test_pbar.total = stats.get("candidates")
            test_pbar.refresh()
        test_pbar.total = stats.get("candidates")
        test_pbar.refresh()

    updater_task = asyncio.create_task(update_test_total())

    await prod_task
    prod_done = True

    await asyncio.gather(*scanner_tasks)
    all_scanners_done = True
    await scan_writer.close()
    scan_pbar.close()
    scan_stat.close()

    for _ in range(TEST_CONCURRENCY):
        await test_q.put(_DONE)

    await asyncio.gather(*tester_tasks)
    await proxy_writer.close()

    await updater_task

    if _bg_tasks:
        tqdm.write(f"  📨 Waiting for {len(_bg_tasks)} Telegram message(s)...")
        await asyncio.gather(*_bg_tasks, return_exceptions=True)

    test_pbar.total = test_pbar.n
    test_pbar.refresh()
    test_pbar.close()
    test_stat.close()

    return results, stats.snapshot


def print_summary(stats: dict, results: list[dict], elapsed: float):
    print(f"\n{'═' * 58}")
    print(f"  📊  FINAL SUMMARY")
    print(f"{'═' * 58}")
    print(f"  ├─ Total scanned       : {stats['scanned']:,}")
    print(f"  ├─ Open ports found    : {stats['open']:,}")
    print(f"  ├─ Candidates tested   : {stats['tested']:,}")
    print(f"  ├─ ✅ Working proxies  : {stats['working']:,}")
    print(f"  ├─ ❌ Failed           : {stats.get('failed', 0):,}")
    if results:
        lats = [r.get("latency_ms", 0) for r in results if r.get("latency_ms")]
        if lats:
            print(f"  ├─ Avg latency         : {sum(lats)//len(lats)}ms")
            print(f"  ├─ Min latency         : {min(lats)}ms")
    print(f"  └─ Total time          : {elapsed:.1f}s")
    print(f"{'═' * 58}")
    print(f"\n  📁 Scan results    → {SCAN_EXPORT_FILE}")
    print(f"  📁 Working proxies → {PROXY_EXPORT_FILE}")


def print_all_working(results: list[dict]):
    if not results:
        print(f"\n  ❌ No working proxies found.")
        return
    sorted_r = sorted(results, key=lambda r: r.get("latency_ms", 99999))
    print(f"\n{'═' * 58}")
    print(f"  🟢 ALL WORKING CONFIGS ({len(sorted_r)})")
    print(f"{'═' * 58}")
    for i, r in enumerate(sorted_r, 1):
        flag = r.get("flag", "🏳️")
        city = r.get("city") or "?"
        country = r.get("country") or "?"
        lat  = r.get("latency_ms", "?")
        ip   = r.get("ip", "")
        port = r.get("port", "?")
        ptype = r.get("type", "?")
        print(f"  {i:3}. {flag} {country}, {city}  ⏱ {lat}ms  [{ptype}]  IP: {ip}:{port}")
    print(f"{'═' * 58}")


def prompt_ip_input() -> str:
    print("\n[INPUT] Enter IP ranges (CIDR, range, single). Examples:")
    print("   192.168.1.0/24")
    print("   10.0.0.1-10.0.0.50")
    print("   10.0.0.100")
    print("Separate with commas.")
    while True:
        user = input("\nIP range(s): ").strip()
        if user:
            c = count_ips(user)
            if c > MAX_IP_COUNT:
                print(f"  [!] Too many IPs ({c:,}). Max allowed: {MAX_IP_COUNT:,}.")
                continue
            if c > 0:
                print(f"  → {c:,} IPs detected.")
                return user
        print("No valid IPs. Try again.")


def prompt_ports() -> list[int]:
    print("\n[INPUT] Ports (e.g. 80,443,1080-1085). Enter for defaults.")
    user = input("Port(s): ").strip()
    if not user:
        print(f"  → Using {len(DEFAULT_PORTS)} default ports.")
        return DEFAULT_PORTS
    ports = parse_ports(user)
    print(f"  → {len(ports)} ports selected.")
    return ports


def prompt_yes_no(msg: str, default: bool = True) -> bool:
    yn = "[Y/n]" if default else "[y/N]"
    while True:
        ans = input(f"{msg} {yn} ").strip().lower()
        if not ans:
            return default
        if ans in ("y", "yes"):
            return True
        if ans in ("n", "no"):
            return False


async def main_async():
    _bg_tasks.clear()
    print("════════════════════════════════════════════════════════════")
    print("  🔍 Proxy Scanner + Tester")
    print("════════════════════════════════════════════════════════════")
    print(f"  Channel : @{CHANNEL_NAME.lstrip('@')}")
    print(f"  Scan concurrency : {SCAN_CONCURRENCY}")
    print(f"  Test concurrency : {TEST_CONCURRENCY}")
    print(f"  Schemes per port : {len(ALL_SCHEMES)} ({', '.join(ALL_SCHEMES)})")
    print(f"  Max IP count     : {MAX_IP_COUNT:,}")
    print()

    ip_input = prompt_ip_input()
    ports    = prompt_ports()

    total_ips   = count_ips(ip_input)
    total_tasks = total_ips * len(ports)

    print(f"\n  Total scan tasks: {total_tasks:,} ({total_ips:,} IPs × {len(ports)} ports)")
    print(f"  Max test candidates: {total_tasks * len(ALL_SCHEMES):,} (×{len(ALL_SCHEMES)} schemes per open port)")

    if total_tasks > MAX_SCAN_TASKS:
        print(f"  [!] Too many scan tasks ({total_tasks:,}). Max allowed: {MAX_SCAN_TASKS:,}.")
        print("  Narrow the IP range or use fewer ports.")
        return

    if not prompt_yes_no("\nStart?"):
        print("Cancelled.")
        return

    t0 = time.monotonic()
    results, stats = await run_pipeline(ip_input, ports, total_tasks)
    elapsed = time.monotonic() - t0

    print_summary(stats, results, elapsed)
    print_all_working(results)
    print("\n  ✅ Scan complete!")
    print(f"{'═' * 58}")


def _exception_handler(loop, context):
    """Silence expected network noise; log anything else."""
    exc = context.get("exception")
    if isinstance(exc, (ConnectionResetError, BrokenPipeError, OSError)):
        return
    msg = context.get("message", "Unhandled async exception")
    logger.error(f"{msg}: {exc!r}" if exc else msg)


def _run_async(coro):
    """Run one coroutine on a fresh event loop with the noise filter.

    (This used to replace asyncio.run globally; a local helper does the
    same job without patching the stdlib.)
    """
    loop = asyncio.new_event_loop()
    loop.set_exception_handler(_exception_handler)
    try:
        asyncio.set_event_loop(loop)
        return loop.run_until_complete(coro)
    finally:
        try:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(
                    asyncio.gather(*pending, return_exceptions=True)
                )
        finally:
            loop.close()


def app_loop():
    while True:
        try:
            _run_async(main_async())
        except KeyboardInterrupt:
            print("\n\n⛔ Cancelled by user.")
            break
        except Exception as e:
            print(f"\n❌ Error: {e}")

        print()
        print("─" * 58)
        print("  What next?")
        print("    [1] 🔄 New scan")
        print("    [2] 🚪 Exit")
        print("─" * 58)

        while True:
            choice = input("  Your choice (1/2): ").strip()
            if choice == "1":
                print("\n" * 2)
                break
            elif choice == "2":
                print("\n  👋 Goodbye!")
                return
            else:
                print("  [!] Please enter 1 or 2")

if __name__ == "__main__":
    try:
        app_loop()
    except KeyboardInterrupt:
        print("\n\n⛔ Force quit.")
        sys.exit(130)
    except Exception as e:
        print(f"\n💥 Fatal error: {e}")
        logger.exception("Unhandled top-level exception")
        sys.exit(1)
