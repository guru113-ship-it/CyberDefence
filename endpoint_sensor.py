"""Passive TCP flow sampling via the Windows IP Helper table (psutil). No packet contents."""
import argparse
import ipaddress
import os
import queue
import socket
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv
import psutil
import requests

load_dotenv(Path(__file__).with_name(".demo.env"))
INFRA = {3000, 4000, 8000, 6379, 27017, 27018}


def interfaces():
    result = {name: [a.address for a in addresses if a.family == socket.AF_INET]
              for name, addresses in psutil.net_if_addrs().items()}
    result["loopback"] = ["127.0.0.1"]
    return result


def observe(rows, local_ip, port):
    # Server-side row only. A loopback client also has a mirrored client-side row.
    return {(row.raddr.ip, row.raddr.port, row.laddr.ip, row.laddr.port)
            for row in rows if row.status == psutil.CONN_ESTABLISHED and row.raddr
            and row.laddr.ip == local_ip and row.laddr.port == port
            and ipaddress.ip_address(row.raddr.ip).is_private}


def metadata(flow, observed, duration):
    src, sport, dst, dport = flow
    return dict(sensor_event_id=str(uuid.uuid4()), observed_at=observed,
                src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
                protocol="TCP", connection_count=1, duration=round(duration, 4))


def deliver(session, url, body):
    for attempt in range(4):
        try:
            response = session.post(url, json=body, timeout=(2, 8), allow_redirects=False)
            if response.status_code == 200:
                return response.json()["runtime_event_id"]
            reason = f"HTTP {response.status_code}"
            if 400 <= response.status_code < 500 and response.status_code != 429:
                break
        except (requests.RequestException, KeyError, ValueError) as exc:
            reason = type(exc).__name__
        if attempt < 3:
            time.sleep(0.5 * 2**attempt)
    raise RuntimeError(reason)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--interface", default="loopback", help="Local adapter name from --list")
    parser.add_argument("--target", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--interval", type=float, default=0.5, help="Maximum sampled flow window in seconds")
    parser.add_argument("--ingest", default="http://127.0.0.1:8000/api/v1/telemetry/ingest")
    args = parser.parse_args()
    adapters = interfaces()
    if args.list:
        for name, addresses in adapters.items():
            if addresses:
                print(name, ", ".join(addresses))
        psutil.net_connections("tcp4")
        print("TCP table readable. Default: loopback 127.0.0.1")
        return
    url = urlsplit(args.ingest)
    if (url.scheme != "http" or url.hostname != "127.0.0.1" or url.username or url.password
            or url.path != "/api/v1/telemetry/ingest" or url.query or url.fragment):
        parser.error("Use the local 127.0.0.1 telemetry endpoint")
    if not 1024 <= args.port <= 65535 or args.port in INFRA | {url.port} or not 0.2 <= args.interval <= 5:
        parser.error("Choose a non-infrastructure demo port and interval 0.2–5")
    if args.target not in adapters.get(args.interface, []) or not ipaddress.ip_address(args.target).is_private:
        parser.error("Target must belong to the selected local private or loopback interface")
    key = os.getenv("SENSOR_KEY")
    if not key:
        parser.error("Missing SENSOR_KEY. Run scripts/setup_demo.py")
    pending = queue.Queue(128)

    def publish():
        with requests.Session() as session:
            session.trust_env = False
            session.headers["Authorization"] = "Bearer " + key
            while True:
                item = pending.get()
                try:
                    runtime = deliver(session, args.ingest, item)
                    print("Stored", item["sensor_event_id"], "=>", runtime, flush=True)
                except RuntimeError as exc:
                    print("DELIVERY FAILED", item["sensor_event_id"], exc, file=sys.stderr, flush=True)
                finally:
                    pending.task_done()

    threading.Thread(target=publish, daemon=True).start()
    active = {}
    print(f"Watching TCP {args.interface} {args.target}:{args.port}. Waiting for an established flow.", flush=True)
    next_report = 0
    while True:
        rows = psutil.net_connections("tcp4")
        current = observe(rows, args.target, args.port)
        now = time.monotonic()
        if now >= next_report:
            listening = any(r.status == psutil.CONN_LISTEN and r.laddr == (args.target, args.port) for r in rows)
            print("TCP table sampled." if listening else "WARNING: demo listener absent.",
                  "Active:", len(current), "pending:", pending.qsize(), flush=True)
            next_report = now + 15
        for flow in current:
            if flow not in active:
                if len(active) >= 1024:
                    print("FLOW LIMIT: sample dropped", file=sys.stderr)
                    continue
                active[flow] = (datetime.now(timezone.utc).isoformat(), now, now)
            if active[flow]:
                observed, start, _ = active[flow]
                active[flow] = (observed, start, now)
        for flow, window in list(active.items()):
            if window and (flow not in current or now - window[1] >= args.interval):
                item = metadata(flow, window[0], window[2] - window[1])
                print("Observed", item, flush=True)
                try:
                    pending.put_nowait(item)
                except queue.Full:
                    print("DELIVERY QUEUE FULL: dropped", item["sensor_event_id"], file=sys.stderr)
                active[flow] = None
            if flow not in current:
                del active[flow]
        time.sleep(0.08)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (psutil.Error, OSError) as exc:
        sys.exit(f"TCP capture failed: {type(exc).__name__}. Check host table permissions.")
