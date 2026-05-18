"""
Endpoint-side sensor/forwarder for ALMCE.

Run this directly on the Ubuntu target VM so it can watch local traffic on
eth0 or enp0s3, detect rapid SYN bursts from the Kali VM, and forward a
payload that matches the FastAPI SimulationTriggerRequest model exactly.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Tuple

import requests
from scapy.all import sniff
from scapy.layers.inet import IP, TCP


WINDOWS_HOST_IP = os.getenv("WINDOWS_HOST_IP", "192.168.56.1")
ALMCE_API_URL = os.getenv(
    "ALMCE_API_URL",
    f"http://{WINDOWS_HOST_IP}:8000/api/v1/simulation/trigger",
)
KALI_SOURCE_IP = os.getenv("KALI_SOURCE_IP", "10.0.2.4")
TARGET_IP = os.getenv("TARGET_IP", "10.0.2.3")
INTERFACE_CANDIDATES = ("eth0", "enp0s3")
WINDOW_SECONDS = 8
SYN_THRESHOLD = 12
COOLDOWN_SECONDS = 20
REQUEST_TIMEOUT = 5


packet_windows: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)
recent_alerts: Dict[Tuple[str, str], float] = {}
lock = threading.Lock()


def resolve_interface() -> str:
    available = {name for _, name in socket.if_nameindex()}
    for candidate in INTERFACE_CANDIDATES:
        if candidate in available:
            return candidate
    return INTERFACE_CANDIDATES[0]


def post_detection(
    source_ip: str,
    target_ip: str,
    src_port: int,
    dst_port: int,
    packet_size: int,
    connection_count: int,
):
    payload = {
        "source_ip": str(source_ip),
        "target_ip": str(target_ip),
        "attack_type": "nmap_scan",
        "severity": "high",
        "src_port": int(src_port),
        "dst_port": int(dst_port),
        "protocol": "TCP",
        "packet_size": int(packet_size),
        "duration": 0.1,
        "payload_entropy": 0.0,
        "connection_count": int(connection_count),
    }

    try:
        response = requests.post(ALMCE_API_URL, json=payload, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        body = response.json()
        print(f"[FORWARDER] Detection forwarded successfully: {body}")
    except requests.HTTPError as exc:
        detail = exc.response.text if exc.response is not None else str(exc)
        print(f"[FORWARDER] HTTP error from ALMCE API: {detail}")
    except Exception as exc:
        print(f"[FORWARDER] Failed to forward detection to {ALMCE_API_URL}: {exc}")


def register_syn(packet):
    if not packet.haslayer(IP) or not packet.haslayer(TCP):
        return

    src = str(packet[IP].src)
    dst = str(packet[IP].dst)
    tcp_layer = packet[TCP]
    flags = int(tcp_layer.flags)

    if src != KALI_SOURCE_IP or dst != TARGET_IP:
        return

    syn_only = bool(flags & 0x02) and not bool(flags & 0x10)
    if not syn_only:
        return

    now = time.time()
    key = (src, dst)

    with lock:
        bucket = packet_windows[key]
        bucket.append(now)
        while bucket and now - bucket[0] > WINDOW_SECONDS:
            bucket.popleft()

        syn_count = len(bucket)
        last_alert = recent_alerts.get(key, 0)
        if syn_count >= SYN_THRESHOLD and now - last_alert >= COOLDOWN_SECONDS:
            recent_alerts[key] = now
            print(f"[FORWARDER] SYN burst detected from {src} to {dst} ({syn_count} SYNs in {WINDOW_SECONDS}s)")
            post_detection(
                source_ip=src,
                target_ip=dst,
                src_port=int(tcp_layer.sport),
                dst_port=int(tcp_layer.dport),
                packet_size=int(len(packet)),
                connection_count=syn_count,
            )


def main():
    iface = resolve_interface()
    print(f"[FORWARDER] Listening on interface: {iface}")
    print(f"[FORWARDER] Forwarding detections to: {ALMCE_API_URL}")
    print(f"[FORWARDER] Watching for rapid SYN traffic from {KALI_SOURCE_IP} to {TARGET_IP}")
    sniff(iface=iface, filter="tcp", prn=register_syn, store=False)


if __name__ == "__main__":
    main()
