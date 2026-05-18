"""Synthetic data generator for network events and topology."""
import random, uuid
from datetime import datetime
from typing import List, Dict, Any

PROTOCOLS = ["TCP", "UDP", "ICMP"]
ATTACK_TYPES = [
    "brute_force",
    "port_scan",
    "ddos",
    "lateral_movement",
    "data_exfiltration",
    "credential_theft",
    "lateral_move_WMI",
]
INTERNAL = ["192.168.1.10", "192.168.1.20", "192.168.1.30", "10.0.0.5", "10.0.0.10"]
EXTERNAL = ["185.220.101.45", "194.165.16.88", "45.142.212.15", "91.108.4.200", "103.56.16.77"]

class DataGenerator:
    def generate_events(self, n: int = 100, attack_ratio: float = 0.3) -> List[Dict]:
        events = []
        for _ in range(n):
            is_attack = random.random() < attack_ratio
            events.append({
                "event_id": str(uuid.uuid4())[:12],
                "src_ip": random.choice(EXTERNAL if is_attack else INTERNAL),
                "dst_ip": random.choice(INTERNAL),
                "src_port": random.randint(1024, 65535),
                "dst_port": random.choice([22, 80, 135, 443, 3306, 445] if is_attack else [80, 443, 8080]),
                "protocol": random.choice(PROTOCOLS),
                "packet_size": random.randint(40, 1500),
                "duration": round(random.uniform(0.001, 30.0), 4),
                "payload_entropy": round(random.uniform(0.7, 0.99) if is_attack else random.uniform(0.1, 0.5), 4),
                "connection_count": random.randint(100, 5000) if is_attack else random.randint(1, 20),
                "label": "attack" if is_attack else "normal",
                "attack_type": random.choice(ATTACK_TYPES) if is_attack else None,
                "timestamp": datetime.utcnow().isoformat(),
            })
        return events

    def get_network_topology(self) -> Dict:
        nodes = [
            {"id": ip, "label": ip, "role": r, "health": random.uniform(0.7, 1.0)}
            for ip, r in [
                ("192.168.1.10", "workstation"), ("192.168.1.20", "server"),
                ("192.168.1.30", "workstation"), ("10.0.0.5", "domain_controller"),
                ("10.0.0.10", "file_server"), ("10.0.1.5", "admin_console"),
                ("172.16.0.5", "firewall"), ("192.168.2.10", "dmz_server"),
            ]
        ]
        edges = [
            {"from": "172.16.0.5", "to": "192.168.1.10"},
            {"from": "192.168.1.10", "to": "192.168.1.20"},
            {"from": "192.168.1.20", "to": "10.0.0.5"},
            {"from": "10.0.0.5", "to": "10.0.0.10"},
            {"from": "10.0.0.5", "to": "10.0.1.5"},
            {"from": "192.168.2.10", "to": "172.16.0.5"},
        ]
        return {"nodes": nodes, "edges": edges}

    def random_int(self, lo: int, hi: int) -> int:
        return random.randint(lo, hi)
