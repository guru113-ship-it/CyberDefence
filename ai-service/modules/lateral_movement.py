"""Lateral Movement Detector — tracks attacker movement across network nodes."""
import random, uuid
from datetime import datetime
from typing import Dict, List, Any
from collections import defaultdict

INTERNAL_NODES = [
    "192.168.1.10", "192.168.1.20", "192.168.1.30", "192.168.1.40",
    "192.168.1.100", "192.168.2.10", "192.168.2.50", "10.0.0.5",
    "10.0.0.10", "10.0.0.25", "10.0.1.5", "172.16.0.5"
]

class LateralMovementDetector:
    def __init__(self):
        self.movements: List[Dict] = []
        self.graph: Dict[str, List] = defaultdict(list)
        self._seed()

    def _seed(self):
        pairs = [
            ("185.220.101.45", "192.168.1.10", "brute_force"),
            ("192.168.1.10", "192.168.1.20", "pass_the_hash"),
            ("192.168.1.20", "192.168.1.40", "smb_relay"),
            ("192.168.1.40", "10.0.0.10", "rdp"),
        ]
        for src, dst, tech in pairs:
            self.track_movement(src, dst, tech)

    def track_movement(self, src: str, dst: str, technique: str) -> Dict:
        event = {
            "movement_id": str(uuid.uuid4())[:12],
            "src": src, "dst": dst, "technique": technique,
            "timestamp": datetime.utcnow().isoformat(),
            "hops": len(self.movements) + 1,
        }
        self.movements.append(event)
        self.graph[src].append(dst)
        return event

    def get_graph(self) -> Dict:
        nodes = list(set(
            [m["src"] for m in self.movements] + [m["dst"] for m in self.movements]
        ))
        edges = [{"from": m["src"], "to": m["dst"], "technique": m["technique"]} for m in self.movements]
        return {"nodes": nodes, "edges": edges, "movements": self.movements}
