"""Honeypot Module — Captures attacker behavior in fake vulnerable systems."""

import uuid
import random
from datetime import datetime
from typing import Dict, Any, List

HONEYPOT_SERVICES = ["ssh", "ftp", "telnet", "http", "smb", "rdp", "mysql"]
FAKE_VULNERABILITIES = [
    "CVE-2021-44228 (Log4Shell)",
    "CVE-2022-30190 (Follina)",
    "CVE-2021-34527 (PrintNightmare)",
    "CVE-2020-1472 (Zerologon)",
    "CVE-2019-19781 (Citrix RCE)",
]

class HoneypotModule:
    def __init__(self):
        self.captures: List[Dict] = []
        self._seed_captures()

    def _seed_captures(self):
        """Pre-populate with realistic honeypot interactions."""
        ips = ["185.220.101.45", "194.165.16.88", "45.142.212.15", "91.108.4.200"]
        for i in range(10):
            self.captures.append({
                "capture_id": str(uuid.uuid4())[:12],
                "attacker_ip": random.choice(ips),
                "service": random.choice(HONEYPOT_SERVICES),
                "vulnerability_targeted": random.choice(FAKE_VULNERABILITIES),
                "payload": f"exploit_payload_{random.randint(1000,9999)}",
                "commands_executed": random.randint(1, 20),
                "files_accessed": random.randint(0, 5),
                "session_duration": random.randint(5, 300),
                "country": random.choice(["Russia", "China", "North Korea", "Iran"]),
                "lat": random.uniform(-60, 70),
                "lon": random.uniform(-150, 150),
                "timestamp": datetime.utcnow().isoformat(),
                "threat_level": random.choice(["high", "critical"]),
            })

    def process_interaction(self, interaction: Dict) -> Dict:
        capture = {
            "capture_id": str(uuid.uuid4())[:12],
            "attacker_ip": interaction.get("attacker_ip"),
            "service": interaction.get("target_service"),
            "vulnerability_targeted": random.choice(FAKE_VULNERABILITIES),
            "payload": interaction.get("payload", ""),
            "commands_executed": random.randint(1, 15),
            "files_accessed": random.randint(0, 3),
            "session_duration": random.randint(10, 120),
            "country": random.choice(["Russia", "China", "Iran", "Romania", "Brazil"]),
            "lat": random.uniform(-60, 70),
            "lon": random.uniform(-150, 150),
            "timestamp": interaction.get("timestamp", datetime.utcnow().isoformat()),
            "threat_level": "critical",
            "analysis": "Attacker engaged honeypot — credentials, exploit attempts logged"
        }
        self.captures.append(capture)
        return capture

    def get_recent_captures(self, limit: int = 50) -> List[Dict]:
        return self.captures[-limit:]

    def get_stats(self) -> Dict:
        return {
            "total_captures": len(self.captures),
            "unique_ips": len(set(c["attacker_ip"] for c in self.captures)),
            "top_services": {s: sum(1 for c in self.captures if c["service"] == s) for s in HONEYPOT_SERVICES},
            "countries": list(set(c["country"] for c in self.captures)),
        }
