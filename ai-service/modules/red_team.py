"""
Red Team Simulation Module (Adversarial AI)
Simulates realistic attack scenarios to test the blue team defenses.
Generates: brute force, port scanning, lateral movement, DDoS, APT campaigns.
"""

import random
import uuid
from datetime import datetime, timedelta
from typing import Dict, Any, List
import ipaddress
import logging

logger = logging.getLogger(__name__)

# ─── Known attack techniques (MITRE ATT&CK inspired) ──────────────────────────
ATTACK_TECHNIQUES = {
    "brute_force": {
        "mitre_id": "T1110",
        "description": "Password spraying / credential stuffing",
        "target_ports": [22, 23, 3389, 21, 25, 110],
        "indicators": ["high_connection_rate", "repeated_auth_failures", "same_username_variants"],
        "severity": "high",
        "duration_range": (30, 300),
    },
    "port_scan": {
        "mitre_id": "T1046",
        "description": "Network service discovery via sequential port scanning",
        "target_ports": list(range(1, 1024)),
        "indicators": ["sequential_ports", "low_packet_size", "high_connection_count"],
        "severity": "medium",
        "duration_range": (1, 60),
    },
    "lateral_movement": {
        "mitre_id": "T1021",
        "description": "Attacker moves laterally through the network using stolen credentials",
        "target_ports": [445, 135, 139, 3389, 5985],
        "indicators": ["smb_activity", "unusual_admin_logins", "pass_the_hash"],
        "severity": "critical",
        "duration_range": (120, 3600),
    },
    "credential_theft": {
        "mitre_id": "T1110.001",
        "description": "SSH credential theft and password spraying activity",
        "target_ports": [22],
        "indicators": ["repeated_ssh_logins", "credential_dumping", "same_user_variants"],
        "severity": "critical",
        "duration_range": (60, 900),
    },
    "lateral_move_WMI": {
        "mitre_id": "T1047",
        "description": "WMI-based remote execution for lateral movement",
        "target_ports": [135, 5985],
        "indicators": ["wmiprvse_spawn", "remote_exec", "host_to_host_admin_calls"],
        "severity": "critical",
        "duration_range": (120, 1800),
    },
    "ddos": {
        "mitre_id": "T1498",
        "description": "Distributed Denial of Service — volumetric flood attack",
        "target_ports": [80, 443, 53],
        "indicators": ["traffic_spike", "multiple_sources", "high_pps"],
        "severity": "high",
        "duration_range": (60, 1800),
    },
    "data_exfiltration": {
        "mitre_id": "T1041",
        "description": "Exfiltrating sensitive data over encrypted channel",
        "target_ports": [443, 80, 8443, 4444],
        "indicators": ["large_outbound_transfer", "high_entropy", "off_hours"],
        "severity": "critical",
        "duration_range": (300, 7200),
    },
    "command_and_control": {
        "mitre_id": "T1071",
        "description": "Beacon communication with C2 server",
        "target_ports": [443, 80, 8080, 4444, 6666],
        "indicators": ["periodic_beaconing", "domain_generation", "encrypted_traffic"],
        "severity": "critical",
        "duration_range": (600, 86400),
    },
    "privilege_escalation": {
        "mitre_id": "T1068",
        "description": "Exploiting vulnerability to gain elevated privileges",
        "target_ports": [135, 445, 139],
        "indicators": ["process_injection", "token_manipulation", "sudo_abuse"],
        "severity": "critical",
        "duration_range": (10, 120),
    },
    "ransomware": {
        "mitre_id": "T1486",
        "description": "Encrypting files for ransom",
        "target_ports": [445, 139, 3389],
        "indicators": ["mass_file_encryption", "shadow_copy_deletion", "high_disk_io"],
        "severity": "critical",
        "duration_range": (300, 3600),
    },
}

# Sample attacker IPs from malicious subnets
MALICIOUS_IP_RANGES = [
    "185.220.101.0/24",   # Known Tor exit nodes
    "194.165.16.0/24",    # Known attack infrastructure
    "45.142.212.0/24",    # Bulletproof hosting
    "91.108.4.0/24",      # Spam networks
    "103.56.16.0/24",     # Botnet IPs
]

INTERNAL_NODES = [
    "192.168.1.10", "192.168.1.20", "192.168.1.30", "192.168.1.40",
    "192.168.1.100", "192.168.2.10", "192.168.2.50", "10.0.0.5",
    "10.0.0.10", "10.0.0.25", "10.0.1.5", "172.16.0.5"
]


class RedTeamSimulator:
    """
    Generates realistic adversarial attack simulations.
    Can run single attacks or multi-stage APT campaigns.
    """

    def __init__(self):
        self.attack_history = []
        self.active_campaign = None

    def _random_attacker_ip(self) -> str:
        """Generate a realistic malicious source IP."""
        cidr = random.choice(MALICIOUS_IP_RANGES)
        network = ipaddress.ip_network(cidr, strict=False)
        all_hosts = list(network.hosts())
        return str(random.choice(all_hosts))

    def _random_victim_ip(self) -> str:
        """Select a random internal target node."""
        return random.choice(INTERNAL_NODES)

    def _geo_lookup(self, ip: str) -> Dict[str, str]:
        """Mock geolocation for attacker IP."""
        geo_db = [
            {"country": "Russia", "city": "Moscow", "lat": 55.7558, "lon": 37.6173},
            {"country": "China", "city": "Beijing", "lat": 39.9042, "lon": 116.4074},
            {"country": "North Korea", "city": "Pyongyang", "lat": 39.0194, "lon": 125.7381},
            {"country": "Iran", "city": "Tehran", "lat": 35.6892, "lon": 51.3890},
            {"country": "Romania", "city": "Bucharest", "lat": 44.4268, "lon": 26.1025},
            {"country": "Netherlands", "city": "Amsterdam", "lat": 52.3676, "lon": 4.9041},
            {"country": "Brazil", "city": "São Paulo", "lat": -23.5505, "lon": -46.6333},
            {"country": "Ukraine", "city": "Kyiv", "lat": 50.4501, "lon": 30.5234},
        ]
        return random.choice(geo_db)

    def generate_attack(self) -> Dict[str, Any]:
        """Generate a single simulated attack event."""
        attack_type = random.choice(list(ATTACK_TECHNIQUES.keys()))
        technique = ATTACK_TECHNIQUES[attack_type]

        src_ip = self._random_attacker_ip()
        dst_ip = self._random_victim_ip()
        target_port = random.choice(technique["target_ports"])
        geo = self._geo_lookup(src_ip)

        attack = {
            "attack_id": str(uuid.uuid4())[:12],
            "timestamp": datetime.utcnow().isoformat(),
            "attack_type": attack_type,
            "mitre_id": technique["mitre_id"],
            "description": technique["description"],
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "target_port": target_port,
            "severity": technique["severity"],
            "indicators": random.sample(technique["indicators"], min(2, len(technique["indicators"]))),
            "duration_seconds": random.randint(*technique["duration_range"]),
            "packet_count": random.randint(100, 50000),
            "bytes_transferred": random.randint(1000, 50_000_000),
            "geo": {
                "country": geo["country"],
                "city": geo["city"],
                "lat": geo["lat"],
                "lon": geo["lon"],
            },
            "status": "active"
        }

        self.attack_history.append(attack)
        return attack

    def run_campaign(self) -> Dict[str, Any]:
        """
        Simulate a multi-stage APT (Advanced Persistent Threat) campaign.
        Stages follow the cyber kill chain.
        """
        campaign_id = str(uuid.uuid4())[:8]
        attacker_ip = self._random_attacker_ip()
        initial_target = self._random_victim_ip()
        geo = self._geo_lookup(attacker_ip)

        # APT Kill Chain stages
        stages = [
            {
                "stage": 1,
                "name": "Reconnaissance",
                "attack_type": "port_scan",
                "technique": "T1046",
                "src_ip": attacker_ip,
                "dst_ip": initial_target,
                "description": "Initial network reconnaissance — mapping open services",
                "timestamp": datetime.utcnow().isoformat(),
                "severity": "low",
            },
            {
                "stage": 2,
                "name": "Initial Access",
                "attack_type": "brute_force",
                "technique": "T1110",
                "src_ip": attacker_ip,
                "dst_ip": initial_target,
                "description": "Credential brute force on exposed SSH service",
                "timestamp": (datetime.utcnow() + timedelta(minutes=2)).isoformat(),
                "severity": "high",
            },
            {
                "stage": 3,
                "name": "Execution",
                "attack_type": "privilege_escalation",
                "technique": "T1068",
                "src_ip": initial_target,
                "dst_ip": initial_target,
                "description": "Local privilege escalation via kernel exploit",
                "timestamp": (datetime.utcnow() + timedelta(minutes=5)).isoformat(),
                "severity": "critical",
            },
            {
                "stage": 4,
                "name": "Lateral Movement",
                "attack_type": "lateral_movement",
                "technique": "T1021",
                "src_ip": initial_target,
                "dst_ip": random.choice([n for n in INTERNAL_NODES if n != initial_target]),
                "description": "Pass-the-hash lateral movement to adjacent node",
                "timestamp": (datetime.utcnow() + timedelta(minutes=10)).isoformat(),
                "severity": "critical",
            },
            {
                "stage": 5,
                "name": "Command & Control",
                "attack_type": "command_and_control",
                "technique": "T1071",
                "src_ip": initial_target,
                "dst_ip": attacker_ip,
                "description": "Establishing encrypted C2 beacon",
                "timestamp": (datetime.utcnow() + timedelta(minutes=15)).isoformat(),
                "severity": "critical",
            },
            {
                "stage": 6,
                "name": "Exfiltration",
                "attack_type": "data_exfiltration",
                "technique": "T1041",
                "src_ip": initial_target,
                "dst_ip": attacker_ip,
                "description": "Exfiltrating sensitive data via HTTPS tunnel",
                "timestamp": (datetime.utcnow() + timedelta(minutes=30)).isoformat(),
                "severity": "critical",
            },
        ]

        campaign = {
            "campaign_id": campaign_id,
            "campaign_type": "APT",
            "attacker_ip": attacker_ip,
            "initial_target": initial_target,
            "geo": geo,
            "start_time": datetime.utcnow().isoformat(),
            "total_stages": len(stages),
            "stages": stages,
            "status": "ongoing",
            "threat_actor": random.choice(["APT28", "Lazarus Group", "Carbanak", "FIN7", "Cozy Bear"]),
            "motivation": random.choice(["Espionage", "Financial", "Sabotage", "Ransomware"]),
        }

        self.active_campaign = campaign
        return campaign

    def get_scenarios(self) -> List[Dict]:
        """Return all available attack scenario definitions."""
        return [
            {
                "type": k,
                "mitre_id": v["mitre_id"],
                "description": v["description"],
                "severity": v["severity"],
                "indicators": v["indicators"],
            }
            for k, v in ATTACK_TECHNIQUES.items()
        ]
