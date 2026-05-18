"""
Risk Scoring Engine with Explainable AI (XAI)
Computes Low/Medium/High/Critical risk scores based on multiple factors.
Provides structured top-feature explanations without external SHAP dependencies.
"""

from datetime import datetime
from typing import Dict, Any, List

RISK_WEIGHTS = {
    "attack_confidence": 0.35,
    "severity_level": 0.25,
    "attack_type_impact": 0.20,
    "time_factor": 0.10,
    "historical_factor": 0.10,
}

ATTACK_IMPACT = {
    "normal": 0.0,
    "port_scan": 0.2,
    "brute_force": 0.5,
    "sql_injection": 0.6,
    "xss": 0.4,
    "ddos": 0.65,
    "lateral_movement": 0.85,
    "lateral_move_WMI": 0.88,
    "lateral_move_wmi": 0.88,
    "credential_theft": 0.83,
    "data_exfiltration": 0.9,
    "ransomware": 0.95,
    "command_and_control": 0.9,
    "privilege_escalation": 0.85,
    "unknown_attack": 0.5,
}


class RiskScorer:
    def __init__(self):
        self._global_threat_level = "medium"
        self._event_count = 0

    @staticmethod
    def _clamp(value: float, minimum: float = 0.0, maximum: float = 1.0) -> float:
        return max(minimum, min(maximum, float(value)))

    def _derive_feature_contributions(self, event: Dict[str, Any], detection: Dict[str, Any]) -> List[Dict[str, Any]]:
        packet_size = float(event.get("packet_size", 0) or 0)
        connection_count = float(event.get("connection_count", 0) or 0)
        payload_entropy = float(event.get("payload_entropy", 0) or 0)
        dst_port = int(event.get("dst_port", 0) or 0)
        ssh_score = float(event.get("ssh_lateral_score", detection.get("feature_telemetry", {}).get("ssh_lateral_score", 0)) or 0)
        wmi_score = float(event.get("wmi_lateral_score", detection.get("feature_telemetry", {}).get("wmi_lateral_score", 0)) or 0)
        credential_score = float(event.get("credential_access_score", detection.get("feature_telemetry", {}).get("credential_access_score", 0)) or 0)
        remote_admin_burst = float(event.get("remote_admin_burst", detection.get("feature_telemetry", {}).get("remote_admin_burst", 0)) or 0)

        packet_size_anomaly = self._clamp(abs(packet_size - 600.0) / 900.0)
        login_frequency = self._clamp(connection_count / 250.0)
        geo_location_change = 0.55 if not str(event.get("src_ip", "")).startswith(("10.", "172.", "192.168.")) else 0.18
        unknown_device = 0.75 if dst_port in {22, 135, 3389} else 0.22
        ssh_auth_pressure = self._clamp(max(ssh_score, credential_score))
        wmi_remote_exec = self._clamp(max(wmi_score, remote_admin_burst))
        entropy_spike = self._clamp(payload_entropy)

        try:
            event_time = datetime.fromisoformat(str(event.get("timestamp", "")).replace("Z", "+00:00"))
            time_of_day = 0.7 if event_time.hour < 6 or event_time.hour >= 22 else 0.2
        except ValueError:
            time_of_day = 0.35

        features = [
            {
                "key": "packet_size_anomaly",
                "name": "Packet Size Anomaly",
                "value": round(packet_size_anomaly, 3),
                "contribution": round(packet_size_anomaly * 0.18, 3),
                "rationale": f"Observed packet size {int(packet_size)} deviates from the service baseline.",
            },
            {
                "key": "login_frequency",
                "name": "Login Frequency",
                "value": round(login_frequency, 3),
                "contribution": round(login_frequency * 0.2, 3),
                "rationale": f"{int(connection_count)} connection attempts suggest aggressive access behaviour.",
            },
            {
                "key": "geo_location_change",
                "name": "Geo-Location Change",
                "value": round(geo_location_change, 3),
                "contribution": round(geo_location_change * 0.08, 3),
                "rationale": "Source location differs from the protected internal network baseline.",
            },
            {
                "key": "unknown_device",
                "name": "Unknown Device",
                "value": round(unknown_device, 3),
                "contribution": round(unknown_device * 0.07, 3),
                "rationale": f"Targeting remote administration surface on port {dst_port}.",
            },
            {
                "key": "ssh_auth_pressure",
                "name": "SSH Auth Pressure",
                "value": round(ssh_auth_pressure, 3),
                "contribution": round(ssh_auth_pressure * 0.14, 3),
                "rationale": "SSH telemetry indicates credential abuse or password spraying pressure.",
            },
            {
                "key": "wmi_remote_exec",
                "name": "WMI Remote Execution",
                "value": round(wmi_remote_exec, 3),
                "contribution": round(wmi_remote_exec * 0.14, 3),
                "rationale": "WMI telemetry indicates remote administration or lateral movement activity.",
            },
            {
                "key": "entropy_spike",
                "name": "Entropy Spike",
                "value": round(entropy_spike, 3),
                "contribution": round(entropy_spike * 0.09, 3),
                "rationale": "High payload entropy suggests obfuscation, encrypted transfer, or staging.",
            },
            {
                "key": "time_of_day",
                "name": "Time of Day",
                "value": round(time_of_day, 3),
                "contribution": round(time_of_day * 0.05, 3),
                "rationale": "Activity occurred during an elevated-risk time window.",
            },
        ]
        return sorted(features, key=lambda item: item["contribution"], reverse=True)

    def score(self, event: Dict, detection: Dict) -> Dict[str, Any]:
        """Compute risk score (simplified) for detect() endpoint."""
        return self.score_detailed(event, detection)

    def score_detailed(self, event: Dict, detection: Dict) -> Dict[str, Any]:
        """Full explainable risk scoring."""
        is_attack = detection.get("is_attack", False)
        confidence = detection.get("confidence", 0.5)
        attack_type = detection.get("attack_type", "normal")
        severity = detection.get("severity", "low")

        if not is_attack:
            return {
                "score": 0.05,
                "level": "low",
                "explanation": "Normal traffic pattern",
                "factors": [],
                "explanation_object": {
                    "summary": "Safe-state verification shows normal telemetry and no dominant risk feature.",
                    "top_features": [],
                },
            }

        # Component scores
        severity_map = {"low": 0.2, "medium": 0.5, "high": 0.8, "critical": 1.0}
        sev_score = severity_map.get(severity, 0.2)
        normalized_attack_type = str(attack_type)
        impact_score = ATTACK_IMPACT.get(normalized_attack_type, ATTACK_IMPACT.get(normalized_attack_type.lower(), 0.5))
        feature_contributions = self._derive_feature_contributions(event, detection)
        time_score = next((item["value"] for item in feature_contributions if item["key"] == "time_of_day"), 0.35)
        historical_score = next((item["value"] for item in feature_contributions if item["key"] == "geo_location_change"), 0.2)

        # Weighted composite
        composite = (
            confidence * RISK_WEIGHTS["attack_confidence"] +
            sev_score * RISK_WEIGHTS["severity_level"] +
            impact_score * RISK_WEIGHTS["attack_type_impact"] +
            time_score * RISK_WEIGHTS["time_factor"] +
            historical_score * RISK_WEIGHTS["historical_factor"]
        )

        # Map to level
        if composite < 0.3:
            level = "low"
        elif composite < 0.55:
            level = "medium"
        elif composite < 0.78:
            level = "high"
        else:
            level = "critical"

        self._event_count += 1
        if composite > 0.7:
            self._global_threat_level = "critical"
        elif composite > 0.5:
            self._global_threat_level = "high"

        factors = [
            {"name": "Attack Confidence", "value": round(confidence, 3), "weight": RISK_WEIGHTS["attack_confidence"],
             "contribution": round(confidence * RISK_WEIGHTS["attack_confidence"], 3),
             "explanation": f"ML model confidence: {confidence:.0%}"},
            {"name": "Severity Level", "value": round(sev_score, 3), "weight": RISK_WEIGHTS["severity_level"],
             "contribution": round(sev_score * RISK_WEIGHTS["severity_level"], 3),
             "explanation": f"Attack severity: {severity}"},
            {"name": "Attack Type Impact", "value": round(impact_score, 3), "weight": RISK_WEIGHTS["attack_type_impact"],
             "contribution": round(impact_score * RISK_WEIGHTS["attack_type_impact"], 3),
             "explanation": f"Impact factor for {attack_type}: {impact_score:.0%}"},
            {"name": "Time-of-Day Risk", "value": round(time_score, 3), "weight": RISK_WEIGHTS["time_factor"],
             "contribution": round(time_score * RISK_WEIGHTS["time_factor"], 3),
             "explanation": "Off-hours attacks carry elevated risk"},
            {"name": "Historical Reputation", "value": round(historical_score, 3), "weight": RISK_WEIGHTS["historical_factor"],
             "contribution": round(historical_score * RISK_WEIGHTS["historical_factor"], 3),
             "explanation": "Source IP threat intelligence score"},
        ]

        top_features = feature_contributions[:3]
        explanation_object = {
            "summary": (
                f"{attack_type.replace('_', ' ').title()} risk is driven by "
                + ", ".join(feature["name"].lower() for feature in top_features)
                + "."
            ),
            "top_features": top_features,
        }

        return {
            "score": round(composite, 4),
            "level": level,
            "percentage": round(composite * 100, 1),
            "explanation": f"{attack_type.replace('_', ' ').title()} detected with {confidence:.0%} confidence — risk: {level.upper()}",
            "factors": factors,
            "explanation_object": explanation_object,
            "recommended_action": self._recommend_action(level, attack_type),
        }

    def _recommend_action(self, level: str, attack_type: str) -> str:
        actions = {
            "low": "Monitor and log. No immediate action required.",
            "medium": "Alert security team. Apply rate limiting.",
            "high": "Block source IP. Increase monitoring on target node.",
            "critical": "Emergency response: isolate node, revoke credentials, activate playbook.",
        }
        return actions.get(level, "Investigate further.")

    def get_global_threat_level(self) -> str:
        return self._global_threat_level
