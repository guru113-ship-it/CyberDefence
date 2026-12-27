"""
ML Detection Engine
Implements multiple classifiers for attack/normal traffic classification.
Algorithms: Logistic Regression, Decision Tree, Random Forest, SVM
Uses ensemble voting for final prediction.
"""

import numpy as np
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.svm import SVC
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix
from typing import Dict, Any, List, Optional, Tuple
import logging

logger = logging.getLogger(__name__)

# Attack type mapping
ATTACK_TYPES = {
    0: "normal",
    1: "brute_force",
    2: "port_scan",
    3: "ddos",
    4: "lateral_movement",
    5: "data_exfiltration",
    6: "ransomware",
    7: "sql_injection",
    8: "xss",
    9: "credential_theft",
    10: "lateral_move_WMI",
}

FEATURE_NAMES = [
    "src_port", "dst_port", "packet_size", "duration",
    "payload_entropy", "connection_count",
    "protocol_tcp", "protocol_udp", "protocol_icmp",
    "ssh_lateral_score", "wmi_lateral_score",
    "credential_access_score", "remote_admin_burst",
]

BENIGN_ATTACK_TYPES = {
    "normal",
    "benign",
    "benign_traffic",
    "monitoring",
    "health_check",
    "admin_ssh",
    "scheduled_backup",
    "db_backup",
    "patching",
}

ACTIVE_SCAN_ATTACK_TYPES = {
    "port_scan",
    "nmap_scan",
    "nmap",
    "recon",
    "reconnaissance",
    "service_scan",
    "syn_scan",
}


class MLDetector:
    """
    Ensemble ML classifier for network intrusion detection.
    Trains 4 models and uses majority voting for predictions.
    """

    def __init__(self):
        self.is_trained = False
        self.scaler = StandardScaler()
        self.performance_metrics = {}

        # Individual classifiers
        self.lr = LogisticRegression(max_iter=1000, random_state=42, C=1.0)
        self.dt = DecisionTreeClassifier(max_depth=10, random_state=42)
        self.rf = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42, n_jobs=1)
        self.svm = SVC(kernel="rbf", probability=True, random_state=42, C=1.0, gamma="scale")

        # Ensemble voting classifier
        self.ensemble = VotingClassifier(
            estimators=[
                ("lr", self.lr),
                ("dt", self.dt),
                ("rf", self.rf),
                ("svm", self.svm),
            ],
            voting="soft",
            weights=[1, 1, 2, 1]  # Weight RF higher
        )


    @staticmethod
    def _safe_float(value: Any, default: float = 0.0) -> float:
        try:
            return float(value)
        except (TypeError, ValueError):
            return float(default)

    @staticmethod
    def _safe_int(value: Any, default: int = 0) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return int(default)

    @staticmethod
    def _protocol_flags(protocol: Any) -> Tuple[int, int, int]:
        normalized = str(protocol or "TCP").upper()
        return int(normalized == "TCP"), int(normalized == "UDP"), int(normalized == "ICMP")

    def build_feature_payload(self, event: Dict[str, Any]) -> Dict[str, float]:
        dst_port = self._safe_int(event.get("dst_port"), 0)
        src_port = self._safe_int(event.get("src_port"), 0)
        packet_size = self._safe_int(event.get("packet_size"), 0)
        duration = max(0.01, self._safe_float(event.get("duration"), 0.1))
        payload_entropy = max(0.0, self._safe_float(event.get("payload_entropy"), 0.0))
        connection_count = max(1, self._safe_int(event.get("connection_count"), 1))
        protocol_tcp, protocol_udp, protocol_icmp = self._protocol_flags(event.get("protocol"))
        src_ip = str(event.get("src_ip") or event.get("source_ip") or "")
        dst_ip = str(event.get("dst_ip") or event.get("target_ip") or "")

        burst_ratio = connection_count / max(duration, 0.1)
        internal_src = src_ip.startswith(("10.", "172.", "192.168."))
        internal_dst = dst_ip.startswith(("10.", "172.", "192.168."))

        ssh_lateral_score = self._safe_float(
            event.get("ssh_lateral_score"),
            0.0,
        )
        if ssh_lateral_score == 0.0 and dst_port == 22:
            ssh_lateral_score = min(1.0, (connection_count / 80.0) + (burst_ratio / 250.0))

        wmi_lateral_score = self._safe_float(
            event.get("wmi_lateral_score"),
            0.0,
        )
        if wmi_lateral_score == 0.0 and dst_port in {135, 445, 5985}:
            wmi_lateral_score = min(1.0, (0.35 if internal_src and internal_dst else 0.15) + (burst_ratio / 320.0))

        credential_access_score = self._safe_float(
            event.get("credential_access_score"),
            0.0,
        )
        if credential_access_score == 0.0 and dst_port in {21, 22, 23, 3389}:
            credential_access_score = min(1.0, (connection_count / 70.0) + (payload_entropy / 2.0))

        remote_admin_burst = self._safe_float(
            event.get("remote_admin_burst"),
            0.0,
        )
        if remote_admin_burst == 0.0 and dst_port in {22, 135, 445, 3389, 5985}:
            remote_admin_burst = min(1.0, burst_ratio / 260.0)

        return {
            "src_port": src_port,
            "dst_port": dst_port,
            "packet_size": packet_size,
            "duration": duration,
            "payload_entropy": payload_entropy,
            "connection_count": connection_count,
            "protocol_tcp": protocol_tcp,
            "protocol_udp": protocol_udp,
            "protocol_icmp": protocol_icmp,
            "ssh_lateral_score": round(ssh_lateral_score, 4),
            "wmi_lateral_score": round(wmi_lateral_score, 4),
            "credential_access_score": round(credential_access_score, 4),
            "remote_admin_burst": round(remote_admin_burst, 4),
        }

    def _vector_from_feature_payload(self, features: Dict[str, Any]) -> List[float]:
        feature_payload = features if all(k in features for k in FEATURE_NAMES) else self.build_feature_payload(features)
        return [self._safe_float(feature_payload.get(name), 0.0) for name in FEATURE_NAMES]

    def _runtime_label(self, event: Dict[str, Any]) -> int:
        explicit_attack = event.get("is_attack")
        explicit_threat = event.get("is_threat")
        if explicit_attack is not None:
            return int(bool(explicit_attack))
        if explicit_threat is not None:
            return int(bool(explicit_threat))
        attack_type = str(event.get("attack_type") or "").strip().lower()
        stage = str(event.get("stage") or event.get("stage_name") or "").strip().lower()
        severity = str(event.get("severity") or "low").strip().lower()
        if attack_type in ACTIVE_SCAN_ATTACK_TYPES or stage in ACTIVE_SCAN_ATTACK_TYPES:
            return 1
        return int(bool(attack_type) and attack_type not in BENIGN_ATTACK_TYPES and severity in {"medium", "high", "critical"})

    def _active_scan_signal(self, features: Dict[str, Any], feature_payload: Dict[str, float]) -> bool:
        attack_type = str(features.get("attack_type") or "").strip().lower()
        stage = str(features.get("stage") or features.get("stage_name") or "").strip().lower()
        if attack_type in ACTIVE_SCAN_ATTACK_TYPES or stage in ACTIVE_SCAN_ATTACK_TYPES:
            return True

        dst_port = self._safe_int(feature_payload.get("dst_port"), 0)
        packet_size = self._safe_int(feature_payload.get("packet_size"), 0)
        duration = max(0.01, self._safe_float(feature_payload.get("duration"), 0.1))
        connection_count = max(1, self._safe_int(feature_payload.get("connection_count"), 1))
        burst_ratio = connection_count / max(duration, 0.1)
        return (
            connection_count >= 30
            and packet_size <= 128
            and dst_port > 0
            and (dst_port < 1024 or burst_ratio >= 20)
        )

    def _prepare_runtime_training_data(self, runtime_events: Optional[List[Dict[str, Any]]]) -> Tuple[np.ndarray, np.ndarray]:
        if not runtime_events:
            return np.empty((0, len(FEATURE_NAMES)), dtype=np.float32), np.empty((0,), dtype=np.int64)

        rows: List[List[float]] = []
        labels: List[int] = []
        for event in runtime_events:
            if not isinstance(event, dict):
                continue
            rows.append(self._vector_from_feature_payload(event))
            labels.append(self._runtime_label(event))

        if not rows:
            return np.empty((0, len(FEATURE_NAMES)), dtype=np.float32), np.empty((0,), dtype=np.int64)

        return np.array(rows, dtype=np.float32), np.array(labels, dtype=np.int64)

    def _generate_training_data(self, n_samples: int = 5000):
        """
        Generate synthetic labeled network traffic data.
        Returns (X, y_binary, y_multiclass)
        """
        np.random.seed(42)
        X, y_binary, y_multi = [], [], []

        n_normal = int(n_samples * 0.55)
        n_attack = n_samples - n_normal

        # ── Normal traffic ───────────────────────────────────
        for _ in range(n_normal):
            X.append([
                np.random.randint(1024, 65535),                     # src_port
                np.random.choice([80, 443, 8080, 22, 53, 3306]),    # dst_port
                np.random.randint(64, 1500),                        # packet_size
                np.random.uniform(0.01, 30.0),                      # duration
                np.random.uniform(0.1, 0.6),                        # entropy (low = normal)
                np.random.randint(1, 20),                           # connection_count
                1, 0, 0,                                             # TCP
                0.02, 0.02, 0.02, 0.02
            ])
            y_binary.append(0)
            y_multi.append(0)

        # ── Attack traffic ───────────────────────────────────
        attack_types = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
        for _ in range(n_attack):
            attack_type = np.random.choice(attack_types)

            if attack_type == 1:  # Brute force
                X.append([
                    np.random.randint(1024, 65535), np.random.choice([22, 23, 3389, 21]),
                    np.random.randint(40, 200), np.random.uniform(0.001, 0.5),
                    np.random.uniform(0.7, 0.95), np.random.randint(50, 500),
                    1, 0, 0,
                    0.85 if np.random.rand() > 0.2 else 0.2,
                    0.05,
                    0.9,
                    0.15,
                ])
            elif attack_type == 2:  # Port scan
                X.append([
                    np.random.randint(1024, 65535), np.random.randint(1, 1024),
                    np.random.randint(40, 80), np.random.uniform(0.0001, 0.01),
                    np.random.uniform(0.5, 0.8), np.random.randint(100, 2000),
                    1, 0, 0,
                    0.05,
                    0.05,
                    0.05,
                    0.1,
                ])
            elif attack_type == 3:  # DDoS
                X.append([
                    np.random.randint(1024, 65535), np.random.choice([80, 443, 53]),
                    np.random.randint(60, 300), np.random.uniform(0.001, 0.1),
                    np.random.uniform(0.6, 0.9), np.random.randint(500, 10000),
                    np.random.choice([1, 0]), np.random.choice([0, 1]), 0,
                    0.02,
                    0.02,
                    0.05,
                    0.12,
                ])
            elif attack_type == 4:  # Lateral movement
                X.append([
                    np.random.randint(1024, 65535), np.random.choice([445, 135, 139, 3389]),
                    np.random.randint(500, 2000), np.random.uniform(1.0, 60.0),
                    np.random.uniform(0.65, 0.85), np.random.randint(5, 50),
                    1, 0, 0,
                    0.25,
                    0.65,
                    0.4,
                    0.82,
                ])
            elif attack_type == 5:  # Data exfiltration
                X.append([
                    np.random.randint(1024, 65535), np.random.choice([443, 80, 8443]),
                    np.random.randint(1200, 1500), np.random.uniform(10.0, 120.0),
                    np.random.uniform(0.8, 0.99), np.random.randint(1, 10),
                    1, 0, 0,
                    0.05,
                    0.08,
                    0.1,
                    0.2,
                ])
            elif attack_type == 6:  # Ransomware
                X.append([
                    np.random.randint(1024, 65535), np.random.randint(1, 65535),
                    np.random.randint(800, 1500), np.random.uniform(0.1, 5.0),
                    np.random.uniform(0.9, 0.99), np.random.randint(10, 100),
                    1, 0, 0,
                    0.1,
                    0.15,
                    0.12,
                    0.35,
                ])
            elif attack_type == 7:  # SQL injection
                X.append([
                    np.random.randint(1024, 65535), np.random.choice([3306, 5432, 1433]),
                    np.random.randint(200, 800), np.random.uniform(0.01, 2.0),
                    np.random.uniform(0.7, 0.95), np.random.randint(1, 30),
                    1, 0, 0,
                    0.02,
                    0.05,
                    0.1,
                    0.08,
                ])
            elif attack_type == 8:  # XSS
                X.append([
                    np.random.randint(1024, 65535), np.random.choice([80, 443]),
                    np.random.randint(100, 600), np.random.uniform(0.01, 1.0),
                    np.random.uniform(0.6, 0.85), np.random.randint(1, 20),
                    1, 0, 0,
                    0.02,
                    0.02,
                    0.08,
                    0.05,
                ])
            elif attack_type == 9:  # Credential theft via SSH
                X.append([
                    np.random.randint(1024, 65535), 22,
                    np.random.randint(90, 260), np.random.uniform(0.005, 0.9),
                    np.random.uniform(0.72, 0.93), np.random.randint(40, 220),
                    1, 0, 0,
                    np.random.uniform(0.75, 1.0),
                    np.random.uniform(0.0, 0.1),
                    np.random.uniform(0.75, 1.0),
                    np.random.uniform(0.2, 0.45),
                ])
            else:  # Lateral movement over WMI
                X.append([
                    np.random.randint(1024, 65535), 135,
                    np.random.randint(350, 1100), np.random.uniform(0.4, 15.0),
                    np.random.uniform(0.68, 0.9), np.random.randint(8, 90),
                    1, 0, 0,
                    np.random.uniform(0.05, 0.2),
                    np.random.uniform(0.75, 1.0),
                    np.random.uniform(0.25, 0.5),
                    np.random.uniform(0.75, 1.0),
                ])

            y_binary.append(1)
            y_multi.append(attack_type)

        return (
            np.array(X, dtype=np.float32),
            np.array(y_binary),
            np.array(y_multi)
        )

    def fit_live(self, observations, labels):
        """Fit a separate instance of the same voting ensemble for socket telemetry."""
        from sklearn.pipeline import Pipeline
        from sklearn.base import clone
        if set(np.unique(labels)) != {0, 1} or not np.isfinite(observations).all():
            raise ValueError("Finite live features and both labels required")
        model = Pipeline([("scale", clone(self.scaler)), ("vote", clone(self.ensemble))])
        return model.fit(observations, labels)

    def train(self, runtime_events: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """Train all ML models on synthetic data."""
        logger.info("Training ML detection models...")
        X, y_binary, y_multi = self._generate_training_data(6000)
        # Runtime predictions are not independent ground truth.
        runtime_samples = 0
        X_train, X_test, y_train, y_test = train_test_split(
            X, y_binary, test_size=0.2, random_state=42, stratify=y_binary
        )
        self.medians = dict(zip(FEATURE_NAMES, np.median(X_train, axis=0).tolist()))
        X_train = self.scaler.fit_transform(X_train)
        X_test = self.scaler.transform(X_test)

        # Train ensemble
        self.ensemble.fit(X_train, y_train)
        y_pred = self.ensemble.predict(X_test)

        acc = accuracy_score(y_test, y_pred)
        report = classification_report(y_test, y_pred, output_dict=True)

        # Individual model metrics
        individual_metrics = {}
        for name, clf in [("lr", self.lr), ("dt", self.dt), ("rf", self.rf), ("svm", self.svm)]:
            clf.fit(X_train, y_train)
            individual_metrics[name] = round(accuracy_score(y_test, clf.predict(X_test)), 4)

        self.performance_metrics = {
            "ensemble_accuracy": round(acc, 4),
            "dataset": "synthetic generator, seed 42, stratified 80/20",
            "confusion_matrix": confusion_matrix(y_test, y_pred, labels=[0, 1]).tolist(),
            "false_positives": int(((y_test == 0) & (y_pred == 1)).sum()),
            "precision": round(report["1"]["precision"], 4),
            "recall": round(report["1"]["recall"], 4),
            "f1_score": round(report["1"]["f1-score"], 4),
            "individual_models": individual_metrics,
            "training_samples": int(len(X_train)),
            "test_samples": len(X_test),
            "runtime_samples": runtime_samples,
            "synthetic_samples": int(len(X) - runtime_samples),
        }

        self.is_trained = True
        logger.info(f"✅ ML models trained. Accuracy: {acc:.4f}")

        return {"status": "trained", "metrics": self.performance_metrics}

    def detect(self, features: Dict[str, float]) -> Dict[str, Any]:
        """
        Run inference on a single network event.
        Returns classification, confidence, attack type, and feature importance.
        """
        if not self.is_trained:
            self.train()

        # Build feature vector in correct order
        feature_payload = self.build_feature_payload(features)
        X = np.array([self._vector_from_feature_payload(feature_payload)], dtype=np.float32)

        X_scaled = self.scaler.transform(X)
        prediction = self.ensemble.predict(X_scaled)[0]
        probabilities = self.ensemble.predict_proba(X_scaled)[0]
        confidence = float(max(probabilities))
        attack_class_index = list(self.ensemble.classes_).index(1) if 1 in set(self.ensemble.classes_) else -1
        attack_probability = float(probabilities[attack_class_index]) if attack_class_index >= 0 else float(prediction)
        scan_signal = self._active_scan_signal(features, feature_payload)

        # Determine attack type based on features (heuristic)
        if scan_signal:
            prediction = 1
            attack_probability = max(attack_probability, 0.94)
            confidence = max(confidence, attack_probability)
            attack_type = "port_scan"
        else:
            attack_type = self._classify_attack_type(features) if prediction == 1 else "normal"

        # Simple feature importance (contribution analysis)
        importance = self._compute_feature_importance(features)

        return {
            "is_attack": bool(prediction),
            "confidence": round(confidence, 4),
            "attack_probability": round(attack_probability, 4),
            "attack_type": attack_type,
            "severity": self._compute_severity(confidence, attack_type),
            "feature_importance": importance,
            "model": "ensemble_voting",
            "feature_telemetry": {
                "ssh_lateral_score": round(float(feature_payload.get("ssh_lateral_score", 0.0)), 4),
                "wmi_lateral_score": round(float(feature_payload.get("wmi_lateral_score", 0.0)), 4),
                "credential_access_score": round(float(feature_payload.get("credential_access_score", 0.0)), 4),
                "remote_admin_burst": round(float(feature_payload.get("remote_admin_burst", 0.0)), 4),
            },
        }

    def _classify_attack_type(self, features: Dict[str, float]) -> str:
        """Heuristic attack type classification based on feature signatures."""
        dst_port = features.get("dst_port", 0)
        connection_count = features.get("connection_count", 1)
        entropy = features.get("payload_entropy", 0)
        packet_size = features.get("packet_size", 0)
        duration = features.get("duration", 1.0)
        ssh_lateral_score = features.get("ssh_lateral_score", 0.0)
        wmi_lateral_score = features.get("wmi_lateral_score", 0.0)
        credential_access_score = features.get("credential_access_score", 0.0)
        remote_admin_burst = features.get("remote_admin_burst", 0.0)
        explicit_attack_type = str(features.get("attack_type") or "").strip().lower()
        explicit_stage = str(features.get("stage") or features.get("stage_name") or "").strip().lower()
        burst_ratio = connection_count / max(float(duration or 0.1), 0.1)

        if explicit_attack_type in ACTIVE_SCAN_ATTACK_TYPES or explicit_stage in ACTIVE_SCAN_ATTACK_TYPES:
            return "port_scan"
        if connection_count >= 30 and packet_size <= 128 and dst_port > 0 and (dst_port < 1024 or burst_ratio >= 20):
            return "port_scan"
        if dst_port == 22 and credential_access_score > 0.7 and connection_count > 35:
            return "credential_theft"
        if dst_port == 135 and wmi_lateral_score > 0.65 and remote_admin_burst > 0.7:
            return "lateral_move_WMI"

        if connection_count > 100 and duration < 0.1:
            return "brute_force"
        if connection_count > 500 and packet_size < 100:
            return "ddos"
        if dst_port < 1024 and connection_count > 50 and packet_size < 80:
            return "port_scan"
        if dst_port in [445, 135, 139, 3389] and (entropy > 0.6 or ssh_lateral_score > 0.5 or wmi_lateral_score > 0.5):
            return "lateral_movement"
        if entropy > 0.88 and packet_size > 1100:
            return "data_exfiltration"
        if entropy > 0.9:
            return "ransomware"
        if dst_port in [3306, 5432, 1433]:
            return "sql_injection"
        if dst_port in [80, 443] and entropy > 0.65:
            return "xss"
        return "unknown_attack"

    def _compute_severity(self, confidence: float, attack_type: str) -> str:
        """Map attack type + confidence to severity level."""
        HIGH_SEVERITY = ["ransomware", "data_exfiltration", "lateral_movement", "credential_theft", "lateral_move_WMI"]
        MED_SEVERITY = ["brute_force", "ddos", "sql_injection", "port_scan", "nmap_scan"]

        if attack_type in HIGH_SEVERITY or confidence > 0.9:
            return "critical"
        elif attack_type in MED_SEVERITY or confidence > 0.75:
            return "high"
        elif confidence > 0.6:
            return "medium"
        return "low"

    def _compute_feature_importance(self, features: Dict[str, float]) -> List[Dict]:
        """Compute simple feature importance for explainability (SHAP-like)."""
        contributions = []
        thresholds = {
            "payload_entropy": (0.7, "High entropy suggests encryption/obfuscation"),
            "connection_count": (50, "Unusually high connection count"),
            "packet_size": (1200, "Large packet size suggests data transfer"),
            "duration": (0.01, "Very short duration suggests scanning"),
        }

        for feat, (threshold, explanation) in thresholds.items():
            val = features.get(feat, 0)
            flag = val > threshold
            contributions.append({
                "feature": feat,
                "value": round(float(val), 4),
                "threshold": threshold,
                "suspicious": flag,
                "explanation": explanation if flag else f"{feat} within normal range"
            })

        return sorted(contributions, key=lambda x: x["suspicious"], reverse=True)

    def get_performance_metrics(self) -> Dict[str, Any]:
        """Return cached performance metrics."""
        if not self.performance_metrics:
            return {"status": "not_trained", "message": "Models not yet trained"}
        return self.performance_metrics
