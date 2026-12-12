"""Core FastAPI runtime and topology intelligence service for Axiom Defense."""

from __future__ import annotations

import ipaddress
import json
import logging
import threading
import uuid
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from pymongo import MongoClient
from pymongo.collection import Collection
from pymongo.errors import PyMongoError

from containment import ContainmentManager
from modules.ml_detector import MLDetector
from modules.overview_metrics import (
    build_overview_summary,
    build_topology_health,
    resolve_window,
    serialise_session,
)

from modules.risk_scorer import RiskScorer
from rl_agent import TopologyAwareRLAgent


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("axiom.ai_service")

BASE_DIR = Path(__file__).resolve().parent
TOPOLOGY_STORE_PATH = BASE_DIR / "runtime_topology.json"
EVENT_BUFFER_SIZE = 600
DEFAULT_PROTOCOL = "TCP"
MONGO_URIS = [
    "mongodb://mongodb:27017/cyberdefense",
    "mongodb://localhost:27017/cyberdefense",
    "mongodb://127.0.0.1:27017/cyberdefense",
]

EMPTY_TOPOLOGY = {
    "name": "ALMCE Live Digital Twin",
    "description": "Live topology is created only from intercepted VM telemetry or operator-uploaded topology.",
    "metadata": {"mode": "live-defense"},
    "uploaded_at": None,
    "nodes": [],
    "edges": [],
    "links": [],
}

SEVERITY_TO_CONFIDENCE = {
    "low": 0.72,
    "medium": 0.84,
    "high": 0.92,
    "critical": 0.98,
}

SEVERITY_TO_IMPACT = {
    "low": 0.08,
    "medium": 0.18,
    "high": 0.32,
    "critical": 0.48,
}
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
ACTIVE_THREAT_WINDOW_SECONDS = 90
OVERVIEW_RECORD_LIMIT = 5000
OVERVIEW_EVENT_LIMIT = 120

ATTACK_STAGE_MAP = {
    "port_scan": "reconnaissance",
    "nmap_scan": "reconnaissance",
    "brute_force": "exploit",
    "credential_theft": "credential_access",
    "lateral_movement": "pivot",
    "lateral_move_wmi": "pivot",
    "pivot": "pivot",
    "exploit": "exploit",
    "data_exfiltration": "exfiltration",
}

MITRE_RISK_WEIGHTS = {
    "reconnaissance": 1.4,
    "recon": 1.4,
    "port_scan": 1.7,
    "nmap_scan": 1.9,
    "exploit": 1.4,
    "brute_force": 1.5,
    "credential_access": 1.7,
    "credential_theft": 1.8,
    "pivot": 2.2,
    "lateral_movement": 2.4,
    "lateral_move_wmi": 2.4,
    "exfiltration": 2.8,
    "data_exfiltration": 2.9,
}

ZONE_RISK_WEIGHTS = {
    "internet": 2.8,
    "external": 2.8,
    "discovered": 5.0,
    "dmz": 4.8,
    "deception": 4.3,
    "access": 5.2,
    "internal": 6.6,
    "enterprise": 6.6,
    "ops": 7.4,
    "secure": 8.8,
    "vault": 9.2,
}


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def deep_copy_json(data: Any) -> Any:
    return json.loads(json.dumps(data))


def safe_float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def safe_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return int(default)


def normalize_zone(zone: Any) -> str:
    normalized = str(zone or "internal").strip().lower()
    if normalized in {"crown", "crown_jewel"}:
        return "secure"
    return normalized or "internal"


def is_private_address(value: str) -> bool:
    try:
        return ipaddress.ip_address(str(value)).is_private
    except ValueError:
        return False


def guess_zone_for_discovered_ip(ip_value: str, role_hint: str = "target") -> str:
    if not is_private_address(ip_value):
        return "internet"
    if role_hint == "source":
        return "discovered"
    return "discovered"


def guess_type_for_discovered_ip(zone: str, role_hint: str = "target") -> str:
    if zone == "internet":
        return "attacker" if role_hint == "source" else "gateway"
    if zone == "secure":
        return "crown_jewel"
    return "server" if role_hint == "target" else "workstation"


def clamp_risk_weight(value: float) -> float:
    return round(max(0.5, min(9.9, value)), 1)


def forecast_probability_from_risk(risk_weight: float) -> float:
    return round(max(0.05, min(0.99, risk_weight / 10.0)), 2)


def risk_weight_for_attack(attack_type: str, stage: str) -> float:
    attack_key = str(attack_type or "").lower()
    stage_key = str(stage or "").lower()
    return MITRE_RISK_WEIGHTS.get(stage_key, MITRE_RISK_WEIGHTS.get(attack_key, 1.0))


def baseline_risk_weight(node: Dict[str, Any]) -> float:
    zone = normalize_zone(node.get("zone"))
    criticality = safe_float(node.get("criticality"), 0.5)
    exposed_bonus = 0.5 if bool(node.get("exposed")) else 0.0
    return clamp_risk_weight(ZONE_RISK_WEIGHTS.get(zone, ZONE_RISK_WEIGHTS["discovered"]) + (criticality * 1.3) + exposed_bonus)


class TopologyNodeInput(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: Optional[str] = None
    ip: Optional[str] = None
    label: Optional[str] = None
    type: Optional[str] = None
    role: Optional[str] = None
    zone: Optional[str] = None
    criticality: float = 0.5
    health: float = 0.95
    exposed: bool = False


class TopologyEdgeInput(BaseModel):
    model_config = ConfigDict(extra="allow")

    from_node: Optional[str] = Field(default=None, alias="from")
    to_node: Optional[str] = Field(default=None, alias="to")
    source: Optional[str] = None
    target: Optional[str] = None
    relation: str = "network_link"
    weight: float = 1.0


class TopologyUploadRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: Optional[str] = "Uploaded Digital Twin"
    description: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    nodes: List[TopologyNodeInput]
    edges: Optional[List[TopologyEdgeInput]] = None
    links: Optional[List[TopologyEdgeInput]] = None

    @model_validator(mode="before")
    @classmethod
    def normalize_edge_aliases(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value

        normalized = dict(value)
        raw_edges = normalized.get("edges")
        raw_links = normalized.get("links")
        if raw_edges is None and raw_links is not None:
            normalized["edges"] = raw_links
        if raw_links is None and raw_edges is not None:
            normalized["links"] = raw_edges
        return normalized

    def normalized_payload(self) -> Dict[str, Any]:
        payload = self.model_dump(by_alias=True, exclude_none=True)
        normalized_edges = payload.get("edges") or payload.get("links") or []
        payload["edges"] = deep_copy_json(normalized_edges)
        payload["links"] = deep_copy_json(normalized_edges)
        return payload


class SimulationTriggerRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    src_ip: Optional[str] = None
    source_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    target_ip: Optional[str] = None
    attack_type: str
    severity: str = "medium"
    connection_count: int = 1
    duration: float = 0.1
    packet_size: int = 128
    payload_entropy: float = 0.0
    dst_port: int = 0
    src_port: Optional[int] = None
    protocol: str = DEFAULT_PROTOCOL
    stage: Optional[str] = None
    stage_name: Optional[str] = None
    target_node_id: Optional[str] = None
    target_service: Optional[str] = None
    target_os: str = "linux"
    target_label: Optional[str] = None
    target_zone: Optional[str] = None
    target_type: Optional[str] = None
    campaign_id: Optional[str] = None
    stage_index: Optional[int] = None
    sequence: Optional[str] = None
    observed_at: Optional[str] = None
    cycle_index: Optional[int] = None
    mitre_id: Optional[str] = None
    location_name: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None


class MongoRuntimeStore:
    def __init__(self, uris: List[str], db_name: str = "cyberdefense", collection_name: str = "runtime_events") -> None:
        self.uris = uris
        self.db_name = db_name
        self.collection_name = collection_name
        self._lock = threading.Lock()
        self._client: Optional[MongoClient] = None
        self._collection: Optional[Collection] = None
        self._active_uri: Optional[str] = None
        self._indexes_ready = False

    def _ensure_indexes(self, collection: Collection) -> None:
        if self._indexes_ready:
            return
        try:
            collection.create_index([("timestamp", -1)], name="overview_timestamp_desc")
            collection.create_index([("campaign_id", 1)], name="overview_campaign")
            collection.create_index([("src_ip", 1)], name="overview_src_ip")
            collection.create_index([("dst_ip", 1)], name="overview_dst_ip")
            collection.create_index([("system_state", 1)], name="overview_system_state")
            self._indexes_ready = True
        except Exception as exc:
            logger.warning("Runtime event index creation skipped: %s", exc)

    def ensure_connected(self) -> bool:
        with self._lock:
            if self._collection is not None:
                try:
                    self._client.admin.command("ping")
                    return True
                except Exception:
                    self._client = None
                    self._collection = None
                    self._active_uri = None

            last_error = None
            for uri in self.uris:
                try:
                    client = MongoClient(uri, serverSelectionTimeoutMS=2500, connectTimeoutMS=2500)
                    client.admin.command("ping")
                    database = client.get_database(self.db_name)
                    collection = database[self.collection_name]
                    self._client = client
                    self._collection = collection
                    self._active_uri = uri
                    self._ensure_indexes(collection)
                    logger.info("Runtime store connected via %s", uri)
                    return True
                except Exception as exc:
                    last_error = exc
            if last_error:
                logger.warning("Runtime store unavailable: %s", last_error)
            return False

    def insert_event(self, document: Dict[str, Any]) -> str:
        if not self.ensure_connected() or self._collection is None:
            raise RuntimeError("Mongo runtime store unavailable")
        try:
            result = self._collection.insert_one(document)
            return str(result.inserted_id)
        except PyMongoError as exc:
            raise RuntimeError(f"Mongo insert failed: {exc}") from exc

    def fetch_recent_events(self, limit: int = 200) -> List[Dict[str, Any]]:
        if not self.ensure_connected() or self._collection is None:
            return []
        try:
            docs = list(self._collection.find().sort("_id", -1).limit(limit))
            for doc in docs:
                doc["_id"] = str(doc["_id"])
            return docs
        except PyMongoError:
            return []

    def update_event(self, runtime_event_id: str, updates: Dict[str, Any]) -> None:
        if not runtime_event_id:
            return
        if not self.ensure_connected() or self._collection is None:
            raise RuntimeError("Mongo runtime store unavailable for update")
        try:
            self._collection.update_one({"runtime_event_id": runtime_event_id}, {"$set": updates})
        except PyMongoError as exc:
            raise RuntimeError(f"Mongo update failed: {exc}") from exc

    @property
    def active_uri(self) -> Optional[str]:
        return self._active_uri


def _log_validation_errors(errors: Any, body: Any) -> None:
    for error in errors:
        location = ".".join(str(part) for part in error.get("loc", ()))
        message = error.get("msg", "validation failed")
        error_type = error.get("type", "validation_error")
        logger.warning("Validation failure at %s: %s (%s)", location, message, error_type)
    if body is not None:
        logger.warning("Rejected payload: %s", body)


def infer_stage(payload: Dict[str, Any]) -> str:
    explicit = str(payload.get("stage") or payload.get("stage_name") or "").strip().lower()
    if explicit:
        return explicit
    attack_type = str(payload.get("attack_type") or "").strip().lower()
    return ATTACK_STAGE_MAP.get(attack_type, "reconnaissance")


def infer_service_name(dst_port: int) -> str:
    return {
        22: "ssh",
        80: "http",
        443: "https",
        445: "smb",
        3389: "rdp",
        5432: "postgres",
        5985: "winrm",
    }.get(dst_port, "custom-service")


def normalize_attack_type(value: Any) -> str:
    normalized = str(value or "").strip().lower()
    aliases = {
        "nmap_scan": "port_scan",
        "lateral_move_wmi": "lateral_move_wmi",
        "lateral_movewmi": "lateral_move_wmi",
    }
    return aliases.get(normalized, normalized)


def stronger_severity(primary: str, secondary: str) -> str:
    primary_normalized = str(primary or "low").lower()
    secondary_normalized = str(secondary or "low").lower()
    if SEVERITY_ORDER.get(secondary_normalized, 0) > SEVERITY_ORDER.get(primary_normalized, 0):
        return secondary_normalized
    return primary_normalized


def classify_payload_with_ml(payload: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    feature_payload = ml_detector.build_feature_payload(payload)
    detection = ml_detector.detect({**payload, **feature_payload})

    sensor_attack_type = normalize_attack_type(payload.get("attack_type"))
    sensor_severity = str(payload.get("severity") or "low").lower()
    attack_probability = safe_float(detection.get("attack_probability"), 0.0)
    detection_attack_type = normalize_attack_type(detection.get("attack_type"))
    is_attack = bool(detection.get("is_attack"))
    if sensor_attack_type in {"port_scan", "nmap_scan", "recon", "reconnaissance"}:
        is_attack = True
        attack_probability = max(attack_probability, 0.94)
    elif not is_attack and sensor_attack_type and sensor_attack_type not in {"normal", "benign", "benign_traffic"} and attack_probability >= 0.45:
        is_attack = True

    if is_attack:
        resolved_attack_type = detection_attack_type if detection_attack_type not in {"", "normal", "unknown_attack"} else sensor_attack_type or "anomalous_traffic"
        resolved_severity = stronger_severity(str(detection.get("severity") or "medium").lower(), sensor_severity)
    else:
        resolved_attack_type = "normal"
        resolved_severity = "low"

    enriched_payload = {
        **payload,
        **feature_payload,
        "attack_type": resolved_attack_type,
        "severity": resolved_severity,
        "sensor_attack_type": sensor_attack_type or None,
    }
    detection = {
        **detection,
        "is_attack": is_attack,
        "attack_probability": round(attack_probability, 4),
        "attack_type": resolved_attack_type,
        "severity": resolved_severity,
    }
    risk = risk_scorer.score_detailed(
        {
            **enriched_payload,
            "src_ip": payload.get("src_ip") or payload.get("source_ip"),
            "dst_ip": payload.get("dst_ip") or payload.get("target_ip"),
            "timestamp": payload.get("observed_at") or utcnow_iso(),
        },
        detection,
    )
    return enriched_payload, detection, risk


def build_allow_decision_payload(detection: Dict[str, Any], risk: Dict[str, Any]) -> Dict[str, Any]:
    top_features = risk.get("explanation_object", {}).get("top_features", [])
    return {
        "action": "ALLOW",
        "action_scores": {"THROTTLE": -0.4, "ISOLATE_NODE": -0.6, "ALLOW": 0.9},
        "explored": False,
        "reward": 0.0,
        "confidence": safe_float(detection.get("confidence"), 0.5),
        "reward_details": {"attack_stopped": False, "risk_level": risk.get("level")},
        "state_vector": [],
        "state_explanation": {},
        "learning_update": {
            "state_key": "benign_traffic",
            "td_target": 0.0,
            "td_error": 0.0,
            "updated_q_value": 0.0,
            "epsilon": round(rl_agent.epsilon, 6),
        },
        "xai": {
            "model": "ml_detector_risk_scorer",
            "baseline": 0.0,
            "state_vector": [],
            "shap_values": {},
            "top_features": top_features,
            "summary": risk.get("explanation_object", {}).get("summary") or "Telemetry classified as benign by the sklearn ensemble.",
        },
    }


def normalize_trigger_payload_shape(payload: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise RequestValidationError(
            [
                {
                    "type": "type_error",
                    "loc": ("body",),
                    "msg": "Request payload must be a JSON object",
                    "input": payload,
                }
            ],
            body=payload,
        )

    candidate = payload
    if isinstance(payload.get("event"), dict):
        candidate = {**payload["event"], **{k: v for k, v in payload.items() if k != "event"}}
    elif isinstance(payload.get("payload"), dict):
        candidate = {**payload["payload"], **{k: v for k, v in payload.items() if k != "payload"}}

    if not candidate.get("attack_type") and isinstance(candidate.get("alert"), dict):
        alert = candidate["alert"]
        candidate = {
            **candidate,
            "source_ip": candidate.get("source_ip") or candidate.get("src_ip") or alert.get("source_ip"),
            "target_ip": candidate.get("target_ip") or candidate.get("dst_ip") or alert.get("target_ip"),
            "attack_type": alert.get("attack_type"),
            "severity": candidate.get("severity") or alert.get("severity"),
        }

    return candidate


def normalize_topology(payload: Dict[str, Any]) -> Dict[str, Any]:
    raw_nodes = payload.get("nodes") or []
    raw_edges = payload.get("edges") or payload.get("links") or []
    if not raw_nodes:
        raise HTTPException(status_code=400, detail="Topology payload must contain nodes.")
    if not raw_edges:
        raise HTTPException(status_code=400, detail="Topology payload must contain edges or links.")

    nodes: List[Dict[str, Any]] = []
    node_map: Dict[str, Dict[str, Any]] = {}
    for raw_node in raw_nodes:
        node = raw_node if isinstance(raw_node, dict) else dict(raw_node)
        node_id = str(node.get("id") or node.get("ip") or node.get("label") or "").strip()
        if not node_id:
            raise HTTPException(status_code=400, detail="Every node must provide an id, ip, or label.")
        node_zone = normalize_zone(node.get("zone") or node.get("type") or node.get("role") or "internal")
        normalized = {
            **node,
            "id": node_id,
            "label": str(node.get("label") or node_id),
            "type": str(node.get("type") or node.get("role") or "server").lower(),
            "role": str(node.get("role") or node.get("type") or "server").lower(),
            "zone": node_zone,
            "criticality": safe_float(node.get("criticality", 0.5), 0.5),
            "health": safe_float(node.get("health", 0.95), 0.95),
            "exposed": bool(node.get("exposed", False)),
            "status": str(node.get("status") or "healthy").lower(),
            "os": str(node.get("os") or "linux").lower(),
            "risk_weight": safe_float(node.get("risk_weight", baseline_risk_weight(node)), baseline_risk_weight(node)),
            "forecast_probability": safe_float(
                node.get("forecast_probability", forecast_probability_from_risk(safe_float(node.get("risk_weight"), baseline_risk_weight(node)))),
                forecast_probability_from_risk(safe_float(node.get("risk_weight"), baseline_risk_weight(node))),
            ),
        }
        nodes.append(normalized)
        node_map[node_id] = normalized

    edges: List[Dict[str, Any]] = []
    for raw_edge in raw_edges:
        edge = raw_edge if isinstance(raw_edge, dict) else dict(raw_edge)
        source = str(edge.get("from") or edge.get("from_node") or edge.get("source") or "").strip()
        target = str(edge.get("to") or edge.get("to_node") or edge.get("target") or "").strip()
        if not source or not target:
            raise HTTPException(status_code=400, detail="Every edge must provide from/to or source/target.")
        if source not in node_map or target not in node_map:
            raise HTTPException(status_code=400, detail=f"Edge {source}->{target} references an unknown node.")
        edges.append(
            {
                **edge,
                "from": source,
                "to": target,
                "relation": str(edge.get("relation") or "network_link"),
                "weight": safe_float(edge.get("weight", 1.0), 1.0),
                "status": str(edge.get("status") or "monitored").lower(),
            }
        )

    return {
        "name": str(payload.get("name") or "Uploaded Digital Twin"),
        "description": payload.get("description"),
        "metadata": payload.get("metadata") or {},
        "uploaded_at": utcnow_iso(),
        "nodes": nodes,
        "edges": edges,
    }


def load_runtime_topology() -> Dict[str, Any]:
    if TOPOLOGY_STORE_PATH.exists():
        try:
            payload = json.loads(TOPOLOGY_STORE_PATH.read_text(encoding="utf-8"))
            return normalize_topology(payload)
        except Exception as exc:
            logger.warning("Failed to load persisted topology: %s", exc)
    return deep_copy_json(EMPTY_TOPOLOGY)


def save_runtime_topology(topology: Dict[str, Any]) -> None:
    TOPOLOGY_STORE_PATH.write_text(json.dumps(topology, indent=2), encoding="utf-8")


app = FastAPI(title="ALMCE Axiom Defense AI Service", version="3.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

topology_lock = threading.RLock()
current_topology: Dict[str, Any] = load_runtime_topology()
event_lock = threading.RLock()
recent_runtime_events: Deque[Dict[str, Any]] = deque(maxlen=EVENT_BUFFER_SIZE)
recent_heal_events: Deque[Dict[str, Any]] = deque(maxlen=120)

runtime_store = MongoRuntimeStore(MONGO_URIS)
rl_agent = TopologyAwareRLAgent()
ml_detector = MLDetector()
risk_scorer = RiskScorer()


def get_current_topology() -> Dict[str, Any]:
    with topology_lock:
        return deep_copy_json(current_topology)


def set_current_topology(topology: Dict[str, Any]) -> Dict[str, Any]:
    normalized = normalize_topology(topology)
    with topology_lock:
        current_topology.clear()
        current_topology.update(normalized)
    save_runtime_topology(normalized)
    return normalized


def merge_discovered_flow(topology: Dict[str, Any], payload: Dict[str, Any]) -> bool:
    src_ip = str(payload.get("src_ip") or payload.get("source_ip") or "").strip()
    dst_ip = str(payload.get("dst_ip") or payload.get("target_ip") or "").strip()
    if not src_ip or not dst_ip:
        return False

    stage = infer_stage(payload)
    attack_type = str(payload.get("attack_type") or "unknown").lower()
    source_zone = normalize_zone(payload.get("source_zone") or "discovered")
    target_zone = normalize_zone(payload.get("target_zone") or "discovered")
    target_type = str(payload.get("target_type") or guess_type_for_discovered_ip(target_zone, role_hint="target")).lower()
    source_type = str(payload.get("source_type") or guess_type_for_discovered_ip(source_zone, role_hint="source")).lower()
    stage_risk = risk_weight_for_attack(attack_type, stage)

    nodes = topology.setdefault("nodes", [])
    edges = topology.setdefault("edges", [])
    index = {str(node.get("id")): node for node in nodes}
    changed = False

    if src_ip not in index:
        nodes.append(
            {
                "id": src_ip,
                "label": src_ip,
                "zone": source_zone,
                "type": source_type,
                "role": source_type,
                "criticality": 0.5,
                "health": 0.96,
                "exposed": True,
                "status": "monitored",
                "os": "linux",
                "risk_weight": 5.0,
                "forecast_probability": forecast_probability_from_risk(5.0),
                "discovered_at": utcnow_iso(),
                "auto_discovered": True,
            }
        )
        changed = True
        index[src_ip] = nodes[-1]

    if dst_ip not in index:
        criticality = 0.6
        risk_weight = clamp_risk_weight(5.0 + stage_risk)
        nodes.append(
            {
                "id": dst_ip,
                "label": str(payload.get("target_label") or dst_ip),
                "zone": target_zone,
                "type": target_type,
                "role": target_type,
                "criticality": criticality,
                "health": 0.94,
                "exposed": True,
                "status": "monitored",
                "os": str(payload.get("target_os") or "linux").lower(),
                "risk_weight": risk_weight,
                "forecast_probability": forecast_probability_from_risk(risk_weight),
                "discovered_at": utcnow_iso(),
                "auto_discovered": True,
            }
        )
        changed = True
        index[dst_ip] = nodes[-1]

    edge_exists = any(
        str(edge.get("from")) == src_ip and str(edge.get("to")) == dst_ip
        for edge in edges
    )
    if not edge_exists:
        edges.append(
            {
                "id": f"edge-{uuid.uuid4().hex[:10]}",
                "from": src_ip,
                "to": dst_ip,
                "relation": "auto_discovered_flow",
                "weight": round(1.0 + stage_risk, 2),
                "status": "monitored",
                "technique": attack_type or "anomalous_traffic",
                "mitre_risk_weight": clamp_risk_weight(5.0 + stage_risk),
                "auto_discovered": True,
                "discovered_at": utcnow_iso(),
            }
        )
        changed = True

    topology["uploaded_at"] = topology.get("uploaded_at") or utcnow_iso()
    topology["last_discovered_at"] = utcnow_iso()
    return changed


def ensure_live_topology_entities(payload: Dict[str, Any]) -> Dict[str, Any]:
    with topology_lock:
        changed = merge_discovered_flow(current_topology, payload)
        snapshot = deep_copy_json(current_topology)

    if changed:
        save_runtime_topology(snapshot)
    return snapshot


def append_runtime_event(document: Dict[str, Any]) -> None:
    with event_lock:
        recent_runtime_events.appendleft(deep_copy_json(document))


def update_cached_runtime_event(runtime_event_id: str, updates: Dict[str, Any]) -> None:
    with event_lock:
        for index, document in enumerate(recent_runtime_events):
            if str(document.get("runtime_event_id")) == str(runtime_event_id):
                updated = {**document, **updates}
                recent_runtime_events[index] = updated
                break


def recent_runtime_documents(limit: int = 200) -> List[Dict[str, Any]]:
    docs = runtime_store.fetch_recent_events(limit=limit)
    if docs:
        return docs
    with event_lock:
        return [deep_copy_json(doc) for doc in list(recent_runtime_events)[:limit]]


def hydrate_topology_from_runtime_documents(documents: List[Dict[str, Any]]) -> Dict[str, Any]:
    with topology_lock:
        changed = False
        for document in documents:
            changed = merge_discovered_flow(
                current_topology,
                {
                    "source_ip": document.get("src_ip") or document.get("source_ip"),
                    "target_ip": document.get("dst_ip") or document.get("target_ip"),
                    "source_zone": document.get("source_zone"),
                    "target_zone": document.get("target_zone"),
                    "source_type": document.get("source_type"),
                    "target_type": document.get("target_type"),
                    "target_label": document.get("target_label"),
                    "target_os": document.get("target_os"),
                    "attack_type": document.get("attack_type"),
                    "stage": document.get("stage"),
                    "stage_name": document.get("stage_name"),
                },
            ) or changed
        snapshot = deep_copy_json(current_topology)

    if changed:
        save_runtime_topology(snapshot)
    return snapshot


def node_lookup(topology: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {str(node["id"]): node for node in topology.get("nodes", [])}


def build_runtime_event_from_payload(payload: Dict[str, Any], topology: Dict[str, Any]) -> Dict[str, Any]:
    src_ip = payload.get("src_ip") or payload.get("source_ip")
    dst_ip = payload.get("dst_ip") or payload.get("target_ip")
    if not src_ip or not dst_ip:
        raise RequestValidationError(
            [
                {
                    "type": "missing",
                    "loc": ("body", "src_ip/dst_ip"),
                    "msg": "src_ip/source_ip and dst_ip/target_ip are required",
                    "input": payload,
                }
            ],
            body=payload,
        )

    node_index = node_lookup(topology)
    target_node = node_index.get(str(payload.get("target_node_id") or dst_ip)) or node_index.get(str(dst_ip)) or {}
    severity = str(payload.get("severity") or "medium").lower()
    stage = infer_stage(payload)
    target_zone = normalize_zone(payload.get("target_zone") or target_node.get("zone") or "internal")
    target_type = str(payload.get("target_type") or target_node.get("type") or target_node.get("role") or "server").lower()

    return {
        "runtime_event_id": f"rt-{uuid.uuid4().hex[:12]}",
        "src_ip": str(src_ip),
        "dst_ip": str(dst_ip),
        "source_ip": str(src_ip),
        "target_ip": str(dst_ip),
        "attack_type": normalize_attack_type(payload.get("attack_type") or "unknown"),
        "severity": severity,
        "connection_count": safe_int(payload.get("connection_count") or 1, 1),
        "duration": safe_float(payload.get("duration") or 0.1, 0.1),
        "packet_size": safe_int(payload.get("packet_size") or 128, 128),
        "payload_entropy": safe_float(payload.get("payload_entropy") or 0.0, 0.0),
        "dst_port": safe_int(payload.get("dst_port") or 0, 0),
        "src_port": safe_int(payload.get("src_port") or 0, 0),
        "protocol": str(payload.get("protocol") or DEFAULT_PROTOCOL).upper(),
        "stage": stage,
        "stage_name": str(payload.get("stage_name") or stage.replace("_", " ").title()),
        "target_node_id": str(payload.get("target_node_id") or target_node.get("id") or dst_ip),
        "target_service": str(payload.get("target_service") or infer_service_name(safe_int(payload.get("dst_port") or 0, 0))),
        "target_os": str(payload.get("target_os") or target_node.get("os") or "linux").lower(),
        "target_label": payload.get("target_label") or target_node.get("label"),
        "target_zone": target_zone,
        "target_type": target_type,
        "campaign_id": payload.get("campaign_id"),
        "stage_index": payload.get("stage_index"),
        "sequence": payload.get("sequence"),
        "observed_at": payload.get("observed_at") or utcnow_iso(),
        "cycle_index": payload.get("cycle_index"),
        "mitre_id": payload.get("mitre_id"),
        "location_name": payload.get("location_name") or "Simulated Corridor",
        "latitude": payload.get("latitude"),
        "longitude": payload.get("longitude"),
        "confidence": SEVERITY_TO_CONFIDENCE.get(severity, 0.84),
    }


def normalize_trigger_event(trigger_request: SimulationTriggerRequest, topology: Dict[str, Any]) -> Dict[str, Any]:
    return build_runtime_event_from_payload(trigger_request.model_dump(), topology)


def build_runtime_document(
    event: Dict[str, Any],
    topology: Dict[str, Any],
    rl_result: Dict[str, Any],
    containment_result: Dict[str, Any],
) -> Dict[str, Any]:
    target_node = node_lookup(topology).get(event["target_node_id"], {})
    xai = rl_result["xai"]
    action_lower = rl_result["action"].lower()
    node_risk_weight = clamp_risk_weight(
        max(
            safe_float(target_node.get("risk_weight"), baseline_risk_weight(target_node or {"zone": event["target_zone"], "criticality": 0.5})),
            baseline_risk_weight(target_node or {"zone": event["target_zone"], "criticality": 0.5}) + risk_weight_for_attack(event["attack_type"], event["stage"]),
        )
    )
    risk_score = min(0.99, 0.2 + (abs(float(rl_result["reward"])) / 220.0) + (node_risk_weight / 22.0))

    return {
        "runtime_event_id": event["runtime_event_id"],
        "event_kind": "simulation_trigger",
        "timestamp": utcnow_iso(),
        "stored_at": utcnow_iso(),
        "observed_at": event["observed_at"],
        "src_ip": event["src_ip"],
        "dst_ip": event["dst_ip"],
        "src_port": event["src_port"],
        "dst_port": event["dst_port"],
        "protocol": event["protocol"],
        "packet_size": event["packet_size"],
        "duration": event["duration"],
        "confidence": rl_result["confidence"],
        "attack_type": event["attack_type"],
        "severity": event["severity"],
        "stage": event["stage"],
        "stage_name": event["stage_name"],
        "target_node_id": event["target_node_id"],
        "target_service": event["target_service"],
        "target_os": event["target_os"],
        "target_label": event["target_label"] or target_node.get("label"),
        "target_zone": event["target_zone"],
        "target_type": event["target_type"],
        "campaign_id": event["campaign_id"],
        "stage_index": event["stage_index"],
        "sequence": event["sequence"],
        "cycle_index": event["cycle_index"],
        "mitre_id": event["mitre_id"],
        "location_name": event["location_name"],
        "latitude": event["latitude"],
        "longitude": event["longitude"],
        "action": action_lower,
        "action_raw": rl_result["action"],
        "reward": rl_result["reward"],
        "reward_signal": rl_result["reward"],
        "response_reason": xai["summary"],
        "system_state": "Contained" if containment_result.get("managed") else "Monitoring",
        "containment": containment_result,
        "xai": xai,
        "event": {
            "src_ip": event["src_ip"],
            "dst_ip": event["dst_ip"],
            "src_port": event["src_port"],
            "dst_port": event["dst_port"],
            "protocol": event["protocol"],
            "packet_size": event["packet_size"],
            "duration": event["duration"],
            "stage": event["stage"],
        },
        "detection": {
            "attack_type": event["attack_type"],
            "severity": event["severity"],
            "confidence": rl_result["confidence"],
        },
        "risk": {
            "level": event["severity"],
            "score": round(risk_score, 4),
            "mitre_risk_weight": node_risk_weight,
            "explanation_object": xai,
        },
        "rl_action": {
            "name": action_lower,
            "reason": xai["summary"],
            "target_entity": {
                "user_id": event["target_node_id"],
                "process_id": str(event["dst_port"]),
                "asset_label": event["target_label"] or target_node.get("label"),
            },
        },
        "topology_context": {
            "topology_name": topology.get("name"),
            "zone": event["target_zone"],
            "node_label": event["target_label"] or target_node.get("label"),
            "criticality": float(target_node.get("criticality", 0.5)) if target_node else 0.5,
        },
    }


def persist_runtime_document(document: Dict[str, Any]) -> Dict[str, Any]:
    stored = deep_copy_json(document)
    insertion_id = runtime_store.insert_event(stored)
    stored["_id"] = insertion_id
    append_runtime_event(stored)
    return stored


def process_runtime_payload(payload: Dict[str, Any], topology: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    enriched_payload, detection, risk = classify_payload_with_ml(payload)
    event = build_runtime_event_from_payload(enriched_payload, topology)

    if detection["is_attack"]:
        containment_manager.observe_threat(event["src_ip"], event["dst_ip"], event["attack_type"])
        decision_result = rl_agent.evaluate_transition(event, topology)
        containment_result = apply_containment(event, decision_result["action"])
    else:
        decision_result = build_allow_decision_payload(detection, risk)
        containment_result = {
            "managed": False,
            "action": decision_result["action"],
            "status": "monitoring",
            "detail": "Telemetry classified as benign by the sklearn ensemble.",
        }

    runtime_document = build_runtime_document(event, topology, decision_result, containment_result)
    runtime_document["is_attack"] = bool(detection["is_attack"])
    runtime_document["is_threat"] = bool(detection["is_attack"])
    runtime_document["traffic_profile"] = payload.get("traffic_profile") or ("malicious" if detection["is_attack"] else "benign")
    runtime_document["detection"] = {
        "model": detection.get("model"),
        "is_attack": bool(detection["is_attack"]),
        "confidence": safe_float(detection.get("confidence"), 0.0),
        "attack_probability": safe_float(detection.get("attack_probability"), 0.0),
        "attack_type": detection.get("attack_type"),
        "severity": detection.get("severity"),
        "feature_importance": detection.get("feature_importance", []),
        "feature_telemetry": detection.get("feature_telemetry", {}),
        "sensor_attack_type": enriched_payload.get("sensor_attack_type"),
    }
    runtime_document["risk"] = {
        "score": safe_float(risk.get("score"), 0.0),
        "level": risk.get("level"),
        "percentage": safe_float(risk.get("percentage"), 0.0),
        "explanation": risk.get("explanation"),
        "factors": risk.get("factors", []),
        "explanation_object": risk.get("explanation_object", {}),
        "recommended_action": risk.get("recommended_action"),
    }
    top_feature_importance = runtime_document["detection"].get("feature_importance", [])
    if top_feature_importance:
        runtime_document["response_reason"] = top_feature_importance[0].get("explanation", runtime_document.get("response_reason"))
    return event, detection, risk, decision_result, runtime_document


def apply_containment(event: Dict[str, Any], chosen_action: str) -> Dict[str, Any]:
    containment_action = "BLOCK_IP" if chosen_action == "THROTTLE" else chosen_action
    if containment_action not in {"BLOCK_IP", "ISOLATE_NODE"}:
        return {
            "managed": False,
            "action": chosen_action,
            "status": "monitoring",
            "detail": "Policy selected monitoring only.",
        }

    return containment_manager.execute_containment(
        action=containment_action,
        source_ip=event["src_ip"],
        target_ip=event["dst_ip"],
        target_os=event["target_os"],
        metadata={
            "runtime_event_id": event["runtime_event_id"],
            "attack_type": event["attack_type"],
            "campaign_id": event["campaign_id"],
            "stage": event["stage"],
        },
    )


def mark_healed(payload: Dict[str, Any]) -> None:
    heal_record = {
        "runtime_event_id": payload.get("metadata", {}).get("runtime_event_id"),
        "node_id": payload.get("target_ip"),
        "source_ip": payload.get("source_ip"),
        "healed_at": payload.get("healed_at") or utcnow_iso(),
        "action": payload.get("action"),
    }
    recent_heal_events.appendleft(heal_record)

    runtime_event_id = heal_record["runtime_event_id"]
    if runtime_event_id:
        updates = {
            "system_state": "System Healed",
            "healed_at": heal_record["healed_at"],
            "containment": payload,
            "status": "healed",
        }
        update_cached_runtime_event(runtime_event_id, updates)
        try:
            runtime_store.update_event(runtime_event_id, updates)
        except Exception as exc:
            print(f"[SELF-HEALING] Failed to persist heal state: {exc}")


containment_manager = ContainmentManager(cooldown_seconds=30, heal_callback=mark_healed)


def parse_iso_timestamp(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def calculate_node_risk_overlay(
    node: Dict[str, Any],
    telemetry: Dict[str, Any],
    status: str,
    latest_attack_weight: float,
) -> Tuple[float, float]:
    base_weight = max(
        safe_float(node.get("risk_weight"), baseline_risk_weight(node)),
        baseline_risk_weight(node),
    )
    inbound_events = safe_int(telemetry.get("inbound"), 0)
    outbound_events = safe_int(telemetry.get("outbound"), 0)
    activity_modifier = min(1.6, (inbound_events * 0.08) + (outbound_events * 0.03))
    status_modifier = {
        "active_attack": 1.3,
        "isolated": 1.0,
        "blocked": 0.6,
        "healed": -0.5,
    }.get(status, 0.0)
    risk_weight = clamp_risk_weight(base_weight + latest_attack_weight + activity_modifier + status_modifier)
    return risk_weight, forecast_probability_from_risk(risk_weight)


def build_forecast_path_payload(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    node_index = {str(node.get("id")): node for node in nodes}
    starts = [str(node.get("id")) for node in nodes if normalize_zone(node.get("zone")) in {"internet", "external"}]
    targets = [
        str(node.get("id"))
        for node in nodes
        if normalize_zone(node.get("zone")) in {"secure", "vault"} or str(node.get("type")).lower() == "crown_jewel"
    ]
    if not starts or not targets:
        return None

    adjacency: Dict[str, List[Tuple[str, Dict[str, Any]]]] = defaultdict(list)
    for edge in edges:
        source = str(edge.get("from"))
        target = str(edge.get("to"))
        adjacency[source].append((target, edge))
        adjacency[target].append((source, edge))

    best_path: Optional[List[str]] = None
    best_edges: List[str] = []
    best_score = float("-inf")

    for start in starts:
        queue: Deque[Tuple[str, List[str], List[str], float]] = deque([(start, [start], [], safe_float(node_index.get(start, {}).get("risk_weight"), 5.0))])
        while queue:
            current, path_nodes, path_edges, score = queue.popleft()
            if current in targets and len(path_nodes) > 1 and score > best_score:
                best_path = path_nodes
                best_edges = path_edges
                best_score = score
                continue

            for neighbor, edge in adjacency.get(current, []):
                if neighbor in path_nodes:
                    continue
                neighbor_node = node_index.get(neighbor, {})
                edge_id = str(edge.get("id") or f"{edge.get('from')}->{edge.get('to')}")
                edge_bonus = 1.1 if str(edge.get("status")).lower() == "active_attack" else 0.35
                next_score = score + safe_float(neighbor_node.get("risk_weight"), 5.0) + edge_bonus
                queue.append((neighbor, path_nodes + [neighbor], path_edges + [edge_id], next_score))

    if not best_path:
        return None

    normalized_score = round(min(0.99, max(0.08, best_score / max(len(best_path) * 10.5, 1))), 2)
    return {
        "nodes": best_path,
        "edges": best_edges,
        "lateral_movement_probability": normalized_score,
        "cumulative_risk": round(best_score, 2),
    }


def build_network_graph_payload() -> Dict[str, Any]:
    recent_docs = recent_runtime_documents(limit=200)
    topology = hydrate_topology_from_runtime_documents(recent_docs)
    node_index = node_lookup(topology)
    raw_sessions = containment_manager.active_sessions().get("sessions", [])
    active_sessions = [serialise_session(session) for session in raw_sessions if isinstance(session, dict)]
    confirmed_sessions = [
        session
        for session in active_sessions
        if session.get("command_applied") and session.get("action") in {"BLOCK_IP", "ISOLATE_NODE"}
    ]
    now = datetime.now(timezone.utc)

    node_telemetry = defaultdict(lambda: {"inbound": 0, "outbound": 0, "max_severity": "low", "latest_attack_weight": 0.0})
    active_edges: Dict[Tuple[str, str], Dict[str, Any]] = {}
    live_targets = set()
    severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    blocked_sources = {session.get("source_ip") for session in confirmed_sessions if session.get("action") == "BLOCK_IP"}
    isolated_targets = {session.get("target_ip") for session in confirmed_sessions if session.get("action") == "ISOLATE_NODE"}
    blocked_pairs = {
        (str(session.get("source_ip")), str(session.get("target_ip")))
        for session in confirmed_sessions
        if session.get("action") == "BLOCK_IP"
    }
    healed_nodes = {heal.get("node_id") for heal in list(recent_heal_events)[:40]}

    for doc in recent_docs:
        src_ip = str(doc.get("src_ip") or "")
        dst_ip = str(doc.get("dst_ip") or "")
        severity = str(doc.get("severity") or "medium").lower()
        status_timestamp = parse_iso_timestamp(doc.get("timestamp") or doc.get("observed_at"))
        is_live_threat = False
        if status_timestamp is not None:
            is_live_threat = (now - status_timestamp).total_seconds() <= ACTIVE_THREAT_WINDOW_SECONDS

        if src_ip:
            node_telemetry[src_ip]["outbound"] += 1
        if dst_ip:
            node_telemetry[dst_ip]["inbound"] += 1
            if severity_rank.get(severity, 0) > severity_rank.get(node_telemetry[dst_ip]["max_severity"], 0):
                node_telemetry[dst_ip]["max_severity"] = severity
            node_telemetry[dst_ip]["latest_attack_weight"] = max(
                safe_float(node_telemetry[dst_ip]["latest_attack_weight"], 0.0),
                risk_weight_for_attack(doc.get("attack_type"), doc.get("stage")),
            )
        if doc.get("system_state") == "System Healed":
            healed_nodes.add(str(doc.get("target_node_id") or dst_ip))

        if (
            is_live_threat
            and doc.get("system_state") != "System Healed"
            and src_ip
            and dst_ip
            and src_ip in node_index
            and dst_ip in node_index
        ):
            live_targets.add(dst_ip)
            active_edges[(src_ip, dst_ip)] = {
                "status": "active_attack",
                "technique": doc.get("attack_type") or "anomalous_traffic",
                "severity": severity,
                "last_seen": status_timestamp.isoformat() if status_timestamp else doc.get("timestamp"),
                "simulated": bool(
                    doc.get("campaign_id")
                    or str(doc.get("event_kind") or "").lower() == "simulation_trigger"
                ),
            }

    graph_nodes = []
    for node in topology.get("nodes", []):
        node_id = str(node["id"])
        telemetry = node_telemetry[node_id]
        max_severity = telemetry["max_severity"]
        health_impact = SEVERITY_TO_IMPACT.get(max_severity, 0.0)
        base_health = float(node.get("health", 0.95))
        status = "healthy"
        if node_id in isolated_targets:
            status = "isolated"
        elif node_id in healed_nodes:
            status = "healed"
        elif node_id in live_targets:
            status = "active_attack"
        elif node_id in blocked_sources:
            status = "blocked"

        risk_weight, forecast_probability = calculate_node_risk_overlay(
            node=node,
            telemetry=telemetry,
            status=status,
            latest_attack_weight=safe_float(telemetry.get("latest_attack_weight"), 0.0),
        )

        graph_nodes.append(
            {
                **node,
                "status": status,
                "health": round(max(0.08, base_health - health_impact), 4),
                "inbound_events": telemetry["inbound"],
                "outbound_events": telemetry["outbound"],
                "last_attack_severity": max_severity if telemetry["inbound"] else None,
                "risk_weight": risk_weight,
                "forecast_probability": forecast_probability,
            }
        )

    graph_edges = []
    for edge in topology.get("edges", []):
        key = (str(edge["from"]), str(edge["to"]))
        overlay = active_edges.get(key) or active_edges.get((key[1], key[0]))
        blocked_path = key in blocked_pairs or (key[1], key[0]) in blocked_pairs
        graph_edges.append(
            {
                **edge,
                "status": "blocked" if blocked_path else (overlay["status"] if overlay else "monitored"),
                "technique": overlay["technique"] if overlay else edge.get("relation"),
                "severity": overlay["severity"] if overlay else None,
                "last_seen": overlay["last_seen"] if overlay else None,
                "simulated": bool(overlay.get("simulated")) if overlay else False,
                "blocked_path": blocked_path,
                "suspicious": bool(overlay and overlay["status"] == "active_attack"),
            }
        )

    forecast_path = build_forecast_path_payload(graph_nodes, graph_edges)
    forecast_nodes = set(forecast_path["nodes"]) if forecast_path else set()
    forecast_edges = set(forecast_path["edges"]) if forecast_path else set()

    for node in graph_nodes:
        node["forecast_hot"] = str(node.get("id")) in forecast_nodes

    for edge in graph_edges:
        edge_id = str(edge.get("id") or f"{edge.get('from')}->{edge.get('to')}")
        edge["forecast_hot"] = edge_id in forecast_edges

    topology_health = build_topology_health({"nodes": graph_nodes})
    blocked_paths = [
        session
        for session in confirmed_sessions
        if session.get("action") in {"BLOCK_IP", "ISOLATE_NODE"}
    ]

    return {
        "name": topology.get("name"),
        "description": topology.get("description"),
        "metadata": topology.get("metadata", {}),
        "uploaded_at": topology.get("uploaded_at"),
        "nodes": graph_nodes,
        "edges": graph_edges,
        "links": graph_edges,
        "active_sessions": active_sessions,
        "blocked_paths": blocked_paths,
        "summary": {
            "node_count": len(graph_nodes),
            "edge_count": len(graph_edges),
            "active_attacks": sum(1 for node in graph_nodes if node["status"] == "active_attack"),
            "isolated_nodes": topology_health["isolated_nodes"],
            "healthy_nodes": topology_health["healthy_nodes"],
            "managed_nodes": topology_health["managed_nodes"],
            "compromised_nodes": topology_health["compromised_nodes"],
            "suspected_nodes": topology_health["suspected_nodes"],
            "honeypot_nodes": topology_health["honeypot_nodes"],
            "blocked_path_count": len(blocked_paths),
            "suspicious_edges": sum(1 for edge in graph_edges if edge.get("suspicious")),
            "confirmed_blocked_edges": sum(1 for edge in graph_edges if edge.get("blocked_path")),
            "simulated_edges": sum(1 for edge in graph_edges if edge.get("simulated")),
            "average_risk_weight": round(
                sum(safe_float(node.get("risk_weight"), 0.0) for node in graph_nodes) / max(len(graph_nodes), 1),
                2,
            ),
            "max_risk_weight": round(max((safe_float(node.get("risk_weight"), 0.0) for node in graph_nodes), default=0.0), 2),
            "forecast_path": forecast_path,
            "health_definition": topology_health["definition"],
        },
    }


def build_lateral_graph_payload() -> Dict[str, Any]:
    edges = []
    movements = []
    for doc in recent_runtime_documents(limit=120):
        attack_type = str(doc.get("attack_type") or "").lower()
        stage = str(doc.get("stage") or "").lower()
        if attack_type not in {"lateral_movement", "data_exfiltration"} and stage not in {"pivot", "exfiltration"}:
            continue
        edges.append(
            {
                "from": doc.get("src_ip"),
                "to": doc.get("dst_ip"),
                "technique": doc.get("mitre_id") or attack_type,
                "severity": doc.get("severity"),
            }
        )
        movements.append(
            {
                "src": doc.get("src_ip"),
                "dst": doc.get("dst_ip"),
                "technique": doc.get("mitre_id") or attack_type,
                "stage": doc.get("stage"),
                "timestamp": doc.get("timestamp"),
            }
        )
    return {"edges": edges[:60], "movements": movements[:30]}


def build_trust_scores_payload() -> Dict[str, Any]:
    topology = get_current_topology()
    docs = recent_runtime_documents(limit=120)
    violations_by_node = Counter(str(doc.get("dst_ip")) for doc in docs if doc.get("dst_ip"))
    outbound_by_node = Counter(str(doc.get("src_ip")) for doc in docs if doc.get("src_ip"))
    users = []

    for node in topology.get("nodes", [])[:10]:
        node_id = str(node["id"])
        criticality = float(node.get("criticality", 0.5))
        violations = violations_by_node.get(node_id, 0)
        outbound = outbound_by_node.get(node_id, 0)
        trust_score = max(0.05, min(0.99, 0.97 - (violations * 0.08) - (outbound * 0.03) - (criticality * 0.07)))
        if trust_score < 0.35:
            risk_level = "critical"
        elif trust_score < 0.55:
            risk_level = "high"
        elif trust_score < 0.78:
            risk_level = "medium"
        else:
            risk_level = "low"
        users.append(
            {
                "user_id": f"{node.get('role', 'asset')}_{node_id}".replace(".", "_"),
                "trust_score": round(trust_score, 4),
                "risk_level": risk_level,
                "violations": violations,
                "last_seen": utcnow_iso(),
                "events": [
                    {"action": f"{violations} policy violations observed", "ts": utcnow_iso()},
                    {"action": "Continuous verification active", "ts": utcnow_iso()},
                ],
            }
        )

    average = sum(user["trust_score"] for user in users) / max(len(users), 1)
    return {"users": users, "global_average": round(average, 4)}


def build_model_metrics_payload() -> Dict[str, Any]:
    if not ml_detector.is_trained:
        ml_detector.train(runtime_events=recent_runtime_documents(limit=250))
    metrics = ml_detector.get_performance_metrics()
    stats = rl_agent.stats()
    rl_confidence = min(0.985, 0.8 + min(stats["total_updates"], 500) / 2500.0)
    return {
        **metrics,
        "rl_policy_confidence": round(rl_confidence, 4),
        "rl_total_updates": stats["total_updates"],
    }


def build_overview_payload(range_key: str = "24h") -> Dict[str, Any]:
    window = resolve_window(range_key)
    store_available = runtime_store.ensure_connected()
    documents = recent_runtime_documents(limit=OVERVIEW_RECORD_LIMIT)
    graph = build_network_graph_payload()
    model_metrics = build_model_metrics_payload()
    sessions = containment_manager.active_sessions().get("sessions", [])
    return build_overview_summary(
        documents=documents,
        graph=graph,
        rl_stats=rl_agent.stats(),
        model_metrics=model_metrics,
        active_sessions=sessions,
        range_key=window["key"],
        recent_event_limit=OVERVIEW_EVENT_LIMIT,
        sample_limit=OVERVIEW_RECORD_LIMIT,
        runtime_store_available=store_available or bool(documents),
    )


def build_honeypot_captures_payload() -> Dict[str, Any]:
    captures = []
    for doc in recent_runtime_documents(limit=120):
        target_service = str(doc.get("target_service") or "").lower()
        attack_type = str(doc.get("attack_type") or "").lower()
        if attack_type not in {"brute_force", "credential_theft"} and "honeypot" not in target_service and "cowrie" not in target_service:
            continue
        captures.append(
            {
                "capture_id": doc.get("runtime_event_id"),
                "timestamp": doc.get("timestamp"),
                "attacker_ip": doc.get("src_ip"),
                "country": doc.get("location_name") or "Simulated",
                "service": doc.get("target_service"),
                "commands": doc.get("attack_type"),
                "commands_executed": doc.get("attack_type"),
                "severity": doc.get("severity"),
            }
        )
    return {"captures": captures[:40]}


def build_honeypot_stats_payload() -> Dict[str, Any]:
    captures = build_honeypot_captures_payload()["captures"]
    unique_ips = {capture["attacker_ip"] for capture in captures if capture.get("attacker_ip")}
    countries = sorted({capture["country"] for capture in captures if capture.get("country")})
    return {
        "total_captures": len(captures),
        "unique_ips": len(unique_ips),
        "countries": countries,
        "last_capture": captures[0]["timestamp"] if captures else None,
    }


def build_red_team_scenarios_payload() -> Dict[str, Any]:
    return {
        "scenarios": [
            {"type": "port_scan", "severity": "low", "mitre_id": "T1046"},
            {"type": "brute_force", "severity": "medium", "mitre_id": "T1110"},
            {"type": "lateral_movement", "severity": "high", "mitre_id": "T1021"},
            {"type": "data_exfiltration", "severity": "critical", "mitre_id": "T1041"},
        ]
    }


def build_path_preview() -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    topology = get_current_topology()
    starts = [node for node in topology.get("nodes", []) if str(node.get("zone")).lower() == "internet"]
    secure = [
        node
        for node in topology.get("nodes", [])
        if str(node.get("zone")).lower() == "secure" or str(node.get("type")).lower() == "crown_jewel"
    ]
    start_node = starts[0] if starts else None
    secure_node = secure[0] if secure else None
    return start_node, secure_node


def build_single_simulation_preview() -> Dict[str, Any]:
    source_node, target_node = build_path_preview()
    return {
        "attack_type": "port_scan",
        "severity": "low",
        "src_ip": source_node["id"] if source_node else None,
        "dst_ip": target_node["id"] if target_node else None,
        "mitre_id": "T1046",
        "duration_seconds": 5,
        "indicators": ["connection_count_spike", "service_enumeration", "tcp_syn_burst"],
    }


def build_red_team_campaign_payload() -> Dict[str, Any]:
    graph_payload = build_network_graph_payload()
    return {
        "threat_actor": "ALMCE Adversary Emulation",
        "motivation": "Validate live containment across recon, brute-force, and pivot stages on the uploaded digital twin.",
        "topology_name": graph_payload.get("name"),
        "stages": [
            {
                "stage": 1,
                "name": "reconnaissance",
                "description": "Internet node fingerprints the exposed DMZ surface and prepares access vectors.",
            },
            {
                "stage": 2,
                "name": "exploit",
                "description": "Credential pressure escalates against the next hop toward the internal tier.",
            },
            {
                "stage": 3,
                "name": "pivot",
                "description": "Lateral movement races for the secure crown-jewel path until containment interrupts it.",
            },
        ],
        "summary": graph_payload["summary"],
    }


def generate_training_events(topology: Dict[str, Any], episodes: int) -> List[Dict[str, Any]]:
    nodes = topology.get("nodes", [])
    if len(nodes) < 2:
        return []
    templates = [
        ("port_scan", "reconnaissance", "low", 42, 2.0, 72, 0.1, 80),
        ("brute_force", "exploit", "medium", 166, 11.6, 512, 3.2, 22),
        ("lateral_movement", "pivot", "high", 92, 5.1, 1024, 5.7, 445),
    ]
    events = []
    for index in range(episodes):
        attack_type, stage, severity, connections, duration, packet_size, entropy, dst_port = templates[index % len(templates)]
        src_node = nodes[index % len(nodes)]
        dst_node = nodes[(index + 1) % len(nodes)]
        events.append(
            {
                "runtime_event_id": f"train-{index}",
                "src_ip": str(src_node["id"]),
                "dst_ip": str(dst_node["id"]),
                "attack_type": attack_type,
                "severity": severity,
                "connection_count": connections,
                "duration": duration,
                "packet_size": packet_size,
                "payload_entropy": entropy,
                "dst_port": dst_port,
                "src_port": 41000 + index,
                "protocol": "TCP",
                "stage": stage,
                "stage_name": stage.title(),
                "target_node_id": str(dst_node["id"]),
                "target_service": infer_service_name(dst_port),
                "target_os": "linux",
                "target_label": dst_node.get("label"),
                "target_zone": dst_node.get("zone"),
                "target_type": dst_node.get("type"),
                "campaign_id": "rl-training",
                "stage_index": (index % 3) + 1,
                "sequence": f"rl-training-{index}",
                "observed_at": utcnow_iso(),
                "cycle_index": index,
                "mitre_id": None,
                "location_name": "Training Lab",
                "latitude": None,
                "longitude": None,
            }
        )
    return events


@app.on_event("startup")
async def startup() -> None:
    containment_manager.start()
    runtime_store.ensure_connected()


@app.on_event("shutdown")
async def shutdown() -> None:
    containment_manager.stop()


@app.exception_handler(RequestValidationError)
async def request_validation_exception_handler(request: Request, exc: RequestValidationError):
    _log_validation_errors(exc.errors(), exc.body)
    return JSONResponse(status_code=422, content={"detail": exc.errors()})


@app.exception_handler(ValidationError)
async def pydantic_validation_exception_handler(request: Request, exc: ValidationError):
    _log_validation_errors(exc.errors(), None)
    return JSONResponse(status_code=422, content={"detail": exc.errors()})


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled AI service error on %s", request.url.path)
    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal AI-service error",
            "path": request.url.path,
            "timestamp": utcnow_iso(),
        },
    )


@app.get("/health")
async def health() -> Dict[str, Any]:
    try:
        topology = get_current_topology()
        return {
            "status": "operational",
            "service": "ai-service",
            "timestamp": utcnow_iso(),
            "mongo_connected": runtime_store.ensure_connected(),
            "mongo_uri": runtime_store.active_uri,
            "topology_name": topology.get("name"),
            "active_sessions": len(containment_manager.active_sessions().get("sessions", [])),
        }
    except Exception as exc:
        logger.exception("Failed to build health payload")
        return {
            "status": "degraded",
            "service": "ai-service",
            "timestamp": utcnow_iso(),
            "detail": str(exc),
        }


@app.post("/api/v1/network/topology")
async def upload_network_topology(request: Request) -> Dict[str, Any]:
    try:
        raw_body = await request.body()

        try:
            payload = json.loads(raw_body.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise RequestValidationError(
                [
                    {
                        "type": "json_invalid",
                        "loc": ("body",),
                        "msg": f"Invalid JSON at character {exc.pos}: {exc.msg}",
                        "input": raw_body.decode("utf-8", errors="replace"),
                    }
                ],
                body=raw_body.decode("utf-8", errors="replace"),
            ) from exc

        topology_request = TopologyUploadRequest.model_validate(payload)
        normalized = set_current_topology(topology_request.normalized_payload())
        return {
            "status": "success",
            "message": "Digital twin topology uploaded.",
            "topology_name": normalized["name"],
            "node_count": len(normalized["nodes"]),
            "edge_count": len(normalized["edges"]),
            "uploaded_at": normalized["uploaded_at"],
            "topology": normalized,
        }
    except (HTTPException, RequestValidationError):
        raise
    except Exception as exc:
        logger.exception("Failed to upload network topology")
        raise HTTPException(status_code=500, detail="Failed to upload topology") from exc


@app.post("/api/v1/telemetry/ingest")
async def ingest_live_telemetry(request: Request) -> Dict[str, Any]:
    try:
        raw_body = await request.body()
        raw_text = raw_body.decode("utf-8", errors="replace")
        if not raw_text.strip():
            raise RequestValidationError(
                [
                    {
                        "type": "missing",
                        "loc": ("body",),
                        "msg": "Request body is empty",
                        "input": raw_text,
                    }
                ],
                body=raw_text,
            )

        try:
            parsed_payload = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise RequestValidationError(
                [
                    {
                        "type": "json_invalid",
                        "loc": ("body",),
                        "msg": f"Invalid JSON at character {exc.pos}: {exc.msg}",
                        "input": raw_text,
                    }
                ],
                body=raw_text,
            ) from exc

        normalized_payload = normalize_trigger_payload_shape(parsed_payload)
        topology = ensure_live_topology_entities(normalized_payload)
        event, detection, risk, decision_result, runtime_document = process_runtime_payload(normalized_payload, topology)
        stored_document = persist_runtime_document(runtime_document)

        return {
            "status": "accepted",
            "runtime_event_id": stored_document["runtime_event_id"],
            "insertion_id": stored_document["_id"],
            "ml_detection": detection,
            "risk": risk,
            "chosen_action": decision_result["action"],
            "containment": stored_document.get("containment"),
            "runtime_document": stored_document,
            "topology_summary": build_network_graph_payload()["summary"],
        }
    except (HTTPException, RequestValidationError):
        raise
    except Exception as exc:
        logger.exception("Failed to ingest live telemetry")
        raise HTTPException(status_code=500, detail="Failed to ingest live telemetry") from exc


@app.get("/api/v1/network/graph")
async def get_network_graph() -> JSONResponse:
    try:
        return JSONResponse(content=build_network_graph_payload())
    except Exception as exc:
        logger.exception("Failed to build network graph")
        raise HTTPException(status_code=500, detail="Failed to build network graph") from exc


@app.get("/api/v1/overview/summary")
async def get_overview_summary(
    time_range: str = Query(default="24h", alias="range"),
) -> JSONResponse:
    try:
        range_key = resolve_window(time_range)["key"]
        return JSONResponse(content=build_overview_payload(range_key))
    except Exception as exc:
        logger.exception("Failed to build overview summary")
        raise HTTPException(status_code=500, detail="Failed to build overview summary") from exc


@app.get("/api/data/network-topology")
async def get_network_topology_alias() -> JSONResponse:
    try:
        return JSONResponse(content=build_network_graph_payload())
    except Exception as exc:
        logger.exception("Failed to build topology alias payload")
        raise HTTPException(status_code=500, detail="Failed to build topology alias payload") from exc


@app.get("/api/lateral/graph")
async def get_lateral_graph() -> JSONResponse:
    try:
        return JSONResponse(content=build_lateral_graph_payload())
    except Exception as exc:
        logger.exception("Failed to build lateral graph")
        raise HTTPException(status_code=500, detail="Failed to build lateral graph") from exc


@app.get("/api/v1/trust/scores")
@app.get("/api/trust/scores")
async def get_trust_scores() -> JSONResponse:
    try:
        return JSONResponse(content=build_trust_scores_payload())
    except Exception as exc:
        logger.exception("Failed to build trust scores")
        raise HTTPException(status_code=500, detail="Failed to build trust scores") from exc


@app.get("/api/v1/model/metrics")
@app.get("/api/ml/performance")
async def get_model_metrics() -> JSONResponse:
    try:
        return JSONResponse(content=build_model_metrics_payload())
    except Exception as exc:
        logger.exception("Failed to build model metrics")
        raise HTTPException(status_code=500, detail="Failed to build model metrics") from exc


@app.get("/api/rl/stats")
async def get_rl_stats() -> JSONResponse:
    try:
        return JSONResponse(content=rl_agent.stats())
    except Exception as exc:
        logger.exception("Failed to build RL stats")
        raise HTTPException(status_code=500, detail="Failed to build RL stats") from exc


@app.get("/api/rl/q-table")
async def get_q_table() -> JSONResponse:
    try:
        return JSONResponse(content=rl_agent.q_table_summary())
    except Exception as exc:
        logger.exception("Failed to build RL q-table summary")
        raise HTTPException(status_code=500, detail="Failed to build RL q-table") from exc


@app.post("/api/rl/train")
async def train_rl(episodes: int = Query(default=200, ge=10, le=2000)) -> Dict[str, Any]:
    try:
        topology = get_current_topology()
        last_result = None
        for event in generate_training_events(topology, episodes):
            last_result = rl_agent.evaluate_transition(event, topology)
        return {"status": "trained", "episodes": episodes, "last_result": last_result, "stats": rl_agent.stats()}
    except Exception as exc:
        logger.exception("Failed to train RL agent")
        raise HTTPException(status_code=500, detail="Failed to train RL agent") from exc


@app.post("/api/ml/train")
async def train_ml() -> Dict[str, Any]:
    try:
        runtime_events = recent_runtime_documents(limit=400)
        training_result = ml_detector.train(runtime_events=runtime_events)
        return {
            "status": "retrained",
            "metrics": {
                **training_result["metrics"],
                "runtime_training_events": len(runtime_events),
                "rl_total_updates": rl_agent.stats()["total_updates"],
            },
        }
    except Exception as exc:
        logger.exception("Failed to retrain model metrics")
        raise HTTPException(status_code=500, detail="Failed to retrain ML metrics") from exc


@app.post("/api/detect")
async def detect_runtime_telemetry(request: Request) -> Dict[str, Any]:
    try:
        payload = await request.json()
        normalized_payload = normalize_trigger_payload_shape(payload)
        _, detection, risk = classify_payload_with_ml(normalized_payload)
        return {"status": "classified", "detection": detection, "risk": risk}
    except (HTTPException, RequestValidationError):
        raise
    except Exception as exc:
        logger.exception("Failed to classify telemetry payload")
        raise HTTPException(status_code=500, detail="Failed to classify telemetry payload") from exc


@app.get("/api/honeypot/stats")
async def get_honeypot_stats() -> JSONResponse:
    try:
        return JSONResponse(content=build_honeypot_stats_payload())
    except Exception as exc:
        logger.exception("Failed to build honeypot stats")
        raise HTTPException(status_code=500, detail="Failed to build honeypot stats") from exc


@app.get("/api/honeypot/captures")
async def get_honeypot_captures() -> JSONResponse:
    try:
        return JSONResponse(content=build_honeypot_captures_payload())
    except Exception as exc:
        logger.exception("Failed to build honeypot captures")
        raise HTTPException(status_code=500, detail="Failed to build honeypot captures") from exc


@app.get("/api/redteam/scenarios")
async def get_redteam_scenarios() -> JSONResponse:
    try:
        return JSONResponse(content=build_red_team_scenarios_payload())
    except Exception as exc:
        logger.exception("Failed to build red-team scenarios")
        raise HTTPException(status_code=500, detail="Failed to build red-team scenarios") from exc


@app.get("/api/redteam/simulate")
async def simulate_redteam_preview() -> JSONResponse:
    try:
        return JSONResponse(content=build_single_simulation_preview())
    except Exception as exc:
        logger.exception("Failed to build red-team preview")
        raise HTTPException(status_code=500, detail="Failed to build red-team preview") from exc


@app.post("/api/redteam/run-campaign")
async def run_redteam_campaign() -> JSONResponse:
    try:
        return JSONResponse(content=build_red_team_campaign_payload())
    except Exception as exc:
        logger.exception("Failed to build red-team campaign payload")
        raise HTTPException(status_code=500, detail="Failed to build campaign payload") from exc


@app.post("/api/v1/simulation/trigger")
async def trigger_simulation(request: Request) -> Dict[str, Any]:
    try:
        raw_body = await request.body()

        raw_text = raw_body.decode("utf-8", errors="replace")
        if not raw_text.strip():
            raise RequestValidationError(
                [
                    {
                        "type": "missing",
                        "loc": ("body",),
                        "msg": "Request body is empty",
                        "input": raw_text,
                    }
                ],
                body=raw_text,
            )

        try:
            parsed_payload = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise RequestValidationError(
                [
                    {
                        "type": "json_invalid",
                        "loc": ("body",),
                        "msg": f"Invalid JSON at character {exc.pos}: {exc.msg}",
                        "input": raw_text,
                    }
                ],
                body=raw_text,
            ) from exc

        normalized_payload = normalize_trigger_payload_shape(parsed_payload)
        SimulationTriggerRequest.model_validate(normalized_payload)
        topology = ensure_live_topology_entities(normalized_payload)
        event, detection, risk, rl_result, runtime_document = process_runtime_payload(normalized_payload, topology)
        stored_document = persist_runtime_document(runtime_document)

        return {
            "status": "logged",
            "runtime_event_id": stored_document["runtime_event_id"],
            "insertion_id": stored_document["_id"],
            "ml_detection": detection,
            "risk": risk,
            "chosen_action": rl_result["action"],
            "decision_source": "topology_aware_deep_q_network",
            "reward": rl_result["reward"],
            "learning_update": rl_result["learning_update"],
            "xai": rl_result["xai"],
            "containment": stored_document.get("containment"),
            "runtime_document": stored_document,
            "topology_summary": build_network_graph_payload()["summary"],
        }
    except (HTTPException, RequestValidationError):
        raise
    except ValidationError as exc:
        raise RequestValidationError(exc.errors(), body="simulation_trigger") from exc
    except Exception as exc:
        logger.exception("Failed to process simulation trigger")
        raise HTTPException(status_code=500, detail="Failed to process simulation trigger") from exc


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
