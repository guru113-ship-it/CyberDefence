"""Pure aggregation helpers for the unified Axiom Defense overview.

The module deliberately has no FastAPI or MongoDB imports so KPI calculations
can be unit tested with controlled fixtures. Runtime records are the source of
truth; this module never manufactures nodes, events, or activity.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

WINDOW_OPTIONS: Dict[str, Dict[str, Any]] = {
    "1h": {"label": "Last 1 hour", "seconds": 3600, "bucket_seconds": 300},
    "6h": {"label": "Last 6 hours", "seconds": 21600, "bucket_seconds": 1800},
    "24h": {"label": "Last 24 hours", "seconds": 86400, "bucket_seconds": 3600},
    "7d": {"label": "Last 7 days", "seconds": 604800, "bucket_seconds": 21600},
}
DEFAULT_RANGE = "24h"
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIRMED_BLOCK_ACTIONS = {"BLOCK_IP", "ISOLATE_NODE"}
HEALED_STATES = {"system healed", "healed", "resolved"}
UNHEALTHY_NODE_STATES = {"active_attack", "isolated", "blocked"}
ATTACKER_TYPES = {"attacker", "threat_actor", "red_team"}
EXTERNAL_ZONES = {"internet", "external", "transit"}
HONEYPOT_TYPES = {"honeypot", "deception", "decoy"}
HONEYPOT_ZONES = {"deception", "honeypot"}


def _safe_float(value: Any, default: Optional[float] = None) -> Optional[float]:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    if parsed != parsed:  # NaN
        return default
    return parsed


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value).strip()


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def parse_timestamp(value: Any) -> Optional[datetime]:
    """Parse runtime timestamps defensively and normalise to aware UTC."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)):
        try:
            parsed = datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    else:
        raw = _text(value)
        if not raw:
            return None
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def event_timestamp(document: Dict[str, Any]) -> Optional[datetime]:
    return parse_timestamp(
        document.get("observed_at")
        or document.get("timestamp")
        or document.get("stored_at")
    )


def resolve_window(range_key: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    key = range_key if range_key in WINDOW_OPTIONS else DEFAULT_RANGE
    config = WINDOW_OPTIONS[key]
    end = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    start = end - timedelta(seconds=config["seconds"])
    return {
        "key": key,
        "label": config["label"],
        "seconds": config["seconds"],
        "bucket_seconds": config["bucket_seconds"],
        "start": start,
        "end": end,
        "previous_start": start - timedelta(seconds=config["seconds"]),
        "previous_end": start,
        "start_iso": start.isoformat(),
        "end_iso": end.isoformat(),
    }


def _containment_payload(document: Dict[str, Any]) -> Dict[str, Any]:
    containment = _dict(document.get("containment"))
    apply_result = _dict(containment.get("apply_result"))
    recovery_result = _dict(containment.get("recovery_result"))
    return {
        "managed": _as_bool(containment.get("managed")),
        "action": _text(containment.get("action") or document.get("action_raw") or document.get("action")).upper(),
        "status": _text(containment.get("status") or document.get("system_state") or "unknown").lower(),
        "command_applied": _as_bool(containment.get("command_applied")) or _as_bool(apply_result.get("success")),
        "apply_success": _as_bool(apply_result.get("success")),
        "apply_detail": _text(apply_result.get("detail") or apply_result.get("stderr")),
        "session_id": containment.get("session_id"),
        "healed_at": containment.get("healed_at"),
        "recovery_executed": _as_bool(containment.get("recovery_command_executed")) or bool(recovery_result),
    }


def is_confirmed_block(document: Dict[str, Any]) -> bool:
    """A block only counts when a containment command was actually applied."""
    if document.get("outcome") == "demo_proposal":
        return False
    containment = _containment_payload(document)
    return bool(
        containment["managed"]
        and containment["command_applied"]
        and containment["action"] in CONFIRMED_BLOCK_ACTIONS
    )


def is_attack_event(document: Dict[str, Any]) -> bool:
    if "is_attack" in document:
        return _as_bool(document.get("is_attack"))
    detection = _dict(document.get("detection"))
    if "is_attack" in detection:
        return _as_bool(detection.get("is_attack"))
    if document.get("traffic_profile"):
        return _text(document["traffic_profile"]).lower() == "malicious"
    return _text(document.get("attack_type")).lower() not in {"", "benign", "normal", "benign_traffic"}


def is_simulated_event(document: Dict[str, Any]) -> bool:
    if document.get("provenance"):
        return document.get("provenance") == "synthetic"
    return bool(
        document.get("campaign_id")
        or _text(document.get("event_kind")).lower() == "simulation_trigger"
    )


def _event_facts(document: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    timestamp = event_timestamp(document)
    if timestamp is None:
        return None

    detection = _dict(document.get("detection"))
    risk = _dict(document.get("risk"))
    xai = _dict(document.get("xai")) or _dict(risk.get("explanation_object"))
    rl_action = _dict(document.get("rl_action"))
    containment = _containment_payload(document)
    event_id = _text(document.get("runtime_event_id") or document.get("event_id") or document.get("_id"))
    src_ip = _text(document.get("src_ip") or document.get("source_ip"))
    dst_ip = _text(document.get("dst_ip") or document.get("target_ip"))
    target_node_id = _text(document.get("target_node_id") or dst_ip)
    attack_type = _text(document.get("attack_type") or detection.get("attack_type"), "unknown")
    severity = _text(document.get("severity") or detection.get("severity") or risk.get("level"), "medium").lower()
    system_state = _text(document.get("system_state") or containment.get("status"), "Monitoring")
    action = _text(
        document.get("action_raw")
        or document.get("action")
        or rl_action.get("name")
        or containment.get("action"),
        "monitor",
    )
    reason = _text(
        document.get("response_reason")
        or xai.get("summary")
        or rl_action.get("reason")
        or risk.get("explanation")
    )
    node_ids = sorted({node_id for node_id in (src_ip, dst_ip, target_node_id) if node_id})
    confirmed_block = is_confirmed_block(document)
    attack = is_attack_event(document)
    timestamp_iso = timestamp.isoformat()

    alert = None
    if attack:
        alert = {
            "alert_id": event_id or timestamp_iso,
            "timestamp": timestamp_iso,
            "title": f"{attack_type.replace('_', ' ').upper()} DETECTED",
            "severity": severity,
            "status": "resolved" if system_state.lower() in HEALED_STATES else "blocked" if confirmed_block else "active",
            "action_taken": action.upper(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "attack_type": attack_type,
            "is_simulated": is_simulated_event(document),
        }

    return {
        "id": event_id or timestamp_iso,
        "timestamp": timestamp,
        "timestamp_iso": timestamp_iso,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "target_node_id": target_node_id,
        "node_ids": node_ids,
        "attack_type": attack_type,
        "severity": severity if severity in SEVERITY_ORDER else "medium",
        "is_attack": attack,
        "is_simulated": is_simulated_event(document),
        "confirmed_block": confirmed_block,
        "containment": containment,
        "system_state": system_state,
        "status": system_state.lower(),
        "action": action,
        "reason": reason,
        "risk_score": _safe_float(risk.get("score")),
        "risk_level": _text(risk.get("level") or severity).lower(),
        "confidence": _safe_float(detection.get("confidence") if detection else document.get("confidence")),
        "attack_probability": _safe_float(detection.get("attack_probability")),
        "reward": _safe_float(document.get("reward") or document.get("reward_signal")),
        "mitre_id": _text(document.get("mitre_id")),
        "stage": _text(document.get("stage")),
        "campaign_id": _text(document.get("campaign_id")) or None,
        "target_label": _text(document.get("target_label") or target_node_id),
        "target_zone": _text(document.get("target_zone")),
        "alert": alert,
        "raw": document,
    }


def _incident_key(fact: Dict[str, Any]) -> str:
    if fact.get("campaign_id"):
        return f"campaign:{fact['campaign_id']}"
    return f"flow:{fact.get('src_ip') or 'unknown'}->{fact.get('dst_ip') or 'unknown'}"


def build_incidents(facts: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Group attack events by campaign (or flow) and follow the existing lifecycle.

    The runtime's lifecycle is Monitoring/Contained -> System Healed. An incident
    remains active while its newest recorded attack state is not healed.
    """
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for fact in facts:
        if fact["is_attack"]:
            grouped[_incident_key(fact)].append(fact)

    incidents: List[Dict[str, Any]] = []
    for key, items in grouped.items():
        ordered = sorted(items, key=lambda item: item["timestamp"])
        latest = ordered[-1]
        healed = (
            latest["status"] in HEALED_STATES
            or latest["containment"].get("status") in HEALED_STATES
        )
        if healed:
            continue
        node_ids = sorted({node_id for item in ordered for node_id in item["node_ids"]})
        attack_types = sorted({item["attack_type"] for item in ordered})
        max_severity = max((item["severity"] for item in ordered), key=lambda value: SEVERITY_ORDER.get(value, 0))
        blocked_count = sum(1 for item in ordered if item["confirmed_block"])
        incidents.append(
            {
                "incident_id": key,
                "title": f"{latest['attack_type'].replace('_', ' ').title()} incident",
                "campaign_id": latest.get("campaign_id"),
                "src_ip": latest.get("src_ip"),
                "dst_ip": latest.get("dst_ip"),
                "node_ids": node_ids,
                "severity": max_severity,
                "status": latest.get("system_state") or "Monitoring",
                "action": latest.get("action"),
                "active": True,
                "simulated": any(item["is_simulated"] for item in ordered),
                "first_seen": ordered[0]["timestamp_iso"],
                "last_seen": latest["timestamp_iso"],
                "event_count": len(ordered),
                "blocked_count": blocked_count,
                "attack_types": attack_types[:5],
                "risk_score": max(
                    (item["risk_score"] for item in ordered if item["risk_score"] is not None),
                    default=None,
                ),
                "reason": latest.get("reason") or "",
            }
        )
    return sorted(incidents, key=lambda item: item["last_seen"], reverse=True)


def build_timeline(facts: Iterable[Dict[str, Any]], window: Dict[str, Any]) -> List[Dict[str, Any]]:
    bucket_seconds = int(window["bucket_seconds"])
    start = window["start"]
    end = window["end"]
    total_seconds = max(1, int((end - start).total_seconds()))
    bucket_count = max(1, (total_seconds + bucket_seconds - 1) // bucket_seconds)
    buckets = []
    for index in range(bucket_count):
        bucket_start = start + timedelta(seconds=index * bucket_seconds)
        buckets.append(
            {
                "timestamp": bucket_start.isoformat(),
                "label": bucket_start.strftime("%H:%M") if window["key"] != "7d" else bucket_start.strftime("%b %d %H:%M"),
                "events": 0,
                "attacks": 0,
                "blocked": 0,
            }
        )
    for fact in facts:
        offset = int((fact["timestamp"] - start).total_seconds())
        index = min(len(buckets) - 1, max(0, offset // bucket_seconds))
        bucket = buckets[index]
        bucket["events"] += 1
        if fact["is_attack"]:
            bucket["attacks"] += 1
        if fact["confirmed_block"]:
            bucket["blocked"] += 1
    return buckets


def build_topology_health(graph: Dict[str, Any]) -> Dict[str, Any]:
    nodes = graph.get("nodes") if isinstance(graph.get("nodes"), list) else []
    managed = []
    compromised = []
    suspected = []
    honeypots = []
    active_attacks = []
    healthy_nodes = []

    for node in nodes:
        node = _dict(node)
        node_type = _text(node.get("type") or node.get("role")).lower()
        zone = _text(node.get("zone")).lower()
        status = _text(node.get("status") or "healthy").lower()
        health = _safe_float(node.get("health"), 0.0) or 0.0
        is_managed = zone not in EXTERNAL_ZONES and node_type not in ATTACKER_TYPES
        is_honeypot = node_type in HONEYPOT_TYPES or zone in HONEYPOT_ZONES

        if is_managed:
            managed.append(node)
        if is_honeypot:
            honeypots.append(node)
        if status == "active_attack":
            compromised.append(node)
            active_attacks.append(node)
        elif status == "isolated":
            active_attacks.append(node)
        if _as_bool(node.get("forecast_hot")) and status != "active_attack":
            suspected.append(node)
        if is_managed and status not in UNHEALTHY_NODE_STATES and health >= 0.7:
            healthy_nodes.append(node)

    return {
        "total_nodes": len(nodes),
        "managed_nodes": len(managed),
        "healthy_nodes": len(healthy_nodes),
        "compromised_nodes": len(compromised),
        "suspected_nodes": len(suspected),
        "active_attack_nodes": len(active_attacks),
        "honeypot_nodes": len(honeypots),
        "isolated_nodes": sum(1 for node in managed if _text(node.get("status")).lower() == "isolated"),
        "healthy_node_ids": [str(node.get("id")) for node in healthy_nodes],
        "compromised_node_ids": [str(node.get("id")) for node in compromised],
        "suspected_node_ids": [str(node.get("id")) for node in suspected],
        "definition": "Managed nodes excluding attacker and external-zone entities, with graph status not active_attack/isolated/blocked and health >= 0.70.",
    }


def _trend(current: int, previous: int, previous_available: bool) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not previous_available or previous <= 0:
        return None, "No comparable prior-period records."
    change = ((current - previous) / previous) * 100.0
    return (
        {
            "previous": previous,
            "delta": current - previous,
            "percentage": round(change, 1),
            "direction": "up" if change > 0 else "down" if change < 0 else "flat",
        },
        None,
    )


def _kpi(
    *,
    value: Any,
    display: str,
    available: bool,
    definition: str,
    source: str,
    status: str = "neutral",
    unit: str = "count",
    trend: Optional[Dict[str, Any]] = None,
    trend_reason: Optional[str] = None,
    caveat: str = "",
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    payload = {
        "value": value if available else None,
        "display": display if available else "Unavailable",
        "available": available,
        "definition": definition,
        "source": source,
        "status": status,
        "unit": unit,
        "trend": trend if available else None,
        "trend_reason": trend_reason,
        "caveat": caveat,
    }
    if extra:
        payload.update(extra)
    return payload


def _format_count(value: int) -> str:
    return f"{int(value):,}"


def _serialise_event(fact: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "event_id": fact["id"],
        "runtime_event_id": fact["id"],
        "src_port": fact["raw"].get("src_port"),
        "dst_port": fact["raw"].get("dst_port"),
        "protocol": fact["raw"].get("protocol"),
        "provenance": fact["raw"].get("provenance", "legacy"),
        "outcome": fact["raw"].get("outcome", "unknown"),
        "observed_at": fact["timestamp_iso"],
        "timestamp": fact["timestamp_iso"],
        "src_ip": fact.get("src_ip") or "",
        "dst_ip": fact.get("dst_ip") or "",
        "node_ids": fact.get("node_ids") or [],
        "target_node_id": fact.get("target_node_id") or "",
        "target_label": fact.get("target_label") or "",
        "attack_type": fact.get("attack_type") or "unknown",
        "severity": fact.get("severity") or "medium",
        "is_attack": bool(fact.get("is_attack")),
        "is_simulated": bool(fact.get("is_simulated")),
        "confirmed_block": bool(fact.get("confirmed_block")),
        "system_state": fact.get("system_state") or "Monitoring",
        "action": fact.get("action") or "monitor",
        "reason": fact.get("reason") or "",
        "risk_score": fact.get("risk_score"),
        "risk_level": fact.get("risk_level") or "",
        "confidence": fact.get("confidence"),
        "attack_probability": fact.get("attack_probability"),
        "mitre_id": fact.get("mitre_id") or "",
        "stage": fact.get("stage") or "",
        "campaign_id": fact.get("campaign_id"),
        "containment": fact.get("containment") or {},
        "alert": fact.get("alert"),
    }


def serialise_session(session: Dict[str, Any]) -> Dict[str, Any]:
    apply_result = _dict(session.get("apply_result"))
    return {
        "session_id": session.get("session_id"),
        "action": _text(session.get("action")).upper(),
        "source_ip": _text(session.get("source_ip")),
        "target_ip": _text(session.get("target_ip")),
        "status": _text(session.get("status"), "contained"),
        "command_applied": _as_bool(session.get("command_applied")) or _as_bool(apply_result.get("success")),
        "started_at": session.get("started_at"),
        "healed_at": session.get("healed_at"),
        "seconds_until_heal": _safe_int(session.get("seconds_until_heal")),
        "attack_type": _text((_dict(session.get("metadata"))).get("attack_type")),
    }


def build_overview_summary(
    *,
    documents: Iterable[Dict[str, Any]],
    graph: Optional[Dict[str, Any]] = None,
    rl_stats: Optional[Dict[str, Any]] = None,
    model_metrics: Optional[Dict[str, Any]] = None,
    active_sessions: Optional[Iterable[Dict[str, Any]]] = None,
    range_key: str = DEFAULT_RANGE,
    now: Optional[datetime] = None,
    recent_event_limit: int = 120,
    recent_alert_limit: int = 60,
    recent_decision_limit: int = 40,
    sample_limit: Optional[int] = None,
    runtime_store_available: bool = True,
) -> Dict[str, Any]:
    graph = _dict(graph)
    rl_stats = _dict(rl_stats)
    model_metrics = _dict(model_metrics)
    sessions = [serialise_session(item) for item in (active_sessions or []) if isinstance(item, dict)]
    window = resolve_window(range_key, now=now)
    records = list(documents or [])
    facts = [fact for fact in (_event_facts(document) for document in records) if fact]
    undated_records = len(records) - len(facts)
    current = [
        fact
        for fact in facts
        if window["start"] <= fact["timestamp"] <= window["end"]
    ]
    previous = [
        fact
        for fact in facts
        if window["previous_start"] <= fact["timestamp"] < window["previous_end"]
    ]
    current.sort(key=lambda item: item["timestamp"], reverse=True)
    previous.sort(key=lambda item: item["timestamp"], reverse=True)

    current_incidents = build_incidents(current)
    previous_incidents = build_incidents(previous)
    topology_health = build_topology_health(graph)
    attack_facts = [fact for fact in current if fact["is_attack"]]
    blocked_facts = [fact for fact in current if fact["confirmed_block"]]
    attack_distribution = defaultdict(int)
    severity_distribution = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for fact in current:
        severity_distribution[fact["severity"]] = severity_distribution.get(fact["severity"], 0) + 1
        if fact["is_attack"]:
            attack_distribution[fact["attack_type"]] += 1

    events_trend, events_trend_reason = _trend(
        len(current), len(previous), bool(previous)
    )
    blocked_trend, blocked_trend_reason = _trend(
        len(blocked_facts),
        sum(1 for fact in previous if fact["confirmed_block"]),
        bool(previous),
    )
    incident_trend, incident_trend_reason = _trend(
        len(current_incidents), len(previous_incidents), bool(previous)
    )

    reason = "" if runtime_store_available else "Runtime event store is unavailable and no cached records were found."
    events_kpi = _kpi(
        value=len(current),
        display=_format_count(len(current)),
        available=runtime_store_available,
        definition="Runtime telemetry records with a valid timestamp in the selected window.",
        source="MongoDB collection runtime_events",
        status="neutral",
        trend=events_trend,
        trend_reason=events_trend_reason or reason,
    )
    blocked_kpi = _kpi(
        value=len(blocked_facts),
        display=_format_count(len(blocked_facts)),
        available=runtime_store_available,
        definition="Attack events whose containment record reports an applied BLOCK_IP or ISOLATE_NODE command.",
        source="runtime_events.containment.command_applied",
        status="healthy" if blocked_facts else "neutral",
        trend=blocked_trend,
        trend_reason=blocked_trend_reason or reason,
        caveat="Policy decisions without an applied command are not counted.",
        extra={"attacks_detected": len(attack_facts)},
    )
    incidents_kpi = _kpi(
        value=len(current_incidents),
        display=_format_count(len(current_incidents)),
        available=runtime_store_available,
        definition="Attack groups (campaign_id when present, otherwise source-to-target flow) whose newest lifecycle state is not System Healed.",
        source="runtime_events.system_state and campaign_id",
        status="critical" if any(item["severity"] == "critical" for item in current_incidents) else "warning" if current_incidents else "healthy",
        trend=incident_trend,
        trend_reason=incident_trend_reason or reason,
        extra={"resolved_in_window": len(previous_incidents)},
    )

    detection_rate = _safe_float(model_metrics.get("recall"))
    detection_available = (
        _text(model_metrics.get("status")).lower() != "not_trained"
        and detection_rate is not None
    )
    runtime_samples = _safe_int(model_metrics.get("runtime_samples"))
    synthetic_samples = _safe_int(model_metrics.get("synthetic_samples"))
    detection_caveat = ""
    if detection_available and runtime_samples == 0:
        detection_caveat = "Holdout evaluation uses the synthetic baseline only; no runtime-labelled samples are available."
    elif detection_available:
        detection_caveat = f"Holdout evaluation includes {runtime_samples} runtime-labelled samples."
    detection_kpi = _kpi(
        value=detection_rate,
        display=f"{detection_rate * 100:.1f}%" if detection_rate is not None else "",
        available=detection_available,
        definition="Detection rate is the sklearn ensemble holdout recall: true positives divided by all labelled attack samples.",
        source="ai-service MLDetector holdout test set (runtime_events labels when present)",
        status="warning" if detection_available and runtime_samples == 0 else "healthy",
        unit="ratio",
        trend_reason="The model does not persist a time series of prior evaluation results.",
        caveat=detection_caveat,
        extra={
            "accuracy": _safe_float(model_metrics.get("ensemble_accuracy")),
            "precision": _safe_float(model_metrics.get("precision")),
            "f1_score": _safe_float(model_metrics.get("f1_score")),
            "test_samples": _safe_int(model_metrics.get("test_samples")),
            "runtime_samples": runtime_samples,
            "synthetic_samples": synthetic_samples,
        },
    )

    rl_decisions = _safe_int(rl_stats.get("total_decisions"))
    rl_updates = _safe_int(rl_stats.get("total_updates"))
    rl_accuracy = _safe_float(rl_stats.get("decision_accuracy"))
    rl_available = rl_decisions > 0 and rl_accuracy is not None
    rl_caveat = "Policy is untrained: zero gradient updates recorded." if rl_updates == 0 else ""
    rl_kpi = _kpi(
        value=rl_accuracy,
        display=f"{rl_accuracy * 100:.1f}%" if rl_available and rl_accuracy is not None else "",
        available=rl_available,
        definition="Share of recorded RL transitions with a positive reward signal (decision quality), not detection accuracy.",
        source="TopologyAwareRLAgent.stats(): decision_accuracy, total_decisions, total_updates",
        status="warning" if rl_available and rl_updates == 0 else "ai",
        unit="ratio",
        trend_reason="The agent exposes live counters but no historical rolling accuracy series.",
        caveat=rl_caveat,
        extra={
            "total_decisions": rl_decisions,
            "total_updates": rl_updates,
            "average_reward": _safe_float(rl_stats.get("average_reward")),
            "epsilon": _safe_float(rl_stats.get("epsilon")),
            "policy_trained": rl_updates > 0,
        },
    )

    healthy_available = topology_health["managed_nodes"] > 0
    healthy_kpi = _kpi(
        value=topology_health["healthy_nodes"],
        display=f"{topology_health['healthy_nodes']} / {topology_health['managed_nodes']}",
        available=healthy_available,
        definition=topology_health["definition"],
        source="/api/v1/network/graph nodes and health",
        status="critical" if topology_health["compromised_nodes"] else "warning" if topology_health["managed_nodes"] > topology_health["healthy_nodes"] else "healthy",
        trend_reason="No historical topology health snapshots are stored.",
        extra={
            "total_nodes": topology_health["total_nodes"],
            "managed_nodes": topology_health["managed_nodes"],
            "compromised_nodes": topology_health["compromised_nodes"],
            "suspected_nodes": topology_health["suspected_nodes"],
            "honeypot_nodes": topology_health["honeypot_nodes"],
            "isolated_nodes": topology_health["isolated_nodes"],
        },
    )

    warnings = []
    if not runtime_store_available:
        warnings.append(reason)
    if sample_limit and len(records) >= sample_limit:
        warnings.append(f"Overview aggregation used the most recent {sample_limit:,} runtime records; older events may be omitted.")
    if undated_records:
        warnings.append(f"{undated_records:,} runtime record(s) had no parseable timestamp and were excluded.")
    if detection_available and runtime_samples == 0:
        warnings.append("Detection rate is a synthetic holdout baseline; it is not a live production detection rate.")
    if rl_updates == 0:
        warnings.append("RL policy has no recorded learning updates yet.")
    if not topology_health["total_nodes"]:
        warnings.append("No topology nodes are available; healthy-node metrics are unavailable.")
    if blocked_facts and any(
        fact["containment"].get("managed") and not fact["containment"].get("command_applied")
        for fact in attack_facts
    ):
        warnings.append("Some containment actions were requested but not applied; they are excluded from Attacks Blocked.")

    blocked_paths = [
        session
        for session in sessions
        if session["command_applied"] and session["action"] in CONFIRMED_BLOCK_ACTIONS
    ]

    recent_events = [_serialise_event(fact) for fact in current[:recent_event_limit]]
    recent_alerts = [
        fact["alert"]
        for fact in current
        if fact["alert"] is not None
    ][:recent_alert_limit]
    recent_decisions = [
        {
            "simulated": fact["is_simulated"],
            "decision_id": fact["id"],
            "timestamp": fact["timestamp_iso"],
            "event_id": fact["id"],
            "action": fact.get("action") or "monitor",
            "attack_type": fact["attack_type"],
            "reason": fact.get("reason") or "",
            "reward_signal": fact.get("reward"),
            "confidence": fact.get("confidence"),
            "system_state": fact.get("system_state") or "Monitoring",
            "blocked": bool(fact.get("confirmed_block")),
            "node_ids": fact.get("node_ids") or [],
        }
        for fact in attack_facts[:recent_decision_limit]
    ]
    detection_outcomes = sum(
        1 for fact in current if fact.get("confidence") is not None
    )
    live_detection_coverage = (
        round(detection_outcomes / len(current), 4) if current else None
    )

    return {
        "generated_at": (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat(),
        "window": {
            "key": window["key"],
            "label": window["label"],
            "start": window["start_iso"],
            "end": window["end_iso"],
            "previous_start": window["previous_start"].isoformat(),
            "previous_end": window["previous_end"].isoformat(),
        },
        "range_options": [
            {"key": key, "label": config["label"]}
            for key, config in WINDOW_OPTIONS.items()
        ],
        "kpis": {
            "events_detected": events_kpi,
            "attacks_blocked": blocked_kpi,
            "active_incidents": incidents_kpi,
            "detection_rate": detection_kpi,
            "rl_performance": rl_kpi,
            "healthy_nodes": healthy_kpi,
        },
        "timeline": build_timeline(current, window),
        "attack_distribution": [
            {"name": name, "value": count}
            for name, count in sorted(attack_distribution.items(), key=lambda item: item[1], reverse=True)
        ],
        "severity_distribution": severity_distribution,
        "incidents": current_incidents[:12],
        "recent_events": recent_events,
        "recent_alerts": recent_alerts,
        "recent_decisions": recent_decisions,
        "active_sessions": sessions,
        "blocked_paths": blocked_paths,
        "topology_health": topology_health,
        "detection": {
            "live_outcomes": detection_outcomes,
            "live_coverage": live_detection_coverage,
            "evaluation": {
                "accuracy": _safe_float(model_metrics.get("ensemble_accuracy")),
                "precision": _safe_float(model_metrics.get("precision")),
                "recall": detection_rate,
                "f1_score": _safe_float(model_metrics.get("f1_score")),
                "test_samples": _safe_int(model_metrics.get("test_samples")),
                "runtime_samples": runtime_samples,
                "synthetic_samples": synthetic_samples,
            },
            "caveat": detection_caveat,
        },
        "rl": {
            "total_decisions": rl_decisions,
            "total_updates": rl_updates,
            "decision_accuracy": rl_accuracy,
            "average_reward": _safe_float(rl_stats.get("average_reward")),
            "epsilon": _safe_float(rl_stats.get("epsilon")),
            "policy_trained": rl_updates > 0,
        },
        "data_quality": {
            "runtime_store_available": runtime_store_available,
            "runtime_records_sampled": len(records),
            "runtime_records_in_window": len(current),
            "undated_records": undated_records,
            "event_sample_limit": sample_limit,
            "total_event_count": len(current),
            "warnings": warnings,
        },
        "sources": [
            "MongoDB runtime_events",
            "/api/v1/network/graph",
            "TopologyAwareRLAgent.stats()",
            "MLDetector.get_performance_metrics()",
            "ContainmentManager.active_sessions()",
        ],
    }
