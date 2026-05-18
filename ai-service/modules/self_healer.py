"""Self-Healing System — deterministic safe-state verification and recovery."""

import uuid
from datetime import datetime
from typing import Any, Callable, Dict, List


class SelfHealingSystem:
    def __init__(self, safe_risk_threshold: float = 0.2, required_safe_seconds: int = 30):
        self.safe_risk_threshold = safe_risk_threshold
        self.required_safe_seconds = required_safe_seconds
        self.total_healed = 0
        self.heal_log: List[Dict[str, Any]] = []
        self.active_sessions: Dict[str, Dict[str, Any]] = {}

    def restore_node(self, request: Dict[str, Any]) -> Dict[str, Any]:
        node_id = request.get("node_id", "unknown")
        attack_type = request.get("attack_type", "unknown")
        services = request.get("affected_services", [])
        target_ip = request.get("target_ip") or request.get("source_ip")
        entity_context = request.get("entity_context", {})
        containment_action = request.get("containment_action", "block_ip")

        session_id = str(uuid.uuid4())[:12]
        session = {
            "heal_id": session_id,
            "node_id": node_id,
            "target_ip": target_ip,
            "attack_type": attack_type,
            "containment_action": containment_action,
            "steps_executed": self._generate_heal_steps(attack_type, services),
            "services_restored": services,
            "status": "verifying_safe_state",
            "rollback_performed": False,
            "safe_state_verified": False,
            "consecutive_safe_seconds": 0,
            "last_risk_score": None,
            "started_at": datetime.utcnow().isoformat(),
            "updated_at": datetime.utcnow().isoformat(),
            "entity_context": entity_context,
            "verification_history": [],
        }
        self.active_sessions[session_id] = session
        return dict(session)

    def evaluate_active_sessions(
        self,
        verifier: Callable[[Dict[str, Any]], Dict[str, Any]],
        unblock_callback: Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        healed_results: List[Dict[str, Any]] = []

        for session_id, session in list(self.active_sessions.items()):
            if session.get("status") != "verifying_safe_state":
                continue

            verification = verifier(session) or {}
            risk_score = float(verification.get("risk_score", 1.0))
            is_safe = risk_score < self.safe_risk_threshold

            if is_safe:
                session["consecutive_safe_seconds"] += 1
            else:
                session["consecutive_safe_seconds"] = 0

            session["last_risk_score"] = round(risk_score, 4)
            session["updated_at"] = datetime.utcnow().isoformat()
            session["verification_history"].append(
                {
                    "timestamp": session["updated_at"],
                    "risk_score": round(risk_score, 4),
                    "is_safe": is_safe,
                }
            )
            session["verification_history"] = session["verification_history"][-self.required_safe_seconds :]

            if session["consecutive_safe_seconds"] >= self.required_safe_seconds:
                release_result = unblock_callback(session, verification) or {}
                healed = self._finalize_heal(session, verification, release_result)
                healed_results.append(healed)
                del self.active_sessions[session_id]

        return healed_results

    def _finalize_heal(
        self,
        session: Dict[str, Any],
        verification: Dict[str, Any],
        release_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        finished_at = datetime.utcnow().isoformat()
        started_at = datetime.fromisoformat(session["started_at"])
        ended_at = datetime.fromisoformat(finished_at)
        result = {
            **session,
            "status": "HEALED",
            "safe_state_verified": True,
            "rollback_performed": True,
            "last_risk_score": round(float(verification.get("risk_score", 0.0)), 4),
            "verification_summary": verification,
            "release_result": release_result,
            "duration_seconds": int((ended_at - started_at).total_seconds()),
            "timestamp": finished_at,
        }
        self.total_healed += 1
        self.heal_log.append(result)
        return result

    def _generate_heal_steps(self, attack_type: str, services: List[str]) -> List[str]:
        base = [
            "Snapshot current state",
            "Contain malicious activity",
            "Rotate credentials",
            "Begin safe-state verification loop",
        ]
        normalized = attack_type.lower()
        if normalized in {"ransomware"}:
            base += ["Restore from clean backup", "Rebuild encryption keys", "Scan for persistence"]
        elif normalized in {"lateral_movement", "lateral_move_wmi"}:
            base += ["Revoke all active sessions", "Reset service accounts", "Audit file permissions"]
        elif normalized in {"data_exfiltration", "credential_theft"}:
            base += ["Block outbound connections", "Audit data access logs", "Notify DLP team"]
        base += [f"Restart service: {s}" for s in services]
        base.append("Verify system integrity")
        return base

    def get_status(self) -> Dict[str, Any]:
        return {
            "total_healed": self.total_healed,
            "active_verifications": list(self.active_sessions.values()),
            "recent": self.heal_log[-5:],
            "safe_risk_threshold": self.safe_risk_threshold,
            "required_safe_seconds": self.required_safe_seconds,
        }
