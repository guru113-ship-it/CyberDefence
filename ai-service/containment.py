"""
Containment orchestration and autonomous self-healing for ALMCE.
"""

from __future__ import annotations

import json
import logging
import platform
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional


logger = logging.getLogger("axiom.ai_service.containment")


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ContainmentManager:
    def __init__(
        self,
        cooldown_seconds: int = 30,
        heal_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
        state_path: Optional[str] = None,
    ) -> None:
        self.cooldown_seconds = int(cooldown_seconds)
        self.heal_callback = heal_callback
        self.state_path = Path(state_path) if state_path else Path(__file__).resolve().parent / "containment_state.json"
        self._lock = threading.RLock()
        self._running = False
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._timers: Dict[str, threading.Timer] = {}

    def start(self) -> None:
        with self._lock:
            if self._running:
                return
            self._load_state_locked()
            self._running = True
            for session_key in list(self._sessions.keys()):
                self._arm_timer_locked(session_key)
        logger.info("Recovery controller online")

    def stop(self) -> None:
        with self._lock:
            self._running = False
            self._save_state_locked()
            timers = list(self._timers.values())
            self._timers.clear()
        for timer in timers:
            timer.cancel()

    def execute_containment(
        self,
        action: str,
        source_ip: str,
        target_ip: str,
        target_os: str = "linux",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if action not in {"BLOCK_IP", "ISOLATE_NODE"}:
            return {
                "managed": False,
                "action": action,
                "status": "monitoring",
                "detail": "No containment workflow required for this action.",
            }

        session_key = self._session_key(action, source_ip, target_ip)
        apply_command = self._build_apply_command(action, source_ip, target_ip, target_os)
        recovery_command = self._build_recovery_command(action, source_ip, target_ip, target_os)
        apply_result = self._run_command(apply_command)

        session = {
            "managed": True,
            "session_id": f"heal-{uuid.uuid4().hex[:12]}",
            "session_key": session_key,
            "action": action,
            "source_ip": source_ip,
            "target_ip": target_ip,
            "target_os": target_os,
            "status": "contained",
            "command_applied": bool(apply_result["success"]),
            "apply_command": apply_command,
            "recovery_command": recovery_command,
            "apply_result": apply_result,
            "recovery_result": None,
            "recovery_command_executed": False,
            "started_at": utcnow_iso(),
            "healed_at": None,
            "last_malicious_seen": time.time(),
            "last_attack_type": metadata.get("attack_type") if metadata else None,
            "metadata": metadata or {},
        }

        with self._lock:
            existing_timer = self._timers.pop(session_key, None)
            if existing_timer:
                existing_timer.cancel()
            self._sessions[session_key] = session
            self._arm_timer_locked(session_key)
            self._save_state_locked()

        logger.info(
            "Containment action=%s source=%s target=%s applied=%s",
            action,
            source_ip,
            target_ip,
            apply_result["success"],
        )
        return self._public_session(session)

    def observe_threat(self, source_ip: str, target_ip: str, attack_type: str) -> None:
        now = time.time()
        touched = []
        with self._lock:
            for session_key, session in self._sessions.items():
                if session["source_ip"] == source_ip or session["target_ip"] == target_ip:
                    session["last_malicious_seen"] = now
                    session["last_attack_type"] = attack_type
                    session["target_ip"] = target_ip or session["target_ip"]
                    self._arm_timer_locked(session_key)
                    touched.append(session_key)
            if touched:
                self._save_state_locked()
        if touched:
            logger.info(
                "Cooldown reset for %s after %s activity. active_sessions=%s",
                source_ip,
                attack_type,
                len(touched),
            )

    def active_sessions(self) -> Dict[str, Any]:
        with self._lock:
            return {"sessions": [self._public_session(session) for session in self._sessions.values()]}

    def _session_key(self, action: str, source_ip: str, target_ip: str) -> str:
        if action == "BLOCK_IP":
            return f"{action}:{source_ip}"
        return f"{action}:{target_ip}"

    def _arm_timer_locked(self, session_key: str, delay_seconds: Optional[float] = None) -> None:
        timer = self._timers.pop(session_key, None)
        if timer:
            timer.cancel()
        if not self._running:
            return
        session = self._sessions.get(session_key)
        if not session:
            return
        remaining = delay_seconds
        if remaining is None:
            silence = max(0.0, time.time() - float(session.get("last_malicious_seen", time.time())))
            remaining = max(0.1, self.cooldown_seconds - silence)
        timer = threading.Timer(max(0.1, float(remaining)), self._heal_if_quiet, args=(session_key,))
        timer.daemon = True
        self._timers[session_key] = timer
        timer.start()

    def _heal_if_quiet(self, session_key: str) -> None:
        callback_payload: Optional[Dict[str, Any]] = None

        with self._lock:
            if not self._running:
                return

            session = self._sessions.get(session_key)
            if not session:
                return

            silence = time.time() - float(session["last_malicious_seen"])
            if silence < self.cooldown_seconds:
                self._arm_timer_locked(session_key)
                return

            recovery_result = self._run_command(session["recovery_command"])
            session["recovery_result"] = recovery_result
            session["recovery_command_executed"] = True
            session["healed_at"] = utcnow_iso()
            session["status"] = "healed"
            callback_payload = dict(session)

            timer = self._timers.pop(session_key, None)
            if timer:
                timer.cancel()
            self._sessions.pop(session_key, None)
            self._save_state_locked()

        if callback_payload:
            logger.info("Self-healing window satisfied. Recovery command executed")

        if callback_payload and self.heal_callback:
            self.heal_callback(callback_payload)

    def _run_command(self, command: str) -> Dict[str, Any]:
        try:
            completed = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=12,
            )
            stdout = completed.stdout.strip()
            stderr = completed.stderr.strip()
            logger.info(
                "Containment command rc=%s command=%s stdout=%s stderr=%s",
                completed.returncode,
                command,
                stdout[:240],
                stderr[:240],
            )
            return {
                "success": completed.returncode == 0,
                "command": command,
                "returncode": completed.returncode,
                "stdout": stdout[:1000],
                "stderr": stderr[:1000],
            }
        except Exception as exc:
            logger.exception("Containment command execution failure")
            return {
                "success": False,
                "command": command,
                "returncode": -1,
                "stdout": "",
                "stderr": str(exc),
            }

    def _build_apply_command(self, action: str, source_ip: str, target_ip: str, target_os: str) -> str:
        is_windows = str(target_os or "").lower().startswith("win") or platform.system().lower().startswith("win")
        if is_windows:
            if action == "BLOCK_IP":
                return (
                    f'netsh advfirewall firewall add rule name="ALMCE_BLOCK_{source_ip}" '
                    f'dir=in action=block remoteip={source_ip}'
                )
            return (
                f'netsh advfirewall firewall add rule name="ALMCE_ISOLATE_{target_ip}" '
                f'dir=out action=block remoteip={target_ip}'
            )

        if action == "BLOCK_IP":
            return f"iptables -I INPUT -s {source_ip} -j DROP"
        return f"iptables -I INPUT -s {target_ip} -j DROP && iptables -I OUTPUT -d {target_ip} -j DROP"

    def _build_recovery_command(self, action: str, source_ip: str, target_ip: str, target_os: str) -> str:
        is_windows = str(target_os or "").lower().startswith("win") or platform.system().lower().startswith("win")
        if is_windows:
            if action == "BLOCK_IP":
                return f'netsh advfirewall firewall delete rule name="ALMCE_BLOCK_{source_ip}"'
            return f'netsh advfirewall firewall delete rule name="ALMCE_ISOLATE_{target_ip}"'

        if action == "BLOCK_IP":
            return f"iptables -D INPUT -s {source_ip} -j DROP || iptables -F"
        return (
            f"iptables -D INPUT -s {target_ip} -j DROP || true; "
            f"iptables -D OUTPUT -d {target_ip} -j DROP || iptables -F"
        )

    def _public_session(self, session: Dict[str, Any]) -> Dict[str, Any]:
        now = time.time()
        remaining = max(0, self.cooldown_seconds - int(now - float(session["last_malicious_seen"])))
        public_session = dict(session)
        public_session["seconds_until_heal"] = remaining
        return public_session

    def _load_state_locked(self) -> None:
        if not self.state_path.exists():
            return
        try:
            payload = json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("Failed to load containment state file %s: %s", self.state_path, exc)
            return

        sessions = payload.get("sessions") if isinstance(payload, dict) else None
        if not isinstance(sessions, list):
            return

        restored_sessions: Dict[str, Dict[str, Any]] = {}
        now = time.time()
        for session in sessions:
            if not isinstance(session, dict):
                continue
            session_key = str(session.get("session_key") or "")
            if not session_key:
                continue
            last_seen = float(session.get("last_malicious_seen", now))
            elapsed = max(0.0, now - last_seen)
            if elapsed >= self.cooldown_seconds:
                last_seen = now - max(0.0, self.cooldown_seconds - 0.1)
            restored_sessions[session_key] = {
                **session,
                "last_malicious_seen": last_seen,
                "status": session.get("status") or "contained",
            }

        self._sessions = restored_sessions
        logger.info("Restored %s containment sessions from %s", len(restored_sessions), self.state_path)

    def _save_state_locked(self) -> None:
        serializable_sessions = []
        for session in self._sessions.values():
            serializable_sessions.append(
                {
                    key: value
                    for key, value in session.items()
                    if key not in {"apply_result", "recovery_result"}
                }
            )

        payload = {
            "saved_at": utcnow_iso(),
            "cooldown_seconds": self.cooldown_seconds,
            "sessions": serializable_sessions,
        }
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.state_path.with_suffix(".tmp")
            tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            tmp_path.replace(self.state_path)
        except Exception as exc:
            logger.warning("Failed to persist containment state file %s: %s", self.state_path, exc)
