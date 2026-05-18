"""
Runtime support utilities for resilient packet ingestion, persistence,
and Windows/Docker demo fallbacks.
"""

from __future__ import annotations

import json
import logging
import math
import os
import threading
import time
from collections import Counter
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

try:
    from pymongo import MongoClient
    from pymongo.errors import (
        ConfigurationError,
        ConnectionFailure,
        OperationFailure,
        PyMongoError,
        ServerSelectionTimeoutError,
    )
except ImportError:  # pragma: no cover - handled at runtime when dependency missing
    MongoClient = None
    ConfigurationError = ConnectionFailure = OperationFailure = PyMongoError = ServerSelectionTimeoutError = Exception

try:
    import redis
except ImportError:  # pragma: no cover - handled at runtime when dependency missing
    redis = None


logger = logging.getLogger(__name__)


def _ordered_candidates(configured: Optional[str], defaults: List[str]) -> List[str]:
    """Return unique connection candidates while preserving priority order."""
    candidates: List[str] = []
    seen = set()
    for value in [configured, *defaults]:
        if value and value not in seen:
            candidates.append(value)
            seen.add(value)
    return candidates


def _classify_mongo_error(exc: Exception) -> Dict[str, str]:
    message = str(exc)
    lower = message.lower()

    if isinstance(exc, ServerSelectionTimeoutError):
        if any(token in lower for token in ["getaddrinfo failed", "name or service not known", "nodename nor servname", "temporary failure in name resolution"]):
            error_type = "DNS Resolution Error"
        elif "connection refused" in lower:
            error_type = "Connection Refused"
        else:
            error_type = "Timeout"
    elif isinstance(exc, OperationFailure) and "auth" in lower:
        error_type = "Auth Failure"
    elif isinstance(exc, ConnectionFailure):
        error_type = "Connection Failure"
    elif isinstance(exc, ConfigurationError):
        error_type = "Configuration Error"
    else:
        error_type = exc.__class__.__name__

    return {"type": error_type, "detail": message}


class MongoRuntimeStoreError(RuntimeError):
    """Raised when MongoDB runtime persistence is required but unavailable."""


class MongoRuntimeStore:
    """MongoDB runtime store with startup validation and reconnect-on-write behavior."""

    def __init__(self, configured_uri: Optional[str] = None, db_name: str = "cyberdefense"):
        self.db_name = db_name
        self.collection_name = "runtime_events"
        self.uri: Optional[str] = None
        self.client = None
        self.database = None
        self.last_error: Optional[str] = None
        self.last_error_type: Optional[str] = None
        self.last_validation_at: Optional[str] = None
        self.validation_attempts: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self.candidates = _ordered_candidates(
            configured_uri,
            [
                f"mongodb://mongodb:27017/{db_name}",
                f"mongodb://localhost:27017/{db_name}",
                f"mongodb://127.0.0.1:27017/{db_name}",
            ],
        )

    def _disconnect_locked(self):
        if self.client:
            try:
                self.client.close()
            except Exception:
                pass
        self.client = None
        self.database = None
        self.uri = None

    def _build_client(self, uri: str):
        return MongoClient(
            uri,
            serverSelectionTimeoutMS=3000,
            connectTimeoutMS=3000,
            socketTimeoutMS=3000,
            uuidRepresentation="standard",
            appname="almce-ai-service",
        )

    def startup_validate(self) -> Dict[str, Any]:
        if MongoClient is None:
            self.last_error_type = "Dependency Error"
            self.last_error = "pymongo not installed"
            self.last_validation_at = datetime.utcnow().isoformat()
            logger.error("Mongo startup validation failed: pymongo is not installed.")
            return {
                "connected": False,
                "uri": None,
                "detail": self.last_error,
                "error_type": self.last_error_type,
                "attempts": [],
            }

        attempts: List[Dict[str, Any]] = []
        with self._lock:
            self._disconnect_locked()

            for candidate in self.candidates:
                try:
                    client = self._build_client(candidate)
                    client.admin.command("ping")
                    database = client[self.db_name]
                    database.command("ping")

                    self.client = client
                    self.database = database
                    self.uri = candidate
                    self.last_error = None
                    self.last_error_type = None
                    self.last_validation_at = datetime.utcnow().isoformat()
                    self.validation_attempts = attempts + [
                        {
                            "uri": candidate,
                            "ok": True,
                            "detail": "connected",
                            "validated_at": self.last_validation_at,
                        }
                    ]
                    logger.info("Mongo startup validation succeeded via %s", candidate)
                    return {
                        "connected": True,
                        "uri": candidate,
                        "detail": "connected",
                        "error_type": None,
                        "attempts": self.validation_attempts,
                    }
                except Exception as exc:  # pragma: no cover - runtime specific
                    classified = _classify_mongo_error(exc)
                    attempt = {
                        "uri": candidate,
                        "ok": False,
                        "detail": classified["detail"],
                        "error_type": classified["type"],
                        "validated_at": datetime.utcnow().isoformat(),
                    }
                    attempts.append(attempt)
                    logger.error(
                        "Mongo startup validation failed for %s [%s]: %s",
                        candidate,
                        classified["type"],
                        classified["detail"],
                    )

            self.last_validation_at = datetime.utcnow().isoformat()
            self.validation_attempts = attempts
            self.last_error_type = attempts[-1]["error_type"] if attempts else "Unknown Error"
            self.last_error = attempts[-1]["detail"] if attempts else "No MongoDB candidates configured"
            return {
                "connected": False,
                "uri": None,
                "detail": self.last_error,
                "error_type": self.last_error_type,
                "attempts": attempts,
            }

    def ensure_connected(self):
        with self._lock:
            if self.client and self.database:
                try:
                    self.client.admin.command("ping")
                    return
                except Exception as exc:  # pragma: no cover - runtime specific
                    classified = _classify_mongo_error(exc)
                    self.last_error = classified["detail"]
                    self.last_error_type = classified["type"]
                    logger.warning(
                        "Existing Mongo runtime connection became unhealthy [%s]: %s",
                        classified["type"],
                        classified["detail"],
                    )
                    self._disconnect_locked()

        validation = self.startup_validate()
        if not validation["connected"]:
            raise MongoRuntimeStoreError(
                f"{validation['error_type']}: {validation['detail']}"
            )

    def insert_alert(self, document: Dict[str, Any], raise_on_failure: bool = False) -> Dict[str, Any]:
        try:
            self.ensure_connected()
            with self._lock:
                record = {
                    **document,
                    "stored_at": datetime.utcnow().isoformat(),
                }
                inserted = self.database[self.collection_name].insert_one(record)
                return {
                    "stored": True,
                    "uri": self.uri,
                    "collection": self.collection_name,
                    "inserted_id": str(inserted.inserted_id),
                }
        except Exception as exc:  # pragma: no cover - runtime specific
            if isinstance(exc, MongoRuntimeStoreError):
                detail = str(exc)
            else:
                classified = _classify_mongo_error(exc)
                detail = f"{classified['type']}: {classified['detail']}"
                self.last_error = classified["detail"]
                self.last_error_type = classified["type"]

            logger.error("Mongo insert failed: %s", detail)
            if raise_on_failure:
                raise MongoRuntimeStoreError(detail) from exc
            return {
                "stored": False,
                "uri": self.uri,
                "collection": self.collection_name,
                "detail": detail,
                "error_type": self.last_error_type,
            }

    def diagnostics(self) -> Dict[str, Any]:
        return {
            "connected": bool(self.client and self.database),
            "uri": self.uri,
            "db_name": self.db_name,
            "collection": self.collection_name,
            "last_error": self.last_error,
            "last_error_type": self.last_error_type,
            "last_validation_at": self.last_validation_at,
            "attempts": self.validation_attempts[-5:],
        }

    def close(self):
        with self._lock:
            self._disconnect_locked()


class RedisEventPublisher:
    """Best-effort Redis publisher with Docker-to-host fallback URIs."""

    def __init__(self, configured_url: Optional[str] = None):
        self.url: Optional[str] = None
        self.client = None
        self.candidates = _ordered_candidates(
            configured_url,
            [
                "redis://redis:6379/0",
                "redis://localhost:6379/0",
                "redis://127.0.0.1:6379/0",
            ],
        )

    def connect(self) -> Dict[str, Any]:
        if redis is None:
            return {"connected": False, "url": None, "detail": "redis client not installed"}

        for candidate in self.candidates:
            try:
                client = redis.from_url(candidate, socket_connect_timeout=2, socket_timeout=2)
                client.ping()
                self.client = client
                self.url = candidate
                logger.info("Redis publisher connected via %s", candidate)
                return {"connected": True, "url": candidate, "detail": "connected"}
            except Exception as exc:  # pragma: no cover - depends on host runtime
                logger.warning("Redis connection failed for %s: %s", candidate, exc)

        return {"connected": False, "url": None, "detail": "all Redis fallbacks failed"}

    def publish(self, channel: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        if not self.client:
            return {"published": False, "url": self.url, "detail": "Redis publisher unavailable"}

        try:
            serialized = json.dumps(payload, default=str)
            count = self.client.publish(channel, serialized)
            return {"published": True, "url": self.url, "channel": channel, "receivers": count}
        except Exception as exc:  # pragma: no cover - depends on host runtime
            logger.warning("Redis publish failed: %s", exc)
            return {"published": False, "url": self.url, "detail": str(exc)}

    def close(self):
        if self.client:
            self.client.close()


class DualModePacketSniffer:
    """
    Defensive packet ingestion runtime.

    The sniffer tries live Scapy capture first. If binding fails, permissions are
    missing, or no packets arrive during warm-up, it automatically pivots into
    intelligent emulation mode without crashing the API server.
    """

    def __init__(
        self,
        interface: Optional[str],
        dispatch_event: Callable[[Dict[str, Any], Dict[str, Any]], None],
        emulation_factory: Callable[[str], Dict[str, Any]],
        warmup_seconds: int = 10,
        emulation_interval_seconds: int = 5,
    ):
        self.interface = interface or os.getenv("MONITOR_INTERFACE") or None
        self.dispatch_event = dispatch_event
        self.emulation_factory = emulation_factory
        self.warmup_seconds = warmup_seconds
        self.emulation_interval_seconds = emulation_interval_seconds
        self.packet_count = 0
        self.last_packet_at: Optional[str] = None
        self.mode = "initializing"
        self.status = "starting"
        self.last_error: Optional[str] = None
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None

    def start(self):
        if self.thread and self.thread.is_alive():
            return

        self.thread = threading.Thread(
            target=self._run,
            name="dual-mode-sniffer",
            daemon=True,
        )
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=5)

    def get_status(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "status": self.status,
            "interface": self.interface,
            "packet_count": self.packet_count,
            "last_packet_at": self.last_packet_at,
            "last_error": self.last_error,
            "thread_alive": bool(self.thread and self.thread.is_alive()),
        }

    def _set_mode(self, mode: str, status: str, error: Optional[str] = None):
        self.mode = mode
        self.status = status
        self.last_error = error

    def _run(self):
        if str(os.getenv("ENABLE_PACKET_SNIFFER", "1")).lower() in {"0", "false", "no"}:
            self._run_emulation("packet sniffer disabled by configuration")
            return

        try:
            self._run_live_capture()
        except Exception as exc:  # pragma: no cover - depends on host runtime
            logger.warning("Live capture failed, pivoting to emulation mode: %s", exc)
            self._run_emulation(str(exc))

    def _run_live_capture(self):  # pragma: no cover - capture depends on host runtime
        try:
            from scapy.all import AsyncSniffer
            from scapy.layers.inet import ICMP, IP, TCP, UDP
            from scapy.packet import Raw
        except Exception as exc:
            raise RuntimeError(f"Scapy/Npcap unavailable: {exc}") from exc

        self._set_mode("live-capture", "warming-up")
        parsed_layers = {"IP": IP, "TCP": TCP, "UDP": UDP, "ICMP": ICMP, "Raw": Raw}

        def handle_packet(packet):
            try:
                if (
                    packet.haslayer(ip_layer)
                    and (
                        str(packet[ip_layer].src).startswith("10.0.2.")
                        or str(packet[ip_layer].dst).startswith("10.0.2.")
                    )
                    and (packet.haslayer(tcp_layer) or packet.haslayer(udp_layer))
                ):
                    print(f"[DEBUG - SENSOR] Captured packet from {packet[ip_layer].src} to {packet[ip_layer].dst}")
                event = self._parse_packet(packet, parsed_layers)
                if not event:
                    return
                self.packet_count += 1
                self.last_packet_at = datetime.utcnow().isoformat()
                self.dispatch_event(
                    event,
                    {
                        "source": "sniffer",
                        "capture_mode": "live-capture",
                        "interface": self.interface,
                    },
                )
            except Exception as exc:
                logger.warning("Packet parsing failed: %s", exc)

        sniffer = AsyncSniffer(iface=self.interface, prn=handle_packet, store=False)
        try:
            sniffer.start()
        except Exception as exc:
            raise RuntimeError(f"Scapy could not bind to interface '{self.interface}': {exc}") from exc

        warmup_deadline = time.time() + self.warmup_seconds
        while time.time() < warmup_deadline and not self.stop_event.is_set():
            time.sleep(0.5)

        if self.packet_count == 0:
            try:
                sniffer.stop()
            except Exception:
                pass
            raise RuntimeError(
                f"0 packets captured during {self.warmup_seconds}s warm-up on interface '{self.interface}'"
            )

        self._set_mode("live-capture", "running")
        logger.info("Live packet capture active on %s", self.interface or "default interface")

        while not self.stop_event.is_set():
            if not getattr(sniffer, "running", True):
                raise RuntimeError("Scapy sniffer stopped unexpectedly")
            time.sleep(1)

        try:
            sniffer.stop()
        except Exception:
            pass

    def _parse_packet(self, packet, layers) -> Optional[Dict[str, Any]]:  # pragma: no cover - packet specific
        ip_layer = layers["IP"]
        tcp_layer = layers["TCP"]
        udp_layer = layers["UDP"]
        icmp_layer = layers["ICMP"]
        raw_layer = layers["Raw"]

        if not packet.haslayer(ip_layer):
            return None

        protocol = "IP"
        src_port = 0
        dst_port = 0
        flags = ""

        if packet.haslayer(tcp_layer):
            protocol = "TCP"
            src_port = int(packet[tcp_layer].sport)
            dst_port = int(packet[tcp_layer].dport)
            flags = str(packet[tcp_layer].flags)
        elif packet.haslayer(udp_layer):
            protocol = "UDP"
            src_port = int(packet[udp_layer].sport)
            dst_port = int(packet[udp_layer].dport)
        elif packet.haslayer(icmp_layer):
            protocol = "ICMP"

        payload_bytes = bytes(packet[raw_layer].load) if packet.haslayer(raw_layer) else b""
        payload_entropy = self._shannon_entropy(payload_bytes)

        return {
            "src_ip": str(packet[ip_layer].src),
            "dst_ip": str(packet[ip_layer].dst),
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "packet_size": int(len(packet)),
            "duration": 0.1,
            "flags": flags,
            "payload_entropy": round(payload_entropy, 4),
            "connection_count": 1,
        }

    def _run_emulation(self, reason: str):
        self._set_mode("intelligent-emulation", "running", reason)
        logger.warning("Packet runtime switched to intelligent emulation mode: %s", reason)

        while not self.stop_event.is_set():
            try:
                event = self.emulation_factory(reason)
                self.dispatch_event(
                    event,
                    {
                        "source": "emulation",
                        "capture_mode": "intelligent-emulation",
                        "interface": self.interface,
                        "reason": reason,
                    },
                )
            except Exception as exc:
                logger.warning("Emulation event generation failed: %s", exc)

            for _ in range(self.emulation_interval_seconds):
                if self.stop_event.is_set():
                    break
                time.sleep(1)

    @staticmethod
    def _shannon_entropy(payload: bytes) -> float:
        if not payload:
            return 0.0

        counts = Counter(payload)
        total = len(payload)
        entropy = 0.0
        for count in counts.values():
            probability = count / total
            entropy -= probability * math.log2(probability)
        return entropy
