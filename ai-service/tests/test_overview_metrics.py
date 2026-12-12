"""Unit tests for the overview KPI aggregation contract."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from modules.overview_metrics import (  # noqa: E402
    build_overview_summary,
    build_topology_health,
    is_confirmed_block,
    parse_timestamp,
)


NOW = datetime(2026, 10, 22, 12, 0, tzinfo=timezone.utc)


def iso(delta_minutes: int = 0) -> str:
    return (NOW + timedelta(minutes=delta_minutes)).isoformat()


def attack_document(
    *,
    event_id: str = "rt-1",
    minutes_ago: int = 5,
    action: str = "BLOCK_IP",
    applied: bool = True,
    state: str = "Contained",
    campaign_id: str = "campaign-1",
    severity: str = "high",
    attack_type: str = "lateral_movement",
) -> dict:
    return {
        "runtime_event_id": event_id,
        "timestamp": iso(-minutes_ago),
        "src_ip": "203.0.113.9",
        "dst_ip": "10.0.0.5",
        "attack_type": attack_type,
        "severity": severity,
        "is_attack": True,
        "event_kind": "simulation_trigger",
        "campaign_id": campaign_id,
        "system_state": state,
        "action_raw": action,
        "reward": 12.5,
        "response_reason": "policy selected containment",
        "detection": {
            "is_attack": True,
            "confidence": 0.94,
            "attack_probability": 0.94,
            "attack_type": attack_type,
        },
        "risk": {"score": 0.82, "level": severity},
        "containment": {
            "managed": True,
            "action": action,
            "status": "contained" if state != "System Healed" else "healed",
            "command_applied": applied,
            "apply_result": {"success": applied, "detail": "applied" if applied else "access denied"},
            "session_id": "heal-1",
        },
    }


def benign_document(*, event_id: str = "rt-benign", minutes_ago: int = 3) -> dict:
    return {
        "runtime_event_id": event_id,
        "timestamp": iso(-minutes_ago),
        "src_ip": "10.0.0.8",
        "dst_ip": "10.0.0.5",
        "attack_type": "benign",
        "severity": "low",
        "is_attack": False,
        "system_state": "Monitoring",
        "detection": {"is_attack": False, "confidence": 0.88, "attack_probability": 0.12},
        "risk": {"score": 0.1, "level": "low"},
    }


def graph_fixture() -> dict:
    return {
        "nodes": [
            {"id": "203.0.113.9", "type": "attacker", "zone": "internet", "status": "healthy", "health": 0.9},
            {"id": "10.0.0.5", "type": "server", "zone": "internal", "status": "healthy", "health": 0.93},
            {"id": "10.0.0.9", "type": "crown_jewel", "zone": "secure", "status": "active_attack", "health": 0.61, "forecast_hot": True},
            {"id": "10.0.0.20", "type": "honeypot", "zone": "deception", "status": "healthy", "health": 0.99},
        ],
        "summary": {},
    }


MODEL_METRICS = {
    "ensemble_accuracy": 0.995,
    "precision": 0.994,
    "recall": 0.91,
    "f1_score": 0.952,
    "test_samples": 1200,
    "runtime_samples": 0,
    "synthetic_samples": 6000,
}
RL_STATS = {
    "total_decisions": 4,
    "total_updates": 2,
    "decision_accuracy": 0.75,
    "average_reward": 8.5,
    "epsilon": 0.42,
}
SESSIONS = [
    {
        "session_id": "heal-1",
        "action": "BLOCK_IP",
        "source_ip": "203.0.113.9",
        "target_ip": "10.0.0.5",
        "status": "contained",
        "command_applied": True,
        "started_at": iso(-5),
        "seconds_until_heal": 20,
        "metadata": {"attack_type": "lateral_movement"},
    }
]


class OverviewMetricsTests(unittest.TestCase):
    def test_confirmed_block_requires_applied_command(self):
        self.assertTrue(is_confirmed_block(attack_document(applied=True)))
        self.assertFalse(is_confirmed_block(attack_document(applied=False)))
        self.assertFalse(is_confirmed_block(attack_document(action="ALERT")))

    def test_parse_timestamp_accepts_z_and_naive_values(self):
        self.assertEqual(parse_timestamp("2026-10-22T12:00:00Z").isoformat(), "2026-10-22T12:00:00+00:00")
        self.assertEqual(parse_timestamp("2026-10-22T12:00:00").tzinfo, timezone.utc)
        self.assertIsNone(parse_timestamp("not-a-date"))

    def test_kpis_use_runtime_records_and_topology(self):
        payload = build_overview_summary(
            documents=[
                attack_document(),
                attack_document(event_id="rt-2", minutes_ago=4, applied=False, state="Monitoring"),
                benign_document(),
            ],
            graph=graph_fixture(),
            rl_stats=RL_STATS,
            model_metrics=MODEL_METRICS,
            active_sessions=SESSIONS,
            range_key="24h",
            now=NOW,
        )
        kpis = payload["kpis"]
        self.assertEqual(kpis["events_detected"]["value"], 3)
        self.assertEqual(kpis["attacks_blocked"]["value"], 1)
        self.assertEqual(kpis["attacks_blocked"]["attacks_detected"], 2)
        self.assertEqual(kpis["active_incidents"]["value"], 1)
        self.assertAlmostEqual(kpis["detection_rate"]["value"], 0.91)
        self.assertEqual(kpis["detection_rate"]["status"], "warning")
        self.assertAlmostEqual(kpis["rl_performance"]["value"], 0.75)
        self.assertEqual(kpis["healthy_nodes"]["display"], "2 / 3")
        self.assertEqual(kpis["healthy_nodes"]["compromised_nodes"], 1)
        self.assertEqual(payload["topology_health"]["honeypot_nodes"], 1)
        self.assertEqual(payload["blocked_paths"][0]["action"], "BLOCK_IP")
        self.assertEqual(sum(point["events"] for point in payload["timeline"]), 3)
        self.assertEqual(len(payload["recent_alerts"]), 2)
        self.assertTrue(any("synthetic holdout" in warning for warning in payload["data_quality"]["warnings"]))

    def test_healed_incidents_drop_out_of_active_count(self):
        payload = build_overview_summary(
            documents=[attack_document(state="System Healed")],
            graph=graph_fixture(),
            rl_stats=RL_STATS,
            model_metrics=MODEL_METRICS,
            range_key="24h",
            now=NOW,
        )
        self.assertEqual(payload["kpis"]["active_incidents"]["value"], 0)
        self.assertFalse(payload["incidents"])

    def test_missing_sources_return_unavailable_not_fabricated_values(self):
        payload = build_overview_summary(
            documents=[],
            graph={"nodes": []},
            rl_stats={"total_decisions": 0, "total_updates": 0},
            model_metrics={"status": "not_trained"},
            range_key="1h",
            now=NOW,
            runtime_store_available=False,
        )
        kpis = payload["kpis"]
        self.assertFalse(kpis["events_detected"]["available"])
        self.assertEqual(kpis["events_detected"]["display"], "Unavailable")
        self.assertFalse(kpis["detection_rate"]["available"])
        self.assertFalse(kpis["rl_performance"]["available"])
        self.assertFalse(kpis["healthy_nodes"]["available"])
        self.assertEqual(kpis["healthy_nodes"]["display"], "Unavailable")

    def test_trends_only_appear_with_prior_baseline(self):
        with_prior = build_overview_summary(
            documents=[
                attack_document(minutes_ago=5),
                attack_document(event_id="rt-old", minutes_ago=60 * 25),
            ],
            graph=graph_fixture(),
            rl_stats=RL_STATS,
            model_metrics=MODEL_METRICS,
            range_key="24h",
            now=NOW,
        )
        self.assertEqual(with_prior["kpis"]["events_detected"]["trend"]["previous"], 1)
        self.assertEqual(with_prior["kpis"]["events_detected"]["trend"]["percentage"], 0.0)

        without_prior = build_overview_summary(
            documents=[attack_document(minutes_ago=5)],
            graph=graph_fixture(),
            rl_stats=RL_STATS,
            model_metrics=MODEL_METRICS,
            range_key="24h",
            now=NOW,
        )
        self.assertIsNone(without_prior["kpis"]["events_detected"]["trend"])
        self.assertIn("prior-period", without_prior["kpis"]["events_detected"]["trend_reason"])

    def test_health_definition_excludes_attackers_and_external_zones(self):
        health = build_topology_health(graph_fixture())
        self.assertEqual(health["total_nodes"], 4)
        self.assertEqual(health["managed_nodes"], 3)
        self.assertEqual(health["healthy_nodes"], 2)
        self.assertEqual(health["suspected_nodes"], 0)
        self.assertEqual(health["healthy_node_ids"], ["10.0.0.5", "10.0.0.20"])

    def test_forecast_only_nodes_are_suspected_not_compromised(self):
        health = build_topology_health(
            {
                "nodes": [
                    {
                        "id": "10.0.0.30",
                        "type": "server",
                        "zone": "internal",
                        "status": "healthy",
                        "health": 0.9,
                        "forecast_hot": True,
                    }
                ]
            }
        )
        self.assertEqual(health["suspected_nodes"], 1)
        self.assertEqual(health["compromised_nodes"], 0)

    def test_simulated_events_are_labeled(self):
        payload = build_overview_summary(
            documents=[attack_document()],
            graph=graph_fixture(),
            rl_stats=RL_STATS,
            model_metrics=MODEL_METRICS,
            range_key="24h",
            now=NOW,
        )
        self.assertTrue(payload["recent_events"][0]["is_simulated"])


if __name__ == "__main__":
    unittest.main()
