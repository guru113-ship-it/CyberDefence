"""
Topology-aware Q-learning defense engine for ALMCE.
"""

from __future__ import annotations

import logging
import random
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple

import numpy as np


logger = logging.getLogger("axiom.ai_service.rl")


RL_ACTIONS = ["BLOCK_IP", "ISOLATE_NODE", "ALLOW"]
ACTION_INDEX = {action: index for index, action in enumerate(RL_ACTIONS)}

STAGE_SCORES = {
    "recon": 0.2,
    "reconnaissance": 0.2,
    "nmap_scan": 0.22,
    "exploit": 0.45,
    "brute_force": 0.45,
    "credential_access": 0.6,
    "pivot": 0.78,
    "lateral_movement": 0.78,
    "exfiltration": 1.0,
    "data_exfiltration": 1.0,
}

SEVERITY_SCORES = {
    "low": 0.25,
    "medium": 0.5,
    "high": 0.75,
    "critical": 1.0,
}

ZONE_DEPTH = {
    "internet": 0.1,
    "external": 0.1,
    "dmz": 0.35,
    "deception": 0.4,
    "internal": 0.65,
    "enterprise": 0.65,
    "secure": 0.9,
    "vault": 1.0,
    "crown": 1.0,
    "crown_jewel": 1.0,
}

ROLE_CRITICALITY = {
    "attacker": 0.1,
    "external": 0.15,
    "firewall": 0.65,
    "gateway": 0.58,
    "server": 0.6,
    "web": 0.58,
    "workstation": 0.45,
    "identity": 0.88,
    "database": 1.0,
    "file_server": 0.92,
    "domain_controller": 1.0,
    "honeypot": 0.3,
    "vault": 1.0,
    "crown_jewel": 1.0,
}

PORT_RISK = {
    22: 0.72,
    80: 0.3,
    443: 0.42,
    445: 0.85,
    3389: 0.92,
    5432: 0.83,
    5985: 0.88,
    8080: 0.55,
}

FEATURE_NAMES = [
    "stage_progression",
    "severity_score",
    "attack_pressure",
    "target_criticality",
    "zone_depth",
    "lateral_signal",
    "entropy_signal",
    "port_risk",
    "deception_signal",
]


class TopologyAwareRLAgent:
    def __init__(self, learning_rate: float = 0.18, gamma: float = 0.9, epsilon: float = 0.22) -> None:
        self.alpha = learning_rate
        self.gamma = gamma
        self.epsilon = epsilon
        self.epsilon_min = 0.03
        self.epsilon_decay = 0.996
        self.feature_count = len(FEATURE_NAMES)
        self.q_table: Dict[Tuple[float, ...], np.ndarray] = {}
        self.action_priors = np.array(
            [
                [0.42, 0.68, 0.86, 0.52, 0.33, 0.82, 0.16, 0.56, 0.18],
                [0.58, 0.92, 0.75, 1.18, 0.94, 1.05, 0.24, 0.63, 0.22],
                [-0.28, -0.76, -0.41, -1.12, -0.83, -0.9, 0.08, -0.45, 0.11],
            ],
            dtype=np.float64,
        )
        self.action_bias = np.array([0.08, -0.02, 0.24], dtype=np.float64)
        self.total_decisions = 0
        self.total_updates = 0
        self.cumulative_reward = 0.0
        self.last_log = ""
        self.history: Deque[Dict[str, Any]] = deque(maxlen=120)

    def _state_key(self, state: np.ndarray) -> Tuple[float, ...]:
        return tuple(np.round(state, 2).tolist())

    def _node_lookup(self, topology: Dict[str, Any], node_id: str) -> Dict[str, Any]:
        for node in topology.get("nodes", []):
            if str(node.get("id")) == str(node_id):
                return node
        return {}

    def _criticality_for_node(self, node: Dict[str, Any]) -> float:
        explicit = node.get("criticality")
        if explicit is not None:
            try:
                return float(explicit)
            except (TypeError, ValueError):
                pass
        role = str(node.get("type") or node.get("role") or "server").lower()
        return ROLE_CRITICALITY.get(role, 0.6)

    def _port_risk(self, dst_port: int) -> float:
        if dst_port in PORT_RISK:
            return PORT_RISK[dst_port]
        if 1024 <= dst_port <= 49151:
            return 0.48
        if dst_port > 49151:
            return 0.32
        return 0.4

    def build_state(self, event: Dict[str, Any], topology: Dict[str, Any]) -> Tuple[np.ndarray, Dict[str, Any]]:
        target_node = self._node_lookup(topology, str(event.get("dst_ip")))
        source_node = self._node_lookup(topology, str(event.get("src_ip")))

        stage = str(event.get("stage") or event.get("stage_name") or event.get("attack_type") or "recon").lower()
        attack_type = str(event.get("attack_type") or "unknown").lower()
        severity = str(event.get("severity") or "medium").lower()
        dst_port = int(event.get("dst_port") or 0)
        packet_size = float(event.get("packet_size") or 0)
        payload_entropy = float(event.get("payload_entropy") or 0.0)
        duration = max(0.1, float(event.get("duration") or 0.1))
        connection_count = max(1.0, float(event.get("connection_count") or 1))

        target_role = str(target_node.get("type") or target_node.get("role") or "server").lower()
        target_zone = str(target_node.get("zone") or "internal").lower()
        source_zone = str(source_node.get("zone") or "internet").lower()
        target_criticality = min(1.0, max(0.0, self._criticality_for_node(target_node)))

        stage_progression = STAGE_SCORES.get(stage, STAGE_SCORES.get(attack_type, 0.35))
        severity_score = SEVERITY_SCORES.get(severity, 0.5)
        zone_depth = ZONE_DEPTH.get(target_zone, 0.6)
        entropy_signal = min(1.0, payload_entropy / 8.0)
        port_risk = self._port_risk(dst_port)

        normalized_connections = min(1.0, connection_count / 250.0)
        normalized_packet = min(1.0, packet_size / 1500.0)
        attack_pressure = min(1.0, (normalized_connections * 0.7) + (normalized_packet * 0.3))

        src_internal = source_zone not in {"internet", "external"}
        dst_internal = target_zone not in {"internet", "external", "dmz"}
        lateral_signal = 1.0 if src_internal and dst_internal else 0.0
        if attack_type in {"lateral_movement", "pivot", "data_exfiltration"} or stage in {"pivot", "lateral_movement", "exfiltration"}:
            lateral_signal = 1.0

        deception_signal = 1.0 if "honeypot" in target_role or "deception" in target_zone else 0.0
        attack_velocity = min(1.0, connection_count / max(duration * 40.0, 1.0))

        state = np.array(
            [
                stage_progression,
                severity_score,
                max(attack_pressure, attack_velocity * 0.7),
                target_criticality,
                zone_depth,
                lateral_signal,
                entropy_signal,
                port_risk,
                deception_signal,
            ],
            dtype=np.float64,
        )

        explanation = {
            "stage": stage,
            "attack_type": attack_type,
            "severity": severity,
            "severity_score": round(severity_score, 4),
            "target_role": target_role,
            "target_zone": target_zone,
            "target_criticality": round(target_criticality, 4),
            "source_zone": source_zone,
            "zone_depth": round(zone_depth, 4),
            "attack_pressure": round(float(state[2]), 4),
            "lateral_signal": round(lateral_signal, 4),
            "deception_signal": round(deception_signal, 4),
            "state_vector": [round(float(value), 4) for value in state.tolist()],
        }
        return state, explanation

    def _combined_q_values(self, state: np.ndarray) -> np.ndarray:
        key = self._state_key(state)
        if key not in self.q_table:
            self.q_table[key] = np.zeros(len(RL_ACTIONS), dtype=np.float64)
        linear_prior = self.action_priors @ state + self.action_bias
        return self.q_table[key] + linear_prior

    def _policy_override(self, explanation: Dict[str, Any]) -> Optional[str]:
        attack_type = explanation["attack_type"]
        stage = explanation["stage"]
        target_role = explanation["target_role"]
        target_zone = explanation["target_zone"]
        target_criticality = float(explanation["target_criticality"])

        if attack_type in {"port_scan", "nmap_scan"} or stage in {"recon", "reconnaissance"}:
            return "BLOCK_IP"
        if (
            attack_type in {"lateral_movement", "pivot", "data_exfiltration"}
            or stage in {"pivot", "lateral_movement", "exfiltration"}
            or target_role == "crown_jewel"
            or target_zone in {"secure", "vault"}
            or target_criticality >= 0.95
        ):
            return "ISOLATE_NODE"
        if attack_type == "brute_force" and target_criticality >= 0.8:
            return "ISOLATE_NODE"
        if attack_type in {"brute_force", "credential_theft"}:
            return "BLOCK_IP"
        return None

    def select_action(self, state: np.ndarray, explanation: Dict[str, Any]) -> Tuple[str, Dict[str, float], bool]:
        q_values = self._combined_q_values(state)
        self.total_decisions += 1
        override_action = self._policy_override(explanation)
        action_scores = {name: round(float(score), 6) for name, score in zip(RL_ACTIONS, q_values)}

        if override_action:
            return override_action, action_scores, False

        explore = random.random() < self.epsilon

        if explore:
            stage = explanation["stage"]
            target_criticality = float(explanation["target_criticality"])
            severity_score = float(explanation["severity_score"])

            if target_criticality >= 0.92 or stage in {"pivot", "lateral_movement", "exfiltration"}:
                weights = [0.28, 0.62, 0.1]
            elif severity_score >= 0.75:
                weights = [0.54, 0.34, 0.12]
            else:
                weights = [0.48, 0.2, 0.32]
            action = random.choices(RL_ACTIONS, weights=weights, k=1)[0]
        else:
            action = RL_ACTIONS[int(np.argmax(q_values))]

        return action, action_scores, explore

    def calculate_reward(self, explanation: Dict[str, Any], action: str) -> Tuple[float, Dict[str, Any]]:
        stage_score = STAGE_SCORES.get(explanation["stage"], 0.35)
        severity_score = float(explanation["severity_score"])
        target_criticality = float(explanation["target_criticality"])
        zone_depth = float(explanation["zone_depth"])
        attack_pressure = float(explanation["attack_pressure"])
        lateral_signal = float(explanation["lateral_signal"])
        deception_signal = float(explanation["deception_signal"])

        stage_value = 10.0 + (stage_score * 70.0)
        severity_value = 8.0 + (severity_score * 55.0)
        asset_value = 5.0 + (target_criticality * 45.0)
        movement_value = (lateral_signal * 18.0) + (zone_depth * 10.0)
        deception_discount = deception_signal * 12.0

        policy_override = self._policy_override(explanation)

        if action == "BLOCK_IP":
            reward = stage_value * 0.78 + severity_value + (attack_pressure * 24.0) + (deception_discount * 0.6)
            if explanation["stage"] in {"recon", "reconnaissance"} or explanation["attack_type"] in {"port_scan", "nmap_scan"}:
                reward += 12.0
        elif action == "ISOLATE_NODE":
            reward = stage_value + severity_value + asset_value + movement_value - deception_discount
            if explanation["stage"] in {"recon", "reconnaissance"} and target_criticality < 0.75:
                reward -= 24.0
        else:
            reward = -(
                (stage_value * 0.9)
                + severity_value
                + (asset_value * 0.95)
                + (movement_value * 0.75)
                - (deception_discount * 0.8)
            )

        if policy_override == action:
            reward += 18.0
        elif policy_override and policy_override != action:
            reward -= 28.0

        details = {
            "stage_value": round(stage_value, 4),
            "severity_value": round(severity_value, 4),
            "asset_value": round(asset_value, 4),
            "movement_value": round(movement_value, 4),
            "deception_discount": round(deception_discount, 4),
            "attack_stopped": action in {"BLOCK_IP", "ISOLATE_NODE"},
        }
        return round(float(reward), 4), details

    def _project_next_state(self, state: np.ndarray, action: str) -> np.ndarray:
        next_state = np.array(state, copy=True)
        if action == "ALLOW":
            next_state[0] = min(1.0, next_state[0] + 0.18)
            next_state[1] = min(1.0, next_state[1] + 0.12)
            next_state[2] = min(1.0, next_state[2] + 0.14)
            next_state[4] = min(1.0, next_state[4] + 0.08)
        elif action == "BLOCK_IP":
            next_state[2] = max(0.0, next_state[2] - 0.28)
            next_state[6] = max(0.0, next_state[6] - 0.08)
        else:
            next_state[0] = max(0.0, next_state[0] - 0.16)
            next_state[2] = max(0.0, next_state[2] - 0.34)
            next_state[4] = max(0.0, next_state[4] - 0.1)
        return next_state

    def learn(self, state: np.ndarray, action: str, reward: float, next_state: np.ndarray) -> Dict[str, Any]:
        key = self._state_key(state)
        next_key = self._state_key(next_state)
        action_index = ACTION_INDEX[action]

        if key not in self.q_table:
            self.q_table[key] = np.zeros(len(RL_ACTIONS), dtype=np.float64)
        if next_key not in self.q_table:
            self.q_table[next_key] = np.zeros(len(RL_ACTIONS), dtype=np.float64)

        current_q = float(self.q_table[key][action_index])
        next_q = float(np.max(self._combined_q_values(next_state)))
        td_target = reward + (self.gamma * next_q)
        td_error = td_target - current_q
        updated_q = current_q + (self.alpha * td_error)
        self.q_table[key][action_index] = updated_q

        self.total_updates += 1
        self.cumulative_reward += reward
        self.epsilon = max(self.epsilon_min, self.epsilon * self.epsilon_decay)

        self.last_log = (
            f"[RL ENGINE] State: {key} -> Action: {action} -> Reward: {reward:.2f} -> Q-Table Updated"
        )
        logger.info(self.last_log)

        return {
            "state_key": str(key),
            "td_target": round(td_target, 6),
            "td_error": round(td_error, 6),
            "updated_q_value": round(float(updated_q), 6),
            "epsilon": round(self.epsilon, 6),
        }

    def build_xai_payload(self, state: np.ndarray, explanation: Dict[str, Any], action: str) -> Dict[str, Any]:
        weights = self.action_priors[ACTION_INDEX[action]]
        shap_values = {
            feature_name: round(float(state[index] * weights[index]), 4)
            for index, feature_name in enumerate(FEATURE_NAMES)
        }
        sorted_features = sorted(shap_values.items(), key=lambda item: abs(item[1]), reverse=True)
        top_features = [
            {
                "key": key,
                "name": key.replace("_", " ").title(),
                "contribution": round(value, 4),
            }
            for key, value in sorted_features[:5]
        ]
        summary = (
            f"{action} was selected because the attack reached stage '{explanation['stage']}' in zone "
            f"'{explanation['target_zone']}', with criticality {explanation['target_criticality']:.2f} "
            f"and pressure {explanation['attack_pressure']:.2f}."
        )
        return {
            "model": "topology_aware_q_learning",
            "baseline": 0.0,
            "state_vector": explanation["state_vector"],
            "shap_values": shap_values,
            "top_features": top_features,
            "summary": summary,
        }

    def evaluate_transition(self, event: Dict[str, Any], topology: Dict[str, Any]) -> Dict[str, Any]:
        state, explanation = self.build_state(event, topology)
        action, action_scores, explored = self.select_action(state, explanation)
        reward, reward_details = self.calculate_reward(explanation, action)
        next_state = self._project_next_state(state, action)
        learning_update = self.learn(state, action, reward, next_state)
        xai = self.build_xai_payload(state, explanation, action)

        confidence = float(max(action_scores.values()) - min(action_scores.values()))
        confidence = min(0.99, max(0.55, 0.55 + (confidence / 3.5)))

        self.history.appendleft(
            {
                "timestamp": event.get("observed_at"),
                "attack_type": event.get("attack_type"),
                "stage": explanation["stage"],
                "action": action,
                "reward": reward,
                "epsilon": learning_update["epsilon"],
                "explored": explored,
            }
        )

        return {
            "action": action,
            "action_scores": action_scores,
            "explored": explored,
            "reward": reward,
            "confidence": round(confidence, 4),
            "reward_details": reward_details,
            "state_vector": explanation["state_vector"],
            "state_explanation": explanation,
            "learning_update": learning_update,
            "xai": xai,
        }

    def stats(self) -> Dict[str, Any]:
        average_reward = self.cumulative_reward / max(self.total_updates, 1)
        positive_ratio = sum(1 for item in self.history if item["reward"] > 0) / max(len(self.history), 1)
        return {
            "agent": "topology_aware_q_learning",
            "actions": RL_ACTIONS,
            "epsilon": round(self.epsilon, 6),
            "total_decisions": self.total_decisions,
            "total_updates": self.total_updates,
            "q_table_states": len(self.q_table),
            "average_reward": round(average_reward, 6),
            "decision_accuracy": round(positive_ratio, 4),
            "last_log": self.last_log,
            "recent_history": list(self.history)[:12],
        }

    def q_table_summary(self) -> Dict[str, Any]:
        entries: List[Dict[str, Any]] = []
        for state_key, q_values in self.q_table.items():
            best_index = int(np.argmax(q_values))
            entries.append(
                {
                    "state": str(state_key),
                    "best_action": RL_ACTIONS[best_index].lower(),
                    "q_value": round(float(np.max(q_values)), 6),
                    "all_q_values": [round(float(value), 6) for value in q_values.tolist()],
                }
            )
        entries.sort(key=lambda item: item["q_value"], reverse=True)
        return {
            "entries": entries[:20],
            "total_states": len(self.q_table),
            "actions": {index: action.lower() for index, action in enumerate(RL_ACTIONS)},
        }
