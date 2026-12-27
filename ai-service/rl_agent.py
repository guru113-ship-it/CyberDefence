"""
Topology-aware Deep Q-Network defense engine for ALMCE.
"""

from __future__ import annotations

import logging
import random
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple

import numpy as np
import torch
from torch import nn


logger = logging.getLogger("axiom.ai_service.rl")


RL_ACTIONS = ["THROTTLE", "ISOLATE_NODE", "ALLOW"]
ACTION_INDEX = {action: index for index, action in enumerate(RL_ACTIONS)}

STAGE_SCORES = {
    "recon": 0.48,
    "reconnaissance": 0.48,
    "nmap_scan": 0.58,
    "port_scan": 0.56,
    "exploit": 0.62,
    "brute_force": 0.62,
    "credential_access": 0.72,
    "pivot": 0.84,
    "lateral_movement": 0.84,
    "exfiltration": 1.0,
    "data_exfiltration": 1.0,
}

SEVERITY_SCORES = {
    "low": 0.35,
    "medium": 0.58,
    "high": 0.8,
    "critical": 1.0,
}

ZONE_DEPTH = {
    "internet": 0.1,
    "external": 0.1,
    "dmz": 0.35,
    "deception": 0.4,
    "discovered": 0.55,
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

ACTIVE_SCAN_TYPES = {"port_scan", "nmap_scan", "nmap", "recon", "reconnaissance", "service_scan", "syn_scan"}
FEATURE_NAMES = ["threat_level", "node_criticality", "telemetry_volume"]


class DefenseDQN(nn.Module):
    def __init__(self, input_dim: int = len(FEATURE_NAMES), output_dim: int = len(RL_ACTIONS)) -> None:
        super().__init__()
        self.layers = nn.Sequential(
            nn.Linear(input_dim, 32),
            nn.ReLU(),
            nn.Linear(32, 24),
            nn.ReLU(),
            nn.Linear(24, output_dim),
        )

    def forward(self, state: torch.Tensor) -> torch.Tensor:
        return self.layers(state)


class TopologyAwareRLAgent:
    def __init__(self, learning_rate: float = 0.003, gamma: float = 0.92, epsilon: float = 0.12) -> None:
        torch.manual_seed(42)
        random.seed(42)
        np.random.seed(42)

        self.gamma = gamma
        self.epsilon = epsilon
        self.epsilon_min = 0.02
        self.epsilon_decay = 0.992
        self.feature_count = len(FEATURE_NAMES)
        self.policy_net = DefenseDQN()
        self.target_net = DefenseDQN()
        self.target_net.load_state_dict(self.policy_net.state_dict())
        self.target_net.eval()
        self.optimizer = torch.optim.Adam(self.policy_net.parameters(), lr=learning_rate)
        self.loss_fn = nn.SmoothL1Loss()
        self.replay_buffer: Deque[Tuple[np.ndarray, int, float, np.ndarray]] = deque(maxlen=5000)
        self.batch_size = 16
        self.target_sync_interval = 25
        self.total_decisions = 0
        self.total_updates = 0
        self.cumulative_reward = 0.0
        self.last_log = ""
        self.last_loss = 0.0
        self.history: Deque[Dict[str, Any]] = deque(maxlen=120)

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
        node_criticality = min(1.0, max(0.0, self._criticality_for_node(target_node)))

        stage_progression = STAGE_SCORES.get(stage, STAGE_SCORES.get(attack_type, 0.45))
        severity_score = SEVERITY_SCORES.get(severity, 0.58)
        zone_depth = ZONE_DEPTH.get(target_zone, 0.6)
        entropy_signal = min(1.0, payload_entropy / 8.0)
        port_risk = self._port_risk(dst_port)
        normalized_connections = min(1.0, connection_count / 220.0)
        telemetry_volume = min(1.0, max(normalized_connections, connection_count / max(duration * 45.0, 1.0)))

        src_internal = source_zone not in {"internet", "external"}
        dst_internal = target_zone not in {"internet", "external", "dmz"}
        lateral_signal = 1.0 if src_internal and dst_internal else 0.0
        if attack_type in {"lateral_movement", "pivot", "data_exfiltration"} or stage in {"pivot", "lateral_movement", "exfiltration"}:
            lateral_signal = 1.0

        scan_signal = attack_type in ACTIVE_SCAN_TYPES or stage in ACTIVE_SCAN_TYPES
        if scan_signal:
            stage_progression = max(stage_progression, 0.58)
            severity_score = max(severity_score, 0.58)
            telemetry_volume = max(telemetry_volume, 0.42)

        threat_level = min(
            1.0,
            (stage_progression * 0.3)
            + (severity_score * 0.25)
            + (telemetry_volume * 0.2)
            + (port_risk * 0.12)
            + (lateral_signal * 0.08)
            + (entropy_signal * 0.05),
        )

        state = np.array([threat_level, node_criticality, telemetry_volume], dtype=np.float32)
        explanation = {
            "stage": stage,
            "attack_type": attack_type,
            "severity": severity,
            "severity_score": round(severity_score, 4),
            "target_role": target_role,
            "target_zone": target_zone,
            "target_criticality": round(node_criticality, 4),
            "source_zone": source_zone,
            "zone_depth": round(zone_depth, 4),
            "threat_level": round(threat_level, 4),
            "telemetry_volume": round(telemetry_volume, 4),
            "lateral_signal": round(lateral_signal, 4),
            "scan_signal": scan_signal,
            "state_vector": [round(float(value), 4) for value in state.tolist()],
        }
        return state, explanation

    def _dqn_q_values(self, state: np.ndarray) -> np.ndarray:
        with torch.no_grad():
            tensor = torch.tensor(state, dtype=torch.float32).unsqueeze(0)
            return self.policy_net(tensor).squeeze(0).detach().cpu().numpy()

    def _policy_adjusted_q_values(self, state: np.ndarray, explanation: Dict[str, Any]) -> np.ndarray:
        q_values = self._dqn_q_values(state)
        threat_level = float(explanation["threat_level"])
        node_criticality = float(explanation["target_criticality"])
        telemetry_volume = float(explanation["telemetry_volume"])
        q_values[ACTION_INDEX["THROTTLE"]] += (threat_level * 1.8) + (telemetry_volume * 0.8)
        q_values[ACTION_INDEX["ISOLATE_NODE"]] += threat_level * node_criticality * 2.2
        q_values[ACTION_INDEX["ALLOW"]] -= (threat_level * 3.4) + (telemetry_volume * 0.9)
        if explanation["scan_signal"]:
            q_values[ACTION_INDEX["THROTTLE"]] += 2.8
            q_values[ACTION_INDEX["ALLOW"]] -= 5.0
        return q_values

    def _policy_override(self, explanation: Dict[str, Any]) -> Optional[str]:
        attack_type = explanation["attack_type"]
        stage = explanation["stage"]
        target_role = explanation["target_role"]
        target_zone = explanation["target_zone"]
        target_criticality = float(explanation["target_criticality"])
        threat_level = float(explanation["threat_level"])

        if attack_type in ACTIVE_SCAN_TYPES or stage in ACTIVE_SCAN_TYPES or explanation["scan_signal"]:
            return "ISOLATE_NODE" if target_criticality >= 0.88 or target_zone in {"secure", "vault"} else "THROTTLE"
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
        if attack_type in {"brute_force", "credential_theft"} or threat_level >= 0.72:
            return "THROTTLE"
        return None

    def select_action(self, state: np.ndarray, explanation: Dict[str, Any]) -> Tuple[str, Dict[str, float], bool]:
        q_values = self._policy_adjusted_q_values(state, explanation)
        self.total_decisions += 1
        override_action = self._policy_override(explanation)
        action_scores = {name: round(float(score), 6) for name, score in zip(RL_ACTIONS, q_values)}

        if override_action:
            return override_action, action_scores, False

        explore = random.random() < self.epsilon
        if explore:
            if float(explanation["threat_level"]) >= 0.62:
                action = random.choices(RL_ACTIONS, weights=[0.58, 0.34, 0.08], k=1)[0]
            else:
                action = random.choices(RL_ACTIONS, weights=[0.32, 0.12, 0.56], k=1)[0]
        else:
            action = RL_ACTIONS[int(np.argmax(q_values))]

        return action, action_scores, explore

    def calculate_reward(self, explanation: Dict[str, Any], action: str) -> Tuple[float, Dict[str, Any]]:
        threat_level = float(explanation["threat_level"])
        severity_score = float(explanation["severity_score"])
        target_criticality = float(explanation["target_criticality"])
        zone_depth = float(explanation["zone_depth"])
        telemetry_volume = float(explanation["telemetry_volume"])
        lateral_signal = float(explanation["lateral_signal"])
        scan_signal = bool(explanation["scan_signal"])

        threat_value = 12.0 + (threat_level * 82.0)
        severity_value = 8.0 + (severity_score * 50.0)
        asset_value = 5.0 + (target_criticality * 48.0)
        movement_value = (lateral_signal * 18.0) + (zone_depth * 10.0)
        volume_value = telemetry_volume * 22.0
        policy_override = self._policy_override(explanation)

        if action == "THROTTLE":
            reward = threat_value + (severity_value * 0.78) + volume_value
            if scan_signal:
                reward += 34.0
        elif action == "ISOLATE_NODE":
            reward = threat_value + severity_value + asset_value + movement_value
            if scan_signal and target_criticality < 0.75:
                reward -= 16.0
        else:
            reward = -((threat_value * 1.35) + severity_value + (asset_value * 0.95) + volume_value + movement_value)
            if scan_signal or threat_level >= 0.55:
                reward -= 70.0

        if policy_override == action:
            reward += 22.0
        elif policy_override and policy_override != action:
            reward -= 45.0

        details = {
            "threat_value": round(threat_value, 4),
            "severity_value": round(severity_value, 4),
            "asset_value": round(asset_value, 4),
            "movement_value": round(movement_value, 4),
            "volume_value": round(volume_value, 4),
            "allow_penalty_active": action == "ALLOW" and (scan_signal or threat_level >= 0.55),
            "attack_stopped": action in {"THROTTLE", "ISOLATE_NODE"},
        }
        return round(float(reward), 4), details

    def _project_next_state(self, state: np.ndarray, action: str) -> np.ndarray:
        next_state = np.array(state, copy=True)
        if action == "ALLOW":
            next_state[0] = min(1.0, next_state[0] + 0.18)
            next_state[2] = min(1.0, next_state[2] + 0.14)
        elif action == "THROTTLE":
            next_state[0] = max(0.0, next_state[0] - 0.22)
            next_state[2] = max(0.0, next_state[2] - 0.34)
        else:
            next_state[0] = max(0.0, next_state[0] - 0.32)
            next_state[1] = max(0.0, next_state[1] - 0.02)
            next_state[2] = max(0.0, next_state[2] - 0.42)
        return next_state.astype(np.float32)

    def learn(self, state: np.ndarray, action: str, reward: float, next_state: np.ndarray) -> Dict[str, Any]:
        action_index = ACTION_INDEX[action]
        self.replay_buffer.append((state.astype(np.float32), action_index, float(reward), next_state.astype(np.float32)))
        batch_size = min(self.batch_size, len(self.replay_buffer))
        batch = random.sample(list(self.replay_buffer), batch_size)

        states = torch.tensor(np.stack([item[0] for item in batch]), dtype=torch.float32)
        actions = torch.tensor([item[1] for item in batch], dtype=torch.int64).unsqueeze(1)
        rewards = torch.tensor([item[2] for item in batch], dtype=torch.float32)
        next_states = torch.tensor(np.stack([item[3] for item in batch]), dtype=torch.float32)

        current_q = self.policy_net(states).gather(1, actions).squeeze(1)
        with torch.no_grad():
            next_q = self.target_net(next_states).max(dim=1).values
            targets = rewards + (self.gamma * next_q)

        loss = self.loss_fn(current_q, targets)
        self.optimizer.zero_grad()
        loss.backward()
        torch.nn.utils.clip_grad_norm_(self.policy_net.parameters(), max_norm=1.0)
        self.optimizer.step()

        self.total_updates += 1
        if self.total_updates % self.target_sync_interval == 0:
            self.target_net.load_state_dict(self.policy_net.state_dict())

        self.cumulative_reward += reward
        self.epsilon = max(self.epsilon_min, self.epsilon * self.epsilon_decay)
        self.last_loss = float(loss.detach().cpu().item())
        updated_q = float(self._dqn_q_values(state)[action_index])
        td_target = float(targets[-1].detach().cpu().item())
        td_error = td_target - float(current_q[-1].detach().cpu().item())
        self.last_log = f"[RL ENGINE] DQN action={action} reward={reward:.2f} loss={self.last_loss:.4f}"
        logger.info(self.last_log)

        return {
            "model": "deep_q_network",
            "td_target": round(td_target, 6),
            "td_error": round(td_error, 6),
            "updated_q_value": round(updated_q, 6),
            "loss": round(self.last_loss, 6),
            "epsilon": round(self.epsilon, 6),
            "replay_size": len(self.replay_buffer),
        }

    def build_xai_payload(self, state: np.ndarray, explanation: Dict[str, Any], action: str) -> Dict[str, Any]:
        base_q = self._dqn_q_values(state)
        selected_score = float(base_q[ACTION_INDEX[action]])
        shap_values = {
            feature_name: round(float(state[index] * selected_score), 4)
            for index, feature_name in enumerate(FEATURE_NAMES)
        }
        top_features = [
            {
                "key": key,
                "name": key.replace("_", " ").title(),
                "contribution": round(value, 4),
            }
            for key, value in sorted(shap_values.items(), key=lambda item: abs(item[1]), reverse=True)
        ]
        summary = (
            f"{action} was proposed by the rule-assisted DQN policy from threat level {explanation['threat_level']:.2f}, "
            f"criticality {explanation['target_criticality']:.2f}, and telemetry volume "
            f"{explanation['telemetry_volume']:.2f}."
        )
        return {
            "model": "topology_aware_deep_q_network",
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

        confidence_span = float(max(action_scores.values()) - min(action_scores.values()))
        confidence = min(0.99, max(0.58, 0.58 + (confidence_span / 6.0)))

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
            "agent": "topology_aware_deep_q_network",
            "actions": RL_ACTIONS,
            "state_features": FEATURE_NAMES,
            "epsilon": round(self.epsilon, 6),
            "total_decisions": self.total_decisions,
            "total_updates": self.total_updates,
            "replay_buffer_size": len(self.replay_buffer),
            "last_loss": round(self.last_loss, 6),
            "average_reward": round(average_reward, 6),
            "decision_accuracy": round(positive_ratio, 4),
            "last_log": self.last_log,
            "recent_history": list(self.history)[:12],
        }

    def q_table_summary(self) -> Dict[str, Any]:
        entries = []
        for item in list(self.history)[:20]:
            entries.append(
                {
                    "stage": item.get("stage"),
                    "best_action": str(item.get("action", "")).lower(),
                    "reward": round(float(item.get("reward", 0.0)), 6),
                }
            )
        return {
            "model": "deep_q_network",
            "message": "Tabular Q-table retired; policy is represented by torch.nn DQN weights.",
            "entries": entries,
            "replay_buffer_size": len(self.replay_buffer),
            "actions": {index: action.lower() for index, action in enumerate(RL_ACTIONS)},
        }
