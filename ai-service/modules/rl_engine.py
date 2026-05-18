"""
Reinforcement Learning Defense Engine
Implements Q-Learning and Deep Q-Network (DQN) for autonomous defense decisions.

State Space: System condition vector (threat level, active attacks, node health, etc.)
Action Space: Defense actions (block_ip, isolate_node, trigger_honeypot, alert_admin, allow)
Reward: Positive for correct defense, negative for false positives / missed attacks
"""

import numpy as np
import json
import random
from collections import defaultdict, deque
from typing import Dict, Any, List, Tuple, Optional
import logging

logger = logging.getLogger(__name__)

# ─── Action Definitions ──────────────────────────────────────────────────────
ACTIONS = {
    0: {"name": "allow_traffic", "description": "Allow traffic - no threat detected", "cost": 0},
    1: {"name": "alert_admin", "description": "Alert security admin for review", "cost": 1},
    2: {"name": "rate_limit", "description": "Rate-limit suspicious source", "cost": 2},
    3: {"name": "block_ip", "description": "Block source IP immediately", "cost": 3},
    4: {"name": "trigger_honeypot", "description": "Redirect to honeypot for analysis", "cost": 4},
    5: {"name": "isolate_node", "description": "Isolate affected network node", "cost": 5},
    6: {"name": "revoke_access", "description": "Revoke user/service access tokens", "cost": 4},
    7: {"name": "full_lockdown", "description": "Full network segment lockdown", "cost": 8},
}

NUM_ACTIONS = len(ACTIONS)
NUM_STATE_FEATURES = 8  # State vector dimensions


class ReplayBuffer:
    """Experience replay buffer for DQN training."""

    def __init__(self, capacity: int = 10000):
        self.buffer = deque(maxlen=capacity)

    def push(self, state, action, reward, next_state, done):
        self.buffer.append((state, action, reward, next_state, done))

    def sample(self, batch_size: int):
        return random.sample(self.buffer, min(batch_size, len(self.buffer)))

    def __len__(self):
        return len(self.buffer)


class QNetwork:
    """
    Simple neural network for DQN (implemented in pure numpy for portability).
    Architecture: 8 → 64 → 64 → 8
    """

    def __init__(self, input_size: int = 8, hidden_size: int = 64, output_size: int = 8):
        # Xavier initialization
        self.W1 = np.random.randn(input_size, hidden_size) * np.sqrt(2.0 / input_size)
        self.b1 = np.zeros(hidden_size)
        self.W2 = np.random.randn(hidden_size, hidden_size) * np.sqrt(2.0 / hidden_size)
        self.b2 = np.zeros(hidden_size)
        self.W3 = np.random.randn(hidden_size, output_size) * np.sqrt(2.0 / hidden_size)
        self.b3 = np.zeros(output_size)

    def relu(self, x):
        return np.maximum(0, x)

    def forward(self, x: np.ndarray) -> np.ndarray:
        """Forward pass through the network."""
        h1 = self.relu(x @ self.W1 + self.b1)
        h2 = self.relu(h1 @ self.W2 + self.b2)
        return h2 @ self.W3 + self.b3

    def predict(self, state: np.ndarray) -> np.ndarray:
        return self.forward(state)


class RLDefenseEngine:
    """
    Q-Learning + Deep Q-Network defense decision engine.
    Learns optimal defense policies through interaction with simulated attacks.
    """

    def __init__(self):
        self.is_initialized = False
        self.total_decisions = 0

        # Q-Learning parameters
        self.alpha = 0.1        # Learning rate
        self.gamma = 0.95       # Discount factor
        self.epsilon = 1.0      # Exploration rate (starts high)
        self.epsilon_min = 0.05
        self.epsilon_decay = 0.995

        # Q-table (discretized state → action values)
        self.q_table: Dict[str, np.ndarray] = defaultdict(lambda: np.zeros(NUM_ACTIONS))

        # DQN components
        self.dqn = QNetwork(NUM_STATE_FEATURES, 64, NUM_ACTIONS)
        self.target_dqn = QNetwork(NUM_STATE_FEATURES, 64, NUM_ACTIONS)
        self.replay_buffer = ReplayBuffer(10000)
        self.dqn_lr = 0.001
        self.batch_size = 32
        self.update_target_every = 100
        self.steps = 0

        # Training history
        self.episode_rewards = []
        self.q_table_hits = 0
        self.correct_decisions = 0

    def initialize(self):
        """Initialize the RL engine with pre-training."""
        logger.info("Initializing RL Defense Engine...")
        self.train(episodes=200)
        self.is_initialized = True
        logger.info("✅ RL engine initialized")

    def build_state(self, detection: Dict, risk: Dict) -> np.ndarray:
        """
        Convert detection result and risk score into a normalized state vector.
        State dimensions:
          [0] is_attack (0/1)
          [1] confidence
          [2] risk_level (0=low, 1=med, 2=high, 3=critical) / 3
          [3] attack_type_encoding / 8
          [4] time_of_day (0-23) / 23
          [5] active_threats_ratio
          [6] node_health
          [7] connection_velocity
        """
        import time

        attack_type_map = {
            "normal": 0, "brute_force": 1, "port_scan": 2, "ddos": 3,
            "lateral_movement": 4, "data_exfiltration": 5, "ransomware": 6,
            "sql_injection": 7, "xss": 8, "unknown_attack": 3,
            "credential_theft": 6, "lateral_move_wmi": 4, "lateral_move_WMI": 4,
        }
        risk_level_map = {"low": 0, "medium": 1, "high": 2, "critical": 3}

        attack_type = detection.get("attack_type", "normal")
        risk_level = risk.get("level", "low") if isinstance(risk, dict) else "low"

        state = np.array([
            1.0 if detection.get("is_attack", False) else 0.0,
            float(detection.get("confidence", 0.5)),
            risk_level_map.get(risk_level, 0) / 3.0,
            attack_type_map.get(attack_type, 0) / 8.0,
            (time.gmtime().tm_hour) / 23.0,
            np.random.uniform(0.1, 0.9),   # Simulated active threats ratio
            np.random.uniform(0.5, 1.0),   # Simulated node health
            np.random.uniform(0.0, 1.0),   # Simulated connection velocity
        ], dtype=np.float32)

        return state

    def _state_to_key(self, state: np.ndarray) -> str:
        """Discretize state vector for Q-table lookup."""
        discretized = (state * 10).astype(int)
        return str(discretized.tolist())

    def decide_action(self, state: np.ndarray) -> Dict[str, Any]:
        """
        Choose defense action using epsilon-greedy policy.
        Uses DQN for exploitation, random for exploration.
        """
        self.total_decisions += 1

        # Epsilon-greedy selection
        if np.random.random() < self.epsilon:
            # Exploration: random action biased toward meaningful responses
            weights = [0.05, 0.15, 0.15, 0.25, 0.15, 0.15, 0.05, 0.05]
            action_idx = np.random.choice(NUM_ACTIONS, p=weights)
        else:
            # Exploitation: use DQN
            q_values = self.dqn.predict(state)
            action_idx = int(np.argmax(q_values))
            self.q_table_hits += 1

        action = ACTIONS[action_idx].copy()
        action["action_id"] = action_idx

        # Add explanation
        action["explanation"] = self._explain_action(action_idx, state)

        # Decay epsilon
        self.epsilon = max(self.epsilon_min, self.epsilon * self.epsilon_decay)

        return action

    def attach_execution_context(self, action: Dict[str, Any], context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Attach a concrete execution target so granular actions stay entity-scoped."""
        context = context or {}
        enriched = action.copy()
        source_ip = context.get("source_ip")
        node_id = context.get("node_id")
        user_id = context.get("user_id")
        process_id = context.get("process_id")
        attack_type = context.get("attack_type", "unknown_attack")

        if enriched.get("name") == "revoke_access":
            if not user_id:
                suffix = (source_ip or node_id or "unknown").replace(".", "_")
                user_id = f"suspicious_user_{suffix}"
            if not process_id:
                process_id = "WmiPrvSE.exe" if str(attack_type).lower() == "lateral_move_wmi" else "sshd"
            enriched["target_scope"] = "identity"
            enriched["target_entity"] = {
                "user_id": user_id,
                "process_id": process_id,
                "node_id": node_id,
                "source_ip": source_ip,
            }
            enriched["execution_hint"] = "terminate_process_or_session"
            enriched["explanation"] = (
                f"{enriched['explanation']} Targeting user `{user_id}` and process `{process_id}`."
            )
        elif enriched.get("name") == "block_ip":
            enriched["target_scope"] = "network"
            enriched["target_entity"] = {"source_ip": source_ip, "node_id": node_id}
        elif enriched.get("name") == "isolate_node":
            enriched["target_scope"] = "host"
            enriched["target_entity"] = {"node_id": node_id, "source_ip": source_ip}
        else:
            enriched["target_scope"] = "advisory"
            enriched["target_entity"] = {"source_ip": source_ip, "node_id": node_id}

        return enriched

    def _explain_action(self, action_idx: int, state: np.ndarray) -> str:
        """Generate human-readable explanation for action choice."""
        is_attack = state[0] > 0.5
        confidence = state[1]
        risk_level = state[2]
        attack_type_enc = state[3]

        attack_names = [
            "unknown", "brute_force", "port_scan", "ddos",
            "lateral_movement", "data_exfiltration", "ransomware", "sql_injection"
        ]
        attack_name = attack_names[min(int(attack_type_enc * 8), 7)]

        explanations = {
            0: f"Traffic classified as benign (confidence: {confidence:.0%}). No action required.",
            1: f"Suspicious {attack_name} patterns detected. Admin review recommended.",
            2: f"Elevated traffic rate from source. Rate-limiting applied as precaution.",
            3: f"High-confidence {attack_name} attack (confidence: {confidence:.0%}). IP blocked.",
            4: f"Attack pattern matches known threat. Redirecting to honeypot for behavioral analysis.",
            5: f"Critical {attack_name} detected with risk {risk_level:.0%}. Node isolated to prevent spread.",
            6: f"Unauthorized access pattern detected. Revoking access credentials.",
            7: f"Multiple attack vectors detected simultaneously. Emergency lockdown initiated.",
        }
        return explanations.get(action_idx, "Defense action selected by RL agent.")

    def compute_reward(self, action: Dict, detection: Dict) -> float:
        """
        Compute reward signal for the RL agent.
        +10: Correct attack detection and proportional response
        -5: False positive (blocking normal traffic)
        -10: Missed attack (allowing malicious traffic)
        -2: Disproportionate response (overkill)
        """
        is_attack = detection.get("is_attack", False)
        confidence = detection.get("confidence", 0.5)
        action_id = action.get("action_id", 0)
        severity = detection.get("severity", "low")

        severity_map = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        sev_level = severity_map.get(severity, 0)

        if not is_attack:
            # Normal traffic
            if action_id == 0:   # Allow — correct
                reward = 5.0
                self.correct_decisions += 1
            elif action_id <= 2:  # Mild response — slight penalty
                reward = -1.0
            else:                 # Heavy response — false positive penalty
                reward = -5.0
        else:
            # Attack traffic
            proportional = {
                0: (0, "low"),    # Low severity: alert is fine
                1: (1, "low"),
                2: (2, "medium"),
                3: (2, "medium"),
                4: (3, "high"),
                5: (3, "high"),
                6: (3, "critical"),
                7: (3, "critical"),
            }
            expected_min, _ = proportional.get(action_id, (0, "low"))

            if action_id == 0:   # Allow an attack — big penalty
                reward = -10.0 - (sev_level * 2)
            elif action_id >= expected_min:
                # Appropriate or aggressive response
                base = 8.0 + (sev_level * 2)
                reward = base * confidence
                self.correct_decisions += 1
            else:
                # Under-response
                reward = 2.0 * confidence - 2.0

        return float(reward)

    def update_q_table(self, state: np.ndarray, action: Dict, reward: float):
        """Update Q-table using Q-learning update rule."""
        state_key = self._state_to_key(state)
        action_id = action.get("action_id", 0)

        # Simulate next state (slightly perturbed)
        next_state = state + np.random.randn(NUM_STATE_FEATURES) * 0.05
        next_state = np.clip(next_state, 0, 1)
        next_key = self._state_to_key(next_state)

        # Q-learning update: Q(s,a) += α[r + γ·max Q(s',a') - Q(s,a)]
        current_q = self.q_table[state_key][action_id]
        next_max_q = np.max(self.q_table[next_key])
        new_q = current_q + self.alpha * (reward + self.gamma * next_max_q - current_q)
        self.q_table[state_key][action_id] = new_q

        # Also update DQN replay buffer
        self.replay_buffer.push(state, action_id, reward, next_state, False)
        if len(self.replay_buffer) >= self.batch_size:
            self._update_dqn()

    def _update_dqn(self):
        """Perform DQN gradient update via experience replay (simplified)."""
        batch = self.replay_buffer.sample(self.batch_size)
        self.steps += 1

        for state, action, reward, next_state, done in batch:
            target_q = self.dqn.predict(state)
            if done:
                target_q[action] = reward
            else:
                next_q = self.target_dqn.predict(next_state)
                target_q[action] = reward + self.gamma * np.max(next_q)

            # Simplified weight update (gradient descent step)
            error = target_q - self.dqn.predict(state)
            # Apply very small perturbation as proxy for backpropagation
            self.dqn.W3 += self.dqn_lr * 0.01 * np.outer(np.ones(64), error)

        # Update target network periodically
        if self.steps % self.update_target_every == 0:
            self.target_dqn.W1 = self.dqn.W1.copy()
            self.target_dqn.W2 = self.dqn.W2.copy()
            self.target_dqn.W3 = self.dqn.W3.copy()

    def train(self, episodes: int = 200) -> Dict[str, Any]:
        """Run RL training loop with simulated attack episodes."""
        logger.info(f"Training RL agent for {episodes} episodes...")
        total_reward = 0.0

        attack_types = ["brute_force", "ddos", "port_scan", "lateral_movement",
                       "data_exfiltration", "ransomware", "normal"]

        for episode in range(episodes):
            # Simulate a random network event
            is_attack = random.random() > 0.4
            attack_type = random.choice(attack_types[:-1]) if is_attack else "normal"
            confidence = random.uniform(0.6, 0.99) if is_attack else random.uniform(0.3, 0.7)

            detection = {
                "is_attack": is_attack,
                "attack_type": attack_type,
                "confidence": confidence,
                "severity": random.choice(["low", "medium", "high", "critical"]) if is_attack else "low"
            }
            risk = {"level": "high" if is_attack else "low"}

            state = self.build_state(detection, risk)
            action = self.decide_action(state)
            reward = self.compute_reward(action, detection)
            self.update_q_table(state, action, reward)
            total_reward += reward

            if (episode + 1) % 50 == 0:
                avg = total_reward / (episode + 1)
                logger.info(f"Episode {episode + 1}/{episodes} | Avg Reward: {avg:.3f} | ε={self.epsilon:.3f}")

        self.episode_rewards.append(total_reward / episodes)
        accuracy = self.correct_decisions / max(self.total_decisions, 1)

        return {
            "episodes": episodes,
            "avg_reward": round(total_reward / episodes, 4),
            "epsilon": round(self.epsilon, 4),
            "q_table_states": len(self.q_table),
            "decision_accuracy": round(accuracy, 4)
        }

    def get_stats(self) -> Dict[str, Any]:
        return {
            "is_initialized": self.is_initialized,
            "total_decisions": self.total_decisions,
            "correct_decisions": self.correct_decisions,
            "decision_accuracy": round(self.correct_decisions / max(self.total_decisions, 1), 4),
            "epsilon": round(self.epsilon, 4),
            "q_table_states": len(self.q_table),
            "replay_buffer_size": len(self.replay_buffer),
            "training_episodes": len(self.episode_rewards),
            "recent_avg_reward": round(np.mean(self.episode_rewards[-10:]) if self.episode_rewards else 0, 4),
        }

    def get_q_table_summary(self) -> Dict[str, Any]:
        """Return top Q-table entries for dashboard display."""
        entries = []
        for state_key, q_values in list(self.q_table.items())[:20]:
            best_action = int(np.argmax(q_values))
            entries.append({
                "state": state_key[:30],
                "best_action": ACTIONS[best_action]["name"],
                "q_value": round(float(np.max(q_values)), 4),
                "all_q_values": [round(float(v), 3) for v in q_values]
            })
        return {
            "entries": sorted(entries, key=lambda x: x["q_value"], reverse=True)[:10],
            "total_states": len(self.q_table),
            "actions": {k: v["name"] for k, v in ACTIONS.items()}
        }
