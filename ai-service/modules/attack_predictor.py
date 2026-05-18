"""Attack Path Predictor — uses graph analysis to predict next targets."""
import random
from typing import Dict, List, Any

NETWORK_GRAPH = {
    "192.168.1.10": {"neighbors": ["192.168.1.20", "192.168.1.30"], "value": 0.3, "role": "workstation"},
    "192.168.1.20": {"neighbors": ["192.168.1.10", "192.168.1.40", "10.0.0.5"], "value": 0.5, "role": "server"},
    "192.168.1.30": {"neighbors": ["192.168.1.10", "192.168.2.10"], "value": 0.4, "role": "workstation"},
    "192.168.1.40": {"neighbors": ["192.168.1.20", "10.0.0.10"], "value": 0.7, "role": "database"},
    "10.0.0.5":     {"neighbors": ["192.168.1.20", "10.0.0.10", "10.0.0.25"], "value": 0.9, "role": "domain_controller"},
    "10.0.0.10":    {"neighbors": ["10.0.0.5", "192.168.1.40"], "value": 0.6, "role": "file_server"},
    "10.0.0.25":    {"neighbors": ["10.0.0.5", "10.0.1.5"], "value": 0.8, "role": "backup_server"},
    "10.0.1.5":     {"neighbors": ["10.0.0.25"], "value": 0.95, "role": "admin_console"},
}

class AttackPathPredictor:
    def predict_next(self, current_node: str) -> Dict[str, Any]:
        node = NETWORK_GRAPH.get(current_node, {})
        neighbors = node.get("neighbors", [])
        if not neighbors:
            return {"current": current_node, "next_targets": [], "confidence": 0.0}

        scored = [(n, NETWORK_GRAPH.get(n, {}).get("value", 0.3) + random.uniform(0, 0.2)) for n in neighbors]
        scored.sort(key=lambda x: x[1], reverse=True)

        return {
            "current_node": current_node,
            "current_role": node.get("role", "unknown"),
            "next_targets": [
                {"ip": ip, "score": round(score, 3), "role": NETWORK_GRAPH.get(ip, {}).get("role", "unknown")}
                for ip, score in scored
            ],
            "predicted_goal": "domain_controller" if any(
                NETWORK_GRAPH.get(n, {}).get("role") == "domain_controller" for n in neighbors
            ) else "lateral_spread",
            "confidence": round(scored[0][1] if scored else 0, 3),
        }

    def predict_path(self, src_ip: str, target: str) -> Dict[str, Any]:
        """BFS shortest path in the network graph."""
        from collections import deque
        if src_ip not in NETWORK_GRAPH:
            return {"path": [src_ip, target], "hops": 1, "difficulty": "unknown"}

        queue = deque([[src_ip]])
        visited = {src_ip}

        while queue:
            path = queue.popleft()
            node = path[-1]
            if node == target:
                return {"path": path, "hops": len(path) - 1, "difficulty": "hard" if len(path) > 3 else "easy"}
            for neighbor in NETWORK_GRAPH.get(node, {}).get("neighbors", []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append(path + [neighbor])

        return {"path": [src_ip, target], "hops": "unknown", "difficulty": "blocked"}
