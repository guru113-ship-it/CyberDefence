"""
Dynamic digital-twin red-team simulator for ALMCE.
"""

from __future__ import annotations

import argparse
import json
import random
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib import error as urllib_error
from urllib import request as urllib_request


DEFAULT_GRAPH_URL = "http://localhost:8000/api/v1/network/graph"
DEFAULT_TRIGGER_URL = "http://localhost:8000/api/v1/simulation/trigger"
DEFAULT_SLEEP_SECONDS = 6


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def http_get_json(url: str, timeout_seconds: int = 6) -> Dict[str, Any]:
    with urllib_request.urlopen(url, timeout=timeout_seconds) as response:
        payload = response.read().decode("utf-8", errors="replace")
        data = json.loads(payload)
        if not isinstance(data, dict):
            raise RuntimeError(f"Unexpected response from {url}: object required")
        return data


def normalize_topology(payload: Dict[str, Any]) -> Dict[str, Any]:
    nodes = []
    node_ids = set()
    for raw_node in payload.get("nodes", []):
        node_id = str(raw_node.get("id") or raw_node.get("ip") or raw_node.get("label") or "").strip()
        if not node_id:
            continue
        node = {
            **raw_node,
            "id": node_id,
            "label": str(raw_node.get("label") or node_id),
            "zone": str(raw_node.get("zone") or "internal").lower(),
            "type": str(raw_node.get("type") or raw_node.get("role") or "server").lower(),
            "os": str(raw_node.get("os") or raw_node.get("target_os") or "linux").lower(),
        }
        nodes.append(node)
        node_ids.add(node_id)

    edges = []
    for raw_edge in payload.get("edges", []):
        source = str(raw_edge.get("from") or raw_edge.get("source") or "").strip()
        target = str(raw_edge.get("to") or raw_edge.get("target") or "").strip()
        if not source or not target or source not in node_ids or target not in node_ids:
            continue
        edges.append(
            {
                **raw_edge,
                "from": source,
                "to": target,
                "weight": float(raw_edge.get("weight") or 1.0),
            }
        )

    if not nodes or not edges:
        raise RuntimeError("The uploaded digital twin must contain nodes and edges.")

    return {
        "name": str(payload.get("name") or "ALMCE Dynamic Digital Twin"),
        "nodes": nodes,
        "edges": edges,
    }


def fetch_live_topology(graph_url: str) -> Dict[str, Any]:
    payload = http_get_json(graph_url)
    topology = normalize_topology(payload)
    print(
        f"[RED TEAM] Loaded live topology '{topology['name']}' with "
        f"{len(topology['nodes'])} nodes and {len(topology['edges'])} edges."
    )
    return topology


def node_map(topology: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {str(node["id"]): node for node in topology.get("nodes", [])}


def adjacency_map(topology: Dict[str, Any]) -> Dict[str, List[str]]:
    adjacency: Dict[str, List[str]] = {}
    for edge in topology.get("edges", []):
        source = str(edge["from"])
        target = str(edge["to"])
        adjacency.setdefault(source, []).append(target)
        adjacency.setdefault(target, []).append(source)
    return adjacency


def find_attack_path(topology: Dict[str, Any]) -> List[Dict[str, Any]]:
    nodes = topology.get("nodes", [])
    nodes_by_id = node_map(topology)
    adjacency = adjacency_map(topology)

    start_nodes = [node for node in nodes if str(node.get("zone", "")).lower() == "internet"]
    goal_nodes = [
        node
        for node in nodes
        if str(node.get("zone", "")).lower() in {"secure", "vault"}
        or str(node.get("type", "")).lower() == "crown_jewel"
    ]

    if not start_nodes:
        raise RuntimeError("No 'internet' zone nodes were found in the uploaded topology.")
    if not goal_nodes:
        raise RuntimeError("No 'crown_jewel' or secure goal nodes were found in the uploaded topology.")

    for start_node in start_nodes:
        for goal_node in goal_nodes:
            path_ids = bfs_shortest_path(adjacency, start_node["id"], goal_node["id"])
            if path_ids:
                return [nodes_by_id[node_id] for node_id in path_ids]

    raise RuntimeError("No traversable BFS path exists from the internet tier to the crown-jewel tier.")


def bfs_shortest_path(adjacency: Dict[str, List[str]], source_id: str, target_id: str) -> List[str]:
    queue: Deque[Tuple[str, List[str]]] = deque([(source_id, [source_id])])
    seen = {source_id}

    while queue:
        current, path = queue.popleft()
        if current == target_id:
            return path
        for neighbor in adjacency.get(current, []):
            if neighbor in seen:
                continue
            seen.add(neighbor)
            queue.append((neighbor, path + [neighbor]))
    return []


def stage_profile(stage_name: str, source_node: Dict[str, Any], target_node: Dict[str, Any]) -> Dict[str, Any]:
    if stage_name == "Recon":
        return {
            "stage": "reconnaissance",
            "stage_name": "Recon",
            "attack_type": "port_scan",
            "severity": "low",
            "connection_count": 48,
            "duration": 2.2,
            "packet_size": 72,
            "payload_entropy": 0.1,
            "dst_port": 80,
            "target_service": "surface-enumeration",
            "mitre_id": "T1046",
        }
    if stage_name == "Exploit":
        return {
            "stage": "exploit",
            "stage_name": "Exploit",
            "attack_type": "brute_force",
            "severity": "medium",
            "connection_count": 180,
            "duration": 12.0,
            "packet_size": 512,
            "payload_entropy": 3.4,
            "dst_port": 22,
            "target_service": "ssh-auth",
            "mitre_id": "T1110",
        }
    if stage_name == "Pivot":
        return {
            "stage": "pivot",
            "stage_name": "Pivot",
            "attack_type": "lateral_movement",
            "severity": "high",
            "connection_count": 102,
            "duration": 5.3,
            "packet_size": 1024,
            "payload_entropy": 5.9,
            "dst_port": 445,
            "target_service": "east-west-pivot",
            "mitre_id": "T1021",
        }
    return {
        "stage": "exfiltration",
        "stage_name": "Exfil",
        "attack_type": "data_exfiltration",
        "severity": "critical",
        "connection_count": 76,
        "duration": 8.1,
        "packet_size": 1400,
        "payload_entropy": 6.6,
        "dst_port": 443,
        "target_service": "encrypted-egress",
        "mitre_id": "T1041",
    }


def build_stage_routes(path: List[Dict[str, Any]]) -> List[Tuple[str, Dict[str, Any], Dict[str, Any]]]:
    if len(path) < 2:
        raise RuntimeError("Attack path must include at least two nodes.")

    edge_pairs = list(zip(path, path[1:]))
    last_source, last_target = edge_pairs[-1]
    exfil_source = last_target
    exfil_target = path[0]

    routes: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = []
    stage_names = ["Recon", "Exploit", "Pivot"]
    for index, stage_name in enumerate(stage_names):
        source_node, target_node = edge_pairs[min(index, len(edge_pairs) - 1)]
        routes.append((stage_name, source_node, target_node))
    routes.append(("Exfil", exfil_source, exfil_target))
    return routes


def build_kill_chain_payloads(path: List[Dict[str, Any]], cycle_index: int) -> List[Dict[str, Any]]:
    campaign_id = f"almce-redteam-{uuid.uuid4().hex[:10]}"
    payloads: List[Dict[str, Any]] = []

    for stage_index, (stage_name, source_node, target_node) in enumerate(build_stage_routes(path), start=1):
        profile = stage_profile(stage_name, source_node, target_node)
        payloads.append(
            {
                "campaign_id": campaign_id,
                "sequence": f"{campaign_id}-stage-{stage_index}",
                "cycle_index": cycle_index,
                "stage_index": stage_index,
                "observed_at": utcnow_iso(),
                "src_ip": source_node["id"],
                "dst_ip": target_node["id"],
                "src_port": random.randint(42000, 62000),
                "protocol": "TCP",
                "target_node_id": target_node["id"],
                "target_os": target_node.get("os", "linux"),
                "target_label": target_node.get("label"),
                "target_zone": target_node.get("zone"),
                "target_type": target_node.get("type"),
                **profile,
            }
        )
    return payloads


def post_payload(trigger_url: str, payload: Dict[str, Any], timeout_seconds: int = 8) -> Dict[str, Any]:
    request = urllib_request.Request(
        trigger_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib_request.urlopen(request, timeout=timeout_seconds) as response:
        body = response.read().decode("utf-8", errors="replace")
        return {
            "status_code": getattr(response, "status", 200),
            "body": body,
        }


def run_simulation_loop(
    graph_url: str,
    trigger_url: str,
    sleep_seconds: int,
    max_cycles: Optional[int] = None,
) -> None:
    cycle_index = 0

    while True:
        cycle_index += 1
        topology = fetch_live_topology(graph_url)
        attack_path = find_attack_path(topology)
        payloads = build_kill_chain_payloads(attack_path, cycle_index)
        readable_path = " -> ".join(f"{node['label']} [{node['zone']}]" for node in attack_path)

        print(f"[RED TEAM] BFS path selected: {readable_path}")

        for payload in payloads:
            try:
                response = post_payload(trigger_url, payload)
                print(
                    f"[RED TEAM] Stage {payload['stage_index']} {payload['stage_name']} "
                    f"{payload['src_ip']} -> {payload['dst_ip']} HTTP {response['status_code']}"
                )
            except urllib_error.HTTPError as exc:
                error_body = exc.read().decode("utf-8", errors="replace")
                print(
                    f"[RED TEAM] Stage {payload['stage_index']} failed with HTTP {exc.code}: "
                    f"{error_body[:400]}"
                )
            except Exception as exc:
                print(f"[RED TEAM] Stage {payload['stage_index']} transport failure: {exc}")
            time.sleep(sleep_seconds)

        if max_cycles is not None and cycle_index >= max_cycles:
            print(f"[RED TEAM] Reached requested cycle count: {max_cycles}")
            return


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the ALMCE dynamic digital-twin red-team simulator.")
    parser.add_argument("--graph-url", default=DEFAULT_GRAPH_URL, help="Live network graph endpoint")
    parser.add_argument("--trigger-url", default=DEFAULT_TRIGGER_URL, help="Simulation trigger endpoint")
    parser.add_argument("--sleep", type=int, default=DEFAULT_SLEEP_SECONDS, help="Seconds between kill-chain stages")
    parser.add_argument("--cycles", type=int, default=None, help="Optional finite number of campaign cycles")
    args = parser.parse_args()

    try:
        run_simulation_loop(
            graph_url=args.graph_url,
            trigger_url=args.trigger_url,
            sleep_seconds=args.sleep,
            max_cycles=args.cycles,
        )
    except KeyboardInterrupt:
        print("[RED TEAM] Operator interrupted the simulation loop.")
    except Exception as exc:
        print(f"[RED TEAM] Fatal error: {exc}")
        raise


if __name__ == "__main__":
    main()
