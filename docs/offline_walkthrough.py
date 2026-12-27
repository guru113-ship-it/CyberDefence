"""Exercise the AI service in one process with temporary data and no firewall access."""

import asyncio
import json
import sys
import secrets
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import httpx

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "ai-service"))
import main as service


async def walkthrough(client):
    async def request(method, path, **kwargs):
        response = await client.request(method, path, **kwargs)
        response.raise_for_status()
        return response.json()

    topology = json.loads((HERE / "example-topology.json").read_text(encoding="utf-8"))
    result = await request("POST", "/api/v1/network/topology", json=topology)
    assert (result["node_count"], result["edge_count"]) == (3, 2)
    print("Topology loaded with 3 nodes and 2 links.")

    metrics = await request("GET", "/api/v1/model/metrics")
    print("Synthetic evaluation", json.dumps(metrics, indent=2))
    sample = dict(src_ip="192.0.2.10", dst_ip="198.51.100.10", protocol="TCP",
                  src_port=52000, dst_port=443, packet_size=650, duration=2.0,
                  payload_entropy=0.2, connection_count=1)
    check = await request("POST", "/api/detect", json=sample)
    print("Classification only", check["detection"]["attack_type"], check["risk"]["level"])
    assert not service.recent_runtime_events

    for label in ("normal", "port_scan"):
        # The second record carries a synthetic sensor label. No packets are sent.
        route = "/api/v1/simulation/trigger" if label == "port_scan" else "/api/v1/telemetry/ingest"
        record = await request("POST", route, json={**sample, "attack_type": label})
        doc = record["runtime_document"]
        print("Input", label, "| classified as", doc["attack_type"], "| risk", doc["risk"]["level"],
              "| policy", record["chosen_action"], "| stored kind", doc["event_kind"])
        graph = await request("GET", "/api/v1/network/graph")
        print("Graph targets marked active", graph["summary"]["active_attacks"])
        assert graph["summary"]["active_attacks"] == int(label != "normal")
        assert not record["containment"].get("command_applied")

    overview = await request("GET", "/api/v1/overview/summary?range=1h")
    print("Overview", {name: value["display"] for name, value in overview["kpis"].items()})
    assert overview["data_quality"]["runtime_records_in_window"] == 2
    assert overview["kpis"]["attacks_blocked"]["value"] == 0
    assert overview["rl"]["total_updates"] >= 1
    print("Checks passed. Storage was temporary and firewall actions were disabled.")


async def run():
    # ASGITransport calls the app directly without starting its recovery controller.
    # Use the service's in-process event buffer for reads after a stubbed insert.
    with (
        TemporaryDirectory() as directory,
        patch.object(service, "TOPOLOGY_STORE_PATH", Path(directory) / "topology.json"),
        patch.object(service.ml_detector.rf, "n_jobs", 1),
        patch.object(service, "checkpoint", service.Checkpoint(directory)),
        patch.dict(os.environ, ADMIN_KEY=secrets.token_urlsafe(32)),
        patch.object(service, "runtime_store", active_uri=None) as store,
        patch.object(service, "containment_manager") as controller,
    ):
        store.ensure_connected.return_value = True
        store.fetch_recent_events.return_value = []
        store.insert_event.side_effect = ["example-1", "example-2"]
        controller.active_sessions.return_value = {"sessions": []}
        controller.execute_containment.side_effect = lambda **kw: {
            "managed": False, "action": kw["action"], "status": "disabled", "command_applied": False,
        }
        transport = httpx.ASGITransport(app=service.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://offline") as client:
            client.headers["Authorization"] = "Bearer " + os.environ["ADMIN_KEY"]
            await walkthrough(client)


if __name__ == "__main__":
    asyncio.run(run())
