import os
import secrets
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock, patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main as app
from modules.ml_detector import FEATURE_NAMES


class Demo(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = app.MLDetector()
        cls.detector.train()

    async def asyncSetUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.keys = {name: secrets.token_urlsafe(32) for name in ("ADMIN_KEY", "VIEWER_KEY", "SENSOR_KEY", "ARTIFACT_KEY")}
        self.enterContext(patch.dict(os.environ, self.keys))
        self.store = Mock()
        self.store.ensure_connected.return_value = True
        self.store.fetch_recent_events.return_value = []
        self.store.lookup.return_value = None
        self.store.insert_event.return_value = "test"
        self.enterContext(patch.multiple(app, runtime_store=self.store, ml_detector=self.detector,
            rl_agent=app.TopologyAwareRLAgent(), current_topology=app.deep_copy_json(app.EMPTY_TOPOLOGY),
            TOPOLOGY_STORE_PATH=self.folder / "topology.json", recent_runtime_events=app.deque(),
            checkpoint=app.Checkpoint(self.folder)))
        self.execute = self.enterContext(patch.object(app.containment_manager, "execute_containment",
            side_effect=AssertionError("Attempted enforcement")))
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app.app), base_url="http://demo")
        self.addAsyncCleanup(self.client.aclose)
        self.flow = dict(src_ip="127.0.0.1", dst_ip="127.0.0.1", src_port=54775, dst_port=8765,
                         duration=0.5, observed_at=app.utcnow_iso(), sensor_event_id=str(uuid.uuid4()))

    async def post(self, path, body, key="ADMIN_KEY"):
        headers = {"Authorization":"Bearer " + self.keys[key]} if key else {}
        return await self.client.post("/api/" + path, json=body, headers=headers)

    async def test_lifecycle_is_proposal_only(self):
        await app.startup()
        row = (await self.post("v1/telemetry/ingest", self.flow, "SENSOR_KEY")).json()
        self.assertEqual(row["chosen_action"], "ALLOW")
        self.assertFalse(row["runtime_document"]["is_attack"])
        self.assertEqual(row["runtime_document"]["provenance"], "windows_tcp")
        self.assertIsNone(row["runtime_document"]["packet_size"])
        graph = app.build_network_graph_payload()["summary"]
        self.assertEqual((graph["node_count"],graph["edge_count"],graph["active_attacks"]), (1,0,0))
        fixture = dict(src_ip="192.0.2.1",dst_ip="198.51.100.2",attack_type="port_scan")
        result = (await self.post("v1/simulation/trigger", fixture)).json()
        self.assertEqual(result["runtime_document"]["provenance"], "synthetic")
        self.assertFalse(result["containment"]["command_applied"])
        self.assertEqual(app.build_overview_payload()["kpis"]["attacks_blocked"]["value"], 0)
        self.assertEqual(app.rl_agent.total_updates, 1)
        await app.shutdown()
        self.execute.assert_not_called()
        self.assertEqual(app.containment_manager.active_sessions()["sessions"], [])

    async def test_single_sample_and_sensor_label(self):
        sample = dict(self.flow,duration=0,attack_type="port_scan")
        response = await self.post("v1/telemetry/ingest",sample,"SENSOR_KEY")
        doc = response.json()["runtime_document"]
        self.assertEqual(doc["duration"],0)
        self.assertIsNone(doc["detection"]["sensor_attack_type"])
        self.assertEqual(doc["stage"],"observed")

    async def test_permissions(self):
        for path in ["v1/network/topology","v1/simulation/trigger","ml/train","rl/train","v1/incidents/example/resolve"]:
            for role,code in [(None,401),("VIEWER_KEY",403),("SENSOR_KEY",403)]:
                self.assertEqual((await self.post(path, {}, role)).status_code, code)
        self.assertEqual((await self.post("rl/train", {})).json()["status"],"skipped")

    async def test_retry_and_failed_write(self):
        path = "v1/telemetry/ingest"
        original = (await self.post(path, self.flow)).json()
        self.store.lookup.return_value = original["runtime_document"]
        again = (await self.post(path, self.flow)).json()
        self.assertTrue(again["duplicate"])
        self.assertEqual(again["runtime_event_id"],original["runtime_event_id"])
        self.store.insert_event.assert_called_once()
        self.store.lookup.return_value = None
        self.store.insert_event.side_effect = RuntimeError("write refused")
        result = await self.post("v1/simulation/trigger",dict(self.flow,attack_type="port_scan"))
        self.assertEqual(result.status_code,503)
        self.assertEqual(app.rl_agent.total_updates,0)
        self.assertEqual(len(app.recent_runtime_events),1)
        self.store.ensure_connected.return_value = False
        self.assertEqual((await self.post(path,self.flow)).status_code,503)

    def test_protocol_and_training(self):
        values = self.detector.build_feature_payload({"protocol":"UDP"})
        vector = self.detector._vector_from_feature_payload(values)
        self.assertEqual(vector[FEATURE_NAMES.index("protocol_udp")],1)
        self.assertEqual(vector[FEATURE_NAMES.index("protocol_tcp")],0)
        self.assertEqual(self.detector.scaler.n_samples_seen_,4800)

    def test_checkpoint_roundtrip_and_corruption(self):
        app.rl_agent.total_updates = 7
        app.checkpoint.save(app.ml_detector, app.rl_agent)
        detector, policy = app.MLDetector(), app.TopologyAwareRLAgent()
        loaded = app.Checkpoint(self.folder)
        loaded.restore(detector, policy)
        self.assertTrue(loaded.loaded and detector.is_trained)
        self.assertEqual(policy.total_updates,7)
        loaded.path.write_bytes(b"untrusted")
        with patch("modules.demo_state.pickle.loads", side_effect=AssertionError()) as unpickle:
            app.Checkpoint(self.folder).restore(detector,policy)
            unpickle.assert_not_called()
