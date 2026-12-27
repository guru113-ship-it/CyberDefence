import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import numpy as np
from live_monitor import Monitor
from live_model import load_model, REPORT, POLL_SECONDS
from live_rules import FlowWindow
from train_live import TRAIN, TEST, CALIBRATE, choose_threshold, read_capture, evaluate, ROOT


class ModelTests(unittest.TestCase):
    def test_identity_not_a_feature(self):
        windows = [FlowWindow(), FlowWindow()]
        for i, w in enumerate(windows):
            w.add(1, str(i), "b", 80)
            w.add(2, str(i), "c", 80)
        self.assertEqual(windows[0].features("0","c",80), windows[1].features("1","c",80))
        windows[0].add(65,"0","c",80)
        self.assertEqual(windows[0].services["0",80],1)

    def test_missing_model_and_inference_failure_keep_rules(self):
        with patch("live_monitor.load_model",side_effect=ValueError()):
            monitor = Monitor(enable_model=True)
        self.assertEqual(monitor.state["ml"],"unavailable")
        monitor.model = Mock()
        monitor.model.predict_proba.side_effect = RuntimeError()
        monitor.assess(1, [([0]*12, False, "peer", 80, ("Rule",75,"example"))])
        self.assertEqual(monitor.state["alerts"][0]["title"],"Rule")

    def test_distinct_sources_and_threshold(self):
        ids = TRAIN+TEST+CALIBRATE
        self.assertEqual(len(set(ids)), len(ids))
        self.assertGreater(choose_threshold(np.array([0,1]),np.array([0.8,0.95])),0.8)

    def test_model_only_and_no_duplicate_alert(self):
        monitor = Monitor()
        monitor.model = Mock()
        monitor.threshold = 0.8
        monitor.model.predict_proba.return_value = np.array([[0.1,0.9],[0.05,0.95],[0.9,0.1]])
        monitor.assess(1, [([0]*12, False, "peer", 80, None),
                           ([0]*12, True, "peer2", 80, ("Rule",75,"example")),
                           ([0]*12, True, "peer3", 80, None)])
        self.assertEqual(monitor.state["scored"],3)
        self.assertEqual(monitor.state["flagged"],2)
        self.assertEqual(len(monitor.state["alerts"]),2)
        self.assertTrue(all("Model score" in item["reason"] for item in monitor.state["alerts"]))

    def test_wrong_weights_rejected_before_load(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"invalid"
            path.write_bytes(b"invalid")
            with patch("live_model.WEIGHTS",path), patch("joblib.load") as load:
                with self.assertRaises(ValueError):
                    load_model()
                load.assert_not_called()

    def test_deployed_model_reproduces_reports(self):
        model, threshold = load_model()
        report = json.loads(REPORT.read_text())
        for capture in TEST:
            path = ROOT / f".demo/ctu{capture}.binetflow"
            if not path.exists():
                self.skipTest("Offline capture missing")
            actual = evaluate(model,threshold,read_capture(path))
            self.assertEqual(actual["model"],report["tests"][str(capture)]["model"])
            self.assertEqual(actual["combined"],report["tests"][str(capture)]["combined"])
            sampled = evaluate(model, threshold, read_capture(path, interval=POLL_SECONDS))
            self.assertEqual(sampled,report["tests"][str(capture)]["live_poll_estimate"])


if __name__ == "__main__":
    unittest.main()
