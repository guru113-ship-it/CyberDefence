import json
import unittest
from unittest.mock import patch

import numpy as np
from field_data import rows_csv, replay, CACHE, TRAIN, CAL, TEST
from field_model import FieldScorer, FEATURES, REPORT, explain, decide, sparse_mask
from live_monitor import Monitor
from slow_history import SlowHistory


class FieldTests(unittest.TestCase):
    def test_history_expiration_and_grouping(self):
        h = SlowHistory()
        first = h.update(0,"a","b",443,[0])
        h.update(30,"a","b",443,[1])
        h.update(100,"a","c",443,[1])
        self.assertEqual(h.update(100,"d","b",443,[0]),first)
        h.update(900,"a","b",80,[1])
        self.assertEqual(h.sources["a"].double,1)
        self.assertEqual(h.sources["a"].distinct["b"],2)
        self.assertEqual(h.update(1801,"a","b",443,[0]),first)
        self.assertEqual(set(h.sources),{"a"})

    def test_evidence_expires_and_does_not_self_reinforce(self):
        from evidence_window import EvidenceWindow
        window = EvidenceWindow()
        for t in range(3):
            self.assertEqual(window.update(t,"a",True,True),t+1)
        self.assertEqual(window.update(4,"b",False,True),0)
        self.assertEqual(window.update(4,"a",False,True),3)
        self.assertEqual(window.update(302,"a",False,True),0)

    def test_low_rate_boundary(self):
        x = np.array([[0,np.log1p(10)],[0,np.log1p(11)]])
        self.assertEqual(decide(x,np.array([.6,.6]),dict(threshold=.8,sparse_threshold=.5)).tolist(),
                         [True,False])

    def test_identity_and_label_invariance(self):
        inputs = [(1,"src","2","dst",80,"Normal"),(3,"src","4","dst",443,"Other")]
        a = replay(inputs)[0]
        b = replay([(t,"different",p,"other",d,"Normal") for t,s,p,k,d,l in inputs])[0]
        np.testing.assert_array_equal(a,b)
        self.assertEqual(a.shape,(2,len(FEATURES)))
        np.testing.assert_array_equal(a[0],replay(inputs[:1])[0][0])

    def test_duplicate_and_sampling(self):
        row = ["2011/08/15 09:00:00.10","0.05","tcp","a","1","","b","80"]+[""]*6+["flow=From-Normal-x"]
        self.assertEqual(len(list(rows_csv([row,row],"ctu"))),1)
        self.assertEqual(list(rows_csv([row],"ctu",.25)),[])

    def test_splits_and_metrics(self):
        self.assertEqual(len(TRAIN+CAL+TEST),len(set(TRAIN+CAL+TEST)))
        report = json.loads(REPORT.read_text())
        for name in report["tests"]:
            self.assertNotIn(name.removesuffix("-poll"), TRAIN+CAL)

            test = report["tests"][name]
            stats = test["model"]
            self.assertEqual(stats["tp"],sum(v["detected"] for v in test["families"].values()))
            self.assertEqual(stats["tp"]+stats["fn"],sum(v["total"] for v in test["families"].values()))
            for key in ("tp","fp","tn","fn"):
                self.assertLessEqual(test["sparse"][key],stats[key])
            self.assertEqual(stats["tp"]+stats["fn"],test["previous"]["tp"]+test["previous"]["fn"])
            self.assertEqual(stats["fp"]+stats["tn"],test["previous"]["fp"]+test["previous"]["tn"])
            if stats["recall"]<=.9:
                self.assertFalse(report["eligible"])

    def test_ctu53_counts_match_runtime(self):
        scorer = FieldScorer()
        with np.load(CACHE/"53.npz",allow_pickle=False) as data:
            x = data["x"]
            labels = data["groups"]!="Normal"
        flags,_,_ = scorer.score(x)
        report = scorer.info["tests"]["53"]
        self.assertEqual(int((flags & labels).sum()),report["model"]["tp"])
        self.assertEqual(int((flags & ~labels).sum()),report["model"]["fp"])
        self.assertEqual(int((flags & sparse_mask(x) & labels).sum()),report["sparse"]["tp"])

    def test_correlated_replay_matches_live_scorer(self):
        scorer = FieldScorer()
        with np.load(CACHE/"UNSW-late.npz",allow_pickle=False) as f:
            x = f["x"]
        stream = np.load(CACHE/"UNSW-late.stream.npy")
        self.assertTrue(stream[:,2].all())
        scorer.score(x,stream=stream[:,:2])
        for state_key,metric_key in [("review","correlated"),("hybrid","hybrid")]:
            metric = scorer.info["tests"]["UNSW-late"][metric_key]
            self.assertEqual(scorer.status[state_key],metric["tp"]+metric["fp"])

    def test_model_reload(self):
        scorer = FieldScorer()
        with np.load(CACHE/"47.npz",allow_pickle=False) as d:
            x = d["x"]
        flags,_,_ = scorer.score(x)
        self.assertEqual(int(flags.sum()),sum(scorer.info["tests"]["47"]["model"][k] for k in ("tp","fp")))
        self.assertEqual(len(explain(scorer.bundle["tree"],x[:1])[0]),3)

    @patch("live_monitor.tcp_snapshot")
    def test_shadow_cannot_issue_alerts(self,snapshot):
        monitor = Monitor()
        monitor.field = FieldScorer()
        monitor.field.info.update(eligible=False,threshold=0,sparse_threshold=0)
        snapshot.side_effect = [set(),{("a",23456,"b",80,False)}]
        monitor.sample()
        monitor.sample()
        self.assertEqual(monitor.field.status["flagged"],1)
        self.assertFalse(monitor.state["alerts"])


if __name__=="__main__":
    unittest.main()
