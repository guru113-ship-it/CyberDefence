import time
import unittest
from unittest.mock import patch

from live_monitor import Monitor
from live_rules import FlowWindow, LogonWindow


class LiveTests(unittest.TestCase):
    def test_expiry_and_distinct(self):
        window = FlowWindow()
        for port in range(11):
            self.assertIsNone(window.add(0, "a", "b", port))
        self.assertIsNone(window.add(1, "a", "b", 5))
        self.assertIsNone(window.add(1, "other", "b", 11))
        self.assertEqual(window.add(1, "a", "b", 11)[1], 80)
        self.assertIsNone(window.add(60, "a", "b", 15))
        self.assertEqual(window.ports["a", "b"], 3)

    def test_hosts_and_bursts(self):
        window = FlowWindow()
        for idx in range(20):
            self.assertIsNone(window.add(0, "a", str(idx), 443))
            spread = window.add(0, "a", str(idx), 25)
        self.assertEqual(spread[1], 75)
        for _ in range(50):
            burst = window.add(61, "a", "b", 443)
        self.assertEqual(burst[1], 55)

    def test_logon_expiry(self):
        window = LogonWindow()
        for _ in range(4):
            self.assertIsNone(window.add(0, "host"))
        self.assertIsNone(window.add(1, "other"))
        self.assertEqual(window.add(1, "host")[1], 75)
        self.assertIsNone(window.add(125, "host"))

    def test_event_overlap_and_history(self):
        monitor = Monitor()
        current = int(time.time()*1000)+1
        data = {"defender":{"status":"reading","events":[{"time":current-5000,"id":1},{"time":current,"id":2}]},
                "logons":{"status":"unavailable","events":[]}}
        monitor.windows(data)
        monitor.windows(data)
        self.assertEqual(len(monitor.state["alerts"]),1)
        self.assertEqual(monitor.state["alerts"][0]["hits"],1)
        self.assertEqual(monitor.state["logons"], "unavailable")

    @patch("live_monitor.tcp_snapshot")
    def test_baseline_and_no_recount(self, snapshot):
        monitor = Monitor()
        snapshot.return_value = {("a", 1, "b", p, True) for p in range(15)}
        monitor.sample()
        self.assertFalse(monitor.state["alerts"])
        snapshot.return_value = {("a", 2, "b", p, True) for p in range(15)}
        monitor.sample()
        monitor.sample()
        self.assertEqual(monitor.state["observed"],15)
        self.assertEqual(len(monitor.state["alerts"]),1)
        self.assertEqual(monitor.state["alerts"][0]["hits"],4)


if __name__ == "__main__":
    unittest.main()
