"""Offline unit tests for the optional Windows host sensor."""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace as Row
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import endpoint_sensor as sensor


class Sampling(unittest.TestCase):
    def test_only_server_side_of_selected_established_connection(self):
        host = "127.0.0.1"
        def row(local, remote, status="ESTABLISHED"):
            return Row(laddr=Row(ip=host,port=local),raddr=Row(ip=host,port=remote),status=status)
        rows = [row(8765,51000), row(51000,8765), row(8000,51001), row(4000,51002),
                row(8765,51003,"TIME_WAIT"), row(8765,51000)]
        flows = sensor.observe(rows,host,8765)
        self.assertEqual(flows,{(host,51000,host,8765)})
        self.assertEqual(sensor.observe(rows, "192.168.56.1",8765),set())
        event = sensor.metadata(flows.pop(),"2026-01-01T00:00:00Z",0.5)
        self.assertEqual(event["connection_count"],1)
        self.assertFalse(set(event) & {"payload","payload_entropy","packet_size","attack_type"})

    @patch("endpoint_sensor.time.sleep")
    def test_retries_preserve_identity(self, sleep):
        session = Mock()
        ok = Mock(status_code=200)
        ok.json.return_value = {"runtime_event_id":"rt-demo"}
        session.post.side_effect = [Mock(status_code=503),ok]
        flow = sensor.metadata(("127.0.0.1",50000,"127.0.0.1",8765),"2026-01-01T00:00:00Z",0.5)
        self.assertEqual(sensor.deliver(session, "unused",flow),"rt-demo")
        self.assertEqual([call.kwargs["json"]["sensor_event_id"] for call in session.post.call_args_list],
                         [flow["sensor_event_id"]]*2)

    def test_auth_error_stops_retries(self):
        session = Mock()
        session.post.return_value.status_code = 403
        with self.assertRaisesRegex(RuntimeError,"403"):
            sensor.deliver(session,"unused",{})
        self.assertEqual(session.post.call_count,1)


if __name__ == "__main__":
    unittest.main()
