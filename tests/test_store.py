import tempfile
import unittest
from pathlib import Path
from sentinel.store import EventStore

class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = EventStore(Path(self.temp.name) / "events.db")
        self.event = {"timestamp":"2026-12-25T10:00:00+00:00","event_type":"ssh_failed",
                      "severity":"warning","source":"test","message":"SSH authentication failed for admin",
                      "remote_ip":"203.0.113.10","username":"admin","fingerprint":"unique-test-event"}
    def tearDown(self):
        self.temp.cleanup()
    def test_event_is_deduplicated(self):
        self.assertTrue(self.store.add_event(self.event))
        self.assertFalse(self.store.add_event(self.event))
        self.assertEqual(len(self.store.list_events()), 1)
    def test_alert_can_be_acknowledged(self):
        alert = {"created_at":"2026-12-25T10:00:00+00:00","last_seen":"2026-12-25T10:00:00+00:00",
                 "severity":"high","title":"Test alert","description":"Synthetic test",
                 "remote_ip":"203.0.113.10","event_count":5,"dedupe_key":"test-alert"}
        self.assertTrue(self.store.create_alert(alert))
        alert_id = self.store.list_alerts()[0]["id"]
        self.assertTrue(self.store.acknowledge_alert(alert_id))
        self.assertFalse(self.store.acknowledge_alert(alert_id))
        self.assertEqual(self.store.summary()["open_alerts"], 0)
    def test_offset_state_round_trip(self):
        self.store.set_offset("/var/log/test.log", 42, 1024)
        self.assertEqual(self.store.get_offset("/var/log/test.log"), (42, 1024))

if __name__ == "__main__":
    unittest.main()