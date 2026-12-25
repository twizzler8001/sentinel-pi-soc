import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from sentinel.collector import Collector
from sentinel.store import EventStore

class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.store=EventStore(Path(self.temp.name)/"test.db")
        self.collector=Collector(self.store)
    def tearDown(self):
        self.temp.cleanup()
    def test_five_failures_create_one_high_alert(self):
        ts=datetime.now(timezone.utc).isoformat(timespec="seconds")
        for i in range(5):
            line=f"{ts} pi sshd[{100+i}]: Failed password for admin from 203.0.113.44 port 22 ssh2"
            self.assertEqual(self.collector._ingest(line,"synthetic-test"),1)
        alerts=self.store.list_alerts()
        self.assertEqual(len(alerts),1)
        self.assertEqual(alerts[0]["severity"],"high")
        self.assertEqual(alerts[0]["event_count"],5)

if __name__=="__main__":
    unittest.main()