import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request, urlopen
from sentinel.store import EventStore
from sentinel.web import create_server

class StubCollector:
    def status(self):
        return {"last_scan":None,"last_error":None,"events_added_last_scan":0,"sources":{"test":"ready"},"poll_seconds":20}
    def collect_once(self):
        return {"events_added":0}

class WebTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.store=EventStore(Path(self.temp.name)/"web.db")
        self.server=create_server("127.0.0.1",0,self.store,StubCollector())
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.base="http://127.0.0.1:"+str(self.server.server_address[1])
    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()
    def test_dashboard_serves(self):
        with urlopen(self.base+"/",timeout=3) as response:
            self.assertEqual(response.status,200)
            self.assertIn(b"Security at a glance",response.read())
    def test_summary_and_health_api(self):
        with urlopen(self.base+"/api/summary",timeout=3) as response:
            self.assertEqual(json.loads(response.read())["events_total"],0)
        with urlopen(self.base+"/api/health",timeout=3) as response:
            self.assertIn("system",json.loads(response.read()))
    def test_csv_export_header(self):
        with urlopen(self.base+"/api/export/events.csv",timeout=3) as response:
            self.assertIn(b"timestamp,event_type,severity",response.read())
    def test_manual_collection_route(self):
        request=Request(self.base+"/api/collect",method="POST")
        with urlopen(request,timeout=3) as response:
            self.assertEqual(json.loads(response.read())["events_added"],0)

if __name__=="__main__":
    unittest.main()