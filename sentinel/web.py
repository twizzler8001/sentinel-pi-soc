"""Local-only dashboard and JSON API."""
from __future__ import annotations
import csv
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import io
import json
from pathlib import Path
import re
from urllib.parse import parse_qs,urlparse
from .system_info import get_system_health

ROOT=Path(__file__).resolve().parent.parent

def safe_csv_value(value):
    if isinstance(value,str) and value[:1] in ("=","+","-","@","\t","\r"):
        return "'"+value
    return value

def make_handler(store,collector):
    class SentinelHandler(BaseHTTPRequestHandler):
        server_version="Sentinel"
        sys_version=""
        def log_message(self,fmt,*args):
            return
        def _send(self,body:bytes,content_type:str,status:int=200):
            self.send_response(status)
            self.send_header("Content-Type",content_type)
            self.send_header("Content-Length",str(len(body)))
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Content-Security-Policy","default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("Cache-Control","no-store")
            self.end_headers()
            self.wfile.write(body)
        def _json(self,payload,status:int=200):
            self._send(json.dumps(payload,ensure_ascii=False).encode("utf-8"),"application/json; charset=utf-8",status)
        def _limit(self,query):
            try:
                return max(1,min(int(parse_qs(query).get("limit",["50"])[0]),250))
            except (TypeError,ValueError):
                return 50
        def do_GET(self):
            parsed=urlparse(self.path)
            if parsed.path=="/":
                self._send((ROOT/"static"/"index.html").read_bytes(),"text/html; charset=utf-8");return
            if parsed.path=="/static/app.css":
                self._send((ROOT/"static"/"app.css").read_bytes(),"text/css; charset=utf-8");return
            if parsed.path=="/static/app.js":
                self._send((ROOT/"static"/"app.js").read_bytes(),"text/javascript; charset=utf-8");return
            if parsed.path=="/api/summary":
                self._json(store.summary());return
            if parsed.path=="/api/events":
                self._json(store.list_events(self._limit(parsed.query)));return
            if parsed.path=="/api/alerts":
                self._json(store.list_alerts(self._limit(parsed.query)));return
            if parsed.path=="/api/health":
                self._json({"system":get_system_health(),"collector":collector.status()});return
            if parsed.path=="/api/export/events.csv":
                output=io.StringIO()
                writer=csv.DictWriter(output,fieldnames=["id","timestamp","event_type","severity","source","message","remote_ip","username"])
                writer.writeheader()
                for row in store.list_events(250):
                    writer.writerow({key:safe_csv_value(value) for key,value in row.items()})
                self._send(output.getvalue().encode("utf-8"),"text/csv; charset=utf-8");return
            self._json({"error":"not found"},404)
        def do_POST(self):
            parsed=urlparse(self.path)
            match=re.fullmatch(r"/api/alerts/(\d+)/ack",parsed.path)
            if match:
                changed=store.acknowledge_alert(int(match.group(1)))
                self._json({"acknowledged":changed},200 if changed else 404);return
            if parsed.path=="/api/collect":
                try:
                    self._json(collector.collect_once())
                except Exception as exc:
                    self._json({"error":exc.__class__.__name__},500)
                return
            self._json({"error":"not found"},404)
    return SentinelHandler

def create_server(host:str,port:int,store,collector):
    return ThreadingHTTPServer((host,port),make_handler(store,collector))