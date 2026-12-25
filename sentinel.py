#!/usr/bin/env python3
"""Sentinel: local-first defensive host security monitoring for Linux."""
from __future__ import annotations
import argparse
from datetime import datetime,timedelta,timezone
import ipaddress
import json
import os
from pathlib import Path
import threading
from sentinel import __version__
from sentinel.collector import Collector
from sentinel.store import EventStore
from sentinel.web import create_server

class DemoCollector:
    def status(self):
        return {"last_scan":None,"last_error":None,"events_added_last_scan":0,
                "sources":{"demo":"synthetic sample events; no system logs are read"},"poll_seconds":0}
    def collect_once(self):
        return {"events_added":0,"sources":{"demo":"demo mode does not read live logs"}}

def parse_args():
    parser=argparse.ArgumentParser(description="Local-only Linux host security dashboard")
    parser.add_argument("--host",default="127.0.0.1",help="Bind address (loopback only)")
    parser.add_argument("--port",type=int,default=8765)
    parser.add_argument("--db",default=None,help="SQLite path (default: data/sentinel.db)")
    parser.add_argument("--poll-seconds",type=int,default=20)
    parser.add_argument("--once",action="store_true",help="Collect once, print status and exit")
    parser.add_argument("--demo",action="store_true",help="Use synthetic data in a separate demo database")
    parser.add_argument("--no-browser",action="store_true",help="Do not open a browser automatically")
    return parser.parse_args()

def main():
    args=parse_args()
    try:
        address=ipaddress.ip_address(args.host)
    except ValueError:
        if args.host!="localhost":
            raise SystemExit("For safety, Sentinel only accepts a loopback bind address.")
    else:
        if not address.is_loopback:
            raise SystemExit("For safety, Sentinel only accepts a loopback bind address (127.0.0.1).")
    root=Path(__file__).resolve().parent
    os.umask(0o077)
    if args.db:
        db_path=Path(args.db)
        if not db_path.is_absolute():
            db_path=root/db_path
    else:
        data_dir=root/"data"
        data_dir.mkdir(mode=0o700,parents=True,exist_ok=True)
        try:
            data_dir.chmod(0o700)
        except OSError:
            pass
        db_path=data_dir/("sentinel-demo.db" if args.demo else "sentinel.db")
    store=EventStore(db_path)
    if args.demo:
        now=datetime.now(timezone.utc)
        store.seed_demo(now.isoformat(timespec="seconds"),(now-timedelta(minutes=18)).isoformat(timespec="seconds"))
        collector=DemoCollector()
        stop_event=worker=None
    else:
        collector=Collector(store,poll_seconds=args.poll_seconds)
        result=collector.collect_once()
        if args.once:
            print(json.dumps(result,indent=2))
            return
        stop_event=threading.Event()
        worker=threading.Thread(target=collector.run_forever,args=(stop_event,),daemon=True)
        worker.start()
    server=create_server(args.host,args.port,store,collector)
    url=f"http://{args.host}:{args.port}"
    print(f"Sentinel {__version__} listening at {url}")
    print(f"Database: {db_path}")
    print("Local-only mode: dashboard is not exposed to your network.")
    if not args.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Sentinel...")
    finally:
        server.server_close()
        if stop_event:
            stop_event.set()
            if worker:
                worker.join(timeout=2)

if __name__=="__main__":
    main()