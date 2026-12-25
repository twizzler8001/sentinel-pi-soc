"""Small SQLite store for local Sentinel events and alerts."""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sqlite3
from typing import Any

class EventStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._initialise()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
    def _connect(self) -> sqlite3.Connection:
        conn=sqlite3.connect(self.path,timeout=10)
        conn.row_factory=sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn
    def _initialise(self) -> None:
        with self._connect() as db:
            db.executescript("""
                PRAGMA journal_mode = WAL;
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,timestamp TEXT NOT NULL,event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,source TEXT NOT NULL,message TEXT NOT NULL,remote_ip TEXT,
                    username TEXT,fingerprint TEXT NOT NULL UNIQUE
                );
                CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_events_ip_timestamp ON events(remote_ip, timestamp);
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,created_at TEXT NOT NULL,last_seen TEXT NOT NULL,
                    severity TEXT NOT NULL,title TEXT NOT NULL,description TEXT NOT NULL,remote_ip TEXT,
                    event_count INTEGER NOT NULL DEFAULT 1,status TEXT NOT NULL DEFAULT 'open',
                    dedupe_key TEXT NOT NULL UNIQUE
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, created_at DESC);
                CREATE TABLE IF NOT EXISTS source_offsets (
                    path TEXT PRIMARY KEY,inode INTEGER NOT NULL,byte_offset INTEGER NOT NULL
                );
            """)
    def add_event(self,event:dict[str,Any])->bool:
        with self._connect() as db:
            cur=db.execute("""INSERT OR IGNORE INTO events
                (timestamp,event_type,severity,source,message,remote_ip,username,fingerprint)
                VALUES (?,?,?,?,?,?,?,?)""",
                tuple(event[k] for k in ("timestamp","event_type","severity","source","message","remote_ip","username","fingerprint")))
            return cur.rowcount==1
    def count_failures(self,remote_ip:str,since:str)->int:
        with self._connect() as db:
            row=db.execute("""SELECT COUNT(*) n FROM events WHERE remote_ip=?
                AND event_type IN ('ssh_failed','ssh_invalid_user','auth_failure') AND timestamp>=?""",
                (remote_ip,since)).fetchone()
            return int(row["n"])
    def create_alert(self,alert:dict[str,Any])->bool:
        with self._connect() as db:
            cur=db.execute("""INSERT INTO alerts
                (created_at,last_seen,severity,title,description,remote_ip,event_count,status,dedupe_key)
                VALUES (?,?,?,?,?,?,?,'open',?)
                ON CONFLICT(dedupe_key) DO UPDATE SET
                    last_seen=excluded.last_seen,
                    event_count=MAX(alerts.event_count,excluded.event_count),
                    description=excluded.description,
                    status='open'""",
                tuple(alert[k] for k in ("created_at","last_seen","severity","title","description","remote_ip","event_count","dedupe_key")))
            return cur.rowcount==1
    def summary(self)->dict[str,Any]:
        cutoff=(datetime.now(timezone.utc)-timedelta(hours=24)).isoformat(timespec="seconds")
        with self._connect() as db:
            total=db.execute("SELECT COUNT(*) n FROM events").fetchone()["n"]
            recent=db.execute("SELECT COUNT(*) n FROM events WHERE timestamp>=?",(cutoff,)).fetchone()["n"]
            failures=db.execute("""SELECT COUNT(*) n FROM events WHERE event_type IN
                ('ssh_failed','ssh_invalid_user','auth_failure') AND timestamp>=?""",(cutoff,)).fetchone()["n"]
            open_alerts=db.execute("SELECT COUNT(*) n FROM alerts WHERE status='open'").fetchone()["n"]
            last=db.execute("SELECT timestamp FROM events ORDER BY timestamp DESC LIMIT 1").fetchone()
        return {"events_total":int(total),"events_24h":int(recent),"auth_failures_24h":int(failures),
                "open_alerts":int(open_alerts),"last_event":last["timestamp"] if last else None}
    def list_events(self,limit:int=50)->list[dict[str,Any]]:
        limit=max(1,min(int(limit),250))
        with self._connect() as db:
            rows=db.execute("""SELECT id,timestamp,event_type,severity,source,message,remote_ip,username
                FROM events ORDER BY timestamp DESC,id DESC LIMIT ?""",(limit,)).fetchall()
        return [dict(row) for row in rows]
    def list_alerts(self,limit:int=50)->list[dict[str,Any]]:
        limit=max(1,min(int(limit),250))
        with self._connect() as db:
            rows=db.execute("""SELECT * FROM alerts ORDER BY
                CASE status WHEN 'open' THEN 0 ELSE 1 END,created_at DESC LIMIT ?""",(limit,)).fetchall()
        return [dict(row) for row in rows]
    def acknowledge_alert(self,alert_id:int)->bool:
        with self._connect() as db:
            cur=db.execute("UPDATE alerts SET status='acknowledged' WHERE id=? AND status='open'",(alert_id,))
            return cur.rowcount==1
    def get_offset(self,path:str)->tuple[int,int]|None:
        with self._connect() as db:
            row=db.execute("SELECT inode,byte_offset FROM source_offsets WHERE path=?",(path,)).fetchone()
        return (int(row["inode"]),int(row["byte_offset"])) if row else None
    def set_offset(self,path:str,inode:int,offset:int)->None:
        with self._connect() as db:
            db.execute("""INSERT INTO source_offsets(path,inode,byte_offset) VALUES(?,?,?)
                ON CONFLICT(path) DO UPDATE SET inode=excluded.inode,byte_offset=excluded.byte_offset""",
                (path,inode,offset))
    def seed_demo(self,now_iso:str,older_iso:str)->None:
        from hashlib import sha256
        if self.summary()["events_total"]:
            return
        sample=[
            (now_iso,"ssh_failed","warning","SSH authentication failed for admin","198.51.100.24","admin"),
            (now_iso,"ssh_failed","warning","SSH authentication failed for admin","198.51.100.24","admin"),
            (now_iso,"ssh_invalid_user","warning","SSH attempt used an unknown account name: guest","198.51.100.24","guest"),
            (older_iso,"ssh_accepted","info","SSH login accepted for pi","192.0.2.18","pi"),
            (older_iso,"sudo_activity","info","Privileged command activity recorded for pi",None,"pi")]
        for i,(ts,typ,sev,msg,ip,user) in enumerate(sample):
            fp=sha256(f"demo|{i}|{ts}|{typ}|{ip}|{user}".encode()).hexdigest()
            self.add_event({"timestamp":ts,"event_type":typ,"severity":sev,"source":"demo",
                "message":msg,"remote_ip":ip,"username":user,"fingerprint":fp})
        self.create_alert({"created_at":now_iso,"last_seen":now_iso,"severity":"high",
            "title":"Repeated SSH authentication failures",
            "description":"Demo alert: several failed authentication events were observed from one source address.",
            "remote_ip":"198.51.100.24","event_count":3,"dedupe_key":"demo-bruteforce"})