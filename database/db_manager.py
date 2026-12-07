import sqlite3, json
from pathlib import Path
DB=Path(__file__).resolve().parent/"security_assessment.db"
def conn():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
def init_db():
    with conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT,target TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP,status TEXT,recon TEXT,findings TEXT);
        CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY AUTOINCREMENT,incident_type TEXT,severity TEXT,stage TEXT,details TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP,updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS response_actions(id INTEGER PRIMARY KEY AUTOINCREMENT,incident_id INTEGER,stage TEXT,notes TEXT,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        """)
def save_scan(target,status,recon,df):
    with conn() as c:
        cur=c.execute("INSERT INTO scans(target,status,recon,findings) VALUES(?,?,?,?)",(target,status,json.dumps(recon),df.to_json(orient="records")))
        return cur.lastrowid
def list_scans():
    with conn() as c: rows=c.execute("SELECT id,target,created_at,status,recon FROM scans ORDER BY id DESC").fetchall()
    return [dict(r, recon=json.loads(r["recon"] or "{}")) for r in rows]
def get_scan(sid):
    import pandas as pd
    with conn() as c: row=c.execute("SELECT findings FROM scans WHERE id=?",(sid,)).fetchone()
    return pd.DataFrame(json.loads(row["findings"] or "[]")) if row else pd.DataFrame()
def save_incident(data):
    with conn() as c:
        cur=c.execute("INSERT INTO incidents(incident_type,severity,stage,details) VALUES(?,?,?,?)",(data["incident_type"],data["severity"],data["stage"],json.dumps(data)))
        return cur.lastrowid
def list_incidents():
    with conn() as c: rows=c.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]
def update_incident_stage(iid,stage,notes):
    with conn() as c:
        c.execute("UPDATE incidents SET stage=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",(stage,iid))
        c.execute("INSERT INTO response_actions(incident_id,stage,notes) VALUES(?,?,?)",(iid,stage,notes))
