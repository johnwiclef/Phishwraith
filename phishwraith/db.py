import os
import sqlite3
from contextlib import closing

DB_PATH = os.environ.get(
    "PHISHWRAITH_DB", os.path.join(os.path.dirname(__file__), "..", "scans.db")
)


def _conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with closing(_conn()) as c, c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                kind TEXT NOT NULL,
                verdict TEXT NOT NULL,
                confidence REAL NOT NULL,
                reasons TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )"""
        )


def save_scan(target, kind, verdict, confidence, reasons_json):
    with closing(_conn()) as c, c:
        cur = c.execute(
            "INSERT INTO scans (target, kind, verdict, confidence, reasons) VALUES (?,?,?,?,?)",
            (target[:2000], kind, verdict, confidence, reasons_json),
        )
        return cur.lastrowid


def recent_scans(limit=50):
    with closing(_conn()) as c:
        rows = c.execute(
            "SELECT id, target, kind, verdict, confidence, reasons, created_at "
            "FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]
