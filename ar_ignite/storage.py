"""SQLite storage for events, alerts and collector bookmarks."""
import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, channel TEXT NOT NULL, event_id INTEGER NOT NULL,
    record_id INTEGER, computer TEXT, provider TEXT, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, rule_id TEXT NOT NULL, title TEXT NOT NULL, level TEXT NOT NULL,
    first_ts REAL NOT NULL, last_ts REAL NOT NULL, count INTEGER NOT NULL DEFAULT 1,
    dedup_key TEXT NOT NULL, explain TEXT NOT NULL, event TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new', created REAL NOT NULL, emailed INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS alerts_dedup ON alerts(rule_id, dedup_key, last_ts);
CREATE INDEX IF NOT EXISTS alerts_last ON alerts(last_ts);
CREATE TABLE IF NOT EXISTS sources (
    channel TEXT PRIMARY KEY, bookmark INTEGER, status TEXT, checked REAL);
"""

LEVELS = ["low", "medium", "high", "critical"]
STATUSES = ["new", "investigating", "closed"]
DEDUP_SECONDS = 600


def connect(path):
    db = sqlite3.connect(path, timeout=15)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    return db


def add_event(db, event):
    db.execute(
        "INSERT INTO events (ts, channel, event_id, record_id, computer, provider, data) VALUES (?,?,?,?,?,?,?)",
        (event["ts"], event["channel"], event["event_id"], event["record_id"], event["computer"],
         event["provider"], json.dumps(event["data"])))


def add_alert(db, alert):
    """Repeats of an open alert within the window raise its count instead of adding a new row."""
    row = db.execute(
        "SELECT id FROM alerts WHERE rule_id=? AND dedup_key=? AND status!='closed' AND last_ts>=? "
        "ORDER BY id DESC LIMIT 1",
        (alert["rule_id"], alert["dedup_key"], alert["ts"] - DEDUP_SECONDS)).fetchone()
    explain, event = json.dumps(alert["explain"]), json.dumps(alert["event"])
    if row:
        db.execute("UPDATE alerts SET count=count+1, last_ts=MAX(last_ts,?), explain=?, event=? WHERE id=?",
                   (alert["ts"], explain, event, row["id"]))
    else:
        db.execute(
            "INSERT INTO alerts (rule_id, title, level, first_ts, last_ts, dedup_key, explain, event, created) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (alert["rule_id"], alert["title"], alert["level"], alert["ts"], alert["ts"], alert["dedup_key"],
             explain, event, time.time()))


def process(db, engine, events):
    """Store events and any alerts they raise. The caller commits."""
    for event in events:
        add_event(db, event)
        for alert in engine.check(event):
            add_alert(db, alert)


def get_bookmark(db, channel):
    row = db.execute("SELECT bookmark FROM sources WHERE channel=?", (channel,)).fetchone()
    return row["bookmark"] if row else None


def set_source(db, channel, status, bookmark=None):
    """A bookmark of None keeps the stored one."""
    db.execute(
        "INSERT INTO sources (channel, bookmark, status, checked) VALUES (?,?,?,?) ON CONFLICT(channel) DO UPDATE "
        "SET bookmark=COALESCE(excluded.bookmark, bookmark), status=excluded.status, checked=excluded.checked",
        (channel, bookmark, status, time.time()))


def prune(db, days):
    db.execute("DELETE FROM events WHERE ts<?", (time.time() - days * 86400,))
    db.commit()
