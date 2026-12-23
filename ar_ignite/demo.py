"""Fills a separate database with made-up attacks, so the dashboard can be seen without any setup."""
import random
import time
from pathlib import Path

import yaml

from . import storage
from .collector import CHANNELS

SAMPLES = yaml.safe_load((Path(__file__).parent / "samples.yml").read_text(encoding="utf-8"))
DAY = 86400


def expand(steps, start):
    """Turn sample steps into full events that begin at the given time."""
    events = []
    for step in steps:
        for n in range(step.get("repeat", 1)):
            events.append({
                "ts": start + step.get("at", 0) + n, "channel": step["channel"], "event_id": step["event_id"],
                "record_id": 0, "computer": "DEMO-PC", "provider": step.get("provider", "Demo"),
                "data": step["data"]})
    return sorted(events, key=lambda e: e["ts"])


def fill(db_path, engine):
    db = storage.connect(db_path)
    for table in ("events", "alerts", "sources"):
        db.execute(f"DELETE FROM {table}")
    pick = random.Random(7)  # the same demo every time
    now = time.time()
    names = list(SAMPLES["attacks"])
    # Every attack once in the last day, then a week of repeats.
    starts = [(now - pick.uniform(300, DAY - 7200), name) for name in names]
    starts += [(now - DAY * pick.uniform(1.1, 6.8), pick.choice(names)) for _ in range(20)]
    events = [event for start, name in starts for event in expand(SAMPLES["attacks"][name], start)]
    for hour in range(24 * 7):
        events += expand(SAMPLES["benign"], now - 1800 - hour * 3600)
    storage.process(db, engine, sorted(events, key=lambda e: e["ts"]))
    db.execute("UPDATE alerts SET status='closed' WHERE last_ts<?", (now - DAY,))
    for channel in CHANNELS:
        storage.set_source(db, channel, "OK")
    db.commit()
    db.close()
