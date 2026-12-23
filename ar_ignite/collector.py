"""Reads new Windows events and passes them to the detection engine."""
import logging
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime

import pywintypes
import win32evtlog as evt

from . import storage

log = logging.getLogger(__name__)

SYSMON = "Microsoft-Windows-Sysmon/Operational"
CHANNELS = {
    "Security": [1102, 4624, 4625, 4698, 4720, 4732],
    "System": [104, 7045],
    "Microsoft-Windows-PowerShell/Operational": [4104],
    "Microsoft-Windows-Windows Defender/Operational": [1116, 1117, 5001, 5010, 5012],
    SYSMON: [1, 13],
}
ERRORS = {5: "Needs administrator", 15007: "Not installed"}
BATCH = 200
INVALID_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]|&#x0*(?:[0-8bBcCeEfF]|1[0-9a-fA-F]);")


def parse(xml):
    # Event text can hold control characters that XML forbids, and they must not stop collection.
    root = ET.fromstring(INVALID_XML.sub(" ", xml))
    for node in root.iter():
        node.tag = node.tag.split("}")[-1]
    system = root.find("System")
    data = {}
    for index, node in enumerate(root.iterfind("EventData/Data")):
        data[node.get("Name") or f"Data{index}"] = node.text or ""
    for node in root.iterfind("UserData/*/*"):
        data[node.tag] = node.text or ""
    return {
        "ts": datetime.fromisoformat(system.find("TimeCreated").get("SystemTime")).timestamp(),
        "channel": system.findtext("Channel"),
        "event_id": int(system.findtext("EventID")),
        "record_id": int(system.findtext("EventRecordID")),
        "computer": system.findtext("Computer"),
        "provider": system.find("Provider").get("Name"),
        "data": data,
    }


def query(channel, xpath, limit, newest_first=False):
    direction = evt.EvtQueryReverseDirection if newest_first else evt.EvtQueryForwardDirection
    handle = evt.EvtQuery(channel, evt.EvtQueryChannelPath | direction, xpath)
    return [evt.EvtRender(event, evt.EvtRenderEventXml) for event in evt.EvtNext(handle, limit)]


def record_id(xml):
    return int(re.search(r"<EventRecordID>(\d+)<", xml)[1])


def collect_channel(db, engine, channel, event_ids):
    """Read everything new in one channel. Events, alerts and the bookmark are saved together."""
    newest = query(channel, "*", 1, newest_first=True)
    newest = record_id(newest[0]) if newest else 0
    bookmark = storage.get_bookmark(db, channel)
    if bookmark is None:
        bookmark = newest  # first run: start from now
    elif newest < bookmark:
        bookmark = 0  # the log was cleared and numbering restarted

    ids = " or ".join(f"EventID={i}" for i in event_ids)
    while True:
        batch = query(channel, f"*[System[({ids}) and EventRecordID>{bookmark}]]", BATCH)
        events = []
        for xml in batch:
            bookmark = record_id(xml)
            try:
                events.append(parse(xml))
            except (ET.ParseError, ValueError, AttributeError) as error:
                log.warning("Skipped unreadable event %s in %s: %s", bookmark, channel, error)
        storage.process(db, engine, events)
        storage.set_source(db, channel, "OK", bookmark)
        db.commit()
        if len(batch) < BATCH:
            return


def run(db, engine, config):
    """Poll every channel until interrupted."""
    last_prune, last_status = 0, {}
    while True:
        for channel, event_ids in CHANNELS.items():
            try:
                collect_channel(db, engine, channel, event_ids)
                status = "OK"
            except pywintypes.error as error:
                db.rollback()
                status = ERRORS.get(error.winerror, error.strerror)
                storage.set_source(db, channel, status)
                db.commit()
            if last_status.get(channel) != status:
                log.info("%-48s %s", channel, status)
                last_status[channel] = status
        if time.time() - last_prune > 3600:
            storage.prune(db, config["retention_days"])
            last_prune = time.time()
        time.sleep(config["poll_seconds"])
