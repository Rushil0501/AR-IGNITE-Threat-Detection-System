"""Run with: python -m unittest"""
import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from ar_ignite import collector, dashboard, notify, storage
from ar_ignite.demo import SAMPLES, expand
from ar_ignite.engine import Engine, Rule, RuleError, load_rules

NOW = 1_800_000_000


def alerts_for(steps):
    engine = Engine()
    return [a for e in expand(steps, NOW) for a in engine.check(e)]


class DetectionTests(unittest.TestCase):
    def test_every_rule_has_a_sample(self):
        self.assertEqual({r.id for r in load_rules()}, set(SAMPLES["attacks"]))

    def test_each_attack_raises_only_its_own_alert(self):
        for name, steps in SAMPLES["attacks"].items():
            with self.subTest(name):
                alerts = alerts_for(steps)
                self.assertEqual({a["rule_id"] for a in alerts}, {name})
                self.assertNotIn("unknown", alerts[-1]["explain"]["what"])

    def test_everyday_activity_is_quiet(self):
        self.assertEqual(alerts_for(SAMPLES["benign"]), [])

    def test_slow_failures_stay_below_the_threshold(self):
        step = SAMPLES["attacks"]["brute_force"][0]
        self.assertEqual(alerts_for([step | {"repeat": 1, "at": n * 60} for n in range(20)]), [])

    def test_rules_only_use_channels_and_events_that_are_collected(self):
        for rule in load_rules():
            for channel in rule.channels:
                self.assertIn(channel, collector.CHANNELS, rule.id)
        for steps in SAMPLES["attacks"].values():
            for step in steps:
                self.assertIn(step["event_id"], collector.CHANNELS[step["channel"]])

    def test_condition_cannot_run_code(self):
        raw = {"title": "x", "level": "low", "mitre": [], "explain": dict.fromkeys(("what", "why", "action"), ""),
               "logsource": {"channel": "System"}, "detection": {"a": {"EventID": 1}, "condition": "a and exit()"}}
        with self.assertRaises(RuleError):
            Rule(raw, "x")


class ParseTests(unittest.TestCase):
    XML = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
           "<Provider Name='P'/><EventID>1</EventID><TimeCreated SystemTime='2026-12-22T10:00:00.1234567Z'/>"
           "<EventRecordID>42</EventRecordID><Channel>System</Channel><Computer>PC</Computer></System>{}</Event>")

    def test_event_data_and_control_characters(self):
        event = collector.parse(self.XML.format("<EventData><Data Name='A'>x\x01&#x2;y</Data></EventData>"))
        self.assertEqual((event["record_id"], event["event_id"], event["data"]), (42, 1, {"A": "x  y"}))

    def test_user_data(self):
        event = collector.parse(self.XML.format(
            "<UserData><LogFileCleared xmlns='urn:x'><SubjectUserName>bob</SubjectUserName></LogFileCleared></UserData>"))
        self.assertEqual(event["data"], {"SubjectUserName": "bob"})


class DatabaseCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "test.db"
        self.db = storage.connect(self.path)
        self.addCleanup(self.db.close)

    def add(self, name, start):
        storage.process(self.db, Engine(), expand(SAMPLES["attacks"][name], start))
        self.db.commit()

    def alerts(self):
        return self.db.execute("SELECT * FROM alerts ORDER BY id").fetchall()


class StorageTests(DatabaseCase):
    def test_repeats_are_grouped_until_the_alert_is_closed(self):
        self.add("user_created", NOW)
        self.add("user_created", NOW + 60)
        self.assertEqual([a["count"] for a in self.alerts()], [2])
        self.db.execute("UPDATE alerts SET status='closed'")
        self.add("user_created", NOW + 120)
        self.assertEqual([a["count"] for a in self.alerts()], [2, 1])

    def test_prune_removes_old_events_but_keeps_alerts(self):
        self.add("user_created", time.time() - 10 * 86400)
        storage.prune(self.db, 7)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
        self.assertEqual(len(self.alerts()), 1)


class CollectorTests(DatabaseCase):
    def collect(self, log):
        """Collect from a fake log of record numbers."""
        def query(channel, xpath, limit, newest_first=False):
            if newest_first:
                ids = log[-1:]
            else:
                ids = [i for i in log if i > int(xpath.split("EventRecordID>")[1].split("]")[0])][:limit]
            return [ParseTests.XML.format("").replace(">42<", f">{i}<") for i in ids]
        with mock.patch.object(collector, "query", query):
            collector.collect_channel(self.db, Engine(), "System", [1])
        return [r[0] for r in self.db.execute("SELECT record_id FROM events ORDER BY id")]

    def test_starts_from_now_then_reads_each_event_once(self):
        self.assertEqual(self.collect([1, 2, 3]), [])
        self.assertEqual(self.collect([1, 2, 3, 4, 5]), [4, 5])
        self.assertEqual(self.collect([1, 2, 3, 4, 5]), [4, 5])

    def test_reads_past_one_batch(self):
        self.collect([1])
        self.assertEqual(len(self.collect(list(range(1, 502)))), 500)

    def test_cleared_log_is_read_from_the_start(self):
        self.collect([50])
        self.assertEqual(self.collect([1, 2]), [1, 2])


class EmailTests(DatabaseCase):
    SETTINGS = {"min_level": "high"}

    def test_sends_once_and_only_serious_alerts(self):
        self.add("user_created", NOW)  # medium
        self.add("log_cleared", NOW)  # high
        with mock.patch.object(notify, "send") as send:
            self.assertEqual(notify.send_pending(self.db, self.SETTINGS), 1)
            self.assertEqual(notify.send_pending(self.db, self.SETTINGS), 0)
        self.assertIn("What to do:", send.call_args[0][2])

    def test_failed_email_is_retried(self):
        self.add("log_cleared", NOW)
        with mock.patch.object(notify, "send", side_effect=OSError), self.assertRaises(OSError):
            notify.send_pending(self.db, self.SETTINGS)
        with mock.patch.object(notify, "send"):
            self.assertEqual(notify.send_pending(self.db, self.SETTINGS), 1)


class DashboardTests(DatabaseCase):
    def setUp(self):
        super().setUp()
        self.add("log_cleared", time.time())
        self.server = dashboard.make_server(self.path, load_rules(), 0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, path, method="GET", **headers):
        url = f"http://127.0.0.1:{self.server.server_address[1]}{path}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, method=method, headers=headers)) as reply:
                return reply.status, reply.read()
        except urllib.error.HTTPError as error:
            with error:
                return error.code, error.read()

    def test_pages_and_state(self):
        for path in dashboard.FILES:
            self.assertEqual(self.request(path)[0], 200)
        state = json.loads(self.request("/api/state?hours=24")[1])
        self.assertEqual([a["rule_id"] for a in state["alerts"]], ["log_cleared"])
        self.assertEqual(self.request("/api/state?hours=5")[0], 400)
        self.assertEqual(self.request("/../config.yml")[0], 404)

    def test_other_sites_are_refused(self):
        self.assertEqual(self.request("/api/state", Host="evil.example")[0], 403)
        self.assertEqual(self.request("/api/alerts/1/closed", "POST")[0], 403)

    def test_status_change(self):
        header = {"X-AR-Ignite": "1"}
        self.assertEqual(self.request("/api/alerts/1/closed", "POST", **header)[0], 200)
        self.assertEqual(self.request("/api/alerts/1/bogus", "POST", **header)[0], 404)
        self.assertEqual(self.request("/api/alerts/999/closed", "POST", **header)[0], 404)
        self.assertEqual(self.alerts()[0]["status"], "closed")


if __name__ == "__main__":
    unittest.main()
