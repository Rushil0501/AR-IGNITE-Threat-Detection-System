"""Local web dashboard. Listens on 127.0.0.1 only."""
import json
import logging
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import storage

log = logging.getLogger(__name__)

STATIC = Path(__file__).parent / "static"
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
RANGES = {24: 3600, 168: 6 * 3600, 720: 86400}  # hours shown: seconds per timeline bar
MAX_ALERTS = 500


def build_state(db, rules, hours, demo):
    now, step = time.time(), RANGES[hours]
    end = (int(now) // step + 1) * step
    start = end - hours * 3600
    rows = db.execute("SELECT * FROM alerts WHERE last_ts>=? ORDER BY last_ts DESC, id DESC LIMIT ?",
                      (start, MAX_ALERTS)).fetchall()
    alerts = []
    for row in rows:
        alert = {k: row[k] for k in ("id", "rule_id", "title", "level", "first_ts", "last_ts", "count", "status")}
        alerts.append(alert | {"explain": json.loads(row["explain"]), "event": json.loads(row["event"])})
    return {
        "demo": demo, "start": start, "end": end, "step": step, "alerts": alerts,
        "truncated": len(rows) == MAX_ALERTS,
        "events": db.execute("SELECT COUNT(*) FROM events WHERE ts>=?", (start,)).fetchone()[0],
        "sources": [dict(r) for r in db.execute("SELECT channel, status, checked FROM sources ORDER BY channel")],
        "rules": [{"id": r.id, "title": r.title, "level": r.level, "mitre": r.mitre} for r in rules],
    }


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, content_type="application/json"):
        body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _host_ok(self):
        """Refuse other host names, so a website cannot reach the dashboard through DNS rebinding."""
        port = self.server.server_address[1]
        if self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return True
        self._send(403, {"error": "forbidden host"})
        return False

    def do_GET(self):
        if not self._host_ok():
            return
        url = urlparse(self.path)
        if url.path in FILES:
            name, content_type = FILES[url.path]
            self._send(200, (STATIC / name).read_bytes(), content_type)
        elif url.path == "/api/state":
            hours = parse_qs(url.query).get("hours", ["24"])[0]
            if hours not in map(str, RANGES):
                return self._send(400, {"error": f"hours must be one of {list(RANGES)}"})
            db = storage.connect(self.server.db_path)
            try:
                self._send(200, build_state(db, self.server.rules, int(hours), self.server.demo))
            finally:
                db.close()
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._host_ok():
            return
        # Browsers do not let other sites send this header, which blocks cross-site requests.
        if self.headers.get("X-AR-Ignite") != "1":
            return self._send(403, {"error": "missing X-AR-Ignite header"})
        match = re.fullmatch(r"/api/alerts/(\d{1,15})/(\w+)", self.path)
        if not match or match[2] not in storage.STATUSES:
            return self._send(404, {"error": "not found"})
        db = storage.connect(self.server.db_path)
        try:
            changed = db.execute("UPDATE alerts SET status=? WHERE id=?", (match[2], int(match[1]))).rowcount
            db.commit()
        finally:
            db.close()
        self._send(200 if changed else 404, {"ok": bool(changed)})

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False  # on Windows, reuse would let two copies share the port

    def handle_error(self, request, client_address):
        log.debug("Dashboard request failed", exc_info=True)


def make_server(db_path, rules, port, demo=False):
    server = Server(("127.0.0.1", port), Handler)
    server.db_path, server.rules, server.demo = db_path, rules, demo
    return server
