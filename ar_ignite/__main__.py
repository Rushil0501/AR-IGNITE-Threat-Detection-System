"""Command line: py -m ar_ignite [run | demo | simulate | test-email]"""
import argparse
import ctypes
import logging
import smtplib
import sys
import threading
import time
from pathlib import Path

import yaml

from . import collector, dashboard, demo, notify, simulate, storage
from .engine import Engine, RuleError

ROOT = Path(__file__).parent.parent
DATA = ROOT / "data"
DEFAULTS = {
    "poll_seconds": 3, "retention_days": 14, "dashboard_port": 8470,
    "email": {"enabled": False, "host": "smtp.gmail.com", "port": 587, "username": "", "password": "", "to": "",
              "min_level": "high"},
}


def load_config(path=ROOT / "config.yml"):
    raw = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}) if path.exists() else {}
    config = DEFAULTS | raw
    config["email"] = DEFAULTS["email"] | (raw.get("email") or {})
    email = config["email"]
    if email["min_level"] not in storage.LEVELS:
        sys.exit(f"config.yml: email min_level must be one of {', '.join(storage.LEVELS)}")
    if email["enabled"] and not (email["username"] and email["password"] and email["to"]):
        sys.exit("config.yml: email is enabled, so username, password and to are all needed")
    return config


def start_dashboard(db_path, engine, port, is_demo=False):
    try:
        server = dashboard.make_server(db_path, engine.rules, port, is_demo)
    except OSError:
        sys.exit(f"Port {port} is in use. Is AR IGNITE already running? Change dashboard_port in config.yml if not.")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    logging.info("Dashboard: http://127.0.0.1:%d  (Ctrl+C to stop)", port)


def main():
    parser = argparse.ArgumentParser(prog="ar_ignite", description="AR IGNITE - Threat Detection System")
    parser.add_argument("command", nargs="?", default="run", choices=["run", "demo", "simulate", "test-email"],
                        help="run: monitor this PC. demo: dashboard with made-up attacks. "
                             "simulate: safely trigger real detections. test-email: check email settings.")
    command = parser.parse_args().command
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    config = load_config()
    DATA.mkdir(exist_ok=True)
    is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())

    if command == "test-email":
        if not config["email"]["enabled"]:
            sys.exit("Email is off. Copy config.example.yml to config.yml and fill in the email section.")
        try:
            notify.send(config["email"], "AR IGNITE: test email", "Email alerts are working.")
        except (OSError, smtplib.SMTPException) as error:
            sys.exit(f"Email failed: {error}")
        return print(f"Sent to {config['email']['to']}")

    if command == "simulate":
        return simulate.run(DATA / "events.db", is_admin)

    try:
        engine = Engine()
    except RuleError as error:
        sys.exit(f"Rule error in {error}")

    if command == "demo":
        db_path = DATA / "demo.db"
        start_dashboard(db_path, engine, config["dashboard_port"], is_demo=True)
        demo.fill(db_path, engine)
        while True:  # sleep, unlike a bare wait, lets Ctrl+C through on Windows
            time.sleep(3600)

    logging.info("AR IGNITE started with %d rules", len(engine.rules))
    if not is_admin:
        logging.warning("Not running as administrator, so the Security and Sysmon logs cannot be read")
    db_path = DATA / "events.db"
    start_dashboard(db_path, engine, config["dashboard_port"])
    if config["email"]["enabled"]:
        threading.Thread(target=notify.run, args=(db_path, config["email"]), daemon=True).start()
    collector.run(storage.connect(db_path), engine, config)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Stopped")
