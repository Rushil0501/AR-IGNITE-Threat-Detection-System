"""Emails new alerts over SMTP. Unsent alerts are retried on the next pass."""
import json
import logging
import smtplib
import sqlite3
import ssl
import time
from email.message import EmailMessage

from . import storage

log = logging.getLogger(__name__)

INTERVAL = 60
MAX_AGE = 3600  # do not send old alerts when email is first switched on
MAX_LISTED = 20


def send(settings, subject, body):
    message = EmailMessage()
    message["Subject"], message["From"], message["To"] = subject, settings["username"], settings["to"]
    message.set_content(body)
    with smtplib.SMTP(settings["host"], settings["port"], timeout=20) as server:
        server.starttls(context=ssl.create_default_context())
        # Google shows app passwords with spaces that are not part of the password.
        server.login(settings["username"], settings["password"].replace(" ", ""))
        server.send_message(message)


def format_alerts(alerts):
    parts = []
    for alert in alerts[:MAX_LISTED]:
        explain = json.loads(alert["explain"])
        when = time.strftime("%d %b %Y, %H:%M:%S", time.localtime(alert["last_ts"]))
        parts.append(f"[{alert['level'].upper()}] {alert['title']}\n{when}, seen {alert['count']} time(s)\n\n"
                     f"What happened: {explain['what']}\n\nWhy it matters: {explain['why']}\n\n"
                     f"What to do: {explain['action']}")
    if len(alerts) > MAX_LISTED:
        parts.append(f"And {len(alerts) - MAX_LISTED} more. Open the dashboard to see them all.")
    return ("\n\n" + "-" * 60 + "\n\n").join(parts)


def send_pending(db, settings):
    levels = storage.LEVELS[storage.LEVELS.index(settings["min_level"]):]
    alerts = db.execute(
        f"SELECT * FROM alerts WHERE emailed=0 AND created>=? AND level IN ({','.join('?' * len(levels))}) "
        "ORDER BY id DESC", (time.time() - MAX_AGE, *levels)).fetchall()
    if not alerts:
        return 0
    subject = f"AR IGNITE: {alerts[0]['title']}" if len(alerts) == 1 else f"AR IGNITE: {len(alerts)} new alerts"
    send(settings, subject, format_alerts(alerts))
    db.executemany("UPDATE alerts SET emailed=1 WHERE id=?", [(a["id"],) for a in alerts])
    db.commit()
    return len(alerts)


def run(db_path, settings):
    db = storage.connect(db_path)
    while True:
        try:
            if sent := send_pending(db, settings):
                log.info("Emailed %d alert(s)", sent)
        except (OSError, smtplib.SMTPException, sqlite3.Error) as error:
            log.error("Email failed, will retry: %s", error)
        time.sleep(INTERVAL)
