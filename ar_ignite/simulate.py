"""Runs harmless versions of real attacks, then checks that AR IGNITE raised the alerts.

Nothing here downloads or breaks anything. Every step removes what it creates.
"""
import base64
import subprocess
import sys
import time

import pywintypes
import win32con
import win32security

from . import storage

NAME = "ArIgniteTest"
WAIT_SECONDS = 30


def failed_sign_in(user):
    """These accounts do not exist, so no real account can be locked."""
    try:
        win32security.LogonUser(user, ".", "wrong-password", win32con.LOGON32_LOGON_NETWORK,
                                win32con.LOGON32_PROVIDER_DEFAULT)
    except pywintypes.error:
        pass


def run_quietly(*command):
    return subprocess.run(command, capture_output=True, text=True, timeout=60)


def powershell(script):
    return run_quietly("powershell.exe", "-NoProfile", "-Command", script)


def brute_force():
    for _ in range(10):
        failed_sign_in(NAME)


def password_spray():
    for n in range(5):
        failed_sign_in(f"{NAME}{n}")


def encoded_powershell():
    text = base64.b64encode("Write-Output 'AR IGNITE test'".encode("utf-16-le")).decode()
    run_quietly("powershell.exe", "-NoProfile", "-EncodedCommand", text)


def download_and_run():
    # Port 9 on this PC has nothing listening, so the download always fails.
    powershell("try { iex (iwr http://127.0.0.1:9/ar-ignite-test -UseBasicParsing) } catch { }")


def discovery_burst():
    for command in (["whoami"], ["hostname"], ["ipconfig"], ["net", "user"], ["tasklist"]):
        run_quietly(*command)


def run_key_persistence():
    key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
    try:
        run_quietly("reg", "add", key, "/v", NAME, "/d", "cmd.exe /c echo AR IGNITE test", "/f")
    finally:
        run_quietly("reg", "delete", key, "/v", NAME, "/f")


def suspicious_task():
    try:
        run_quietly("schtasks", "/create", "/tn", NAME, "/tr", "cmd.exe /c echo AR IGNITE test", "/sc", "once",
                    "/st", "00:00", "/f")
    finally:
        run_quietly("schtasks", "/delete", "/tn", NAME, "/f")


def suspicious_service():
    try:
        # Created but never started.
        run_quietly("sc", "create", NAME, "binPath=", "cmd.exe /c echo AR IGNITE test", "start=", "demand")
    finally:
        run_quietly("sc", "delete", NAME)


def user_created():
    try:
        powershell(f"New-LocalUser -Name {NAME} -NoPassword -Disabled")
    finally:
        powershell(f"Remove-LocalUser -Name {NAME}")


# The other rules are not simulated because even a harmless version would mean touching backups, antivirus,
# logs or the Administrators group. The demo and the tests cover them.
STEPS = [download_and_run, encoded_powershell, discovery_burst, run_key_persistence, brute_force, password_spray,
         suspicious_task, suspicious_service, user_created]


def run(db_path, is_admin):
    if not is_admin:
        sys.exit("Open the terminal as administrator, because some steps create a test task, service and user.")
    db = storage.connect(db_path)
    newest = db.execute("SELECT MAX(checked) FROM sources").fetchone()[0]
    if not newest or time.time() - newest > 30:
        sys.exit("Start AR IGNITE first, in another administrator terminal.")

    started = time.time()
    for step in STEPS:
        print(f"Simulating {step.__name__}")
        step()

    print(f"\nWaiting up to {WAIT_SECONDS} seconds for the alerts\n")
    wanted, seen = {step.__name__ for step in STEPS}, set()
    deadline = time.time() + WAIT_SECONDS
    while wanted - seen and time.time() < deadline:
        time.sleep(1)
        seen = {r["rule_id"] for r in db.execute("SELECT rule_id FROM alerts WHERE last_ts>=?", (started - 1,))}
    for step in STEPS:
        print(f"  {'DETECTED' if step.__name__ in seen else 'MISSED  '}  {step.__name__}")
    if wanted - seen:
        sys.exit("\nSome were missed. Check that scripts\\setup.ps1 was run and that every log source shows OK.")
