# AR IGNITE - Threat Detection System

AR IGNITE watches the logs on a Windows 11 PC, spots signs of an attack and explains each one in plain English. It is a small SIEM (security information and event management system), the kind of tool security teams use every day.

Built by **AR IGNITE**: Anjali and Rushil.

![Dashboard with alerts, a timeline and a plain-English explanation](docs/dashboard.png)

- **17 detection rules** mapped to [MITRE ATT&CK](https://attack.mitre.org/) v20, from password guessing to ransomware preparation
- **Correlation** across events, such as many failed sign-ins followed by a success
- **Plain-English alerts** that say what happened, why it matters and what to do
- **Live dashboard** with severity, timeline, evidence and ATT&CK coverage
- **Email alerts** through your own email account
- **Attack simulator** that safely triggers real detections

Everything runs on your PC and is free. Logs leave it only if you turn on email alerts.

## Try the demo

You need Windows and [Python](https://www.python.org/downloads/) 3.11 or newer. In PowerShell, from this folder:

```powershell
py -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m ar_ignite demo
```

Open http://127.0.0.1:8470. The demo uses made-up events and needs no administrator rights.

## Monitor your PC

1. Open PowerShell **as administrator** in this folder and turn on the logs. This needs Windows 11 with the built-in Sysmon feature (2026 updates).

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
   ```

   It records sign-ins, account changes, scheduled tasks and PowerShell scripts, and turns on Sysmon. `scripts\undo.ps1` puts your original settings back.

2. In the same window, start AR IGNITE. Stop it with Ctrl+C.

   ```powershell
   .venv\Scripts\python -m ar_ignite
   ```

3. In a second administrator window, test it. The simulator runs harmless versions of nine attacks, cleans up after itself and reports which ones were detected.

   ```powershell
   .venv\Scripts\python -m ar_ignite simulate
   ```

### Email alerts

Copy `config.example.yml` to `config.yml`, set `enabled: true` and fill in your details. Gmail needs an [app password](https://myaccount.google.com/apppasswords), which is free but requires 2-Step Verification. Check it with:

```powershell
.venv\Scripts\python -m ar_ignite test-email
```

Git ignores `config.yml`, so your password is not uploaded.

## How it works

```mermaid
flowchart LR
    L[Windows logs] --> C[Collector] --> E[Detection engine]
    R[YAML rules] --> E
    E --> D[(SQLite)]
    D --> W[Dashboard]
    D --> M[Email]
```

| File | Job |
|---|---|
| `ar_ignite/collector.py` | Reads new events every 3 seconds and remembers its place, so it catches up after a restart |
| `ar_ignite/engine.py` | Checks each event against the rules, and links events over time |
| `ar_ignite/storage.py` | Saves events and alerts, and groups repeats of the same alert |
| `ar_ignite/dashboard.py` | Serves the dashboard on this PC only |
| `ar_ignite/notify.py` | Emails new alerts, and retries if sending fails |
| `ar_ignite/simulate.py` | Runs the safe attack simulations |

![MITRE ATT&CK coverage](docs/coverage.png)

## Writing a rule

Rules are modelled on [Sigma](https://sigmahq.io/). Each one is a file in `rules/`:

```yaml
title: Repeated failed sign-ins
level: high                       # low, medium, high or critical
mitre:
  - {id: T1110.001, name: Password Guessing, tactics: [Credential Access]}
logsource: {channel: Security}
detection:
  failure: {EventID: 4625}        # also: Field|contains, |startswith, |endswith, |re, |all
  condition: failure              # selections joined with and, or, not
correlation:                      # optional: 10 matches for one account in 5 minutes
  group_by: TargetUserName
  timespan: 300
  count: 10
explain:
  what: The account "{TargetUserName}" had {count} failed sign-ins within 5 minutes.
  why: Someone may be guessing the password.
  action: Change the password if this was not you.
```

Add a sample attack to `ar_ignite/samples.yml`, because the tests fail for any rule without one. If the rule needs a new event ID, add it to `CHANNELS` in `collector.py`.

## Tests

```powershell
.venv\Scripts\python -m unittest
```

They check that every rule fires on its sample attack, that no other rule does, and that everyday activity stays quiet.

## Limits

- It detects attacks but does not block them. Keep your antivirus on.
- It covers 10 of the 15 ATT&CK tactics. The dashboard lists the ones it misses.
- Someone with administrator rights could stop it or edit its files.
- Some installers and developer tools behave like attacks, so expect a few false alarms from the PowerShell rules.
- Wrong Windows Hello PINs may not be recorded as failed sign-ins.
- The database in `data/` holds private details from your logs. Git ignores it, so do not share it.
- Antivirus may react to the attack text in the rules and samples. Defender did so once during development, when that text was part of a command.
