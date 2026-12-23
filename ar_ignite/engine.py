"""Detection engine: loads Sigma-style YAML rules and checks each event against them."""
import ast
import re
from collections import defaultdict, deque
from pathlib import Path

import yaml

from .storage import LEVELS

RULES_DIR = Path(__file__).parent.parent / "rules"
MAX_GROUPS = 1000

MODIFIERS = {
    "": lambda value, want: value.lower() == want.lower(),
    "contains": lambda value, want: want.lower() in value.lower(),
    "startswith": lambda value, want: value.lower().startswith(want.lower()),
    "endswith": lambda value, want: value.lower().endswith(want.lower()),
    "re": lambda value, want: re.search(want, value, re.IGNORECASE) is not None,
}


class RuleError(ValueError):
    pass


class Fields(dict):
    """Event fields for the plain-English templates. A missing field reads 'unknown'."""
    def __missing__(self, key):
        return "unknown"


def match_selection(selection, fields):
    """Every field must match; a list of values means any of them, or all with |all."""
    for key, wanted in selection.items():
        name, *modifiers = key.split("|")
        need_all = "all" in modifiers
        test = MODIFIERS[next((m for m in modifiers if m != "all"), "")]
        value = str(fields.get(name) or "")
        hits = (test(value, str(want)) for want in (wanted if isinstance(wanted, list) else [wanted]))
        if not (all(hits) if need_all else any(hits)):
            return False
    return True


def match_condition(node, selections, fields):
    """Evaluate a condition such as 'selection and not filter'."""
    if isinstance(node, ast.BoolOp):
        results = (match_condition(v, selections, fields) for v in node.values)
        return all(results) if isinstance(node.op, ast.And) else any(results)
    if isinstance(node, ast.UnaryOp):
        return not match_condition(node.operand, selections, fields)
    return match_selection(selections[node.id], fields)


class Rule:
    def __init__(self, raw, rule_id):
        self.id = rule_id
        self.title, self.level = raw["title"], raw["level"]
        self.mitre, self.explain = raw["mitre"], raw["explain"]
        self.channels = raw["logsource"]["channel"]
        if isinstance(self.channels, str):
            self.channels = [self.channels]
        self.selections = dict(raw["detection"])
        self.condition = self._parse(self.selections.pop("condition"))
        self.correlation = raw.get("correlation")
        self._validate()
        if self.correlation:
            self.followed_by = self.correlation.get("followed_by")
            if self.followed_by:
                self.followed_by = self._parse(self.followed_by)
            self.groups = defaultdict(deque)

    def _parse(self, text):
        """Conditions are parsed, never eval'd, so a rule file cannot run code."""
        tree = ast.parse(text, mode="eval").body
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                if node.id not in self.selections:
                    raise RuleError(f"condition uses unknown selection '{node.id}'")
            elif not isinstance(node, (ast.BoolOp, ast.And, ast.Or, ast.Not, ast.Load)) and not (
                    isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not)):
                raise RuleError(f"condition '{text}' may only use and, or, not and brackets")
        return tree

    def _validate(self):
        if self.level not in LEVELS:
            raise RuleError(f"level must be one of {LEVELS}")
        for selection in self.selections.values():
            for key, wanted in selection.items():
                name, *modifiers = key.split("|")
                if unknown := set(modifiers) - set(MODIFIERS) - {"all"}:
                    raise RuleError(f"unknown modifier {unknown} on {name}")
                if "re" in modifiers:
                    for pattern in wanted if isinstance(wanted, list) else [wanted]:
                        re.compile(pattern)
        for key in ("what", "why", "action"):
            self.explain[key].format_map(Fields())
        for technique in self.mitre:
            technique["id"], technique["name"], technique["tactics"]
        if self.correlation:
            self.correlation["group_by"], self.correlation["timespan"], self.correlation["count"]

    def check(self, event, fields):
        if event["channel"] not in self.channels:
            return None
        if self.correlation:
            return self._correlate(event, fields)
        if match_condition(self.condition, self.selections, fields):
            looked_at = sorted({key.split("|")[0] for s in self.selections.values() for key in s})
            return self._alert(event, fields, [str(fields.get(name, "")) for name in looked_at])
        return None

    def _correlate(self, event, fields):
        # shortcut: windows live in memory, so a restart forgets partial counts; rebuild from the events table if needed
        rule, ts = self.correlation, event["ts"]
        key = str(fields.get(rule["group_by"], "")).lower()
        counted = match_condition(self.condition, self.selections, fields)
        closing = self.followed_by and match_condition(self.followed_by, self.selections, fields)
        if not counted and not (closing and key in self.groups):
            return None

        window = self.groups[key]
        while window and window[0][0] < ts - rule["timespan"]:
            window.popleft()
        if counted:
            window.append((ts, str(fields.get(rule.get("distinct"), "")).lower()))
        self._forget_old_groups(ts)

        total = len({value for _, value in window}) if rule.get("distinct") else len(window)
        if total < rule["count"] or (self.followed_by and not closing):
            return None
        if self.followed_by:
            window.clear()
        return self._alert(event, fields | {"count": total}, [key])

    def _forget_old_groups(self, now):
        """Stops an attacker filling memory by trying endless different names."""
        if len(self.groups) > MAX_GROUPS:
            oldest = now - self.correlation["timespan"]
            for key in [k for k, w in self.groups.items() if not w or w[-1][0] < oldest]:
                del self.groups[key]

    def _alert(self, event, fields, key):
        # Cap long values, since one PowerShell script can fill the whole message.
        short = Fields({k: v if len(str(v)) <= 300 else str(v)[:300] + "..." for k, v in fields.items()})
        if short.get("IpAddress") in ("-", "127.0.0.1", "::1"):
            short["IpAddress"] = "this PC"
        return {
            "rule_id": self.id, "title": self.title, "level": self.level, "ts": event["ts"],
            "dedup_key": "|".join(key),
            "explain": {k: self.explain[k].format_map(short).strip() for k in ("what", "why", "action")},
            "event": event,
        }


def load_rules(folder=RULES_DIR):
    rules = []
    for path in sorted(Path(folder).glob("*.yml")):
        try:
            rules.append(Rule(yaml.safe_load(path.read_text(encoding="utf-8")), path.stem))
        except KeyError as error:
            raise RuleError(f"{path.name}: missing {error}") from error
        except (ValueError, TypeError, AttributeError, SyntaxError, re.error, yaml.YAMLError) as error:
            raise RuleError(f"{path.name}: {error}") from error
    if not rules:
        raise RuleError(f"no rules found in {folder}")
    return rules


class Engine:
    def __init__(self, rules=None):
        self.rules = load_rules() if rules is None else rules

    def check(self, event):
        fields = {**event["data"], "EventID": event["event_id"], "Provider": event["provider"],
                  "Computer": event["computer"]}
        return [alert for rule in self.rules if (alert := rule.check(event, fields))]
