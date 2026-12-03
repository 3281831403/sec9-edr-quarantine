"""EDR quarantine request adjudication.

A request moves through parsing, evidence scoring, policy selection, request
state transition and action materialisation.  Every stage is atomic: a later
stage never runs after an earlier one failed, and a failed request keeps its
input state while exposing no action.
"""

from __future__ import annotations

import hashlib

HOST_FIELDS = ("host", "os", "risk", "sensor", "tenant")
OS_CLASSES = ("workstation", "server", "controller")
SENSOR_STATES = ("healthy", "degraded", "offline")
SIGNAL_WEIGHTS = {
    "credential_dump": 40,
    "lsass_access": 35,
    "unsigned_driver": 25,
    "lateral_scan": 20,
    "c2_beacon": 30,
}
ACTIONS = ("monitor", "restrict", "isolate")
STATES = ("requested", "approved", "applied", "released", "denied")
EVENTS = ("approve", "apply", "release", "deny")
TERMINAL_STATES = ("released", "denied")

_TRANSITIONS = {
    ("requested", "approve"): "approved",
    ("requested", "deny"): "denied",
    ("approved", "apply"): "applied",
    ("approved", "deny"): "denied",
    ("applied", "release"): "released",
    ("applied", "deny"): "denied",
}
_EVENT_OK = {
    "isolate": ("approve", "apply"),
    "restrict": ("approve", "apply"),
    "monitor": ("deny",),
}
_HOST_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-")
_DIGITS = set("0123456789")
_ERROR = "invalid edr quarantine input"


def parse_host(text):
    """Parse one host record; duplicates and unknown fields are rejected."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key not in HOST_FIELDS:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    for name in ("host", "os", "risk", "sensor"):
        if name not in fields:
            raise ValueError(_ERROR)
    host = fields["host"].lower()
    if not 3 <= len(host) <= 63:
        raise ValueError(_ERROR)
    if not set(host) <= _HOST_CHARS:
        raise ValueError(_ERROR)
    if not host[0].isalnum() or not host[-1].isalnum():
        raise ValueError(_ERROR)
    os_class = fields["os"].lower()
    if os_class not in OS_CLASSES:
        raise ValueError(_ERROR)
    sensor = fields["sensor"].lower()
    if sensor not in SENSOR_STATES:
        raise ValueError(_ERROR)
    return {
        "host": host,
        "os": os_class,
        "risk": check_risk(fields["risk"]),
        "sensor": sensor,
        "tenant": fields.get("tenant", "").lower(),
        "fields": tuple(sorted(seen)),
    }


def check_risk(value):
    """Return the canonical risk score in the closed range zero to one hundred."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    if not value.isascii() or not value.isdigit() or not set(value) <= _DIGITS:
        raise ValueError(_ERROR)
    if len(value) > 3:
        raise ValueError(_ERROR)
    if len(value) > 1 and value[0] == "0":
        raise ValueError(_ERROR)
    number = int(value)
    if not 0 <= number <= 100:
        raise ValueError(_ERROR)
    return number


def score_evidence(host, signals):
    """Sum distinct evidence weights and cap the total at one hundred."""
    if not isinstance(host, dict) or host.get("os") not in OS_CLASSES:
        raise ValueError(_ERROR)
    if isinstance(signals, (str, bytes)) or signals is None:
        raise ValueError(_ERROR)
    try:
        items = list(signals)
    except TypeError:
        raise ValueError(_ERROR) from None
    total = 0
    seen = set()
    for code in items:
        if not isinstance(code, str) or code not in SIGNAL_WEIGHTS:
            raise ValueError(_ERROR)
        if code in seen:
            continue
        seen.add(code)
        total += SIGNAL_WEIGHTS[code]
    return min(100, total)


def decide(host, score, allowlisted=False):
    """Select monitor, restrict or isolate, never escalating an unsafe host."""
    if not isinstance(host, dict) or host.get("os") not in OS_CLASSES:
        raise ValueError(_ERROR)
    if isinstance(score, bool) or not isinstance(score, int):
        raise ValueError(_ERROR)
    if not 0 <= score <= 100:
        raise ValueError(_ERROR)
    if not isinstance(allowlisted, bool):
        raise ValueError(_ERROR)
    isolate_at = {"workstation": 85, "server": 90, "controller": 80}[host["os"]]
    restrict_at = {"workstation": 60, "server": 65, "controller": 55}[host["os"]]
    if score >= isolate_at:
        action = "isolate"
    elif score >= restrict_at:
        action = "restrict"
    else:
        action = "monitor"
    if allowlisted and action == "isolate":
        action = "restrict"
    if host.get("sensor") != "healthy" and action == "isolate":
        action = "restrict"
    return action


def quarantine_state(state, event):
    """Return the successor request state; released and denied are terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL_STATES:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def build_action(host, action):
    """Materialise the action identifier bound to the whole decision."""
    if action not in ACTIONS:
        raise ValueError(_ERROR)
    if not isinstance(host, dict):
        raise ValueError(_ERROR)
    try:
        host_name = host["host"]
        os_class = host["os"]
        risk = host["risk"]
        sensor = host["sensor"]
    except KeyError:
        raise ValueError(_ERROR) from None
    if os_class not in OS_CLASSES or sensor not in SENSOR_STATES:
        raise ValueError(_ERROR)
    if isinstance(risk, bool) or not isinstance(risk, int) or not 0 <= risk <= 100:
        raise ValueError(_ERROR)
    payload = "|".join((host_name, os_class, str(risk), sensor, action))
    return {
        "host": host_name,
        "action": action,
        "action_id": hashlib.sha256(payload.encode("ascii")).hexdigest(),
    }


def adjudicate(text, ctx):
    """Walk parse, score, policy, state and action in that fixed order."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "action": None,
        "action_id": None,
        "score": None,
        "state": None,
    }
    if not isinstance(ctx, dict):
        return result
    try:
        host = parse_host(text)
        state = ctx["state"]
        event = ctx["event"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "score"
    result["reason"] = "bad_signal"
    try:
        score = score_evidence(host, ctx["signals"])
    except (ValueError, KeyError, TypeError):
        return result
    result["score"] = score
    result["stage"] = "policy"
    result["reason"] = "blocked"
    if ctx.get("suspended"):
        return result
    try:
        action = decide(host, score, allowlisted=ctx.get("allowlisted", False))
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if event not in _EVENT_OK[action]:
        return result
    result["reason"] = "bad_transition"
    try:
        settled = quarantine_state(state, event)
    except ValueError:
        return result
    try:
        built = build_action(host, action)
    except ValueError:
        return result
    result["state"] = settled
    result["action"] = action
    result["action_id"] = built["action_id"]
    result["verdict"] = "allow"
    result["stage"] = "settle"
    result["reason"] = ""
    return result