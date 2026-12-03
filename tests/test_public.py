"""Public smoke tests for EDR quarantine request handling."""

from __future__ import annotations

import hashlib

import pytest

from edr_quarantine import (
    EVENTS,
    SIGNAL_WEIGHTS,
    adjudicate,
    build_action,
    check_risk,
    decide,
    parse_host,
    quarantine_state,
    score_evidence,
)

HOST = "host=WEB-01.Corp; os=Server; risk=73; sensor=Healthy; tenant=Acme"


def record(os_class="workstation", sensor="healthy", risk="40", host="ws-01"):
    return "host=" + host + "; os=" + os_class + "; risk=" + risk + "; sensor=" + sensor


def ctx(**overrides):
    base = {
        "signals": ["credential_dump", "lsass_access", "lateral_scan"],
        "state": "requested",
        "event": "approve",
        "allowlisted": False,
        "suspended": False,
    }
    base.update(overrides)
    return base


def test_host_record_is_strict() -> None:
    parsed = parse_host(HOST)
    assert parsed["host"] == "web-01.corp"
    assert parsed["os"] == "server"
    assert parsed["risk"] == 73
    assert parsed["tenant"] == "acme"
    assert parsed["fields"] == ("host", "os", "risk", "sensor", "tenant")
    with pytest.raises(ValueError):
        parse_host(record() + "; os=server")
    with pytest.raises(ValueError):
        parse_host(record() + "; camera=1")
    with pytest.raises(ValueError):
        parse_host("host=WEB_01; os=server; risk=10; sensor=healthy")
    with pytest.raises(ValueError):
        parse_host("host=ws-01; os=server; risk=10")


def test_risk_is_canonical_decimal() -> None:
    assert check_risk("0") == 0
    assert check_risk("85") == 85
    assert check_risk("100") == 100
    for bad in ("101", "-1", "1e2", "050", " 42", "4 2", "1000", 42, True, ""):
        with pytest.raises(ValueError):
            check_risk(bad)


def test_evidence_score_deduplicates_and_caps() -> None:
    host = parse_host(record())
    assert score_evidence(host, ["credential_dump"]) == 40
    assert score_evidence(host, ["credential_dump", "credential_dump"]) == 40
    assert score_evidence(host, ["c2_beacon", "lateral_scan"]) == 50
    assert score_evidence(host, list(SIGNAL_WEIGHTS)) == 100
    assert score_evidence(host, []) == 0
    with pytest.raises(ValueError):
        score_evidence(host, ["rootkit", "c2_beacon"])


def test_policy_protects_sensitive_hosts() -> None:
    assert decide(parse_host(record()), 95) == "isolate"
    assert decide(parse_host(record()), 85) == "isolate"
    assert decide(parse_host(record()), 84) == "restrict"
    assert decide(parse_host(record()), 59) == "monitor"
    assert decide(parse_host(record()), 95, allowlisted=True) == "restrict"
    server = parse_host(record(os_class="server", risk="10"))
    assert decide(server, 90) == "isolate"
    assert decide(server, 89) == "restrict"
    degraded = parse_host(record(sensor="degraded"))
    assert decide(degraded, 95) == "restrict"


def test_request_machine_and_action_binding() -> None:
    assert quarantine_state("requested", "approve") == "approved"
    assert quarantine_state("approved", "apply") == "applied"
    assert quarantine_state("applied", "release") == "released"
    assert quarantine_state("applied", "deny") == "denied"
    for event in EVENTS:
        with pytest.raises(ValueError):
            quarantine_state("released", event)
    with pytest.raises(ValueError):
        quarantine_state("requested", "release")
    parsed = parse_host(record())
    isolate = build_action(parsed, "isolate")
    restrict = build_action(parsed, "restrict")
    assert isolate["action_id"] != restrict["action_id"]
    payload = "|".join((parsed["host"], parsed["os"], str(parsed["risk"]),
                        parsed["sensor"], "isolate"))
    assert isolate["action_id"] == hashlib.sha256(payload.encode("ascii")).hexdigest()
    assert adjudicate(record(risk="44"), ctx())["verdict"] == "allow"