"""What the dashboard relies on, and what the API must never send to it."""

import json
import re

from conftest import STEPS, Visitor

from sentinel.config import Settings, settings_from_env

RAW_TOKEN = re.compile(r"lk_[0-9a-f]{8,}")


def test_home_list_gives_the_address_the_gateway_uses(visitor):
    body = visitor.attack("scan")
    addresses = {d["key"]: d["ip"] for d in body["home"]}
    assert len(set(addresses.values())) == len(addresses)
    for key, ip in addresses.items():
        assert ip == visitor.lab.home.ip(key)
    assert body["incidents"][0]["sources"] == [addresses["attacker"]]


def test_no_raw_token_or_password_reaches_the_page(make_api):
    visitor = Visitor(*make_api(hide_tokens=True))
    visitor.scenario("phone")
    visitor.post("/api/scan")
    for step in STEPS:
        text = json.dumps(visitor.attack(step))
        assert not RAW_TOKEN.search(text)
        assert "admin / admin" not in text
    assert "lab-lock-7Qv2-Ridge" not in text and "lab-speaker" not in text
    assert "(hidden, ends " in json.dumps(visitor.state()["attacker"])
    for path in ("/api/audit", "/api/state"):
        assert not RAW_TOKEN.search(visitor.get(path).text)


def test_hiding_tokens_is_the_default_and_no_variable_turns_it_off(monkeypatch):
    monkeypatch.setenv("HIDE_TOKENS", "false")
    assert Settings().hide_tokens and settings_from_env().hide_tokens


def test_the_hidden_token_still_works_for_the_attacker(make_api):
    visitor = Visitor(*make_api(hide_tokens=True))
    body = visitor.attack()
    assert any(t["uses"] for t in body["honeytokens"])


def test_reset_time_is_recorded_and_nothing_else_survives(visitor):
    assert visitor.state()["reset_at"] is None
    visitor.attack()
    visitor.scenario("phone")
    body = visitor.post("/api/session/reset").json()
    assert body["reset_at"]
    for part in ("incidents", "honeytokens", "actions", "audit", "investigations", "devices"):
        assert body[part] == []
    assert body["attacker"]["log"] == [] and not body["attacker"]["ready"]["token"]


def test_reset_time_stays_in_its_own_lab(make_api):
    app, api = make_api()
    mine, other = Visitor(app, api), Visitor(app, api)
    mine.post("/api/session/reset")
    assert other.state()["reset_at"] is None


def test_health_names_the_running_version(make_api):
    _, api = make_api(version="abc123")
    assert api.get("/api/health").json()["version"] == "abc123"
