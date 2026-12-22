"""Every new home is checked once by itself, and a broken check never looks clean."""

import pytest
from conftest import Visitor

from sentinel import checks, sessions
from sentinel.agent import Notebook, use_tool
from sentinel.sessions import _Bench


def problems(body):
    return sum(
        c["result"] == "found"
        for d in body["devices"] if not d["decoy"] and d["answered_last_scan"]
        for c in d["checks"]
    )


def camera_finding(visitor):
    bench = _Bench(visitor.app.state.labs, visitor.lab, visitor.lab.world)
    case = bench.case_file(bench.incidents()[0])
    return use_tool(case, Notebook(), "list_vulnerabilities", visitor.lab.home.ip("camera"))


def break_checks(monkeypatch, name="check_device", only=None):
    real = getattr(checks, name)

    def broken(link, device):
        if only is None or device.type == only:
            raise RuntimeError("the check broke")
        return real(link, device)

    monkeypatch.setattr(sessions, name, broken)


def test_a_new_lab_is_checked_once_and_counts_its_real_problems(visitor):
    body = visitor.state()
    assert body["device_check"]["status"] == "done"
    assert body["device_check"]["problems"] == problems(body) == 6
    for _ in range(3):  # reading again starts nothing
        body = visitor.state()
    assert body["last_scan"]["number"] == 1
    assert all(len(d["checks"]) == 4 and not d["check_failed"] for d in body["devices"])


def test_every_finding_rests_on_stored_events(visitor):
    for device in visitor.state()["devices"]:
        for check in device["checks"]:
            assert check["events"] or check["result"] == "not_applicable"
            for seq in check["events"]:
                event = visitor.get(f"/api/events/{seq}").json()
                assert (event["origin"], event["dst_ip"]) == ("scanner", device["ip"])


def test_a_reset_home_is_checked_again(visitor):
    before = visitor.state()["device_check"]["at"]
    body = visitor.post("/api/session/reset").json()
    assert (body["last_scan"]["number"], body["device_check"]["problems"]) == (1, 6)
    assert body["device_check"]["at"] > before


def test_a_home_without_weak_devices_shows_zero(visitor):
    for key in ("camera", "bulb", "speaker"):
        visitor.plug(key, False)
    body = visitor.post("/api/scan").json()
    assert (body["device_check"]["status"], body["device_check"]["problems"]) == ("done", 0)


def test_reports_use_the_result_and_never_say_not_checked(visitor):
    report = visitor.attack()["investigations"][0]
    text = " ".join(s["text"] for s in report["steps"])
    assert "Factory default password" in text
    assert "not been scanned" not in text and "unknown" not in text


def test_a_check_that_breaks_is_reported_as_failed(visitor, monkeypatch):
    monkeypatch.setattr(sessions, "discover", lambda *_: 1 / 0)
    body = visitor.post("/api/session/reset").json()
    assert (body["device_check"]["status"], body["device_check"]["problems"]) == ("failed", None)
    assert (body["devices"], body["last_scan"]) == ([], None)


def test_one_broken_device_does_not_hide_the_others(visitor, monkeypatch):
    break_checks(monkeypatch, only="camera")
    body = visitor.post("/api/session/reset").json()
    assert body["device_check"]["status"] == "partial"
    assert body["device_check"]["problems"] == problems(body) == 3
    camera = next(d for d in body["devices"] if d["type"] == "camera")
    assert (camera["check_failed"], camera["checks"]) == (True, [])
    visitor.attack("scan", "password", "files")
    finding = camera_finding(visitor)
    assert "did not finish" in finding.text and finding.data["found"] is None


@pytest.mark.parametrize("status, said", [("failed", "did not finish"), ("not_run", "No device check has run")])
def test_the_report_says_why_there_is_no_result(visitor, monkeypatch, status, said):
    monkeypatch.setattr(sessions, "discover", lambda *_: 1 / 0)
    visitor.post("/api/session/reset")
    monkeypatch.undo()
    visitor.lab.world.device_check["status"] = status
    visitor.attack("scan", "password", "files")
    finding = camera_finding(visitor)
    assert said in finding.text
    assert "no problems" not in finding.text


def test_a_lab_still_starts_when_its_check_breaks(make_api, monkeypatch):
    monkeypatch.setattr(sessions, "discover", lambda *_: 1 / 0)
    visitor = Visitor(*make_api())
    assert visitor.state()["device_check"]["status"] == "failed"
    assert visitor.attack()["actions"][0]["status"] == "active"


def test_resets_are_limited_because_each_one_checks_the_home(make_api):
    visitor = Visitor(*make_api(actions_per_minute_per_lab=2))
    codes = [visitor.post("/api/session/reset").status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_a_device_that_stopped_answering_is_not_reported_as_checked(visitor):
    """Its earlier results are kept in the list, but a new check did not reach it."""
    visitor.post("/api/home/lock/connection", json={"connected": False})
    visitor.post("/api/scan")
    lab = visitor.lab
    ip = lab.home.ip("lock")
    rows = {d["ip"]: d for d in visitor.state()["devices"]}
    assert rows[ip]["answered_last_scan"] is False
    bench = _Bench(visitor.app.state.labs, lab, lab.world)
    assert bench._check_status(rows[ip]) == "no_answer"
    assert bench._check_status(rows[lab.home.ip("bulb")]) == "done"
