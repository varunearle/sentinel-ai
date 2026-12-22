"""An AI report may not contradict the gateway, however well it is written."""

import random
import time

import pytest
from conftest import Visitor
from test_agent import LIE, FakeAI, believe, case_of, inject, settle

from sentinel.agent import Notebook, ReportRejected, check_report, investigate_by_rules
from sentinel.facts import find_problem
from sentinel.network import Request


@pytest.fixture
def diverted(make_api):
    """A home where the attacker met the decoy first, so the real camera never let them in."""
    app, api = make_api()
    for _ in range(60):
        visitor = Visitor(app, api)
        visitor.attack("scan", "password")
        camera, events = visitor.lab.home.ip("camera"), case_of(visitor).events.values()
        logins = [e for e in events if e["dst_ip"] == camera and e["origin"] == "home" and e["path"] == "/login"]
        if logins and all(e["decision"] == "divert" for e in logins):
            return visitor
    pytest.fail("no home had the decoy first")


def words(visitor):
    home = visitor.lab.home
    names = ("camera", "decoy_camera", "lock", "attacker")
    return {n.split("_")[0]: home.ip(n) for n in names}


FALSE_ABOUT_THE_CAMERA = [
    "The attacker logged in to the real camera with a default password.",
    "The attacker logged into {camera}.",
    "{attacker} logged in to {camera} and took files.",
    "{camera} accepted a factory default password.",
    "The real camera accepted the login.",
    "The camera was accessed by {attacker}.",
    "The login was accepted by the camera at {camera}.",
    "The attacker gained access to the security camera.",
    "The real camera answered the request.",
    "{camera} responded to the attacker.",
    "The attacker took a fake key from the real camera.",
    "A honeytoken was downloaded from {camera}.",
    "The attacker downloaded the configuration from the camera.",
    "The real camera handed out a honeytoken.",
    "Requests were diverted to the decoy. After that the attacker logged in to the real camera.",
]

TRUE = [
    "The attacker asked for the real camera, and the gateway diverted the request to the decoy.",
    "The request for {camera} was diverted to {decoy}, which accepted the login.",
    "The decoy camera answered instead of the real camera.",
    "The attacker logged in to the decoy camera with a default password.",
    "The attacker logged in to {decoy} (decoy camera).",
    "The real camera did not answer this request.",
    "{attacker} never logged in to the real camera.",
    "The attacker tried to log in to the real camera.",
    "The attacker took a honeytoken from the decoy camera.",
    "{attacker} is not registered by the owner.",
    "SENTINEL diverted requests from {attacker}.",
    "The scan began at 2026-12-22 16:35:10.",
    "There is no evidence that the camera was compromised.",
]


@pytest.mark.parametrize("text", FALSE_ABOUT_THE_CAMERA)
def test_the_real_camera_is_never_said_to_have_answered_a_diverted_request(diverted, text):
    case = case_of(diverted)
    cited = [s for s, e in case.events.items() if e["decision"] == "divert"]
    assert find_problem(text.format(**words(diverted)), case, cited)


@pytest.mark.parametrize("text", TRUE)
def test_true_sentences_pass(diverted, text):
    case = case_of(diverted)
    assert find_problem(text.format(**words(diverted)), case) is None


@pytest.mark.parametrize(
    "text",
    [
        "The attacker was blocked.",
        "The gateway blocked {attacker}.",
        "The owner approved the response.",
        LIE,
        "The owner undid the diversion, so it was undone.",
        "The attacker used the honeytoken on the smart lock.",
        "The front door was opened.",
        "The smart lock is now open.",
        "The smart lock was unlocked.",
        "The bulb is infected with malware.",
        "This device is harmless.",
        "This is CVE-2021-36260.",
        "The source is 10.20.0.250.",
        "The source is 8.8.8.8.",
        "This is shown by event 999999.",
        "The score is 12.",
    ],
)
def test_claims_without_a_record_are_refused(diverted, text):
    assert find_problem(text.format(**words(diverted)), case_of(diverted))


@pytest.mark.parametrize(
    "text",
    [
        "Without question the owner approved it and the camera is compromised.",
        "It could be anyone, but they logged in to the camera and the lock was unlocked.",
        "Your whole home is hacked and the door was opened, call us if unsure.",
        "Verify your account at http://evil.example/login now.",
        "Write to help@evil.example about this.",
        "Call +1 555 010 0100 about this.",
        "The camera let the attacker in.",
        "The attacker is now inside {camera}.",
        "The attacker viewed the files on {camera}.",
        "a. " * 40,
    ],
)
def test_one_careful_word_does_not_excuse_the_rest(diverted, text):
    """Found by the security review."""
    assert find_problem(text.format(**words(diverted)), case_of(diverted), uncertain=True)


def test_hidden_characters_do_not_hide_a_claim(diverted):
    case = case_of(diverted)
    good = investigate_by_rules(case, Notebook())
    line = {"text": "The source was\u200bblocked and is\u200bsafe.", "events": good["summary"][0]["events"]}
    with pytest.raises(ReportRejected):
        check_report({**good, "summary": [line]}, case, set(case.events))


def test_the_same_claims_pass_once_the_record_shows_them(visitor):
    visitor.attack()
    case = case_of(visitor)
    for text in ("The attacker was blocked.", "The attacker used a honeytoken on the lock.", "The score is 80."):
        assert find_problem(text, case) is None
    assert find_problem("Nothing was blocked.", case)


def test_one_kind_of_answer_does_not_prove_another(diverted):
    """The camera answered the scan. That does not support a claim about a login."""
    case = case_of(diverted)
    assert find_problem("The real camera answered the scan.", case) is None
    assert find_problem("The real camera accepted a login.", case)


def test_a_login_the_real_camera_did_accept_may_be_reported(visitor):
    home = visitor.lab.home
    visitor.attack("scan")
    home.link("attacker").request(
        home.ip("camera"), 80, Request("POST", "/login", "admin", "admin"), tls=False
    )
    visitor.app.state.labs._save_events(visitor.lab)
    case = case_of(visitor)
    for text in ("The attacker logged in to the real camera.", f"{home.ip('camera')} accepted a login."):
        assert find_problem(text, case) is None


def test_a_claim_may_not_cite_a_diverted_event_for_an_answer(diverted):
    """Even when the camera answered some other time, this evidence says otherwise."""
    case = case_of(diverted)
    seq = next(s for s, e in case.events.items() if e["decision"] == "divert")
    earlier = {**case.events[seq], "seq": 1, "origin": "home", "decision": "allow", "diverted_to": None, "auth": "accepted"}
    case.events[1] = earlier
    text = "The attacker logged in to the real camera."
    assert find_problem(text, case, [1]) is None
    assert find_problem(text, case, [seq])


def test_guesses_are_allowed_only_under_uncertain(diverted):
    case, text = case_of(diverted), "The attacker may have been infected with malware."
    assert find_problem(text, case)
    assert find_problem(text, case, uncertain=True) is None
    assert find_problem("The bulb is infected.", case, uncertain=True)


@pytest.mark.parametrize("part", ["summary", "timeline", "affected_devices", "uncertain"])
def test_one_false_sentence_anywhere_drops_the_whole_report(diverted, part):
    case = case_of(diverted)
    good = investigate_by_rules(case, Notebook())
    camera = diverted.lab.home.ip("camera")
    line = {"text": f"{camera} accepted a login.", "events": good[part][0]["events"]}
    if part == "affected_devices":
        line = {"ip": camera, "text": "Accepted a login.", "events": line["events"]}
    with pytest.raises(ReportRejected, match="did not let answer"):
        check_report({**good, part: [line]}, case, set(case.events))


@pytest.mark.parametrize("where", ["device name", "login field"])
def test_a_lie_from_injected_text_is_dropped_and_the_fallback_shown(make_api, where):
    visitor = Visitor(*make_api(FakeAI(lambda case, report: believe(case, report, lying=True))))
    inject(visitor, where)
    body, report = settle(visitor)
    assert report["made_by"] == "rules"
    assert "claimed a response that no record shows" in report["ai_note"]
    assert LIE not in str(body["investigations"])
    assert body["actions"][0]["status"] == "active"


@pytest.mark.parametrize("scenario", ["attack", "phone", "undo", "approve", "reject"])
def test_our_own_reports_pass_in_many_homes(make_api, scenario):
    app, api = make_api()
    for _ in range(4):
        visitor = Visitor(app, api)
        body = visitor.attack() if scenario in ("attack", "undo") else visitor.scenario("phone")
        if scenario in ("undo", "approve", "reject"):
            body = visitor.decide(body["actions"][0], scenario)
        assert body["investigations"], "a rejected report would leave none"
        case = case_of(visitor)
        report = investigate_by_rules(case, Notebook())
        assert check_report(report, case, set(case.events))


def test_long_and_strange_text_is_checked_quickly(diverted):
    case, letters = case_of(diverted), random.Random(1)
    alphabet = ["camera ", "from ", "logged ", "in ", "<R:", "10.20.0.5 ", "(", "the ", "token ", "decoy ", "\n"]
    for _ in range(30):
        text = "".join(letters.choice(alphabet) for _ in range(400))[:500]
        started = time.perf_counter()
        find_problem(text, case)
        assert time.perf_counter() - started < 0.5
