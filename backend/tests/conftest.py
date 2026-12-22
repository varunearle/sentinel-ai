"""Shared helpers for the defence and agent tests."""

import pytest
from fastapi.testclient import TestClient

from sentinel.config import Settings
from sentinel.main import create_app

STEPS = ("scan", "password", "files", "token")


def quiet_settings(tmp_path, **changes) -> Settings:
    """No background traffic and generous limits, so tests decide what happens."""
    values = {
        "db_path": str(tmp_path / "test.db"),
        "traffic_every_seconds": 3600,
        "actions_per_minute_per_lab": 1000,
        "actions_per_minute_per_client": 1000,
        "actions_per_minute": 1000,
        "requests_per_minute_per_lab": 2000,
        "llm_api_key": "",
        "hide_tokens": False,
        **changes,
    }
    return Settings(**values)


class Visitor:
    """One browser with its own lab."""

    def __init__(self, app, api) -> None:
        self.app, self.api = app, api
        self.token = api.post("/api/session").json()["token"]
        self.headers = {"Authorization": f"Bearer {self.token}"}

    @property
    def lab(self):
        return self.app.state.labs.get(self.token)

    @property
    def defence(self):
        return self.lab.world.defence

    def post(self, path, **kwargs):
        return self.api.post(path, headers=self.headers, **kwargs)

    def get(self, path):
        return self.api.get(path, headers=self.headers)

    def state(self):
        return self.get("/api/state").json()

    def attack(self, *steps):
        for step in steps or STEPS:
            response = self.post(f"/api/attack/{step}")
            assert response.status_code == 200, response.text
        return response.json()

    def scenario(self, name):
        response = self.post(f"/api/scenario/{name}")
        assert response.status_code == 200, response.text
        return response.json()

    def decide(self, action, decision, expect=200):
        response = self.post(f"/api/actions/{action['id']}/{decision}")
        assert response.status_code == expect, response.text
        return response.json()

    def plug(self, key, connected):
        return self.post(f"/api/home/{key}/connection", json={"connected": connected}).json()


@pytest.fixture
def make_api(tmp_path):
    """Start an app with chosen settings or a stand-in AI investigator."""
    clients = []

    def make(investigator=None, **changes):
        app = create_app(quiet_settings(tmp_path, **changes), investigator)
        api = TestClient(app)
        api.__enter__()
        clients.append(api)
        return app, api

    yield make
    for api in clients:
        api.__exit__(None, None, None)


@pytest.fixture
def visitor(make_api):
    return Visitor(*make_api())
