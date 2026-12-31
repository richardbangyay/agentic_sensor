"""The "Add a device" button: one-time codes, the page on the computer, and what a code can and can't do."""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from aegis_sensor import onboarding
from aegis_sensor.config import ConfigError, Settings
from aegis_sensor.store import Store
from aegis_sensor.wazuh import DemoWazuh, WazuhAPIError, WazuhClient
from aegis_sensor.web import create_app

ROOT = Path(__file__).resolve().parent.parent
ADMIN = ("alice", "pw")
BROWSER = {"accept": "text/html"}


@pytest.fixture
def lab(monkeypatch):
    monkeypatch.chdir(ROOT)
    s = Settings(admins={"alice": "pw"}, demo=True)
    soc = SimpleNamespace(store=Store(":memory:"), wazuh=DemoWazuh())
    soc.wazuh.agents = [{"id": "001", "name": "web-01", "status": "active"}]
    return TestClient(create_app(s, soc.wazuh, soc.store)), soc


def new_code(client) -> str:
    page = client.post("/devices/add", auth=ADMIN)
    assert page.status_code == 200
    return re.search(r"/add/([A-Z0-9-]{14})<", page.text)[1]


def test_a_code_adds_one_computer_once(lab):
    client, soc = lab
    code = new_code(client)
    page = client.get(f"/add/{code}").text
    assert f"irm http://testserver/add/{code}/start | iex" in page
    assert client.get(f"/add/{code}/status").json() == {"state": "waiting", "device": ""}

    key = client.post(f"/add/{code}/join", data={"name": "DEMO_PC"}).json()["key"]
    assert re.fullmatch(r"002 DEMO_PC any [0-9a-f]{64}", key)
    agent = soc.wazuh.agents[-1]
    assert agent["group"] == ["windows-poc"]
    assert client.get(f"/add/{code}/status").json() == {"state": "joined", "device": "DEMO_PC"}
    agent["status"] = "active"
    assert client.get(f"/add/{code}/status").json()["state"] == "connected"

    assert client.post(f"/add/{code}/join", data={"name": "OTHER"}).status_code == 403
    assert client.get(f"/add/{code}").status_code == 404
    assert client.get(f"/add/{code}/kit.zip").status_code == 404
    assert "Write-Warning" in client.get(f"/add/{code}/start").text
    log = [(r["actor"], r["event"]) for r in soc.store.audit_log()]
    assert log[:2] == [("alice", "device.joined"), ("alice", "device.code_created")]
    # Neither the code nor the key is kept.
    stored = str(soc.store._all("SELECT * FROM device_codes")) + str(soc.store.audit_log())
    assert code not in stored and key.split()[-1] not in stored


def test_who_may_create_a_code(lab):
    client, soc = lab
    assert client.post("/devices/add").status_code == 401
    assert client.post("/devices/add", auth=("alice", "wrong")).status_code == 401
    assert client.post("/devices/add", auth=ADMIN, headers={"origin": "https://evil.example"}).status_code == 403
    for path in ("/devices", "/audit"):
        assert client.get(path).status_code == 401
    assert soc.store._all("SELECT * FROM device_codes") == []


def test_signing_in_and_out(lab, monkeypatch):
    client, _ = lab
    client.headers.update(BROWSER)
    assert client.get("/devices").url.path == "/login"
    assert client.post("/login", data={"username": "alice", "password": "no"}).status_code == 401
    assert "Add a device" in client.post("/login", data={"username": "alice", "password": "pw"}).text
    cookie = dict(client.cookies)
    assert "device.code_created" not in client.get("/audit").text
    client.post("/devices/add")
    assert "device.code_created" in client.get("/audit").text
    client.post("/signout")
    client.cookies.update(cookie)   # a copied cookie doesn't work after Sign out
    assert client.get("/devices").url.path == "/login"
    client.cookies.clear()
    client.post("/login", data={"username": "alice", "password": "pw"})
    real = onboarding.time.time
    monkeypatch.setattr(onboarding.time, "time", lambda: real() + 5 * 60 + 1)
    page = client.get("/devices")
    assert page.url.path == "/login" and "5 minutes without activity" in page.text


def test_it_does_not_start_without_real_passwords(monkeypatch, tmp_path):
    for name in ("AEGIS_SENSOR_ADMINS", "WAZUH_API_PASSWORD", "AEGIS_DEMO"):
        monkeypatch.delenv(name, raising=False)
    env = {"AEGIS_SENSOR_ADMINS": "alice:pw", "WAZUH_API_PASSWORD": "x"}
    for missing in env:
        with monkeypatch.context() as m:
            for k, v in env.items():
                m.setenv(k, "" if k == missing else v)
            with pytest.raises(ConfigError, match=missing):
                Settings.from_env(tmp_path / "none")
    with monkeypatch.context() as m:
        m.setenv("AEGIS_SENSOR_ADMINS", "alice:change-me")
        m.setenv("WAZUH_API_PASSWORD", "x")
        with pytest.raises(ConfigError):
            Settings.from_env(tmp_path / "none")


def test_a_code_expires(lab, monkeypatch):
    client, _ = lab
    code = new_code(client)
    real = onboarding.time.time
    monkeypatch.setattr(onboarding.time, "time", lambda: real() + 31 * 60)
    assert client.get(f"/add/{code}").status_code == 404
    assert client.get(f"/add/{code}/status").json()["state"] == "expired"
    assert client.post(f"/add/{code}/join", data={"name": "PC-1"}).status_code == 403
    monkeypatch.setattr(onboarding.time, "time", lambda: real() + 3 * 3600)
    assert client.get(f"/add/{code}/status").status_code == 404


def test_codes_may_be_typed_by_hand(lab):
    client, _ = lab
    code = new_code(client)
    assert client.get("/add").status_code == 200
    r = client.get("/add", params={"code": f" {code.lower().replace('-', '')} "})
    assert r.status_code == 200 and "irm " in r.text


def test_nothing_unexpected_gets_into_the_script(lab):
    client, _ = lab
    code = new_code(client)
    assert client.get(f"/add/{code}';").status_code == 404
    assert "';" not in client.get(f"/add/{code}';/start").text.replace("device.'", "")
    assert client.get(f"/add/{code}/start", headers={"host": "x';calc;'"}).status_code == 400
    script = client.get(f"/add/{code}/start", headers={"host": "lab.example", "x-forwarded-proto": "https"}).text
    assert f"$site = 'https://lab.example'\n  $code = '{code}'" in script and "__" not in script
    assert script.isascii()   # Windows PowerShell 5.1 guesses the encoding of anything else


def test_the_kit_holds_the_installer_and_nothing_else(lab):
    client, _ = lab
    names = zipfile.ZipFile(io.BytesIO(client.get(f"/add/{new_code(client)}/kit.zip").content)).namelist()
    assert {"deploy/windows-endpoint/install.ps1", "deploy/windows-endpoint/uninstall.ps1",
            "deploy/wazuh/active-response/aegis-response.ps1"} <= set(names)
    assert all(n.startswith(("deploy/windows-endpoint/", "deploy/wazuh/active-response/")) for n in names)
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert all(f"COPY deploy/{folder} ./deploy/{folder}" in dockerfile for folder in onboarding.KIT)


@pytest.mark.parametrize("name,status", [("web-01", 409), ("WEB-01", 409), ("SIM-iPad", 409), ("a b", 400), ("x", 400)])
def test_names_a_computer_cannot_take(lab, name, status):
    client, soc = lab
    code = new_code(client)
    assert client.post(f"/add/{code}/join", data={"name": name}).status_code == status
    assert client.get(f"/add/{code}/status").json()["state"] == "waiting"   # still usable
    assert len(soc.wazuh.agents) == 1


def test_a_computer_that_is_online_or_isolated_is_not_replaced(lab):
    client, soc = lab
    code = new_code(client)
    pc = {"id": "007", "name": "PC-1", "status": "active"}
    soc.wazuh.agents.append(pc)
    r = client.post(f"/add/{code}/join", data={"name": "PC-1"})
    assert r.status_code == 409 and "already online" in r.json()["detail"]
    pc["status"] = "disconnected"
    add = onboarding.Onboarding(soc.store, soc.wazuh, isolated=lambda: {"007"})
    with pytest.raises(onboarding.OnboardingError, match="isolated"):
        add.join(code, "PC-1")
    assert pc in soc.wazuh.agents and add.usable(code)


def test_an_offline_computer_added_again_takes_its_own_place(lab):
    client, soc = lab
    soc.wazuh.agents.append({"id": "007", "name": "PC-1", "status": "disconnected"})
    assert client.post(f"/add/{new_code(client)}/join", data={"name": "pc-1"}).status_code == 200
    assert [a["name"] for a in soc.wazuh.agents] == ["web-01", "pc-1"]
    assert '"replaced_agent_ids": ["007"]' in soc.store.audit_log()[0]["details"]


def test_when_wazuh_fails_the_code_still_works_and_no_half_added_computer_is_left(lab, monkeypatch):
    client, soc = lab
    code = new_code(client)

    def fail(*a):
        raise WazuhAPIError("group does not exist")
    with monkeypatch.context() as m:
        m.setattr(soc.wazuh, "set_agent_group", fail)
        assert client.post(f"/add/{code}/join", data={"name": "PC-1"}).status_code == 503
    assert len(soc.wazuh.agents) == 1
    assert client.post(f"/add/{code}/join", data={"name": "PC-1"}).status_code == 200


def test_waiting_pages_do_not_keep_a_session_open(lab):
    client, _ = lab
    client.post("/login", data={"username": "alice", "password": "pw"})
    code = re.search(r"/add/([A-Z0-9-]{14})<", client.post("/devices/add").text)[1]
    assert "set-cookie" not in client.get(f"/add/{code}/status").headers


def test_what_is_sent_to_wazuh():
    calls = []

    def answer(request):
        calls.append((request.method, request.url.path, dict(request.url.params), request.content))
        if request.url.path.endswith("authenticate"):
            return httpx.Response(200, json={"data": {"token": "t"}})
        return httpx.Response(200, json={"data": {"id": "004", "key": "a2V5"}, "error": 0})
    w = WazuhClient(Settings(admins={}))
    w.api = httpx.Client(base_url="https://wazuh", transport=httpx.MockTransport(answer))
    assert w.add_agent("PC-1") == ("004", "a2V5")
    w.set_agent_group("004", "windows-poc")
    w.remove_agent("004")
    assert [c[:3] for c in calls[1:]] == [
        ("POST", "/agents", {}), ("PUT", "/agents/004/group/windows-poc", {"force_single_group": "true"}),
        ("DELETE", "/agents", {"agents_list": "004", "status": "all", "older_than": "0s", "purge": "true"})]


def test_a_new_computer_that_wazuh_has_not_saved_yet_still_gets_its_settings(monkeypatch):
    answers = [1701, 1701, 0, 4000]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/authenticate"):
            return httpx.Response(200, json={"data": {"token": "t"}})
        code = answers.pop(0)
        failed = [{"error": {"code": code, "message": "no"}, "id": ["004"]}] if code else []
        return httpx.Response(200, json={"data": {"failed_items": failed}, "error": 1 if code else 0})

    monkeypatch.setattr("aegis_sensor.wazuh.time.sleep", lambda seconds: None)
    w = WazuhClient(Settings(admins={"alice": "pw"}))
    w.api = httpx.Client(base_url="https://wazuh", transport=httpx.MockTransport(handler))
    w.set_agent_group("004", "windows-poc")
    assert answers == [4000]
    with pytest.raises(WazuhAPIError):   # any other error is not tried again
        w.set_agent_group("004", "windows-poc")
    assert answers == []
