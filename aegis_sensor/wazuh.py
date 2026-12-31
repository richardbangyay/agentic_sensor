"""The part of the Wazuh 4.14 server API that adding a device needs, and an in-memory stand-in for tests and demos."""

from __future__ import annotations

import base64
import json
import time
from typing import Any, Protocol

import httpx

from .config import Settings


class WazuhAPIError(RuntimeError):
    pass


class WazuhLike(Protocol):
    def list_agents(self) -> list[dict[str, Any]]: ...
    def add_agent(self, name: str) -> tuple[str, str]: ...
    def set_agent_group(self, agent_id: str, group: str) -> None: ...
    def remove_agent(self, agent_id: str) -> None: ...


class WazuhClient:
    """Wazuh 4.14 server API (port 55000)."""

    def __init__(self, settings: Settings):
        self.s = settings
        self._token: str | None = None
        self._token_at = 0.0
        self.api = httpx.Client(base_url=settings.wazuh_api_url, verify=settings.verify_tls, timeout=30)

    def _auth(self) -> str:
        # Wazuh API tokens last 900 s by default; refresh a little early.
        if self._token and time.time() - self._token_at < 800:
            return self._token
        r = self.api.post("/security/user/authenticate", auth=(self.s.wazuh_api_user, self.s.wazuh_api_password))
        if r.status_code != 200:
            raise WazuhAPIError(f"Wazuh API login failed: HTTP {r.status_code} {r.text[:200]}")
        self._token = r.json()["data"]["token"]
        self._token_at = time.time()
        return self._token

    def _api(self, method: str, path: str, **kw: Any) -> dict[str, Any]:
        headers = kw.pop("headers", {}) | {"Authorization": f"Bearer {self._auth()}"}
        r = self.api.request(method, path, headers=headers, **kw)
        if r.status_code == 401:  # token expired early
            self._token = None
            headers["Authorization"] = f"Bearer {self._auth()}"
            r = self.api.request(method, path, headers=headers, **kw)
        try:
            body = r.json()
        except ValueError:
            body = {"raw": r.text}
        if r.status_code >= 400 or body.get("error", 0) not in (0, None):
            raise WazuhAPIError(f"{method} {path} -> HTTP {r.status_code}: {json.dumps(body)[:500]}")
        return body

    def list_agents(self) -> list[dict[str, Any]]:
        body = self._api("GET", "/agents", params={
            "limit": 500, "select": "id,name,ip,status,os.name,os.version,version,group,lastKeepAlive"})
        return body["data"]["affected_items"]

    # Joining and forgetting computers. Only onboarding.py uses these, for a person; never give them to an AI agent.
    def add_agent(self, name: str) -> tuple[str, str]:
        """Register a computer. Returns its id and its key (the client.keys line in base64)."""
        data = self._api("POST", "/agents", json={"name": name, "ip": "any"})["data"]
        return data["id"], data["key"]

    def set_agent_group(self, agent_id: str, group: str) -> None:
        # Wazuh saves a new computer in its database a moment after it returns the key. Until then this call can answer
        # "Agent does not exist" (error 1701), so try again for up to 10 seconds.
        deadline = time.monotonic() + 10
        while True:
            try:
                self._api("PUT", f"/agents/{agent_id}/group/{group}", params={"force_single_group": "true"})
                return
            except WazuhAPIError as e:
                if '"code": 1701' not in str(e) or time.monotonic() > deadline:
                    raise
                time.sleep(0.25)

    def remove_agent(self, agent_id: str) -> None:
        self._api("DELETE", "/agents", params={"agents_list": agent_id, "status": "all", "older_than": "0s",
                                               "purge": "true"})


class DemoWazuh:
    def __init__(self) -> None:
        self.agents: list[dict[str, Any]] = []

    def list_agents(self) -> list[dict[str, Any]]:
        return self.agents

    def add_agent(self, name: str) -> tuple[str, str]:
        agent_id = f"{max((int(a['id']) for a in self.agents), default=0) + 1:03d}"
        self.agents.append({"id": agent_id, "name": name, "status": "never_connected"})
        return agent_id, base64.b64encode(f"{agent_id} {name} any {'ab' * 32}".encode()).decode()

    def set_agent_group(self, agent_id: str, group: str) -> None:
        next(a for a in self.agents if a["id"] == agent_id)["group"] = [group]

    def remove_agent(self, agent_id: str) -> None:
        self.agents = [a for a in self.agents if a["id"] != agent_id]


def make_wazuh(settings: Settings) -> WazuhLike:
    return DemoWazuh() if settings.demo else WazuhClient(settings)
