"""Adding a computer to monitoring with a one-time code (the "Add a device" button on the Devices page).

An administrator creates a code. The computer opens /add/CODE, and its installer trades the code for its own
Wazuh key. The enrollment password never leaves the server, and Wazuh's joining port (1515) can stay closed.
Only a person who signed in can create a code. A code can't sign in, read cases or run anything.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import re
import secrets
import threading
import time
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from .store import Store
from .wazuh import WazuhAPIError, WazuhLike

CODE_MINUTES = 30
STATUS_MINUTES = 120  # how long the page can still show whether the computer connected
GROUP = "windows-poc"  # deploy/wazuh/windows-group.sh and deploy/windows-endpoint/common.ps1
ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"  # no 0, 1, I or O: people may type a code by hand
KIT = ("windows-endpoint", "wazuh/active-response")  # what goes in the installer's zip, under deploy/
KEY_LINE = re.compile(r"\d{3,} \S+ \S+ [0-9a-f]{64}")


class OnboardingError(Exception):
    """Refused, with a message for the person at the computer. `status` is the HTTP status."""

    def __init__(self, message: str, status: int = 409) -> None:
        super().__init__(message)
        self.status = status


def _digest(code: str) -> str:
    # Only this is stored, so the database never holds a code that works. Dashes and small letters don't matter.
    return hashlib.sha256(re.sub(r"[^A-Z0-9]", "", code.upper()).encode()).hexdigest()


class Onboarding:
    def __init__(self, store: Store, wazuh: WazuhLike, lab_computers: frozenset[str] = frozenset(),
                 kit_dir: str | Path = "deploy", isolated: Callable[[], set[str]] = set):
        """`isolated` returns the ids of isolated computers. A console that approves response actions, such as
        agentic_soc, knows them; on its own this service doesn't, so install.ps1 also checks on the computer itself."""
        self.store, self.wazuh, self.lab_computers = store, wazuh, lab_computers
        self.kit_dir, self.isolated = Path(kit_dir), isolated
        self._lock = threading.Lock()  # one computer joins at a time, so two can't take the same name

    def create(self, user: str) -> str:
        raw = "".join(secrets.choice(ALPHABET) for _ in range(12))  # 60 bits
        self.store.add_device_code(_digest(raw), user, time.time() + CODE_MINUTES * 60)
        self.store.audit(user, "device.code_created", {"valid_minutes": CODE_MINUTES})
        return "-".join(raw[i:i + 4] for i in range(0, 12, 4))

    def usable(self, code: str) -> bool:
        if not re.fullmatch(r"[A-Za-z0-9-]{1,40}", code):  # it goes into a script, so nothing else may be in it
            return False
        row = self.store.get_device_code(_digest(code))
        return bool(row and row["used_at"] is None and row["expires_at"] > time.time())

    def status(self, code: str) -> dict[str, Any]:
        """For the pages that wait: waiting, joined (has its key), connected (reports to Wazuh) or expired."""
        row = self.store.get_device_code(_digest(code))
        if not row or time.time() > row["expires_at"] + (STATUS_MINUTES - CODE_MINUTES) * 60:
            raise OnboardingError("This code doesn't exist or is too old.", 404)
        if row["used_at"] is None:
            return {"state": "waiting" if row["expires_at"] > time.time() else "expired", "device": ""}
        try:
            online = any(a.get("id") == row["agent_id"] and a.get("status") == "active"
                         for a in self.wazuh.list_agents())
        except (WazuhAPIError, httpx.HTTPError):
            online = False
        return {"state": "connected" if online else "joined", "device": row["device"] or ""}

    def join(self, code: str, name: str) -> str:
        """Use up the code and return the computer's line for client.keys. A refusal leaves the code usable."""
        if not re.fullmatch(r"[A-Za-z0-9._-]{2,128}", name):
            raise OnboardingError("That computer name can't be used.", 400)
        if name.upper().startswith("SIM-") or name.lower() in {n.lower() for n in self.lab_computers}:
            raise OnboardingError("That computer name is reserved.")
        with self._lock:
            digest = _digest(code)
            if not self.store.claim_device_code(digest, name, time.time()):
                raise OnboardingError("This code was already used or has expired. Get a new one from the console: "
                                      "Devices, then Add a device.", 403)
            try:
                agent_id, line, replaced = self._enroll(name)
            except (WazuhAPIError, httpx.HTTPError) as e:
                self.store.release_device_code(digest)
                self.store.audit("system", "device.join_failed", {"device": name, "error": str(e)[:300]})
                raise OnboardingError("The Wazuh server could not add this computer. If it was just switched "
                                      "on, wait 5 minutes and try again.", 503) from e
            except BaseException:
                self.store.release_device_code(digest)
                raise
            self.store.set_device_code_agent(digest, agent_id)
        row = self.store.get_device_code(digest) or {}
        self.store.audit(row.get("created_by") or "system", "device.joined",
                         {"device": name, "agent_id": agent_id, "replaced_agent_ids": replaced})
        return line

    def _enroll(self, name: str) -> tuple[str, str, list[str]]:
        old = [a for a in self.wazuh.list_agents() if str(a.get("name") or "").lower() == name.lower()]
        if any(a.get("status") == "active" or a.get("id") == "000" for a in old):
            raise OnboardingError(f"A computer named {name} is already online.")
        isolated = self.isolated()
        if any(a.get("id") in isolated for a in old):
            raise OnboardingError(f"{name} is isolated. Undo that in the console before adding it again.")
        for a in old:  # the same computer, installed again: its old key is of no use any more
            self.wazuh.remove_agent(str(a["id"]))
        agent_id, key = self.wazuh.add_agent(name)
        try:
            line = base64.b64decode(key, validate=True).decode()
            if not KEY_LINE.fullmatch(line) or line.split()[:2] != [agent_id, name]:
                raise ValueError("unexpected key")
            self.wazuh.set_agent_group(agent_id, GROUP)
        except (WazuhAPIError, httpx.HTTPError, ValueError, binascii.Error) as e:
            self.wazuh.remove_agent(agent_id)  # never leave a computer without its monitoring settings
            if isinstance(e, ValueError):
                raise WazuhAPIError("Wazuh sent a key in a form we don't know") from e
            raise
        return agent_id, line, [str(a["id"]) for a in old]

    def kit(self) -> bytes:
        """The installer's files as a zip. It holds no secrets."""
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for folder in KIT:
                for path in sorted((self.kit_dir / folder).rglob("*")):
                    if path.is_file():
                        z.write(path, "deploy/" + path.relative_to(self.kit_dir).as_posix())
        return out.getvalue()

    def start_script(self, site: str, code: str) -> str:
        """The script behind the pasted line. `site` and `code` were checked by the caller: both go into the script."""
        script = (self.kit_dir / "windows-endpoint" / "start.ps1").read_text(encoding="utf-8")
        return script.replace("__SITE__", site).replace("__CODE__", code)
