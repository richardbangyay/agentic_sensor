"""Settings, from environment variables or a .env file in the current folder (.env.example lists them)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


class ConfigError(Exception):
    pass


def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip())


def _logins(raw: str) -> dict[str, str]:
    out = {}
    for pair in filter(None, (p.strip() for p in raw.split(","))):
        name, _, password = pair.partition(":")
        if not name or not password or password == "change-me":
            raise ConfigError("AEGIS_SENSOR_ADMINS needs name:password pairs, each with a password of your own.")
        out[name] = password
    if not out:
        raise ConfigError("Set AEGIS_SENSOR_ADMINS to at least one name:password pair (see .env.example).")
    return out


@dataclass(frozen=True)
class Settings:
    admins: dict[str, str]                  # who can sign in and add devices
    wazuh_api_url: str = "https://localhost:55000"
    wazuh_api_user: str = "wazuh-wui"
    wazuh_api_password: str = field(default="", repr=False)
    verify_tls: bool | str = True           # True, False (a throwaway lab only) or the path of a CA file
    db: str = "sensor.db"
    idle_minutes: int = 5
    lab_computers: frozenset[str] = frozenset({"web-01"})  # names that no device may take
    product_name: str = "AegisIQ"
    demo: bool = False                      # no Wazuh server: devices only exist in memory

    @classmethod
    def from_env(cls, dotenv: str | Path = ".env") -> Settings:
        _load_dotenv(Path(dotenv))
        env = os.environ.get
        demo = env("AEGIS_DEMO", "0").lower() in {"1", "true", "yes", "on"}
        verify: bool | str = env("WAZUH_VERIFY_TLS") or "true"
        if str(verify).lower() in {"false", "0", "no"}:
            verify = False
        elif str(verify).lower() in {"true", "1", "yes"}:
            verify = True
        if not demo and not env("WAZUH_API_PASSWORD"):
            raise ConfigError("Set WAZUH_API_PASSWORD, or AEGIS_DEMO=1 to try it without a Wazuh server.")
        return cls(
            admins=_logins(env("AEGIS_SENSOR_ADMINS", "")),
            wazuh_api_url=env("WAZUH_API_URL") or cls.wazuh_api_url,
            wazuh_api_user=env("WAZUH_API_USER") or cls.wazuh_api_user,
            wazuh_api_password=env("WAZUH_API_PASSWORD", ""), verify_tls=verify,
            db=env("AEGIS_SENSOR_DB") or cls.db, idle_minutes=max(1, int(env("AEGIS_IDLE_MINUTES") or 5)),
            lab_computers=frozenset(n.strip() for n in env("AEGIS_LAB_COMPUTERS", "web-01").split(",") if n.strip()),
            product_name=env("AEGIS_PRODUCT_NAME") or cls.product_name, demo=demo)
