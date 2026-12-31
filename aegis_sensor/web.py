"""The "Add a device" service: a sign-in, the list of devices, one-time codes and the page the computer opens.

Administrators (AEGIS_SENSOR_ADMINS) sign in with a form. The server ends a session after AEGIS_IDLE_MINUTES without
activity. Scripts may use HTTP Basic. Put it behind TLS: the installer refuses a plain http address.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import re
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx
import uvicorn
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from starlette.status import HTTP_303_SEE_OTHER

from .config import ConfigError, Settings
from .onboarding import CODE_MINUTES, Onboarding, OnboardingError
from .store import Store
from .wazuh import WazuhAPIError, WazuhLike, make_wazuh

SESSION_COOKIE = "aegisiq_sensor_session"
SESSION_HOURS = 12  # longest a browser session can last, even when it is in use the whole time
MANAGER_ID = "000"  # the Wazuh server itself
STATUS = {"active": "Online", "never_connected": "Never connected", "pending": "Connecting"}


class SignInRequired(Exception):
    """A browser asked for a page without a valid session: send it to the sign-in form."""

    def __init__(self, timed_out: bool = False) -> None:
        self.timed_out = timed_out


def device_rows(agents: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for a in agents:
        if a.get("id") == MANAGER_ID:
            continue
        os = a.get("os") or {}
        seen = "" if a.get("status") == "never_connected" else str(a.get("lastKeepAlive") or "")
        rows.append({
            "id": a.get("id"), "name": a.get("name") or "?", "online": a.get("status") == "active",
            "status": STATUS.get(str(a.get("status")), "Offline"),
            "system": " ".join(str(x) for x in (os.get("name"), os.get("version")) if x) or "not known yet",
            "last_seen": seen[:16].replace("T", " "),
            "version": str(a.get("version") or "").removeprefix("Wazuh ").removeprefix("v")})
    return sorted(rows, key=lambda d: d["name"].lower())


def create_app(settings: Settings, wazuh: WazuhLike | None = None, store: Store | None = None) -> FastAPI:
    store = store or Store(settings.db)
    wazuh = wazuh or make_wazuh(settings)
    add = Onboarding(store, wazuh, settings.lab_computers)
    app = FastAPI(title=f"{settings.product_name} Sensor", docs_url=None, redoc_url=None, openapi_url=None)
    templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))
    templates.env.globals["product"] = settings.product_name
    security = HTTPBasic(auto_error=False)
    # The session key changes whenever a login or password changes, which also signs everyone out.
    session_key = hashlib.sha256(
        ("aegisiq-sensor-session\n" + json.dumps(sorted(settings.admins.items()))).encode()).digest()
    idle_seconds = settings.idle_minutes * 60
    signed_out: dict[str, float] = {}  # sessions ended with Sign out, so a copied cookie can't be reused
    signed_out_lock = threading.Lock()

    def password_ok(username: str, password: str) -> bool:
        expected = settings.admins.get(username)
        return expected is not None and hmac.compare_digest(password.encode(), expected.encode())

    def make_session(username: str, sid: str | None = None, issued: int | None = None) -> str:
        """Token = user | session id | issued at | last activity, signed. The server checks both times."""
        now = int(time.time())
        raw = f"{username}|{sid or secrets.token_urlsafe(12)}|{issued or now}|{now}"
        body = base64.urlsafe_b64encode(raw.encode()).decode()
        sig = hmac.new(session_key, body.encode(), hashlib.sha256).hexdigest()
        return f"{body}.{sig}"

    def read_session(token: str | None) -> tuple[dict[str, Any] | None, str]:
        """The session in a cookie, or None and why not."""
        if not token or "." not in token:
            return None, "none"
        body, sig = token.rsplit(".", 1)
        if not hmac.compare_digest(sig, hmac.new(session_key, body.encode(), hashlib.sha256).hexdigest()):
            return None, "invalid"
        try:
            username, sid, issued, last = base64.urlsafe_b64decode(body.encode()).decode().rsplit("|", 3)
            issued_at, last_seen = int(issued), int(last)
        except (ValueError, UnicodeDecodeError):
            return None, "invalid"
        now = time.time()
        if username not in settings.admins or sid in signed_out:
            return None, "invalid"
        if now - issued_at >= SESSION_HOURS * 3600:
            return None, "expired"
        if now - last_seen >= idle_seconds:
            return None, "idle"
        return {"user": username, "sid": sid, "issued": issued_at, "last": last_seen}, "ok"

    def is_https(request: Request) -> bool:
        return request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"

    def set_session_cookie(request: Request, resp: Response, token: str) -> None:
        # Kept longer than the idle limit, which the server enforces, so that the sign-in page can say why it shows.
        resp.set_cookie(SESSION_COOKIE, token, max_age=SESSION_HOURS * 3600, httponly=True, secure=is_https(request),
                        samesite="lax", path="/")

    @app.middleware("http")
    async def headers_and_session(request: Request, call_next: Any) -> Response:
        """Standard browser protections, and every signed-in request restarts the idle clock."""
        nonce = request.state.csp_nonce = secrets.token_urlsafe(16)
        response = await call_next(request)
        h = response.headers
        h["Content-Security-Policy"] = (
            f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
        h["X-Frame-Options"] = "DENY"
        h["X-Content-Type-Options"] = "nosniff"
        h["Referrer-Policy"] = "strict-origin-when-cross-origin"
        h["Cache-Control"] = "no-store"
        if is_https(request):
            h["Strict-Transport-Security"] = "max-age=31536000"
        sess = getattr(request.state, "session", None)
        if sess:
            set_session_cookie(request, response, make_session(sess["user"], sess["sid"], sess["issued"]))
        return response

    def admin(request: Request, creds: HTTPBasicCredentials | None = Depends(security)) -> str:
        sess, why = read_session(request.cookies.get(SESSION_COOKIE))
        if sess:
            request.state.session = sess
            return sess["user"]
        if "text/html" in request.headers.get("accept", ""):
            raise SignInRequired(timed_out=why == "idle")
        if creds is None or not password_ok(creds.username, creds.password):
            raise HTTPException(401, "invalid credentials", headers={"WWW-Authenticate": "Basic"})
        return creds.username

    @app.exception_handler(SignInRequired)
    def to_signin(request: Request, exc: SignInRequired) -> RedirectResponse:
        resp = RedirectResponse("/login" + ("?timed_out=1" if exc.timed_out else ""), HTTP_303_SEE_OTHER)
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    def same_origin(request: Request) -> None:
        # Session cookies and Basic auth are sent automatically by browsers, so block cross-site form posts.
        src = request.headers.get("origin") or request.headers.get("referer")
        if src and urlparse(src).netloc != request.headers.get("host"):
            raise HTTPException(403, "cross-site request blocked")

    def page(request: Request, name: str, user: str, **ctx: Any) -> HTMLResponse:
        return templates.TemplateResponse(request, name, {"user": user, "demo": settings.demo, **ctx})

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    # ------------------------------------------------------------- sign in and out
    def login_page(request: Request, status_code: int = 200, **ctx: Any) -> HTMLResponse:
        return templates.TemplateResponse(request, "login.html", {"idle_minutes": settings.idle_minutes, **ctx},
                                          status_code=status_code)

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request, signed_out: int = 0, timed_out: int = 0) -> Response:
        if read_session(request.cookies.get(SESSION_COOKIE))[0]:
            return RedirectResponse("/devices", HTTP_303_SEE_OTHER)
        return login_page(request, signed_out=bool(signed_out), timed_out=bool(timed_out))

    @app.post("/login", dependencies=[Depends(same_origin)])
    def login(request: Request, username: str = Form(...), password: str = Form(...)) -> Response:
        username = username.strip()
        if not password_ok(username, password):
            return login_page(request, 401, error="That username and password don't match.")
        resp = RedirectResponse("/devices", HTTP_303_SEE_OTHER)
        set_session_cookie(request, resp, make_session(username))
        return resp

    @app.post("/signout", dependencies=[Depends(same_origin)])
    def signout(request: Request) -> RedirectResponse:
        sess, _ = read_session(request.cookies.get(SESSION_COOKIE))
        if sess:
            with signed_out_lock:
                for sid in [k for k, until in signed_out.items() if until < time.time()]:
                    del signed_out[sid]
                signed_out[sess["sid"]] = sess["issued"] + SESSION_HOURS * 3600
        resp = RedirectResponse("/login?signed_out=1", HTTP_303_SEE_OTHER)
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    # ------------------------------------------------------------- pages for administrators
    @app.get("/")
    def home() -> RedirectResponse:
        return RedirectResponse("/devices", HTTP_303_SEE_OTHER)

    @app.get("/devices", response_class=HTMLResponse)
    def devices_page(request: Request, user: str = Depends(admin)) -> HTMLResponse:
        problem, agents = "", []
        try:
            agents = wazuh.list_agents()
        except (WazuhAPIError, httpx.HTTPError):
            problem = "The Wazuh server is not answering, so the list can't be shown right now. Try again in a minute."
        return page(request, "devices.html", user, problem=problem, devices=device_rows(agents))

    @app.get("/audit", response_class=HTMLResponse)
    def audit_page(request: Request, user: str = Depends(admin)) -> HTMLResponse:
        return page(request, "audit.html", user, rows=store.audit_log())

    @app.post("/devices/add", response_class=HTMLResponse, dependencies=[Depends(same_origin)])
    def device_code(request: Request, user: str = Depends(admin)) -> HTMLResponse:
        link = f"{site(request)}/add/"
        code = add.create(user)
        return page(request, "device_code.html", user, code=code, link=link + code, minutes=CODE_MINUTES)

    # ------------------------------------------------- the computer's side: the code is the permission
    def site(request: Request) -> str:
        """This console's own address, as the computer reached it. It goes into a script, so it is checked first."""
        host = request.headers.get("host", "")
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}(:\d{1,5})?", host):
            raise HTTPException(400, "unexpected address")
        https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        return f"{'https' if https else 'http'}://{host}"

    @app.get("/add", response_class=HTMLResponse)
    def add_form(request: Request, code: str = "") -> Response:
        if code:
            return RedirectResponse(f"/add/{quote(code.strip(), safe='')}", HTTP_303_SEE_OTHER)
        return templates.TemplateResponse(request, "add_device.html", {"code": "", "problem": ""})

    @app.get("/add/{code}", response_class=HTMLResponse)
    def add_page(request: Request, code: str) -> HTMLResponse:
        """What the person at the computer sees. No sign-in: the code is the permission, and it only adds a computer."""
        if not add.usable(code):
            return templates.TemplateResponse(request, "add_device.html", {
                "code": "", "problem": "That code is wrong, was already used, or has expired."}, status_code=404)
        return templates.TemplateResponse(request, "add_device.html", {
            "code": code, "problem": "", "line": f"irm {site(request)}/add/{code}/start | iex"})

    @app.get("/add/{code}/status")
    def add_status(code: str) -> JSONResponse:
        try:
            return JSONResponse(add.status(code), headers={"Cache-Control": "no-store"})
        except OnboardingError as e:
            raise HTTPException(e.status, str(e)) from e

    @app.get("/add/{code}/start")
    def add_start(request: Request, code: str) -> Response:
        if not add.usable(code):
            # Runs in the person's window, so it has to be a script that says what is wrong.
            return Response("Write-Warning 'This code was already used or has expired. Get a new one from the "
                            "console: Devices, then Add a device.'\n", media_type="text/plain")
        return Response(add.start_script(site(request), code), media_type="text/plain",
                        headers={"Cache-Control": "no-store"})

    @app.get("/add/{code}/kit.zip")
    def add_kit(code: str) -> Response:
        if not add.usable(code):
            raise HTTPException(404, "this code was already used or has expired")
        return Response(add.kit(), media_type="application/zip", headers={"Cache-Control": "no-store"})

    @app.post("/add/{code}/join")
    def add_join(code: str, name: str = Form(..., max_length=128)) -> JSONResponse:
        try:
            return JSONResponse({"key": add.join(code, name)}, headers={"Cache-Control": "no-store"})
        except OnboardingError as e:
            raise HTTPException(e.status, str(e)) from e

    return app


def main() -> None:
    parser = argparse.ArgumentParser(prog="aegis-sensor", description="Serve the Add a device page.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args()
    try:
        settings = Settings.from_env()
    except ConfigError as e:
        sys.exit(str(e))
    if not Path("deploy/windows-endpoint/install.ps1").is_file():
        sys.exit("Start this in the folder of the repository: it hands out the installer from deploy/.")
    uvicorn.run(create_app(settings), host=args.host, port=args.port)
