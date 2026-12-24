"""
Watchtower web backend (FastAPI): login, and read-only data endpoints.

Run it with `python3 run_web.py`. Every /api route except /api/auth/* needs a
signed-in session.
"""
import os
import hashlib
import re
from contextlib import asynccontextmanager
from typing import Dict, List, Literal, Optional, Union
from urllib.parse import urlparse

import pymongo.errors
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict

from config import runtime_config
import time

from core import preflight, run_control
from web import network as netscope
from web import tools as toolbox
from network import schedule as netschedule
from web import auth, cron, db, notify, onboarding, scan, search, settings_api, targets, updater

COOKIE = "wt_session"
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
CSP = ("default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
       "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
SETUP_CODE_FILE = "setup_code"
SETUP_TRIES = 5


class State:
    """Things that live as long as the server process."""

    def __init__(self):
        self.setup_code = None
        self.setup_failures = 0
        self.reset = auth.ResetCode()
        self.login_limit = auth.RateLimiter(limit=5, window=600)
        self.reset_limit = auth.RateLimiter(limit=3, window=900)
        self.announce = default_announce


def default_announce(code):
    url = os.environ.get("WATCHTOWER_PUBLIC_URL", "")
    print("\n  First run: create your account" + (f" at {url}" if url else ""))
    print(f"  Setup code: {code}\n", flush=True)


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SetupBody(Body):
    code: str
    username: str
    password: str


class LoginBody(Body):
    username: str
    password: str


class ChangePasswordBody(Body):
    current_password: str
    new_password: str


class ResetRequestBody(Body):
    channel: Literal["telegram", "discord"]


class ResetConfirmBody(Body):
    code: str
    new_password: str


class CompanyBody(Body):
    name: str
    domains: List[str] = []


class NetworkBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str
    exclude: bool = False


class NetScheduleBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    time: str
    every: str
    day: int
    rate: int
    passive: bool


class DomainBody(Body):
    domain: str


class ScheduleBody(Body):
    enabled: Optional[bool] = None
    time: Optional[str] = None
    threads: Optional[int] = None


class SettingsBody(Body):
    values: Dict[str, Union[str, int]]


def create_app(announce=None):
    state = State()
    if announce:
        state.announce = announce

    def code_file():
        return os.path.join(run_control.RUN_DIR, SETUP_CODE_FILE)

    def forget_setup_code():
        state.setup_code = None
        try:
            os.remove(code_file())
        except OSError:
            pass

    def issue_setup_code():
        state.setup_code = auth.new_setup_code()
        state.setup_failures = 0
        # also kept in a private file so the installer can show it at the end of the installation
        os.makedirs(run_control.RUN_DIR, mode=0o700, exist_ok=True)
        fd = os.open(code_file(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(state.setup_code + "\n")
        state.announce(state.setup_code)

    @asynccontextmanager
    async def lifespan(app):
        if not auth.has_user():
            issue_setup_code()
        else:
            forget_setup_code()
        yield

    # The API schema is not published: it would describe every route to strangers.
    app = FastAPI(title="Watchtower", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.watchtower = state

    # ----------------------------- middleware ----------------------------- #

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if origin and urlparse(origin).netloc != request.headers.get("host"):
                return JSONResponse({"detail": "bad_origin"}, status_code=403)

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = CSP
        if request.url.path.startswith("/api"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(pymongo.errors.PyMongoError)
    async def mongo_down(request, exc):
        return JSONResponse({"detail": "database_unavailable"}, status_code=503)

    @app.exception_handler(db.NotFound)
    async def not_found(request, exc):
        return JSONResponse({"detail": "not_found"}, status_code=404)

    @app.exception_handler(search.SearchError)
    async def bad_search(request, exc):
        return JSONResponse({"detail": "bad_search", "message": str(exc)}, status_code=400)

    @app.exception_handler(targets.TargetError)
    async def target_error(request, exc):
        return JSONResponse({"detail": exc.code, "message": exc.message}, status_code=exc.status)

    @app.exception_handler(scan.ScanError)
    async def scan_error(request, exc):
        return JSONResponse({"detail": exc.code, "message": exc.message}, status_code=exc.status)

    @app.exception_handler(updater.UpdateError)
    async def update_error(request, exc):
        return JSONResponse({"detail": exc.code, "message": exc.message}, status_code=exc.status)

    @app.exception_handler(cron.CronError)
    async def cron_error(request, exc):
        return JSONResponse({"detail": "cron_failed", "message": str(exc)}, status_code=500)

    @app.exception_handler(auth.AuthError)
    async def bad_auth(request, exc):
        return JSONResponse({"detail": "invalid_input", "message": str(exc)}, status_code=400)

    # ----------------------------- helpers ----------------------------- #

    def client_ip(request):
        return request.client.host if request.client else "unknown"

    def set_session(request, response):
        secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        # The cookie outlives the signed session by a day so the server can tell "expired" from "never signed in".
        response.set_cookie(COOKIE, auth.make_token(), max_age=int(auth.SESSION_HOURS * 3600) + 86400,
                            httponly=True, samesite="strict", secure=secure, path="/")

    def too_many(seconds):
        return JSONResponse({"detail": "too_many_attempts", "retry_after": seconds},
                            status_code=429, headers={"Retry-After": str(seconds)})

    def current_user(request: Request):
        status, user = auth.read_token(request.cookies.get(COOKIE))
        if status == "ok":
            return user
        raise HTTPException(401, "session_expired" if status == "expired" else "not_authenticated")

    # ----------------------------- auth ----------------------------- #

    @app.get("/api/auth/state")
    def auth_state(request: Request):
        status, user = auth.read_token(request.cookies.get(COOKIE))
        return {"setup_required": not auth.has_user(), "authenticated": status == "ok",
                "username": user, "session_expired": status == "expired"}

    @app.post("/api/auth/setup")
    def setup(body: SetupBody, request: Request):
        if auth.has_user():
            raise HTTPException(404, "not_found")
        if state.setup_code is None:
            issue_setup_code()

        if not auth.codes_match(body.code, state.setup_code):
            state.setup_failures += 1
            if state.setup_failures >= SETUP_TRIES:
                issue_setup_code()  # too many guesses: a new code is printed in the terminal
            return JSONResponse({"detail": "bad_setup_code"}, status_code=403)

        auth.create_user(body.username, body.password)
        forget_setup_code()
        onboarding.start()
        response = JSONResponse({"username": body.username})
        set_session(request, response)
        return response

    @app.post("/api/auth/login")
    def login(body: LoginBody, request: Request):
        key = client_ip(request)
        wait = state.login_limit.retry_after(key)
        if wait:
            return too_many(wait)

        if not auth.check_login(body.username, body.password):
            state.login_limit.fail(key)
            return JSONResponse({"detail": "invalid_credentials"}, status_code=401)

        state.login_limit.reset(key)
        response = JSONResponse({"username": body.username})
        set_session(request, response)
        return response

    @app.post("/api/auth/logout")
    def logout():
        response = JSONResponse({"ok": True})
        response.delete_cookie(COOKIE, path="/")
        return response

    @app.post("/api/auth/change-password")
    def change_password(body: ChangePasswordBody, request: Request, user: str = Depends(current_user)):
        key = "pw:" + client_ip(request)
        wait = state.login_limit.retry_after(key)
        if wait:
            return too_many(wait)

        if not auth.check_password(body.current_password):
            state.login_limit.fail(key)
            return JSONResponse({"detail": "invalid_credentials"}, status_code=401)

        auth.set_password(body.new_password)
        response = JSONResponse({"ok": True})
        set_session(request, response)  # every other session is now signed out
        return response

    @app.post("/api/auth/reset/request")
    def reset_request(body: ResetRequestBody, request: Request):
        if not auth.has_user():
            raise HTTPException(404, "not_found")

        key = client_ip(request)
        wait = state.reset_limit.retry_after(key)
        if wait:
            return too_many(wait)
        state.reset_limit.fail(key)

        if not notify.is_configured(body.channel):
            return JSONResponse({"detail": "channel_not_configured"}, status_code=409)

        code = state.reset.issue()
        if not notify.send_reset_code(body.channel, code):
            state.reset.clear()
            return JSONResponse({"detail": "send_failed"}, status_code=502)
        return {"ok": True, "expires_in": auth.ResetCode.TTL}

    @app.post("/api/auth/reset/confirm")
    def reset_confirm(body: ResetConfirmBody, request: Request):
        if not auth.has_user():
            raise HTTPException(404, "not_found")

        auth.validate_password(body.new_password)
        if not state.reset.check(body.code):
            return JSONResponse({"detail": "bad_code"}, status_code=403)

        auth.set_password(body.new_password)
        return {"ok": True}

    # ----------------------------- data ----------------------------- #

    SortKey = Literal["url", "status", "title", "size", "first_seen", "last_change"]

    @app.get("/api/tree")
    def tree(user: str = Depends(current_user)):
        return {"companies": db.tree()}

    ready_cache = {"at": 0.0, "problems": []}

    def scan_view():
        """Scan status plus the reasons (if any) a scan cannot start. The checks are cached for 15 seconds."""
        if time.monotonic() - ready_cache["at"] > 15:
            ready_cache["problems"] = preflight.problems()
            ready_cache["at"] = time.monotonic()
        return {**run_control.get_status(), "problems": ready_cache["problems"]}

    app.state.scan_view = scan_view
    app.state.ready_cache = ready_cache

    @app.get("/api/overview")
    def overview(user: str = Depends(current_user)):
        data = db.overview()
        data["scan"] = scan_view()
        data["notifications"] = {c: notify.is_configured(c) for c in notify.CHANNELS}
        return data

    @app.get("/api/subdomains")
    def subdomains(company: Optional[str] = None, domain: Optional[str] = None, q: str = "",
                   sort: SortKey = "first_seen", order: Literal["asc", "desc"] = "desc",
                   page: int = Query(1, ge=1), per_page: int = Query(25, ge=1, le=200),
                   user: str = Depends(current_user)):
        pairs = db.resolve(company, domain)
        return db.subdomains(pairs, q, sort, order, page, per_page)

    @app.get("/api/new")
    def new(company: Optional[str] = None, domain: Optional[str] = None, q: str = "",
            sort: SortKey = "first_seen", order: Literal["asc", "desc"] = "desc",
            hours: int = Query(24, ge=1, le=24 * 30),
            page: int = Query(1, ge=1), per_page: int = Query(25, ge=1, le=200),
            user: str = Depends(current_user)):
        pairs = db.resolve(company, domain)
        return db.subdomains(pairs, q, sort, order, page, per_page, new_hours=hours)

    @app.get("/api/updates")
    def updates(company: Optional[str] = None, domain: Optional[str] = None, q: str = "",
                field: Optional[Literal["status", "title", "tech", "bruteforce"]] = None,
                page: int = Query(1, ge=1), per_page: int = Query(25, ge=1, le=200),
                user: str = Depends(current_user)):
        pairs = db.resolve(company, domain)
        return db.updates(pairs, q, field, page, per_page)

    @app.get("/api/export.csv")
    def export(company: Optional[str] = None, domain: Optional[str] = None, q: str = "",
               new_only: bool = False, user: str = Depends(current_user)):
        pairs = db.resolve(company, domain)
        search.parse(q)  # report a bad search before the download starts
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", "-".join(filter(None, ["watchtower", company, domain])))
        return StreamingResponse(db.export_csv(pairs, q, new_hours=24 if new_only else None),
                                 media_type="text/csv; charset=utf-8",
                                 headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})

    @app.get("/api/scan/status")
    def scan_status(user: str = Depends(current_user)):
        return scan_view()

    # ----------------------------- changes ----------------------------- #

    def invalid(message):
        return JSONResponse({"detail": "invalid_input", "message": message}, status_code=400)

    def needs_setup():
        if not onboarding.state()["complete"]:
            raise targets.TargetError(409, "setup_incomplete",
                                      "Finish the first-run setup (API keys, then notifications) before adding companies.")

    @app.get("/api/onboarding")
    def get_onboarding(user: str = Depends(current_user)):
        return onboarding.state()

    @app.post("/api/onboarding/{step}")
    def finish_step(step: Literal["keys", "notifications"], user: str = Depends(current_user)):
        onboarding.mark(step)
        return onboarding.state()

    @app.get("/api/update")
    def get_update(check: bool = False, user: str = Depends(current_user)):
        return updater.status(check=check)

    @app.post("/api/update/apply")
    def apply_update(user: str = Depends(current_user)):
        return updater.apply()

    @app.post("/api/targets", status_code=201)
    def create_target(body: CompanyBody, user: str = Depends(current_user)):
        needs_setup()
        return targets.add_company(body.name, body.domains)

    @app.post("/api/targets/{company}/domains", status_code=201)
    def create_domain(company: str, body: DomainBody, user: str = Depends(current_user)):
        needs_setup()
        return targets.add_domain(company, body.domain)

    @app.delete("/api/targets/{company}/domains/{domain}")
    def delete_domain(company: str, domain: str, user: str = Depends(current_user)):
        return targets.remove_domain(company, domain)

    @app.delete("/api/targets/{company}")
    def delete_company(company: str, user: str = Depends(current_user)):
        return targets.delete_company(company)

    @app.get("/api/net/companies")
    def net_companies(user: str = Depends(current_user)):
        return {"companies": netscope.listing()}

    @app.get("/api/net/asn/{asn}")
    def net_asn(asn: str, user: str = Depends(current_user)):
        return netscope.prefixes(asn)

    @app.post("/api/net/{company}/scope")
    def net_add(company: str, body: NetworkBody, user: str = Depends(current_user)):
        needs_setup()
        return netscope.add(company, body.text, body.exclude)

    @app.delete("/api/net/{company}/scope")
    def net_remove(company: str, value: str, exclude: bool = False, user: str = Depends(current_user)):
        return netscope.remove(company, value, exclude)

    @app.get("/api/net/status")
    def net_status(user: str = Depends(current_user)):
        return netscope.control.status()

    @app.post("/api/net/stop")
    def net_stop(user: str = Depends(current_user)):
        return {"stopped": netscope.control.stop()}

    @app.post("/api/net/{company}/scan", status_code=202)
    def net_scan(company: str, passive: bool = False, rate: int = 0, user: str = Depends(current_user)):
        return netscope.start(company, passive, rate)

    @app.get("/api/net/{company}/results")
    def net_results(company: str, q: str = "", page: int = 1, user: str = Depends(current_user)):
        return netscope.results(company, q, page)

    @app.get("/api/net/schedule")
    def net_schedule(user: str = Depends(current_user)):
        return netschedule.get()

    @app.put("/api/net/schedule")
    def net_schedule_put(body: NetScheduleBody, user: str = Depends(current_user)):
        try:
            return netschedule.put(body.enabled, body.time, body.every, body.day, body.rate, body.passive)
        except cron.CronError as e:
            return invalid(str(e))

    @app.get("/api/net/{company}/ip/{ip}")
    def net_host(company: str, ip: str, user: str = Depends(current_user)):
        return netscope.host(company, ip)

    @app.get("/api/net/{company}/export.csv")
    def net_export(company: str, user: str = Depends(current_user)):
        return Response(netscope.export_csv(company), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="network.csv"'})

    @app.get("/api/net/{company}/summary")
    def net_summary(company: str, user: str = Depends(current_user)):
        return netscope.summary(company)

    @app.post("/api/net/scan", status_code=202)
    def net_scan_all(passive: bool = False, rate: int = 0, user: str = Depends(current_user)):
        return netscope.start(None, passive, rate)

    @app.post("/api/net/{company}/ip/{ip}/fullscan", status_code=202)
    def net_full_scan(company: str, ip: str, user: str = Depends(current_user)):
        return netscope.start(company, False, None, ip)

    @app.get("/api/tools")
    def tools_status(user: str = Depends(current_user)):
        return toolbox.status()

    @app.post("/api/tools/install", status_code=202)
    def tools_install(user: str = Depends(current_user)):
        toolbox.install()
        return toolbox.status()

    def schedule_view():
        info = cron.get()
        info["threads"] = settings_api.view()["values"]["THREADS"]
        return info

    @app.get("/api/schedule")
    def get_schedule(user: str = Depends(current_user)):
        return schedule_view()

    @app.put("/api/schedule")
    def put_schedule(body: ScheduleBody, user: str = Depends(current_user)):
        if body.threads is not None:
            try:
                runtime_config.validate("THREADS", body.threads)
            except ValueError as e:
                return invalid(str(e))

        if body.enabled is not None or body.time is not None:
            current = cron.get()
            if not current["supported"]:
                return JSONResponse({"detail": "cron_unsupported",
                                     "message": "cron is not available on this computer"}, status_code=501)
            hhmm = body.time or current["time"] or "03:00"
            if not cron.TIME_RE.match(hhmm):
                return invalid("Time must look like 03:30")
            cron.set_schedule(current["enabled"] if body.enabled is None else body.enabled, hhmm)

        if body.threads is not None:
            runtime_config.save({"THREADS": body.threads})
        return schedule_view()

    @app.post("/api/scan/start", status_code=202)
    def scan_start(user: str = Depends(current_user)):
        return scan.start()

    @app.post("/api/scan/stop")
    def scan_stop(user: str = Depends(current_user)):
        scan.stop()
        return {"ok": True}

    @app.get("/api/settings")
    def get_settings(user: str = Depends(current_user)):
        return settings_api.view()

    @app.put("/api/settings")
    def put_settings(body: SettingsBody, user: str = Depends(current_user)):
        try:
            return settings_api.update(body.values)
        except ValueError as e:
            return invalid(str(e))

    # ----------------------------- pages ----------------------------- #

    @app.get("/", response_class=HTMLResponse)
    def index():
        with open(os.path.join(STATIC_DIR, "index.html"), "r", encoding="utf-8") as f:
            page = f.read()
        # Content-hashed URLs make browsers fetch new assets after every UI update.
        for asset in ("app.css", "app.js"):
            asset_path = os.path.join(STATIC_DIR, asset)
            with open(asset_path, "rb") as asset_file:
                version = hashlib.sha256(asset_file.read()).hexdigest()[:16]
            page = page.replace(f"/static/{asset}", f"/static/{asset}?v={version}")
        return HTMLResponse(page, headers={"Cache-Control": "no-store, max-age=0"})

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    return app


app = create_app()
