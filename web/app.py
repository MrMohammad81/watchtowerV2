"""
Watchtower web backend (FastAPI): login, and read-only data endpoints.

Run it with `python3 run_web.py`. Every /api route except /api/auth/* needs a
signed-in session.
"""
import os
import re
from contextlib import asynccontextmanager
from typing import Literal, Optional
from urllib.parse import urlparse

import pymongo.errors
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict

from core import run_control
from web import auth, db, notify, search

COOKIE = "wt_session"
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
CSP = ("default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
       "form-action 'self'; frame-ancestors 'none'")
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


def create_app(announce=None):
    state = State()
    if announce:
        state.announce = announce

    def issue_setup_code():
        state.setup_code = auth.new_setup_code()
        state.setup_failures = 0
        state.announce(state.setup_code)

    @asynccontextmanager
    async def lifespan(app):
        if not auth.has_user():
            issue_setup_code()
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
        state.setup_code = None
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

    @app.get("/api/overview")
    def overview(user: str = Depends(current_user)):
        data = db.overview()
        data["scan"] = run_control.get_status()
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
        return run_control.get_status()

    # ----------------------------- pages ----------------------------- #

    @app.get("/", response_class=HTMLResponse)
    def index():
        with open(os.path.join(STATIC_DIR, "index.html"), "r", encoding="utf-8") as f:
            return f.read()

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    return app


app = create_app()
