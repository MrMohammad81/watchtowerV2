"""
Single-user authentication for the Watchtower web UI.

- The account lives in data/auth.json (mode 0600): a scrypt password hash, a
  signing key for session cookies and a session version.
- First run: no account exists, so a one-time setup code is printed in the
  server terminal and the setup page asks for it.
- Sessions are signed cookies that expire after SESSION_HOURS (default 6).
  Changing the password bumps the session version, which signs out every
  session.
- Password reset: a six-digit code sent to Telegram or Discord (see notify.py),
  or `python3 run_web.py --reset-password` on the server.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time
from collections import defaultdict, deque

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTH_FILE = os.environ.get("WATCHTOWER_AUTH_FILE") or os.path.join(BASE_DIR, "data", "auth.json")
SESSION_HOURS = float(os.environ.get("WATCHTOWER_SESSION_HOURS", "6"))

PASSWORD_MIN = 10
PASSWORD_MAX = 128
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

_SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1}
_DUMMY_HASH = None
_file_lock = threading.Lock()


class AuthError(ValueError):
    pass


# ----------------------------- passwords ----------------------------- #

def hash_password(password):
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT, dklen=32)
    return "scrypt${n}${r}${p}${salt}${hash}".format(
        **_SCRYPT, salt=base64.b64encode(salt).decode(), hash=base64.b64encode(digest).decode())


def verify_password(password, stored):
    try:
        _, n, r, p, salt, expected = stored.split("$")
        digest = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt),
                                n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(digest, base64.b64decode(expected))
    except (ValueError, TypeError):
        return False


def validate_username(username):
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        raise AuthError("Username must be 3-32 characters: letters, digits, . _ -")


def validate_password(password):
    if not isinstance(password, str) or not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        raise AuthError(f"Password must be {PASSWORD_MIN}-{PASSWORD_MAX} characters")


# ----------------------------- account file ----------------------------- #

def _read():
    try:
        with open(AUTH_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not data.get("username") or not data.get("password_hash"):
        return None
    return data


def _write(data):
    directory = os.path.dirname(AUTH_FILE)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".auth-", suffix=".tmp")
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, AUTH_FILE)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def has_user():
    return _read() is not None


def get_username():
    data = _read()
    return data["username"] if data else None


def create_user(username, password):
    validate_username(username)
    validate_password(password)
    with _file_lock:
        if _read() is not None:
            raise AuthError("An account already exists")
        _write({
            "username": username,
            "password_hash": hash_password(password),
            "secret": secrets.token_hex(32),
            "session_version": 1,
        })


def set_password(password):
    """Change the password and sign out every session."""
    validate_password(password)
    with _file_lock:
        data = _read()
        if data is None:
            raise AuthError("No account exists")
        data["password_hash"] = hash_password(password)
        data["session_version"] = int(data.get("session_version", 1)) + 1
        _write(data)


def check_login(username, password):
    """True only for the right username and password (same work either way)."""
    global _DUMMY_HASH
    data = _read()
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password("not-a-real-password")

    stored = data["password_hash"] if data else _DUMMY_HASH
    ok = verify_password(password if isinstance(password, str) else "", stored)
    return bool(data) and ok and hmac.compare_digest(str(username), data["username"])


def check_password(password):
    data = _read()
    return bool(data) and verify_password(password if isinstance(password, str) else "", data["password_hash"])


# ----------------------------- sessions ----------------------------- #

def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_token():
    data = _read()
    payload = {"u": data["username"], "exp": int(time.time() + SESSION_HOURS * 3600),
               "v": data.get("session_version", 1)}
    body = _b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(bytes.fromhex(data["secret"]), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def read_token(token):
    """Return ("ok", username) / ("expired", None) / ("invalid", None)."""
    data = _read()
    if not token or data is None:
        return "invalid", None
    try:
        body, sig = token.split(".")
        expected = hmac.new(bytes.fromhex(data["secret"]), body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return "invalid", None
        payload = json.loads(_unb64(body))
    except (ValueError, TypeError):
        return "invalid", None

    if payload.get("v") != data.get("session_version", 1) or payload.get("u") != data["username"]:
        return "invalid", None
    if payload.get("exp", 0) < time.time():
        return "expired", None
    return "ok", payload["u"]


# ----------------------------- rate limiting ----------------------------- #

class RateLimiter:
    """At most `limit` failures per `window` seconds for each key (in memory)."""

    def __init__(self, limit, window):
        self.limit, self.window = limit, window
        self._events = defaultdict(deque)
        self._lock = threading.Lock()

    def _trim(self, key, now):
        events = self._events[key]
        while events and now - events[0] > self.window:
            events.popleft()
        return events

    def retry_after(self, key):
        """Seconds to wait, or 0 if the key may try now."""
        now = time.time()
        with self._lock:
            events = self._trim(key, now)
            if len(events) < self.limit:
                return 0
            return max(1, int(self.window - (now - events[0])))

    def fail(self, key):
        now = time.time()
        with self._lock:
            self._trim(key, now).append(now)

    def reset(self, key):
        with self._lock:
            self._events.pop(key, None)


# ----------------------------- setup code ----------------------------- #

def new_setup_code():
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


def codes_match(given, expected):
    normal = lambda s: re.sub(r"[^A-Za-z0-9]", "", s or "").upper()
    return bool(expected) and hmac.compare_digest(normal(given), normal(expected))


# ----------------------------- reset codes ----------------------------- #

class ResetCode:
    """A six-digit one-time code for password reset (10 minutes, 5 tries)."""
    TTL = 600
    MAX_TRIES = 5

    def __init__(self):
        self._hash = None
        self._expires = 0
        self._tries = 0
        self._lock = threading.Lock()

    def issue(self):
        code = f"{secrets.randbelow(10 ** 6):06d}"
        with self._lock:
            self._hash = hashlib.sha256(code.encode()).hexdigest()
            self._expires = time.time() + self.TTL
            self._tries = 0
        return code

    def check(self, code):
        with self._lock:
            if not self._hash or time.time() > self._expires:
                self._hash = None
                return False
            self._tries += 1
            if self._tries > self.MAX_TRIES:
                self._hash = None
                return False
            ok = hmac.compare_digest(hashlib.sha256(str(code).encode()).hexdigest(), self._hash)
            if ok:
                self._hash = None
            return ok

    def clear(self):
        with self._lock:
            self._hash = None
