"""
Runtime overrides for config/settings.py.

data/runtime.json holds the values the Watchtower web UI edits (notification
channels, threads, API keys, paths). settings.py applies them when it is
imported, so every new scan process picks up the latest values. Values that
are missing from the file keep the defaults written in settings.py.

The file can contain secrets: it is written atomically with mode 0600 and it
is git-ignored. This module only uses the standard library.
"""
import json
import os
import sys
import tempfile

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNTIME_FILE = os.environ.get("WATCHTOWER_RUNTIME_FILE") or os.path.join(BASE_DIR, "data", "runtime.json")

# Names that may be overridden, and the type each one must have.
SCHEMA = {
    "MONGO_URI": str,
    "TELEGRAM_BOT_TOKEN": str,
    "TELEGRAM_CHAT_ID": str,
    "DISCORD_WEBHOOK_URL": str,
    "THREADS": int,
    "SHODAN_API_KEY": str,
    "CHAOS_API_KEY": str,
    "GITHUB_TOKEN": str,
    "DNSDUMPSTER_API_KEY": str,
    "WORDLIST_PATH": str,
    "RESOLVER_PATH": str,
}

# These can be empty strings (for example to switch a channel off); these cannot.
NON_EMPTY = {"MONGO_URI", "WORDLIST_PATH", "RESOLVER_PATH"}

THREADS_MIN = 1
THREADS_MAX = 20


def validate(key, value):
    """Raise ValueError if `value` is not allowed for `key`."""
    if key not in SCHEMA:
        raise ValueError(f"Unknown setting: {key}")

    expected = SCHEMA[key]

    if expected is int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{key} must be an integer")
        if not THREADS_MIN <= value <= THREADS_MAX:
            raise ValueError(f"{key} must be between {THREADS_MIN} and {THREADS_MAX}")
    else:
        if not isinstance(value, str):
            raise ValueError(f"{key} must be a string")
        if key in NON_EMPTY and not value.strip():
            raise ValueError(f"{key} must not be empty")


def _read_raw():
    try:
        with open(RUNTIME_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        print(f"[WARNING] Ignoring unreadable {RUNTIME_FILE}: {e}", file=sys.stderr)
        return {}

    return data if isinstance(data, dict) else {}


def load():
    """Return the valid overrides from the runtime file ({} if there are none)."""
    result = {}

    for key, value in _read_raw().items():
        try:
            validate(key, value)
        except ValueError as e:
            print(f"[WARNING] Ignoring runtime setting: {e}", file=sys.stderr)
            continue
        result[key] = value

    return result


def save(updates):
    """
    Merge `updates` into the runtime file and return the merged overrides.
    A value of None removes that override (the default from settings.py applies again).
    Raises ValueError before writing anything if an update is invalid.
    """
    for key, value in updates.items():
        if value is not None:
            validate(key, value)
        elif key not in SCHEMA:
            raise ValueError(f"Unknown setting: {key}")

    merged = load()

    for key, value in updates.items():
        if value is None:
            merged.pop(key, None)
        else:
            merged[key] = value

    directory = os.path.dirname(RUNTIME_FILE)
    os.makedirs(directory, exist_ok=True)

    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".runtime-", suffix=".tmp")
    try:
        if hasattr(os, "fchmod"):  # not available on Windows
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(merged, f, indent=2, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, RUNTIME_FILE)
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise

    return merged
