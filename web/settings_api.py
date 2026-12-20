"""Scanner settings the web interface can show and change (values live in data/runtime.json)."""
import importlib
import shutil

from config import runtime_config, settings
from web import db

SECRET = ["MONGO_URI", "TELEGRAM_BOT_TOKEN", "DISCORD_WEBHOOK_URL", "SHODAN_API_KEY", "CHAOS_API_KEY",
          "GITHUB_TOKEN", "DNSDUMPSTER_API_KEY"]
PLAIN = ["TELEGRAM_CHAT_ID", "WORDLIST_PATH", "RESOLVER_PATH", "THREADS"]
TOOLS = ["subfinder", "chaos", "dnsx", "httpx", "massdns", "puredns", "shosubgo", "github-subdomains"]


def _is_set(key, value):
    return bool(value) and isinstance(value, str) and not value.startswith("your_") and value != key


def view():
    """Current values. Secrets are never sent back, only whether they are set."""
    importlib.reload(settings)   # defaults from settings.py plus whatever the UI saved
    return {
        "values": {key: getattr(settings, key) for key in PLAIN},
        "secrets": {key: _is_set(key, getattr(settings, key, "")) for key in SECRET},
        "tools": {name: shutil.which(name) is not None for name in TOOLS},
    }


def update(changes):
    """Save the given settings. Raises ValueError (nothing is written) if one is not allowed."""
    for key in changes:
        if key not in SECRET and key not in PLAIN:
            raise ValueError(f"Unknown setting: {key}")
    runtime_config.save(changes)
    if "MONGO_URI" in changes:
        db.reset()
    return view()
