"""
Update Watchtower from its GitHub repository (the web version of `--update`).

The project folder must be a git clone with an `origin` remote. An update is a
fast-forward `git pull`; local edits to tracked files are kept (stashed and
restored). Afterwards the web server restarts itself: under systemd
(Restart=always) it comes straight back on the new code.
"""
import os
import signal
import subprocess
import sys
import threading
import time

from core import run_control
from network import control as network_control

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class UpdateError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def _git(*args, timeout=60):
    return subprocess.run(["git", *args], cwd=REPO_DIR, capture_output=True, text=True, timeout=timeout)


def _out(*args, **kw):
    r = _git(*args, **kw)
    return r.stdout.strip() if r.returncode == 0 else ""


def is_repo():
    try:
        return _git("rev-parse", "--is-inside-work-tree").stdout.strip() == "true"
    except (OSError, subprocess.TimeoutExpired):
        return False


def _version(ref="HEAD"):
    line = _out("log", "-1", "--format=%H|%h|%cI|%s", ref)
    if not line:
        return None
    full, short, date, subject = line.split("|", 3)
    return {"commit": full, "short": short, "date": date, "subject": subject}


def status(check=False):
    """Current version; with check=True also asks GitHub what is new."""
    try:
        have_git = _git("--version").returncode == 0
    except OSError:
        have_git = False
    if not have_git:
        return {"supported": False, "reason": "git is not installed on this server."}
    if not is_repo():
        return {"supported": False, "reason": "This folder is not a git clone, so it cannot update itself. "
                                              "Re-run the installer and give it the GitHub address."}
    remote = _out("remote", "get-url", "origin")
    branch = _out("rev-parse", "--abbrev-ref", "HEAD")
    if not remote:
        return {"supported": False, "reason": "No GitHub address (git remote \"origin\") is set for this folder."}
    if not branch or branch == "HEAD":
        return {"supported": False, "reason": "The project is not on a branch, so it cannot update itself."}

    info = {"supported": True, "remote": remote, "branch": branch, "current": _version(),
            "dirty": bool(_out("status", "--porcelain", "--untracked-files=no"))}
    if not check:
        return info

    try:
        fetched = _git("fetch", "--quiet", "origin", branch, timeout=60)
    except subprocess.TimeoutExpired:
        info["error"] = "GitHub did not answer in time."
        return info
    if fetched.returncode != 0:
        info["error"] = (fetched.stderr.strip() or "Could not reach GitHub.").splitlines()[-1]
        return info

    target = f"origin/{branch}"
    behind = _out("rev-list", "--count", f"HEAD..{target}")
    info["behind"] = int(behind) if behind.isdigit() else 0
    info["latest"] = _version(target)
    info["changes"] = [line for line in _out("log", "--format=%h %s", "-n", "15", f"HEAD..{target}").splitlines() if line]
    return info


def _restart_soon():
    """Stop this process shortly; systemd (Restart=always) starts the new version."""
    if not os.environ.get("INVOCATION_ID"):
        return "manual"
    threading.Timer(1.5, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
    return "automatic"


def apply(restart=True, install_requirements=True):
    if run_control.lock_is_held() or network_control.running():
        raise UpdateError(409, "scan_running", "A scan is running. Wait for it to finish or stop it, then update.")

    info = status(check=True)
    if not info.get("supported"):
        raise UpdateError(400, "unsupported", info["reason"])
    if info.get("error"):
        raise UpdateError(502, "github_unreachable", info["error"])
    if not info.get("behind"):
        return {"updated": False, "message": "Already up to date."}

    before = _out("rev-parse", "HEAD")
    stashed = False
    if info["dirty"]:
        s = _git("stash", "push", "-m", "watchtower-auto-update")
        stashed = s.returncode == 0 and "No local changes" not in s.stdout

    pull = _git("pull", "--ff-only", "origin", info["branch"], timeout=180)
    if pull.returncode != 0:
        if stashed:
            _git("stash", "pop")
        raise UpdateError(409, "pull_failed", (pull.stderr.strip() or "git pull failed").splitlines()[-1])

    notes = []
    if stashed:
        pop = _git("stash", "pop")
        if pop.returncode != 0:
            notes.append("Your local changes could not be re-applied automatically; they are saved in `git stash`.")

    changed = _out("diff", "--name-only", before, "HEAD").splitlines()
    if install_requirements and any(f.startswith("requirements") for f in changed):
        pip = subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-r", "requirements-web.txt"],
                             cwd=REPO_DIR, capture_output=True, text=True, timeout=900)
        if pip.returncode != 0:
            notes.append("New Python packages could not be installed: " + (pip.stderr.strip().splitlines() or ["see the log"])[-1])

    restarted = _restart_soon() if restart else "none"
    return {"updated": True, "version": _version(), "restart": restarted, "notes": notes}
