"""
External tools: what is installed, and installing the missing ones with install.py.

The update button only pulls code, so after a restart the web service installs the
tools a new version needs. That needs root (apt and /usr/local/bin); otherwise the
Settings page shows the command to run by hand.
"""
import os
import shutil
import subprocess
import sys

try:
    import fcntl
except ImportError:
    fcntl = None

from core import run_control

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = ["subfinder", "chaos", "dnsx", "httpx", "massdns", "puredns", "shosubgo", "github-subdomains",
         "naabu", "tlsx", "nmap", "curl"]
NETWORK_TOOLS = ["naabu", "tlsx", "nmap"]
COMMAND = "sudo bash install.sh"


def _path(name):
    return os.path.join(run_control.RUN_DIR, name)


def missing():
    return [t for t in TOOLS if shutil.which(t) is None]


def can_install():
    return bool(fcntl) and os.geteuid() == 0 and shutil.which("apt-get") is not None


def installing():
    if not fcntl or not os.path.exists(_path("tools.lock")):
        return False
    with open(_path("tools.lock")) as f:
        try:
            fcntl.flock(f, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return False
        except BlockingIOError:
            return True


def status():
    return {"missing": missing(), "can_install": can_install(), "installing": installing(),
            "command": COMMAND, "log": "data/run/tools-install.log"}


def install():
    """Start the installer's tools step in the background. Returns False if it cannot or already runs."""
    if not can_install():
        return False
    os.makedirs(run_control.RUN_DIR, mode=0o700, exist_ok=True)
    lock = open(_path("tools.lock"), "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        return False
    with lock, open(_path("tools-install.log"), "w") as log:
        # the child inherits the lock, which stays held until it exits
        subprocess.Popen([sys.executable, os.path.join(BASE_DIR, "install.py"), "--tools-only", "--yes"],
                         cwd=BASE_DIR, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                         pass_fds=(lock.fileno(),))
    return True


def _commit():
    try:
        run = subprocess.run(["git", "rev-parse", "HEAD"], cwd=BASE_DIR, capture_output=True, text=True, timeout=10)
        return run.stdout.strip() or "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def install_after_update():
    """Called when the service starts. Tries once per version, only if a network tool is missing."""
    if not os.environ.get("INVOCATION_ID") or not can_install() or not set(missing()) & set(NETWORK_TOOLS):
        return False
    marker, commit = _path("tools-attempt"), _commit()
    try:
        with open(marker) as f:
            if f.read() == commit:
                return False
    except OSError:
        pass
    os.makedirs(run_control.RUN_DIR, mode=0o700, exist_ok=True)
    with open(marker, "w") as f:
        f.write(commit)
    return install()
