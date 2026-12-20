"""
The daily scan schedule, kept as one marked block in the user's crontab.

Everything outside the block is left exactly as it is. The block runs
run_scan.py, which holds the scan lock, so a scheduled run is skipped while a
scan is still going. The thread count is not in the cron line: it comes from
settings, so changing it never needs a crontab edit.
"""
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from datetime import datetime, timedelta

from core import run_control

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BEGIN = "# watchtower-begin (managed by the Watchtower web interface, do not edit)"
END = "# watchtower-end"
TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
LINE_RE = re.compile(r"^(#\s*)?(\d{1,2})\s+(\d{1,2})\s+\*\s+\*\s+\*\s+.*run_scan\.py")


class CronError(Exception):
    pass


class SystemCrontab:
    """The `crontab` command of the user running the web server."""

    def available(self):
        return shutil.which("crontab") is not None

    def read(self):
        r = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout
        if "no crontab" in (r.stderr or "").lower():
            return ""
        raise CronError((r.stderr or "crontab -l failed").strip())

    def write(self, text):
        r = subprocess.run(["crontab", "-"], input=text, capture_output=True, text=True)
        if r.returncode != 0:
            raise CronError((r.stderr or "crontab - failed").strip())


backend = SystemCrontab()


def set_backend(new_backend):
    global backend
    backend = new_backend


def _split(text):
    """(lines before the block, block lines or None, lines after the block)"""
    lines = text.splitlines()
    if BEGIN in lines and END in lines and lines.index(BEGIN) < lines.index(END):
        a, b = lines.index(BEGIN), lines.index(END)
        return lines[:a], lines[a + 1:b], lines[b + 1:]
    return lines, None, []


def _parse(block):
    for line in block or []:
        m = LINE_RE.match(line.strip())
        if m:
            minute, hour = int(m.group(2)), int(m.group(3))
            if minute < 60 and hour < 24:
                return {"enabled": not m.group(1), "time": f"{hour:02d}:{minute:02d}"}
    return None


def _command():
    cmd = (f"cd {shlex.quote(BASE_DIR)} && {shlex.quote(sys.executable)} run_scan.py --trigger cron "
           ">> data/run/cron.log 2>&1")
    return cmd.replace("%", "\\%")   # % means "new line" in crontab


def next_run(hhmm):
    hour, minute = int(hhmm[:2]), int(hhmm[3:])
    now = datetime.now().astimezone()
    candidate = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if candidate <= now:
        candidate += timedelta(days=1)
    return candidate.isoformat(timespec="minutes")


def timezone_info():
    now = datetime.now().astimezone()
    offset = now.strftime("%z")
    return {"timezone": time.tzname[time.localtime().tm_isdst > 0], "utc_offset": f"{offset[:3]}:{offset[3:]}"}


def get():
    info = {"supported": backend.available(), "enabled": False, "time": None, **timezone_info(), "next_run": None}
    if not info["supported"]:
        return info
    parsed = _parse(_split(backend.read())[1])
    if parsed:
        info.update(parsed)
        info["next_run"] = next_run(parsed["time"]) if parsed["enabled"] else None
    return info


def set_schedule(enabled, hhmm):
    """Write the block. Raises CronError if cron is unavailable or the time is not HH:MM."""
    if not backend.available():
        raise CronError("cron is not available on this computer")
    if not TIME_RE.match(hhmm or ""):
        raise CronError("Time must look like 03:30")

    os.makedirs(run_control.RUN_DIR, mode=0o700, exist_ok=True)
    before, _, after = _split(backend.read())
    hour, minute = int(hhmm[:2]), int(hhmm[3:])
    line = f"{minute} {hour} * * * {_command()}"
    path = os.environ.get("PATH", "")

    block = [BEGIN]
    if path and "\n" not in path:
        block.append(f"PATH={path}")   # cron starts with a minimal PATH; the scan tools must be found
    block += [line if enabled else "# " + line, END]

    lines = before + block + after
    backend.write("\n".join(lines).rstrip("\n") + "\n")
