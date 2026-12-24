"""Network scan schedule: its own marked crontab block, next to the domain one."""
import os
import shlex
import sys

from core import run_control
from network import control
from web import cron

BEGIN = "# watchtower-network-begin (managed by the Watchtower web interface, do not edit)"
END = "# watchtower-network-end"
SETTINGS = os.path.join(run_control.RUN_DIR, "network_schedule.json")
DEFAULTS = {"time": "04:00", "every": "weekly", "day": 5, "rate": 1000, "passive": True}
# day-of-month field of the full scan for the frequencies that are counted in days
MONTH_DAYS = {"2days": range(1, 32, 2), "3days": range(1, 32, 3), "monthly": range(1, 2)}
EVERY = ("daily", "weekly") + tuple(MONTH_DAYS)


def _split():
    lines = cron.backend.read().splitlines()
    if BEGIN in lines and END in lines and lines.index(BEGIN) < lines.index(END):
        a, b = lines.index(BEGIN), lines.index(END)
        return lines[:a] + lines[b + 1:], lines[a + 1:b]
    return lines, []


def settings():
    return {**DEFAULTS, **control.read_json(SETTINGS, {})}


def get():
    info = {**settings(), "supported": cron.backend.available(), "enabled": False, **cron.timezone_info()}
    if info["supported"]:
        info["enabled"] = bool(_split()[1])
    return info


def _days(numbers):
    return ",".join(map(str, numbers))


def _cron_lines(value, full, passive):
    hour, minute = int(value["time"][:2]), int(value["time"][3:])
    when = f"{minute} {hour}"
    every, day = value["every"], value["day"]
    if every == "daily":
        return [f"{when} * * * {full}"]
    if every == "weekly":
        lines = [f"{when} * * {day} {full}"]
        rest = f"{when} * * {_days(d for d in range(7) if d != day)} {passive}"
    else:
        lines = [f"{when} {_days(MONTH_DAYS[every])} * * {full}"]
        rest = f"{when} {_days(d for d in range(1, 32) if d not in MONTH_DAYS[every])} * * {passive}"
    return lines + ([rest] if value["passive"] else [])


def put(enabled, hhmm, every, day, rate, passive):
    """`every` sets how often the full scan runs; `passive` adds passive scans on the other days."""
    if not cron.TIME_RE.match(hhmm or "") or every not in EVERY or day not in range(7) or not 1 <= rate <= 10000:
        raise cron.CronError("Check the time, frequency, day and packets per second (1-10000)")
    if enabled and not cron.backend.available():
        raise cron.CronError("cron is not available on this computer")
    value = {"time": hhmm, "every": every, "day": day, "rate": rate, "passive": bool(passive)}
    control.write_json(SETTINGS, value)          # manual scans use this rate too
    if cron.backend.available():
        lines = _split()[0]
        if enabled:
            base = (f"cd {shlex.quote(cron.BASE_DIR)} && {shlex.quote(sys.executable)} run_network.py "
                    f"--rate {rate}").replace("%", "\\%")
            log = " >> data/run/network-cron.log 2>&1"
            lines += [BEGIN] + _cron_lines(value, base + log, base + " --passive" + log) + [END]
        cron.backend.write("\n".join(lines).rstrip("\n") + "\n")
    return get()
