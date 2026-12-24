"""Telegram / Discord summary of what changed since the last message."""
import csv
import os
import tempfile

from config import settings
from services.notifier import DiscordNotifier, TelegramNotifier
from utils import logger

LIMIT = 1800
COLUMNS = ["event", "ip", "port", "name", "what"]


def safe_cell(value):
    """Scanned data must not turn into a spreadsheet formula."""
    text = ", ".join(map(str, value)) if isinstance(value, list) else "" if value is None else str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def message(company, events, first):
    counts = {}
    for e in events:
        counts[e["event"]] = counts.get(e["event"], 0) + 1
    head = f"WatchTower Network - {company}" + (" (first scan)" if first else "")
    lines = [head] + [f"{name}: {count}" for name, count in sorted(counts.items())]
    if not first:
        for e in events:
            target = e["ip"] + (f":{e['port']}" if e.get("port") else "")
            extra = e.get("name") or ", ".join(e.get("what") or [])
            line = f"{e['event']} {target} {extra}".strip()
            if sum(map(len, lines)) + len(lines) + len(line) > LIMIT:
                lines.append("... full list in the attached CSV")
                break
            lines.append(line)
    # inside a code block, names and titles cannot break Telegram's Markdown
    return "```\n" + "\n".join(lines).replace("`", "'") + "\n```"


def configured(value):
    return bool(value) and not str(value).startswith("your_")     # the shipped placeholders


def send(company, store):
    """Send unsent changes. They stay unsent if every configured channel fails."""
    events = store.unsent_changes()
    if not events:
        return
    channels = []
    if configured(settings.TELEGRAM_BOT_TOKEN) and configured(settings.TELEGRAM_CHAT_ID):
        channels.append(TelegramNotifier())
    if configured(settings.DISCORD_WEBHOOK_URL):
        channels.append(DiscordNotifier())
    first = not store.has_baseline()
    if channels:
        text = message(company, events, first)
        delivered = [channel for channel in channels if channel.send(text)]
        if not delivered:
            logger.warning("Network notification failed; it will be retried after the next scan")
            return
        fd, path = tempfile.mkstemp(prefix="network-changes-", suffix=".csv")
        try:
            with os.fdopen(fd, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(COLUMNS)
                writer.writerows([safe_cell(e.get(c)) for c in COLUMNS] for e in events)
            for channel in delivered:
                channel.send_file(path)
        finally:
            os.remove(path)
    store.mark_sent()
