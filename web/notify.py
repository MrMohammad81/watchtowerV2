"""Send the password-reset code through the notification channels Watchtower already uses."""
import importlib

from config import settings
from services.notifier import DiscordNotifier, TelegramNotifier

CHANNELS = ("telegram", "discord")


def _configured(value):
    return bool(value) and isinstance(value, str) and not value.startswith("your_")


def is_configured(channel):
    """Whether a channel has real values (the defaults in settings.py are placeholders)."""
    importlib.reload(settings)  # picks up values the UI saved after this server started
    if channel == "telegram":
        return _configured(settings.TELEGRAM_BOT_TOKEN) and _configured(settings.TELEGRAM_CHAT_ID)
    if channel == "discord":
        return _configured(settings.DISCORD_WEBHOOK_URL)
    return False


def send_reset_code(channel, code):
    """True if the message was accepted by Telegram / Discord."""
    if not is_configured(channel):
        return False

    message = (f"🔐 Watchtower password reset code: `{code}`\n"
               "It is valid for 10 minutes. If you did not ask for it, ignore this message.")

    notifier = TelegramNotifier() if channel == "telegram" else DiscordNotifier()
    return bool(notifier.send(message))
