from __future__ import annotations

import html
import logging
from datetime import datetime, timezone
from typing import Protocol
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from aiogram import Bot
from aiogram.exceptions import TelegramAPIError
from aiogram.types import Message

logger = logging.getLogger(__name__)

# Единый чат логов всех ботов. Переопределяется через LOG_CHAT_ID в .env.
DEFAULT_LOG_CHAT_ID = -5369829261


class LogSettings(Protocol):
    log_chat_id: int


def _user_display(message: Message) -> tuple[str, str, str]:
    user = message.from_user
    if user is None:
        return "неизвестно", "—", "—"
    full_name = " ".join(
        part for part in (user.first_name, user.last_name) if part
    ).strip() or "без имени"
    username = f"@{user.username}" if user.username else "—"
    return full_name, username, str(user.id)


def build_start_log_text(
    message: Message,
    *,
    bot_name: str,
    timezone_name: str,
) -> str:
    full_name, username, user_id = _user_display(message)
    try:
        tz = ZoneInfo(timezone_name)
    except ZoneInfoNotFoundError:
        logger.warning(
            "Часовой пояс %s не найден (на Windows добавьте tzdata), использую UTC",
            timezone_name,
        )
        tz = timezone.utc
    timestamp = datetime.now(tz).strftime("%d.%m.%Y %H:%M")
    return (
        "📋 <b>Лог команды /start</b>\n"
        f"🤖 Бот: {html.escape(str(bot_name))}\n"
        f"👤 Пользователь: {html.escape(full_name)} ({html.escape(username)})\n"
        f"🆔 ID пользователя: <code>{user_id}</code>\n"
        f"💬 ID чата: <code>{message.chat.id}</code>\n"
        f"🕒 {timestamp} ({html.escape(timezone_name)})"
    )


async def send_log_message(
    bot: Bot,
    settings: LogSettings,
    text: str,
) -> bool:
    """Отправляет лог в общий чат. Возвращает True при успешной доставке."""
    if settings.log_chat_id == 0:
        return False
    try:
        await bot.send_message(settings.log_chat_id, text, parse_mode="HTML")
        return True
    except TelegramAPIError as exc:
        logger.warning(
            "Не удалось отправить лог в чат %s: %s",
            settings.log_chat_id,
            exc,
        )
    except Exception:
        logger.exception("Не удалось отправить лог в чат %s", settings.log_chat_id)
    return False


async def notify_log_start(
    bot: Bot,
    message: Message,
    settings: LogSettings,
    *,
    bot_name: str,
    timezone_name: str,
) -> None:
    """Пишет /start в системный журнал и в общий Telegram-чат логов."""
    user = message.from_user
    logger.info(
        "Команда /start: user_id=%s username=%s chat_id=%s name=%s",
        user.id if user else "—",
        user.username if user else "—",
        message.chat.id,
        " ".join(part for part in (user.first_name, user.last_name) if part).strip()
        if user
        else "—",
    )

    try:
        text = build_start_log_text(
            message,
            bot_name=bot_name,
            timezone_name=timezone_name,
        )
    except Exception:
        logger.exception("Не удалось сформировать /start-лог")
        return
    await send_log_message(bot, settings, text)
