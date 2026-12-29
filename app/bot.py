"""A small Telegram Bot API adapter. The bot only sends app-generated codes."""
import asyncio
import logging
import re

import httpx

log = logging.getLogger(__name__)


class TelegramError(Exception):
    pass


class TelegramBot:
    def __init__(self, token, store):
        self.base = "https://api.telegram.org/bot" + token + "/"
        self.store = store
        self.client = httpx.AsyncClient(timeout=40.0, trust_env=False)
        self.username = None

    async def call(self, method, data=None):
        # Never log exceptions or request URLs: they may contain the token.
        try:
            response = await self.client.post(self.base + method, json=data or {})
            body = response.json()
            if response.is_success and body.get("ok") is True:
                return body["result"]
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            pass
        raise TelegramError("Telegram API request failed")

    async def initialize(self):
        account = await self.call("getMe")
        username = account.get("username", "")
        if not re.fullmatch(r"[A-Za-z0-9_]{5,32}", username):
            raise TelegramError("Could not identify bot")
        self.username = username
        webhook = await self.call("getWebhookInfo")
        if webhook.get("url"):
            raise TelegramError("Bot has an existing webhook; use a dedicated bot for this project")

    async def send_code(self, chat, code):
        await self.call("sendMessage", {"chat_id": chat, "text": code})

    def process_update(self, update):
        message = update.get("message", {})
        chat = message.get("chat", {})
        sender = message.get("from", {})
        if chat.get("type") != "private" or sender.get("id") != chat.get("id"):
            return False
        match = re.fullmatch(r"/start(?:@[A-Za-z0-9_]+)? ([A-Za-z0-9_-]{43})",
                             message.get("text", ""))
        if not match:
            return False
        # Silent on purpose; the website displays connection status.
        return self.store.link_chat(match.group(1), chat["id"])

    async def poll(self):
        offset = 0
        while True:
            try:
                updates = await self.call("getUpdates", {
                    "offset": offset, "timeout": 25, "allowed_updates": ["message"]
                })
                for update in updates:
                    self.process_update(update)
                    offset = max(offset, update["update_id"] + 1)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.warning("Bot polling failed; retrying shortly (details withheld).")
                await asyncio.sleep(3)

    async def close(self):
        await self.client.aclose()
