import unittest
from unittest.mock import Mock, AsyncMock

from app.bot import TelegramBot


class BotTests(unittest.IsolatedAsyncioTestCase):
    async def test_silent_start_and_code_only(self):
        store = Mock()
        store.link_chat.return_value = True
        bot = TelegramBot("123:dummy", store)
        self.addAsyncCleanup(bot.close)
        bot.call = AsyncMock()
        link = "a" * 43
        update = {"message": {"chat": {"type": "private", "id": 42},
                              "from": {"id": 42}, "text": "/start " + link}}
        self.assertTrue(bot.process_update(update))
        store.link_chat.assert_called_once_with(link, 42)
        bot.call.assert_not_called()
        await bot.send_code(42, "012345")
        bot.call.assert_awaited_once_with("sendMessage", {"chat_id": 42, "text": "012345"})

    async def test_reject_group_and_plain_start(self):
        store = Mock()
        bot = TelegramBot("123:dummy", store)
        self.addAsyncCleanup(bot.close)
        for chat_type, text in [("group", "/start " + "a" * 43), ("private", "/start")]:
            self.assertFalse(bot.process_update({"message": {
                "chat": {"type": chat_type, "id": 42}, "from": {"id": 42}, "text": text}}))
        store.link_chat.assert_not_called()
