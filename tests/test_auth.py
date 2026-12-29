import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from app.auth import AuthError, AuthStore


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.now = 1000.0
        self.store = AuthStore(Path(self.temp.name) / "test.sqlite3", "x" * 64, lambda: self.now)

    def linked(self, chat=42):
        token, link = self.store.open_session(None, "local")
        self.assertTrue(self.store.link_chat(link, chat))
        return token, link

    def test_end_to_end_and_single_use(self):
        token, link = self.linked()
        self.assertFalse(self.store.link_chat(link, 43))
        chat, code, _ = self.store.issue(token)
        self.assertEqual(chat, 42)
        self.assertRegex(code, r"^[0-9]{6}$")
        self.assertTrue(self.store.verify(token, code))
        self.assertTrue(self.store.status(token)["verified"])
        self.assertFalse(self.store.verify(token, code))
        self.now += 3601
        self.assertIsNone(self.store.status(token))

    def test_requires_link(self):
        token, _ = self.store.open_session(None, "local")
        with self.assertRaises(AuthError):
            self.store.issue(token)

    def test_session_binding_and_attempt_limit(self):
        first, _ = self.linked(42)
        second, _ = self.linked(43)
        _, code, _ = self.store.issue(first)
        self.assertFalse(self.store.verify(second, code))
        wrong = "000000" if code != "000000" else "111111"
        for _ in range(5):
            self.assertFalse(self.store.verify(first, wrong))
        self.assertFalse(self.store.verify(first, code))
        with self.assertRaises(AuthError):
            self.store.issue(first)

    def test_expiry(self):
        token, _ = self.linked()
        _, code, _ = self.store.issue(token)
        self.now += 301
        self.assertFalse(self.store.verify(token, code))

    def test_per_chat_cooldown_and_rate(self):
        first, _ = self.linked()
        second, _ = self.linked()
        self.store.issue(first)
        with self.assertRaises(AuthError):
            self.store.issue(second)
        for _ in range(4):
            self.now += 31
            self.store.issue(second)
        self.now += 31
        with self.assertRaises(AuthError):
            self.store.issue(second)

    def test_failed_delivery_and_reset(self):
        token, _ = self.linked()
        _, code, mac = self.store.issue(token)
        self.store.invalidate(token, mac)
        self.assertFalse(self.store.verify(token, code))
        self.store.revoke(token)
        self.assertIsNone(self.store.status(token))

    def test_reload_rotates_unclaimed_link(self):
        token, first = self.store.open_session(None, "local")
        same, second = self.store.open_session(token, "local")
        self.assertEqual(token, same)
        self.assertFalse(self.store.link_chat(first, 42))
        self.assertTrue(self.store.link_chat(second, 42))

    def test_one_concurrent_access_consumes_session(self):
        token, _ = self.linked()
        _, code, _ = self.store.issue(token)
        self.assertTrue(self.store.verify(token, code))
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(self.store.consume_access, [token] * 8))
        self.assertEqual(results.count(True), 1)
        self.assertIsNone(self.store.status(token))
        self.assertFalse(self.store.verify(token, code))


if __name__ == "__main__":
    unittest.main()
