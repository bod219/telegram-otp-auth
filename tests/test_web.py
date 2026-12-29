import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock

from fastapi.testclient import TestClient
from app.auth import AuthStore
from app.main import app


class WebTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        app.state.store = AuthStore(Path(self.temp.name) / "test.sqlite3", "x" * 64)
        app.state.bot = Mock(username="test_bot")
        app.state.bot.send_code = AsyncMock()
        self.client = TestClient(app, base_url="https://localhost", client=("127.0.0.1", 1234))
        self.addCleanup(self.client.close)

    def test_complete_flow_and_replay(self):
        self.assertEqual(self.client.get("/private", follow_redirects=False).status_code, 303)
        response = self.client.post("/api/session", headers={"X-DYDDY-Request": "1"})
        self.assertEqual(response.status_code, 200)
        cookie = response.headers["set-cookie"].lower()
        for attribute in ("secure", "httponly", "samesite=strict"):
            self.assertIn(attribute, cookie)
        link = response.json()["bot_url"].split("start=")[1]
        self.assertTrue(app.state.store.link_chat(link, 42))
        self.assertEqual(self.client.post("/api/code", headers={"X-DYDDY-Request": "1"}).status_code, 200)
        code = app.state.bot.send_code.await_args.args[1]
        verified = self.client.post("/api/verify", json={"code": code}, headers={"X-DYDDY-Request": "1"})
        self.assertEqual(verified.status_code, 200)
        page = self.client.get("/private", follow_redirects=False)
        self.assertEqual(page.status_code, 200)
        self.assertIn("<main>DYDDY</main>", page.text)
        self.assertEqual(page.headers["cache-control"], "no-store")
        self.assertEqual(self.client.get("/private", follow_redirects=False).status_code, 303)
        self.assertNotEqual(self.client.post("/api/verify", json={"code": code}, headers={"X-DYDDY-Request": "1"}).status_code, 200)

    def test_csrf_http_and_remote_are_denied(self):
        self.assertEqual(self.client.post("/api/session").status_code, 403)
        http = TestClient(app, base_url="http://localhost", client=("127.0.0.1", 1234))
        remote = TestClient(app, base_url="https://localhost", client=("192.0.2.1", 1234))
        self.addCleanup(http.close)
        self.addCleanup(remote.close)
        self.assertEqual(http.get("/").status_code, 403)
        self.assertEqual(remote.get("/").status_code, 403)
