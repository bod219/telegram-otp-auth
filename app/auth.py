"""Persistent, application-owned OTP challenges. No Telegram login credentials."""
import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

SESSION_TTL = 900
CODE_TTL = 300
AUTH_TTL = 3600
MAX_ATTEMPTS = 5
COOLDOWN = 30
MAX_SENDS_PER_HOUR = 5
MAX_SESSIONS_PER_HOUR = 30
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")


class AuthError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def digest(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


class AuthStore:
    def __init__(self, path, secret, clock=time.time):
        if len(secret) < 32:
            raise ValueError("OTP_SECRET must have at least 32 characters")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.secret = secret.encode()
        self.clock = clock
        with self.transaction() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS sessions (
                    sid TEXT PRIMARY KEY, link TEXT UNIQUE, expires REAL NOT NULL,
                    chat INTEGER, code_mac TEXT, code_expires REAL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    verified INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS events (
                    kind TEXT NOT NULL, actor TEXT NOT NULL, at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS events_actor ON events(kind, actor, at);
                CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires);
            """)

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _row(self, db, token):
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            return None
        return db.execute(
            "SELECT * FROM sessions WHERE sid=? AND expires>?",
            (digest(token), self.clock())
        ).fetchone()

    def _mac(self, sid, code):
        return hmac.new(self.secret, (sid + ":" + code).encode(), "sha256").hexdigest()

    def _prune(self, db, now):
        db.execute("DELETE FROM sessions WHERE expires<=?", (now,))
        db.execute("DELETE FROM events WHERE at<=?", (now - 3600,))

    def status(self, token):
        with self.transaction() as db:
            row = self._row(db, token)
            if not row:
                return None
            return {"linked": row["chat"] is not None, "verified": bool(row["verified"]),
                    "code_sent": bool(row["code_mac"] and row["code_expires"] > self.clock()),
                    "locked": row["attempts"] >= MAX_ATTEMPTS}

    def open_session(self, token, actor):
        """Resume an existing session, or make a fresh browser-bound challenge."""
        now = self.clock()
        with self.transaction() as db:
            self._prune(db, now)
            row = self._row(db, token)
            if row:
                if row["chat"] is None:
                    # A reload rotates the unclaimed link, not the browser cookie.
                    link = secrets.token_urlsafe(32)
                    db.execute("UPDATE sessions SET link=? WHERE sid=?", (digest(link), row["sid"]))
                    return token, link
                return token, None
            count = db.execute(
                "SELECT COUNT(*) FROM events WHERE kind='session' AND actor=? AND at>?",
                (actor, now - 3600)
            ).fetchone()[0]
            if count >= MAX_SESSIONS_PER_HOUR:
                raise AuthError("Too many new sessions. Try again later.", 429)
            token, link = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            db.execute("INSERT INTO sessions(sid,link,expires) VALUES (?,?,?)",
                       (digest(token), digest(link), now + SESSION_TTL))
            db.execute("INSERT INTO events VALUES ('session',?,?)", (actor, now))
            return token, link

    def link_chat(self, link, chat):
        """Consume the deep-link token exactly once, in a private bot conversation."""
        if not isinstance(link, str) or not TOKEN.fullmatch(link):
            return False
        if not isinstance(chat, int) or chat <= 0:
            return False
        with self.transaction() as db:
            result = db.execute(
                "UPDATE sessions SET chat=?, link=NULL WHERE link=? AND chat IS NULL "
                "AND verified=0 AND expires>?",
                (chat, digest(link), self.clock())
            )
            return result.rowcount == 1

    def issue(self, token):
        now = self.clock()
        with self.transaction() as db:
            self._prune(db, now)
            row = self._row(db, token)
            if not row or row["chat"] is None or row["verified"]:
                raise AuthError("Start this session's Telegram bot link first.")
            if row["attempts"] >= MAX_ATTEMPTS:
                raise AuthError("Too many incorrect attempts. Start a new session.", 429)
            actor = str(row["chat"])
            recent = db.execute(
                "SELECT COUNT(*), MAX(at) FROM events WHERE kind='send' AND actor=? AND at>?",
                (actor, now - 3600)
            ).fetchone()
            if recent[0] >= MAX_SENDS_PER_HOUR:
                raise AuthError("Too many codes sent. Try again later.", 429)
            if recent[1] is not None and now - recent[1] < COOLDOWN:
                raise AuthError("Wait 30 seconds before sending another code.", 429)
            code = f"{secrets.randbelow(1_000_000):06d}"
            mac = self._mac(row["sid"], code)
            db.execute("UPDATE sessions SET code_mac=?,code_expires=? WHERE sid=?",
                       (mac, min(now + CODE_TTL, row["expires"]), row["sid"]))
            db.execute("INSERT INTO events VALUES ('send',?,?)", (actor, now))
            return row["chat"], code, mac

    def invalidate(self, token, mac):
        with self.transaction() as db:
            row = self._row(db, token)
            if row:
                db.execute("UPDATE sessions SET code_mac=NULL,code_expires=NULL "
                           "WHERE sid=? AND code_mac=?", (row["sid"], mac))

    def verify(self, token, code):
        if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
            return False
        now = self.clock()
        with self.transaction() as db:
            row = self._row(db, token)
            if (not row or row["verified"] or not row["code_mac"]
                    or row["code_expires"] <= now or row["attempts"] >= MAX_ATTEMPTS):
                return False
            if not hmac.compare_digest(self._mac(row["sid"], code), row["code_mac"]):
                db.execute("UPDATE sessions SET attempts=attempts+1 WHERE sid=?", (row["sid"],))
                return False
            db.execute("UPDATE sessions SET verified=1, code_mac=NULL, code_expires=NULL, "
                       "link=NULL, expires=? WHERE sid=?", (now + AUTH_TTL, row["sid"]))
            return True

    def revoke(self, token):
        with self.transaction() as db:
            row = self._row(db, token)
            if row:
                db.execute("DELETE FROM sessions WHERE sid=?", (row["sid"],))

    def consume_access(self, token):
        """Consume a verified session and its grant in one write transaction."""
        with self.transaction() as db:
            row = self._row(db, token)
            if not row or not row["verified"]:
                return False
            db.execute("DELETE FROM sessions WHERE sid=?", (row["sid"],))
            return True
