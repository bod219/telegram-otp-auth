"""Local-only FastAPI application for DYDDY."""
import asyncio
import logging
import ipaddress
import os
import re
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .auth import AUTH_TTL, AuthError, AuthStore
from .bot import TelegramBot, TelegramError

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")
COOKIE = "dyddy_session"
# httpx INFO messages include the full Telegram endpoint and therefore the token.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


@asynccontextmanager
async def lifespan(app):
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    secret = os.environ.get("OTP_SECRET", "").strip()
    if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
        raise RuntimeError("Set TELEGRAM_BOT_TOKEN in your local .env file.")
    if len(secret) < 32:
        raise RuntimeError("Set OTP_SECRET to a random secret of at least 32 characters.")
    store = AuthStore(os.environ.get("DATABASE_PATH") or ROOT / "data/auth.sqlite3", secret)
    bot = TelegramBot(token, store)
    try:
        try:
            await bot.initialize()
        except TelegramError:
            raise RuntimeError("Bot initialization failed. Check token, network, and webhook.") from None
        app.state.store = store
        app.state.bot = bot
        task = asyncio.create_task(bot.poll())
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
    finally:
        await bot.close()


app = FastAPI(title="DYDDY", docs_url=None, redoc_url=None, openapi_url=None,
              lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
app.mount("/static", StaticFiles(directory=ROOT / "frontend/static"), name="static")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    try:
        local = ipaddress.ip_address(request.client.host).is_loopback
    except (ValueError, AttributeError):
        local = False
    if request.url.scheme != "https" or not local:
        response = JSONResponse({"error": "HTTPS and a loopback connection are required."}, status_code=403)
    elif request.method == "POST" and request.headers.get("X-DYDDY-Request") != "1":
        response = JSONResponse({"error": "Invalid request."}, status_code=403)
    else:
        response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    return response


@app.exception_handler(AuthError)
async def auth_error(request, exc):
    return JSONResponse({"error": str(exc)}, status_code=exc.status)


def cookie(request):
    return request.cookies.get(COOKIE)


def set_cookie(response, token):
    response.set_cookie(COOKIE, token, max_age=AUTH_TTL, httponly=True,
                        secure=True, samesite="strict", path="/")


@app.get("/")
async def home(request: Request):
    status = app.state.store.status(cookie(request))
    if status and status["verified"]:
        return RedirectResponse("/private", 303)
    return FileResponse(ROOT / "frontend/index.html")


@app.post("/api/session")
async def session(request: Request):
    actor = request.client.host if request.client else "local"
    token, link = app.state.store.open_session(cookie(request), actor)
    status = app.state.store.status(token)
    response = JSONResponse({
        **status,
        "bot_url": f"https://t.me/{app.state.bot.username}?start={link}" if link else None
    })
    set_cookie(response, token)
    return response


@app.get("/api/status")
async def status(request: Request):
    result = app.state.store.status(cookie(request))
    if result is None:
        return JSONResponse({"error": "Session expired. Reload the page."}, status_code=401)
    return result


@app.post("/api/code")
async def send_code(request: Request):
    token = cookie(request)
    chat, code, mac = app.state.store.issue(token)
    try:
        await app.state.bot.send_code(chat, code)
    except TelegramError:
        app.state.store.invalidate(token, mac)
        raise AuthError("Code delivery failed. Wait 30 seconds and try again.", 502) from None
    return {"sent": True}


class Verification(BaseModel):
    code: str


@app.post("/api/verify")
async def verify(request: Request, body: Verification):
    token = cookie(request)
    if not app.state.store.verify(token, body.code):
        raise AuthError("Incorrect, expired, or exhausted code. Check your code or start again.")
    # Extend the existing server-issued browser session cookie.
    response = JSONResponse({"verified": True})
    set_cookie(response, token)
    return response


@app.post("/api/reset")
async def reset(request: Request):
    app.state.store.revoke(cookie(request))
    response = JSONResponse({"reset": True})
    response.delete_cookie(COOKIE, path="/", samesite="strict", httponly=True, secure=True)
    return response


@app.get("/private")
async def private(request: Request):
    if not app.state.store.consume_access(cookie(request)):
        return RedirectResponse("/", 303)
    response = HTMLResponse("""<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>DYDDY</title><link rel="stylesheet" href="/static/style.css">
    <script defer src="/static/private.js"></script></head>
    <body class="private"><main>DYDDY</main></body></html>""")
    response.delete_cookie(COOKIE, path="/", samesite="strict", httponly=True, secure=True)
    return response
