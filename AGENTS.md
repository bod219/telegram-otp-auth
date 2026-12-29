# Single-agent engineering rules

This is an original, minimal local learning project. Do not copy code from other private repositories without permission. Follow an evidence-guided workflow: requirements → inspect → plan → implement → test → report. Cite paths, test outputs, and limitations; do not claim a test passed unless executed.

- Keep Telegram tokens, OTP secrets, real codes and SQLite files out of Git and logs.
- Only generate codes for this app. Never ask for Telegram account login codes, phone numbers, passwords, or other credentials.
- Bind challenges to a browser session and opt-in private bot chat using a single-use deep link.
- Preserve server-side access control, expiration, attempt limits and per-chat delivery rate limits.
- Local loopback only for V1; no public deployment, tunneling, or unsanctioned external services.
- Prefer small changes and tests. Do not force-push or touch unrelated repositories.
