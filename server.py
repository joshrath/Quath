import asyncio
from html import escape
import secrets
import time
from typing import Optional, TypedDict

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
import uvicorn

from audit_logger import AuthAuditLogger
from auth_failure_policy import AuthFailurePolicy
from security_config import SecurityConfig
from vault import vault

app = FastAPI(title="MegaVault")
SESSION_COOKIE = "megavault_auth"
SECURITY_CONFIG = SecurityConfig.from_env()
SESSION_TTL_SECONDS = SECURITY_CONFIG.session_ttl_seconds
AUTO_LOCK_SECONDS = SECURITY_CONFIG.auto_lock_seconds


class SessionState(TypedDict):
    issued_at: float
    expires_at: float
    last_activity_at: float


_sessions: dict[str, SessionState] = {}
audit_logger = AuthAuditLogger(SECURITY_CONFIG.audit_log_path)
auth_failure_policy = AuthFailurePolicy.from_config(
    SECURITY_CONFIG, audit_logger=audit_logger
)


def _is_session_active(session: SessionState, now: float) -> bool:
    if session["expires_at"] <= now:
        return False
    if (now - session["last_activity_at"]) > AUTO_LOCK_SECONDS:
        return False
    return True


def _prune_sessions(now: Optional[float] = None) -> None:
    current_time = time.time() if now is None else now
    for token, session in list(_sessions.items()):
        if not _is_session_active(session, current_time):
            _sessions.pop(token, None)


def _is_authenticated(request: Request, *, refresh_activity: bool = False) -> bool:
    now = time.time()
    _prune_sessions(now)
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return False
    session = _sessions.get(token)
    if not session:
        return False
    if not _is_session_active(session, now):
        _sessions.pop(token, None)
        return False
    if refresh_activity:
        session["last_activity_at"] = now
    return True


def _issue_session(response: RedirectResponse) -> None:
    now = time.time()
    _prune_sessions(now)
    token = secrets.token_urlsafe(32)
    _sessions[token] = {
        "issued_at": now,
        "expires_at": now + SESSION_TTL_SECONDS,
        "last_activity_at": now,
    }
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="strict",
    )


def _clear_session(request: Request, response: RedirectResponse) -> None:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        _sessions.pop(token, None)
    response.delete_cookie(SESSION_COOKIE)


def _unlock_page(message: str = "") -> str:
    notice = f"<p class='notice'>{escape(message)}</p>" if message else ""
    return f"""
    <html>
    <head><title>MegaVault Unlock</title>
    <style>
        body {{ font-family: system-ui; padding: 40px; background: #0a0a0a; color: #0f0; }}
        button {{ padding: 12px 24px; background: #0f0; color: black; border: none; font-weight: bold; }}
        .notice {{ color: #ff6464; }}
    </style>
    </head>
    <body>
        <h1>MegaVault Locked</h1>
        <p>Fresh biometric authentication is required. Sessions expire after {SESSION_TTL_SECONDS} seconds.</p>
        {notice}
        <form action="/unlock" method="post">
            <button type="submit">Run Face + Voice Unlock</button>
        </form>
    </body>
    </html>
    """

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    if not _is_authenticated(request, refresh_activity=True):
        response = HTMLResponse(_unlock_page(), status_code=401)
        response.delete_cookie(SESSION_COOKIE)
        return response

    secret_names = vault.list()
    page = f"""
    <html>
    <head><title>MegaVault</title>
    <style>
        body {{ font-family: system-ui; padding: 40px; background: #0a0a0a; color: #0f0; }}
        h1 {{ color: #0f0; }}
        input {{ padding: 12px; width: 400px; background: #222; color: #0f0; border: 1px solid #0f0; margin: 5px; }}
        button {{ padding: 12px 24px; background: #0f0; color: black; border: none; font-weight: bold; }}
        ul {{ font-size: 1.1em; }}
    </style>
    </head>
    <body>
        <h1>🔐 MegaVault</h1>
        <p><strong>Biometric Protected Credential Guardian</strong></p>
        <p>Unlocked for up to {SESSION_TTL_SECONDS} seconds.</p>
        
        <h2>Your Secrets ({len(secret_names)})</h2>
        <ul>
    """
    for item in secret_names:
        page += f"<li>🔑 <b>{escape(item)}</b></li>"
    page += """
        </ul>
        
        <h2>Add New Secret</h2>
        <form action="/add" method="post">
            <input name="name" placeholder="Name (e.g. AWS Production)" required><br>
            <input name="value" placeholder="Secret Value" required><br><br>
            <button type="submit">Save Secret</button>
        </form>
        <form action="/lock" method="post">
            <button type="submit">Lock Now</button>
        </form>
    </body>
    </html>
    """
    return page

@app.get("/unlock", response_class=HTMLResponse)
async def unlock_page():
    return _unlock_page()

@app.post("/unlock")
async def unlock():
    precheck = auth_failure_policy.precheck()
    if precheck.locked:
        return HTMLResponse(
            _unlock_page("Vault is locked after repeated failures. Admin action required."),
            status_code=423,
        )
    if precheck.retry_after_seconds > 0:
        return HTMLResponse(
            _unlock_page(
                f"Too many failed attempts. Wait {precheck.retry_after_seconds} seconds before retrying."
            ),
            status_code=429,
        )

    from auth import authenticate

    ok = await asyncio.to_thread(authenticate)
    if not ok:
        status = auth_failure_policy.record_failure()
        if status.lockout_triggered:
            auth_failure_policy.execute_lockout_wipe_hook()
            return HTMLResponse(
                _unlock_page(
                    "Authentication failed. Vault is now locked after repeated failures."
                ),
                status_code=423,
            )
        return HTMLResponse(
            _unlock_page(
                f"Authentication failed. Backoff is now {status.retry_after_seconds} seconds."
            ),
            status_code=401,
        )

    auth_failure_policy.reset()
    audit_logger.log_event("unlock_attempt", "success")
    response = RedirectResponse("/", status_code=303)
    _issue_session(response)
    return response

@app.post("/add")
async def add(request: Request):
    if not _is_authenticated(request, refresh_activity=True):
        response = HTMLResponse(_unlock_page(), status_code=401)
        response.delete_cookie(SESSION_COOKIE)
        return response

    form = await request.form()
    name = form.get("name", "").strip()
    value = form.get("value", "").strip()
    if name and value:
        vault.add(name, value)
        return RedirectResponse("/", status_code=303)
    return HTMLResponse(_unlock_page("Name and value are required."), status_code=400)

@app.post("/lock")
async def lock(request: Request):
    response = RedirectResponse("/unlock", status_code=303)
    _clear_session(request, response)
    return response

if __name__ == "__main__":
    print("🚀 MegaVault Server running → http://127.0.0.1:8000")
    print("Open this link in Safari or Chrome")
    uvicorn.run(app, host="127.0.0.1", port=8000)
