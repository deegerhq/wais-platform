"""Google OAuth + API key authentication + CSRF protection."""

from __future__ import annotations

import secrets
from typing import Optional

from authlib.integrations.starlette_client import OAuth
from fastapi import Request, HTTPException

from wais_platform import models
from wais_platform.config import settings

oauth = OAuth()


# ── CSRF protection ──────────────────────────────────────────

def get_csrf_token(request: Request) -> str:
    """Get or create a CSRF token for the current session."""
    token = request.session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["_csrf"] = token
    return token


def validate_csrf(request: Request, token: Optional[str]) -> None:
    """Validate CSRF token. Raises HTTPException(403) on failure."""
    expected = request.session.get("_csrf")
    if not expected or not token or not secrets.compare_digest(expected, token):
        raise HTTPException(status_code=403, detail="CSRF token invalid")


def setup_oauth():
    """Register Google OAuth provider."""
    oauth.register(
        name="google",
        client_id=settings.google_client_id,
        client_secret=settings.google_client_secret,
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )


def get_current_user(request: Request) -> Optional[dict]:
    """Get the current user from session or API key, or None.

    Checks in order:
      1. Session cookie (browser login)
      2. Authorization: Bearer <api_key>
      3. X-API-Key: <api_key>
    """
    # 1. Check session cookie
    email = request.session.get("user_email")
    if email:
        user = models.get_user(email)
        if user:
            user["_auth_method"] = "session"
            return user

    # 2. Check API key in Authorization header
    auth_header = request.headers.get("authorization", "")
    if auth_header.startswith("Bearer "):
        api_key = auth_header[7:]
        user = models.get_user_by_api_key(api_key)
        if user:
            user["_auth_method"] = "api_key"
            return user

    # 3. Check X-API-Key header
    x_api_key = request.headers.get("x-api-key", "")
    if x_api_key:
        user = models.get_user_by_api_key(x_api_key)
        if user:
            user["_auth_method"] = "api_key"
            return user

    return None


def require_user(request: Request) -> dict:
    """Get current user or raise 401. Use in API routes."""
    user = get_current_user(request)
    if not user:
        raise HTTPException(
            status_code=401,
            detail="Not authenticated. Use Authorization: Bearer <api_key> or X-API-Key header.",
        )
    return user


async def parse_json_body(request: Request) -> dict:
    """Parse JSON body or raise 400. Use in API routes."""
    try:
        return await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")
