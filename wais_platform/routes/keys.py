"""API key management — API + HTML routes."""

from fastapi import APIRouter, Request, HTTPException
from fastapi.responses import RedirectResponse

from wais_platform import models
from wais_platform.auth import get_current_user, validate_csrf, require_user, parse_json_body

router = APIRouter()


# ── API ──────────────────────────────────────────────────────

@router.post("/api/keys")
async def create_key(request: Request):
    """Create a new API key for the current user."""
    user = require_user(request)
    body = await parse_json_body(request)
    name = body.get("name", "default")
    key = models.create_api_key(user["email"], name)
    return {"api_key": key, "name": name}


@router.get("/api/keys")
async def list_keys(request: Request):
    """List API keys for the current user (masked)."""
    user = require_user(request)
    keys = models.get_api_keys_for_user(user["email"])
    return {"keys": [{"key": k["key_display"], "name": k["name"], "created_at": k["created_at"]} for k in keys]}


@router.delete("/api/keys/{key_hash}")
async def revoke_key(key_hash: str, request: Request):
    """Revoke an API key by its hash."""
    user = require_user(request)
    if models.revoke_api_key(user["email"], key_hash):
        return {"status": "revoked"}
    raise HTTPException(status_code=404, detail="API key not found")


# ── HTML ─────────────────────────────────────────────────────

@router.post("/settings/keys/create")
async def create_key_html(request: Request):
    """Generate a new API key from the dashboard."""
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=302)
    form = await request.form()
    validate_csrf(request, form.get("_csrf"))
    name = form.get("key_name", "default").strip() or "default"
    key = models.create_api_key(user["email"], name)
    request.session["_new_key"] = key
    return RedirectResponse(url="/dashboard", status_code=302)


@router.post("/settings/keys/{key_hash}/revoke")
async def revoke_key_html(key_hash: str, request: Request):
    """Revoke an API key by its hash from the dashboard."""
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=302)
    form = await request.form()
    validate_csrf(request, form.get("_csrf"))
    models.revoke_api_key(user["email"], key_hash)
    return RedirectResponse(url="/dashboard", status_code=302)
