"""Data vault — API + HTML routes."""

import logging
import os
import uuid

from fastapi import APIRouter, Request, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from pod.token import DelegationPayload
from pod.sd_jwt import SDJWTHolder

from wais_platform import models, state
from wais_platform.auth import get_current_user, get_csrf_token, validate_csrf, require_user, parse_json_body
from wais_platform.ratelimit import vault_limiter

logger = logging.getLogger("wais.platform.vault")

router = APIRouter()
templates = Jinja2Templates(
    directory=os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
)


# ── API ──────────────────────────────────────────────────────

@router.post("/api/vault/data")
async def store_data(request: Request):
    """Store personal data and generate SD-JWT credential."""
    vault_limiter.check(request)
    user = require_user(request)
    body = await parse_json_body(request)

    models.store_vault_data(user["email"], body)

    all_data = models.get_vault_data(user["email"])
    user_hash = DelegationPayload.hash_user_id(user["email"])

    sd_issuer = state.sd_jwt_issuer()
    sd_jwt, disclosure_map = sd_issuer.create_credential(
        user_data=all_data,
        subject=user_hash,
    )

    credential_id = f"cred_{uuid.uuid4().hex[:12]}"
    models.store_vault_credential(user["email"], credential_id, sd_jwt, disclosure_map)

    logger.info("vault_data_stored user=%s claims=%s", user["email"], list(all_data.keys()))
    return {
        "credential_id": credential_id,
        "available_claims": list(all_data.keys()),
    }


@router.get("/api/vault/data")
async def get_data(request: Request):
    """List available claims (names only, not values)."""
    user = require_user(request)
    claims = models.get_vault_claims(user["email"])
    cred = models.get_vault_credential(user["email"])
    return {
        "claims": claims,
        "credential_id": cred["credential_id"] if cred else None,
    }


@router.post("/api/vault/present")
async def create_presentation(request: Request):
    """Create an SD-JWT presentation with only selected claims."""
    vault_limiter.check(request)
    user = require_user(request)
    body = await parse_json_body(request)

    disclose = body.get("disclose", [])
    if not disclose:
        raise HTTPException(status_code=400, detail="Must specify claims to disclose")

    cred = models.get_vault_credential(user["email"])
    if not cred:
        raise HTTPException(status_code=404, detail="No credential found. Store data first.")

    available = models.get_vault_claims(user["email"])
    missing = [c for c in disclose if c not in available]
    if missing:
        raise HTTPException(status_code=400, detail=f"Claims not available: {missing}")

    presentation = SDJWTHolder.create_presentation(
        sd_jwt_full=cred["sd_jwt"],
        disclosed_claims=disclose,
        disclosure_map=cred["disclosure_map"],
    )
    logger.info("vault_presentation user=%s disclosed=%s", user["email"], disclose)
    return {"presentation": presentation, "disclosed_claims": disclose}


@router.delete("/api/vault/data")
async def delete_data(request: Request):
    """Delete all personal data from the vault."""
    user = require_user(request)
    deleted = models.delete_vault_data(user["email"])
    if deleted:
        return {"status": "deleted"}
    return {"status": "no_data"}


# ── HTML ─────────────────────────────────────────────────────

@router.get("/vault", response_class=HTMLResponse)
async def vault_page(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=302)

    claims = models.get_vault_claims(user["email"])
    vault = models.get_vault_data(user["email"]) or {}
    cred = models.get_vault_credential(user["email"])
    message = request.query_params.get("message")

    return templates.TemplateResponse("vault.html", {
        "request": request,
        "user": user,
        "claims": claims,
        "vault_data": vault,
        "credential_id": cred["credential_id"] if cred else None,
        "message": message,
        "csrf_token": get_csrf_token(request),
    })


@router.post("/vault/save")
async def vault_save(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=302)

    form = await request.form()
    validate_csrf(request, form.get("_csrf"))
    data = {}
    for field in ("name", "email", "phone", "nationality", "document_type",
                  "document_number", "street", "city", "country"):
        val = form.get(field, "").strip()
        if val:
            data[field] = val

    if not data:
        return RedirectResponse(url="/vault?message=No+data+provided", status_code=302)

    models.store_vault_data(user["email"], data)

    all_data = models.get_vault_data(user["email"])
    user_hash = DelegationPayload.hash_user_id(user["email"])
    sd_issuer = state.sd_jwt_issuer()
    sd_jwt, disclosure_map = sd_issuer.create_credential(
        user_data=all_data,
        subject=user_hash,
    )
    credential_id = f"cred_{uuid.uuid4().hex[:12]}"
    models.store_vault_credential(user["email"], credential_id, sd_jwt, disclosure_map)

    return RedirectResponse(url="/vault?message=Data+saved+and+credential+generated", status_code=302)


@router.post("/vault/delete")
async def vault_delete(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=302)

    form = await request.form()
    validate_csrf(request, form.get("_csrf"))
    models.delete_vault_data(user["email"])
    return RedirectResponse(url="/vault?message=All+data+deleted", status_code=302)
