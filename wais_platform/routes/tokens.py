"""Token creation, listing, and revocation — API + HTML."""

import base64
import json
import logging
import os
import uuid

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from pod.token import DelegationPayload
from pod.scopes import Scopes

from wais_platform import models, state
from wais_platform.auth import get_current_user, get_csrf_token, validate_csrf, require_user, parse_json_body
from wais_platform.ratelimit import token_limiter

logger = logging.getLogger("wais.platform.tokens")

router = APIRouter()
templates = Jinja2Templates(
    directory=os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
)


def _decode_token_payload(token_string: str) -> dict:
    """Extract payload from a JWT token string."""
    payload_b64 = token_string.split(".")[1]
    padding = 4 - len(payload_b64) % 4
    if padding != 4:
        payload_b64 += "=" * padding
    return json.loads(base64.urlsafe_b64decode(payload_b64))


# ── API ──────────────────────────────────────────────────────

@router.post("/api/tokens")
async def api_create_token(request: Request):
    token_limiter.check(request)
    user = require_user(request)
    body = await parse_json_body(request)

    audience = body.get("audience", "")
    scopes = body.get("scopes", [])
    constraints = body.get("constraints", {})
    ttl = body.get("ttl_seconds", 3600)
    dpop_jwk = body.get("dpop_jwk")

    user_hash = DelegationPayload.hash_user_id(user["email"])
    issuer = state.require_issuer()
    token_string = issuer.create_token(
        agent_session=f"api-{uuid.uuid4().hex[:8]}",
        audience=audience,
        user_hash=user_hash,
        scopes=scopes,
        constraints=constraints,
        ttl_seconds=ttl,
        agent_public_key_jwk=dpop_jwk,
    )

    payload = _decode_token_payload(token_string)
    models.store_token(
        jti=payload["jti"],
        email=user["email"],
        token_string=token_string,
        audience=audience,
        scopes=scopes,
        constraints=constraints,
        iat=payload["iat"],
        exp=payload["exp"],
    )
    logger.info(
        "token_created user=%s audience=%s scopes=%s jti=%s dpop=%s ttl=%d",
        user["email"], audience, scopes, payload["jti"],
        "bound" if dpop_jwk else "none", ttl,
    )
    return {"token": token_string, "jti": payload["jti"]}


@router.get("/api/tokens")
async def api_list_tokens(request: Request):
    user = require_user(request)
    return {"tokens": models.get_user_tokens(user["email"])}


@router.get("/api/tokens/{jti}/status")
async def api_token_status(jti: str, request: Request):
    """Token introspection — public endpoint for sites to check revocation.

    Rate-limited to prevent enumeration. jti is opaque and unguessable.
    """
    token_limiter.check(request)
    status = models.get_token_status(jti)
    if status is None:
        return {"active": False, "reason": "unknown_token"}
    return {
        "active": status["active"],
        "revoked": status["revoked"],
        "audience": status["audience"],
        "scopes": status["scopes"],
        "exp": status["exp"],
    }


@router.delete("/api/tokens/{jti}")
async def api_revoke_token(jti: str, request: Request):
    user = require_user(request)
    if models.revoke_token(jti, user["email"]):
        logger.info("token_revoked user=%s jti=%s", user["email"], jti)
        return {"status": "revoked"}
    raise HTTPException(status_code=404, detail="Token not found")


# ── HTML ─────────────────────────────────────────────────────

@router.get("/tokens/create", response_class=HTMLResponse)
async def create_token_form(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=302)

    scopes_by_vertical = {
        "Universal": [
            Scopes.ACCOUNT_CREATE, Scopes.ACCOUNT_READ,
            Scopes.ACCOUNT_MODIFY, Scopes.ACCOUNT_DELETE,
            Scopes.SUBSCRIPTION_CREATE, Scopes.SUBSCRIPTION_READ,
            Scopes.SUBSCRIPTION_MODIFY, Scopes.SUBSCRIPTION_CANCEL,
        ],
        "E-Commerce": [
            Scopes.CATALOG_BROWSE, Scopes.CATALOG_COMPARE, Scopes.CART_MODIFY,
            Scopes.CHECKOUT_EXECUTE, Scopes.ORDER_TRACK,
            Scopes.RETURN_INITIATE, Scopes.RETURN_COMPLETE,
        ],
        "SaaS / API": [
            Scopes.SERVICE_BROWSE, Scopes.SERVICE_SUBSCRIBE,
            Scopes.SERVICE_MANAGE, Scopes.API_ACCESS,
            Scopes.API_KEYS_CREATE, Scopes.API_KEYS_REVOKE,
        ],
        "Travel": [
            Scopes.AVAILABILITY_SEARCH, Scopes.BOOKING_CREATE,
            Scopes.BOOKING_MODIFY, Scopes.BOOKING_CANCEL,
        ],
        "Financial": [
            Scopes.QUOTE_REQUEST, Scopes.PAYMENT_EXECUTE,
            Scopes.DISPUTE_FILE, Scopes.POLICY_MODIFY,
        ],
    }
    return templates.TemplateResponse("create_token.html", {
        "request": request,
        "user": user,
        "scopes_by_vertical": scopes_by_vertical,
        "csrf_token": get_csrf_token(request),
    })


@router.post("/tokens/create")
async def create_token_submit(
    request: Request,
    audience: str = Form(...),
    ttl: int = Form(3600),
    max_amount: float = Form(0),
    confirm_above: float = Form(0),
    currency: str = Form("EUR"),
):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=302)

    form_data = await request.form()
    validate_csrf(request, form_data.get("_csrf"))
    scopes = form_data.getlist("scopes")

    constraints = {}
    if max_amount > 0:
        constraints["max_transaction_amount"] = {"value": max_amount, "currency": currency}
    if confirm_above > 0:
        constraints["require_confirmation_above"] = {"value": confirm_above, "currency": currency}

    user_hash = DelegationPayload.hash_user_id(user["email"])
    issuer = state.require_issuer()
    token_string = issuer.create_token(
        agent_session=f"web-{uuid.uuid4().hex[:8]}",
        audience=audience,
        user_hash=user_hash,
        scopes=scopes,
        constraints=constraints,
        ttl_seconds=ttl,
    )

    payload = _decode_token_payload(token_string)
    models.store_token(
        jti=payload["jti"],
        email=user["email"],
        token_string=token_string,
        audience=audience,
        scopes=scopes,
        constraints=constraints,
        iat=payload["iat"],
        exp=payload["exp"],
    )
    return RedirectResponse(url=f"/dashboard?highlight={payload['jti']}", status_code=302)


@router.post("/tokens/{jti}/revoke")
async def revoke_token_html(jti: str, request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=302)
    form = await request.form()
    validate_csrf(request, form.get("_csrf"))
    models.revoke_token(jti, user["email"])
    return RedirectResponse(url="/dashboard", status_code=302)
