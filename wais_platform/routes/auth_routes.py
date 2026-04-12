"""Google OAuth login/logout routes."""

import logging

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from wais_platform import models
from wais_platform.auth import oauth
from wais_platform.config import settings

router = APIRouter(prefix="/auth")
logger = logging.getLogger("wais.platform.auth")


@router.get("/login")
async def login(request: Request):
    redirect_uri = f"{settings.platform_url}/auth/callback"
    return await oauth.google.authorize_redirect(request, redirect_uri)


@router.get("/callback")
async def callback(request: Request):
    token = await oauth.google.authorize_access_token(request)
    userinfo = token.get("userinfo", {})
    email = userinfo.get("email", "")
    name = userinfo.get("name", email)
    picture = userinfo.get("picture", "")
    sub = userinfo.get("sub", "")

    models.upsert_user(email=email, name=name, picture=picture, google_sub=sub)
    request.session["user_email"] = email
    logger.info("user_login email=%s", email)
    return RedirectResponse(url="/dashboard", status_code=302)


@router.get("/logout")
async def logout(request: Request):
    email = request.session.get("user_email", "?")
    request.session.clear()
    logger.info("user_logout email=%s", email)
    return RedirectResponse(url="/", status_code=302)
