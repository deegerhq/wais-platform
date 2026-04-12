"""HTML page routes (index, dashboard)."""

import os
import time

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from wais_platform import models
from wais_platform.auth import get_current_user, get_csrf_token

router = APIRouter()
templates = Jinja2Templates(
    directory=os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
)


@router.get("/", response_class=HTMLResponse)
async def index(request: Request):
    user = get_current_user(request)
    if user:
        return RedirectResponse(url="/dashboard", status_code=302)
    return templates.TemplateResponse("login.html", {"request": request})


TOKENS_PER_PAGE = 10


@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/", status_code=302)

    all_tokens = models.get_user_tokens(user["email"])
    total_tokens = len(all_tokens)

    # Pagination
    try:
        page = max(1, int(request.query_params.get("page", "1")))
    except ValueError:
        page = 1
    total_pages = max(1, (total_tokens + TOKENS_PER_PAGE - 1) // TOKENS_PER_PAGE)
    page = min(page, total_pages)
    start = (page - 1) * TOKENS_PER_PAGE
    tokens = all_tokens[start : start + TOKENS_PER_PAGE]

    highlight_jti = request.query_params.get("highlight")
    new_key = request.session.pop("_new_key", None)
    api_keys = models.get_api_keys_for_user(user["email"])
    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "user": user,
        "tokens": tokens,
        "total_tokens": total_tokens,
        "page": page,
        "total_pages": total_pages,
        "highlight_jti": highlight_jti,
        "now": int(time.time()),
        "api_keys": api_keys,
        "new_key": new_key,
        "csrf_token": get_csrf_token(request),
    })
