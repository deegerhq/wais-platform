"""Health check and JWKS endpoints."""

import time

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from wais_platform import models, state
from wais_platform.config import settings

router = APIRouter()


@router.get("/healthz")
async def healthz():
    import pod

    checks = {
        "status": "ok",
        "wais_pod_version": pod.__version__,
        "platform_url": settings.platform_url,
    }

    # DB check
    try:
        conn = models._get_db()
        conn.execute("SELECT 1").fetchone()
        conn.close()
        checks["db"] = "ok"
    except Exception as e:
        checks["db"] = f"error: {e}"
        checks["status"] = "degraded"

    # Issuer check
    if state.issuer is not None:
        checks["issuer"] = "ok"
    else:
        checks["issuer"] = "not initialized"
        checks["status"] = "degraded"

    # JWKS check
    if state.jwks and state.jwks.get("keys"):
        checks["jwks_keys"] = len(state.jwks["keys"])
    else:
        checks["jwks_keys"] = 0
        checks["status"] = "degraded"

    checks["timestamp"] = int(time.time())

    return checks


@router.get("/.well-known/jwks.json")
async def jwks():
    return JSONResponse(state.jwks)
