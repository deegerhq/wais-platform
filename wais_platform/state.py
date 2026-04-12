"""Shared application state, populated at startup."""

from __future__ import annotations

from typing import Optional

from fastapi import HTTPException
from pod.issuer import PoDIssuer
from pod.sd_jwt import SDJWTIssuer

from wais_platform.config import settings

# Populated by app.startup()
issuer: Optional[PoDIssuer] = None
jwks: dict = {}


def require_issuer() -> PoDIssuer:
    if issuer is None:
        raise HTTPException(status_code=503, detail="Platform not initialized")
    return issuer


def sd_jwt_issuer() -> SDJWTIssuer:
    """Get an SD-JWT issuer using the platform's signing key."""
    iss = require_issuer()
    return SDJWTIssuer(iss._private_key, settings.platform_url)
