"""WAIS Platform — Token Issuer application."""

from __future__ import annotations

import os

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from wais_platform import state
from wais_platform.auth import setup_oauth
from wais_platform.config import settings
from wais_platform.keys import generate_or_load_keypair, get_jwks_document
from wais_platform.logging_config import setup_logging
from wais_platform.routes import auth_routes, health, keys, pages, tokens, vault

app = FastAPI(title="WAIS PoD Platform")

app.mount(
    "/static",
    StaticFiles(directory=os.path.join(os.path.dirname(__file__), "static")),
    name="static",
)
app.add_middleware(SessionMiddleware, secret_key=settings.secret_key)

# Register routers
app.include_router(health.router)
app.include_router(auth_routes.router)
app.include_router(pages.router)
app.include_router(tokens.router)
app.include_router(vault.router)
app.include_router(keys.router)


@app.on_event("startup")
async def startup():
    from pod.issuer import PoDIssuer

    setup_logging()
    private_pem, public_pem, kid = generate_or_load_keypair(settings.keys_dir)
    state.issuer = PoDIssuer(
        platform_url=settings.platform_url,
        private_key_pem=private_pem,
        key_id=kid,
    )
    state.jwks = get_jwks_document(public_pem, kid)
    setup_oauth()
