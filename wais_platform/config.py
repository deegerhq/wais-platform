"""Centralized configuration for the WAIS Platform.

All settings are loaded from environment variables. In production
(PLATFORM_URL starts with https://), SECRET_KEY and Google OAuth
credentials are required — the app will crash on startup if missing.
"""

from __future__ import annotations

import os
import warnings
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Settings:
    """Platform settings, validated on init."""

    # Core
    platform_url: str = ""
    secret_key: str = ""

    # Google OAuth
    google_client_id: str = ""
    google_client_secret: str = ""

    # Storage
    data_dir: str = ""
    keys_dir: str = ""

    @property
    def is_production(self) -> bool:
        return self.platform_url.startswith("https://")

    @property
    def db_path(self) -> str:
        return os.path.join(self.data_dir, "platform.db")

    def __post_init__(self):
        self.platform_url = os.environ.get("PLATFORM_URL", "http://localhost:8000")

        base_dir = os.path.dirname(os.path.abspath(__file__))
        self.data_dir = os.environ.get("DATA_DIR", os.path.join(base_dir, "data"))
        self.keys_dir = os.environ.get("KEYS_DIR", os.path.join(self.data_dir, "keys"))

        self.secret_key = os.environ.get("SECRET_KEY", "")
        self.google_client_id = os.environ.get("GOOGLE_CLIENT_ID", "")
        self.google_client_secret = os.environ.get("GOOGLE_CLIENT_SECRET", "")

        self._validate()

    def _validate(self):
        if self.is_production:
            errors = []
            if not self.secret_key:
                errors.append(
                    "SECRET_KEY is required. "
                    "Generate with: python -c \"import secrets; print(secrets.token_urlsafe(32))\""
                )
            if not self.google_client_id:
                errors.append("GOOGLE_CLIENT_ID is required for OAuth login.")
            if not self.google_client_secret:
                errors.append("GOOGLE_CLIENT_SECRET is required for OAuth login.")
            if errors:
                raise RuntimeError(
                    "Missing required config for production:\n  - " + "\n  - ".join(errors)
                )
        else:
            if not self.secret_key:
                warnings.warn(
                    "SECRET_KEY not set — using insecure default. DO NOT use in production.",
                    stacklevel=3,
                )
                self.secret_key = "dev-secret-DO-NOT-USE-IN-PRODUCTION"

        # Ensure directories exist
        Path(self.data_dir).mkdir(parents=True, exist_ok=True)
        Path(self.keys_dir).mkdir(parents=True, exist_ok=True)


settings = Settings()
