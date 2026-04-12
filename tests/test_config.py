"""Tests for config validation."""

import os

import pytest


class TestConfigValidation:
    def test_production_requires_secret_key(self, monkeypatch):
        monkeypatch.setenv("PLATFORM_URL", "https://pod.deeger.io")
        monkeypatch.delenv("SECRET_KEY", raising=False)
        monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
        monkeypatch.delenv("GOOGLE_CLIENT_SECRET", raising=False)

        from wais_platform.config import Settings
        with pytest.raises(RuntimeError, match="SECRET_KEY"):
            Settings()

    def test_production_requires_google_creds(self, monkeypatch):
        monkeypatch.setenv("PLATFORM_URL", "https://pod.deeger.io")
        monkeypatch.setenv("SECRET_KEY", "test-secret")
        monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
        monkeypatch.delenv("GOOGLE_CLIENT_SECRET", raising=False)

        from wais_platform.config import Settings
        with pytest.raises(RuntimeError, match="GOOGLE_CLIENT_ID"):
            Settings()

    def test_dev_allows_no_secret(self, monkeypatch):
        monkeypatch.setenv("PLATFORM_URL", "http://localhost:8000")
        monkeypatch.delenv("SECRET_KEY", raising=False)

        from wais_platform.config import Settings
        with pytest.warns(UserWarning, match="insecure default"):
            s = Settings()
        assert s.secret_key == "dev-secret-DO-NOT-USE-IN-PRODUCTION"

    def test_is_production(self, monkeypatch):
        monkeypatch.setenv("PLATFORM_URL", "https://pod.deeger.io")
        monkeypatch.setenv("SECRET_KEY", "s")
        monkeypatch.setenv("GOOGLE_CLIENT_ID", "id")
        monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "secret")

        from wais_platform.config import Settings
        s = Settings()
        assert s.is_production is True

    def test_not_production(self, monkeypatch):
        monkeypatch.setenv("PLATFORM_URL", "http://localhost:8000")
        monkeypatch.delenv("SECRET_KEY", raising=False)

        from wais_platform.config import Settings
        with pytest.warns(UserWarning):
            s = Settings()
        assert s.is_production is False
