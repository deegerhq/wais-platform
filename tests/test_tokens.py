"""Tests for token storage, revocation, and introspection."""

import time

from wais_platform import models


class TestTokenStorage:
    def test_store_and_list(self):
        models.upsert_user("tok@test.com", "Token User")
        models.store_token(
            jti="jti-1", email="tok@test.com", token_string="t.o.k",
            audience="https://site.test", scopes=["api.access"],
            constraints={}, iat=int(time.time()), exp=int(time.time()) + 3600,
        )
        tokens = models.get_user_tokens("tok@test.com")
        assert len(tokens) == 1
        assert tokens[0]["jti"] == "jti-1"
        assert tokens[0]["scopes"] == ["api.access"]
        assert tokens[0]["revoked"] is False

    def test_revoke(self):
        models.upsert_user("tok@test.com", "Token User")
        models.store_token(
            jti="jti-rev", email="tok@test.com", token_string="t.o.k",
            audience="https://site.test", scopes=[], constraints={},
            iat=int(time.time()), exp=int(time.time()) + 3600,
        )
        assert models.revoke_token("jti-rev", "tok@test.com") is True
        tokens = models.get_user_tokens("tok@test.com")
        assert tokens[0]["revoked"] is True

    def test_revoke_wrong_user(self):
        models.upsert_user("tok@test.com", "Token User")
        models.store_token(
            jti="jti-own", email="tok@test.com", token_string="t.o.k",
            audience="https://site.test", scopes=[], constraints={},
            iat=int(time.time()), exp=int(time.time()) + 3600,
        )
        assert models.revoke_token("jti-own", "other@test.com") is False


class TestTokenRevocationCheck:
    def test_active_token(self):
        models.upsert_user("tok@test.com", "Token User")
        models.store_token(
            jti="jti-active", email="tok@test.com", token_string="t.o.k",
            audience="https://site.test", scopes=["api.access"], constraints={},
            iat=int(time.time()), exp=int(time.time()) + 3600,
        )
        assert models.is_token_revoked("jti-active") is False

    def test_revoked_token(self):
        models.upsert_user("tok@test.com", "Token User")
        models.store_token(
            jti="jti-dead", email="tok@test.com", token_string="t.o.k",
            audience="https://site.test", scopes=[], constraints={},
            iat=int(time.time()), exp=int(time.time()) + 3600,
        )
        models.revoke_token("jti-dead", "tok@test.com")
        assert models.is_token_revoked("jti-dead") is True

    def test_unknown_token(self):
        assert models.is_token_revoked("jti-unknown") is True


class TestTokenStatus:
    def test_active_status(self):
        models.upsert_user("tok@test.com", "Token User")
        models.store_token(
            jti="jti-status", email="tok@test.com", token_string="t.o.k",
            audience="https://site.test", scopes=["api.access"], constraints={},
            iat=int(time.time()), exp=int(time.time()) + 3600,
        )
        status = models.get_token_status("jti-status")
        assert status is not None
        assert status["active"] is True
        assert status["revoked"] is False
        assert status["audience"] == "https://site.test"

    def test_revoked_status(self):
        models.upsert_user("tok@test.com", "Token User")
        models.store_token(
            jti="jti-rev-s", email="tok@test.com", token_string="t.o.k",
            audience="https://site.test", scopes=[], constraints={},
            iat=int(time.time()), exp=int(time.time()) + 3600,
        )
        models.revoke_token("jti-rev-s", "tok@test.com")
        status = models.get_token_status("jti-rev-s")
        assert status["active"] is False
        assert status["revoked"] is True

    def test_expired_status(self):
        models.upsert_user("tok@test.com", "Token User")
        models.store_token(
            jti="jti-exp", email="tok@test.com", token_string="t.o.k",
            audience="https://site.test", scopes=[], constraints={},
            iat=int(time.time()) - 7200, exp=int(time.time()) - 3600,
        )
        status = models.get_token_status("jti-exp")
        assert status["active"] is False
        assert status["revoked"] is False  # Not revoked, just expired

    def test_unknown_status(self):
        assert models.get_token_status("jti-nope") is None
