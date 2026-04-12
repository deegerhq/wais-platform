"""Tests for API key auth and payment context."""

from pod.issuer import PoDIssuer
from pod.token import DelegationPayload
from wais_platform import models


class TestAPIKeyAuth:
    def test_create_and_resolve_api_key(self):
        email = "apitest@example.com"
        models.upsert_user(email, "API Test User")
        key = models.create_api_key(email, "test-key")
        assert key.startswith("wais_")
        user = models.get_user_by_api_key(key)
        assert user is not None
        assert user["email"] == email

    def test_invalid_api_key(self):
        user = models.get_user_by_api_key("wais_nonexistent")
        assert user is None

    def test_empty_api_key(self):
        user = models.get_user_by_api_key("")
        assert user is None

    def test_list_api_keys(self):
        email = "apitest@example.com"
        models.upsert_user(email, "API Test User")
        models.create_api_key(email, "key-1")
        models.create_api_key(email, "key-2")
        keys = models.get_api_keys_for_user(email)
        assert len(keys) == 2
        names = {k["name"] for k in keys}
        assert names == {"key-1", "key-2"}

    def test_revoke_api_key(self):
        email = "apitest@example.com"
        models.upsert_user(email, "API Test User")
        raw_key = models.create_api_key(email, "to-revoke")
        key_hash = models._hash_key(raw_key)
        assert models.revoke_api_key(email, key_hash) is True
        assert models.get_user_by_api_key(raw_key) is None

    def test_revoke_wrong_user(self):
        email = "apitest@example.com"
        models.upsert_user(email, "API Test User")
        raw_key = models.create_api_key(email, "owned")
        key_hash = models._hash_key(raw_key)
        assert models.revoke_api_key("other@example.com", key_hash) is False
        assert models.get_user_by_api_key(raw_key) is not None

    def test_user_deleted_after_key_created(self):
        """API key exists but user row was removed — resolve returns None."""
        email = "ghost@example.com"
        models.upsert_user(email, "Ghost")
        key = models.create_api_key(email, "ghost-key")
        # Delete user directly
        conn = models._get_db()
        conn.execute("DELETE FROM api_keys WHERE email=?", (email,))
        conn.execute("DELETE FROM users WHERE email=?", (email,))
        conn.commit()
        conn.close()
        user = models.get_user_by_api_key(key)
        assert user is None

    def test_masked_key_format(self):
        email = "apitest@example.com"
        models.upsert_user(email, "API Test User")
        models.create_api_key(email, "test")
        keys = models.get_api_keys_for_user(email)
        display = keys[0]["key_display"]
        assert display.startswith("wais_")
        assert display.endswith("...")
        # Hash is a sha256 hex string
        assert len(keys[0]["key_hash"]) == 64


class TestCheckoutPaymentContext:
    """Test that checkout responses include payment info from token."""

    def test_delegation_payment_context_in_token(self):
        """Token with payment_context carries it through to verification."""
        private_pem, public_pem = PoDIssuer.generate_keypair()
        issuer = PoDIssuer(
            platform_url="https://test.com",
            private_key_pem=private_pem,
        )
        from pod.verifier import PoDVerifier
        verifier = PoDVerifier()
        verifier.add_trusted_platform_pem("https://test.com", public_pem)

        pc = {"provider": "stripe", "payment_id": "pay_123", "display": "Visa 4242"}
        token = issuer.create_token(
            agent_session="s1",
            audience="https://store.test.com",
            user_hash=DelegationPayload.hash_user_id("user@test.com"),
            scopes=["checkout.execute"],
            payment_context=pc,
        )

        result = verifier.verify(token, expected_audience="https://store.test.com")
        assert result.valid
        assert result.token.delegation.payment_context == pc
        assert result.token.delegation.payment_context["display"] == "Visa 4242"
