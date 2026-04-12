"""Tests for vault data storage and SD-JWT credentials."""

from wais_platform import models


class TestVaultData:
    def test_store_and_retrieve(self):
        models.upsert_user("vault@test.com", "Vault User")
        models.store_vault_data("vault@test.com", {"name": "Alice", "email": "alice@test.com"})
        data = models.get_vault_data("vault@test.com")
        assert data["name"] == "Alice"
        assert data["email"] == "alice@test.com"

    def test_store_merges_data(self):
        models.upsert_user("vault@test.com", "Vault User")
        models.store_vault_data("vault@test.com", {"name": "Alice"})
        models.store_vault_data("vault@test.com", {"phone": "123"})
        data = models.get_vault_data("vault@test.com")
        assert data["name"] == "Alice"
        assert data["phone"] == "123"

    def test_get_claims(self):
        models.upsert_user("vault@test.com", "Vault User")
        models.store_vault_data("vault@test.com", {"name": "Alice", "email": "a@b.com"})
        claims = models.get_vault_claims("vault@test.com")
        assert set(claims) == {"name", "email"}

    def test_get_claims_empty(self):
        models.upsert_user("vault@test.com", "Vault User")
        claims = models.get_vault_claims("vault@test.com")
        assert claims == []

    def test_delete_vault_data(self):
        models.upsert_user("vault@test.com", "Vault User")
        models.store_vault_data("vault@test.com", {"name": "Alice"})
        assert models.delete_vault_data("vault@test.com") is True
        assert models.get_vault_data("vault@test.com") is None

    def test_delete_nonexistent(self):
        assert models.delete_vault_data("nobody@test.com") is False


class TestVaultCredentials:
    def test_store_and_retrieve_credential(self):
        models.upsert_user("cred@test.com", "Cred User")
        models.store_vault_credential(
            "cred@test.com", "cred_abc123", "jwt.payload.sig", {"name": "disc_1"}
        )
        cred = models.get_vault_credential("cred@test.com")
        assert cred is not None
        assert cred["credential_id"] == "cred_abc123"
        assert cred["sd_jwt"] == "jwt.payload.sig"
        assert cred["disclosure_map"] == {"name": "disc_1"}

    def test_no_credential(self):
        models.upsert_user("nocred@test.com", "No Cred")
        assert models.get_vault_credential("nocred@test.com") is None
