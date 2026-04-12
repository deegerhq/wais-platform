"""Shared fixtures for platform tests."""

import pytest

from wais_platform import models


@pytest.fixture(autouse=True)
def _use_temp_db(tmp_path, monkeypatch):
    """Use a temporary SQLite DB for each test."""
    db_path = str(tmp_path / "test.db")
    monkeypatch.setattr(models, "DB_PATH", db_path)
    models.init_db()
    yield
