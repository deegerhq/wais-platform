"""SQLite-backed data store for users, tokens, and vault credentials.

Drop-in replacement for the previous in-memory dicts.
DB file location is controlled via wais_platform.config.settings.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
from typing import Optional

from wais_platform.config import settings

# ── Database setup ──────────────────────────────────────────

# Exposed as module-level for test monkeypatching
DB_PATH = settings.db_path


def _get_db() -> sqlite3.Connection:
    """Get a database connection (one per call, auto-commit)."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


SCHEMA_VERSION = 2

# Each migration is a list of SQL statements to run.
# Index = version being migrated TO (starting from 1).
_MIGRATIONS: list[list[str]] = [
    # v1: initial schema
    [
        """CREATE TABLE IF NOT EXISTS users (
            email TEXT PRIMARY KEY,
            name TEXT NOT NULL DEFAULT '',
            picture TEXT NOT NULL DEFAULT '',
            google_sub TEXT NOT NULL DEFAULT ''
        )""",
        """CREATE TABLE IF NOT EXISTS tokens (
            jti TEXT PRIMARY KEY,
            email TEXT NOT NULL,
            token_string TEXT NOT NULL,
            audience TEXT NOT NULL DEFAULT '',
            scopes TEXT NOT NULL DEFAULT '[]',
            constraints TEXT NOT NULL DEFAULT '{}',
            iat INTEGER NOT NULL DEFAULT 0,
            exp INTEGER NOT NULL DEFAULT 0,
            revoked INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (email) REFERENCES users(email)
        )""",
        """CREATE TABLE IF NOT EXISTS api_keys (
            key_hash TEXT PRIMARY KEY,
            email TEXT NOT NULL,
            name TEXT NOT NULL DEFAULT 'default',
            prefix TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (email) REFERENCES users(email)
        )""",
        """CREATE TABLE IF NOT EXISTS vault_data (
            email TEXT PRIMARY KEY,
            data TEXT NOT NULL DEFAULT '{}',
            FOREIGN KEY (email) REFERENCES users(email)
        )""",
        """CREATE TABLE IF NOT EXISTS vault_credentials (
            email TEXT PRIMARY KEY,
            credential_id TEXT NOT NULL DEFAULT '',
            sd_jwt TEXT NOT NULL DEFAULT '',
            disclosure_map TEXT NOT NULL DEFAULT '{}',
            FOREIGN KEY (email) REFERENCES users(email)
        )""",
    ],
    # v2: add created_at to users
    [
        "ALTER TABLE users ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0",
    ],
]


def _get_schema_version(conn: sqlite3.Connection) -> int:
    """Get current schema version (0 if no tables exist)."""
    try:
        row = conn.execute("PRAGMA user_version").fetchone()
        return row[0] if row else 0
    except Exception:
        return 0


def _set_schema_version(conn: sqlite3.Connection, version: int) -> None:
    # PRAGMA doesn't support parameterized queries, so we validate the int
    conn.execute(f"PRAGMA user_version = {int(version)}")


def init_db() -> None:
    """Create tables and run pending migrations."""
    conn = _get_db()
    try:
        current = _get_schema_version(conn)
        if current < SCHEMA_VERSION:
            for version_idx in range(current, SCHEMA_VERSION):
                for sql in _MIGRATIONS[version_idx]:
                    try:
                        conn.execute(sql)
                    except sqlite3.OperationalError as e:
                        # Ignore "column already exists" for idempotency
                        if "duplicate column" not in str(e).lower():
                            raise
                conn.commit()
            _set_schema_version(conn, SCHEMA_VERSION)
            conn.commit()
    finally:
        conn.close()


# Initialize on import
init_db()


# ============ Users ============

def upsert_user(email: str, name: str, picture: str = "", google_sub: str = "") -> dict:
    """Create or update a user."""
    now = int(time.time())
    conn = _get_db()
    try:
        conn.execute(
            "INSERT INTO users (email, name, picture, google_sub, created_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(email) DO UPDATE SET name=?, picture=?, google_sub=?",
            (email, name, picture, google_sub, now, name, picture, google_sub),
        )
        conn.commit()
    finally:
        conn.close()
    return {"email": email, "name": name, "picture": picture, "google_sub": google_sub}


def get_user(email: str) -> Optional[dict]:
    """Get a user by email."""
    conn = _get_db()
    try:
        row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


# ============ Tokens ============

def store_token(
    jti: str,
    email: str,
    token_string: str,
    audience: str,
    scopes: list[str],
    constraints: dict,
    iat: int,
    exp: int,
) -> dict:
    """Store a token with metadata."""
    entry = {
        "jti": jti,
        "email": email,
        "token_string": token_string,
        "audience": audience,
        "scopes": scopes,
        "constraints": constraints,
        "iat": iat,
        "exp": exp,
        "revoked": False,
    }
    conn = _get_db()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO tokens (jti, email, token_string, audience, scopes, constraints, iat, exp, revoked) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
            (jti, email, token_string, audience, json.dumps(scopes), json.dumps(constraints), iat, exp),
        )
        conn.commit()
    finally:
        conn.close()
    return entry


def get_user_tokens(email: str) -> list[dict]:
    """Get all tokens for a user, most recent first."""
    conn = _get_db()
    try:
        rows = conn.execute(
            "SELECT * FROM tokens WHERE email=? ORDER BY iat DESC", (email,)
        ).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            d["scopes"] = json.loads(d["scopes"])
            d["constraints"] = json.loads(d["constraints"])
            d["revoked"] = bool(d["revoked"])
            result.append(d)
        return result
    finally:
        conn.close()


def revoke_token(jti: str, email: str) -> bool:
    """Revoke a token by jti, only if it belongs to the given user."""
    conn = _get_db()
    try:
        cursor = conn.execute(
            "UPDATE tokens SET revoked=1 WHERE jti=? AND email=?", (jti, email)
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def is_token_revoked(jti: str) -> bool:
    """Check if a token has been revoked. Returns True if revoked or not found."""
    conn = _get_db()
    try:
        row = conn.execute(
            "SELECT revoked FROM tokens WHERE jti=?", (jti,)
        ).fetchone()
        if row is None:
            return True  # Unknown token = treat as revoked
        return bool(row["revoked"])
    finally:
        conn.close()


def get_token_status(jti: str) -> Optional[dict]:
    """Get token status for introspection. Returns None if not found."""
    conn = _get_db()
    try:
        row = conn.execute(
            "SELECT jti, audience, scopes, iat, exp, revoked FROM tokens WHERE jti=?",
            (jti,),
        ).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["scopes"] = json.loads(d["scopes"])
        d["revoked"] = bool(d["revoked"])
        d["active"] = not d["revoked"] and d["exp"] > time.time()
        return d
    finally:
        conn.close()


# ============ Vault ============

def store_vault_data(email: str, data: dict) -> None:
    """Store or update user's personal data in the vault."""
    conn = _get_db()
    try:
        row = conn.execute("SELECT data FROM vault_data WHERE email=?", (email,)).fetchone()
        existing = json.loads(row["data"]) if row else {}
        existing.update(data)
        conn.execute(
            "INSERT INTO vault_data (email, data) VALUES (?, ?) "
            "ON CONFLICT(email) DO UPDATE SET data=?",
            (email, json.dumps(existing), json.dumps(existing)),
        )
        conn.commit()
    finally:
        conn.close()


def get_vault_data(email: str) -> Optional[dict]:
    """Get user's vault data. Returns None if no data stored."""
    conn = _get_db()
    try:
        row = conn.execute("SELECT data FROM vault_data WHERE email=?", (email,)).fetchone()
        return json.loads(row["data"]) if row else None
    finally:
        conn.close()


def get_vault_claims(email: str) -> list[str]:
    """Get list of claim names stored for a user."""
    data = get_vault_data(email)
    return list(data.keys()) if data else []


def delete_vault_data(email: str) -> bool:
    """Delete all vault data for a user."""
    conn = _get_db()
    try:
        c1 = conn.execute("DELETE FROM vault_data WHERE email=?", (email,))
        c2 = conn.execute("DELETE FROM vault_credentials WHERE email=?", (email,))
        conn.commit()
        return c1.rowcount > 0 or c2.rowcount > 0
    finally:
        conn.close()


def store_vault_credential(
    email: str, credential_id: str, sd_jwt: str, disclosure_map: dict
) -> None:
    """Store the SD-JWT credential for a user."""
    conn = _get_db()
    try:
        conn.execute(
            "INSERT INTO vault_credentials (email, credential_id, sd_jwt, disclosure_map) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(email) DO UPDATE SET credential_id=?, sd_jwt=?, disclosure_map=?",
            (email, credential_id, sd_jwt, json.dumps(disclosure_map),
             credential_id, sd_jwt, json.dumps(disclosure_map)),
        )
        conn.commit()
    finally:
        conn.close()


def get_vault_credential(email: str) -> Optional[dict]:
    """Get the SD-JWT credential for a user."""
    conn = _get_db()
    try:
        row = conn.execute(
            "SELECT * FROM vault_credentials WHERE email=?", (email,)
        ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["disclosure_map"] = json.loads(d["disclosure_map"])
        return d
    finally:
        conn.close()


# ============ API Keys ============

def _hash_key(key: str) -> str:
    """SHA-256 hash of an API key."""
    return hashlib.sha256(key.encode()).hexdigest()


def create_api_key(email: str, name: str = "default") -> str:
    """Create a new API key for a user. Returns the raw key (only shown once)."""
    raw_key = f"wais_{secrets.token_urlsafe(32)}"
    key_hash = _hash_key(raw_key)
    conn = _get_db()
    try:
        conn.execute(
            "INSERT INTO api_keys (key_hash, email, name, prefix, created_at) VALUES (?, ?, ?, ?, ?)",
            (key_hash, email, name, raw_key[:9], int(time.time())),
        )
        conn.commit()
    finally:
        conn.close()
    return raw_key


def get_user_by_api_key(raw_key: str) -> Optional[dict]:
    """Resolve a raw API key to a user dict, or None."""
    if not raw_key:
        return None
    key_hash = _hash_key(raw_key)
    conn = _get_db()
    try:
        row = conn.execute("SELECT email FROM api_keys WHERE key_hash=?", (key_hash,)).fetchone()
        if not row:
            return None
        return get_user(row["email"])
    finally:
        conn.close()


def get_api_keys_for_user(email: str) -> list[dict]:
    """List API keys for a user (only prefix shown, never the full key)."""
    conn = _get_db()
    try:
        rows = conn.execute(
            "SELECT key_hash, name, prefix, created_at FROM api_keys WHERE email=? ORDER BY created_at DESC",
            (email,),
        ).fetchall()
        return [
            {
                "key_display": row["prefix"] + "...",
                "key_hash": row["key_hash"],
                "name": row["name"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]
    finally:
        conn.close()


def revoke_api_key(email: str, key_hash: str) -> bool:
    """Revoke an API key by its hash. Returns True if found and belonged to user."""
    conn = _get_db()
    try:
        cursor = conn.execute(
            "DELETE FROM api_keys WHERE key_hash=? AND email=?", (key_hash, email)
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()
