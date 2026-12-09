"""Encrypted single-administrator archive storage. No browser-side keys."""
import json
import os
import secrets
import re

AAD = b"sentinel:archive:v1"
MAX_BYTES = 2_000_000

def configuration():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import psycopg
    key = bytes.fromhex(os.environ["SENTINEL_ARCHIVE_KEY"])
    if len(key) != 32:
        raise ValueError("Archive key must be 32 bytes")
    return psycopg, AESGCM(key), os.environ["DATABASE_URL"]

def initialize():
    driver, cipher, url = configuration()
    # Verify encryption and database round trip without modifying saved archives.
    nonce = secrets.token_bytes(12)
    sample = b"sentinel archive readiness"
    blob = nonce + cipher.encrypt(nonce, sample, AAD)
    with driver.connect(url, connect_timeout=5) as conn:
        row = conn.execute("SELECT %s::bytea", (blob,)).fetchone()
        returned = bytes(row[0])
        if cipher.decrypt(returned[:12], returned[12:], AAD) != sample:
            raise RuntimeError("Archive readiness check failed")
    with driver.connect(url, connect_timeout=5) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS sentinel_archive (
            id integer PRIMARY KEY CHECK (id = 1),
            revision bigint NOT NULL CHECK (revision > 0),
            ciphertext bytea NOT NULL
        )""")

def read_archive():
    driver, cipher, url = configuration()
    with driver.connect(url, connect_timeout=5) as conn:
        row = conn.execute("SELECT revision, ciphertext FROM sentinel_archive WHERE id = 1").fetchone()
    if row is None:
        return 0, []
    revision, blob = row
    blob = bytes(blob)
    return revision, json.loads(cipher.decrypt(blob[:12], blob[12:], AAD + str(revision).encode()))

CREDENTIAL_PATTERN = re.compile(
    r'-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----|'
    r'\bBearer\s+[A-Za-z0-9._~+/-]{16,}|'
    r'\b(?:ghp_|github_pat_|sk_live_|AKIA)[A-Za-z0-9_]{12,}|'
    r'"(?:password|access_token|refresh_token|client_secret|api_key)"\s*:\s*"[^"]+"',
    re.IGNORECASE,
)

def reject_sensitive_archive(raw):
    """Reject selected credential patterns without logging matched values."""
    if CREDENTIAL_PATTERN.search(raw.decode("utf-8")):
        raise ValueError("Possible sensitive credentials in archive")

def write_archive(expected_revision, projects):
    if type(expected_revision) is not int or not 0 <= expected_revision < 2**63-1:
        raise ValueError("Invalid revision")
    if not isinstance(projects, list) or len(projects) > 10:
        raise ValueError("Invalid project list")
    raw = json.dumps(projects, ensure_ascii=True, allow_nan=False).encode()
    if len(raw) > MAX_BYTES:
        raise ValueError("Archive exceeds storage limit")
    reject_sensitive_archive(raw)
    driver, cipher, url = configuration()
    revision = expected_revision + 1
    nonce = secrets.token_bytes(12)
    blob = nonce + cipher.encrypt(nonce, raw, AAD + str(revision).encode())
    with driver.connect(url, connect_timeout=5) as conn:
        if expected_revision == 0:
            result = conn.execute("INSERT INTO sentinel_archive (id, revision, ciphertext) VALUES (1, %s, %s) ON CONFLICT DO NOTHING", (revision, blob))
        else:
            result = conn.execute("UPDATE sentinel_archive SET revision = %s, ciphertext = %s WHERE id = 1 AND revision = %s", (revision, blob, expected_revision))
        return revision if result.rowcount == 1 else None
