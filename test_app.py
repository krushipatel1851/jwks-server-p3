"""Tests for the JWKS server (Project 3)."""
import json
import sqlite3
import time
import uuid

import jwt
import pytest
from jwt.algorithms import RSAAlgorithm

import app as server


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Use a fresh temporary DB and a Flask test client for every test."""
    monkeypatch.setenv("NOT_MY_KEY", "test-only-secret")
    monkeypatch.setattr(server, "DB_FILE", str(tmp_path / "test.db"))
    server._request_times.clear()  # pylint: disable=protected-access
    server.init_db()
    return server.app.test_client()


def expired_kid():
    """Return the kid of an expired key from the DB."""
    return str(server.get_signing_key(expired=True)[0])


def test_db_has_valid_and_expired_keys(client):
    now = int(time.time())
    with sqlite3.connect(server.DB_FILE) as conn:
        exps = [row[0] for row in conn.execute("SELECT exp FROM keys")]
    assert any(exp > now for exp in exps)
    assert any(exp <= now for exp in exps)


def test_saved_key_is_pem_and_loads_back(client):
    _, pem, _ = server.get_signing_key(expired=False)
    assert pem.startswith(b"-----BEGIN RSA PRIVATE KEY-----")
    assert server.load_key(pem).key_size == 2048


def test_save_key_returns_new_kid(client):
    kid = server.save_key(server.generate_private_key(), 123)
    assert isinstance(kid, int)


def test_get_valid_keys_skips_expired(client):
    kids = [str(row[0]) for row in server.get_valid_keys()]
    assert expired_kid() not in kids
    assert len(kids) == 1


def test_int_to_b64url():
    # 65537 is the usual RSA exponent and encodes to AQAB
    assert server.int_to_b64url(65537) == "AQAB"


def test_jwks_returns_only_unexpired_key(client):
    resp = client.get("/.well-known/jwks.json")
    assert resp.status_code == 200
    keys = resp.get_json()["keys"]
    assert len(keys) == 1
    assert keys[0]["kid"] != expired_kid()


def test_jwks_key_fields(client):
    key = client.get("/.well-known/jwks.json").get_json()["keys"][0]
    for field in ("kty", "use", "alg", "kid", "n", "e"):
        assert field in key
    assert key["kty"] == "RSA"
    assert key["alg"] == "RS256"


def test_jwks_wrong_method(client):
    assert client.post("/.well-known/jwks.json").status_code == 405


def test_auth_returns_valid_jwt(client):
    resp = client.post("/auth", json={
        "username": "userABC", "password": "password123"
    })
    assert resp.status_code == 200
    token = resp.get_data(as_text=True)
    jwk = client.get("/.well-known/jwks.json").get_json()["keys"][0]
    assert jwt.get_unverified_header(token)["kid"] == jwk["kid"]
    public_key = RSAAlgorithm.from_jwk(json.dumps(jwk))
    payload = jwt.decode(token, public_key, algorithms=["RS256"])
    assert payload["exp"] > time.time()


def test_auth_with_basic_auth(client):
    resp = client.post("/auth", auth=("userABC", "password123"))
    assert resp.status_code == 200


def test_auth_expired_uses_expired_key(client):
    resp = client.post("/auth?expired=true")
    assert resp.status_code == 200
    token = resp.get_data(as_text=True)
    assert jwt.get_unverified_header(token)["kid"] == expired_kid()
    payload = jwt.decode(token, options={"verify_signature": False})
    assert payload["exp"] < time.time()


def test_auth_no_key_returns_500(client):
    with sqlite3.connect(server.DB_FILE) as conn:
        conn.execute("DELETE FROM keys")
    assert client.post("/auth").status_code == 500


def test_auth_wrong_method(client):
    assert client.get("/auth").status_code == 405

# ------------------------------------------------------ Project 3 tests ---


def table_columns(table):
    """Return the column names of a table."""
    with sqlite3.connect(server.DB_FILE) as conn:
        return [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]


def test_users_table_schema(client):
    assert table_columns("users") == [
        "id", "username", "password_hash", "email",
        "date_registered", "last_login",
    ]


def test_auth_logs_table_schema(client):
    assert table_columns("auth_logs") == [
        "id", "request_ip", "request_timestamp", "user_id",
    ]


def test_keys_are_encrypted_in_db(client):
    with sqlite3.connect(server.DB_FILE) as conn:
        blobs = [row[0] for row in conn.execute("SELECT key FROM keys")]
    for blob in blobs:
        assert b"PRIVATE KEY" not in blob


def test_encrypt_decrypt_round_trip(client):
    blob = server.encrypt(b"hello")
    assert blob != b"hello"
    assert server.decrypt(blob) == b"hello"


def test_missing_aes_key_raises(monkeypatch):
    monkeypatch.delenv("NOT_MY_KEY", raising=False)
    with pytest.raises(RuntimeError):
        server.get_aes_key()


def test_register_returns_uuid_password(client):
    resp = client.post("/register", json={
        "username": "alice", "email": "alice@example.com"
    })
    assert resp.status_code in (200, 201)
    password = resp.get_json()["password"]
    assert str(uuid.UUID(password, version=4)) == password


def test_register_stores_argon2_hash(client):
    password = client.post("/register", json={
        "username": "bob", "email": "bob@example.com"
    }).get_json()["password"]
    with sqlite3.connect(server.DB_FILE) as conn:
        stored = conn.execute(
            "SELECT password_hash FROM users WHERE username = 'bob'"
        ).fetchone()[0]
    assert stored.startswith("$argon2id$")
    assert password not in stored
    assert server.PASSWORD_HASHER.verify(stored, password)


def test_register_duplicate_returns_409(client):
    client.post("/register", json={"username": "carl"})
    resp = client.post("/register", json={"username": "carl"})
    assert resp.status_code == 409


def test_register_missing_username_returns_400(client):
    assert client.post("/register", json={}).status_code == 400


def test_auth_is_logged_with_user_id(client):
    password = client.post("/register", json={
        "username": "dana", "email": "dana@example.com"
    }).get_json()["password"]
    resp = client.post("/auth", json={
        "username": "dana", "password": password
    })
    assert resp.status_code == 200
    with sqlite3.connect(server.DB_FILE) as conn:
        logs = conn.execute(
            "SELECT request_ip, user_id FROM auth_logs"
        ).fetchall()
        last_login = conn.execute(
            "SELECT last_login FROM users WHERE username = 'dana'"
        ).fetchone()[0]
    assert logs == [("127.0.0.1", 1)]
    assert last_login is not None


def test_basic_auth_user_is_logged(client):
    client.post("/register", json={"username": "erin"})
    client.post("/auth", auth=("erin", "whatever"))
    with sqlite3.connect(server.DB_FILE) as conn:
        user_ids = [r[0] for r in conn.execute(
            "SELECT user_id FROM auth_logs")]
    assert user_ids == [1]


def test_auth_rate_limited(client):
    codes = [client.post("/auth").status_code for _ in range(15)]
    assert codes[:10] == [200] * 10
    assert 429 in codes[10:]
    with sqlite3.connect(server.DB_FILE) as conn:
        count = conn.execute("SELECT COUNT(*) FROM auth_logs").fetchone()[0]
    assert count == 10  # rejected requests are not logged


def test_rate_limit_window_resets(client, monkeypatch):
    for _ in range(10):
        client.post("/auth")
    assert client.post("/auth").status_code == 429
    later = time.monotonic() + 1.5
    monkeypatch.setattr(server.time, "monotonic", lambda: later)
    assert client.post("/auth").status_code == 200
