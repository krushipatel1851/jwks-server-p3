"""JWKS server (Project 3).

Stores AES-encrypted RSA private keys in SQLite, registers users with
Argon2-hashed passwords, logs /auth requests, and rate-limits /auth.
"""
import base64
import hashlib
import os
import sqlite3
import threading
import time
import uuid
from collections import deque

import jwt
from argon2 import PasswordHasher
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, jsonify, request

app = Flask(__name__)

# SQLite file the server (and the grader) uses
DB_FILE = "totally_not_my_privateKeys.db"

# Argon2id settings: time cost, memory (KiB), parallelism, hash/salt length
PASSWORD_HASHER = PasswordHasher(
    time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, salt_len=16
)

# Rate limit: at most RATE_LIMIT requests to /auth per RATE_WINDOW seconds
RATE_LIMIT = 10
RATE_WINDOW = 1.0
_request_times = deque()
_rate_lock = threading.Lock()

# AES-GCM nonce (IV) size in bytes; stored in front of each ciphertext
NONCE_SIZE = 12


def get_db():
    """Open a connection to the SQLite database file.

    synchronous=OFF skips the disk flush on every commit, which keeps
    /auth fast enough for the rate limiter to be measured accurately.
    """
    conn = sqlite3.connect(DB_FILE, timeout=5)
    conn.execute("PRAGMA synchronous = OFF")
    return conn


def init_db():
    """Create all tables and store one valid and one expired key."""
    with get_db() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS keys(
                kid INTEGER PRIMARY KEY AUTOINCREMENT,
                key BLOB NOT NULL,
                exp INTEGER NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS users(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                email TEXT UNIQUE,
                date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS auth_logs(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_ip TEXT NOT NULL,
                request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                user_id INTEGER,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )"""
        )
    now = int(time.time())
    save_key(generate_private_key(), now + 3600)  # valid for 1 hour
    save_key(generate_private_key(), now - 3600)  # already expired


# ---------------------------------------------------------------- AES ----

def get_aes_key():
    """Build a 256-bit AES key from the NOT_MY_KEY environment variable.

    The secret never lives in the code; SHA-256 turns any length secret
    into exactly 32 bytes.
    """
    secret = os.environ.get("NOT_MY_KEY")
    if not secret:
        raise RuntimeError("Environment variable NOT_MY_KEY is not set")
    return hashlib.sha256(secret.encode("utf-8")).digest()


def encrypt(data):
    """Encrypt bytes with AES-GCM. Returns nonce + ciphertext."""
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(get_aes_key()).encrypt(nonce, data, None)


def decrypt(blob):
    """Decrypt bytes produced by encrypt()."""
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    return AESGCM(get_aes_key()).decrypt(nonce, ciphertext, None)


# --------------------------------------------------------------- keys ----

def generate_private_key():
    """Make a new 2048-bit RSA private key."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def save_key(private_key, exp):
    """Serialize a private key to PEM, encrypt it, and insert it."""
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with get_db() as conn:
        # "?" placeholders keep values out of the SQL text (no injection)
        cur = conn.execute(
            "INSERT INTO keys (key, exp) VALUES (?, ?)", (encrypt(pem), exp)
        )
        return cur.lastrowid


def load_key(pem):
    """Turn a decrypted PEM back into a private key object."""
    return serialization.load_pem_private_key(pem, password=None)


def get_signing_key(expired):
    """Return (kid, pem, exp) for one expired or one valid key, or None."""
    now = int(time.time())
    if expired:
        query = "SELECT kid, key, exp FROM keys WHERE exp <= ? LIMIT 1"
    else:
        query = "SELECT kid, key, exp FROM keys WHERE exp > ? LIMIT 1"
    with get_db() as conn:
        row = conn.execute(query, (now,)).fetchone()
    if row is None:
        return None
    kid, blob, exp = row
    return kid, decrypt(blob), exp


def get_valid_keys():
    """Return all (kid, pem) pairs whose key has not expired."""
    now = int(time.time())
    with get_db() as conn:
        rows = conn.execute(
            "SELECT kid, key FROM keys WHERE exp > ?", (now,)
        ).fetchall()
    return [(kid, decrypt(blob)) for kid, blob in rows]


def int_to_b64url(number):
    """Turn an integer into base64url text with no padding."""
    length = (number.bit_length() + 7) // 8
    raw = number.to_bytes(length, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# -------------------------------------------------------------- users ----

def find_user_id(username):
    """Return the id of a user by username, or None."""
    if not username:
        return None
    with get_db() as conn:
        row = conn.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
    return row[0] if row else None


def log_auth(user_id):
    """Record a successful /auth request and update last_login."""
    with get_db() as conn:
        conn.execute(
            "INSERT INTO auth_logs (request_ip, user_id) VALUES (?, ?)",
            (request.remote_addr or "unknown", user_id),
        )
        if user_id is not None:
            conn.execute(
                "UPDATE users SET last_login = CURRENT_TIMESTAMP "
                "WHERE id = ?",
                (user_id,),
            )


def is_rate_limited():
    """Sliding-window limiter: True if this request goes over the limit."""
    now = time.monotonic()
    with _rate_lock:
        while _request_times and now - _request_times[0] >= RATE_WINDOW:
            _request_times.popleft()
        if len(_request_times) >= RATE_LIMIT:
            return True
        _request_times.append(now)
        return False


# ------------------------------------------------------------- routes ----

@app.route("/.well-known/jwks.json", methods=["GET"])
def jwks():
    """Return the public keys of all unexpired keys in the DB."""
    keys = []
    for kid, pem in get_valid_keys():
        numbers = load_key(pem).public_key().public_numbers()
        keys.append({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": str(kid),
            "n": int_to_b64url(numbers.n),
            "e": int_to_b64url(numbers.e),
        })
    return jsonify({"keys": keys})


@app.route("/register", methods=["POST"])
def register():
    """Create a user with a UUIDv4 password and return the password."""
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    if not username:
        return jsonify({"error": "username is required"}), 400
    password = str(uuid.uuid4())
    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, email) "
                "VALUES (?, ?, ?)",
                (username, PASSWORD_HASHER.hash(password), data.get("email")),
            )
    except sqlite3.IntegrityError:
        return jsonify({"error": "username or email already exists"}), 409
    return jsonify({"password": password}), 201


@app.route("/auth", methods=["POST"])
def auth():
    """Return a signed JWT. Use an expired key if ?expired is present."""
    if is_rate_limited():
        return jsonify({"error": "Too Many Requests"}), 429
    row = get_signing_key("expired" in request.args)
    if row is None:
        return jsonify({"error": "no matching key"}), 500

    # Username can come from a JSON body or from HTTP Basic auth
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    if not username and request.authorization:
        username = request.authorization.username
    user_id = find_user_id(username)

    kid, pem, exp = row
    payload = {
        "sub": username or "userABC",
        "iat": int(time.time()),
        "exp": exp,
    }
    token = jwt.encode(
        payload, pem, algorithm="RS256", headers={"kid": str(kid)}
    )
    log_auth(user_id)
    return token, 200, {"Content-Type": "text/plain"}


if __name__ == "__main__":  # pragma: no cover
    get_aes_key()  # fail fast if NOT_MY_KEY is missing
    init_db()
    app.run(port=8080, threaded=True)
