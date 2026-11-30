# JWKS Server – Project 3

Krushi Patel – 11837953

A Flask JWKS server backed by SQLite (`totally_not_my_privateKeys.db`).

## What's new in Project 3
- **AES-encrypted private keys** – RSA keys are encrypted with AES-256-GCM
  before they are saved. The key comes from the `NOT_MY_KEY` environment
  variable (hashed with SHA-256 to get 32 bytes). Each key gets its own random
  12-byte nonce (IV), stored in front of the ciphertext.
- **User registration** – `POST /register` with
  `{"username": "...", "email": "..."}` makes a UUIDv4 password, hashes it with
  Argon2id, stores the user in the `users` table, and returns
  `{"password": "<uuid>"}` with `201 Created`.
- **Auth logging** – every successful `POST /auth` saves the request IP,
  timestamp, and user id in the `auth_logs` table.
- **Rate limiter** – `POST /auth` allows 10 requests per second (sliding
  window). Extra requests get `429 Too Many Requests` and are not logged.

## Endpoints
- `POST /register` – register a user
- `POST /auth` – returns a JWT signed with a valid key (`?expired` uses an expired key)
- `GET /.well-known/jwks.json` – returns public keys of all unexpired keys

## Run
```
pip install -r requirements.txt
# Windows PowerShell:  $env:NOT_MY_KEY="choose-any-secret"
# macOS/Linux:         export NOT_MY_KEY="choose-any-secret"
python app.py
```
The secret is never stored in the repo.

## Test
```
pytest --cov=app --cov-report=term-missing
```

## Screenshots
- Gradebot: `gradebot.png`
- Test coverage: `coverage.png`
