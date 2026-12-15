# MAWA HQ Production Foundation

This repository is a real server application, not a browser-only demonstration.

## Current implementation

- SQLite database with foreign keys and an append-only audit trigger
- Memory-hard scrypt password hashes
- Secure random sessions stored only as HMAC-SHA256 hashes
- HttpOnly, SameSite=Strict session cookies
- CSRF token validation on state-changing operations
- Owner-first setup and server-side role authorization
- Employee, task, and audit APIs
- Arabic responsive PWA interface
- Docker and Docker Compose deployment
- Security headers and bounded JSON request bodies

## Run locally

```bash
cd /root/mawa-production
python3 run.py
```

Open `http://127.0.0.1:8080`. The first browser setup creates the sole initial owner.

## Docker

```bash
docker compose up --build -d
```

The database is stored in the `mawa_data` Docker volume. Stop and back up that volume before host changes.

## Tests

```bash
cd /root/mawa-production
python3 -m unittest -v test_app.py
python3 -m py_compile app.py run.py test_app.py
```

## Production boundaries

Before real public deployment:

1. Put TLS and a trusted reverse proxy in front.
2. Set `MAWA_HTTPS=1` and `MAWA_TRUST_PROXY=1` only behind that proxy.
3. Use managed PostgreSQL for multi-region or high-availability operation.
4. Add MFA/WebAuthn, email verification, rate limiting, backups, monitoring, malware scanning, and external penetration testing.
5. Never expose the SQLite volume or `mawa.db` publicly.
