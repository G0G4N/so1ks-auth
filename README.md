# SO1KS Authentication Service

The SO1KS authentication service provides account registration and login,
password changes, Discord login and account linking, account permissions, and
OAuth 2.0 / OpenID Connect sign-in for SO1KS applications.

## Features

- Flask-based account and session management.
- Password hashing with Argon2 and CSRF protection for browser forms.
- Discord OAuth login and account linking.
- OAuth authorization-code flow with required S256 PKCE.
- OpenID Connect discovery, JWKS, token, and user-info endpoints.
- Permission, ban, and person-verification claims for integrated services.
- Redis-backed OAuth pending state and rate limiting.
- PostgreSQL storage managed with Flask-Migrate/Alembic.

## Requirements

- Python 3.12 or later
- PostgreSQL
- Redis with authentication enabled
- An OAuth/OIDC RSA signing key pair
- A Discord OAuth application if Discord login or linking is enabled

## Configuration

Copy `example.env` to `.env` and replace every placeholder:

```bash
cp example.env .env
```

| Variable | Required | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | Yes | PostgreSQL connection string for account and OAuth data. |
| `SECRET_KEY` | Yes | Flask session-signing secret. |
| `REDIS_PASSWORD` | Yes | Redis authentication; used for pending OAuth state and rate limits. |
| `REDIS_HOST` | No | Redis host; defaults to `127.0.0.1`. |
| `REDIS_PORT` | No | Redis port; defaults to `6379`. |
| `REDIS_DB` | No | Redis database number; defaults to `0`. |
| `DISCORD_CLIENT_ID` | For Discord login | Discord OAuth application ID. |
| `DISCORD_CLIENT_SECRET` | For Discord login | Discord OAuth application secret. |
| `DISCORD_REDIRECT_URI` | No | Discord callback URL; defaults to the SO1KS production callback. |
| `SO1KS_INTERNAL_STATUS_SECRET` | For service integration | Shared secret for trusted internal account-status requests. |

Generate a Flask secret locally:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

The application expects the OIDC key files at
`/app/oidc_private.pem` and `/app/oidc_public.pem`. Generate a development pair
with OpenSSL:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out oidc_private.pem
openssl pkey -in oidc_private.pem -pubout -out oidc_public.pem
```

Keep the private key, `.env`, Redis credentials, and database credentials
private. The `.gitignore` excludes local environment files, key files, and
`password.txt`; it cannot remove files that were committed previously.
Never reuse production signing keys in a public repository or development
environment.

The current `Dockerfile` copies its build context into the image. Do not include
`.env` or private signing keys in a production image build context. Provide the
OIDC keys through a trusted runtime secret or read-only mount instead.

## Database setup

Create an empty PostgreSQL database and a restricted database user, then set
`DATABASE_URL`. Apply the included Alembic migrations from this directory:

```bash
flask --app app db upgrade
```

The OAuth client registry must also contain an enabled client with the correct
redirect URIs and authentication method for each application that uses this
service. Do not commit client secrets; store only their supported hash in the
database.

## Run locally

Install dependencies:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

After configuring PostgreSQL, Redis, `.env`, and the OIDC key files, run the
development server:

```bash
set -a
. ./.env
set +a
flask --app app run --host 127.0.0.1 --port 5001
```

The code currently reads OIDC key files from `/app`, including when run outside
Docker; make those files available there or use a local container setup that
mounts them at those paths.

For deployment, use a production WSGI server such as Gunicorn behind HTTPS.
Configure trusted reverse-proxy headers carefully; this application uses
`ProxyFix` for one proxy hop and marks session cookies secure.

## Docker

The included `Dockerfile` builds a Python 3.12 image and starts Gunicorn on
port `5001`. The production deployment also needs network access to PostgreSQL
and Redis and must provide the environment variables above and the OIDC keys at
the expected paths.

This source is integrated with SO1KS production URLs and services. A separate
deployment must configure its own OAuth issuer, callback URLs, registered
clients, Discord application, internal shared secret, and relying applications
before authentication flows will work.

`register_client_secret.py` is currently tied to the original server's SO1KS
website `.env` path. Review and adapt it before using it outside that server.

## Security before publishing

This is security-sensitive authentication software. Review the complete source
and Git history before making a repository public. Ensure `.env`, `password.txt`,
private keys, database contents, tokens, and production configuration have
never been committed. If any credential or private signing key was exposed,
rotate it; deleting the file from the latest commit is not enough.
