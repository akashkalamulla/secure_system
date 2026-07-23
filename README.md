# Secure System

A role-based access control web application built with Django, focused on authentication security: enforced two-factor authentication, brute-force protection, rate limiting, and an audit trail — now running as a containerized, API-capable service on PostgreSQL and Redis.

> **Status:** active development. Containerized (Docker + Gunicorn), backed by PostgreSQL and Redis, with a token-authenticated REST API and CI on every push. AWS deployment is on the [roadmap](#roadmap).

## Overview

Secure System is a Django web application that takes a security-first approach to a typical internal tool — user management, file uploads, task assignment, and notifications — where every sensitive action sits behind role checks, two-factor authentication, and logging. It was built to practice hardening a Django application, then bringing it onto the stack a production internal system would actually run on: containers, a real database, a shared cache, an API, and CI.

## Features

### Authentication & access control
- Custom user model with three roles: **Admin**, **Employee**, **Guest**
- **Two-factor authentication** (email OTP) enforced end-to-end — the password step hands off to an OTP step, and no dashboard is reachable until 2FA is verified
- OTP attempt throttling and lockout state shared across all app instances via Redis
- Role-based access control on every view; unauthorized access is redirected to an access-denied page
- Password policy: minimum 12 characters with Django's common-password, numeric, and similarity validators

### Security controls
- **Brute-force login protection** (account lockout after repeated failures) via django-axes, backed by the shared Redis cache
- **Per-IP rate limiting** on the login endpoint via django-ratelimit
- CSRF protection on all forms, including login
- Security response headers (Referrer-Policy, Permissions-Policy, X-Content-Type-Options, `X-Frame-Options: DENY`); HSTS and SSL redirect enabled automatically when `DEBUG=False`
- All secrets and environment-specific configuration loaded from environment variables — nothing sensitive committed to source control
- **Audit trail**: a first-class `AuditLog` model records login success/failure, lockouts, 2FA pass/fail, role changes, and file uploads (actor, IP, user agent, timestamp, JSON metadata), viewable by admins in the app and queryable via the API
- Structured JSON logging to stdout in production (plain text in dev) — container-native, ready for a platform like CloudWatch to ingest

### REST API
- Token-authenticated API (Django REST Framework) alongside the template views — see [API](#api) below
- Role-based DRF permission classes mirror the template views' RBAC

### Application features
- User management (create, edit, deactivate) — admin only, via the UI or the API
- File upload with size and file-type validation, stored safely through Django's storage layer
- Task assignment and notifications between admins and employees

## Tech stack

- **Python 3.12, Django 5.2**
- **Django REST Framework** — token-authenticated API with role-based permissions
- **PostgreSQL 16** — primary database
- **Redis 7** — shared cache for axes lockouts, rate limiting, and OTP attempt state
- **Gunicorn** + **WhiteNoise** — WSGI app server and static file serving in the container
- **Docker** / **docker-compose** — `db`, `redis`, and `web` services; multi-stage, non-root image
- **GitHub Actions** — CI on every push/PR (migration check, tests, deployment checks, image build)
- **django-axes** — login lockout
- **django-otp / django-two-factor-auth** — two-factor authentication
- **django-ratelimit** — request throttling
- Server-rendered Django templates (HTML / CSS) for the UI

## Getting started

### Docker (recommended)

```bash
git clone https://github.com/akashkalamulla/secure_system.git
cd secure_system

cp .env.example .env
# Generate a fresh secret key and paste it into .env:
python -c "from django.core.management.utils import get_random_secret_key as k; print(k())"

docker compose up --build
```

The `web` service waits for Postgres, then runs migrations and `collectstatic` automatically before starting Gunicorn. Once it's up:

```bash
docker compose exec web python manage.py createsuperuser
```

Open http://localhost:8000/.

> In development the email backend prints OTP codes to stdout (`docker compose logs web`), so you can complete the 2FA step without configuring SMTP.

### Without Docker (host Python + containerized data services)

Useful for editor-integrated debugging. Postgres and Redis still run in Docker; only the Django process runs on the host.

```bash
git clone https://github.com/akashkalamulla/secure_system.git
cd secure_system

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env
python -c "from django.core.management.utils import get_random_secret_key as k; print(k())"

docker compose up -d db redis
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

### Configuration

The application is configured entirely through `.env` (see `.env.example`):

| Variable | Purpose |
| --- | --- |
| `DJANGO_SECRET_KEY` | Django secret key — generate a fresh one, never commit it |
| `DJANGO_DEBUG` | `True` for development, `False` for production |
| `DJANGO_ALLOWED_HOSTS` | Comma-separated list of allowed hosts |
| `POSTGRES_DB` / `POSTGRES_USER` / `POSTGRES_PASSWORD` | Seed the docker-compose `db` service |
| `DATABASE_ENGINE`, `DATABASE_NAME`, `DATABASE_HOST`, … | Django's database connection (points at the `db` service) |
| `REDIS_HOST`, `REDIS_PORT`, `REDIS_DB` | Django's cache connection (points at the `redis` service) |
| `EMAIL_BACKEND` | Console backend in development; SMTP / SES in production |

## API

A token-authenticated REST API (Django REST Framework) sits alongside the template views.

| Endpoint | Methods | Access | Purpose |
| --- | --- | --- | --- |
| `/api/token/` | `POST` | anyone with valid credentials | Exchange username/password for an auth token |
| `/api/me/` | `GET` | any authenticated role | The requesting user's own record |
| `/api/users/` | `GET`, `POST`, `PATCH`/`PUT` | admin only | List / create (with role) / retrieve / update users |
| `/api/audit-logs/` | `GET` | admin only, read-only | Audit trail, filterable by `?user=`, `?action=`, `?date_from=`, `?date_to=` |

Authentication is `TokenAuthentication`. In development (`DEBUG=True`) session authentication and the browsable HTML API are also enabled for convenience; both are disabled once `DEBUG=False`.

```bash
# Get a token
curl -X POST http://localhost:8000/api/token/ \
  -d "username=<username>&password=<password>"
# {"token": "9944b09199c62bcf9418ad846dd0e4bbdfc6ee4"}

# Use it
curl http://localhost:8000/api/audit-logs/?action=login_failure \
  -H "Authorization: Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4"
```

## Testing

```bash
python manage.py test
# or, against the containerized stack:
docker compose exec web python manage.py test
```

The suite covers role-based access enforcement, login lockout, 2FA enforcement, upload validation, the audit trail, and the API's authentication/permission/filtering behavior. To run Django's deployment checklist:

```bash
python manage.py check --deploy
```

## What maps to what

| Stack piece | Where it lives | Covers |
| --- | --- | --- |
| Django | `secure_system/`, `accounts/` | Core web framework |
| Django REST Framework | `accounts/api_views.py`, `serializers.py`, `permissions.py` | REST API, token auth, role-based permissions |
| PostgreSQL | `docker-compose.yml` (`db` service) | Primary database |
| Redis | `docker-compose.yml` (`redis` service) | Shared cache, rate limiting, lockout/OTP state |
| Gunicorn | `Dockerfile`, `docker-entrypoint.sh` | WSGI app server |
| Docker | `Dockerfile`, `docker-compose.yml`, `.dockerignore` | Containerized, non-root deployment unit |
| CI | `.github/workflows/ci.yml` | Automated tests, migration checks, image build |
| 2FA / RBAC / audit | `accounts/`, `security/` | Application-level security and compliance |

## Roadmap

The remaining phase needs an AWS account and a little spend, so it's held separately:

- Image to ECR, running on App Runner or ECS Fargate
- RDS (PostgreSQL) and ElastiCache (Redis) in place of the docker-compose services
- Secrets Manager for configuration
- CloudWatch ingesting the structured stdout logs
- Optionally, Pulumi for infrastructure as code

## Project structure

```
secure_system/
├── accounts/                # Custom user model, views, forms, RBAC, AuditLog, DRF API
├── security/                # 2FA, middleware, rate limiting, audit + JSON logging helpers
├── secure_system/           # Project settings and URL configuration
├── templates/               # Server-rendered pages
├── static/                  # CSS
├── .github/workflows/ci.yml # GitHub Actions CI
├── Dockerfile                # Multi-stage, non-root image
├── docker-compose.yml         # db + redis + web services
├── docker-entrypoint.sh       # Wait-for-db, migrate, collectstatic, exec gunicorn
└── manage.py
```
