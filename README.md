# Secure System

A role-based access control web application built with Django, focused on authentication security: enforced two-factor authentication, brute-force protection, rate limiting, and an audit trail.

> **Status:** active development. Runs locally on SQLite. Containerization, a REST API, and cloud deployment are on the [roadmap](#roadmap).

## Overview

Secure System is a Django web application that takes a security-first approach to a typical internal tool — user management, file uploads, task assignment, and notifications — where every sensitive action sits behind role checks, two-factor authentication, and logging. It was built to practice hardening a Django application the way a production internal system would require.

## Features

### Authentication & access control
- Custom user model with three roles: **Admin**, **Employee**, **Guest**
- **Two-factor authentication** (email OTP) enforced end-to-end — the password step hands off to an OTP step, and no dashboard is reachable until 2FA is verified
- OTP attempt throttling with lockout after repeated failures
- Role-based access control on every view; unauthorized access is redirected to an access-denied page
- Password policy: minimum 12 characters with Django's common-password, numeric, and similarity validators

### Security controls
- **Brute-force login protection** (account lockout after repeated failures) via django-axes
- **Per-IP rate limiting** on the login endpoint via django-ratelimit
- CSRF protection on all forms, including login
- Security response headers (Referrer-Policy, Permissions-Policy, X-Content-Type-Options, X-Frame-Options); HSTS and SSL redirect enabled automatically when running in production
- All secrets and environment-specific configuration loaded from environment variables — nothing sensitive committed to source control
- Security event logging for authentication activity, viewable by admins

### Application features
- User management (create, edit, deactivate) — admin only
- File upload with size and file-type validation, stored safely through Django's storage layer
- Task assignment and notifications between admins and employees

## Tech stack

- **Python 3.11+, Django 5.2**
- **django-axes** — login lockout
- **django-otp / django-two-factor-auth** — two-factor authentication
- **django-ratelimit** — request throttling
- **SQLite** (development)
- Server-rendered Django templates (HTML / CSS)

## Getting started

### Prerequisites
- Python 3.11+

### Setup

```bash
git clone https://github.com/akashkalamulla/secure_system.git
cd secure_system

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env
# Generate a fresh secret key and paste it into .env:
python -c "from django.core.management.utils import get_random_secret_key as k; print(k())"

python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Then open http://127.0.0.1:8000/.

> In development the email backend prints OTP codes to the terminal running the server, so you can complete the 2FA step without configuring SMTP.

### Configuration

The application is configured entirely through `.env` (see `.env.example`):

| Variable | Purpose |
| --- | --- |
| `DJANGO_SECRET_KEY` | Django secret key — generate a fresh one, never commit it |
| `DJANGO_DEBUG` | `True` for development, `False` for production |
| `DJANGO_ALLOWED_HOSTS` | Comma-separated list of allowed hosts |
| `DATABASE_ENGINE`, `DATABASE_NAME`, … | Database connection settings |
| `EMAIL_BACKEND` | Console backend in development; SMTP / SES in production |

## Testing

```bash
python manage.py test
```

The suite covers role-based access enforcement, login lockout, 2FA enforcement, and upload validation. To run Django's deployment checklist:

```bash
python manage.py check --deploy
```

## Roadmap

Next phase (in progress) — bringing the project onto a production-style stack:

- PostgreSQL in place of SQLite
- Containerization with Docker + docker-compose, served by Gunicorn
- Redis-backed cache for rate limiting and OTP / lockout state
- A REST API (Django REST Framework) with token authentication and role-based permissions
- Audit trail as a first-class model with structured (JSON) logging
- Continuous integration via GitHub Actions (tests, migration checks, image build)
- Deployment to AWS (App Runner / ECS Fargate, RDS, ElastiCache, Secrets Manager, CloudWatch)

## Project structure

```
secure_system/
├── accounts/        # Custom user model, auth views, forms, RBAC
├── security/        # 2FA, middleware, rate limiting, logging helpers
├── secure_system/   # Project settings and URL configuration
├── templates/       # Server-rendered pages
├── static/          # CSS
└── manage.py
```
