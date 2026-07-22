# secure_system — Phase 2A: Production Stack (local, no AWS yet)

A task spec for **Claude Code**, building on the hardened + pushed Phase 1 codebase. Goal: turn a hardened SQLite/template app into a containerized, API-capable service that maps onto the 3Rive job description — all runnable on your laptop, no AWS account or spend required.

**This is a bigger lift than Phase 1.** Pace it across sessions; each task is still a clean single commit. Phase 2B (the actual AWS deploy) is held separately because it needs your AWS account and costs money.

---

## For the human (read first)

- Run it exactly like Phase 1: **one task, one commit, verify each before moving on.** Don't let the agent batch.
- The **Understand** line on each task is the interview-prep. **Task 5 (DRF) is the centerpiece** — that's the JD's biggest single line, so slow down and know it cold rather than watching Claude Code emit it.
- Same rule as before: the agent must not rewrite/force-push git history or change passwords.

## Ground rules for the agent

- Work top to bottom, one commit each, verify before moving on.
- Do all new work on a `phase-2` branch (Task 0), not the default branch.
- Add any new package to `requirements.txt` and note it in the commit body.
- Never `git push --force`, `filter-repo`, `filter-branch`, or change passwords.
- Prefer the smallest change that satisfies the task; no unrelated refactors.

---

## Task 0 — Branch and baseline

**Do:** create a `phase-2` branch off the current default branch. Confirm `python manage.py test` is still green and the server boots.

**Verify:** tests pass on the new branch; server runs.

**Commit:** `Start phase-2 branch`

---

## Task 1 — PostgreSQL via docker-compose

**Why:** SQLite is the single biggest gap vs the JD (PostgreSQL). The Phase 1 settings already read the DB from env, so this is config, not a rewrite.

**Do:**
- Add `psycopg[binary]` to `requirements.txt`.
- Add `docker-compose.yml` with a `db` service (`postgres:16`), env for `POSTGRES_DB/USER/PASSWORD`, a named volume, and a healthcheck.
- Point the `DATABASE_*` env vars at the container.

**Verify:** `python manage.py migrate` and the **full test suite** pass against Postgres (not SQLite). Confirm you're actually on Postgres (`python manage.py dbshell` -> `SELECT version();`).

**Commit:** `Run on PostgreSQL via docker-compose`

**Understand:** the ORM is portable, but you still test against the real engine — SQLite and Postgres differ on constraints, transactions, and column types. Be able to name one difference.

---

## Task 2 — Dockerfile + Gunicorn + WhiteNoise

**Why:** the JD's compute model is containers (ECR/ECS Fargate/App Runner) served by Gunicorn — not `runserver`.

**Do:**
- Multi-stage `Dockerfile` on `python:3.12-slim`, running as a **non-root** user.
- Add `gunicorn` and `whitenoise`; add WhiteNoise to `MIDDLEWARE` (right after `SecurityMiddleware`) so static files serve from the container.
- Entrypoint: wait for the DB, run `migrate` and `collectstatic`, then exec `gunicorn secure_system.wsgi`.
- Add a `web` service to compose that builds from the Dockerfile and `depends_on` the db.
- Add a `.dockerignore` (exclude `.git`, `.venv`, `__pycache__`, `.env`, local db, media).

**Verify:** `docker compose up --build` -> app served by Gunicorn on `:8000`, static/CSS loads, and login + full 2FA flow work inside the container.

**Commit:** `Containerize with Gunicorn and WhiteNoise`

**Understand:** WSGI app server vs `runserver`; why run as non-root; what `collectstatic` does. Note: migrate-on-startup is fine for a single-instance demo, but in real prod it's a separate release step (multiple instances shouldn't race migrations).

---

## Task 3 — Redis as the shared cache

**Why:** the JD lists Redis, and it's the correct fix for the OTP/lockout state that Phase 1 moved into the cache — in-process cache breaks the moment you run more than one Gunicorn worker.

**Do:**
- Add a `redis:7` service to compose; add the `redis` client lib.
- Set `CACHES['default']` to `django.core.cache.backends.redis.RedisCache` at `redis://redis:6379/0`.
- Point django-axes, django-ratelimit, and the OTP-attempt cache (from Phase 1 Task 6) at this cache.

**Verify:** OTP throttling and axes lockout **survive `docker compose restart web`** — the state now lives in Redis, not process memory. Confirm with 2+ Gunicorn workers configured.

**Commit:** `Use Redis for cache, rate limiting, and OTP/lockout state`

**Understand:** why any per-user counter (OTP attempts, login failures) must live in a shared store once you scale past one worker or one instance.

---

## Task 4 — Audit log as a first-class model + structured stdout logs

**Why:** `view_logs` tails a flat file, which is meaningless in a container (ephemeral filesystem, multiple instances). A real audit trail is also your strongest legal-tech/compliance story.

**Do:**
- Add an `AuditLog` model: `user`, `action`, `ip_address`, `user_agent`, `timestamp`, `metadata` (JSON).
- Record security events into it: login success/failure, lockout, 2FA pass/fail, role change, file upload.
- Reconfigure `LOGGING` to emit **JSON to stdout** (container-native; a platform like CloudWatch ingests stdout). Keep it readable in dev.
- Update the admin-only `view_logs` page to read from `AuditLog`, not a file. Add the migration.

**Verify:** those actions create `AuditLog` rows; logs print as JSON to stdout under `docker compose`; `view_logs` shows the rows; non-admins are denied.

**Commit:** `Add AuditLog model and structured stdout logging`

**Understand:** why file logging fails in containers, and why stdout + structured JSON is the standard pattern. This is the audit trail you'd point to in a compliance conversation.

---

## Task 5 — DRF API (the centerpiece — know this cold)

**Why:** DRF is the JD's single biggest line. This turns a template app into an API-capable service.

**Do:**
- Add `djangorestframework` and enable `rest_framework.authtoken`; migrate for tokens.
- Default auth: `TokenAuthentication`. Allow session auth for the browsable API **in dev only**; disable the browsable renderer when `DEBUG=False`.
- Endpoints:
  - `/api/me/` — current user (any authenticated role).
  - `/api/users/` — admin-only: list / create (with role) / retrieve / update.
  - `/api/audit-logs/` — admin-only, read-only, filterable by user / action / date range.
- Role-based DRF permission classes mapping to `admin` / `employee` / `guest`.
- Tests: unauthenticated -> 401; guest -> 403 on admin endpoints; admin can list users; token-obtain works; audit-log endpoint filters correctly.

**Verify:** obtain a token, call `/api/audit-logs/` with it, confirm role permissions are enforced, tests green.

**Commit:** `Add DRF API with token auth and role-based permissions`

**Understand:** DRF `TokenAuthentication` vs Django session auth; how DRF permission classes differ from your template-view role checks; the full path of one request — token -> authentication -> permission -> serializer -> response. If you can whiteboard that path, you can defend this whole project.

---

## Task 6 — GitHub Actions CI

**Why:** the JD wants CI/CD, and this automatically catches the class of bug you hit by hand in Phase 1.

**Do:** a workflow on push/PR that spins up `postgres` and `redis` service containers, installs deps, then runs `python manage.py makemigrations --check --dry-run`, `migrate`, `test`, `check --deploy`, and `docker build`.

**Verify:** the workflow is green on a test push; deliberately breaking a migration turns it red.

**Commit:** `Add GitHub Actions CI (tests, migration check, docker build)`

**Understand:** why CI runs against real Postgres/Redis service containers, and what `makemigrations --check` protects against — it's exactly the missing-migration bug from Phase 1, now caught automatically.

---

## Task 7 — Update the README to match the new stack

**Why:** you already have a good README live; now it needs to reflect the container/API reality instead of listing those as "roadmap."

**Do:**
- Move Docker, PostgreSQL, Redis, and the DRF API out of the Roadmap section into Features / Tech stack.
- Replace the "getting started" steps with the `docker compose up` path (keep the venv path as an alternative).
- Add a short **API** section (endpoints, auth, an example `curl` with a token).
- Add a small table mapping each piece of the stack to the role's requirements (Django, DRF, Postgres, Redis, Gunicorn, Docker, CI, 2FA/RBAC/audit).
- Update the GitHub repo description/topics if needed.

**Verify:** a stranger can clone and run it from the README alone with `docker compose up`.

**Commit:** `Update README for containerized stack and API`

---

## After Phase 2A — the AWS deploy (Phase 2B)

That's the half that needs your AWS account and a little spend: image to ECR, run on **App Runner or ECS Fargate**, **RDS** Postgres, **ElastiCache** Redis, **Secrets Manager** for config, **CloudWatch** for the stdout logs from Task 4, and optionally **Pulumi** for IaC. I can scaffold the configs and write you a deploy runbook, but the actual push is yours (your account, your secrets). Ping me when 2A is committed and I'll write it — I'll need to know: (1) is your AWS account ready with a billing/budget alarm set, (2) App Runner or ECS Fargate, and (3) Pulumi IaC or plain CLI/click-ops for v1.
