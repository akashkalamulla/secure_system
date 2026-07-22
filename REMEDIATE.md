# Remediation notes — secrets exposure

This repo is public and had `SECRET_KEY`, `DEBUG=True`, `db.sqlite3` (with real
password hashes for `admin` and `akashklee`), `backup.json`, and `.env`
committed to history. Task 1 stops the bleeding going forward; it does **not**
erase what's already in git history.

## Fixed by Task 1 (this commit)
- `.gitignore` added; `db.sqlite3`, `backup.json`, `.env`, and `.idea/` are
  untracked going forward.
- `settings.py` now reads `SECRET_KEY` / `DEBUG` / `ALLOWED_HOSTS` / DB /
  email from environment variables via `.env` (never committed).
- A fresh `SECRET_KEY` was generated for local `.env`.

## Still required — human only, not automated here
1. **Rotate the `admin` and `akashklee` account passwords.** Their old
   password hashes are permanently readable in git history via
   `db.sqlite3`/`backup.json` in old commits, even though those files are
   untracked now. Treat both accounts as compromised until passwords are
   changed.
2. **Decide whether to scrub git history** (`git filter-repo` /
   `filter-branch` to purge the old `SECRET_KEY`, `db.sqlite3`, and
   `backup.json` blobs from every commit, followed by a force-push). This is
   destructive and rewrites shared history — the agent will not do this.
   Until it happens, the old `SECRET_KEY` and old password hashes remain
   fetchable by anyone who clones the repo and walks history.
3. If the old `SECRET_KEY` was ever used to sign real sessions or tokens in a
   deployed environment, treat all such sessions as invalidated once you
   rotate it.

## `manage.py check --deploy` (Task 8)

With local `DJANGO_DEBUG=True`, `check --deploy` reports 6 warnings
(HSTS, SSL redirect, secure cookies, DEBUG itself) -- all expected in dev,
since settings.py only turns those on when `DEBUG=False` (Task 1).

Re-run with `DJANGO_DEBUG=False` and only one remains:

- `security.W019`: `X_FRAME_OPTIONS` is `SAMEORIGIN`, not `DENY`. This is
  intentional (Task 3) so the app can still frame itself; revisit if that's
  no longer needed before a real deploy.

Re-check this whole list once real production env vars are in place for
Phase 2 -- it should be run again with the actual deployment `DEBUG=False`
config, not just a local override.
