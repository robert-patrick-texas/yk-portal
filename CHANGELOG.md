# Changelog

What changed in each yk-portal release. Versions follow
[Semantic Versioning](https://semver.org/); the release workflow takes each
release's notes from its section here.

## Unreleased

- The documentation pages use the full width of their column. The text
  stopped short of it.
- An installation from source, and development, need uv 0.14.0 or newer;
  it was 0.13.1. The package needs no uv.
- The release workflow also runs on each push to `main`, without the
  release, so the commit to tag is checked before the tag. The package
  build runs beside the checks, and on `main` keeps uv's cache with
  psycopg's C build; a tag's build starts afresh.
- `scripts/check` runs the SQLite and PostgreSQL tests at the same time.
- `lab/systemd-check` reads the service's journal from a string, not a
  pipe. Through a pipe, an error in the journal could go unseen
  (shellcheck 0.12.0, SC2337).

## 1.1.0 - 2026-12-21

yk-portal now runs on Django 6.1, with the newest release of every
dependency, and is tested with PostgreSQL 19. With PostgreSQL, it now needs
PostgreSQL 15 or newer. To upgrade, install this release's package with apt,
as `docs/deployment.md` says: the package backs the database up and migrates
it.

- Django 6.1 (6.1.4) replaces the 5.2 long-term-support release, and every
  other dependency moves to its newest release, among them cryptography
  51.0.1, gunicorn 27.0.1 and psycopg 3.3.10. With PostgreSQL, yk-portal now
  needs PostgreSQL 15 or newer; it was 14.
- PostgreSQL 19: the release check and the lab run it (the `postgres:19`
  image), and the tests pass on it. yk-portal still needs PostgreSQL 15 or
  newer.
- The deployment guide and the build images install uv 0.14.0.
- The lab and the package build keep apt's and uv's downloads, and psycopg's
  C build, in Docker's build cache between builds. A lab build after a
  change took about 6 s instead of 8 s, and 6 s instead of 38 s with
  PostgreSQL's C implementation (one host, 2026-12-20).

## 1.0.0 - 2026-10-19

The first release. It meets the planning document's definition of a complete
MVP (spec §53), with the changes in the requirements addendum.

### Signing in

- A PIN followed by a YubiKey one-time password (Yubico OTP), checked by
  yk-portal itself, without YubiCloud. Each YubiKey has its own PIN. A
  replayed OTP is refused.
- Accounts are provisioning, active, locked or disabled. Three failed sign-ins
  (a setting), counted per YubiKey and per account, lock the account; an
  address with too many failed sign-ins waits.
- New accounts start with a temporary password, valid 72 hours (a setting),
  and onboard by adding a YubiKey; an admin may pre-provision one for the user
  to test at the first sign-in.
- Sessions are kept on the server: 20 minutes idle and 12 hours at most
  (settings), several at once.

### YubiKeys

- Users add, test, rename, disable and remove up to 10 YubiKeys, and set each
  one's PIN with an OTP from it.
- Private IDs and AES keys are encrypted with AES-256-GCM under a key derived
  from the master key. Admins reveal them only by an explicit action, after
  signing in again, and the reveal is audited.

### Administration

- Admin pages for accounts (create, edit, lock and unlock, disable and enable,
  reset to provisioning, temporary passwords, delete), their YubiKeys, groups
  and settings. Light and dark themes.
- An audit log of every sensitive action: unchangeable in the database, also
  written to the system journal, and searchable on an admin page.

### radiator-yubikey

- `radiator-export` writes accounts and YubiKeys in radiator-yubikey's
  `export` CSV format, PINs as SHA-512 crypt; `radiator-import` imports its
  export and moves OTP counters forward.

### Operations

- SQLite, the default, or PostgreSQL, with the same behavior;
  `database-status` checks the database.
- Encrypted backups (AES-256-GCM): `backup-create`, `backup-verify` and
  `backup-restore`.
- `yk-portal serve` runs under a sandboxed systemd unit, behind a reverse
  proxy that provides HTTPS, on a host name of its own or under a path of a
  site; health checks; security headers.
- A Debian package for Ubuntu 26.04 LTS (amd64), whose upgrade backs the
  database up, migrates it and starts the service again; or an installation
  from source with `deploy/install`.
