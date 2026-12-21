# yk-portal deployment guide

How to install yk-portal on Ubuntu 26.04 LTS, from its Debian package or
from source, put it behind a reverse proxy, run it under systemd, check it,
upgrade it and go back (spec §49; addendum §20, §21). The
[README](../README.md) has the commands, the audit log and backups in detail.

| What | Where |
|---|---|
| The code, root's | `/opt/yk-portal`: the package's Python environment; or, installed from source, one directory per installation, `releases/VERSION-TIME`, and `current` → the one in use |
| The `yk-portal` command | `/usr/bin/yk-portal` (the package) or `/usr/local/bin/yk-portal` (from source) |
| Configuration and master key | `/etc/yk-portal/` |
| The SQLite database | `/var/lib/yk-portal/` |
| Backups | `/var/backups/yk-portal/` |
| The service | `yk-portal.service`, running `yk-portal serve` (gunicorn) as `yk-portal` |
| Logs | the system journal: `journalctl -u yk-portal`, `journalctl -t yk-portal-audit` |

The application listens on `127.0.0.1:8000` for the reverse proxy, which
terminates TLS (spec §3, §32). Files in the repository: `packaging/deb/`,
`deploy/install`, `deploy/yk-portal.service`, `deploy/nginx/`,
`config.example.toml`.

## Prerequisites

Ubuntu 26.04 LTS on amd64. The package needs nothing more: apt installs what
it depends on, such as Ubuntu's Python 3.14 and `libpq5`.

Installing from source needs Ubuntu's Python (3.14.4 or newer), `libpq5` for
PostgreSQL, and [uv](https://docs.astral.sh/uv/) 0.14.0 or newer, installed
for root:

```bash
sudo apt install python3 libpq5 curl
curl -LsSf https://astral.sh/uv/0.14.0/install.sh | sudo env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh
```

uv installs the locked dependencies only; the system's Python, so Ubuntu's
security updates apply to it. With PostgreSQL, psycopg's C implementation
makes backups and restores about 1.5 times as fast (addendum §20.6); it is
built at install time and needs:

```bash
sudo apt install build-essential python3-dev libpq-dev
```

## Install

Install the package, or from source: not both, as each uses `/opt/yk-portal`
and refuses to go over the other.

### From the package

Download `yk-portal_VERSION-1_amd64.deb` and `SHA256SUMS` from the
[releases](https://github.com/robert-patrick-texas/yk-portal/releases),
check them, and install:

```bash
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify yk-portal_1.0.0-1_amd64.deb --repo robert-patrick-texas/yk-portal
sudo apt install ./yk-portal_1.0.0-1_amd64.deb
```

`gh attestation verify` checks that the release workflow built the file from
the repository (see [Releases](#releases)). The package installs yk-portal in
`/opt/yk-portal`, a Python environment with the locked dependencies and
psycopg's C implementation; `/usr/bin/yk-portal`; `yk-portal.service` in
`/usr/lib/systemd/system`; and this guide, the changelog and the nginx
examples in `/usr/share/doc/yk-portal`. It creates the `yk-portal` service
account (no login shell), `/etc/yk-portal` (`root:yk-portal`, 0750),
`/var/lib/yk-portal` and `/var/backups/yk-portal` (`yk-portal`, 0700), and
`/etc/yk-portal/config.toml` from the example (`root:yk-portal`, 0640). It
starts nothing: configure yk-portal, then start the service, as below.

### From source

From the release's source tree (a checkout or an unpacked archive), as root:

```bash
sudo deploy/install                  # SQLite
sudo deploy/install --postgresql-c   # PostgreSQL, with psycopg's C implementation
```

`deploy/install` creates the `yk-portal` service account (no login shell),
`/etc/yk-portal` (`root:yk-portal`, 0750), `/var/lib/yk-portal` and
`/var/backups/yk-portal` (`yk-portal`, 0700), installs the release into a new
directory, `/opt/yk-portal/releases/VERSION-TIME` (such as
`0.1.0-20261019T053000Z`), points `current` and `/usr/local/bin/yk-portal` at
it, and installs `yk-portal.service`. A first install also copies
`config.example.toml` to `/etc/yk-portal/config.toml` (`root:yk-portal`,
0640). It never changes the configuration, the master key or the database,
and never starts or stops the service: a running service keeps the release it
started with, until it is restarted. Run it again at any time to repair an
installation: it installs a fresh copy and switches to it.

## Configure

```bash
sudoedit /etc/yk-portal/config.toml   # public_base_url, and [database] for PostgreSQL
```

Only settings needed before the database is reachable are in the file
(addendum §3.5); timeouts, the portal name and the sign-in limits are on the
admin settings page. `public_base_url` is the address users browse to, such as
`https://yk-portal.example.com`, or a path of a site
(`https://www.example.com/yk`, see [Under a path](#under-a-path)).
`trusted_proxy_addresses` lists the reverse proxy's addresses; the default,
`127.0.0.1` and `::1`, is right for a proxy on the same server.

The master key encrypts the stored YubiKey secrets and the backups (spec
§22.4). Create it once and keep a copy somewhere safe, apart from the backups:

```bash
sudo yk-portal master-key-create                    # /etc/yk-portal/master.key, mode 0600
sudo chown yk-portal:yk-portal /etc/yk-portal/master.key
```

### SQLite

Nothing more to do: the database is `/var/lib/yk-portal/yk-portal.sqlite3`.

### PostgreSQL

Give yk-portal a role of its own that owns its database and has no other
privileges, and a UTF-8 database with the `C.UTF-8` locale (addendum §18.2):

```bash
sudo -u postgres psql <<'SQL'
CREATE ROLE yk_portal LOGIN;
CREATE DATABASE yk_portal OWNER yk_portal
    ENCODING 'UTF8' LOCALE 'C.UTF-8' TEMPLATE template0;
REVOKE ALL ON DATABASE yk_portal FROM PUBLIC;
SQL
sudo -u postgres psql -c '\password yk_portal'   # prompts, so it stays out of shell history
```

Put the password in a passfile only the service account can read, and name it
in the connection string, with TLS across the network:

```bash
sudo install -m 0600 -o yk-portal -g yk-portal /dev/null /etc/yk-portal/pgpass
sudoedit /etc/yk-portal/pgpass   # one line: db.example.com:5432:yk_portal:yk_portal:PASSWORD
```

```toml
[database]
backend = "postgresql"
postgres_dsn = "host=db.example.com dbname=yk_portal user=yk_portal sslmode=verify-full sslrootcert=/etc/yk-portal/db-ca.crt passfile=/etc/yk-portal/pgpass"
```

On the same server, peer authentication over the Unix socket needs no
password: name the role after the service account (`CREATE ROLE "yk-portal"
LOGIN`, owning the database) and use `postgres_dsn = "dbname=yk_portal
user=yk-portal"`.

### The database and the first admin

```bash
sudo -u yk-portal yk-portal migrate
sudo -u yk-portal yk-portal database-status
sudo -u yk-portal yk-portal bootstrap-admin root   # prints a temporary password
```

Give the temporary password to the admin privately; they sign in with it,
then add their YubiKey and choose its PIN.

## Start the service

```bash
sudo systemctl enable --now yk-portal
systemctl status yk-portal
curl -s http://127.0.0.1:8000/health/ready        # {"status": "ready"}
```

`yk-portal serve` runs gunicorn with the configured number of workers
(`[application] workers`, 4 by default) and tells systemd once it listens. It
loads the application before starting the workers, so a missing master key
or a wrong setting stops it at once, with the reason in
`journalctl -u yk-portal`; systemd tries again 5 times in 2 minutes, then
leaves it failed. Once fixed: `sudo systemctl reset-failed yk-portal`, then
start it.

The unit runs the service as `yk-portal` in a sandbox: no privileges, a
read-only system, no home directories, its own `/tmp` and `/dev`, only the
network families it needs, and writes only to `/var/lib/yk-portal`.
`systemd-analyze security yk-portal` rates it 1.1, "OK". The commands
(`sudo -u yk-portal yk-portal ...`) run outside it, as the same account.

## Reverse proxy

The proxy terminates TLS with the enterprise's certificate, redirects HTTP to
HTTPS, sends the client's address in `X-Forwarded-For` and the scheme in
`X-Forwarded-Proto`, limits request sizes and the rate of sign-ins, and
proxies to `listen_address:listen_port` only (spec §32). yk-portal sets the
security headers and the caching of every response itself: the proxy
shouldn't add them as well.

yk-portal believes `X-Forwarded-For` and `X-Forwarded-Proto` only from the
addresses in `trusted_proxy_addresses`. A request from anywhere else can't
say it came over HTTPS: it is redirected to `public_base_url`.

### nginx, on a host name of its own

[`deploy/nginx/yk-portal.conf`](../deploy/nginx/yk-portal.conf) is a whole
configuration for `https://yk-portal.example.com`:

```bash
sudo install -m 0644 deploy/nginx/yk-portal.conf /etc/nginx/conf.d/yk-portal.conf
sudoedit /etc/nginx/conf.d/yk-portal.conf   # server_name, ssl_certificate, ssl_certificate_key
sudo nginx -t && sudo systemctl reload nginx
```

It limits sign-in attempts to 10 a minute per client address (bursts of 10),
before yk-portal's own limit on failed sign-ins (addendum §20.4), refuses
bodies over 256 KiB, and answers 404 for `/health/`, which is for local
monitoring.

### Under a path

yk-portal can be published under a path of an existing site, such as
`https://www.example.com/yk/` (addendum §20.2): set `public_base_url =
"https://www.example.com/yk"`. The proxy strips the path before passing the
request on, and yk-portal puts it back in its links, redirects and cookies.
[`deploy/nginx/yk-portal-path.conf`](../deploy/nginx/yk-portal-path.conf) has
the two parts: one for the `http { }` context, one to include in the site's
`server { }` block.

yk-portal then shares the site's origin, so script on any page of the site
can read yk-portal's pages with the user's session. Publish it under a path
only on a site whose other pages are trusted as much; a host name of its own
keeps it apart. Under a path, yk-portal sends no HSTS header, since its policy
would be the whole site's: the site's own applies.

### Other proxies

Caddy and Apache work the same way: proxy to `127.0.0.1:8000`, set
`X-Forwarded-For` to the client's address (replacing what the client sent)
and `X-Forwarded-Proto` to `https`, keep the `Host` header, and for a path,
strip it. Caddy's `reverse_proxy` sets the forwarded headers itself.

## Check it

```bash
curl -s http://127.0.0.1:8000/health/live         # the process answers
curl -s http://127.0.0.1:8000/health/ready        # it can serve: database, migrations, master key
sudo -u yk-portal yk-portal database-status
sudo -u yk-portal yk-portal check --deploy        # Django's own checks of the settings
curl -sI https://yk-portal.example.com/login/     # Content-Security-Policy, Strict-Transport-Security, ...
```

`/health/ready` answers 503 with the failed checks' names (`database`,
`migrations`, `master key`), never a value from the configuration;
`journalctl -u yk-portal` has the reasons. The health checks answer any host
name, so monitoring can ask `127.0.0.1:8000` directly.

## Backups

`backup-create` runs while yk-portal runs; see the README, "Backup and
restore", for a nightly cron job, verifying and restoring. Keep a copy of
`/etc/yk-portal/master.key` apart from the backups: a backup can't be read
without it.

## Upgrade

### The package

```bash
sudo apt install ./yk-portal_1.0.1-1_amd64.deb
```

Before any file changes, the upgrade stops `yk-portal.service` if it runs and
backs the database up into `/var/backups/yk-portal`, with the version still
installed. Then it installs the new version, migrates the database, checks
it (`yk-portal database-status`), and starts the service again if it was
running. The database must be reachable.

- If the backup fails, the upgrade stops there and nothing changes; the
  service runs again. Fix what the message says, such as a full disk, and
  upgrade again; or upgrade without the backup:
  `sudo YK_PORTAL_UPGRADE_BACKUP=no apt install ./yk-portal_1.0.1-1_amd64.deb`.
- If the migration, the check or the start fails, the new version is
  installed but not configured, and the service doesn't run. Fix what the
  message says, then `sudo dpkg --configure -a` finishes the upgrade; or go
  back with the backup made before it (next section).

A reinstall does the same. Each one leaves a backup in
`/var/backups/yk-portal`: remove the old ones as your retention policy says.

### From source

1. Back up, with the version still installed (a backup is made from a
   database with all of its version's migrations):
   ```bash
   sudo -u yk-portal yk-portal backup-create /var/backups/yk-portal
   ```
2. Install the new release from its source tree. The service keeps running
   the release it started with:
   ```bash
   sudo deploy/install                # with --postgresql-c if installed with it
   ```
3. Stop, migrate, start:
   ```bash
   sudo systemctl stop yk-portal
   sudo -u yk-portal yk-portal migrate
   sudo systemctl start yk-portal
   curl -s http://127.0.0.1:8000/health/ready
   ```

Do steps 2 and 3 together. In between, the `yk-portal` command is already the
new release's while the database isn't migrated yet: a backup from cron is
refused ("isn't fully migrated"), and a restart of the service would start
the new release, which `/health/ready` reports as `migrations` until step 3.

`ls /opt/yk-portal/releases` lists the releases installed; remove old ones
with `sudo rm -r /opt/yk-portal/releases/VERSION-TIME` once they're no longer
needed for going back, never the one `current` points at.

## Go back to the previous release

A database migrated by the new release can't be used by the old one, and a
backup restores only with the release that made it (addendum §19.5). So go
back with the backup made before the upgrade, which the package's upgrade
made in `/var/backups/yk-portal`, into an empty database. Stop the service
and move the database away. SQLite:

```bash
sudo mv /var/lib/yk-portal/yk-portal.sqlite3 /var/lib/yk-portal/yk-portal.sqlite3.new-release
sudo rm -f /var/lib/yk-portal/yk-portal.sqlite3-wal /var/lib/yk-portal/yk-portal.sqlite3-shm
```

PostgreSQL: `DROP DATABASE yk_portal` and create it again as in
[PostgreSQL](#postgresql). Then install the previous release, which migrates
the empty database. The package:

```bash
sudo apt install --allow-downgrades ./yk-portal_1.0.0-1_amd64.deb
```

From source:

```bash
ls /opt/yk-portal/releases                                    # the previous one, VERSION-TIME
sudo ln -sfn releases/VERSION-TIME /opt/yk-portal/current
sudo -u yk-portal yk-portal migrate
```

Then restore and start:

```bash
sudo -u yk-portal yk-portal backup-restore /var/backups/yk-portal/yk-portal-YYYYMMDDTHHMMSSZ.backup
sudo systemctl start yk-portal
```

An older package installed over the newer database stops before it starts
the service: "the database isn't ready", because the database is newer than
the release. Move the database away as above, then
`sudo dpkg --configure -a`.

Changes made since the backup are lost, and the counters of YubiKeys used
since are behind: move them forward from radiator-yubikey (README, "Backup
and restore").

## Remove

```bash
sudo apt remove yk-portal   # stops and disables the service, removes /opt/yk-portal
sudo apt purge yk-portal    # also /etc/yk-portal/config.toml
```

Neither removes the master key, the database, the backups or the
`yk-portal` account, which can't be made again: remove `/etc/yk-portal`,
`/var/lib/yk-portal` and `/var/backups/yk-portal` yourself once they're no
longer needed. A PostgreSQL database stays where it is.

## From a source installation to the package

Back up, remove the installation from source (the configuration, the master
key, the database and the backups stay), install the package, migrate and
start:

```bash
sudo -u yk-portal yk-portal backup-create /var/backups/yk-portal
sudo systemctl disable --now yk-portal
sudo rm -r /opt/yk-portal /usr/local/bin/yk-portal /etc/systemd/system/yk-portal.service
sudo systemctl daemon-reload
sudo apt install ./yk-portal_1.0.0-1_amd64.deb
sudo -u yk-portal yk-portal migrate
sudo systemctl enable --now yk-portal
```

Back from the package to source: `sudo apt remove yk-portal`, then
`deploy/install`, which refuses to run while the package is installed.

## Files and permissions

| Path | Owner | Mode | Holds |
|---|---|---|---|
| `/etc/yk-portal/` | `root:yk-portal` | 0750 | |
| `/etc/yk-portal/config.toml` | `root:yk-portal` | 0640 | the configuration: no secrets |
| `/etc/yk-portal/master.key` | `yk-portal:yk-portal` | 0600 | the master key; yk-portal refuses a key others can read |
| `/etc/yk-portal/pgpass` | `yk-portal:yk-portal` | 0600 | the PostgreSQL password |
| `/var/lib/yk-portal/` | `yk-portal:yk-portal` | 0700 | the SQLite database (0600) |
| `/opt/yk-portal/` | `root:root` | 0755 | the code: the service can't change it |
| `/usr/lib/systemd/system/yk-portal.service` | `root:root` | 0644 | the package's unit (from source: `/etc/systemd/system/`) |
| `/var/backups/yk-portal/` | `yk-portal:yk-portal` | 0700 | backups (0600), by `backup-create` |

Every `yk-portal` command and the service create their files for the service
account alone (umask 077), whatever the umask of the shell or sudo. There is
no `/var/log/yk-portal`: the logs go to the journal.

## Building the package

The release workflow builds the package from a tag ([Releases](#releases)).
To build one from the working tree, in a disposable Ubuntu 26.04 container,
and check it:

```bash
docker build -f packaging/deb/Dockerfile --output dist .   # dist/yk-portal_VERSION-1_amd64.deb
lintian --fail-on error,warning dist/yk-portal_*.deb
lab/lab systemd-check --deb dist/yk-portal_1.0.0-1_amd64.deb
```

`packaging/deb/build` does the work, as root on a disposable system: it
installs yk-portal with uv into `/opt/yk-portal`, where the package puts it
(a Python environment can't be moved), compiling psycopg's C implementation
with Ubuntu's hardening flags, and packs it with the unit, the documents and
the maintainer scripts (`packaging/deb/preinst`, `postinst`, `prerm`,
`postrm`). `packaging/deb/lintian-overrides` says why lintian's other
complaints don't apply. `lab/lab systemd-check --deb` installs the package
under systemd and checks an upgrade, a failed backup, a database newer than
the package, removal and purge ([the lab](../lab/README.md)).

## Releases

1. Set the version in `pyproject.toml`, run `uv lock`, and add the version's
   section to `CHANGELOG.md` (`## 1.0.1 - YYYY-MM-DD`): its text becomes the
   release's notes.
2. Commit and push. The push runs the release workflow without the release
   (below). When that run has passed, tag the commit and push the tag:
   ```bash
   git tag -a v1.0.1 -m "yk-portal 1.0.1"
   git push origin v1.0.1
   ```

The tag starts `.github/workflows/release.yml`: every check on both backends,
and beside them the package built in an `ubuntu:26.04` container, lintian,
`lab/lab systemd-check --deb`; then the GitHub release with the package,
`SHA256SUMS` and a signed build provenance attestation. Each push to `main`
runs it too, and so does a run by hand (Actions, Release, Run workflow): it
then does everything but the release.

## Logs

| Log | Holds | Read it with |
|---|---|---|
| The service's | startup, readiness problems, request errors, warnings | `journalctl -u yk-portal` |
| The audit log's copy | every audit event, from the service and the commands | `journalctl -t yk-portal-audit` |

Requests are logged by the reverse proxy, which knows the clients' addresses;
gunicorn's own access log is off. Neither log ever holds a secret (spec §40).
`[logging] level` sets the service's level; the audit copy is written at any
level.

## Troubleshooting

| Symptom | Cause |
|---|---|
| The service stops at once, then is failed; `journalctl -u yk-portal` names the master key | `/etc/yk-portal/master.key` missing, unreadable by `yk-portal`, or readable by others; once fixed, `sudo systemctl reset-failed yk-portal` and start it |
| `/health/ready` says `migrations` | run `sudo -u yk-portal yk-portal migrate` |
| apt stops with "the backup failed, so the upgrade stops here" | the backup before the upgrade couldn't be made; nothing changed ([Upgrade](#the-package)) |
| apt stops with "the database couldn't be migrated", "isn't ready" or "didn't start"; dpkg says yk-portal is half-configured | fix what the message says, then `sudo dpkg --configure -a`; "isn't ready" after going back: [Go back](#go-back-to-the-previous-release) |
| `/health/ready` says `master key` after the key file changed | the service still uses the key it read: restart it |
| 400 Bad Request for every page | the browser's host name isn't `public_base_url`'s |
| The browser loops between redirects | the proxy doesn't send `X-Forwarded-Proto: https`, or its address isn't in `trusted_proxy_addresses` |
| "Form not accepted" on every form | the page wasn't served over HTTPS, or `public_base_url` differs from the address in the browser |
| The journal says a sign-in came "from a trusted proxy, without the client's address" | the proxy doesn't send `X-Forwarded-For`: failed sign-ins can't be limited per address |
| Everyone must wait after a few failed sign-ins anywhere | the proxy's address isn't in `trusted_proxy_addresses`, so every client looks like the proxy |
| An address must wait | 10 failed sign-ins from it within 15 minutes (the settings page); it waits until the oldest is 15 minutes old |
| 502 from the proxy | the service isn't running, or listens elsewhere than the proxy's upstream |
