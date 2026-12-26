# Operations

Detailed guide for running the server: the ways to install it, operation, the official
service on a Strato V-Server, and the full configuration. The short path is in the
[README](../README.md).

## Ways to run it

Every release `vX.Y.Z` publishes the image `ghcr.io/feoren/hangar-server:X.Y.Z` (amd64, arm64)
and, on the GitHub release page, `install.sh`, `docker-compose.yml`, the static binaries
`hangar-server-X.Y.Z-BUILD-x86_64-linux-musl` and `hangar-server-X.Y.Z-BUILD-aarch64-linux-musl`,
and `SHA256SUMS`. `BUILD` is the build number that the server shows after its version (up to 0.9.0
there was none); tags and image tags do without it.

### Install script (empty Linux server)

```sh
curl -fsSL https://github.com/feoren/hangar-team-server/releases/latest/download/install.sh | sudo sh
```

It asks for the domain, your e-mail address and the way (`docker` or `native`), generates
`SERVER_SECRET`, starts the server, creates the first team and prints the sign-in link. Options
after `sh -s --`: `--docker`, `--native`, `--version X.Y.Z`. Unattended: `HANGAR_DOMAIN`,
`HANGAR_EMAIL`, `HANGAR_TEAM`, `HANGAR_MODE`, `HANGAR_YES=1` (install Docker or Caddy without
asking), `HANGAR_SKIP_CADDY=1` (native, own reverse proxy), `HANGAR_PORT` (native, local port,
default 8080). Running it again updates to the script's version and keeps settings and data. If
a first installation stops halfway (port in use, no network), fix the cause and run it again: it
continues with the same settings and creates the team only once. Values in `.env` that contain
`$`, `\` or `"` belong in single quotes, so that systemd and the admin command read them alike.

| | Docker way | Native way |
| --- | --- | --- |
| Files | `/opt/hangar-server/` (`.env`, `docker-compose.yml`) | `/etc/hangar-server/.env`, binary in `/usr/local/lib/hangar-server/` |
| Data | volume `hangar-server_team-data` | `/var/lib/hangar-server` |
| HTTPS | Caddy container | Caddy from its apt repository (`/etc/caddy/hangar-server.caddy`); a customised `Caddyfile` only gets an `import` line |
| Admin commands | `cd /opt/hangar-server && docker compose run --rm server teams` | `sudo hangar-server teams` |
| Logs | `docker compose logs -f server` | `journalctl -u hangar-server -f` |
| Restart | `docker compose restart server` | `systemctl restart hangar-server` |
| Apply a changed `.env` | `docker compose up -d` (a restart keeps the old values) | `systemctl restart hangar-server` |

The native service runs as the system user `hangar-server`, listens on `127.0.0.1:8080` only and
is hardened by systemd (`ProtectSystem=strict`, `NoNewPrivileges`, 512 MiB memory limit). If ports
80 and 443 already belong to another web server, the script leaves Caddy out and prints what the
reverse proxy needs: upstream `http://127.0.0.1:8080`, WebSocket upgrades on `/v1/live`, long
timeouts, `X-Forwarded-For` set to the client address (see "Image only" below).

Removing a native installation: `systemctl disable --now hangar-server`, then delete
`/etc/systemd/system/hangar-server.service`, `/usr/local/bin/hangar-server`,
`/usr/local/lib/hangar-server`, `/etc/hangar-server`, `/etc/caddy/hangar-server.caddy` (and its
`import` line), the user `hangar-server` and, only if the data is no longer needed,
`/var/lib/hangar-server`.

### Docker Compose or Portainer stack

`docker-compose.yml` is self-contained: the published image plus Caddy, whose configuration is
part of the file. It needs only `PUBLIC_URL` and `SERVER_SECRET`, from a `.env` next to it or as
stack variables in Portainer:

```sh
curl -fsSLO https://github.com/feoren/hangar-team-server/releases/latest/download/docker-compose.yml
(umask 077 && printf 'PUBLIC_URL=https://team.example.org\nSERVER_SECRET=%s\n' "$(openssl rand -hex 32)" > .env)
docker compose up -d
```

`PUBLIC_URL` has no trailing slash, since Caddy uses it as the site address. Docker Compose 2.24
or newer is needed (optional `env_file`). The DNS name must point to the host
and ports 80 and 443 must be free; the server listens only inside the Compose network. Further settings from [.env.example](../.env.example) go into the
same `.env`. `HANGAR_VERSION` in `.env` pins another image version. To build from this checkout
instead: `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`.
Swarm (`docker stack deploy`) is not supported.

### Unraid

The template `unraid/hangar-server.xml` runs the image as `99:100` (Unraid's `nobody:users`),
read-only, without capabilities and with a 512 MiB memory limit, and keeps the data in
`/mnt/user/appdata/hangar-server`, which must belong to `99:100` before the first start. It
publishes port 8080 for the reverse proxy and presets `IDENTITY=local` and `TRUST_PROXY=true`;
mail and SMTP settings are under "Show more settings". The steps are in the
[README](../README.md#unraid). The template is not listed in Community Applications; users
place it under `/boot/config/plugins/dockerMan/templates-user/`. Its image tag is a fixed
version like everywhere else (there is no `latest` tag), so an update means changing the tag
under Edit. Admin commands: `docker exec hangar-server hangar-server teams`; the image has no
shell, so Unraid's Console menu does not work.

With `TRUST_PROXY=true`, anyone who reaches port 8080 directly can pick the address the limits
count; keep the port inside the LAN (or set `TRUST_PROXY=false` when no proxy is in front).

### Image only (own reverse proxy)

For Plesk, Portainer containers, a NAS or any host with HTTPS already in place:

```sh
docker run -d --name hangar-server --restart unless-stopped \
  -p 127.0.0.1:8080:8080 -v hangar-data:/data \
  -e IDENTITY=local -e PUBLIC_URL=https://team.example.org \
  -e SERVER_SECRET="$(openssl rand -hex 32)" -e TRUST_PROXY=true \
  ghcr.io/feoren/hangar-server:<version>
```

Point the proxy at `http://127.0.0.1:8080` with WebSocket upgrades and long timeouts. With
`TRUST_PROXY=true` the server takes the client address from the last `X-Forwarded-For` entry, so
the proxy must set that header itself (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`,
or `$proxy_add_x_forwarded_for`; Caddy and Traefik do it on their
own). A proxy that passes a client's header on unchanged lets anyone pick their address and
bypass every per-address limit. The same holds for other users of the machine itself: whoever
can reach `127.0.0.1:8080` directly sets the header as they like, so on a host shared with
people you do not trust keep the port away from them (the Docker setup does: the server has no
published port). Admin commands: `docker exec hangar-server hangar-server teams`.

## Operation

- **Data:** `hangar-team.db` (+ `-wal`, `-shm`), when self-hosting also `ticket-signing.key`,
  and with `MAIL_TRANSPORT=log` the `mail/` folder, all in `DATA_DIR` (`/data` in the image).
- **Checking:** `hangar-server doctor` checks the domain, HTTPS, WebSocket, mail, permissions,
  database, licenses and backups and names what to do; it changes nothing and exits with 1 on an
  error. `hangar-server test-mail <address>` sends one mail and shows the mail server's answer.
- **Status page:** `/status` shows version, last backup, sizes and connections to the people in
  `ADMIN_EMAILS`. An account that only came from an invitation link has to sign in with a
  `login-link` or by mail once before it counts.
- **New versions:** once a day the server asks `github.com` for the newest release (one request
  without any data about the server) and shows it in the log, on `/status` and in `doctor`.
  `UPDATE_CHECK=false` turns it off. It never installs anything.
- **Backups:** automatic and `hangar-server backup <new directory>`, see [Backups](#backups). Reservations, the
  log position, undelivered `notify` messages and blocked devices are stored in the database and
  survive restarts; claims do not (clients resend them after `welcome`).
- **Migrations** run automatically on startup (`sqlx migrate`, embedded). A database migrated by
  an image built from a Windows checkout (CRLF) is accepted: a stored checksum that differs from
  the embedded migration only in line endings is corrected at startup (log: `checksum of an
  applied migration differed only in line endings; corrected`).
- **Shutdown:** SIGTERM closes live connections with 1012 and waits up to 10 s until they have
  ended and left their teams (Compose `stop_grace_period` and systemd `TimeoutStopSec` give
  20 s); the app reconnects.
- **Logs:** JSON on stdout, fine-grained control via `RUST_LOG`.
- **Monitoring:** `/health` from outside (uptime monitor) and `HEALTHCHECK` in the image.
- **Memory:** limited to 512 MiB (200 connections with up to 1 MiB read buffer each,
  docs/protocol.md); unused teams are unloaded after 10 min. Per team, claims take at most
  32 MiB and the replay window at most 4 MiB.
- **Housekeeping** (hourly): used ticket IDs after expiry, processed revocations after 30 days,
  transcripts after `TRANSCRIPT_RETENTION_DAYS` (in batches of 500, each a short write), and devices in `relay_devices` not seen for
  90 days (the table is only written, every `hello` refreshes it), device keys of removed members.

## Backups

`hangar-server backup <new directory>` copies the database and, when self-hosting,
`ticket-signing.key` while the server keeps running. The copy is one consistent state, is checked
before it gets its final name, and is readable for its owner only. Every backup needs a new
directory; the one above it must exist and be writable for the server's user. Backups made this way
are never deleted.

| Installed with | Command |
| --- | --- |
| Install script (Docker), Docker Compose | `cd /opt/hangar-server && docker compose run --rm -v /root/hangar-backup:/backup server backup /backup/$(date +%F)` |
| Install script (native) | `sudo hangar-server backup /var/backups/hangar-server/$(date +%F)` |
| Portainer, Docker image, Plesk | `docker run --rm -v <volume>:/data -v /root/hangar-backup:/backup ghcr.io/feoren/hangar-server:<version> backup /backup/$(date +%F)` |
| Unraid | `docker exec hangar-server hangar-server backup /data/backup-$(date +%F)`; it lands in `/mnt/user/appdata/hangar-server` |

Create the target once: `install -d -m 700 -o 65532 /root/hangar-backup` for Docker (the image's
user), `install -d -m 700 -o hangar-server /var/backups/hangar-server` for the native way.
`docker volume ls` shows the volume's name. Run the command daily with cron (a `%` in a crontab
must be written as `\%`) and copy the result to another machine. The settings (`.env`, with
`SERVER_SECRET` and the mail password) are not part of it; keep a copy of them too.

### Automatic backups

When self-hosting, the server makes such a copy itself once a day, in `backups/auto-<time>` in the
data directory, and keeps the newest seven. `BACKUP_INTERVAL_HOURS`, `BACKUP_KEEP` and
`BACKUP_DIR` change that (with `IDENTITY=official` it is off unless the interval is set). They help
after a mistake or a damaged database, not after a failed disk: copy them to another machine as
well, or point `BACKUP_DIR` to another disk (it must exist; a missing one is an error, not a new
folder; every server needs its own). `/status` and `doctor` show when the last one was made. Only directories named exactly
`auto-<time>` are ever deleted.

Each copy is as large as the database, and one more than `BACKUP_KEEP` exists for a moment: leave
that much space free, or lower the number. With the native way the service may write only to its
data directory; allow another `BACKUP_DIR` with `sudo systemctl edit hangar-server`:

```ini
[Service]
ReadWritePaths=/mnt/backup/hangar-server
```

### Restoring

Stop the server, then run `restore` with the directory of a backup or the name of an automatic one;
without an argument it lists those.

| Installed with | Commands |
| --- | --- |
| Install script (Docker), Docker Compose | `cd /opt/hangar-server && docker compose stop server`, `docker compose run --rm server restore <name>`, `docker compose start server` |
| Install script (native) | `sudo systemctl stop hangar-server`, `sudo hangar-server restore <name>`, `sudo systemctl start hangar-server` |
| Portainer, Docker image, Plesk, Unraid | stop the container, `docker run --rm --user <user> -v <volume or folder>:/data ghcr.io/feoren/hangar-server:<version> restore <name>`, start it again (`<user>`: `99:100` on Unraid, otherwise `65532`) |

A backup outside the data directory has to be mounted, e.g. `-v /root/hangar-backup:/backup` and
`restore /backup/2026-12-20`. The command refuses while the server runs, checks the backup first,
and refuses one from a newer version. What it replaces stays in `before-restore-<time>` in the
data directory; delete that yourself once everything works.

**Everything is then as it was at the time of the backup.** Whoever left a team, was demoted,
disconnected a device or deleted the account since is back: do it again.

## Running on a Strato V-Server

For the official service at `team-hangar.feoren.com` on a Strato V-Server with Docker.

### Prerequisites

- Debian or Ubuntu LTS with Docker Engine and the Compose plugin (`docker compose version`).
  Install following Docker's guide for the distribution (Docker's package repository, not the
  old `docker-compose`).
- Ports 80 and 443 (TCP, plus 443/UDP for HTTP/3) open: in the Strato firewall in the customer
  area (server login, firewall/security) **and**, if active, in `ufw`
  (`ufw allow 80/tcp`, `ufw allow 443/tcp`, `ufw allow 443/udp`). SSH with keys only.
  Port 8080 of the server stays closed; only Caddy is reachable from outside.
- DNS: `A` (and `AAAA` for IPv6) for `team-hangar.feoren.com` pointing to the server's IP. Caddy
  can only obtain the certificate once the name resolves.
- From the website: the relay's bearer token (`RELAY_REVOCATION_TOKEN`) and the public signing
  keys. The keys are served by `https://hangar.feoren.com/api/v1/keys`; they go into
  `TICKET_PUBLIC_KEYS` as `kid:base64url`, comma-separated. The response has the same shape as `GET /keys` in
  [account-api.md](account-api.md): `kid` and `x` of each key.

### Getting the image onto the server

The app's crates are kept as a fixed copy in `vendor/` (see [development.md](development.md)), so
the build needs neither the app repository nor GitHub, only crates.io for the remaining
dependencies.

Normally the server pulls the published image `ghcr.io/feoren/hangar-server:<version>`; only
`docker-compose.yml` and `.env` belong on the server. Without access to ghcr.io, build the image
locally and transfer it under the same name:

```sh
docker build -t ghcr.io/feoren/hangar-server:<version> .
docker save ghcr.io/feoren/hangar-server:<version> | ssh <server> docker load
```

### Setup and start

```sh
cp .env.example .env
chmod 600 .env
```

In `.env`, at least:

```
PUBLIC_URL=https://team-hangar.feoren.com
# Not used in official mode, but the Compose file asks for it: any random value.
SERVER_SECRET=<openssl rand -hex 32>
IDENTITY=official
TICKET_AUDIENCE=hangar-relay
TICKET_PUBLIC_KEYS=<kid>:<base64url>[,<kid2>:<base64url>]
REVOCATION_URL=https://hangar.feoren.com/api/v1/team/revocations
RELAY_REVOCATION_TOKEN=<token from the website>
TRUST_PROXY=true
LOG_FORMAT=json
```

Then:

```sh
docker compose up -d
```

### Checking

```sh
curl -fsS https://team-hangar.feoren.com/health           # {"status":"ok","version":"..."}
docker compose ps                                          # both services "healthy"/"running"
docker compose logs -f --tail=100 server               # JSON lines, "server ready"
```

The log must not contain the warning `REVOCATION_URL missing`; errors while fetching the
revocation list appear as `revocation list not processed` with increasing intervals. Caddy
problems (certificate) are shown by `docker compose logs caddy`.

### Updates

```sh
# new version: HANGAR_VERSION=<version> in .env, or the docker-compose.yml of the release
docker compose pull && docker compose up -d --remove-orphans
docker image prune -f
```

Migrations run on startup. Connections are closed with 1012, and the app reconnects with its
cursor.

**Hangar Server is now Hangar Team Server (after 0.10.0):** the displayed name, the logo
and the address of the repository (`feoren/hangar-team-server`) changed; GitHub redirects the old
one. The image, the binary, the service, the folders and the data volume keep the name
`hangar-server`, so an update works as before. Version 0.10.0 itself no longer reports new versions,
because its daily check does not follow the redirect; update it once by hand.

**Coming from `hangar-team-server` (0.4.0 and earlier):** the project, the binary and the image
were renamed to `hangar-server`, and the Compose service `teamserver` is now `server`. Keep the
directory you cloned into, so the data volume keeps its name. The Compose file now pulls the
published image and carries the Caddy configuration itself: `TEAM_DOMAIN` and `Caddyfile` are no
longer used, and `PUBLIC_URL` and `SERVER_SECRET` must be in `.env`. Then
`docker compose up -d --remove-orphans`. Admin commands are now `docker compose run --rm server ...`.

### Restart behavior

- `restart: unless-stopped`: Docker starts both services again after a crash and after a server
  reboot.
- Reservations including timeouts, open release requests and cooldowns, the log position,
  undelivered `notify` messages and blocked devices are restored from the database. After the
  start, all holders count as disconnected: their timeouts run, with a warning beforehand.
- Clients whose cursor is at the stored head continue without a snapshot; older ones fetch a
  snapshot. The apps resend claims after `welcome`.
- Tickets do not remain valid across the interruption: the app fetches a new one from the
  website.

## Configuration

All keys with explanations are in [.env.example](../.env.example). The most important ones:

| Variable | Meaning |
| --- | --- |
| `IDENTITY` | `official` or `local` |
| `PUBLIC_URL` | own origin, required |
| `ROOT_REDIRECT` | optional: target for browser requests to `/` (308), e.g. `https://hangar.feoren.com/`; empty = a start page that says the server runs and, in self-hosting, names the address for the app |
| `TICKET_PUBLIC_KEYS` | `kid:base64url` of the ticket issuers; required with `official` |
| `TICKET_AUDIENCE` | required value for `aud`; empty = `hangar-relay` (official) or `PUBLIC_URL` (local) |
| `LICENSE_PUBLIC_KEYS` | the website's keys for license documents (self-hosting); empty = the built-in key of hangar.feoren.com |
| `SERVER_SECRET` | at least 32 characters (self-hosting) |
| `ADMIN_EMAILS` | self-hosting: addresses that may open `/status`, comma-separated |
| `SERVER_NAME` | self-hosting: name on the browser pages instead of "Hangar Team Server" |
| `BACKUP_INTERVAL_HOURS`, `BACKUP_KEEP`, `BACKUP_DIR` | automatic backups: default every 24 h, 7 kept, in `DATA_DIR/backups`; `0` hours = off |
| `UPDATE_CHECK` | default `true`: look for a new version once a day (self-hosting) |
| `MAIL_TRANSPORT` | `smtp`, `log`, `none` |
| `TRUST_PROXY` | `true` only behind a reverse proxy that sets `X-Forwarded-For` itself (Caddy does) |
| `REQUIRE_DEVICE_PROOF` | default `false`. `true` serves only apps of protocol version 3 and newer, which prove at every sign-in that they hold their device key; older apps get "update required". Turn it on once every member runs a version 3 app ([docs/protocol.md](protocol.md), "Proof of possession") |
| `REVOCATION_URL`, `RELAY_REVOCATION_TOKEN` | official: signed revocation list from the website, every 15 s ([docs/revocation-format.md](revocation-format.md)) |
| `MAX_CONNECTIONS`, `MAX_CONNECTIONS_PER_IP` | default 200 and 20; plan for about 2 MiB of memory per connection plus 64 MiB, the server warns at startup when the memory limit does not fit. Hangar holds one connection per shared project, and an office behind one address (NAT) shares the limit per address: raise `MAX_CONNECTIONS_PER_IP` when its apps and projects together need more than 20. After a restart 20 apps behind one address are back within seconds; a quarter of the limit may wait for its sign-in at once, the others retry |


## Self-hosting step by step

1. `IDENTITY=local`, `SERVER_SECRET`, `PUBLIC_URL`; mail via SMTP or `MAIL_TRANSPORT=none`.
2. Sign in the first person: in Hangar, enter **`<PUBLIC_URL>/api/v1`** as the server address
   (e.g. `https://team.example.org/api/v1`) and sign in (device flow). Under this single base,
   the server offers the same account API as hangar.feoren.com
   ([docs/account-api.md](account-api.md)); the ticket itself names the live channel
   `wss://<host>/v1/live`. The `/device` page asks for the email address. With `SIGNUP=invite`
   and no mail: run `docker compose run --rm server login-link admin@example.org` on the host
   and open the link. Connected devices are listed at `<PUBLIC_URL>/account/devices` (Hangar
   links to the page) and can be disconnected there. Teams, roles and invitations are managed at
   `<PUBLIC_URL>/teams`, the license at `<PUBLIC_URL>/account/license`. At `<PUBLIC_URL>/account` everyone downloads
   their data and deletes their account ([account-api.md](account-api.md)); without mail, give
   them a `login-link` first. Backups keep a deleted account until you delete them; after
   restoring an older backup, delete the account again.

   > **TLS is mandatory outside your own machine.** Hangar accepts `http`/`ws` only for
   > `127.0.0.1`, `localhost` and `[::1]`. On a LAN or the internet, the server needs a
   > certificate, for example via the bundled Caddy (Let's Encrypt) or Caddy with
   > `tls internal` and your own CA on the machines in the LAN; `PUBLIC_URL` then starts with
   > `https://`.
3. Create a team and invite people, most easily on the host (Hangar has no invite button when
   self-hosting; native way: `sudo hangar-server` instead of `docker compose run --rm server`):

   ```sh
   docker compose run --rm server create-team admin@example.org Engineering
   docker compose run --rm server invite Engineering anna@example.org          # member
   docker compose run --rm server invite Engineering ben@example.org admin
   docker compose run --rm server teams                                         # overview
   ```

   `create-team` creates the owner's account if needed and prints the team ID. `invite` takes
   the team ID or the exact name (only the ID if names are identical) and prints the invitation
   link; no mail is ever sent in this case. The link can be used once, is valid for 7 days and
   only for this address; calling it again renews the link and invalidates the old one. For an
   address without an account, opening and confirming it joins the team and signs that address
   in in the browser; then enter the same server address in Hangar, sign in, confirm the code.
   An address that already has an account must be signed in first (in the browser, or without
   mail via `login-link`) and then opens the link again: since the inviter gets the link, it
   never signs in an existing account. The server checks the seat limit on acceptance. Whatever a script uses further (link, team ID) is the last line on stdout.
   Without a license, the server is for one person (the owner): `invite` refuses with a hint at
   the license instead of printing a link (step 4). Without mail, pass the link on only to the
   invited person: whoever opens it first gets the new account. Should someone report their link
   as already used, give them `login-link` for their address; its first use ends every session
   the account had before.

   Via the API, the same is done with `POST /v1/teams` and `POST /v1/teams/{team}/invitations`;
   without mail, the API returns the link to the admin.
4. Teams need a license: without one, the server runs for one person (private use). Buy a Team
   plan with the seats you need on hangar.feoren.com, download the license document in your
   account and place it on the server, most easily on the host:

   ```sh
   docker compose run --rm -T server license - < hangar-license-2026-11-17.txt
   ```

   The command reads the file from stdin (`-`) or from a path inside the container, verifies it
   against `LICENSE_PUBLIC_KEYS`, creates the account of the address named in the license if
   needed and stores the license for it; running it again with a new file replaces the old one.
   Via the API, the signed-in owner does the same with `PUT /v1/license`. Seats apply to all
   teams of this owner. When a license expires or is removed, nothing is deleted: everyone who
   already joined keeps access, only new people are refused (`license_required`) until a valid
   license is stored again.
