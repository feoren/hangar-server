<p align="center">
  <img src="docs/images/logo.svg" alt="Hangar Team Server logo" width="96" height="96">
</p>

<h1 align="center">Hangar Team Server</h1>

<p align="center"><strong>Your team's own server for Hangar. Installed in minutes, end-to-end encrypted.</strong></p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#connect-hangar">Connect Hangar</a> ·
  <a href="#manage-your-server">Manage</a> ·
  <a href="#troubleshooting">Troubleshooting</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="https://hangar.feoren.com">Website</a>
</p>

<p align="center">
  <a href="https://github.com/feoren/hangar-team-server/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/feoren/hangar-team-server/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/feoren/hangar-team-server/releases/latest"><img alt="Latest beta release" src="https://img.shields.io/github/v/release/feoren/hangar-team-server?label=beta&color=d29922"></a>
  <a href="https://github.com/feoren/hangar-team-server/pkgs/container/hangar-server"><img alt="Docker image on ghcr.io" src="https://img.shields.io/badge/image-ghcr.io-2496ED?logo=docker&logoColor=white"></a>
  <a href="LICENSE"><img alt="License: Elastic 2.0" src="https://img.shields.io/badge/license-Elastic%202.0-blue"></a>
</p>

[Hangar](https://github.com/feoren/hangar) is the desktop app for running AI coding agents as a
team. Hangar Team Server connects the apps of your team: who is working on what, who has reserved
which task, which files an agent is changing, shared notes and decisions. Everything is
encrypted on the devices; the server stores and passes on data it cannot read.

- **Five ways to install:** one command on a Linux server, Docker Compose, Portainer, Unraid or
  the Docker image.
- **End-to-end encrypted:** the server holds no keys.
- **Small:** 1 GB of memory is enough; x86_64 and ARM64.
- **Managed in the browser:** teams, invitations, license and server status, in 12 languages.
- **Low maintenance:** updates take one command or one click, the server backs itself up every
  day, and `doctor` checks the installation and says what to do.
- **Free for one person;** teams need a license.

> [!TIP]
> **Most teams don't need their own server.** Hangar uses the official service at
> [hangar.feoren.com](https://hangar.feoren.com) out of the box, with nothing to set up. Run your
> own server when your team's data should stay on a machine you control.

> [!NOTE]
> **Beta.** Details can still change between versions. Back up your data before an update.

> [!NOTE]
> **New name.** Until version 0.10.0 this project was called Hangar Server. The name, the logo and
> the address of this repository are new; old links lead here. The image, the commands and your
> folders are still called `hangar-server`, and an update works as before.

## Get started in three steps

1. **[Install the server](#install)** on your machine, the way that fits it.
2. **[Connect Hangar](#connect-hangar):** enter `https://<your domain>/api/v1` in its settings and
   sign in.
3. **[Invite your team](#invite-your-team).**

## Install

**Before you start**, you need:

- A 64-bit Linux machine: a rented server (VPS), a home server, a NAS or Unraid.
- A **domain or subdomain** that points to it, such as `team.example.org`. Hangar connects to a
  team server only via HTTPS, and the certificate needs a domain.

Then pick your way:

| Your machine | Way to install | Time |
| --- | --- | --- |
| Fresh Linux server (Debian or Ubuntu), nothing else on it | **[Install script](#install-script)** (recommended): one command, HTTPS included | 5 min |
| Linux with Docker, ports 80 and 443 free | **[Docker Compose](#docker-compose)**: one file, HTTPS included | 10 min |
| Portainer | **[Portainer](#portainer)**: paste one file as a stack | 10 min |
| Unraid | **[Unraid](#unraid)**: a template under Docker › Add Container | 15 min |
| Server that already has a reverse proxy (Nginx Proxy Manager, Traefik, Plesk, Synology, ...) | **[Docker image](#docker-image)**: one container behind your proxy | 10 min |

In all commands below, replace `team.example.org` with your domain and `you@example.org` with
your e-mail address.

### Install script

**You need:** a fresh Debian or Ubuntu server, your domain pointing to it, ports 80 and 443 open.

Run this on the server:

```sh
curl -fsSL https://github.com/feoren/hangar-team-server/releases/latest/download/install.sh | sudo sh
```

The script asks for your domain, your e-mail address and a team name. It sets up HTTPS,
starts the server, creates your team and prints your **sign-in link**.
**Next:** [connect Hangar](#connect-hangar).

<details>
<summary><strong>New to servers? The complete walkthrough</strong> (about 30 minutes, no prior knowledge)</summary>
<br>

**1. Rent a server.** Any hosting provider offers a "VPS" or "cloud server"; the smallest plan
with 1 GB of memory and Debian or Ubuntu is enough. You get its IP address (such as
`203.0.113.10`) and a password for the user `root`. If the provider has a firewall in its
customer area, open ports 22, 80 and 443 there.

**2. Point your domain to it.** At the provider of your domain, open the DNS settings and add:

| Type | Name | Value |
| --- | --- | --- |
| `A` | `team` (the first part of your subdomain) | the IP address of your server |

It usually takes effect within minutes. Check it in a terminal on your computer; the answer
must show your server's IP address:

```sh
nslookup team.example.org
```

**3. Sign in to the server.** Open a terminal (PowerShell on Windows, Terminal on macOS) and
type, with your server's IP address:

```sh
ssh root@203.0.113.10
```

Type `yes` when asked whether you trust the server, then the password from your provider. It
stays invisible while you type; that is normal.

**4. Install.** Paste the command (right click in PowerShell, Cmd+V on macOS) and press Enter:

```sh
curl -fsSL https://github.com/feoren/hangar-team-server/releases/latest/download/install.sh | sudo sh
```

| Question | Answer |
| --- | --- |
| Domain | your domain without `https://`, such as `team.example.org` |
| E-mail address | your own; you sign in with it and become the team admin |
| Team name | any name, or Enter for `Team` |
| `docker` or `native` | Enter; the suggestion fits your server |

If it offers to install Docker or Caddy, answer `y`. A few minutes later it prints `Done`, the
server address for Hangar and your sign-in link. Open your domain in the browser to check: the
page says **Hangar Team Server is running**.

If it stops with an error, fix the cause it names and run the same command again; it continues
where it stopped.

</details>

### Docker Compose

**You need:** Linux with Docker Compose 2.24 or newer, your domain pointing to it, ports 80 and
443 free. The file brings Caddy along, which gets the HTTPS certificate on its own.

```sh
mkdir -p /opt/hangar-server && cd /opt/hangar-server
curl -fsSLO https://github.com/feoren/hangar-team-server/releases/latest/download/docker-compose.yml
(umask 077 && printf 'PUBLIC_URL=https://team.example.org\nSERVER_SECRET=%s\n' "$(openssl rand -hex 32)" > .env)
docker compose up -d
docker compose run --rm server create-team you@example.org Team
docker compose run --rm server login-link you@example.org
```

The last line prints your **sign-in link**. **Next:** [connect Hangar](#connect-hangar).

### Portainer

**You need:** Portainer on a Linux host, your domain pointing to it, ports 80 and 443 free.

1. **Stacks › Add stack**, name it `hangar-server` and paste the content of
   [docker-compose.yml](https://github.com/feoren/hangar-team-server/releases/latest/download/docker-compose.yml).
2. Under **Environment variables** add:

   | Name | Value |
   | --- | --- |
   | `PUBLIC_URL` | `https://team.example.org` (no slash at the end) |
   | `SERVER_SECRET` | 64 random characters, for example from `openssl rand -hex 32` |

3. **Deploy the stack.** Then create your team and your sign-in link in a terminal on the host:

   ```sh
   docker exec hangar-server-server-1 hangar-server create-team you@example.org Team
   docker exec hangar-server-server-1 hangar-server login-link you@example.org
   ```

**Next:** [connect Hangar](#connect-hangar).

### Unraid

**You need:** a reverse proxy for HTTPS, such as Nginx Proxy Manager or SWAG from the Apps tab,
and your domain pointing to it.

1. Open the **Unraid terminal** (the `>_` icon at the top right) and paste:

   ```sh
   mkdir -p /mnt/user/appdata/hangar-server && chown 99:100 /mnt/user/appdata/hangar-server
   wget -qO /boot/config/plugins/dockerMan/templates-user/my-hangar-server.xml https://raw.githubusercontent.com/feoren/hangar-team-server/main/unraid/hangar-server.xml
   openssl rand -hex 32
   ```

   The last line prints your server secret. Copy it.
2. Go to **Docker › Add Container**, pick **hangar-server** under **Template**, fill in
   **Public address** (`https://team.example.org`) and **Server secret**, then click **Apply**.
3. In your reverse proxy, forward your domain to `http://<your Unraid IP>:8080` with a
   certificate and WebSockets on. In Nginx Proxy Manager: **Proxy Hosts › Add**, turn on
   **Websockets Support**, and on the **SSL** tab request a new certificate with **Force SSL**.
4. Back in the terminal, create your team and your sign-in link:

   ```sh
   docker exec hangar-server hangar-server create-team you@example.org Team
   docker exec hangar-server hangar-server login-link you@example.org
   ```

**Next:** [connect Hangar](#connect-hangar). Unraid's **Console** menu does not work for this
container (the image has no shell); use the terminal as above.

### Docker image

**You need:** Docker and a reverse proxy that already handles HTTPS for your domain.

```sh
(umask 077 && printf 'PUBLIC_URL=https://team.example.org\nSERVER_SECRET=%s\nIDENTITY=local\nTRUST_PROXY=true\n' \
  "$(openssl rand -hex 32)" > hangar-server.env)
docker run -d --name hangar-server --restart unless-stopped -p 127.0.0.1:8080:8080 \
  -v hangar-data:/data --env-file hangar-server.env ghcr.io/feoren/hangar-server:0.10.0
docker exec hangar-server hangar-server create-team you@example.org Team
docker exec hangar-server hangar-server login-link you@example.org
```

Then point your proxy at `http://127.0.0.1:8080`:

- Allow **WebSocket** upgrades, with long timeouts.
- Let the proxy set `X-Forwarded-For` to the client address itself (nginx:
  `proxy_set_header X-Forwarded-For $remote_addr;`). Otherwise clients could bypass the limits
  per address.
- Proxy in a Docker container itself? Leave out `-p ...`, put both containers in the same
  network (`--network <its network>`) and forward to `http://hangar-server:8080`.

The image is on [ghcr.io](https://github.com/feoren/hangar-team-server/pkgs/container/hangar-server)
for x86_64 and ARM64. **Next:** [connect Hangar](#connect-hangar).

## Connect Hangar

The same for every way of installing. Your **server address** is your domain with `https://` in
front and `/api/v1` at the end:

```text
https://team.example.org/api/v1
```

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/images/connect-hangar-light.png">
  <img alt="Hangar, Settings, Account: the server address https://team.example.org/api/v1 is entered next to the Apply button; below it, Test connection shows three green ticks: the account API answers, the relay answers with its version, the live connection works. The Sign in button is above." src="docs/images/connect-hangar-dark.png">
</picture>

1. In Hangar, open **Settings › Account** and unfold **Server address (self-hosting)**.
2. Enter your server address and click **Apply**.
3. Click **Test connection**. You should see three green ticks and the version of your server. If
   a check fails, Hangar names the cause; see also [Troubleshooting](#troubleshooting).
4. Click **Sign in**. Hangar shows a short code.
5. Open your **sign-in link** from the installation in the browser and confirm the same code.

The sign-in link works once and for one hour. A new one: `login-link you@example.org`, see
[Server commands](#server-commands).

## Invite your team

Open `https://<your address>/teams` in the browser, click your team and enter the e-mail
addresses under **Invite people**. Roles, removing people and open invitations are on the same
page. Or run on the server (start of the line as in [Server commands](#server-commands)):

```sh
<server command> invite Team anna@example.org
```

- Both show an **invitation link** (with mail set up, the server sends it itself). Send it to the
  person; it works once, for 7 days and only for that address.
- The person opens the link, enters the same server address in Hangar and signs in.
- In the command, add `admin` at the end for admin rights. Another team name goes in place of `Team`, in double
  quotes if it contains spaces.
- Inviting others needs a [license](#license).

## Manage your server

### In the browser

After signing in with your sign-in link, everything is a click away, in 12 languages:

| Page | What it is for |
| --- | --- |
| `/teams` | create teams, invite people, change roles, remove people, leave |
| `/account/license` | upload the license, see used seats and the end date |
| `/account/devices` | see and disconnect connected devices |
| `/account` | download your data, delete teams or the account |
| `/status` | version, last backup and connections; for the addresses in `ADMIN_EMAILS` (see [Settings](#settings)) |

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/images/browser-pages-light.png">
  <img alt="Two pages of the server in the browser. Left, the team Acme Robotics: 3 of 5 seats used, three members with their roles, an open invitation, and a form to invite people. Right, the license page: the license was saved, with the used seats, the end date and a field to upload a license file." src="docs/images/browser-pages-dark.png">
</picture>

### Server commands

The same and more works with commands on the server. Start each command with the line for your way of installing:

| Installed with | Start each command with |
| --- | --- |
| Install script (Docker) or Docker Compose | `cd /opt/hangar-server && docker compose run --rm server` |
| Install script (native) | `sudo hangar-server` |
| Portainer | `docker exec hangar-server-server-1 hangar-server` |
| Unraid or Docker image | `docker exec hangar-server hangar-server` |

| Command | What it does |
| --- | --- |
| `teams` | lists all teams and open invitations |
| `invite Team anna@example.org` | prints an invitation link (add `admin` for admin rights) |
| `login-link you@example.org` | prints a new sign-in link |
| `create-team you@example.org "Team name"` | creates another team |
| `license - < license.txt` | installs a license file (Docker: add `-T` after `run`, or `-i` after `exec`) |
| `doctor` | checks domain, HTTPS, WebSocket, mail, permissions, license and backups, and names what to do |
| `test-mail you@example.org` | sends a test mail and shows the answer of the mail server |
| `backup /backup/2026-12-20` | saves the data into a new folder, see [Backups](#backups) |
| `restore` | lists the automatic backups; with a name it brings one back (stop the server first) |

Example for the install script with Docker:
`cd /opt/hangar-server && docker compose run --rm server teams`.

Everyone can download their data, delete their own teams or delete their account in the browser
at `https://<your address>/account`.

### License

Without a license, the server runs for **one person** (private use): you alone, with all your
devices. For a team, buy a Team plan with the seats you need on
[hangar.feoren.com](https://hangar.feoren.com/pricing), download the license file in your
account under "Licence for your own server" and upload it at
`https://<your address>/account/license`. Or copy it to the server and install it there:

```sh
scp hangar-license.txt root@203.0.113.10:~/                                              # on your computer
cd /opt/hangar-server && docker compose run --rm -T server license - < ~/hangar-license.txt   # install script (Docker), Compose
sudo hangar-server license - < ~/hangar-license.txt                                         # install script (native)
docker exec -i hangar-server hangar-server license - < ~/hangar-license.txt                 # Unraid, Docker image
```

If a license runs out, nothing is deleted and nobody loses access; only new people cannot join.

### Updates

Data and settings stay, the database migrates itself, Hangar reconnects on its own. The
versions are listed under [Releases](https://github.com/feoren/hangar-team-server/releases).

| Installed with | Update |
| --- | --- |
| Install script | run the install command again |
| Docker Compose | set `HANGAR_VERSION=<version>` in `/opt/hangar-server/.env`, then `docker compose pull && docker compose up -d` |
| Portainer | set `HANGAR_VERSION` as a stack variable, then update the stack with **Re-pull image and redeploy** |
| Unraid | **Docker › hangar-server › Edit**, change the version at the end of **Repository** (such as `:0.10.0`), **Apply** |
| Docker image | `docker rm -f hangar-server`, then the same `docker run` with the new version; settings file and volume stay |

### Backups

The server saves its data once a day into the folder `backups` next to it and keeps the last
seven; `restore` brings one back. That does not help when the disk fails: once a week, save the
data into a folder of your own as well and copy it to another machine. With the install script (Docker) or Docker Compose:

```sh
install -d -m 700 -o 65532 /root/hangar-backup
cd /opt/hangar-server && docker compose run --rm -v /root/hangar-backup:/backup server backup /backup/$(date +%F)
```

The other ways and how to restore: [docs/operations.md](docs/operations.md#backups). Also keep
a copy of your settings (`.env`). Where the data itself is:

| Installed with | Your data |
| --- | --- |
| Install script (Docker), Docker Compose, Portainer | Docker volume `hangar-server_team-data` |
| Install script (native) | `/var/lib/hangar-server` |
| Unraid | `/mnt/user/appdata/hangar-server` (for example with the Appdata Backup plugin) |
| Docker image | Docker volume `hangar-data` |

### Settings

All settings are explained in [.env.example](.env.example). They live in
`/opt/hangar-server/.env` (install script with Docker, Compose), `/etc/hangar-server/.env`
(native), the stack variables (Portainer), **Edit › Show more settings** (Unraid) or
`hangar-server.env` (Docker image). Apply a change with `docker compose up -d`,
`sudo systemctl restart hangar-server`, a redeploy, **Apply**, or by creating the container
again.

- **Mail** is optional. Without it, the server prints invitation and sign-in links for you to
  pass on. To send them by mail, set `MAIL_TRANSPORT=smtp` and the `SMTP_*` settings.
- **Your status page:** `ADMIN_EMAILS=you@example.org` opens `/status` for you after signing in.
- **Your name on the pages:** `SERVER_NAME=Team Miller`.
- **New versions:** the server looks once a day on GitHub and tells you on `/status`;
  `UPDATE_CHECK=false` turns that off.
- **Older Hangar apps** keep working. Once everyone has updated, `REQUIRE_DEVICE_PROOF=true`
  asks older apps to update ([details](docs/operations.md)).

## Privacy: what the server sees

```mermaid
flowchart LR
  A["Hangar app (Anna)"] -- "HTTPS, encrypted content" --> S[("Your Hangar Team Server")]
  B["Hangar app (Ben)"] -- "HTTPS, encrypted content" --> S
  C["Hangar app (Chris)"] -- "HTTPS, encrypted content" --> S
```

| The server sees | The server never sees |
| --- | --- |
| who belongs to which team, and their devices | tasks and notes |
| who is connected, and when | file paths and changed lines |
| presence (active, idle, away) | status texts, decisions, transcripts |
| that two people work on the same file, as hashes | which file it is |
| who stored a note or decision, when, and its size | what it says |
| team names (they appear in invitations) | |

The encryption scheme is Hangar's own protocol and has not been externally audited yet. Read
[docs/security.md](docs/security.md) before using it with sensitive data.

## Troubleshooting

**Start here:** the command `doctor` ([Server commands](#server-commands)) checks the whole
installation and says what to do.

<details>
<summary><strong>"does not resolve yet", or no HTTPS certificate</strong></summary>
<br>

The domain does not point to the server yet, or a firewall at your provider blocks ports 80
and 443. Check with `nslookup team.example.org`, open the ports, wait a little and run the
install again.

</details>

<details>
<summary><strong>Port 80 or 443 is already in use</strong></summary>
<br>

Another web server runs on this machine. Use the [Docker image](#docker-image) behind it, or a
fresh server.

</details>

<details>
<summary><strong>Test connection: the relay does not answer, or the live connection fails</strong></summary>
<br>

Hangar shows the cause below the failed check:

- **"The forwarding to the relay is missing":** your reverse proxy passes on only a part of the
  domain. Forward the whole domain (`/`) to the server, not just `/api`.
- **The live connection fails:** your reverse proxy does not pass on WebSocket connections. Turn on
  WebSocket support for the domain (Nginx Proxy Manager: **Websockets Support**) and test again.

</details>

<details>
<summary><strong>The container stops right away: "unable to open database file"</strong></summary>
<br>

The server may not write to its data folder. On Unraid, run once in the terminal, then start the
container again:

```sh
chown -R 99:100 /mnt/user/appdata/hangar-server
```

A folder of your own instead of a Docker volume must belong to the user the container runs as
(`65532`, or `99:100` with the Unraid template).

</details>

<details>
<summary><strong>Is my server running? Where are the logs?</strong></summary>
<br>

Open your domain in the browser: the page says **Hangar Team Server is running**. For monitoring,
`https://team.example.org/health` answers `{"status":"ok",...}`. The latest log lines:

```sh
cd /opt/hangar-server && docker compose logs --tail 50 server   # install script (Docker), Compose
sudo journalctl -u hangar-server -n 50                          # install script (native)
docker logs --tail 50 hangar-server                             # Unraid, Docker image
```

</details>

Still stuck? Ask in the [Hangar discussions](https://github.com/feoren/hangar/discussions) and
include the error message.

## FAQ

<details>
<summary><strong>Which way should I choose?</strong></summary>
<br>

On a fresh rented server, the install script: it does everything, including HTTPS. On a machine
that already runs Docker, Portainer or Unraid, the matching way above. All ways run the same
server.

</details>

<details>
<summary><strong>Do I need Docker?</strong></summary>
<br>

No. On a server without Docker, the install script runs the server as a system service
(`native`). With Docker installed, it uses Docker. Both work the same for you.

</details>

<details>
<summary><strong>What does it cost?</strong></summary>
<br>

The software is free for one person. You pay for your server (the smallest plan is enough) and,
as soon as others join, a Team plan with seats on
[hangar.feoren.com](https://hangar.feoren.com/pricing).

</details>

<details>
<summary><strong>Can I run it without a domain?</strong></summary>
<br>

Not for a team: outside your own computer, Hangar connects only via HTTPS, and the certificate
needs a domain. A subdomain of a domain you already own is enough.

</details>

<details>
<summary><strong>Do I need a mail server?</strong></summary>
<br>

No. The server prints invitation and sign-in links, and you pass them on. You can add mail
later under [Settings](#settings).

</details>

<details>
<summary><strong>How do I remove the server?</strong></summary>
<br>

Back up your data first if you might need it again; this deletes the server and all its data.

- **Install script (Docker), Docker Compose:**
  `cd /opt/hangar-server && docker compose down --volumes && cd / && sudo rm -rf /opt/hangar-server`
- **Portainer:** delete the stack and the volume `hangar-server_team-data`.
- **Unraid:** **Docker › hangar-server › Remove**, then delete `/mnt/user/appdata/hangar-server`.
- **Docker image:** `docker rm -f hangar-server && docker volume rm hangar-data`
- **Install script (native):**

  ```sh
  sudo systemctl disable --now hangar-server
  sudo rm -f /etc/systemd/system/hangar-server.service /usr/local/bin/hangar-server
  sudo rm -rf /usr/local/lib/hangar-server /etc/hangar-server /var/lib/hangar-server
  sudo userdel hangar-server
  sudo systemctl daemon-reload
  sudo rm -f /etc/caddy/hangar-server.caddy
  sudo sed -i '\|import /etc/caddy/hangar-server.caddy|d' /etc/caddy/Caddyfile
  sudo systemctl reload caddy
  ```

  Caddy stays installed; `sudo apt remove caddy` removes it if nothing else uses it.

</details>

## Documentation

| Topic | Where |
| --- | --- |
| Operations in detail: configuration, backups, restarts | [docs/operations.md](docs/operations.md) |
| All settings | [.env.example](.env.example) |
| Security and threat model | [docs/security.md](docs/security.md) |
| HTTP routes and account API | [docs/http-api.md](docs/http-api.md), [docs/account-api.md](docs/account-api.md) |
| Protocol of the live channel | [docs/protocol.md](docs/protocol.md) |
| Building and testing | [docs/development.md](docs/development.md) |
| Contributing, CLA | [CONTRIBUTING.md](CONTRIBUTING.md), [CLA.md](CLA.md) |

## Help

- **Questions:** [Hangar discussions](https://github.com/feoren/hangar/discussions)
- **Bugs:** [open an issue](https://github.com/feoren/hangar-team-server/issues/new/choose)
- **What changed:** [release notes](https://github.com/feoren/hangar-team-server/releases)
- **Teams and seats:** [contact](https://hangar.feoren.com/contact?topic=teams)
- **Security vulnerabilities:** never publicly, see [SECURITY.md](SECURITY.md)

## License

[Elastic License 2.0](LICENSE): using, modifying and self-hosting for your own team are allowed.
Offering the server as a hosted service to others, or circumventing the seat and license check,
is not.

Copyright 2026 Feoren. The Hangar Team Server logo is Feoren's own work; the name and the logos are
not covered by the license, see [TRADEMARKS.md](TRADEMARKS.md). The licenses of the open
source crates inside are in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md), which also ships
in the image under `/licenses` and with every release.
