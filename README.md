<p align="center">
  <img src="docs/images/logo.svg" alt="Hangar Server logo" width="96" height="96">
</p>

<h1 align="center">Hangar Server</h1>

<p align="center"><strong>Your team's own server for Hangar. Easy to install, end-to-end encrypted.</strong></p>

<p align="center">
  <a href="https://hangar.feoren.com">Website</a> ·
  <a href="#install">Install</a> ·
  <a href="#step-by-step">Step by step</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="https://github.com/feoren/hangar-server/releases/latest">Releases</a>
</p>

<p align="center">
  <a href="https://github.com/feoren/hangar-server/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/feoren/hangar-server/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/feoren/hangar-server/releases/latest"><img alt="Latest beta release" src="https://img.shields.io/github/v/release/feoren/hangar-server?label=beta&color=d29922"></a>
  <a href="https://github.com/feoren/hangar-server/pkgs/container/hangar-server"><img alt="Docker image on ghcr.io" src="https://img.shields.io/badge/image-ghcr.io-2496ED?logo=docker&logoColor=white"></a>
  <a href="LICENSE"><img alt="License: Elastic 2.0" src="https://img.shields.io/badge/license-Elastic%202.0-blue"></a>
</p>

[Hangar](https://github.com/feoren/hangar) is the desktop app for running AI coding agents as a
team. This server connects the Hangar apps of your team: who is working on what right now, who
has reserved which task, which files an agent is changing, plus shared notes and the team's
decisions. Everything your team shares is encrypted on the device, so the server only stores
and passes on data it cannot read.

- **Install it your way.** One command on a Linux server, Docker Compose, Portainer, Unraid or
  the plain Docker image. The install script sets up HTTPS, creates your first team and prints
  your sign-in link.
- **End-to-end encrypted.** Tasks, notes and decisions are encrypted on each device, file paths
  reach the server only as hashes. The server holds no keys.
- **Small.** The smallest rented server with 1 GB of memory is enough, with or without Docker.
- **Little upkeep.** An update is one command or one click, the database updates itself, and
  Hangar reconnects on its own.
- **Free for one person.** Teams need a license for the seats they use.

> **Beta.** Hangar Server is in beta, like the Hangar app: details can still change between
> versions. Back up your data before an update (see [Running your server](#running-your-server)).

## Do I need this?

**Usually not.** Out of the box, Hangar uses the official service at
[hangar.feoren.com](https://hangar.feoren.com), where there is nothing to set up. Run your own
server when your team's data should stay on a machine you control.

| | Official service | Your own server |
| --- | --- | --- |
| Setup | none, just sign in | 10 to 30 minutes: install script, Docker Compose, Unraid or Docker image |
| Where the data lives | hangar.feoren.com | your server |
| Updates and backups | done for you | by you, one command each |
| Cost | see [pricing](https://hangar.feoren.com/pricing) | your server; for one person free, teams need a license |
| Content readable by the operator | no | no |

## Install

Pick the line that matches your machine. All ways run the same server; only the setup differs.

| You have | Take | Time |
| --- | --- | --- |
| A rented Linux server (VPS) with Debian or Ubuntu and nothing else on it | [**Install script**](#install-script): one command, sets up HTTPS for you | 5 minutes, or 30 with the [step-by-step guide](#step-by-step) |
| A machine with Docker or Portainer, ports 80 and 443 free | [**Docker Compose**](#docker-compose-or-portainer): one file, HTTPS included | 10 minutes |
| An Unraid server | [**Unraid**](#unraid): a template under Docker › Add Container | 15 minutes |
| A server that already has a reverse proxy with HTTPS (Nginx Proxy Manager, Traefik, Plesk, Synology and the like) | [**Docker image**](#docker-image): one container behind your proxy | 10 minutes |

Not sure? Rent the smallest VPS from any hosting provider and use the install script; the
[step-by-step guide](#step-by-step) walks you through it without any prior knowledge.

Every way needs a **domain or subdomain** (such as `team.example.org`) that points to your
machine: outside your own computer, Hangar connects only via HTTPS.

### Install script

On a fresh Debian or Ubuntu server whose domain already points to it, with ports 80 and 443
open:

```sh
curl -fsSL https://github.com/feoren/hangar-server/releases/latest/download/install.sh | sudo sh
```

The script asks for your domain, your e-mail address and a team name, sets up HTTPS (with
Docker, or as a system service without it), creates your first team and prints your sign-in
link. Then [connect Hangar](#connect-hangar).

### Docker Compose or Portainer

On any Linux machine with Docker, whose domain points to it and whose ports 80 and 443 are
free. The file brings Caddy along, which gets the HTTPS certificate on its own:

```sh
mkdir -p /opt/hangar-server && cd /opt/hangar-server
curl -fsSLO https://github.com/feoren/hangar-server/releases/latest/download/docker-compose.yml
printf 'PUBLIC_URL=https://team.example.org\nSERVER_SECRET=%s\n' "$(openssl rand -hex 32)" > .env
chmod 600 .env
docker compose up -d
docker compose run --rm server create-team you@example.org Team
docker compose run --rm server login-link you@example.org
```

Replace `team.example.org` with your domain and `you@example.org` with your address. The last
line prints your sign-in link. Then [connect Hangar](#connect-hangar). Docker Compose 2.24 or
newer is needed.

**Portainer:** Stacks › Add stack, paste the content of
[docker-compose.yml](https://github.com/feoren/hangar-server/releases/latest/download/docker-compose.yml)
and add two environment variables: `PUBLIC_URL` (your address with `https://`, no slash at the
end) and `SERVER_SECRET` (64 random characters, for example from `openssl rand -hex 32`). Then
create your team and sign-in link on the host:

```sh
docker exec <stack name>-server-1 hangar-server create-team you@example.org Team
docker exec <stack name>-server-1 hangar-server login-link you@example.org
```

### Unraid

You need a reverse proxy for HTTPS, such as Nginx Proxy Manager or SWAG from the Apps tab, and
a domain that points to it.

1. Open the Unraid terminal (the `>_` icon at the top right) and paste these three lines:

   ```sh
   mkdir -p /mnt/user/appdata/hangar-server && chown 99:100 /mnt/user/appdata/hangar-server
   wget -qO /boot/config/plugins/dockerMan/templates-user/my-hangar-server.xml https://raw.githubusercontent.com/feoren/hangar-server/main/unraid/hangar-server.xml
   openssl rand -hex 32
   ```

   The last line prints your server secret. Copy it.
2. Go to **Docker › Add Container** and pick **hangar-server** under **Template**. Fill in
   **Public address** (such as `https://team.example.org`, no slash at the end) and **Server
   secret** (the line you copied), then click **Apply**.
3. In your reverse proxy, forward your domain to `http://<your Unraid IP>:8080` with a
   certificate and WebSockets turned on. In Nginx Proxy Manager: Proxy Hosts › Add, turn on
   **Websockets Support**, and on the SSL tab request a new certificate with **Force SSL**.
4. Back in the terminal, create your team and your sign-in link:

   ```sh
   docker exec hangar-server hangar-server create-team you@example.org Team
   docker exec hangar-server hangar-server login-link you@example.org
   ```

Then [connect Hangar](#connect-hangar). Unraid's own **Console** menu does not work for this
container (it has no shell); use the terminal as above.

### Docker image

For a server whose reverse proxy already handles HTTPS:

```sh
printf 'PUBLIC_URL=https://team.example.org\nSERVER_SECRET=%s\nIDENTITY=local\nTRUST_PROXY=true\n' \
  "$(openssl rand -hex 32)" > hangar-server.env && chmod 600 hangar-server.env
docker run -d --name hangar-server --restart unless-stopped -p 127.0.0.1:8080:8080 \
  -v hangar-data:/data --env-file hangar-server.env ghcr.io/feoren/hangar-server:0.8.1
docker exec hangar-server hangar-server create-team you@example.org Team
docker exec hangar-server hangar-server login-link you@example.org
```

Forward your domain to `http://127.0.0.1:8080` and allow WebSocket upgrades with long
timeouts. The proxy must set `X-Forwarded-For` to the client address itself (nginx:
`proxy_set_header X-Forwarded-For $remote_addr;`); otherwise clients can bypass the limits per
address. If the proxy runs in a Docker container itself, leave out `-p ...`, put both
containers in the same Docker network (`--network <its network>`) and forward to
`http://hangar-server:8080`. The image is on
[ghcr.io](https://github.com/feoren/hangar-server/pkgs/container/hangar-server) for x86_64 and
ARM64. Then [connect Hangar](#connect-hangar).

## Step by step

The install script for beginners: no programming skills needed. Plan for about half an hour.
Click a step to open it.

**What you need**

- A small Linux server with Debian or Ubuntu. Rent one from any hosting provider as a "VPS" or
  "cloud server"; the smallest plan with 1 GB of memory is enough. The provider gives you its
  IP address (such as `203.0.113.10`) and a password for the user `root`.
- A domain or subdomain for it, such as `team.example.org`.
- Your own computer with Windows, macOS or Linux. Nothing else to install.

<details>
<summary><strong>Step 1: Point your domain to the server</strong></summary>
<br>

At the provider of your domain, open the DNS settings and add a new record:

| Type | Name | Value |
| --- | --- | --- |
| `A` | `team` (the first part of your subdomain) | the IP address of your server |

It usually takes effect within a few minutes. Check it in a terminal on your computer (step 2
shows how to open one); the last lines must show your server's IP address:

```sh
nslookup team.example.org
```

If your server provider has a firewall in its customer area, open ports 22, 80 and 443 there.

</details>

<details>
<summary><strong>Step 2: Sign in to the server</strong></summary>
<br>

Open a terminal: PowerShell on Windows, Terminal on macOS. Type this, with your server's IP
address, and press Enter:

```sh
ssh root@203.0.113.10
```

1. Type `yes` when it asks whether you trust the server.
2. Type the password from your provider. It stays invisible while you type; that is normal.

Everything you type from now on runs on the server. `exit` signs you out.

</details>

<details>
<summary><strong>Step 3: Install the team server</strong></summary>
<br>

Paste this command (right click in PowerShell, Cmd+V on macOS) and press Enter:

```sh
curl -fsSL https://github.com/feoren/hangar-server/releases/latest/download/install.sh | sudo sh
```

It asks four questions:

| Question | What to answer |
| --- | --- |
| Domain | your domain without `https://`, such as `team.example.org` |
| E-mail address | your own address; you sign in with it and become the team admin |
| Team name | any name, or just Enter for `Team` |
| `docker` or `native` | just Enter; the suggestion fits your server |

If it offers to install Docker or Caddy, answer `y`. A few minutes later it prints `Done`, the
server address for Hangar and your sign-in link. Keep the window open.

To check, open your domain in the browser, such as `https://team.example.org`: the page says
**Hangar Server is running** and shows the exact address to enter in Hangar.

If it stops with an error, fix the cause it names and run the same command again; it continues
where it stopped. See also [Troubleshooting](#troubleshooting).

</details>

Then [connect Hangar](#connect-hangar) and [invite your team](#invite-your-team).

## Connect Hangar

The same for every way of installing:

1. In Hangar, open **Settings › Account** and enter your server address under **Server
   address**: your domain with `https://` in front and `/api/v1` at the end, such as
   `https://team.example.org/api/v1`.
2. Click **Apply**, then **Test connection**. Every check should get a green tick; if not,
   Hangar names the cause.
3. Click **Sign in**. Hangar shows a short code.
4. Open your sign-in link from the installation in the browser and confirm the same code.

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/images/hangar-server-check-light.png">
  <img alt="Hangar settings, Account page: the server address with the Apply button, and below it Test connection with its results: the account API answers, the relay does not, with the cause named (forwarding missing, HTTP 404)" src="docs/images/hangar-server-check-dark.png">
</picture>

<sub>Test connection checks every part of your server and names the cause when one is missing.</sub>

The sign-in link works once and for one hour. Get a new one on the server with `login-link`
(see [Server commands](#server-commands)):

```sh
cd /opt/hangar-server && docker compose run --rm server login-link you@example.org   # install script (docker), Compose
sudo hangar-server login-link you@example.org                                        # install script, native
docker exec hangar-server hangar-server login-link you@example.org                   # Unraid, Docker image
```

## Invite your team

On the server, with the person's e-mail address:

```sh
cd /opt/hangar-server && docker compose run --rm server invite Team anna@example.org   # install script (docker), Compose
sudo hangar-server invite Team anna@example.org                                        # install script, native
docker exec hangar-server hangar-server invite Team anna@example.org                   # Unraid, Docker image
```

- The command prints an invitation link. Send it to the person by e-mail or chat; it works
  once, for 7 days and only for that address.
- The person opens the link, then enters the same server address in Hangar and signs in.
- Add `admin` at the end to give someone admin rights. If your team has a different name, use
  it instead of `Team`, in double quotes if it contains spaces.
- `teams` instead of `invite ...` lists all teams and open invitations.
- Inviting others needs a license, see [Running your server](#running-your-server).

## What the server sees

```mermaid
flowchart LR
  A["Hangar app (Anna)"] -- "HTTPS, encrypted content" --> S[("Your Hangar server")]
  B["Hangar app (Ben)"] -- "HTTPS, encrypted content" --> S
  C["Hangar app (Chris)"] -- "HTTPS, encrypted content" --> S
```

Each Hangar app encrypts what your team shares before it leaves the device. The server passes
it on and stores it, but holds no keys.

| The server sees | The server never sees |
| --- | --- |
| who belongs to which team, and their devices | tasks and notes |
| who is connected, and when | file paths and changed lines |
| presence (active, idle, away) | status texts, decisions, transcripts |
| that two people work on the same file, as hashes | which file it is |
| who stored a note or decision, when, and its size | what it says |
| team names (they appear in invitations) | |

The full list is in [docs/security.md](docs/security.md).

> [!NOTE]
> The encryption scheme is Hangar's own protocol and has not been externally audited yet.
> Please read [docs/security.md](docs/security.md) before using it with sensitive data.

## Requirements

| | Minimum |
| --- | --- |
| System | Linux, 64-bit (x86_64 or ARM64): a VPS, a home server, Unraid or a NAS with Docker; the install script supports Debian and Ubuntu |
| Memory | 512 MB free; about 2 MB per connected device plus 64 MB |
| Network | a domain pointing to the server, HTTPS: ports 80 and 443 open, or your own reverse proxy |
| Software | nothing for the install script, which installs Docker or runs the server as a system service; otherwise Docker |

## Running your server

### Server commands

Creating teams, invitations, sign-in links and licenses are commands on the server. Start each
one with the line for your way of installing:

| You installed with | Start each command with |
| --- | --- |
| Install script, way `docker`, or Docker Compose | `cd /opt/hangar-server && docker compose run --rm server` |
| Install script, way `native` | `sudo hangar-server` |
| Unraid or Docker image | `docker exec hangar-server hangar-server` |
| Portainer stack | `docker exec <stack name>-server-1 hangar-server` |

Then add the command, for example `teams` (all teams and open invitations),
`login-link you@example.org`, `invite Team anna@example.org` or
`create-team you@example.org Team`. For a license from a file, Docker needs `-T`
(`docker compose run --rm -T server`) or `-i` (`docker exec -i`), see below.

### License

**Teams need a license.** Without a license, the server runs for one person (private use):
you alone, with all your devices. To work with others, buy a Team plan with the seats you need
on [hangar.feoren.com](https://hangar.feoren.com/pricing), then:

1. Download the license file in your account under "Licence for your own server".
2. Copy it to the server, from a terminal on your computer (with your file name and IP address):
   `scp hangar-license-2026-11-17.txt root@203.0.113.10:~/`
3. Install it on the server:

   ```sh
   cd /opt/hangar-server && docker compose run --rm -T server license - < ~/hangar-license-2026-11-17.txt   # docker, Compose
   sudo hangar-server license - < ~/hangar-license-2026-11-17.txt                                         # native
   docker exec -i hangar-server hangar-server license - < ~/hangar-license-2026-11-17.txt                 # Unraid, image
   ```

### Updates

Your data and settings stay; the database updates itself, and Hangar reconnects on its own.

| You installed with | To update |
| --- | --- |
| Install script | run the install command again |
| Docker Compose | set `HANGAR_VERSION=<new version>` in `/opt/hangar-server/.env`, then `docker compose pull && docker compose up -d` |
| Portainer stack | set `HANGAR_VERSION` as a stack variable, then Update the stack with **Re-pull image and redeploy** on |
| Unraid | Docker › hangar-server › Edit, change the version at the end of **Repository** (such as `:0.8.1`), Apply |
| Docker image | `docker rm -f hangar-server`, then the same `docker run` with the new version; `hangar-server.env` and the volume `hangar-data` stay |

The versions are listed under [Releases](https://github.com/feoren/hangar-server/releases).

### Backups

Back up the data regularly, for example once a week, and keep the copy on another machine
([docs/operations.md](docs/operations.md) shows how):

| You installed with | Data |
| --- | --- |
| Install script `docker`, Docker Compose | Docker volume `hangar-server_team-data` |
| Install script `native` | `/var/lib/hangar-server` |
| Unraid | `/mnt/user/appdata/hangar-server`, for example with the Appdata Backup plugin |
| Docker image | Docker volume `hangar-data` |

### Settings

Settings are lines in `/opt/hangar-server/.env` (install script `docker` and Compose),
`/etc/hangar-server/.env` (`native`), container variables (Unraid: Edit › Show more settings;
Portainer: stack variables) or `hangar-server.env` (Docker image). All of them are listed in
[.env.example](.env.example). Apply a change with
`cd /opt/hangar-server && docker compose up -d`, `sudo systemctl restart hangar-server`, Apply
in Unraid, or by creating the container again.

- **Mail** is optional. Without it, the server prints invitation and sign-in links for you to
  pass on. To send them by mail, set `MAIL_TRANSPORT=smtp` and fill in the `SMTP_*` settings.
- **Older Hangar apps** keep working; there is nothing to do. Current apps also prove at every
  sign-in that they hold their device's key. Once everyone in your team has updated Hangar,
  you can set `REQUIRE_DEVICE_PROOF=true`; from then on the server asks older apps to update
  ([docs/operations.md](docs/operations.md)).

## Troubleshooting

<details>
<summary><strong>The script says "does not resolve yet"</strong></summary>
<br>

The DNS record from step 1 is missing or not active yet. Check it with
`nslookup team.example.org`, wait a little and run the install command again.

</details>

<details>
<summary><strong>No HTTPS certificate, or the address does not load</strong></summary>
<br>

Usually a firewall at your provider blocks ports 80 and 443, or the DNS record points to a
different IP address. Open the ports, correct the record and run the install command again.

</details>

<details>
<summary><strong>Port 80 or 443 is already in use</strong></summary>
<br>

A web server already runs on this machine. Use a fresh server, or put Hangar behind your
existing web server as described under [Docker image](#docker-image).

</details>

<details>
<summary><strong>Is my server running?</strong></summary>
<br>

Open `https://team.example.org` in the browser; the page says **Hangar Server is running** and
shows the address for Hangar. For scripts there is `https://team.example.org/health`, which
answers `{"status":"ok",...}`. In
Hangar, **Test connection** under Settings › Account checks every part. The latest log lines:

```sh
cd /opt/hangar-server && docker compose logs --tail 50 server   # docker, Compose
sudo journalctl -u hangar-server -n 50                          # native
docker logs --tail 50 hangar-server                             # Unraid, Docker image
```

</details>

<details>
<summary><strong>The container stops right away: "unable to open database file"</strong></summary>
<br>

The server may not write to its data folder. On Unraid, run this once in the terminal and start
the container again:

```sh
chown -R 99:100 /mnt/user/appdata/hangar-server
```

With your own folder instead of a Docker volume, the folder must belong to the user the
container runs as (`65532` by default, `99:100` with the Unraid template).

</details>

<details>
<summary><strong>Test connection: the relay does not answer</strong></summary>
<br>

Your reverse proxy does not pass on WebSocket connections. Turn on WebSocket support for the
domain (Nginx Proxy Manager: **Websockets Support**) and test again.

</details>

Still stuck? Ask in the [Hangar discussions](https://github.com/feoren/hangar/discussions) and
include the error message.

## FAQ

<details>
<summary><strong>Do I need Docker?</strong></summary>
<br>

No. On a server without Docker, the install script suggests `native` and runs the server as a
system service. With Docker installed, it suggests `docker`. Both work the same for you. Docker
Compose, Portainer, Unraid and the Docker image are further ways for machines that already
run Docker, see [Install](#install).

</details>

<details>
<summary><strong>What does it cost?</strong></summary>
<br>

The server software is free for one person (private use). You pay your hosting provider for
the server (the smallest plan is enough) and, as soon as others should join, a Team plan with
seats on [hangar.feoren.com](https://hangar.feoren.com/pricing). If a license runs out, nothing
is deleted and nobody loses access: everyone who already joined keeps working, only new people
cannot join until the license is renewed.

</details>

<details>
<summary><strong>Can I run it without a domain?</strong></summary>
<br>

Not for a team. Outside your own computer, Hangar only connects via `https`, and the
certificate for that needs a domain. A subdomain of a domain you already own is enough.

</details>

<details>
<summary><strong>Do I need a mail server?</strong></summary>
<br>

No. The server prints invitation and sign-in links, and you pass them on yourself. You can add
mail later, see [Running your server](#running-your-server).

</details>

<details>
<summary><strong>How do I remove the server?</strong></summary>
<br>

Back up the data first if you might need it again. This deletes the server and all its data.

Install script `docker` or Docker Compose:

```sh
cd /opt/hangar-server && docker compose down --volumes
cd / && sudo rm -rf /opt/hangar-server
```

Unraid: Docker › hangar-server › Remove, then delete `/mnt/user/appdata/hangar-server`.
Docker image: `docker rm -f hangar-server && docker volume rm hangar-data`.


Install script `native`:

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

Caddy itself stays installed; remove it with `sudo apt remove caddy` if nothing else uses it.

</details>

## Documentation

| Topic | File |
| --- | --- |
| Operations in detail: configuration, backups, restarts, official service | [docs/operations.md](docs/operations.md) |
| All settings with explanations | [.env.example](.env.example) |
| Security and threat model | [docs/security.md](docs/security.md) |
| All HTTP routes | [docs/http-api.md](docs/http-api.md) |
| Account API for the app | [docs/account-api.md](docs/account-api.md) |
| Protocol of the live channel | [docs/protocol.md](docs/protocol.md) |
| Code, building, tests, crates from the app | [docs/development.md](docs/development.md) |

## Getting help and contributing

- **Questions and problems:** [Hangar discussions](https://github.com/feoren/hangar/discussions)
- **Bugs in the server:** [open an issue](https://github.com/feoren/hangar-server/issues/new/choose)
- **What changed:** [release notes](https://github.com/feoren/hangar-server/releases)
- **Teams and seats:** [contact](https://hangar.feoren.com/contact?topic=teams)
- **Building and testing the code:** [docs/development.md](docs/development.md)

## License and security

[Elastic License 2.0](LICENSE): using, modifying and self-hosting for your own team are allowed.
Offering the server as a hosted service to others, or circumventing the seat and license check,
is not.

Copyright 2026 Feoren. The Hangar Server logo is Feoren's own work. The server contains open
source crates; their licenses are in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md), which
also ships in the image under `/licenses` and with every release.

Please do not report security vulnerabilities publicly; follow [SECURITY.md](SECURITY.md)
instead.
