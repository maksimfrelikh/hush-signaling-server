# hush-signaling-server — deployment runbook

Two services, one operator: the **signaling server** (Node, this repo's code) and the **TURN relay**
(coturn, `deploy/turn/`) that Reliable mode falls back to. They share one secret, which is why they
live together. STUN for hushsend clients is NOT here — it is
[hushsend-stun-server](https://github.com/maksimfrelikh/hushsend-stun-server), a separate service
meant to end up under a different operator. The static frontend and the nginx vhost are in the
[hushsend](https://github.com/maksimfrelikh/hushsend) repo.

## 0. As deployed — netcup (hushsend.frelikh.dev), since 2026-10-17

| | |
|---|---|
| Checkout | `/var/www/hush-signaling-server` — a git clone of this repo over https; `deploy.sh` deploys the branch it has checked out (§ 2) — `main` @ `948767a` since 2026-12-10, when `home-v2` was merged into it (`home-v2` @ `50e4085` from 2026-11-30, `main` before; the code running is still the `50e4085` deployed on 2026-11-30 — the commits after it change documents only, so the service was not restarted); `.env.bak-2026-11-30` lies in it untracked (§ 2.1). The dev clones are on the owner's Mac and on laptop-server, `~/projects/hush-signaling-server` |
| Unit | `hushsend-signaling.service` = [`deploy/hushsend-signaling.service`](hushsend-signaling.service), runs as `root` (the whole box does — owner decision 2026-10-16), `/usr/bin/node` from NodeSource's `node_26.x` apt repo (Node 26 LTS; unattended-upgrades applies its releases and the unit was restarted with the last one — v26.13.0 on 2026-10-28 at 20:17 UTC; 24 before that, v22 at the move) |
| Env | `/var/www/hush-signaling-server/.env`, mode 0600 — every variable is in [`.env.example`](../.env.example); `TRUST_PROXY=1`, `TURN_SECRET` set, `TURN_URLS=turn:turn.hushsend.frelikh.dev:3478`; since 2026-11-30 also `ROOM_TTL_MS=630000`, `MAX_CONNS_PER_IP=64`, `MAX_ROOMS=10000` and `IP_RL_MAX=60` (§ 2.1) |
| Listens | `127.0.0.1:8080` only; nginx's `hushsend` vhost proxies `/ws` and `/health` to it with `X-Real-IP` (template: hushsend `deploy/nginx.conf.example`) |
| TURN | the Docker container `hushsend-turn` — coturn's official image (`COTURN_IMAGE` in [`turn/lib.sh`](turn/lib.sh)), host network, restarted by Docker — reading `/etc/hushsend-turn/turnserver.conf` rendered from [`deploy/turn/`](turn/) by `install.sh` (§ 4.3, a new host: `/etc/hushsend-turn/turn.env` written from `turn.env.example`, `RELAY_IP=62.83.23.26`, **no `EXTERNAL_IP`** — the public address is on the interface) — `turn:` on 3478, UDP relays on 49160–49200, no `turns:`, no log file. IPv4 only (`listening-ip=0.0.0.0`, `relay-ip`), so `turn.hushsend.frelikh.dev` is an A record without AAAA. Until 2026-11-22 it was the distro's `coturn.service` (Ubuntu's coturn 4.6.1, which gets no security fixes); the move: `systemctl stop coturn` → `install.sh` → `apt-get purge coturn` |
| ufw | 80/443 tcp (nginx), 3478 tcp+udp (TURN), 49160–49200 udp (relay range); no router/NAT |

The box itself — network, firewall, other services, secrets — is described in the owner's private
`netcup/` notes, not here. **2026-08-16 … 2026-10-17 both services ran on laptop-server** (the owner's
home server behind NAT: `external-ip` set, units as user `frelikh`, `sudo` for restarts); its units
were disabled on 2026-10-17 when the move completed. § 3 and § 4.2 below describe that host and are
kept as history.

## 1. Signaling — install on a new host

```bash
sudo mkdir -p /var/www && sudo chown "$USER" /var/www
git clone https://github.com/maksimfrelikh/hush-signaling-server.git /var/www/hush-signaling-server
cd /var/www/hush-signaling-server
npm ci --omit=dev
cp .env.example .env && chmod 600 .env     # then edit: TRUST_PROXY=1, TURN_SECRET, TURN_URLS
sudo cp deploy/hushsend-signaling.service /etc/systemd/system/   # edit User/Group/paths first
sudo systemctl daemon-reload && sudo systemctl enable --now hushsend-signaling
curl -s 127.0.0.1:8080/health      # → ok
journalctl -u hushsend-signaling -n 5 | grep '\[config\]'
```

- **`TRUST_PROXY=1` and nginx's `proxy_set_header X-Real-IP $remote_addr;` are a pair.** Without
  both, every client looks like 127.0.0.1: the per-IP caps collapse into one bucket and the 4011
  rate limits (loopback-exempt) switch themselves off. The `[config]` line shows `trustProxy=on`.
- nginx must proxy the WebSocket upgrade on `/ws` and keep `proxy_read_timeout` well above
  `PING_MS` (30 s).
- The allowed browser Origins are in the code (`APPS` in `signaling-server.js`):
  `https://hushsend.frelikh.dev` for `filetransfer`. A deployment under another domain changes it there.
- Node 26 (`engines` in `package.json`; CI and netcup run 26, see § 0).

## 2. Updates

```bash
bash /var/www/hush-signaling-server/deploy/deploy.sh
```

Pull (fast-forward only) → `npm ci --omit=dev` → restart → `/health` → the `[config]` line. Keep that
order: `node_modules` is not in git, so a pull that changes dependencies needs the install before
the restart. A protocol change also needs the hushsend client deployed in the right order — the
commit message of the change says which side goes first.

`deploy.sh` pulls the branch the checkout is on; it never switches branches. To run another branch,
switch the checkout first (`git -C /var/www/hush-signaling-server fetch origin <branch> && git -C
/var/www/hush-signaling-server switch <branch>`), then run `deploy.sh`; switch back to `main` and run
it again to return. A branch that changes the protocol goes out BEFORE the client that needs it, and
comes back AFTER that client has been rolled back.

### 2.1 The `.env` after the invite update (`home-v2`, 2026-11-29)

That update (invite rooms, `kick`) adds two variables, `INVITE_ROOM_TTL_MS` and `IP_CREATE_RL_MAX`,
and raises four defaults: `ROOM_TTL_MS` 180000 → 630000, `MAX_CONNS_PER_IP` 20 → 64, `MAX_ROOMS`
2000 → 10000; `IP_RL_MAX` keeps 60 but now counts only joins by 4 digits or a word — creates and
token joins have `IP_CREATE_RL_MAX` (120). **Nothing in `.env` has to be added**: every new variable
has its default. **But a value set explicitly in `.env` wins over the new default.** Before the
update, check which of these the host's `.env` sets:

```bash
grep -nE '^(ROOM_TTL_MS|INVITE_ROOM_TTL_MS|MAX_CONNS_PER_IP|MAX_ROOMS|IP_RL_MAX|IP_CREATE_RL_MAX|IP_RL_WINDOW_MS)=' /var/www/hush-signaling-server/.env
```

- `ROOM_TTL_MS=180000` (copied from the old `.env.example`) must go or become 630000: hushsend's
  client keeps its codes 600 s, and a 4-digit room the server expires at 180 s makes every waiting
  page read its codes as expired after three minutes.
- `MAX_CONNS_PER_IP=20` must go or rise: one open desktop tab of the new client holds two sockets,
  so 20 is ten tabs behind one address.
- `MAX_ROOMS=2000` should go: each open desktop tab holds two rooms.
- `IP_RL_MAX` may stay: it now bounds joins by a guessable code only.

After `deploy.sh` the `[config]` line must show `roomTtlMs=630000 inviteRoomTtlMs=630000
maxConnsPerIp=64 maxRooms=10000 ipRlMax=60/60000ms ipCreateRlMax=120/60000ms` (or the values the host
chose on purpose). Rolling back to the code before it (`09f4efa`) needs no `.env` change either: the old code ignores the two
new variables, and with none of the four set it runs on its own old defaults.

**Done on netcup 2026-11-30** (the invite update, branch `home-v2` @ `50e4085`): the `.env` set the old
values explicitly — `ROOM_TTL_MS=180000`, `MAX_CONNS_PER_IP=20`, `MAX_ROOMS=2000`; they were raised to
630000 / 64 / 10000 (the previous file is `.env.bak-2026-11-30` beside it); `IP_RL_MAX=60`,
`WORD_ROOM_TTL_MS` and `TOKEN_ROOM_TTL_MS` were left. The `[config]` line afterwards matched the one
above, and `/health` answered ok. **2026-12-10:** `home-v2` was merged into `main` (a fast-forward,
`09f4efa..948767a`) and the checkout switched to `main` @ `948767a` — the same code, no restart; the
`.env` unchanged, `.env.bak-2026-11-30` still beside it, untracked. To go back to the server before
the invite update: after hushsend's frontend has gone back (its README, § Deploy notes),
`git -C /var/www/hush-signaling-server switch --detach 09f4efa`, `npm ci --omit=dev`, restart the
unit and check `/health` and the `[config]` line — `deploy.sh` pulls, which a detached checkout
cannot; the raised values may stay. Forward again: `git switch main` and `deploy.sh`.

## 3. Restart without a password

`sudo systemctl restart` asks for a password on laptop-server, so `deploy.sh` falls back to SIGKILL:
the unit has `Restart=on-failure`, and systemd relaunches it within 2 s (a clean SIGTERM exit would
NOT be restarted). Used 2026-09-25 and 2026-10-01. A narrow NOPASSWD rule removes the need for it
— add it once with `sudo visudo -f /etc/sudoers.d/frelikh-deploy`:

```
Cmnd_Alias HUSH_RESTART = /usr/bin/systemctl restart hushsend-signaling, /usr/bin/systemctl restart coturn, /usr/bin/systemctl restart hushsend-stun
frelikh ALL=(root) NOPASSWD: HUSH_RESTART
```

## 4. TURN relay (Reliable mode)

What it does, why the secret is shared and what each line of the config is for: the header and the
comments of [`turn/turnserver.conf.template`](turn/turnserver.conf.template).

### 4.1 The files

| File | What it is |
|---|---|
| `turn/turnserver.conf.template` | the coturn config, with per-host values as `@…@` |
| `turn/turn.env.example` | the per-host values; on a host they live in `/etc/hushsend-turn/turn.env` (0600) |
| `turn/render.sh` | renders the template; the secret comes in as `STATIC_AUTH_SECRET` |
| `turn/install.sh` | renders with the secret from the signaling `.env`, installs `/etc/hushsend-turn/turnserver.conf`, (re)creates the `hushsend-turn` container from the pinned image, checks, rolls back on failure |
| `turn/verify-relay.sh` | end to end: mints a credential from the LIVE signaling server and pushes data through the relay |
| `turn/check-template.sh` | CI: the template loads in a real coturn, authenticates with the secret and refuses TCP relays — the last two each with a negative control |
| `turn/lib.sh` | the shared checks, and `COTURN_IMAGE` — the coturn image, pinned by digest |

### 4.2 laptop-server: take over the coturn that already runs

```bash
cd /var/www/hush-signaling-server
git pull --ff-only                                    # a checkout older than 225a5ed has no deploy/ at all
sudo bash deploy/turn/install.sh --import --dry-run   # writes /etc/hushsend-turn/turn.env, shows the diff
sudo bash deploy/turn/install.sh                      # installs, restarts coturn, checks, rolls back on failure
```

**Done on laptop-server 2026-10-10** (`df7dba3`): the active-line diff was exactly the one described
below, all five installer checks passed, and `verify-relay.sh` relayed 16 messages with none lost.

The first pull is a plain `git pull`: `deploy/deploy.sh` does not exist in a checkout that predates it
(2026-10-03 cost a round trip). The origin is SSH — in a non-interactive shell on laptop-server, prefix
`SSH_AUTH_SOCK=/run/user/1000/ssh-tpm-agent.sock`. Only comments changed in `signaling-server.js`
between `ac30e93` and `9892fde`, so that pull needs no restart.

`--import` copies realm, ports, `external-ip` and the quotas from the current `/etc/turnserver.conf`
into `/etc/hushsend-turn/turn.env`, once. The diff then shows only what the template adds: logging
off (`log-file=/dev/null` — without it coturn writes `turn_*.log` with client addresses into
`/var/tmp` or the unit's private `/tmp`), explicit denies for `0.0.0.0/8`, `127.0.0.0/8` and IPv6
ULA, `no-tcp-relay` (WebRTC asks for UDP relays only), `no-software-attribute`, an explicit
`tls-listening-port`; and it drops `proc-user` / `proc-group` (the systemd unit already runs coturn
as `turnserver`) and `no-loopback-peers` (newer coturn no longer knows it; the explicit
`127.0.0.0/8` deny replaces it). The installer refuses to run while coturn's current secret
differs from the signaling `TURN_SECRET` — that state means Reliable mode is broken right now.

The raw diff also carries every comment of the template. To compare only the lines coturn reads,
sorted and with the secret masked, once `--import` has written `turn.env`:

```bash
sudo bash -c 'cd /var/www/hush-signaling-server && diff <(grep -vE "^[[:space:]]*(#|$)" /etc/turnserver.conf | sed -E "s/^[[:space:]]*static-auth-secret.*/static-auth-secret=<masked>/" | sort) <(STATIC_AUTH_SECRET=x bash deploy/turn/render.sh /etc/hushsend-turn/turn.env | grep -vE "^[[:space:]]*(#|$)" | sed -E "s/^[[:space:]]*static-auth-secret.*/static-auth-secret=<masked>/" | sort)'
```

`<` lines are what goes away, `>` lines what arrives. `use-auth-secret` and `static-auth-secret`
must not appear in it at all.

### 4.3 A new host

```bash
sudo mkdir -p /etc/hushsend-turn && sudo chmod 700 /etc/hushsend-turn
sudo cp deploy/turn/turn.env.example /etc/hushsend-turn/turn.env && sudo chmod 600 /etc/hushsend-turn/turn.env
sudo nano /etc/hushsend-turn/turn.env      # REALM, RELAY_IP, EXTERNAL_IP if behind NAT, the relay range
sudo bash deploy/turn/install.sh           # needs Docker: pulls the image, creates the user hushsend-turn
```

Open in the firewall (and forward on the router, behind NAT): `LISTEN_PORT` tcp+udp and the whole
`MIN_PORT`–`MAX_PORT` range udp. DNS: the `REALM` name → this host. Then point `TURN_URLS` in the
signaling `.env` at it and restart the signaling server.

**TURN on a different host than signaling** (a VPS later): the secret must exist on both. Copy
`TURN_SECRET` into a root-only file there and pass it with `--signaling-env <that file>` — the
installer reads only the `TURN_SECRET=` line from it.

### 4.4 After changing `TURN_SECRET`

Rotate in this order: write the new value into the signaling `.env` → `sudo bash
deploy/turn/install.sh --force` (renders coturn's copy from it) → `bash deploy/deploy.sh` (restarts
signaling with it). Between the second and third step, credentials minted with the old secret are
refused — do it at a quiet hour.

### 4.5 Check

```bash
bash deploy/turn/verify-relay.sh     # on the host: mint from the live signaling server, relay data
```

Run it after any change to either service. The installer runs it at the end too, but only reports
its result: it also depends on the router hairpinning the public address.

### 4.6 Capacity

One UDP port per allocation, two when both sides of a pair relay: 49160–49200 is ~41 allocations,
whatever `total-quota` says. To serve more, widen `MIN_PORT`–`MAX_PORT` in `turn.env`, the firewall
and the router together.

Three more limits, all in `turn.env` (netcup: 2 MB/s × 10 allocations = 20 MB/s, 2 per credential):

- `MAX_BPS` — per allocation, bytes per second each way; it is what binds on a fast path.
- `BPS_CAPACITY` — server-wide, `0` = none. coturn RESERVES `MAX_BPS` against it for every allocation
  and refuses a new one with 486 once it is spent (measured 2026-11-22 on 4.19.2), so it also caps
  concurrent allocations at `BPS_CAPACITY / MAX_BPS`.
- `USER_QUOTA` — allocations per credential: the signaling server mints a unique username on every
  `turn-request`, and limits mints per remote IP (`TURN_RL_MAX` per `TURN_RL_WINDOW_MS` in its `.env`).
