# hush-signaling-server

Signaling for [hushsend](https://github.com/maksimfrelikh/hushsend) — and for hushclip, the
shared-clipboard app on the same server. A WebSocket rendezvous that relays opaque SDP/ICE between
browsers and **never carries file data**. It is untrusted by design: confidentiality and
authenticity are established client-side (a PAKE, a SAS compared by two humans, or a link secret —
each bound to the DTLS fingerprints), so a hostile copy of this server can refuse service but cannot
read or impersonate anyone.

This repo is the whole server side its operator runs:

| Part | What | Runs as |
|---|---|---|
| signaling | `signaling-server.js` — Node + `ws` | systemd `hushsend-signaling`, loopback `:8080` behind nginx |
| TURN relay | coturn config for hushsend's Reliable mode — [`deploy/turn/`](deploy/turn/) | Docker container `hushsend-turn` (coturn's official image, host network) |

They share one secret (`TURN_SECRET` = coturn's `static-auth-secret`), which is why they live together;
the installer renders coturn's copy from the signaling `.env`. **STUN** for hushsend clients is a
different project, [hushsend-stun-server](https://github.com/maksimfrelikh/hushsend-stun-server), kept
apart on purpose — it is meant to end up under a different operator.

## Apps and rendezvous

`filetransfer` (hushsend) — every room is *managed*: it closes at a TTL (`room-closed`, close 4010,
every name of the room is freed) — the 4-digit lobby after a stretch with no new join, the `word`,
`token` and `invite` rooms at their TTL from creation whether or not the pair has connected (a live
P2P channel is not affected, only signaling closes) — and attempts are
rate-limited per IP in two independent budgets (close 4011): joins by a guessable code — 4 digits or a
word — 60/min (`IP_RL_MAX`); creates of any room and joins by token 120/min (`IP_CREATE_RL_MAX`).

| codeType | Code | Seats | TTL (default) | Used by |
|---|---|---|---|---|
| *(default)* | 4 digits, allocated by the server | a lobby of up to 8 (`FILETRANSFER_MAX_PEERS`) | 10.5 min, an idle timeout re-armed on each join (`ROOM_TTL_MS`) | the room method |
| `word` | one word of the EFF short list, allocated by the server | 1:1 | 3 min from create (`WORD_ROOM_TTL_MS`) | creating: hushsend clients from before 2026-11-29 (today's client creates an invite instead); joining by `codeType=word` also reaches an invite's word |
| `token` | 22 base64url characters (128 bits), **taken** by the client — join-or-create | 1:1 | 3 min from the first arrival (`TOKEN_ROOM_TTL_MS`) | the codeless reconnect, "Retry with relay", a link of a client from before 2026-11-29; a token join that names an invite finds the invite — indistinguishable to this server |
| `invite` | create only: a token **taken** by the client **plus** a word allocated by the server — two names of one room | 1:1 across both names | 10.5 min from create, never re-armed (`INVITE_ROOM_TTL_MS`) | every invite of today's client — reachable by link / QR and by a spoken word; made beside a 4-digit room |

An unknown `codeType` is the 4-digit room (so a server without `invite` answers an invite create with a
4-digit code). Words of word rooms and of invites come from one space: a word is never handed out twice
while it names a room. `MAX_ROOMS` (10000) counts rooms, not names; `MAX_CONNS_PER_IP` is 64.

What this means in use (hushsend's new home, live since 2026-11-30): a computer's home creates an
invite AND a 4-digit room as soon as the page is shown and keeps both sockets until somebody connects,
the page goes, or its 10 minutes end. So one open desktop tab costs two sockets of `MAX_CONNS_PER_IP`
and two creates of `IP_CREATE_RL_MAX` when it opens, and one word of the 1 296 for up to 10.5 minutes.
The consequences for its users — and what a stranger can do within these limits — are in hushsend's
README, § Risk 7. The live deployment runs this code since 2026-11-30 (from `main` since 2026-12-10, from branch
`home-v2` before its merge; [`deploy/DEPLOY.md`](deploy/DEPLOY.md) § 0 and § 2.1 — what changed in its `.env`).

`clipboard` (hushclip) — a shared-code mesh of one person's own devices: no TTL, no rate limit, no relay.

## Protocol

JSON text frames on `wss://<host>/ws?app=<id>&…`:

- connect: `create=1[&codeType=word]` allocates a room; `room=<code>[&codeType=word|token]` joins one
  (a token room is created by its first arrival).
- invite: `create=1&codeType=invite&room=<token>` — the token in the shape of `codeType=token`
  (otherwise 4001). The server allocates a free word and answers `welcome {room: <word>, peers: []}`.
  The room is joined only by the existing paths: `room=<word>&codeType=word` or
  `room=<token>&codeType=token` (which finds the invite room instead of opening a new one). A third
  arrival by either name gets 4002. A token that already names a room → 4012; no free word → 4005.
  Destroy (creator only), the TTL, and the last socket leaving free both names. `destroy` frees them
  at once; a plain socket close frees them only when the server has seen the close, so a create with
  the same token right after a close may still get 4012 — to free the names synchronously, the creator
  sends `destroy` before closing its socket.
- server → peer: `welcome {selfId, room, peers: [{id, joinedAt}]}`, `peer-joined {peerId, joinedAt[, via]}`,
  `peer-left {peerId}`, `room-closed {reason}`, `turn-credentials {urls, username, credential, ttl}`.
  `via: 'word' | 'token'` — only in an invite room and only to its creator: which name the newcomer
  used. A UX hint from an untrusted server, never something to authenticate by.
- peer → server: `signal {to, data}` (delivered as `signal {from, data}` — the server sets `from`),
  `turn-request`, `destroy` (managed rooms), `kick {peerId}` (managed 1:1 rooms: `word`, `token`,
  `invite`). `destroy` and `kick` are honoured only from the socket that created the room (the first
  arrival for a join-or-create token) and only while it is open; anything else is silently ignored.
  `kick` closes the named peer with 4013 `removed` and frees its seat at once — the creator gets
  `peer-left {peerId}`, the room, its names and its TTL stay — so after a failed attempt the creator
  can let the next arrival in. In a 4-digit lobby `kick` is ignored.
- close codes: 4000 unknown app · 4001 bad room · 4002 room full · 4003 origin not allowed · 4005 no
  free rooms / server busy · 4006 too many connections · 4007 too many from your network · 4008 rate
  limit · 4009 room not found · 4010 expired · 4011 too many attempts · 4012 token taken · 4013 removed (kicked by the creator).

The hushsend client validates every frame with zod (`src/types/protocol.ts` there). Client and server
share no code on purpose, so **a protocol change lands in both repositories in the same pass.**

## Backlog

Open server-side work, as of 2026-11-30 (found while hushsend's new home was built; its README
§ Backlog links here):

- **A per-IP cap on rooms that hold a word.** Every invite and every word room takes one of 1 296
  words; the only per-IP bound today is `MAX_CONNS_PER_IP` (64), so about 21 addresses holding open
  sockets leave no word, and every new invite gets 4005.
- **IPv6 grouped by /64.** The per-IP limits count each IPv6 address apart, and a host usually has a
  whole /64.
- **Choose a free word when the random draw misses.** `allocateCode` draws `ALLOC_TRIES` (50) random
  words and gives up; with most of the list taken it answers 4005 although words are free.
- **Monitoring how many words are taken** (and rooms, against `MAX_ROOMS`) — nothing reports it.
- **A kicked client that never answers the close keeps its connection slot** (its IP's count, the
  server's total) until the WebSocket library gives up on the close handshake — about 30 s. Its seat
  in the room is freed at once.
- **No test of word exhaustion** (4005 when every word names a room).

## Run it

```bash
npm ci
npm start                 # 127.0.0.1:8080; NODE_ENV≠production allows http://localhost:5173 (DEV_ORIGINS)
npm test                  # integration tests: rooms, words, tokens, invites, TURN credentials, a real relay
```

The relay test needs coturn's `turnserver` and `turnutils_uclient` on the PATH and skips without
them; `REQUIRE_RELAY_TEST=1` (set in CI) makes their absence a failure. Every variable the server
reads is in [`.env.example`](.env.example).

hushsend's own e2e suite runs this server: hushsend pins this repository by commit in its
`devDependencies` (`hush-signaling-server`) and starts `node_modules/hush-signaling-server/signaling-server.js`.
After changing the server, bump that pin there.

## Deploy

[`deploy/DEPLOY.md`](deploy/DEPLOY.md): install, updates (`deploy/deploy.sh`), restarting without a
password, and the TURN relay (`deploy/turn/install.sh`).

## License

MIT — see [LICENSE](LICENSE).
