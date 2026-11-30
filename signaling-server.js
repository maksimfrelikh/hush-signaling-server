// signaling-server.js
// Mesh-capable WebRTC signaling relay. PURE signaling — never carries application data.
//
// ROOM MODEL
//   - filetransfer: rooms are CREATED, not picked. "Create" makes the server allocate a
//     fresh unused code (returned in `welcome`); the creator shares it. "Join" enters an EXISTING
//     code — the server never creates a room on join, so a typo / expired code yields "room not
//     found" instead of a ghost room. This kills accidental crowding on memorable codes
//     (1234/0000), since nobody picks the code anymore. FOUR rendezvous codeTypes:
//       · '' (default, 4-digit) — the ROOM method. A mesh LOBBY (filetransfer.maxPeers, default 8)
//         where peers see each other and each picks whom to raise a 1:1 channel with. A 4-digit code
//         stops *accidental* collisions but is NOT unguessable — a scanner can enumerate the 10k
//         space; the human SAS is what stops a MITM.
//       · 'word' — the WORDS method. Strictly 1:1 (ONE_TO_ONE_MAX_PEERS) to serialize secret-word
//         guessing; PAKE over the secret words authenticates. hushsend clients since 2026-11-29 only
//         JOIN by word (reaching an invite, below); creating a word room is what older clients do.
//       · 'token' — the link/QR method AND the codeless reconnect (and hushsend's "Retry with relay"
//         rendezvous). Since 2026-11-29 a hushsend link is an invite's token, which a token join
//         finds (below); a plain token room is what the reconnect, the retry and older clients take. A 128-bit token (unguessable,
//         base64url) the CLIENT takes (join-or-create: the first arrival opens the room); strictly
//         1:1 so a forwarded link still reaches a SINGLE receiver. Strangers can't enumerate/squat
//         it — interloper-resistance is STRUCTURAL, not just rate-limited. What authenticates is
//         client-side and never sent here: the link secret S, or the pinned keys on a reconnect
//         (whose token both devices derive from a shared secret). The two look identical to us.
//       · 'invite' — CREATE-only (`create=1&codeType=invite&room=<token>`). ONE strictly-1:1 room
//         with TWO names: the token the client brings (same shape as 'token'; one already in use →
//         4012 'token taken') and a public word the server allocates (returned in `welcome.room`).
//         It is joined by the existing paths only — `codeType=word` with the word, or
//         `codeType=token` with the token — and the creator's `peer-joined` carries `via` (which
//         name the joiner used). The room lives in `rooms` under the token; the word is an entry in
//         `aliases`, so MAX_ROOMS counts rooms, not names. Every way a room ends frees both names.
//       Any OTHER codeType silently falls back to the 4-digit room (an old server handed
//       `codeType=invite` therefore answers with a 4-digit code, which is how a new client tells).
//     Every filetransfer room is HARDENED (`managed: true` → a TTL on the rendezvous + the per-IP
//     attempt rate-limits), self-destructing after a TTL (freeing the code so a leaked/known one
//     can't be farmed). Its creator's SOCKET may `destroy` it, and in a 1:1 room `kick` the other
//     peer (4013) to free the one seat without ending the room — e.g. after a failed attempt by
//     someone who guessed the word. A 1:1 transfer may fall back to coturn (configured client-side in iceServers).
//     Lengthen the 4-digit ROOM code (see filetransfer.allocate) if you also want it unfindable.
//   - clipboard: shared-clipboard mesh. KEEPS the shared-code model (joinMayCreate) — your
//     own devices type the same code on purpose. NO server fallback (pure P2P + gossip).
//
// Peer ids are human-readable words (e.g. "brave-otter") — a LABEL, not proof of identity.
// The real "no MITM" guarantee is the SAS/PAKE anchor on the CLIENT, not the name. The
// origin/room checks and the caps below are HYGIENE / anti-DoS, NOT authn: the server is
// assumed untrusted; all confidentiality/authenticity lives client-side.
//
// Signaling is ADDRESSED (routed to one peer), so the same server serves a 1:1 pick inside a
// lobby and a full mesh alike.
//
// Protocol (JSON text frames):
//   server -> peer:  { type:'welcome', selfId, room, peers:[...ids] }
//                    { type:'peer-joined', peerId[, via:'word'|'token'] } | { type:'peer-left', peerId }
//                    (`via` only to the creator of an invite room — informational, never authn)
//   peer  -> server: { type:'signal', to:<id>, data:<opaque> }
//                    { type:'destroy' } | { type:'kick', peerId } — managed rooms, creator's socket only;
//                    kick only in 1:1 rooms: closes that peer (4013) and frees its seat, room and names stay
//   server forwards: { type:'signal', from:<id>, data:<opaque> }
// Connect URL: ?app=<id>&create=1   (allocate a new room)  OR  ?app=<id>&room=<code> (join)
//
// DEPLOYMENT (front + back on one host behind nginx):
//   - Bind to loopback (HOST=127.0.0.1, default below) so the only thing that can reach Node
//     is nginx on the same host. Nothing external hits Node directly, so no one can inject a
//     fake X-Real-IP by bypassing the proxy.
//   - Set TRUST_PROXY=1 and have nginx set `X-Real-IP $remote_addr` (see the bundled nginx
//     conf). clientIp() then reads that, NOT the client-controllable leftmost X-Forwarded-For.
import { createServer } from 'http';
import { WebSocketServer } from 'ws';
import { randomInt, randomBytes, createHmac } from 'crypto';
import { WORDLIST } from './wordlist.js'; // server's OWN copy (client/server share no code)
const PORT         = Number(process.env.PORT) || 8080;
const HOST         = process.env.HOST || '127.0.0.1'; // loopback — only the local nginx reaches us
const HEARTBEAT_MS = Number(process.env.PING_MS) || 30000;
const MAX_PAYLOAD  = Number(process.env.MAX_PAYLOAD) || 64 * 1024; // SDP/ICE are small; 64KB is plenty
const DEV          = process.env.NODE_ENV !== 'production';
const TRUST_PROXY  = process.env.TRUST_PROXY === '1'; // 1 when behind nginx/LB — see clientIp() + nginx conf
const TRUSTED_PROXY_HOPS = Number(process.env.TRUSTED_PROXY_HOPS) || 1; // reverse-proxy hops you run (nginx = 1)
// Resource caps (anti-DoS). App-level limits that COMPLEMENT, not replace, OS/proxy limits.
const MAX_CONNS_TOTAL     = Number(process.env.MAX_CONNS_TOTAL)     || 5000;
const MAX_CONNS_PER_IP    = Number(process.env.MAX_CONNS_PER_IP)    || 64;
// Per-IP-per-room cap. DEFAULT = the room's OWN seat cap (resolved per-room in the join handler, since
// it differs by codeType): one IP may occupy a room UP TO the room cap, so the ROOM CAP — not this —
// is the binding per-room limit. That is deliberate: a room is "a shared code for a group up to the
// room cap that then pairs 1:1", and the natural such group (a meeting/class/office behind one NAT =
// one shared public IP) would otherwise be wrongly throttled by a hardcoded small cap. Set
// MAX_PER_IP_PER_ROOM to a value BELOW the room cap to RE-tighten per-room anti-domination (one IP
// then can't fill a room) at the cost of blocking co-located groups past that value. (Global per-IP
// connection count is still capped by MAX_CONNS_PER_IP, and attempts by IP_RL_MAX / IP_CREATE_RL_MAX.)
const MAX_PER_IP_PER_ROOM = Number(process.env.MAX_PER_IP_PER_ROOM) || 0; // 0 / unset ⇒ the room's own seat cap
const MAX_ROOMS           = Number(process.env.MAX_ROOMS)           || 10000; // rooms, not names (an invite's word alias is not counted)
const ALLOC_TRIES         = 50;                                             // free-code search attempts
const MSG_WINDOW_MS       = Number(process.env.MSG_WINDOW_MS)       || 10000;
const MSG_SOFT_LIMIT      = Number(process.env.MSG_SOFT_LIMIT)      || 100;  // over → drop (don't relay)
const MSG_HARD_LIMIT      = Number(process.env.MSG_HARD_LIMIT)      || 300;  // over → close (clear flood)
// Managed-room hardening — applies to the WHOLE file-transfer rendezvous: the 4-digit ROOM path, the
// words method (codeType=word), the link/QR token method (codeType=token) AND the invite room
// (codeType=invite). The `managed` flag governs the self-destruct TTL + the per-IP attempt
// rate-limits ONLY. The SEAT CAP is a SEPARATE, codeType-dependent decision (see `maxPeers` in the
// handler): the 4-digit ROOM rendezvous is a LOBBY (filetransfer.maxPeers, default 8) where several
// peers see each other and each picks whom to open a 1:1 channel with; the WORDS, link/QR TOKEN and
// INVITE rendezvous are strictly 1:1 (ONE_TO_ONE_MAX_PEERS) — words to serialize secret-word
// guessing, token because a one-time link/QR has a single receiver, invite because it is a word room
// and a token room at once. A leaked/known code still can't be farmed forever (TTL), and per-IP
// attempts are rate-limited (see attemptRateLimited). SAS / key-confirmation / link-secret defeat a
// MITM regardless — this is abuse hygiene / defense-in-depth, NOT authn. The clipboard mesh opts out
// of all of it.
// The WORDS rendezvous (codeType=word), the link/QR high-entropy TOKEN rendezvous (codeType=token) and
// the INVITE room are all strictly 1:1 — they share this seat cap. words: serializes secret-word
// guessing. token: the link/QR is one-time / for a single receiver, and cap-2 guarantees ONE receiver
// even if the link is forwarded (a second joiner is bounced 4002); the unguessable token keeps
// strangers out structurally. invite: two seats for its two names TOGETHER, so whichever name the
// receiver uses, a third arrival by either name is bounced 4002.
const ONE_TO_ONE_MAX_PEERS = 2;                                              // words + link/QR token + invite: strictly 1:1
// Rendezvous TTL: when it fires the room is invalidated and its code freed — the 4-digit lobby after
// ROOM_TTL_MS without a new join, the 1:1 rooms at their TTL from create WHETHER OR NOT the pair has
// connected (connecting does not cancel the timer; signaling then closes with 4010). AFTER a
// pair is connected, closing signaling does NOT drop the live P2P DataChannel — the TTL only bounds
// the PRE-connection rendezvous window (so a 10GB+ transfer can outlive it). The 4-digit, words,
// token and invite paths keep separate env knobs. The 4-digit lobby is an IDLE timeout (re-armed on
// each join; 10.5 min by default); the words, token and invite rooms arm once at CREATE and never
// re-arm — for words it bounds guessing, for token it is the natural pre-connect wait window of a
// strictly-1:1 link/QR (3 min, also what a reconnect or a relay retry waits), for invite it is the
// sender's 10-minute offer plus 30 s of slack.
const ROOM_TTL_MS        = Number(process.env.ROOM_TTL_MS)        || 630000;   // 4-digit room lobby ONLY (~10.5 min, idle)
const WORD_ROOM_TTL_MS   = Number(process.env.WORD_ROOM_TTL_MS)   || 180000;   // words rendezvous   (~3 min, from-create)
const TOKEN_ROOM_TTL_MS  = Number(process.env.TOKEN_ROOM_TTL_MS)  || 180000;   // link/QR token room (~3 min, from-create)
const INVITE_ROOM_TTL_MS = Number(process.env.INVITE_ROOM_TTL_MS) || 630000;   // invite room        (~10.5 min, from-create)
// High-entropy rendezvous TOKEN (codeType=token) — link/QR AND the codeless reconnect. 16 bytes =
// 128 bits of entropy → unguessable, so a stranger can't enumerate/squat it the way the 4-digit space
// can be scanned. It is base64url with NO padding (so the link `<token>.<S>` splits cleanly on the
// first '.', and neither half contains '.'). 16 bytes encode to exactly 22 base64url chars — the
// validator enforces that exact shape. The token is PUBLIC routing only (what authenticates is
// client-side: the link secret S, or the pinned keys on a reconnect — neither reaches the server).
//
// TOKEN ROOMS ARE JOIN-OR-CREATE (since 2026-09-25): the client TAKES a token (`room=<token>`), and
// the first arrival creates the room. A link/QR creator draws its own random token; a reconnecting
// pair DERIVES the same token from a secret both devices hold, and each side simply asks for it —
// whoever is first opens the room, the other finds it, and nobody carries a code. On the wire the
// two are indistinguishable, which is the point: this server cannot tell "these two have met before"
// from a first meeting, and cannot tell which side initiated. The `create=1&codeType=token`
// server-allocation path is kept for compatibility but the shipped client no longer uses it. A token
// also names an invite room (codeType=invite); a join-or-create arrival at such a token FINDS the
// invite room, it never opens a second one.
const TOKEN_ROOM_BYTES = 16;
const TOKEN_ROOM_LEN   = Math.ceil((TOKEN_ROOM_BYTES * 4) / 3); // 16 → 22 base64url chars (no padding)
const TOKEN_RE         = new RegExp(`^[A-Za-z0-9_-]{${TOKEN_ROOM_LEN}}$`);
const allocToken       = () => randomBytes(TOKEN_ROOM_BYTES).toString('base64url'); // CSPRNG, 128-bit, base64url
// Per-IP attempt rate-limits (managed apps only; REMOTE IPs only — loopback is the trusted local
// nginx/dev/tests). Two INDEPENDENT fixed-window budgets over the same window:
//   · IP_RL_MAX — JOINS by a guessable code (4 digits or a word, including a word that names an
//     invite room). Slows enumeration of the small 4-digit and word spaces.
//   · IP_CREATE_RL_MAX — CREATES of any room and JOINS by token. Nothing here can be guessed (the
//     server allocates, or the 128-bit token is the client's), so it only bounds churn; it is apart
//     so that a busy network creating rooms never eats the anti-guessing budget, and vice versa.
// Legitimate use (incl. reconnect, which re-uses the rendezvous) makes only a few attempts.
const IP_RL_WINDOW_MS  = Number(process.env.IP_RL_WINDOW_MS)  || 60000;      // ~1 min window (both budgets)
const IP_RL_MAX        = Number(process.env.IP_RL_MAX)        || 60;         // guessable-code joins per window per IP
const IP_CREATE_RL_MAX = Number(process.env.IP_CREATE_RL_MAX) || 120;        // creates + token joins per window per IP
// TURN relay credentials (Reliable / relay-fallback mode). The signaling server mints SHORT-LIVED,
// HMAC-derived coturn credentials on demand (coturn `use-auth-secret` / "REST API" scheme) so a 1:1
// pair that can't reach each other directly can fall back to a relay. The shared secret is coturn's
// `static-auth-secret` and lives ONLY here — the client never sees it, only a per-session derived
// credential. coturn recomputes the same HMAC from the `username` and enforces the embedded expiry,
// so there is NO server↔coturn round-trip. Leave TURN_SECRET empty to disable: the server then
// answers turn-request with empty urls and the client stays direct-only (Max-privacy). coturn is
// configured from deploy/turn/ (install.sh renders its static-auth-secret FROM this TURN_SECRET) and
// needs an open relay-port range + quotas.
const TURN_SECRET     = process.env.TURN_SECRET || '';                       // == coturn static-auth-secret; SERVER-ONLY, never sent to clients
const TURN_URLS       = (process.env.TURN_URLS || '')                        // comma-separated turn(s):… URIs → array; '' ⇒ relay disabled
  .split(',').map((s) => s.trim()).filter(Boolean);
const TURN_CRED_TTL_S = Number(process.env.TURN_CRED_TTL_S) || 3600;         // credential lifetime (~1h); the username embeds the unix-expiry
const TURN_RL_MAX       = Number(process.env.TURN_RL_MAX)       || 10;       // credentials minted per window per remote IP
const TURN_RL_WINDOW_MS = Number(process.env.TURN_RL_WINDOW_MS) || 600000;   // window length (~10 min)
// Dev-only origin allowlist for a Vite dev server. Overridable (comma-separated) ONLY so a test run
// can serve the app on another port when 5173 is taken on the host — production is unaffected, the
// whole list is empty unless NODE_ENV !== 'production'. Without this, an app served anywhere but
// 5173 gets every socket closed with 4003 'origin not allowed', which looks like a broken app.
const devOrigins = DEV
  ? (process.env.DEV_ORIGINS || 'http://localhost:5173').split(',').map((s) => s.trim()).filter(Boolean)
  : [];
// base32-ish alphabet without ambiguous chars (no 0/o/1/l), for longer codes if needed.
const SAFE32 = 'abcdefghijkmnpqrstuvwxyz23456789';
const randStr = (n, alphabet = SAFE32) =>
  Array.from({ length: n }, () => alphabet[randomInt(alphabet.length)]).join('');
// "words" method rendezvous: a PUBLIC room id drawn from EFF short #2. Membership lookup
// (handles e.g. "yo-yo") instead of a regex, since we own the authoritative list anyway.
const WORD_SET = new Set(WORDLIST);
const pickWord = () => WORDLIST[randomInt(WORDLIST.length)];
const APPS = {
  // hushsend.frelikh.dev — create/join, strictly 1:1 transfer (coturn fallback client-side)
  filetransfer: {
    // Managed: self-destruct TTL + per-IP attempt rate-limits (anti-farming of the PUBLIC code
    // space), for ALL four codeTypes (4-digit room, words, token, invite). The SEAT CAP is NOT tied
    // to `managed` — it is codeType-dependent (see `maxPeers` in the handler): the 4-digit ROOM
    // rendezvous is a LOBBY of up to `maxPeers` peers (each sees the others and picks whom to open a
    // 1:1 channel with); the words, link/QR token and invite rendezvous are strictly 1:1
    // (ONE_TO_ONE_MAX_PEERS). An invite room needs both `wordCode` and `tokenCode` below.
    managed: true,
    maxPeers: Number(process.env.FILETRANSFER_MAX_PEERS) || 8, // 4-digit ROOM lobby size (words/token are always 1:1)
    code: /^\d{4}$/,                                  // 4-digit ROOM rendezvous label (NOT a secret)
    allocate: () => String(randomInt(10000)).padStart(4, '0'),  // ← lengthen here for unguessable ROOM codes
    // Parallel "words" rendezvous (?codeType=word). The 4-digit `code`/`allocate` path is the
    // ROOM method only now; only the words method asks for a word.
    wordCode: {
      valid: (s) => WORD_SET.has(s),                  // membership, not regex (covers "yo-yo")
      allocate: () => pickWord(),                      // one PUBLIC word from EFF short #2
    },
    // High-entropy rendezvous (?codeType=token) — link/QR and the codeless reconnect. A 128-bit
    // unguessable token; strangers can't enumerate/squat it. PUBLIC routing only; what authenticates
    // is client-side (link secret S / pinned keys). JOIN-OR-CREATE: see the TOKEN comment above.
    tokenCode: {
      valid: (s) => TOKEN_RE.test(s),                 // strict format/length (base64url, 22 chars)
      allocate: allocToken,                            // 16 CSPRNG bytes → base64url (compat path only)
      joinMayCreate: true,                             // the first arrival at a token opens its room
    },
    joinMayCreate: false,                             // 4-digit / words: join must hit an EXISTING room
    origins: ['https://hushsend.frelikh.dev', ...devOrigins],
  },
  // hushclip.frelikh.dev — shared-clipboard mesh, shared code among own devices, no fallback
  clipboard: {
    maxPeers: Number(process.env.CLIPBOARD_MAX_PEERS) || 8,
    code: /^[A-Za-z0-9-]{1,32}$/,                     // bounded; tighten to your client's format
    allocate: () => randStr(6),                       // only used if a client sends create=1
    joinMayCreate: true,                              // first device creates the room by joining
    origins: ['https://hushclip.frelikh.dev', ...devOrigins],
  },
};
// Readable id parts. ids are labels, NOT secrets, so plain word picks are fine.
const ADJECTIVES = ['brave','calm','swift','bright','quiet','clever','gentle','bold','lucky','merry','eager','jolly','keen','neat','proud','witty','sunny','cozy','mellow','nimble','plucky','snappy','spry','zesty','breezy','chipper','dapper','frosty','golden','hardy','jovial','lively','peppy','quirky','rustic','silky','tidy','upbeat','vivid','wily'];
const ANIMALS    = ['otter','fox','panda','koala','lynx','robin','heron','finch','gecko','tapir','bison','ibex','lemur','narwhal','quokka','raccoon','walrus','badger','beaver','falcon','marmot','ocelot','pelican','puffin','wombat','alpaca','bobcat','cardinal','dolphin','ferret','gopher','hedgehog','iguana','jaguar','kestrel','mongoose','newt','osprey','raven','sparrow'];
const pick = (arr) => arr[randomInt(arr.length)];
// unique readable id within a room (so addressing `to` stays unambiguous)
function makeReadableId(peers) {
  for (let i = 0; i < 20; i++) {
    const id = `${pick(ADJECTIVES)}-${pick(ANIMALS)}`;
    if (!peers.has(id)) return id;
  }
  let id; // ultra-rare collision fallback
  do { id = `${pick(ADJECTIVES)}-${pick(ANIMALS)}-${randomInt(100)}`; } while (peers.has(id));
  return id;
}
// Roster entry a peer's socket projects to others (welcome.peers / peer-joined): readable id + the
// server-stamped join time. Cosmetic metadata, never authn. (A client-sent coarse `device` label rode
// along until 2026-09-27; no screen showed it, so it is no longer read or relayed — an old client's
// `?device=` is simply ignored.)
function peerInfo(ws) {
  return { id: ws._id, joinedAt: ws._joinedAt || 0 };
}
// allocate a fresh code not currently in use for this app (atomic: handler is synchronous).
// `allocate` is the per-codeType generator (4-digit for the room, a word for "words" and invites).
// A code is in use if it names a room OR is an invite's word alias — words rooms and invites draw
// from ONE word space.
function allocateCode(app, allocate) {
  for (let i = 0; i < ALLOC_TRIES; i++) {
    const c = allocate();
    const k = `${app}:${c}`;
    if (!rooms.has(k) && !aliases.has(k)) return c;
  }
  return null; // space too crowded
}
// Resolve the code shape (validator + allocator [+ joinMayCreate]) for this connection's codeType.
// The default is the app's 4-digit `code`/`allocate` (the ROOM method); `?codeType=word` selects the
// word rendezvous; `?codeType=token` the high-entropy token rendezvous (link/QR + reconnect), which
// is the one shape that may be brought into being by a JOIN. Anything else — an unknown codeType, and
// `invite` on a join (invite is create-only) — is the 4-digit room, which a join never creates.
function codeSpec(cfg, codeType) {
  if (codeType === 'word'  && cfg.wordCode)  return cfg.wordCode;
  if (codeType === 'token' && cfg.tokenCode) return cfg.tokenCode;
  return { valid: (s) => cfg.code.test(s), allocate: cfg.allocate };
}
// Strip the IPv6-mapped-IPv4 prefix so "::ffff:203.0.113.7" is counted as "203.0.113.7".
function normalizeIp(ip) {
  if (!ip) return 'unknown';
  ip = String(ip).trim();
  const m = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  return m ? m[1] : ip;
}
// Real client IP, used for the per-IP caps. Behind a proxy we must NOT trust the LEFTMOST
// X-Forwarded-For entry — that's whatever the client sent, and an appending proxy (nginx's
// $proxy_add_x_forwarded_for) leaves it client-controlled, which would let one attacker rotate
// fake IPs and slip every per-IP cap (then only MAX_CONNS_TOTAL is left). We trust ONLY what
// our own proxy sets:
//   1) X-Real-IP  (nginx: `proxy_set_header X-Real-IP $remote_addr;` overwrites any client value)
//   2) else the XFF entry our proxy appended: the Nth from the RIGHT (N = TRUSTED_PROXY_HOPS).
function clientIp(req) {
  if (TRUST_PROXY) {
    const real = req.headers['x-real-ip'];
    if (real) return normalizeIp(Array.isArray(real) ? real[0] : real);
    const xff = req.headers['x-forwarded-for'];
    if (xff) {
      const parts = String(xff).split(',').map((s) => s.trim()).filter(Boolean);
      const fromRight = parts[parts.length - TRUSTED_PROXY_HOPS];
      if (fromRight) return normalizeIp(fromRight);
    }
  }
  return normalizeIp(req.socket.remoteAddress);
}
const rooms      = new Map(); // "appId:code" -> Map<peerId, ws>   (an invite room: keyed by its token)
const aliases    = new Map(); // "appId:word" -> "appId:token" — an invite room's second name
const roomMeta   = new Map(); // "appId:code" -> { creatorWs, oneToOne, timer[, invite: true, aliasKey] } — managed rooms (TTL + creator-only destroy/kick)
const ipCounts   = new Map(); // ip -> live connection count (global per-IP cap)
const ipAttempts = new Map(); // ip -> { windowStart, count } — per-IP guessable-code join rate (managed apps)
const ipCreates  = new Map(); // ip -> { windowStart, count } — per-IP create + token-join rate (managed apps)
// Loopback is the trusted local path: behind nginx the real client always arrives via X-Real-IP and
// never looks like loopback, so 127.0.0.1 / ::1 here is only the local proxy, dev, or tests — never
// throttled. (Keeps the per-IP attempt rate-limits targeted at REMOTE enumeration.)
const isLoopback = (ip) => ip === '127.0.0.1' || ip === '::1';
// Per-IP fixed-window rate-limit for room ATTEMPTS (counts failed joins too, so it bounds enumeration
// of the small 4-digit and word spaces). `map`/`max` pick the budget: ipAttempts/IP_RL_MAX for joins
// by a guessable code, ipCreates/IP_CREATE_RL_MAX for creates and token joins. Loopback is exempt
// (above). Returns true when the caller is OVER budget for the current window and should be bounced;
// mutates the window in place.
function attemptRateLimited(ip, map, max) {
  if (isLoopback(ip)) return false;
  const now = Date.now();
  let rec = map.get(ip);
  if (!rec || now - rec.windowStart > IP_RL_WINDOW_MS) { rec = { windowStart: now, count: 0 }; map.set(ip, rec); }
  rec.count++;
  return rec.count > max;
}
const turnMints = new Map(); // ip -> { windowStart, count } — per-IP TURN credential mint rate
function turnRateLimited(ip) {
  if (isLoopback(ip)) return false;
  const now = Date.now();
  let rec = turnMints.get(ip);
  if (!rec || now - rec.windowStart > TURN_RL_WINDOW_MS) { rec = { windowStart: now, count: 0 }; turnMints.set(ip, rec); }
  rec.count++;
  return rec.count > TURN_RL_MAX;
}
// Invalidate a managed room: notify its members (except an optional initiator), close their sockets
// (4010), free the rendezvous code (and an invite's word alias), and cancel the TTL. Used by the TTL
// timer (reason 'expired') and the creator's destroy command (reason 'destroyed'). Safe to call once.
// NOTE: after a pair is already connected, closing signaling does NOT drop the live P2P DataChannel —
// the TTL only bounds the PRE-connection rendezvous window.
function closeRoom(key, reason, exceptId) {
  forgetMeta(key);
  const peers = rooms.get(key);
  if (!peers) return;
  rooms.delete(key); // free the code immediately so a new create can reuse it
  for (const [id, peer] of peers) {
    if (id === exceptId) continue;
    sendJSON(peer, { type: 'room-closed', reason });
    peer.close(4010, reason);
  }
}
// Drop a managed room's meta: cancel its TTL and free an invite's word alias (identity-guarded, so a
// word already re-allocated to another room is left alone).
function forgetMeta(key) {
  const meta = roomMeta.get(key);
  if (!meta) return;
  if (meta.timer) clearTimeout(meta.timer);
  if (meta.aliasKey && aliases.get(meta.aliasKey) === key) aliases.delete(meta.aliasKey);
  roomMeta.delete(key);
}
// Build a managed-room TTL timer that invalidates the room (freeing its code) when it fires. unref()
// so a pending timer never keeps the process alive. The 4-digit lobby re-arms this on every join
// (idle-timeout: an actively-joined lobby lives, a stale one expires); the 1:1 rooms (words, token,
// invite) arm it once at CREATE and never re-arm (for words it bounds secret-word guessing regardless
// of join activity).
function makeTtlTimer(key, ttlMs) {
  const timer = setTimeout(() => closeRoom(key, 'expired'), ttlMs);
  if (timer.unref) timer.unref();
  return timer;
}
// Health endpoint for LB/uptime checks; WS upgrades are handled separately by the WSS.
const server = createServer((req, res) => {
  if (req.method === 'GET' && (req.url === '/health' || req.url === '/')) {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('ok');
  } else {
    res.writeHead(426, { 'content-type': 'text/plain' });
    res.end('upgrade required');
  }
});
const wss = new WebSocketServer({ server, maxPayload: MAX_PAYLOAD });
wss.on('connection', (ws, req) => {
  ws.on('error', () => {}); // FIRST: a socket 'error' with no listener crashes the whole process
  const url        = new URL(req.url, 'http://localhost');
  const app        = url.searchParams.get('app') || '';
  const wantCreate = url.searchParams.get('create') === '1';
  const roomParam  = url.searchParams.get('room') || '';
  const codeType   = url.searchParams.get('codeType') || ''; // '' = 4-digit room; 'word' = EFF short #2; 'token' = link/QR 128-bit token; 'invite' = token + word (create only)
  const origin     = req.headers.origin;
  const ip         = clientIp(req);
  const cfg = APPS[app];
  if (!cfg)                                          return ws.close(4000, 'unknown app');
  // Three codeTypes are strictly 1:1: the WORDS rendezvous (codeType=word), the link/QR high-entropy
  // TOKEN rendezvous (codeType=token) and the INVITE room (codeType=invite, CREATE only — its joiners
  // arrive as word or token). Every OTHER rendezvous (4-digit room, clipboard) is a multi-peer lobby.
  // `is1to1` drives BOTH the seat cap and the TTL (1:1 rooms arm from CREATE and never re-arm).
  // (`managed` ≠ 1:1 — see ONE_TO_ONE_MAX_PEERS.)
  const isWordRoom   = codeType === 'word'  && !!cfg.wordCode;
  const isTokenRoom  = codeType === 'token' && !!cfg.tokenCode;
  const isInviteRoom = codeType === 'invite' && wantCreate && !!cfg.wordCode && !!cfg.tokenCode;
  const is1to1       = isWordRoom || isTokenRoom || isInviteRoom;
  // Origin is hygiene, not authn (a non-browser client can omit it). Browsers always send it.
  if (!origin || !cfg.origins.includes(origin))      return ws.close(4003, 'origin not allowed');
  // Global resource caps (checked before we create/join anything).
  if (wss.clients.size > MAX_CONNS_TOTAL)             return ws.close(4005, 'server busy');
  if ((ipCounts.get(ip) || 0) >= MAX_CONNS_PER_IP)   return ws.close(4006, 'too many connections');
  // Per-IP attempt rate-limits (managed apps only — the file-transfer rendezvous). Count EVERY attempt
  // that gets this far, including ones that will fail to find a room. A JOIN by a guessable code (4
  // digits — also what an unknown codeType falls back to — or a word) spends the anti-enumeration
  // budget; a CREATE of any kind or a JOIN by token spends the separate create budget. Loopback is
  // exempt (attemptRateLimited).
  const guessable = !wantCreate && !isTokenRoom;
  if (cfg.managed && attemptRateLimited(ip, guessable ? ipAttempts : ipCreates, guessable ? IP_RL_MAX : IP_CREATE_RL_MAX))
                                                     return ws.close(4011, 'too many attempts');
  // Resolve the code shape for this codeType (4-digit by default; a word for ?codeType=word).
  const spec = codeSpec(cfg, codeType);
  // Resolve the room: CREATE (server allocates) vs JOIN (must already exist, unless the app — or the
  // token codeType — opts into join-or-create). `created` drives the managed-room TTL below: a room
  // that came into being on a JOIN (token join-or-create) is armed exactly like one made by CREATE.
  // `aliasKey` is set only for a new invite room (its word).
  let code, key, peers, created = false, aliasKey = null;
  if (isInviteRoom) {
    // INVITE: the client brings the token (`room`), the server allocates the word. The room is stored
    // under the token and the word becomes an alias of it; `welcome.room` carries the word.
    if (!cfg.tokenCode.valid(roomParam))             return ws.close(4001, 'bad room');
    key = `${app}:${roomParam}`;
    if (rooms.has(key))                               return ws.close(4012, 'token taken');
    if (rooms.size >= MAX_ROOMS)                      return ws.close(4005, 'server busy');
    code = allocateCode(app, cfg.wordCode.allocate);
    if (code == null)                                 return ws.close(4005, 'no free rooms');
    aliasKey = `${app}:${code}`;
    peers = new Map();
    rooms.set(key, peers);
    aliases.set(aliasKey, key);
    created = true;
  } else if (wantCreate) {
    if (rooms.size >= MAX_ROOMS)                      return ws.close(4005, 'server busy');
    code = allocateCode(app, spec.allocate);
    if (code == null)                                 return ws.close(4005, 'no free rooms');
    key = `${app}:${code}`;
    peers = new Map();
    rooms.set(key, peers);
    created = true;
  } else {
    if (!spec.valid(roomParam))                       return ws.close(4001, 'bad room');
    code = roomParam;
    key = `${app}:${code}`;
    peers = rooms.get(key);
    // A word may be an invite room's alias: follow it to the room (stored under its token).
    if (!peers && isWordRoom && aliases.has(key)) {
      key = aliases.get(key);
      peers = rooms.get(key);
    }
    if (!peers) {
      if (!cfg.joinMayCreate && !spec.joinMayCreate)  return ws.close(4009, 'room not found');
      if (rooms.size >= MAX_ROOMS)                    return ws.close(4005, 'server busy');
      peers = new Map();
      rooms.set(key, peers);
      created = true;
    }
  }
  // Seat cap is codeType-dependent (NOT the `managed` flag): the WORDS and the link/QR TOKEN
  // rendezvous are both strictly 1:1 (ONE_TO_ONE_MAX_PEERS) — words serializes guessing, token
  // guarantees a single receiver for a one-time link. An INVITE room is 1:1 too: its creator arrives
  // as invite, its joiners as word or token, all against the same two seats. The 4-digit ROOM and the
  // clipboard mesh keep their lobby size (cfg.maxPeers). An extra joiner past the cap gets "room full".
  const maxPeers = is1to1 ? ONE_TO_ONE_MAX_PEERS : cfg.maxPeers;
  if (peers.size >= maxPeers)                         return ws.close(4002, 'room full');
  // Per-IP-per-room cap: by DEFAULT the room's OWN seat cap (`maxPeers` above), so the binding
  // per-room limit is the room cap and a co-located group behind one IP can still fill the room.
  // A LOWER MAX_PER_IP_PER_ROOM override re-tightens this (one IP can't fill a room then).
  const perIpPerRoomCap = MAX_PER_IP_PER_ROOM || maxPeers;
  let sameIp = 0;
  for (const p of peers.values()) if (p._ip === ip) sameIp++;
  if (sameIp >= perIpPerRoomCap)                     return ws.close(4007, 'too many from your network');
  // Accepted — register.
  const selfId = makeReadableId(peers);
  ws._id = selfId; ws._ip = ip; ws._roomKey = key; ws.isAlive = true;
  ws._joinedAt = Date.now(); // lobby-roster metadata (cosmetic; OUR clock)
  ws._msgWindowStart = Date.now(); ws._msgCount = 0;
  ipCounts.set(ip, (ipCounts.get(ip) || 0) + 1);
  ws.on('pong', () => { ws.isAlive = true; });
  // newcomer learns its id, the room code (esp. needed for create), and the roster already here
  // (each peer's id + server-stamped joinedAt) so it can pick whom to pair with.
  sendJSON(ws, { type: 'welcome', selfId, room: code, peers: [...peers.values()].map(peerInfo) });
  // everyone else learns a peer arrived (with its joinedAt for their roster). In an invite room the
  // CREATOR also learns which name the newcomer used (`via` = its codeType, 'word' or 'token') — a UX
  // hint only: the server is untrusted, so the client must not treat it as proof of anything.
  const inviteMeta = roomMeta.get(key);
  const inviteCreatorWs = inviteMeta && inviteMeta.invite ? inviteMeta.creatorWs : null;
  for (const peer of peers.values()) {
    const frame = { type: 'peer-joined', peerId: selfId, joinedAt: ws._joinedAt };
    if (peer === inviteCreatorWs) frame.via = isWordRoom ? 'word' : 'token';
    sendJSON(peer, frame);
  }
  peers.set(selfId, ws);
  // Managed-room lifecycle: whoever brought the room into being (CREATE, or the first arrival at a
  // join-or-create token) is pinned as its creator — by SOCKET, not by readable id, so a later peer
  // that happens to draw the same id inherits nothing — and only that socket may destroy the room or
  // kick from it; the right is dropped when the creator's socket closes. The TTL is
  // armed so a leaked/known rendezvous can't be guessed against forever. The 4-digit, words, token
  // and invite paths use their own TTL knobs. After connected the client ignores the resulting
  // signaling close (the P2P channel lives on); a reconnecting client still waiting alone simply
  // takes the token again (a fresh room, same token within its time bucket).
  //
  // The 4-digit lobby uses an IDLE timeout: each JOIN re-arms the timer, so an actively-joined lobby
  // stays alive while a stale one (ROOM_TTL_MS with no new joins) still expires and frees the code.
  // The 1:1 WORDS, TOKEN and INVITE rooms do NOT re-arm — their TTL stays armed from CREATE (a re-arm
  // would let an attacker keep a 1:1 room alive by rejoining; for words it would also defeat the
  // guessing bound). An invite room's meta also remembers its word, so every teardown frees both.
  if (cfg.managed && created) {
    const ttlMs = isInviteRoom ? INVITE_ROOM_TTL_MS : isWordRoom ? WORD_ROOM_TTL_MS : isTokenRoom ? TOKEN_ROOM_TTL_MS : ROOM_TTL_MS;
    const meta = { creatorWs: ws, oneToOne: is1to1, timer: makeTtlTimer(key, ttlMs) };
    if (isInviteRoom) { meta.invite = true; meta.aliasKey = aliasKey; }
    roomMeta.set(key, meta);
  } else if (cfg.managed && !is1to1) {
    // JOIN into a 4-digit lobby → re-arm the idle TTL (the room meta was created by the creator).
    const meta = roomMeta.get(key);
    if (meta) {
      clearTimeout(meta.timer);
      meta.timer = makeTtlTimer(key, ROOM_TTL_MS);
    }
  }
  ws.on('message', (data) => {
    // fixed-window message rate limit (bounds relay-flood and parse-CPU abuse)
    const now = Date.now();
    if (now - ws._msgWindowStart > MSG_WINDOW_MS) { ws._msgWindowStart = now; ws._msgCount = 0; }
    if (++ws._msgCount > MSG_HARD_LIMIT) return ws.close(4008, 'rate limit');
    if (ws._msgCount > MSG_SOFT_LIMIT) return;              // drop, don't relay
    let msg;
    try { msg = JSON.parse(data); } catch { return; }       // binary / garbage -> ignored
    // Creator-only managed-room teardown: free the code + evict the joiner. Honored ONLY from the
    // socket that created the room (a joiner can't tear down someone else's rendezvous, and the
    // socket of a room already torn down can't reach a NEW room under the same key — its meta holds
    // another socket). The creator's own socket is left open (exceptId) — it manages its own next
    // step client-side. closeRoom frees the names synchronously, which a plain socket close does not
    // (that waits for the closing handshake): a client that wants its names free at once destroys first.
    if (msg.type === 'destroy') {
      const meta = roomMeta.get(ws._roomKey);
      if (meta && meta.creatorWs === ws) closeRoom(ws._roomKey, 'destroyed', selfId);
      return;
    }
    // Creator-only seat release in a managed 1:1 room (word, token, invite): close the named peer's
    // socket (4013 'removed') so the one seat is free again — after a failed attempt, a stranger who
    // guessed the word must not hold it until it leaves on its own. The room, its names and its TTL
    // are untouched. The seat is freed HERE, synchronously (the creator gets its peer-left now and the
    // next arrival finds the seat), not when the kicked socket finishes closing. Same gate as destroy;
    // anything else (not the creator, a lobby, an unknown peerId, oneself) is silently ignored. The
    // creator still can't choose who comes next — that stays the client's job (PAKE / link secret).
    if (msg.type === 'kick') {
      const meta = roomMeta.get(ws._roomKey);
      if (!meta || meta.creatorWs !== ws || !meta.oneToOne || rooms.get(ws._roomKey) !== peers) return;
      const target = typeof msg.peerId === 'string' ? peers.get(msg.peerId) : undefined;
      if (!target || target === ws) return;
      peers.delete(msg.peerId);
      for (const peer of peers.values()) sendJSON(peer, { type: 'peer-left', peerId: msg.peerId });
      target.close(4013, 'removed');
      return;
    }
    // TURN credentials for the Reliable / relay-fallback mode (MANAGED apps only — the file-transfer
    // rendezvous; clipboard has no server fallback). The client asks when a direct path fails. We mint
    // a SHORT-LIVED coturn credential (use-auth-secret scheme): the username is a FUTURE unix-expiry
    // plus a random id (`<expiry>:<16 hex>` — unique per mint, so coturn's user-quota counts per
    // credential), and the credential is base64(HMAC-SHA1(static-auth-secret, username)). coturn recomputes the same
    // HMAC and enforces the expiry, so the shared secret never leaves this process — only the derived
    // per-session credential is sent. If TURN is unconfigured (no TURN_SECRET) OR the app isn't managed,
    // we answer with EMPTY urls so the client treats relay as unavailable and stays direct-only — never
    // an error, never a leak. Mints are rate-limited per remote IP (TURN_RL_MAX per TURN_RL_WINDOW_MS,
    // loopback exempt); a caller over budget gets the same EMPTY answer.
    if (msg.type === 'turn-request') {
      if (!cfg.managed || !TURN_SECRET || turnRateLimited(ws._ip)) {
        return sendJSON(ws, { type: 'turn-credentials', urls: [], username: '', credential: '', ttl: 0 });
      }
      const username = `${Math.floor(Date.now() / 1000) + TURN_CRED_TTL_S}:${randomBytes(8).toString('hex')}`; // unix-expiry coturn checks + a per-mint id
      const credential = createHmac('sha1', TURN_SECRET).update(username).digest('base64');
      return sendJSON(ws, { type: 'turn-credentials', urls: TURN_URLS, username, credential, ttl: TURN_CRED_TTL_S });
    }
    if (msg.type !== 'signal' || !msg.to || msg.to === selfId) return;
    if (peers.get(selfId) !== ws) return;                     // kicked: no longer a member, nothing to relay
    const target = peers.get(msg.to);                        // only peers in THIS room are addressable
    if (!target || target.readyState !== target.OPEN) return;
    sendJSON(target, { type: 'signal', from: selfId, data: msg.data }); // server sets `from` (no spoofing)
  });
  ws.on('close', () => {
    const n = (ipCounts.get(ip) || 1) - 1;
    if (n <= 0) ipCounts.delete(ip); else ipCounts.set(ip, n);
    // A kicked socket was already taken out of the room (and its peer-left sent) by the kick; its id
    // may even belong to a newcomer by now — so only a socket still holding its own seat leaves here.
    if (peers.get(selfId) === ws) {
      peers.delete(selfId);
      for (const peer of peers.values()) sendJSON(peer, { type: 'peer-left', peerId: selfId });
    }
    // The creator's rights end with its socket (a room can outlive it with the joiner inside).
    const ownMeta = roomMeta.get(key);
    if (ownMeta && ownMeta.creatorWs === ws) ownMeta.creatorWs = null;
    // identity-guarded delete: stays correct even if a future async close handler interleaves
    if (rooms.get(key) === peers && peers.size === 0) {
      rooms.delete(key);
      // Cancel a managed room's TTL when it empties on its own, so the timer can't later fire on a
      // DIFFERENT room that reused the same freed code; an invite room's word is freed with it.
      forgetMeta(key);
    }
  });
});
// Heartbeat: drop ghosts that never fired 'close' (frees their room + IP slot).
// terminate() emits 'close', so the cleanup handler above still runs.
const interval = setInterval(() => {
  wss.clients.forEach((ws) => {
    if (ws.isAlive === false) return ws.terminate();
    ws.isAlive = false;
    ws.ping();
  });
  // Prune stale per-IP attempt windows so the map can't grow unbounded with one-shot IPs.
  const now = Date.now();
  for (const [ip, rec] of ipAttempts) if (now - rec.windowStart > IP_RL_WINDOW_MS) ipAttempts.delete(ip);
  for (const [ip, rec] of ipCreates) if (now - rec.windowStart > IP_RL_WINDOW_MS) ipCreates.delete(ip);
  for (const [ip, rec] of turnMints) if (now - rec.windowStart > TURN_RL_WINDOW_MS) turnMints.delete(ip);
}, HEARTBEAT_MS);
wss.on('close', () => clearInterval(interval));
function sendJSON(ws, obj) {
  if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(obj));
}
// Graceful shutdown: stop accepting, close open sockets, then exit.
function shutdown() {
  clearInterval(interval);
  for (const ws of wss.clients) ws.close(1001, 'server shutting down');
  wss.close(() => server.close(() => process.exit(0)));
  setTimeout(() => process.exit(0), 5000).unref(); // force-exit if sockets linger
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
server.listen(PORT, HOST, () => {
  console.log(`Mesh signaling server listening on ${HOST}:${PORT}`);
  // Deploy config summary (NO secrets) — one scannable line to confirm the LIVE config after a
  // start/restart (see deploy/DEPLOY.md). TRUST_PROXY + nginx's `X-Real-IP` are CRITICAL behind a
  // proxy: without them every client looks like loopback (127.0.0.1), so the per-IP caps collapse
  // onto a single bucket and the 4011 attempt rate-limits (loopback-exempt) silently never fire.
  // We print WHETHER TURN is configured + how many relay URLs are set, but NEVER the TURN_SECRET
  // itself (it is shared with coturn and is server-only — see .env.example).
  console.log(
    `[config] env=${DEV ? 'development' : 'production'}` +
      ` trustProxy=${TRUST_PROXY ? 'on' : 'OFF'}` +
      ` turn=${TURN_SECRET ? `configured(${TURN_URLS.length} url${TURN_URLS.length === 1 ? '' : 's'})` : 'disabled'}` +
      ` maxConnsTotal=${MAX_CONNS_TOTAL}` +
      ` maxConnsPerIp=${MAX_CONNS_PER_IP}` +
      ` maxRooms=${MAX_ROOMS}` +
      ` maxPerIpPerRoom=${MAX_PER_IP_PER_ROOM || `room-cap(${APPS.filetransfer.maxPeers})`}` +
      ` filetransferMaxPeers=${APPS.filetransfer.maxPeers}` +
      ` roomTtlMs=${ROOM_TTL_MS}` +
      ` wordRoomTtlMs=${WORD_ROOM_TTL_MS}` +
      ` tokenRoomTtlMs=${TOKEN_ROOM_TTL_MS}` +
      ` inviteRoomTtlMs=${INVITE_ROOM_TTL_MS}` +
      ` ipRlMax=${IP_RL_MAX}/${IP_RL_WINDOW_MS}ms` +
      ` ipCreateRlMax=${IP_CREATE_RL_MAX}/${IP_RL_WINDOW_MS}ms` +
      ` turnRlMax=${TURN_RL_MAX}/${TURN_RL_WINDOW_MS}ms`,
  );
  if (!TRUST_PROXY) {
    console.warn(
      '[config] WARNING: TRUST_PROXY is OFF — behind nginx set TRUST_PROXY=1 and ' +
        '`proxy_set_header X-Real-IP $remote_addr;`, else per-IP caps/rate-limit see only loopback.',
    );
  }
});
