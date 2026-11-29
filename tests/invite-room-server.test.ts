import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { spawn, type ChildProcess } from 'node:child_process';
import net from 'node:net';
import { randomBytes } from 'node:crypto';

/**
 * Integration coverage for the INVITE room (codeType=invite) in signaling-server.js and the two
 * per-IP attempt budgets that came with it.
 *
 * An invite room is ONE strictly-1:1 room with two names: the 128-bit token its creator brings
 * (`create=1&codeType=invite&room=<token>`) and a public word the server allocates (returned in
 * `welcome.room`). It is joined by the existing paths only — `room=<word>&codeType=word` or
 * `room=<token>&codeType=token` — and the creator's `peer-joined` carries `via`. Every way the room
 * ends (destroy, TTL, the last socket leaving) frees BOTH names; the cases below prove it by
 * behaviour: the word no longer joins (4009) and the token can be taken by a new invite again.
 *
 * Also here: the creator's `kick` (frees the one seat of a 1:1 room without ending it), creator rights
 * bound to the creator's socket, and the defaults the server starts with.
 *
 * Each concern spawns its OWN signaling server (own port + env, 8104–8108) and drives it with Node's
 * global WebSocket (undici), which lets us set the Origin the server requires and a fake X-Real-IP.
 */

const ORIGIN = 'http://localhost:5173'; // a dev origin the server trusts under NODE_ENV=development

/** A tiny promise-friendly WebSocket client that records inbound JSON frames and the close event. */
class TestClient {
  readonly ws: WebSocket;
  readonly messages: Record<string, unknown>[] = [];
  closeEvent: { code: number; reason: string } | null = null;

  constructor(url: string, headers: Record<string, string>) {
    this.ws = new WebSocket(url, { headers } as unknown as string[]);
    this.ws.onmessage = (e) => {
      try {
        this.messages.push(JSON.parse(String(e.data)));
      } catch {
        /* ignore non-JSON */
      }
    };
    this.ws.onclose = (e) => {
      this.closeEvent = { code: e.code, reason: e.reason };
    };
    this.ws.onerror = () => {}; // a connection error surfaces as a close; don't crash the test
  }

  /** Wait for a frame whose `type` matches; rejects on timeout. */
  waitFor(type: string, timeoutMs = 3000): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      const found = this.messages.find((m) => m.type === type);
      if (found) return resolve(found);
      const start = Date.now();
      const id = setInterval(() => {
        const hit = this.messages.find((m) => m.type === type);
        if (hit) {
          clearInterval(id);
          resolve(hit);
        } else if (Date.now() - start > timeoutMs) {
          clearInterval(id);
          reject(new Error(`timeout waiting for '${type}'`));
        }
      }, 20);
    });
  }

  /** Wait for the n-th (1-based) frame whose `type` matches; rejects on timeout. */
  waitForNth(type: string, n: number, timeoutMs = 3000): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      const start = Date.now();
      const id = setInterval(() => {
        const hits = this.messages.filter((m) => m.type === type);
        if (hits.length >= n) {
          clearInterval(id);
          resolve(hits[n - 1]);
        } else if (Date.now() - start > timeoutMs) {
          clearInterval(id);
          reject(new Error(`timeout waiting for '${type}' #${n}`));
        }
      }, 20);
    });
  }

  count(type: string): number {
    return this.messages.filter((m) => m.type === type).length;
  }

  /** Wait for the socket to close; rejects on timeout. */
  waitClose(timeoutMs = 3000): Promise<{ code: number; reason: string }> {
    return new Promise((resolve, reject) => {
      if (this.closeEvent) return resolve(this.closeEvent);
      const start = Date.now();
      const id = setInterval(() => {
        if (this.closeEvent) {
          clearInterval(id);
          resolve(this.closeEvent);
        } else if (Date.now() - start > timeoutMs) {
          clearInterval(id);
          reject(new Error('timeout waiting for close'));
        }
      }, 20);
    });
  }

  send(obj: unknown): void {
    this.ws.send(JSON.stringify(obj));
  }

  close(): void {
    try {
      this.ws.close();
    } catch {
      /* already closed */
    }
  }
}

const live: TestClient[] = [];
const rawSockets: net.Socket[] = [];
afterEach(() => {
  for (const c of live.splice(0)) c.close();
  for (const sock of rawSockets.splice(0)) sock.destroy();
});

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
const newToken = (): string => randomBytes(16).toString('base64url');

/** Fail loudly instead of attaching to a stranger already holding the port (see room-server.test.ts). */
async function assertPortFree(port: number): Promise<void> {
  const srv = net.createServer();
  await new Promise<void>((resolve, reject) => {
    srv.once('error', (err: NodeJS.ErrnoException) =>
      reject(
        new Error(
          err.code === 'EADDRINUSE'
            ? `port ${port} is already in use — this test spawns its OWN signaling server and would ` +
              `silently attach to the stranger instead. Stop whatever holds ${port} and retry.`
            : `cannot probe port ${port}: ${err.message}`,
        ),
      ),
    );
    srv.once('listening', () => srv.close(() => resolve()));
    srv.listen(port, '127.0.0.1');
  });
}

async function waitForHealth(port: number, timeoutMs = 10000): Promise<void> {
  const start = Date.now();
  for (;;) {
    try {
      if ((await fetch(`http://127.0.0.1:${port}/health`)).ok) return;
    } catch {
      /* not up yet */
    }
    if (Date.now() - start > timeoutMs) throw new Error(`signaling server on :${port} did not become healthy`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

async function startServer(port: number, extraEnv: Record<string, string>): Promise<ChildProcess> {
  await assertPortFree(port);
  const proc = spawn(process.execPath, ['signaling-server.js'], {
    env: { ...process.env, NODE_ENV: 'development', HOST: '127.0.0.1', PORT: String(port), ...extraEnv },
    stdio: 'ignore',
  });
  await waitForHealth(port);
  return proc;
}

/** A fresh documentation-range IP per call, so the per-IP caps never get in the way of a test. */
let ipSeq = 0;
const nextIp = (): string => `198.18.${Math.floor(++ipSeq / 250)}.${(ipSeq % 250) + 1}`;

function client(port: number, query: string, realIp: string = nextIp()): TestClient {
  const c = new TestClient(`ws://127.0.0.1:${port}?${query}`, { Origin: ORIGIN, 'X-Real-IP': realIp });
  live.push(c);
  return c;
}

/**
 * A bare-bones WebSocket joiner over a raw TCP socket that reads the server's first text frame and
 * then never answers anything — in particular not a close frame. It stands for a peer that does not
 * complete the closing handshake, which is what makes "the seat is freed by the kick itself, not by
 * the kicked socket finishing its close" observable.
 */
async function rawJoin(port: number, query: string, realIp: string = nextIp()): Promise<{ welcome: Record<string, unknown>; sock: net.Socket }> {
  const sock = net.connect(port, '127.0.0.1');
  rawSockets.push(sock);
  await new Promise<void>((resolve) => sock.once('connect', () => resolve()));
  sock.write(
    `GET /?${query} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
      `Sec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\n` +
      `Origin: ${ORIGIN}\r\nX-Real-IP: ${realIp}\r\n\r\n`,
  );
  let buf = Buffer.alloc(0);
  const welcome = await new Promise<Record<string, unknown>>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('raw join: no welcome')), 3000);
    sock.on('data', (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      const end = buf.indexOf('\r\n\r\n');
      if (end < 0) return;
      const frame = buf.subarray(end + 4);
      if (frame.length < 2) return;
      let len = frame[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (frame.length < 4) return;
        len = frame.readUInt16BE(2);
        off = 4;
      }
      if (frame.length < off + len) return;
      clearTimeout(timer);
      resolve(JSON.parse(frame.subarray(off, off + len).toString('utf8')));
    });
  });
  return { welcome, sock };
}

/** Send one masked JSON text frame (client → server frames must be masked) over a rawJoin socket. */
function rawSend(sock: net.Socket, obj: unknown): void {
  const payload = Buffer.from(JSON.stringify(obj), 'utf8');
  if (payload.length >= 126) throw new Error('rawSend: small frames only');
  const mask = randomBytes(4);
  const masked = Buffer.from(payload.map((byte, i) => byte ^ mask[i % 4]));
  sock.write(Buffer.concat([Buffer.from([0x81, 0x80 | payload.length]), mask, masked]));
}

const inviteQuery = (token: string): string => `app=filetransfer&create=1&codeType=invite&room=${token}`;
const wordJoin = (word: string): string => `app=filetransfer&room=${word}&codeType=word`;
const tokenJoin = (token: string): string => `app=filetransfer&room=${token}&codeType=token`;

/** Create an invite room; returns the creator, its welcome, the token and the allocated word. */
async function createInvite(port: number, token = newToken()) {
  const a = client(port, inviteQuery(token));
  const welcome = await a.waitFor('welcome');
  return { a, welcome, token, word: welcome.room as string };
}

/**
 * The word and the token of a just-ended invite are both free again: the token can be taken by a new
 * invite (no 4012), and the old word no longer leads anywhere — not even into that new room under the
 * same token, which is where a stale alias would send it.
 */
async function expectBothNamesFree(port: number, word: string, token: string): Promise<void> {
  const again = client(port, inviteQuery(token));
  const welcome = await again.waitFor('welcome');
  expect(again.closeEvent).toBeNull();
  if (welcome.room === word) return; // 1 in 1296: the same word was drawn again for the new room
  const byWord = client(port, wordJoin(word));
  expect((await byWord.waitClose()).code).toBe(4009);
}

describe('invite room: one room, two names', () => {
  const PORT = 8104;
  let server: ChildProcess;
  beforeAll(async () => {
    server = await startServer(PORT, { TRUST_PROXY: '1' });
  });
  afterAll(() => {
    server?.kill();
  });

  it('answers the creator with a server-allocated word and an empty roster', async () => {
    const { welcome, token } = await createInvite(PORT);
    expect(welcome.room).toMatch(/^[a-z]+(-[a-z]+)?$/); // a word of the EFF short list, not the token
    expect(welcome.room).not.toBe(token);
    expect(welcome.peers).toEqual([]);
  });

  it('a join by WORD enters the room; via=word reaches the creator; signals flow both ways', async () => {
    const { a, welcome, word } = await createInvite(PORT);
    const b = client(PORT, wordJoin(word));
    const bw = await b.waitFor('welcome');
    expect(bw.room).toBe(word);
    expect((bw.peers as { id: string }[]).map((p) => p.id)).toEqual([welcome.selfId]);
    expect(bw).not.toHaveProperty('via');

    const joined = await a.waitFor('peer-joined');
    expect(joined.peerId).toBe(bw.selfId);
    expect(joined.via).toBe('word');

    a.send({ type: 'signal', to: bw.selfId, data: { n: 1 } });
    const atB = await b.waitFor('signal');
    expect(atB).toMatchObject({ from: welcome.selfId, data: { n: 1 } });
    b.send({ type: 'signal', to: welcome.selfId, data: { n: 2 } });
    const atA = await a.waitFor('signal');
    expect(atA).toMatchObject({ from: bw.selfId, data: { n: 2 } });
  });

  it('a join by TOKEN finds the same room (no second one); via=token; signals flow both ways', async () => {
    const { a, welcome, token } = await createInvite(PORT);
    const b = client(PORT, tokenJoin(token));
    const bw = await b.waitFor('welcome');
    expect(bw.room).toBe(token);
    expect((bw.peers as { id: string }[]).map((p) => p.id)).toEqual([welcome.selfId]);

    const joined = await a.waitFor('peer-joined');
    expect(joined.via).toBe('token');

    a.send({ type: 'signal', to: bw.selfId, data: 'hello' });
    expect(await b.waitFor('signal')).toMatchObject({ from: welcome.selfId, data: 'hello' });
    b.send({ type: 'signal', to: welcome.selfId, data: 'back' });
    expect(await a.waitFor('signal')).toMatchObject({ from: bw.selfId, data: 'back' });
  });

  it('is 1:1 across both names — a third arrival by either name is bounced 4002', async () => {
    const one = await createInvite(PORT);
    await client(PORT, tokenJoin(one.token)).waitFor('welcome');
    expect((await client(PORT, wordJoin(one.word)).waitClose()).code).toBe(4002);
    expect((await client(PORT, tokenJoin(one.token)).waitClose()).code).toBe(4002);

    const two = await createInvite(PORT);
    await client(PORT, wordJoin(two.word)).waitFor('welcome');
    const third = await client(PORT, tokenJoin(two.token)).waitClose();
    expect(third.code).toBe(4002);
    expect(third.reason).toMatch(/full/i);
  });

  it('a token already in use is refused with 4012 — by another invite or by a token room', async () => {
    const { token } = await createInvite(PORT);
    const dup = await client(PORT, inviteQuery(token)).waitClose();
    expect(dup).toEqual({ code: 4012, reason: 'token taken' });

    const held = newToken();
    await client(PORT, tokenJoin(held)).waitFor('welcome'); // join-or-create opened a token room
    expect((await client(PORT, inviteQuery(held)).waitClose()).code).toBe(4012);
  });

  it('a malformed token is refused with 4001', async () => {
    expect((await client(PORT, inviteQuery('not.a.token')).waitClose()).code).toBe(4001);
    expect((await client(PORT, 'app=filetransfer&create=1&codeType=invite').waitClose()).code).toBe(4001);
  });

  it('via is sent only in an invite room — not in word, token or 4-digit rooms', async () => {
    const w = client(PORT, 'app=filetransfer&create=1&codeType=word');
    const ww = await w.waitFor('welcome');
    client(PORT, wordJoin(ww.room as string));
    expect(await w.waitFor('peer-joined')).not.toHaveProperty('via');

    const t = newToken();
    const t1 = client(PORT, tokenJoin(t));
    await t1.waitFor('welcome');
    client(PORT, tokenJoin(t));
    expect(await t1.waitFor('peer-joined')).not.toHaveProperty('via');

    const r = client(PORT, 'app=filetransfer&create=1');
    const rw = await r.waitFor('welcome');
    client(PORT, `app=filetransfer&room=${rw.room}`);
    expect(await r.waitFor('peer-joined')).not.toHaveProperty('via');
  });

  it('destroy by the creator closes the joiner and frees both names; a joiner cannot destroy', async () => {
    const { a, word, token } = await createInvite(PORT);
    const b = client(PORT, wordJoin(word));
    await b.waitFor('welcome');

    b.send({ type: 'destroy' }); // not the creator → ignored
    await expect(a.waitFor('room-closed', 400)).rejects.toThrow();

    a.send({ type: 'destroy' });
    expect((await b.waitFor('room-closed')).reason).toBe('destroyed');
    expect((await b.waitClose()).code).toBe(4010);
    await expectBothNamesFree(PORT, word, token);
  });

  it('the last socket leaving frees both names (creator alone, and after a pair)', async () => {
    const solo = await createInvite(PORT);
    solo.a.close();
    await solo.a.waitClose();
    await sleep(150);
    await expectBothNamesFree(PORT, solo.word, solo.token);

    const pair = await createInvite(PORT);
    const b = client(PORT, tokenJoin(pair.token));
    await b.waitFor('welcome');
    pair.a.close();
    await pair.a.waitClose();
    await sleep(150);
    // the joiner alone still holds the room under BOTH names
    expect((await client(PORT, inviteQuery(pair.token)).waitClose()).code).toBe(4012);
    b.close();
    await b.waitClose();
    await sleep(150);
    await expectBothNamesFree(PORT, pair.word, pair.token);
  });

  it('word rooms and invites share one word space — no word is handed out twice', async () => {
    // 60 + 60 draws from 1296 words collide with ~99.6% probability unless allocation checks both
    // the rooms and the aliases; every word must be distinct while all 120 rooms are alive.
    const words: string[] = [];
    for (let i = 0; i < 60; i++) {
      words.push((await createInvite(PORT)).word);
      const w = client(PORT, 'app=filetransfer&create=1&codeType=word');
      words.push((await w.waitFor('welcome')).room as string);
    }
    expect(new Set(words).size).toBe(words.length);
  });

  it('kick: the creator removes a word joiner (4013), the seat is free at once, a token join gets in with via=token', async () => {
    const { a, token, word } = await createInvite(PORT);
    const b = client(PORT, wordJoin(word));
    const bw = await b.waitFor('welcome');
    expect((await a.waitFor('peer-joined')).via).toBe('word');

    a.send({ type: 'kick', peerId: bw.selfId });
    expect(await b.waitClose()).toEqual({ code: 4013, reason: 'removed' });
    expect(await a.waitFor('peer-left')).toMatchObject({ peerId: bw.selfId });
    expect(a.count('peer-left')).toBe(1);
    expect(a.closeEvent).toBeNull();

    const c = client(PORT, tokenJoin(token));
    const cw = await c.waitFor('welcome');
    expect((cw.peers as { id: string }[]).length).toBe(1);
    const second = await a.waitForNth('peer-joined', 2);
    expect(second).toMatchObject({ peerId: cw.selfId, via: 'token' });
    await sleep(200);
    expect(a.count('peer-left')).toBe(1); // no second peer-left when the kicked socket finishes closing
  });

  it('kick frees the seat by itself — even when the kicked peer never completes its close', async () => {
    const { a, token, word } = await createInvite(PORT);
    const { welcome: bw, sock } = await rawJoin(PORT, wordJoin(word));
    await a.waitFor('peer-joined');
    a.send({ type: 'kick', peerId: bw.selfId });
    expect(await a.waitFor('peer-left')).toMatchObject({ peerId: bw.selfId });

    // The kicked socket is still open on the wire (it never answered the close), but it is no longer
    // a member: what it sends now must not reach the creator.
    rawSend(sock, { type: 'signal', to: (await a.waitFor('welcome')).selfId, data: 'after-kick' });
    await sleep(300);
    expect(a.count('signal')).toBe(0);

    const c = client(PORT, tokenJoin(token));
    await c.waitFor('welcome');
    expect(c.closeEvent).toBeNull();
    expect((await a.waitForNth('peer-joined', 2)).via).toBe('token');
  });

  it('kick keeps the room and both names: the token stays taken, the word still joins', async () => {
    const { a, token, word } = await createInvite(PORT);
    const b = client(PORT, tokenJoin(token));
    const bw = await b.waitFor('welcome');
    a.send({ type: 'kick', peerId: bw.selfId });
    expect((await b.waitClose()).code).toBe(4013);

    expect((await client(PORT, inviteQuery(token)).waitClose()).code).toBe(4012);
    await client(PORT, wordJoin(word)).waitFor('welcome');
    expect((await a.waitForNth('peer-joined', 2)).via).toBe('word');
  });

  it('kick works in word and token rooms too (1:1), and is ignored in a 4-digit lobby', async () => {
    const w = client(PORT, 'app=filetransfer&create=1&codeType=word');
    const ww = await w.waitFor('welcome');
    const wj = client(PORT, wordJoin(ww.room as string));
    const wjw = await wj.waitFor('welcome');
    w.send({ type: 'kick', peerId: wjw.selfId });
    expect((await wj.waitClose()).code).toBe(4013);

    const t = newToken();
    const t1 = client(PORT, tokenJoin(t));
    await t1.waitFor('welcome');
    const t2 = client(PORT, tokenJoin(t));
    const t2w = await t2.waitFor('welcome');
    t1.send({ type: 'kick', peerId: t2w.selfId });
    expect((await t2.waitClose()).code).toBe(4013);

    const r = client(PORT, 'app=filetransfer&create=1');
    const rw = await r.waitFor('welcome');
    const rj = client(PORT, `app=filetransfer&room=${rw.room}`);
    const rjw = await rj.waitFor('welcome');
    r.send({ type: 'kick', peerId: rjw.selfId });
    await sleep(400);
    expect(rj.closeEvent).toBeNull();
    expect(r.count('peer-left')).toBe(0);
  });

  it('kick from a non-creator, of an unknown peer, or of oneself is ignored', async () => {
    const { a, welcome, word } = await createInvite(PORT);
    const b = client(PORT, wordJoin(word));
    const bw = await b.waitFor('welcome');
    b.send({ type: 'kick', peerId: welcome.selfId });
    a.send({ type: 'kick', peerId: 'no-such-peer' });
    a.send({ type: 'kick', peerId: welcome.selfId });
    a.send({ type: 'kick' });
    await sleep(400);
    expect(a.closeEvent).toBeNull();
    expect(b.closeEvent).toBeNull();
    expect(a.count('peer-left') + b.count('peer-left')).toBe(0);
    // both still talk
    b.send({ type: 'signal', to: welcome.selfId, data: 1 });
    expect(await a.waitFor('signal')).toMatchObject({ from: bw.selfId });
  });

  it('creator rights end with the creator socket: a later arrival gets no via, and neither peer can destroy or kick', async () => {
    const { a, token, word } = await createInvite(PORT);
    const b = client(PORT, tokenJoin(token));
    const bw = await b.waitFor('welcome');
    a.close();
    await a.waitClose();
    await b.waitFor('peer-left');

    const c = client(PORT, wordJoin(word)); // the room lives on with b inside, under both names
    const cw = await c.waitFor('welcome');
    expect(await b.waitFor('peer-joined')).not.toHaveProperty('via');

    c.send({ type: 'destroy' });
    c.send({ type: 'kick', peerId: bw.selfId });
    b.send({ type: 'destroy' });
    b.send({ type: 'kick', peerId: cw.selfId });
    await sleep(400);
    expect(b.closeEvent).toBeNull();
    expect(c.closeEvent).toBeNull();
    expect(b.count('room-closed') + c.count('room-closed')).toBe(0);
  });

  it('destroy still works after the joiner has left', async () => {
    const { a, token, word } = await createInvite(PORT);
    const b = client(PORT, wordJoin(word));
    await b.waitFor('welcome');
    b.close();
    await a.waitFor('peer-left');
    a.send({ type: 'destroy' });
    await sleep(100);
    await expectBothNamesFree(PORT, word, token);
  });

  it('re-creating with the same token right after destroy succeeds (destroy frees the names synchronously)', async () => {
    const { a, token } = await createInvite(PORT);
    a.send({ type: 'destroy' });
    a.close();
    const again = client(PORT, inviteQuery(token));
    await again.waitFor('welcome');
    expect(again.closeEvent).toBeNull();
  });

  it('re-creating right after a plain close either succeeds or gets 4012 (the close may not be seen yet)', async () => {
    const { a, token } = await createInvite(PORT);
    a.close();
    const again = client(PORT, inviteQuery(token));
    const outcome = await Promise.race([
      again.waitFor('welcome').then(() => 'welcome'),
      again.waitClose().then((e) => `close ${e.code}`),
    ]);
    expect(['welcome', 'close 4012']).toContain(outcome);
  });

  it('old paths are unchanged: word create, token join-or-create, unknown codeType → 4-digit, no 4-digit join-or-create', async () => {
    const w = client(PORT, 'app=filetransfer&create=1&codeType=word');
    expect((await w.waitFor('welcome')).room).toMatch(/^[a-z]+(-[a-z]+)?$/);

    const t = newToken();
    expect((await client(PORT, tokenJoin(t)).waitFor('welcome')).room).toBe(t);

    const unknown = client(PORT, 'app=filetransfer&create=1&codeType=bogus');
    expect((await unknown.waitFor('welcome')).room).toMatch(/^\d{4}$/);

    // A join with an unknown codeType — or with `invite`, which is create-only — is a 4-digit join
    // and never creates a room.
    const code = (await unknown.waitFor('welcome')).room === '0000' ? '0001' : '0000';
    expect((await client(PORT, `app=filetransfer&room=${code}&codeType=bogus`).waitClose()).code).toBe(4009);
    expect((await client(PORT, `app=filetransfer&room=${code}&codeType=invite`).waitClose()).code).toBe(4009);
    expect((await client(PORT, `app=filetransfer&room=${newToken()}&codeType=invite`).waitClose()).code).toBe(4001);
  });
});

describe('invite room: TTL from create, never re-armed, frees both names', () => {
  const PORT = 8105;
  const TTL_MS = 900;
  let server: ChildProcess;
  beforeAll(async () => {
    server = await startServer(PORT, { TRUST_PROXY: '1', INVITE_ROOM_TTL_MS: String(TTL_MS) });
  });
  afterAll(() => {
    server?.kill();
  });

  it('expires at INVITE_ROOM_TTL_MS after create even with a joiner, then both names are free', async () => {
    const start = Date.now();
    const { a, word, token } = await createInvite(PORT);
    await sleep(TTL_MS / 2);
    const b = client(PORT, wordJoin(word)); // a join does not re-arm the TTL
    await b.waitFor('welcome');

    expect((await a.waitFor('room-closed', TTL_MS + 2000)).reason).toBe('expired');
    expect((await b.waitFor('room-closed', 1000)).reason).toBe('expired');
    expect(Date.now() - start).toBeLessThan(TTL_MS + 700); // not TTL_MS after the join
    await expectBothNamesFree(PORT, word, token);
  });

  it('expires with the creator alone in the room, then both names are free', async () => {
    const { a, word, token } = await createInvite(PORT);
    expect((await a.waitFor('room-closed', TTL_MS + 2000)).reason).toBe('expired');
    expect((await a.waitClose()).code).toBe(4010);
    await expectBothNamesFree(PORT, word, token);
  });

  it('a kick neither cancels nor re-arms the TTL', async () => {
    const start = Date.now();
    const { a, word } = await createInvite(PORT);
    const b = client(PORT, wordJoin(word));
    const bw = await b.waitFor('welcome');
    await sleep(TTL_MS / 3);
    a.send({ type: 'kick', peerId: bw.selfId });
    expect((await b.waitClose()).code).toBe(4013);
    expect((await a.waitFor('room-closed', TTL_MS + 2000)).reason).toBe('expired');
    expect(Date.now() - start).toBeLessThan(TTL_MS + 700);
  });
});

describe('MAX_ROOMS counts rooms, not names', () => {
  const PORT = 8106;
  let server: ChildProcess;
  beforeAll(async () => {
    server = await startServer(PORT, { TRUST_PROXY: '1', MAX_ROOMS: '2' });
  });
  afterAll(() => {
    server?.kill();
  });

  it('an invite (two names) plus a word room fill MAX_ROOMS=2; the next create gets 4005', async () => {
    await createInvite(PORT);
    await client(PORT, 'app=filetransfer&create=1&codeType=word').waitFor('welcome');
    expect((await client(PORT, inviteQuery(newToken())).waitClose()).code).toBe(4005);
  });
});

describe('two per-IP attempt budgets: guessable-code joins vs creates + token joins', () => {
  const PORT = 8107;
  const JOIN_MAX = 3;
  const CREATE_MAX = 4;
  let server: ChildProcess;
  beforeAll(async () => {
    server = await startServer(PORT, {
      TRUST_PROXY: '1',
      IP_RL_MAX: String(JOIN_MAX),
      IP_CREATE_RL_MAX: String(CREATE_MAX),
      IP_RL_WINDOW_MS: '60000',
    });
  });
  afterAll(() => {
    server?.kill();
  });

  it('spending the join budget (4-digit + word) does not block creates', async () => {
    const IP = '203.0.120.1';
    expect((await client(PORT, 'app=filetransfer&room=0000', IP).waitClose()).code).toBe(4009);
    expect((await client(PORT, wordJoin('acid'), IP).waitClose()).code).toBe(4009);
    expect((await client(PORT, 'app=filetransfer&room=0001&codeType=bogus', IP).waitClose()).code).toBe(4009);
    expect((await client(PORT, 'app=filetransfer&room=0002', IP).waitClose()).code).toBe(4011);
    expect((await client(PORT, wordJoin('acid'), IP).waitClose()).code).toBe(4011);

    for (let i = 0; i < CREATE_MAX; i++) {
      const q = i % 2 ? inviteQuery(newToken()) : 'app=filetransfer&create=1&codeType=word';
      await client(PORT, q, IP).waitFor('welcome');
    }
    expect((await client(PORT, 'app=filetransfer&create=1', IP).waitClose()).code).toBe(4011);
  });

  it('spending the create budget (creates + token joins) does not block guessable joins', async () => {
    const IP = '203.0.120.2';
    await client(PORT, 'app=filetransfer&create=1&codeType=word', IP).waitFor('welcome');
    await client(PORT, inviteQuery(newToken()), IP).waitFor('welcome');
    await client(PORT, tokenJoin(newToken()), IP).waitFor('welcome');
    await client(PORT, tokenJoin(newToken()), IP).waitFor('welcome');
    expect((await client(PORT, tokenJoin(newToken()), IP).waitClose()).code).toBe(4011);
    expect((await client(PORT, 'app=filetransfer&create=1', IP).waitClose()).code).toBe(4011);

    expect((await client(PORT, 'app=filetransfer&room=0000', IP).waitClose()).code).toBe(4009); // no 4-digit room exists here
  });

  it('create=1&codeType=token and token joins spend the create budget, not the guessable one', async () => {
    const IP = '203.0.120.4';
    await client(PORT, 'app=filetransfer&create=1&codeType=token', IP).waitFor('welcome');
    await client(PORT, 'app=filetransfer&create=1&codeType=token', IP).waitFor('welcome');
    await client(PORT, tokenJoin(newToken()), IP).waitFor('welcome');
    await client(PORT, tokenJoin(newToken()), IP).waitFor('welcome');
    expect((await client(PORT, 'app=filetransfer&create=1&codeType=token', IP).waitClose()).code).toBe(4011);
    expect((await client(PORT, tokenJoin(newToken()), IP).waitClose()).code).toBe(4011);
    for (let i = 0; i < JOIN_MAX; i++) {
      expect((await client(PORT, 'app=filetransfer&room=0000', IP).waitClose()).code).toBe(4009);
    }
  });

  it('a word join into an invite room spends the guessable budget', async () => {
    const IP = '203.0.120.3';
    const { word } = await createInvite(PORT, newToken()); // from another IP
    for (let i = 0; i < JOIN_MAX; i++) {
      expect((await client(PORT, 'app=filetransfer&room=0000', IP).waitClose()).code).toBe(4009);
    }
    expect((await client(PORT, wordJoin(word), IP).waitClose()).code).toBe(4011);
  });
});

describe('defaults: a server with no overriding env prints the expected [config]', () => {
  const PORT = 8108;
  const KNOBS = [
    'ROOM_TTL_MS', 'WORD_ROOM_TTL_MS', 'TOKEN_ROOM_TTL_MS', 'INVITE_ROOM_TTL_MS', 'MAX_CONNS_PER_IP',
    'MAX_ROOMS', 'IP_RL_MAX', 'IP_CREATE_RL_MAX', 'IP_RL_WINDOW_MS',
  ];
  let server: ChildProcess;
  let configLine = '';
  beforeAll(async () => {
    await assertPortFree(PORT);
    const env: Record<string, string | undefined> = { ...process.env, NODE_ENV: 'development', HOST: '127.0.0.1', PORT: String(PORT) };
    for (const k of KNOBS) delete env[k];
    server = spawn(process.execPath, ['signaling-server.js'], { env, stdio: ['ignore', 'pipe', 'ignore'] });
    let out = '';
    server.stdout!.setEncoding('utf8');
    server.stdout!.on('data', (chunk: string) => {
      out += chunk;
    });
    const deadline = Date.now() + 10000;
    while (!/\[config\][^\n]*\n/.test(out)) {
      if (Date.now() > deadline) throw new Error(`no [config] line in stdout: ${out}`);
      await sleep(50);
    }
    configLine = /\[config\][^\n]*/.exec(out)![0];
  });
  afterAll(() => {
    server?.kill();
  });

  it('shows the TTL, cap and budget defaults', () => {
    const fields = Object.fromEntries(configLine.split(' ').slice(1).map((kv) => kv.split('=') as [string, string]));
    expect(fields).toMatchObject({
      roomTtlMs: '630000',
      inviteRoomTtlMs: '630000',
      wordRoomTtlMs: '180000',
      tokenRoomTtlMs: '180000',
      maxConnsPerIp: '64',
      maxRooms: '10000',
      ipRlMax: '60/60000ms',
      ipCreateRlMax: '120/60000ms',
    });
  });
});
