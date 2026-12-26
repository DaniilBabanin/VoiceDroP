import { Signal } from './types';
import {
  getAuthSecret, getServerKeyPair, serverPublicRaw, verifyProof, mintToken,
  b64encode, b64decode, toHex, verifyToken,
} from './auth';

export interface Env {
  SIGNALING_ROOM: DurableObjectNamespace;
}

// Largest frame accepted, equal to RatchetEncryptAndSend.MAX_FRAME_BYTES in the app.
// Cloudflare stores at most 8 MB per key and value together (limits page, read
// 2026-12-26). 5_767_168 bytes become 7_689_560 in base64, which leaves room for the key
// and the { d, t } wrapper. Measured 2026-12-26 with our compatibility date: workerd
// 2026-12-17 stores 8_300_000 characters and refuses 8_400_000. workerd 2026-06-11
// already refuses 2_200_000, so an old local engine says nothing about production.
const MAX_RELAY_BODY = 5_767_168;

// Stored base64 bytes per /pull page and per alarm-sweep chunk. A larger frame gets a
// page of its own, so a page never needs much more memory than one budget plus one
// frame, far below the 128 MB of an isolate. Reasoned, not measured, 2026-12-25.
const PAGE_BYTE_BUDGET = 2 * 1024 * 1024;

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // No CORS: every client is the native app over OkHttp (CORS is a
    // browser-only mechanism). Emitting `Access-Control-Allow-Origin: *` only
    // served to make this unauthenticated relay reachable from any web origin,
    // so we drop it entirely rather than scope it. Preflight gets a bare 204
    // with no allow-origin, which blocks browsers by design.
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204 });
    }

    // Relay store: POST /relay/{senderFp}/{recipientFp}
    // Requires a Bearer token bound to senderFp (minted by the same room's DO
    // via the WS DH proof) — writes were previously unauthenticated.
    const relayMatch = url.pathname.match(/^\/relay\/([a-f0-9]{64})\/([a-f0-9]{64})$/);
    if (relayMatch && request.method === 'POST') {
      const senderFp = relayMatch[1];
      const recipientFp = relayMatch[2];
      const declaredLen = Number(request.headers.get('Content-Length') ?? '0');
      if (declaredLen > MAX_RELAY_BODY) {
        return new Response('Payload Too Large', { status: 413 });
      }
      const body = await request.arrayBuffer();
      if (body.byteLength === 0) {
        return new Response('Empty body', { status: 400 });
      }
      if (body.byteLength > MAX_RELAY_BODY) {
        return new Response('Payload Too Large', { status: 413 });
      }
      const roomKey = [senderFp, recipientFp].sort().join('');
      const roomId = env.SIGNALING_ROOM.idFromName(roomKey);
      const room = env.SIGNALING_ROOM.get(roomId);
      const doResp = await room.fetch(
        new Request(`https://internal/relay/${senderFp}/${recipientFp}`, {
          method: 'POST',
          body,
          headers: { Authorization: request.headers.get('Authorization') ?? '' },
        })
      );
      return new Response(doResp.ok ? 'OK' : 'Error', {
        status: doResp.status,
      });
    }

    // Relay pull (non-destructive): GET /pull/{roomKey}/{recipientFp}[?cursor=<id>]
    const pullMatch = url.pathname.match(/^\/pull\/([a-f0-9]{128})\/([a-f0-9]{64})$/);
    if (pullMatch && request.method === 'GET') {
      const [, pullRoomKey, recipientFp] = pullMatch;
      const pullRoomId = env.SIGNALING_ROOM.idFromName(pullRoomKey);
      const pullRoom = env.SIGNALING_ROOM.get(pullRoomId);
      // Forward only `cursor`, not the whole query string, to the internal request —
      // the DO validates its format (see RELAY_ID_RE) the same way /ack validates ids.
      const cursor = url.searchParams.get('cursor');
      const cursorQuery = cursor !== null ? `?cursor=${encodeURIComponent(cursor)}` : '';
      const doResp = await pullRoom.fetch(
        new Request(`https://internal/pull/${recipientFp}${cursorQuery}`, {
          method: 'GET',
          headers: { Authorization: request.headers.get('Authorization') ?? '' },
        })
      );
      const body = await doResp.text();
      return new Response(body, {
        status: doResp.status,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    // Relay ack: POST /ack/{roomKey}/{recipientFp} with JSON {ids:[...]}.
    // Deletes the named frames after the client confirms it persisted them —
    // pull alone no longer deletes (delete-before-ack lost messages on a
    // connection reset between DO delete and client persist).
    const ackMatch = url.pathname.match(/^\/ack\/([a-f0-9]{128})\/([a-f0-9]{64})$/);
    if (ackMatch && request.method === 'POST') {
      const [, ackRoomKey, recipientFp] = ackMatch;
      const ackRoomId = env.SIGNALING_ROOM.idFromName(ackRoomKey);
      const ackRoom = env.SIGNALING_ROOM.get(ackRoomId);
      return ackRoom.fetch(
        new Request(`https://internal/ack/${recipientFp}`, {
          method: 'POST',
          body: await request.text(),
          headers: { Authorization: request.headers.get('Authorization') ?? '' },
        })
      );
    }

    // Signaling WebSocket: GET /signal/{roomKey}. roomKey is the concat of two
    // sorted 64-hex fingerprints — exactly 128 hex chars; anything else would
    // spawn an unbounded number of junk DOs.
    const signalMatch = url.pathname.match(/^\/signal\/([a-f0-9]{128})$/);
    if (!signalMatch) {
      return new Response('Not Found', { status: 404 });
    }

    const roomKey = signalMatch[1];
    const roomId = env.SIGNALING_ROOM.idFromName(roomKey);
    const room = env.SIGNALING_ROOM.get(roomId);
    return room.fetch(request);
  },
};

// Per-WebSocket attachment. Survives DO hibernation; the runtime persists it
// next to the WebSocket and re-supplies it on wake via deserializeAttachment().
// Auth-first handshake: auth_request/auth_response run with no presence state;
// `authedFp` is set only after the DH proof verifies, and `hello` is accepted
// only for that fingerprint. `primary` = first authed WS that hello'd with this
// fingerprint owns the presence / outbox_ping role; secondary connections
// (e.g. path3 send WS) attach but stay out of broadcasts.
type WsAttach = {
  fingerprint?: string; stunAddr?: string; primary?: boolean;
  authNonce?: string; authIdentityPub?: string; // b64
  authedFp?: string; // hex; set after proof verification
};

// Pending relay frames live at relay:{recipientFp}:{id} as {d: base64, t: ms}.
// The id is the SHA-256 of the frame (64 hex), so a repeated upload lands on the
// stored copy. Entries written by older versions have a random UUID as id.
type RelayEntry = { d: string; t: number };

const RELAY_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const RELAY_SWEEP_INTERVAL_MS = 6 * 60 * 60 * 1000;
const MAX_PENDING_PER_RECIPIENT = 200;
const MAX_SOCKETS_PER_ROOM = 32;

// A relay id: 64-hex SHA-256 for a new upload, or a shorter/hyphenated UUID for one
// stored by an older version (see RelayEntry above). Shared by /ack's ids and /pull's
// `cursor`, which is always an id that was actually returned by a previous /pull.
const RELAY_ID_RE = /^[0-9a-f-]{1,64}$/;

// storage.delete() "supports up to 128 keys at a time" (Cloudflare docs, read
// 2026-12-25) — a mailbox can hold MAX_PENDING_PER_RECIPIENT (200) frames, and with
// small frames one /pull page, and so one /ack request, can name all of them at once.
const DELETE_BATCH_SIZE = 128;

// A soft cap on how many ids one /ack request is processed for — well above
// MAX_PENDING_PER_RECIPIENT, so no real client is ever affected, but enough to stop an
// oversized or malicious list from keeping the room busy. Not a 400: ids past this
// count are simply left pending and are delivered again on a later pull, the same as
// any other id this request does not happen to name.
const MAX_ACK_IDS_PER_REQUEST = 1000;

// Resumable alarm sweep: when a chunk stops short of the end of the room's mailbox
// (bounded the same way as a /pull page, by PAGE_BYTE_BUDGET), this carries where to
// resume. Cleared once a pass reaches the end. Whether to re-arm the periodic sweep at
// that point is read fresh from storage (see alarm()) rather than tallied across
// chunks: a frame that arrives mid-pass, sorting before the chunk already scanned past,
// would otherwise never be counted by this pass and could end up with no alarm left to
// ever expire it.
const SWEEP_CURSOR_KEY = 'relay_sweep_cursor';

export class SignalingRoom implements DurableObject {
  constructor(private state: DurableObjectState, _env: Env) {}

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    // Relay frame storage: stores frame in DO durable storage (strongly consistent)
    // and immediately notifies the recipient if connected. Write side is gated on a
    // token bound to the SENDER fingerprint (the read side was always gated).
    const relayMatch = url.pathname.match(/^\/relay\/([a-f0-9]{64})\/([a-f0-9]{64})$/);
    if (relayMatch && request.method === 'POST') {
      const senderFp = relayMatch[1];
      const recipientFp = relayMatch[2];
      if (!(await this.bearerTokenValid(request, senderFp))) {
        return new Response('Unauthorized', { status: 401 });
      }
      const body = await request.arrayBuffer();
      if (body.byteLength > MAX_RELAY_BODY) {
        return new Response('Payload Too Large', { status: 413 });
      }
      // Hash before reading storage: only storage awaits may sit between the dedup
      // check below and the put(), or parallel uploads interleave there and pass the
      // cap together.
      const id = toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', body)));
      const storageKey = `relay:${recipientFp}:${id}`;
      // A sender that lost our response retries with identical bytes. That must
      // succeed even at the cap, and must not restart the stored copy's TTL. A single
      // get() (not list()) so a retry, like the common case below, never loads every
      // other stored frame's content just to check this one key.
      const alreadyStored = (await this.state.storage.get(storageKey)) !== undefined;
      let count: number;
      if (alreadyStored) {
        count = await this.pendingCount(recipientFp);
      } else {
        const before = await this.pendingCount(recipientFp);
        if (before >= MAX_PENDING_PER_RECIPIENT) {
          return new Response('Too Many Pending Frames', { status: 429 });
        }
        const entry: RelayEntry = { d: toBase64(new Uint8Array(body)), t: Date.now() };
        count = before + 1;
        // One put() with both keys: Cloudflare's storage API documents each method as
        // implicitly atomic "even when accessing multiple key-value pairs," so the
        // frame and its count either both land or neither does — unlike two separate
        // put() calls with an awaited gap between them, which a crash could split.
        await this.state.storage.put({ [storageKey]: entry, [this.countKey(recipientFp)]: count });
        // Expire undelivered frames instead of storing them (billed) forever.
        if ((await this.state.storage.getAlarm()) === null) {
          await this.state.storage.setAlarm(Date.now() + RELAY_SWEEP_INTERVAL_MS);
        }
      }

      const recipient = this.primaryFor(recipientFp);
      if (recipient) {
        try {
          recipient.send(JSON.stringify({ type: 'outbox_ping', count }));
        } catch (e) {
          console.log(`relay outbox_ping error: ${e}`);
        }
      }
      return new Response('OK', { status: 200 });
    }

    // Relay pull: return (NOT delete) one page of pending frames for this recipient,
    // bounded by PAGE_BYTE_BUDGET bytes of base64 — never zero frames while any are
    // pending, but a mailbox bigger than one page needs more than one pull.
    // `?cursor=<id>` resumes after that id. `ids` parallels `frames`; the client acks
    // the ids it has persisted and only then are they deleted. Unacked frames
    // re-deliver on a later pull; the ratchet's duplicate handling makes re-delivery a
    // no-op. An app that ignores `next` just sees its one page as the whole mailbox —
    // it is pinged again after any /ack that leaves frames behind, so it comes back.
    const pullMatch = url.pathname.match(/^\/pull\/([a-f0-9]{64})$/);
    if (pullMatch && request.method === 'GET') {
      const recipientFp = pullMatch[1];
      if (!(await this.bearerTokenValid(request, recipientFp))) {
        return new Response('Unauthorized', { status: 401 });
      }
      const cursor = url.searchParams.get('cursor');
      if (cursor !== null && !RELAY_ID_RE.test(cursor)) {
        return new Response('Bad Request', { status: 400 });
      }
      try {
        const prefix = `relay:${recipientFp}:`;
        const page = await pageByByteBudget(this.state.storage, {
          prefix,
          afterKey: cursor ? prefix + cursor : undefined,
          byteBudget: PAGE_BYTE_BUDGET,
        });
        const frames = page.entries.map(([, data]) => relayData(data));
        const ids = page.entries.map(([key]) => key.slice(prefix.length));
        const next = page.next?.slice(prefix.length);
        // This page is the whole mailbox, so its length is the true count. Repairs a
        // counter left wrong by a rollback to a Worker version that deletes without counting.
        if (cursor === null && !next && (await this.pendingCount(recipientFp)) !== ids.length) {
          await this.storePendingCount(recipientFp, ids.length);
        }
        return new Response(JSON.stringify({ frames, ids, ...(next ? { next } : {}) }), { status: 200 });
      } catch (e) {
        console.log(`pull error: ${e}`);
        return new Response('Error', { status: 500 });
      }
    }

    // Relay ack: delete the named frames once the client confirms persistence. An app
    // that ignores the pull response's `next` cursor never comes back for a second
    // page on its own, so if anything is still pending after this ack, ping again. An
    // app that keeps a frame on purpose already retries it on its own timer and only
    // acks what it has actually processed, so this never produces a second ack for the
    // same frames — and therefore never a second ping either.
    const ackMatch = url.pathname.match(/^\/ack\/([a-f0-9]{64})$/);
    if (ackMatch && request.method === 'POST') {
      const recipientFp = ackMatch[1];
      if (!(await this.bearerTokenValid(request, recipientFp))) {
        return new Response('Unauthorized', { status: 401 });
      }
      let ids: unknown;
      try {
        ids = (JSON.parse(await request.text()) as { ids?: unknown }).ids;
      } catch {
        return new Response('Bad Request', { status: 400 });
      }
      if (!Array.isArray(ids)) {
        return new Response('Bad Request', { status: 400 });
      }
      // Deduped before the cap below, so a repeated id in the request counts against
      // it once, and — since each id then appears at most once in `keys` — can only
      // ever be deleted (and counted as deleted) once.
      const uniqueIds = [...new Set(
        ids.filter((id): id is string => typeof id === 'string' && RELAY_ID_RE.test(id))
      )].slice(0, MAX_ACK_IDS_PER_REQUEST);
      const keys = uniqueIds.map((id) => `relay:${recipientFp}:${id}`);
      // Seed/cache the count before deleting anything below, so it is not re-derived
      // (by pendingCount's own fallback) from storage that has already lost the
      // entries this is about to remove.
      await this.pendingCount(recipientFp);
      // The delete and the count adjustment are one transaction: a crash between two
      // separately awaited writes could leave the count permanently wrong (see
      // pendingCount/adjustPendingCount) even though neither write alone can fail.
      // delete() takes at most DELETE_BATCH_SIZE keys per call, so a mailbox-sized ack
      // is split into batches here — all still inside the one transaction.
      const remaining = await this.state.storage.transaction(async () => {
        let deleted = 0;
        for (let i = 0; i < keys.length; i += DELETE_BATCH_SIZE) {
          deleted += await this.state.storage.delete(keys.slice(i, i + DELETE_BATCH_SIZE));
        }
        return deleted > 0 ? this.adjustPendingCount(recipientFp, -deleted) : null;
      });
      if (remaining !== null && remaining > 0) {
        const recipient = this.primaryFor(recipientFp);
        if (recipient) {
          try {
            recipient.send(JSON.stringify({ type: 'outbox_ping', count: remaining }));
          } catch (e) {
            console.log(`ack outbox_ping error: ${e}`);
          }
        }
      }
      return new Response('OK', { status: 200 });
    }

    const upgradeHeader = request.headers.get('Upgrade');
    if (!upgradeHeader || upgradeHeader.toLowerCase() !== 'websocket') {
      return new Response('Expected WebSocket', { status: 426 });
    }
    // Bound sockets per room: peer_hello/presence fan-out is O(n²) under churn
    // and each socket holds DO resources.
    if (this.state.getWebSockets().length >= MAX_SOCKETS_PER_ROOM) {
      return new Response('Too Many Connections', { status: 429 });
    }

    const [client, server] = Object.values(new WebSocketPair()) as [WebSocket, WebSocket];
    // Hibernation accept: DO can evict from memory between events; we are billed
    // for duration only while a handler (webSocketMessage / fetch / alarm) runs,
    // not while the WS sits idle.
    this.state.acceptWebSocket(server);
    return new Response(null, { status: 101, webSocket: client });
  }

  // Expire relay frames older than RELAY_TTL_MS; re-arm while any remain. Bounded the
  // same way as a /pull page (PAGE_BYTE_BUDGET of base64 content per chunk) instead of
  // listing the room's whole mailbox at once: a room holds up to two recipients' worth
  // of MAX_PENDING_PER_RECIPIENT frames, each up to MAX_RELAY_BODY, which would
  // otherwise pull far more than the Durable Object's ~128 MB into memory in one go.
  // A chunk that stops short of the end re-arms itself to continue right away.
  //
  // Whether anything remains is decided from storage fresh at the end of each pass
  // (one cheap list() capped at one entry), not from a tally carried across this
  // pass's own chunks: a frame can arrive, via /relay, between two chunks, hashing to
  // an id that sorts before the cursor this pass has already advanced past. That
  // frame is invisible to the rest of this pass, so a tally built only from what this
  // pass actually saw would call the mailbox empty and never re-arm, leaving that
  // frame with no alarm ever left to expire it.
  async alarm(): Promise<void> {
    const now = Date.now();
    const cursor = await this.state.storage.get<string>(SWEEP_CURSOR_KEY);

    const chunk = await pageByByteBudget(this.state.storage, {
      prefix: 'relay:',
      afterKey: cursor,
      byteBudget: PAGE_BYTE_BUDGET,
    });

    const seededFps = new Set<string>();
    for (const [key, value] of chunk.entries) {
      const entry = value as Partial<RelayEntry> | string;
      if (typeof entry === 'string') {
        // Legacy pre-TTL format (bare base64 string): stamp it now so it
        // expires one TTL from this sweep instead of living forever.
        await this.state.storage.put(key, { d: entry, t: now } as RelayEntry);
      } else if ((entry.t ?? 0) + RELAY_TTL_MS <= now) {
        const recipientFp = recipientFpFromRelayKey(key);
        if (recipientFp) {
          // Seed/cache this fp's count (if not already touched in this chunk) before
          // deleting, for the same reason /ack does: pendingCount's fallback must see
          // this entry still present, not already gone. The delete and the count
          // adjustment are one transaction, for the same crash-safety reason as /ack.
          if (!seededFps.has(recipientFp)) {
            await this.pendingCount(recipientFp);
            seededFps.add(recipientFp);
          }
          await this.state.storage.transaction(async () => {
            await this.state.storage.delete(key);
            await this.adjustPendingCount(recipientFp, -1);
          });
        } else {
          await this.state.storage.delete(key);
        }
      }
    }

    if (chunk.next) {
      await this.state.storage.put(SWEEP_CURSOR_KEY, chunk.next);
      await this.state.storage.setAlarm(now); // continue this pass right away
    } else {
      await this.state.storage.delete(SWEEP_CURSOR_KEY);
      const anyLeft = (await this.state.storage.list({ prefix: 'relay:', limit: 1 })).size > 0;
      if (anyLeft) {
        await this.state.storage.setAlarm(now + RELAY_SWEEP_INTERVAL_MS);
      }
    }
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const text = typeof message === 'string' ? message : new TextDecoder().decode(message);
    let signal: Signal;
    try {
      signal = JSON.parse(text) as Signal;
    } catch {
      return;
    }

    if (signal.type === 'hello') {
      const { fingerprint, stunAddr } = signal;
      const a = this.attach(ws) ?? {};
      // hello is accepted only AFTER the DH proof bound this socket to the
      // fingerprint it claims. Pre-auth hello previously let anyone knowing the
      // (derivable) room key spoof presence, harvest peers' stunAddr (public
      // IP:port), and steal the primary/outbox_ping role for a victim fp.
      if (a.authedFp !== fingerprint) {
        return;
      }
      const primary = this.primaryFor(fingerprint);
      // For every send attempt the app opens a second connection, only to learn the peer's
      // address. Announcing that one as well made the peer try at once, whose attempt woke
      // this phone again: two phones with queued messages never got to wait between tries.
      const reachableAnew = !primary || this.attach(primary)?.stunAddr !== stunAddr;
      ws.serializeAttachment({ ...a, fingerprint, stunAddr, primary: !primary } as WsAttach);
      if (primary && reachableAnew) {
        // Peers are told the address of the primary, so it must be the newest one.
        primary.serializeAttachment({ ...this.attach(primary), stunAddr } as WsAttach);
      }

      if (reachableAnew) this.broadcastPresence(fingerprint, true);

      // Tell this socket the address of every other primary in the room, and them ours
      for (const peer of this.allPrimaries()) {
        const pa = this.attach(peer);
        if (!pa || pa.fingerprint === fingerprint || peer === ws) continue;
        try {
          ws.send(JSON.stringify({ type: 'peer_hello', fingerprint: pa.fingerprint, stunAddr: pa.stunAddr }));
        } catch {
          // ignore
        }
        if (!reachableAnew) continue;
        try {
          peer.send(JSON.stringify({ type: 'peer_hello', fingerprint, stunAddr }));
        } catch {
          // peer socket already closed
        }
      }

      // Notify this peer of any queued relay frames
      try {
        const count = await this.pendingCount(fingerprint);
        if (count > 0) {
          ws.send(JSON.stringify({ type: 'outbox_ping', count }));
        }
      } catch (e) {
        console.log(`hello outbox_ping error: ${e}`);
      }
      return;
    }

    if (signal.type === 'auth_request') {
      // Auth-first: runs with no prior attachment. The fingerprint is DERIVED
      // from the presented identity pub, never taken from a self-claim.
      let identityPubRaw: Uint8Array;
      try {
        identityPubRaw = b64decode(signal.identityPub);
      } catch {
        return;
      }
      if (identityPubRaw.length !== 32) return; // X25519 pub is exactly 32 bytes

      const nonce = new Uint8Array(16); crypto.getRandomValues(nonce);
      const a = this.attach(ws) ?? {};
      // persist nonce + identity pub on the attachment (survives hibernation), keep other fields
      ws.serializeAttachment({ ...a, authNonce: b64encode(nonce), authIdentityPub: signal.identityPub } as WsAttach);

      const kp = await getServerKeyPair(this.state.storage);
      const serverPub = await serverPublicRaw(kp);
      ws.send(JSON.stringify({ type: 'auth_challenge', serverPub: b64encode(serverPub), nonce: b64encode(nonce) }));
      return;
    }

    if (signal.type === 'auth_response') {
      const a = this.attach(ws);
      if (!a || !a.authNonce || !a.authIdentityPub) return;
      const identityPubRaw = b64decode(a.authIdentityPub);
      if (identityPubRaw.length !== 32) return;
      const fpBytes = new Uint8Array(await crypto.subtle.digest('SHA-256', identityPubRaw));
      const nonce = b64decode(a.authNonce);
      const kp = await getServerKeyPair(this.state.storage);
      const ok = await verifyProof(kp.privateKey, identityPubRaw, nonce, fpBytes, signal.mac);
      if (!ok) return;
      ws.serializeAttachment({ ...a, authedFp: toHex(fpBytes) } as WsAttach);
      const secret = await getAuthSecret(this.state.storage);
      const { token, expiresAt } = await mintToken(secret, fpBytes, Date.now());
      ws.send(JSON.stringify({ type: 'auth_token', token, expiresAt }));
      return;
    }
  }

  async webSocketClose(ws: WebSocket, _code: number, _reason: string, _wasClean: boolean): Promise<void> {
    this.handleClose(ws);
  }

  async webSocketError(ws: WebSocket, _error: unknown): Promise<void> {
    this.handleClose(ws);
  }

  private async bearerTokenValid(request: Request, fpHex: string): Promise<boolean> {
    const auth = request.headers.get('Authorization') ?? '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (!token) return false;
    const secret = await getAuthSecret(this.state.storage);
    return verifyToken(secret, token, fpHex, Date.now());
  }

  private countKey(recipientFp: string): string {
    return `relay_count:${recipientFp}`;
  }

  // Counts pending frames for `recipientFp` without loading their (possibly multi-MB)
  // values — list() always loads values too, and the storage API has no keys-only or
  // count-only mode (Cloudflare docs, read 2026-12-25). Backed by a small counter kept
  // next to the frames. The first touch after this counter was introduced falls back
  // to counting one key at a time (like pageByByteBudget reads a page), so frames
  // already pending from before this version deployed are still counted without ever
  // holding more than one of their values in memory at once; the result is cached so
  // every later call is cheap.
  private async pendingCount(recipientFp: string): Promise<number> {
    const key = this.countKey(recipientFp);
    const cached = await this.state.storage.get<number>(key);
    if (cached !== undefined) return cached;
    const prefix = `relay:${recipientFp}:`;
    let count = 0;
    let after: string | undefined;
    for (;;) {
      const batch = await this.state.storage.list<unknown>({ prefix, startAfter: after, limit: 1 });
      const [item] = batch;
      if (!item) break;
      count++;
      after = item[0];
    }
    await this.storePendingCount(recipientFp, count);
    return count;
  }

  /** Zero is stored as no entry: the key names the recipient, and the relay must keep
   *  nothing about them once their frames are gone (PRIVACY.md, retention). */
  private async storePendingCount(recipientFp: string, count: number): Promise<void> {
    if (count > 0) await this.state.storage.put(this.countKey(recipientFp), count);
    else await this.state.storage.delete(this.countKey(recipientFp));
  }

  /** Callers that are about to delete entries must call [pendingCount] first, so its
   *  fallback (if any) sees them still present instead of already gone. */
  private async adjustPendingCount(recipientFp: string, delta: number): Promise<number> {
    const next = Math.max(0, (await this.pendingCount(recipientFp)) + delta);
    await this.storePendingCount(recipientFp, next);
    return next;
  }

  private handleClose(ws: WebSocket): void {
    const a = this.attach(ws);
    if (!a || !a.fingerprint) return;
    // Only the primary closing flips presence offline. Secondary (path3 send WS)
    // closes leave presence intact — matching the pre-hibernation behaviour.
    if (a.primary) {
      this.broadcastPresence(a.fingerprint, false);
    }
  }

  private attach(ws: WebSocket): WsAttach | null {
    try {
      return (ws.deserializeAttachment() as WsAttach) ?? null;
    } catch {
      return null;
    }
  }

  private allPrimaries(): WebSocket[] {
    return this.state.getWebSockets().filter((ws) => this.attach(ws)?.primary === true);
  }

  private primaryFor(fingerprint: string): WebSocket | undefined {
    return this.allPrimaries().find((ws) => this.attach(ws)?.fingerprint === fingerprint);
  }

  private broadcastPresence(excludeFp: string, online: boolean): void {
    const msg = JSON.stringify({ type: 'presence', online });
    for (const ws of this.allPrimaries()) {
      const a = this.attach(ws);
      if (a && a.fingerprint !== excludeFp) {
        try {
          ws.send(msg);
        } catch {
          // ignore closed sockets
        }
      }
    }
  }
}

// Chunked bytes→base64 (a single per-byte string concat loop is O(n) string
// churn on a 10 MB body).
function toBase64(bytes: Uint8Array): string {
  let binary = '';
  const CHUNK = 8192;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(binary);
}

// Pending entries are {d, t}; tolerate the legacy bare-string format.
function relayData(value: unknown): string {
  if (typeof value === 'string') return value;
  return (value as RelayEntry).d;
}

/**
 * Scans entries under `prefix` in key order, starting after `afterKey`, taking entries
 * until the next one would push the running base64 size past `byteBudget` — but always
 * takes at least one, so a single oversized value is never stuck. Reads one entry at a
 * time (bounded above by MAX_PENDING_PER_RECIPIENT per recipient, so at most a few
 * hundred calls) instead of one list() over the whole range, which would load every
 * value's content into memory before this function got a chance to look at the budget.
 */
async function pageByByteBudget(
  storage: DurableObjectStorage,
  options: { prefix: string; afterKey?: string; byteBudget: number },
): Promise<{ entries: [string, unknown][]; next?: string }> {
  const entries: [string, unknown][] = [];
  let used = 0;
  let after = options.afterKey;
  for (;;) {
    const batch = await storage.list<unknown>({ prefix: options.prefix, startAfter: after, limit: 1 });
    const [item] = batch;
    if (!item) return { entries };
    const [key, value] = item;
    const size = relayData(value).length;
    if (entries.length > 0 && used + size > options.byteBudget) {
      return { entries, next: after };
    }
    entries.push(item);
    used += size;
    after = key;
  }
}

/** `relay:{recipientFp}:{id}` -> `recipientFp`, or null for a key outside that shape. */
function recipientFpFromRelayKey(key: string): string | null {
  return key.match(/^relay:([a-f0-9]{64}):/)?.[1] ?? null;
}
