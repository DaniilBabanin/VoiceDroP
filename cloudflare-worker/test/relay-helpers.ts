import { env, runInDurableObject } from 'cloudflare:test';
import { expect, vi } from 'vitest';
import worker, { SignalingRoom } from '../src/index';
import { getAuthSecret, mintToken, fromHex } from '../src/auth';

type TestEnv = { SIGNALING_ROOM: DurableObjectNamespace };
const testEnv = env as unknown as TestEnv;

/** One sender/recipient room. Each test uses fresh fingerprints, so rooms never share storage. */
export class TestRoom {
  readonly senderFp = randomHex(32);
  readonly recipientFp = randomHex(32);
  readonly roomKey = [this.senderFp, this.recipientFp].sort().join('');

  stub(): DurableObjectStub {
    return testEnv.SIGNALING_ROOM.get(testEnv.SIGNALING_ROOM.idFromName(this.roomKey));
  }

  withStorage<T>(action: (storage: DurableObjectStorage) => Promise<T>): Promise<T> {
    return runInDurableObject(this.stub(), (_instance, state) => action(state.storage));
  }

  token(fpHex: string, mintedAt = Date.now()): Promise<string> {
    return this.withStorage(async (storage) =>
      (await mintToken(await getAuthSecret(storage), fromHex(fpHex), mintedAt)).token);
  }

  async upload(body: Uint8Array): Promise<Response> {
    return worker.fetch(new Request(`https://x/relay/${this.senderFp}/${this.recipientFp}`, {
      method: 'POST', body, headers: { Authorization: `Bearer ${await this.token(this.senderFp)}` },
    }), testEnv);
  }

  async pull(query = ''): Promise<{ frames: string[]; ids: string[]; next?: string }> {
    const res = await this.pullRaw(query);
    if (res.status !== 200) throw new Error(`pull ${res.status}`);
    return res.json();
  }

  /** Like pull(), but returns the raw Response instead of throwing on a non-200
   *  status — for tests asserting on the error response itself (e.g. a 400). */
  pullRaw(query = ''): Promise<Response> {
    return this.token(this.recipientFp).then((token) =>
      worker.fetch(new Request(`https://x/pull/${this.roomKey}/${this.recipientFp}${query}`, {
        headers: { Authorization: `Bearer ${token}` },
      }), testEnv));
  }

  async ack(ids: string[]): Promise<Response> {
    return worker.fetch(new Request(`https://x/ack/${this.roomKey}/${this.recipientFp}`, {
      method: 'POST', body: JSON.stringify({ ids }),
      headers: { Authorization: `Bearer ${await this.token(this.recipientFp)}` },
    }), testEnv);
  }

  /** Runs the DO's alarm() directly, a fixed number of times — enough to finish any
   *  sweep a test built, since the chunk size tests use (PAGE_BYTE_BUDGET) bounds how
   *  many chunks a pass can ever need. Always runs the full count, rather than
   *  stopping once storage.getAlarm() reads null: a chunk that re-arms for right now
   *  (alarm()'s "continue right away") races workerd's own background alarm clock,
   *  which can run, and then re-arm, the next chunk itself between this loop's calls —
   *  so an alarm reading null here does not reliably mean the pass actually finished.
   *  A call on an already-clear mailbox is a harmless no-op, so over-running is safe. */
  async runSweep(times = 6): Promise<void> {
    for (let i = 0; i < times; i++) {
      await runInDurableObject(this.stub(), (instance) => (instance as SignalingRoom).alarm());
    }
  }

  /** Runs exactly one alarm() invocation, with no retry/continuation loop — for tests
   *  that need to inspect or set up state between one chunk and the next without
   *  racing workerd's own background alarm clock (see runSweep's doc comment). */
  runOneAlarmChunk(): Promise<void> {
    return runInDurableObject(this.stub(), (instance) => (instance as SignalingRoom).alarm());
  }

  /** Connects a phone as the app does: authenticated (without the handshake), then hello.
   *  Resolves once the room has processed the hello. */
  async connect(fpHex: string, stunAddr = '192.0.2.1:50000'): Promise<Connection> {
    const res = await worker.fetch(new Request(`https://x/signal/${this.roomKey}`, {
      headers: { Upgrade: 'websocket' },
    }), testEnv);
    const connection = new Connection(res.webSocket!);
    const attachments = () => runInDurableObject(this.stub(), (_instance, state) =>
      state.getWebSockets().map((ws) => ws.deserializeAttachment()));
    const before = countHellos(await attachments());
    await runInDurableObject(this.stub(), (_instance, state) => {
      const socket = state.getWebSockets().find((ws) =>
        ws.readyState === WebSocket.OPEN && !ws.deserializeAttachment()?.authedFp)!;
      socket.serializeAttachment({ ...socket.deserializeAttachment(), authedFp: fpHex });
    });
    connection.socket.send(JSON.stringify({ type: 'hello', fingerprint: fpHex, stunAddr }));
    await vi.waitFor(async () => expect(countHellos(await attachments())).toBe(before + 1));
    return connection;
  }

  /** Connections the room has not seen closing. */
  openConnections(): Promise<number> {
    return runInDurableObject(this.stub(), (_instance, state) =>
      state.getWebSockets().filter((ws) => ws.readyState === WebSocket.OPEN).length);
  }
}

/** The app's end of a WebSocket. */
export class Connection {
  /** Everything received so far, in order. */
  readonly messages: string[] = [];

  constructor(readonly socket: WebSocket) {
    socket.accept();
    socket.addEventListener('message', (event) => { this.messages.push(String(event.data)); });
  }

  types(): string[] {
    return this.messages.map((message) => JSON.parse(message).type);
  }
}

function countHellos(attachments: any[]): number {
  return attachments.filter((attachment) => attachment?.fingerprint).length;
}

export function bytes(...values: number[]): Uint8Array { return new Uint8Array(values); }

function randomHex(byteCount: number): string {
  const raw = crypto.getRandomValues(new Uint8Array(byteCount));
  return Array.from(raw, (b) => b.toString(16).padStart(2, '0')).join('');
}
