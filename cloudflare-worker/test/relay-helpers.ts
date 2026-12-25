import { env, runInDurableObject } from 'cloudflare:test';
import worker from '../src/index';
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
    const res = await worker.fetch(new Request(`https://x/pull/${this.roomKey}/${this.recipientFp}${query}`, {
      headers: { Authorization: `Bearer ${await this.token(this.recipientFp)}` },
    }), testEnv);
    if (res.status !== 200) throw new Error(`pull ${res.status}`);
    return res.json();
  }

  async ack(ids: string[]): Promise<Response> {
    return worker.fetch(new Request(`https://x/ack/${this.roomKey}/${this.recipientFp}`, {
      method: 'POST', body: JSON.stringify({ ids }),
      headers: { Authorization: `Bearer ${await this.token(this.recipientFp)}` },
    }), testEnv);
  }

  /** Authenticated WebSocket for the recipient; resolves once it owns the primary role. */
  async connectRecipient(): Promise<string[]> {
    const received: string[] = [];
    const res = await worker.fetch(new Request(`https://x/signal/${this.roomKey}`, {
      headers: { Upgrade: 'websocket' },
    }), testEnv);
    const socket = res.webSocket!;
    socket.accept();
    socket.addEventListener('message', (event) => { received.push(String(event.data)); });
    await runInDurableObject(this.stub(), (_instance, state) => {
      for (const ws of state.getWebSockets()) {
        ws.serializeAttachment({ fingerprint: this.recipientFp, authedFp: this.recipientFp, primary: true });
      }
    });
    return received;
  }
}

export function bytes(...values: number[]): Uint8Array { return new Uint8Array(values); }

function randomHex(byteCount: number): string {
  const raw = crypto.getRandomValues(new Uint8Array(byteCount));
  return Array.from(raw, (b) => b.toString(16).padStart(2, '0')).join('');
}
