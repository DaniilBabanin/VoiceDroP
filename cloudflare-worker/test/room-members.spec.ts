import { describe, it, expect, vi } from 'vitest';
import { env, runInDurableObject } from 'cloudflare:test';
import worker, { SignalingRoom } from '../src/index';
import { b64decode, b64encode, buildProofMac, toHex } from '../src/auth';
import { Connection } from './relay-helpers';

const testEnv = env as unknown as { SIGNALING_ROOM: DurableObjectNamespace };

/** A phone with its own identity key, which logs in the way the app does. */
class Phone {
  private constructor(
    private readonly privateKey: CryptoKey,
    private readonly identityPub: Uint8Array,
    private readonly fpBytes: Uint8Array,
    private readonly stunAddr: string,
  ) {}

  static async create(stunAddr: string): Promise<Phone> {
    const keys = (await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair;
    const identityPub = new Uint8Array((await crypto.subtle.exportKey('raw', keys.publicKey)) as ArrayBuffer);
    const fpBytes = new Uint8Array(await crypto.subtle.digest('SHA-256', identityPub));
    return new Phone(keys.privateKey, identityPub, fpBytes, stunAddr);
  }

  get fp(): string { return toHex(this.fpBytes); }

  /** Logs in with a valid proof and says hello. Resolves once the room has handled both. */
  async join(roomKey: string): Promise<Connection> {
    const res = await worker.fetch(new Request(`https://x/signal/${roomKey}`, {
      headers: { Upgrade: 'websocket' },
    }), testEnv);
    const connection = new Connection(res.webSocket!);
    const { serverPub, nonce } = await this.requestChallenge(connection);
    const mac = await buildProofMac(this.privateKey, b64decode(serverPub), b64decode(nonce), this.fpBytes);
    const identityPub = b64encode(this.identityPub);
    const room = testEnv.SIGNALING_ROOM.get(testEnv.SIGNALING_ROOM.idFromName(roomKey));
    // Handed to the room directly, because a refusal sends nothing that a test could wait for.
    await runInDurableObject(room, async (instance, state) => {
      const socket = state.getWebSockets().find((ws) => ws.deserializeAttachment()?.authIdentityPub === identityPub)!;
      const signals = [
        { type: 'auth_response', mac: b64encode(mac) },
        { type: 'hello', fingerprint: this.fp, stunAddr: this.stunAddr },
      ];
      for (const signal of signals) await (instance as SignalingRoom).webSocketMessage(socket, JSON.stringify(signal));
    });
    return connection;
  }

  /** Everything the phone was sent before now, without the challenges. */
  async received(connection: Connection): Promise<any[]> {
    await this.requestChallenge(connection); // arrives after everything sent before it
    return connection.messages.map((message) => JSON.parse(message)).filter((m) => m.type !== 'auth_challenge');
  }

  private async requestChallenge(connection: Connection): Promise<{ serverPub: string; nonce: string }> {
    const challenges = () => connection.messages.map((m) => JSON.parse(m)).filter((m) => m.type === 'auth_challenge');
    const before = challenges().length;
    connection.socket.send(JSON.stringify({ type: 'auth_request', identityPub: b64encode(this.identityPub) }));
    await vi.waitFor(() => expect(challenges()).toHaveLength(before + 1));
    return challenges()[before];
  }
}

async function roomOfTwo() {
  const first = await Phone.create('203.0.113.7:40000');
  const second = await Phone.create('198.51.100.9:40000');
  return { first, second, roomKey: [first.fp, second.fp].sort().join('') };
}

describe('a room belongs to the two phones in its key', () => {
  it('lets both of them in and tells each the address of the other', async () => {
    const { first, second, roomKey } = await roomOfTwo();
    const firstConnection = await first.join(roomKey);
    const secondConnection = await second.join(roomKey);

    expect(await first.received(firstConnection)).toMatchObject([
      { type: 'auth_token' },
      { type: 'presence', online: true },
      { type: 'peer_hello', fingerprint: second.fp, stunAddr: '198.51.100.9:40000' },
    ]);
    expect(await second.received(secondConnection)).toMatchObject([
      { type: 'auth_token' },
      { type: 'peer_hello', fingerprint: first.fp, stunAddr: '203.0.113.7:40000' },
    ]);
  });

  // Someone who knows both fingerprints, such as a shared contact, can work out the key.
  it('gives another phone neither a token nor an address, and does not announce it', async () => {
    const { first, second, roomKey } = await roomOfTwo();
    const firstConnection = await first.join(roomKey);
    const secondConnection = await second.join(roomKey);
    const heardByFirst = await first.received(firstConnection);
    const heardBySecond = await second.received(secondConnection);

    const outsider = await Phone.create('192.0.2.66:40000');
    const outsiderConnection = await outsider.join(roomKey);

    expect(await outsider.received(outsiderConnection)).toEqual([]);
    expect(await first.received(firstConnection)).toEqual(heardByFirst);
    expect(await second.received(secondConnection)).toEqual(heardBySecond);
  });
});
