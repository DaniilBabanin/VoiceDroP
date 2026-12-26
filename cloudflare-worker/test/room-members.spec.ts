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

  async join(roomKey: string): Promise<Connection> {
    const connection = new Connection((await openSocket(roomKey)).webSocket!);
    await this.logIn(roomKey, connection);
    return connection;
  }

  /** Logs in with a valid proof and says hello. Resolves once the room has handled both. */
  async logIn(roomKey: string, connection: Connection): Promise<void> {
    const { serverPub, nonce } = await this.requestChallenge(connection);
    const mac = await buildProofMac(this.privateKey, b64decode(serverPub), b64decode(nonce), this.fpBytes);
    const identityPub = b64encode(this.identityPub);
    // Handed to the room directly, because a refusal sends nothing that a test could wait for.
    await runInDurableObject(roomStub(roomKey), async (instance, state) => {
      const socket = state.getWebSockets().find((ws) => ws.deserializeAttachment()?.authIdentityPub === identityPub)!;
      const signals = [
        { type: 'auth_response', mac: b64encode(mac) },
        { type: 'hello', fingerprint: this.fp, stunAddr: this.stunAddr },
      ];
      for (const signal of signals) await (instance as SignalingRoom).webSocketMessage(socket, JSON.stringify(signal));
    });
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

function openSocket(roomKey: string): Promise<Response> {
  return worker.fetch(new Request(`https://x/signal/${roomKey}`, { headers: { Upgrade: 'websocket' } }), testEnv);
}

function roomStub(roomKey: string): DurableObjectStub {
  return testEnv.SIGNALING_ROOM.get(testEnv.SIGNALING_ROOM.idFromName(roomKey));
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

const MAX_CONNECTIONS = 32; // mirrors MAX_SOCKETS_PER_ROOM

/** Opens connections that never log in, and never answer when the room closes them. */
async function openSilent(roomKey: string, count: number): Promise<Connection[]> {
  const connections: Connection[] = [];
  for (let i = 0; i < count; i++) {
    const { webSocket } = await openSocket(roomKey);
    expect(webSocket, `connection ${i}`).toBeTruthy();
    connections.push(new Connection(webSocket!));
  }
  return connections;
}

function isOpen(connection: Connection): boolean {
  return connection.socket.readyState === WebSocket.OPEN;
}

describe('a room full of connections that never log in', () => {
  it('still lets both phones in, and keeps them connected', async () => {
    const { first, second, roomKey } = await roomOfTwo();
    await openSilent(roomKey, MAX_CONNECTIONS);
    const firstConnection = await first.join(roomKey);
    const secondConnection = await second.join(roomKey);
    await openSilent(roomKey, 2 * MAX_CONNECTIONS);

    expect(await first.received(firstConnection)).toMatchObject([
      { type: 'auth_token' }, { type: 'presence', online: true }, { type: 'peer_hello', fingerprint: second.fp },
    ]);
    expect(await second.received(secondConnection)).toMatchObject([
      { type: 'auth_token' }, { type: 'peer_hello', fingerprint: first.fp },
    ]);
    const openInRoom = await runInDurableObject(roomStub(roomKey), (_instance, state) =>
      state.getWebSockets().filter((ws) => ws.readyState === WebSocket.OPEN).length);
    expect(openInRoom).toBe(MAX_CONNECTIONS);
  });

  it('closes the oldest one first, so a phone has time to log in', async () => {
    const { first, roomKey } = await roomOfTwo();
    const older = await openSilent(roomKey, MAX_CONNECTIONS);
    const [phone] = await openSilent(roomKey, 1);
    await openSilent(roomKey, MAX_CONNECTIONS - 1);

    await vi.waitFor(() => expect(older.filter(isOpen)).toEqual([]));
    await first.logIn(roomKey, phone);
    expect(await first.received(phone)).toMatchObject([{ type: 'auth_token' }]);
  });

  it('refuses a new connection when all the others are logged in', async () => {
    const { first, roomKey } = await roomOfTwo();
    const connections: Connection[] = [];
    for (let i = 0; i < MAX_CONNECTIONS; i++) connections.push(await first.join(roomKey));

    expect((await openSocket(roomKey)).status).toBe(429);
    expect(connections.every(isOpen)).toBe(true);
  });
});

// A connection that sleeps through a deployment stays open, with what the older version stored.
describe('a connection opened by a Worker version that did not check the room', () => {
  it('is closed when the room wakes up, and the phone can connect again', async () => {
    const { first, second, roomKey } = await roomOfTwo();
    const old = await first.join(roomKey);
    const current = await second.join(roomKey);
    await runInDurableObject(roomStub(roomKey), (_instance, state) => {
      const socket = state.getWebSockets().find((ws) => ws.deserializeAttachment()?.fingerprint === first.fp)!;
      const { members, openOrder, ...stored } = socket.deserializeAttachment();
      socket.serializeAttachment({ ...stored, primary: true });
      new SignalingRoom(state, env as any); // what the runtime does on wake-up
    });

    await vi.waitFor(() => expect(isOpen(old)).toBe(false));
    expect(isOpen(current)).toBe(true);
    const again = await first.join(roomKey);
    expect(await first.received(again)).toMatchObject([
      { type: 'auth_token' }, { type: 'peer_hello', fingerprint: second.fp },
    ]);
  });
});
