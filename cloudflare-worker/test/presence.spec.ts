import { describe, it, expect, vi } from 'vitest';
import { TestRoom, Connection, bytes } from './relay-helpers';

const ADDRESS = '203.0.113.7:40000';
const NEW_ADDRESS = '198.51.100.9:40000';
const PEER_ADDRESS = '192.0.2.1:50000';

/** The peer is online and has seen the phone come online. */
async function onlineRoom() {
  const room = new TestRoom();
  const peer = await room.connect(room.recipientFp, PEER_ADDRESS);
  const phone = await room.connect(room.senderFp, ADDRESS);
  await vi.waitFor(() => expect(peer.types()).toEqual(['presence', 'peer_hello']));
  peer.messages.length = 0;
  return { room, peer, phone };
}

function peerAddresses(connection: Connection): string[] {
  return connection.messages.map((m) => JSON.parse(m)).filter((m) => m.type === 'peer_hello').map((m) => m.stunAddr);
}

/** What `peer` was sent until now. The upload pings it, after everything sent before. */
async function heardBy(room: TestRoom, peer: Connection): Promise<string[]> {
  await room.upload(crypto.getRandomValues(new Uint8Array(16)));
  await vi.waitFor(() => expect(peer.types()).toContain('outbox_ping'));
  return peer.types().slice(0, peer.types().indexOf('outbox_ping'));
}

/** Closes the connection and waits until the room has noticed. */
async function close(room: TestRoom, connection: Connection): Promise<void> {
  const before = await room.openConnections();
  connection.socket.close(1000, 'Done');
  await vi.waitFor(async () => expect(await room.openConnections()).toBe(before - 1));
}

describe('a send attempt, which opens a second connection for a moment', () => {
  // The peer would try at once, and its own attempt would wake this phone in return.
  it('learns the peer\'s address, and the peer hears nothing', async () => {
    const { room, peer } = await onlineRoom();

    const temporary = await room.connect(room.senderFp, ADDRESS);
    await vi.waitFor(() => expect(peerAddresses(temporary)).toEqual([PEER_ADDRESS]));
    await close(room, temporary);

    expect(await heardBy(room, peer)).toEqual([]);
  });

  it('announces a changed address once, also to peers that connect later', async () => {
    const { room, peer } = await onlineRoom();

    for (let attempt = 0; attempt < 3; attempt++) {
      await close(room, await room.connect(room.senderFp, NEW_ADDRESS));
    }

    expect(await heardBy(room, peer)).toEqual(['presence', 'peer_hello']);
    expect(peerAddresses(peer)).toEqual([NEW_ADDRESS]);
    const later = await room.connect(room.recipientFp, PEER_ADDRESS);
    await vi.waitFor(() => expect(peerAddresses(later)).toEqual([NEW_ADDRESS]));
  });
});

// A lost network leaves a dead connection behind, which is noticed only some time later.
describe('a phone that connects again before its old connection is noticed as closed', () => {
  it('stays online, and the peer is told once that it can be reached again', async () => {
    const { room, peer, phone: old } = await onlineRoom();

    const current = await room.connect(room.senderFp, ADDRESS);
    await close(room, old);
    await close(room, await room.connect(room.senderFp, ADDRESS)); // a send attempt

    expect(await heardBy(room, peer)).toEqual(['presence', 'peer_hello']);
    expect(peer.messages[0]).toBe(JSON.stringify({ type: 'presence', online: true }));
    expect(peerAddresses(peer)).toEqual([ADDRESS]);
    expect(current.types()).toEqual(['peer_hello']);
  });

  it('is pinged for relay frames, before and after the old one is closed', async () => {
    const { room, peer: old } = await onlineRoom();
    const current = await room.connect(room.recipientFp, PEER_ADDRESS);
    const pings = () => current.types().filter((type) => type === 'outbox_ping').length;

    await room.upload(bytes(1));
    await vi.waitFor(() => expect(pings()).toBe(1));
    await close(room, old);
    await room.upload(bytes(2));
    await vi.waitFor(() => expect(pings()).toBe(2));
    await room.ack([(await room.pull()).ids[0]]);
    await vi.waitFor(() => expect(pings()).toBe(3));
  });
});

describe('a phone that goes offline', () => {
  it('is reported once, with its last connection, and announced when it is back', async () => {
    const { room, peer, phone } = await onlineRoom();
    const second = await room.connect(room.senderFp, ADDRESS);
    await close(room, second);
    await close(room, phone);
    await room.connect(room.senderFp, ADDRESS);

    expect(await heardBy(room, peer)).toEqual(['presence', 'presence', 'peer_hello']);
    expect(peer.messages.slice(0, 2)).toEqual([false, true].map((online) => JSON.stringify({ type: 'presence', online })));
  });
});
