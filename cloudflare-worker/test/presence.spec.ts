import { describe, it, expect, vi } from 'vitest';
import { TestRoom, bytes } from './relay-helpers';

const ADDRESS = '203.0.113.7:40000';
const NEW_ADDRESS = '198.51.100.9:40000';

/** The two phones of a room; `other` is online and has seen `phone` come online. */
async function onlineRoom() {
  const room = new TestRoom();
  const other = await room.connect(room.recipientFp, '192.0.2.1:50000');
  const phone = await room.connect(room.senderFp, ADDRESS);
  await vi.waitFor(() => expect(peerHellos(other)).toEqual([ADDRESS]));
  return { room, other, phone };
}

function peerHellos(messages: string[]): string[] {
  return messages.map((m) => JSON.parse(m)).filter((m) => m.type === 'peer_hello').map((m) => m.stunAddr);
}

/** Everything the room sent to `messages` before now has arrived once this returns. */
async function settle(room: TestRoom, messages: string[]): Promise<void> {
  const isPing = (m: string) => JSON.parse(m).type === 'outbox_ping';
  const pings = messages.filter(isPing).length;
  await room.upload(bytes(1, 2, 3, pings));
  await vi.waitFor(() => expect(messages.filter(isPing).length).toBeGreaterThan(pings));
}

describe('announcing a phone to its peer', () => {
  // A send attempt opens a second connection just to learn the peer's address. Announcing
  // it made the peer try at once, whose own attempt then did the same to the first phone.
  it('stays silent when a phone that is online connects again', async () => {
    const { room, other } = await onlineRoom();
    const before = other.length;

    const temporary = await room.connect(room.senderFp, ADDRESS);
    await vi.waitFor(() => expect(peerHellos(temporary)).toEqual(['192.0.2.1:50000']));
    await settle(room, other);

    expect(other.slice(before).map((m) => JSON.parse(m).type)).toEqual(['outbox_ping']);
  });

  it('announces a changed address once, also to peers that connect later', async () => {
    const { room, other } = await onlineRoom();

    await room.connect(room.senderFp, NEW_ADDRESS);
    await room.connect(room.senderFp, NEW_ADDRESS);
    await settle(room, other);
    expect(peerHellos(other)).toEqual([ADDRESS, NEW_ADDRESS]);

    const later = await room.connect(room.recipientFp, '192.0.2.1:50000');
    await vi.waitFor(() => expect(peerHellos(later)).toEqual([NEW_ADDRESS]));
  });
});
