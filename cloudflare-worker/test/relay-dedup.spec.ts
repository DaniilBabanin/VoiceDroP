import { describe, it, expect } from 'vitest';
import { TestRoom, bytes } from './relay-helpers';

const PENDING_CAP = 200;

describe('duplicate relay uploads', () => {
  it('stores a retried upload once', async () => {
    const room = new TestRoom();
    // The first response is "lost": the sender retries with identical bytes.
    expect((await room.upload(bytes(1, 2, 3))).status).toBe(200);
    expect((await room.upload(bytes(1, 2, 3))).status).toBe(200);
    const { frames, ids } = await room.pull();
    expect(frames).toEqual([btoa('\x01\x02\x03')]);
    // SHA-256 of 01 02 03, lowercase hex.
    expect(ids).toEqual(['039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81']);
  });

  it('keeps different messages apart', async () => {
    const room = new TestRoom();
    await room.upload(bytes(1));
    await room.upload(bytes(2));
    expect((await room.pull()).ids).toHaveLength(2);
  });

  it('accepts a retry of a stored frame at the cap, and refuses a new one', async () => {
    const room = new TestRoom();
    expect((await room.upload(bytes(7))).status).toBe(200);
    await room.withStorage(async (storage) => {
      for (let i = 1; i < PENDING_CAP; i++) {
        await storage.put(`relay:${room.recipientFp}:filler-${i}`, { d: 'AA==', t: Date.now() });
      }
    });
    expect((await room.upload(bytes(7))).status).toBe(200);
    expect((await room.upload(bytes(8))).status).toBe(429);
  });

  it('holds the cap when different frames arrive at the same time', async () => {
    const room = new TestRoom();
    await room.withStorage(async (storage) => {
      for (let i = 1; i < PENDING_CAP; i++) {
        await storage.put(`relay:${room.recipientFp}:filler-${i}`, { d: 'AA==', t: Date.now() });
      }
    });
    const uploads = Array.from({ length: 10 }, (_, i) => room.upload(bytes(i)));
    const statuses = (await Promise.all(uploads)).map((res) => res.status);
    expect(statuses.filter((status) => status === 200)).toHaveLength(1);
    expect((await room.pull()).ids).toHaveLength(PENDING_CAP);
  });

  it('pings the recipient again on a retry', async () => {
    const room = new TestRoom();
    const received = await room.connectRecipient();
    await room.upload(bytes(5));
    await room.upload(bytes(5));
    await expect.poll(() => received.filter((m) => m.includes('outbox_ping'))).toEqual([
      JSON.stringify({ type: 'outbox_ping', count: 1 }),
      JSON.stringify({ type: 'outbox_ping', count: 1 }),
    ]);
  });

  it('deletes entries stored under old random ids and under new ids on ack', async () => {
    const room = new TestRoom();
    const oldId = crypto.randomUUID();
    await room.withStorage((storage) =>
      storage.put(`relay:${room.recipientFp}:${oldId}`, { d: 'AA==', t: Date.now() }));
    await room.upload(bytes(9));
    const { ids } = await room.pull();
    expect(ids).toHaveLength(2);
    expect(ids).toContain(oldId);
    await room.ack(ids);
    expect((await room.pull()).ids).toEqual([]);
  });

  it('does not extend the lifetime of a stored frame on a retry', async () => {
    const room = new TestRoom();
    await room.upload(bytes(4));
    const [id] = (await room.pull()).ids;
    const key = `relay:${room.recipientFp}:${id}`;
    await room.withStorage((storage) => storage.put(key, { d: 'BA==', t: 1000 }));
    await room.upload(bytes(4));
    expect(await room.withStorage((storage) => storage.get(key))).toEqual({ d: 'BA==', t: 1000 });
  });
});
