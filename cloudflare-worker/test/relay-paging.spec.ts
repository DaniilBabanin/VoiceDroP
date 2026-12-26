import { describe, it, expect } from 'vitest';
import { TestRoom, bytes } from './relay-helpers';

// Mirror src/index.ts; not exported, same as PENDING_CAP in relay-dedup.spec.ts.
const PAGE_BYTE_BUDGET = 2 * 1024 * 1024;
const MAX_RELAY_BODY = 5_767_168;

function filledEntry(sizeBytes: number) {
  return { d: 'A'.repeat(sizeBytes), t: Date.now() };
}

describe('/pull paging', () => {
  it('includes entries up to exactly the byte budget on one page, then starts a new one', async () => {
    const room = new TestRoom();
    await room.withStorage(async (storage) => {
      await storage.put(`relay:${room.recipientFp}:a`, filledEntry(PAGE_BYTE_BUDGET - 10));
      await storage.put(`relay:${room.recipientFp}:b`, filledEntry(10)); // a + b == exactly the budget
      await storage.put(`relay:${room.recipientFp}:c`, filledEntry(1)); // pushes past it
    });

    const page1 = await room.pull();
    expect(page1.ids).toEqual(['a', 'b']);
    expect(page1.next).toBe('b');

    const page2 = await room.pull(`?cursor=${page1.next}`);
    expect(page2.ids).toEqual(['c']);
    expect(page2.next).toBeUndefined();
  });

  it('keeps a single oversized frame alone on a page instead of waiting for room', async () => {
    const room = new TestRoom();
    // Ids match the [0-9a-f-] shape a cursor is validated against, same as /ack's ids,
    // and big must sort before small (list() returns entries in key order).
    const big = 'aaaa01';
    const small = 'ffff02';
    await room.withStorage(async (storage) => {
      await storage.put(`relay:${room.recipientFp}:${big}`, filledEntry(PAGE_BYTE_BUDGET + 100));
      await storage.put(`relay:${room.recipientFp}:${small}`, filledEntry(1));
    });

    const page1 = await room.pull();
    expect(page1.ids).toEqual([big]);
    expect(page1.next).toBe(big);

    const page2 = await room.pull(`?cursor=${page1.next}`);
    expect(page2.ids).toEqual([small]);
    expect(page2.next).toBeUndefined();
  });

  it('collects a full mailbox across as many pages as it takes', async () => {
    const room = new TestRoom();
    const perEntry = Math.floor(PAGE_BYTE_BUDGET / 2) - 1; // two fit per page, a third would not
    const allIds = ['e1', 'e2', 'e3', 'e4', 'e5'];
    await room.withStorage(async (storage) => {
      for (const id of allIds) {
        await storage.put(`relay:${room.recipientFp}:${id}`, filledEntry(perEntry));
      }
    });

    const collected: string[] = [];
    let cursor: string | undefined;
    let pages = 0;
    do {
      const page = await room.pull(cursor ? `?cursor=${cursor}` : '');
      collected.push(...page.ids);
      cursor = page.next;
      pages++;
    } while (cursor);

    expect(pages).toBeGreaterThan(1);
    expect(collected).toEqual(allIds); // every id exactly once, in order, none skipped or doubled
  });

  it('resumes correctly after an interruption, even if earlier pages were acked meanwhile', async () => {
    const room = new TestRoom();
    const big = PAGE_BYTE_BUDGET + 100; // alone on a page, forcing exactly one entry per page
    await room.withStorage(async (storage) => {
      await storage.put(`relay:${room.recipientFp}:e1`, filledEntry(big));
      await storage.put(`relay:${room.recipientFp}:e2`, filledEntry(big));
      await storage.put(`relay:${room.recipientFp}:e3`, filledEntry(big));
    });

    const page1 = await room.pull();
    expect(page1.ids).toEqual(['e1']);

    // Interruption: the client acks what it already has before coming back for page 2,
    // simulating a restart between pulls — the server keeps no pagination state of its
    // own, so the cursor alone (not any server-side memory of "where we were") must be
    // enough to resume correctly, even though e1 itself is now gone.
    await room.ack(page1.ids);

    const page2 = await room.pull(`?cursor=${page1.next}`);
    expect(page2.ids).toEqual(['e2']);

    const page3 = await room.pull(`?cursor=${page2.next}`);
    expect(page3.ids).toEqual(['e3']);
    expect(page3.next).toBeUndefined();
  });

  it('rejects a cursor that is not a valid id', async () => {
    const room = new TestRoom();
    await room.upload(bytes(1));

    expect((await room.pullRaw('?cursor=not valid; drop table')).status).toBe(400);
    expect((await room.pullRaw('?cursor=')).status).toBe(400); // empty is not a valid id either

    // A well-formed cursor past the end of the (one-entry) mailbox is fine: just an
    // empty page, not an error — only the shape of the value is being validated here.
    const { ids } = await room.pull();
    expect((await room.pullRaw(`?cursor=${ids[0]}`)).status).toBe(200);
  });

  it('pages and pulls a legacy bare-string entry alongside a normal one', async () => {
    const room = new TestRoom();
    await room.withStorage((storage) => storage.put(`relay:${room.recipientFp}:legacy`, btoa('\x09\x08')));
    await room.upload(bytes(1, 2, 3));

    const { frames, ids } = await room.pull();
    expect(ids).toHaveLength(2);
    expect(ids).toContain('legacy');
    const byId = new Map(ids.map((id, i) => [id, frames[i]]));
    expect(byId.get('legacy')).toBe(btoa('\x09\x08'));
  });
});

describe('relay body size limit', () => {
  it('stores and pulls back the largest allowed body intact; one byte more is refused', async () => {
    const room = new TestRoom();
    const maxBody = new Uint8Array(MAX_RELAY_BODY);
    crypto.getRandomValues(maxBody.subarray(0, 65536)); // a real prefix, not just zeros
    maxBody[maxBody.length - 1] = 0xab; // and a distinguishable tail, to prove a true round-trip

    expect((await room.upload(maxBody)).status).toBe(200);
    const { frames } = await room.pull();
    expect(frames).toHaveLength(1);
    // Buffer.compare, not toEqual: toEqual walks millions of elements in seconds.
    expect(Buffer.compare(Buffer.from(frames[0], 'base64'), Buffer.from(maxBody))).toBe(0);

    const overBody = new Uint8Array(MAX_RELAY_BODY + 1);
    expect((await room.upload(overBody)).status).toBe(413);
  });
});
