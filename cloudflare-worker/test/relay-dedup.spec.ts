import { describe, it, expect, vi } from 'vitest';
import { TestRoom, bytes } from './relay-helpers';

const PENDING_CAP = 200;
const RELAY_TTL_MS = 7 * 24 * 60 * 60 * 1000; // mirrors src/index.ts
const PAGE_BYTE_BUDGET = 2 * 1024 * 1024; // mirrors src/index.ts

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
    // Fillers go in before the first real upload: the pending count is cached on its
    // first touch for a recipient, so seeding storage behind its back afterwards
    // would leave that cache stale. Seeding first instead means the real upload
    // below is the one that reaches the cap, which is what this test is about.
    await room.withStorage(async (storage) => {
      for (let i = 1; i < PENDING_CAP; i++) {
        await storage.put(`relay:${room.recipientFp}:filler-${i}`, { d: 'AA==', t: Date.now() });
      }
    });
    expect((await room.upload(bytes(7))).status).toBe(200); // fills the last slot
    expect((await room.upload(bytes(7))).status).toBe(200); // retry of that same frame, still at the cap
    expect((await room.upload(bytes(8))).status).toBe(429); // a genuinely new frame is refused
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
    const received = (await room.connect(room.recipientFp)).messages;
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

  it('pings again after an ack that leaves frames behind, and stops once none remain', async () => {
    const room = new TestRoom();
    const received = (await room.connect(room.recipientFp)).messages;
    await room.upload(bytes(1));
    await room.upload(bytes(2));
    const { ids } = await room.pull();

    await room.ack([ids[0]]); // one remains: pinged again
    await room.pull(); // a plain pull, with nothing acked, must never ping on its own
    await room.ack([ids[1]]); // nothing left: no further ping
    await room.upload(bytes(3)); // one more real event, to prove nothing extra snuck in before it

    await expect.poll(() => received.filter((m) => m.includes('outbox_ping'))).toEqual([
      JSON.stringify({ type: 'outbox_ping', count: 1 }), // upload(1)
      JSON.stringify({ type: 'outbox_ping', count: 2 }), // upload(2)
      JSON.stringify({ type: 'outbox_ping', count: 1 }), // ack leaves one behind
      JSON.stringify({ type: 'outbox_ping', count: 1 }), // upload(3): the plain pull and the emptying ack added nothing
    ]);
  });
});

describe('a new app that keeps one frame on purpose comes to rest', () => {
  // An app that keeps a frame on purpose (e.g. still rate-limited) already retries it on
  // its own timer and only acks what it actually processed (see RelayMailbox.kt) — this
  // reproduces that behaviour against the real server, across a mailbox too big for one
  // page, to prove the ack-triggered re-ping (see the test above) never turns into a
  // tight pull/ack/ping cycle once such a frame is involved.
  it('drains every page once per ping, and stops pinging once only the kept frame is left', async () => {
    const room = new TestRoom();
    const received = (await room.connect(room.recipientFp)).messages;

    const perEntry = Math.floor((2 * 1024 * 1024) / 2) - 1; // mirrors PAGE_BYTE_BUDGET; 2 fit per page
    const keptId = 'eeee01';
    const normalIds = ['1111', '2222', '3333', '4444', '5555'];
    await room.withStorage(async (storage) => {
      for (const id of [keptId, ...normalIds]) {
        await storage.put(`relay:${room.recipientFp}:${id}`, { d: 'A'.repeat(perEntry), t: Date.now() });
      }
    });
    await room.withStorage((storage) => storage.put('relay_count:' + room.recipientFp, 6));
    await room.upload(bytes(99)); // a 7th, real frame: also the one ping this test needs to start the loop

    // A faithful walk of one page at a time, acking everything except the kept id —
    // exactly what a new RelayMailbox-driven app does for one ping.
    const drainOnePass = async () => {
      let cursor: string | undefined;
      do {
        const page = await room.pull(cursor ? `?cursor=${cursor}` : '');
        pullCount++;
        const toAck = page.ids.filter((id) => id !== keptId);
        if (toAck.length > 0) await room.ack(toAck);
        cursor = page.next;
      } while (cursor);
    };

    let pullCount = 0;
    let lastPingTally = 0;
    let round = 0;
    const maxRounds = 10; // generous: a real pass needs at most ~2 (drain, then confirm rest)
    for (; round < maxRounds; round++) {
      const pingTally = received.filter((m) => m.includes('outbox_ping')).length;
      if (round > 0 && pingTally === lastPingTally) break; // no new ping since the last pass: at rest
      lastPingTally = pingTally;
      await drainOnePass();
    }

    // Genuinely at rest, not just between pings: one more pass changes nothing, because
    // acking nothing (the kept frame is never acked) can never trigger another ping.
    const pingTallyBeforeExtraPass = received.filter((m) => m.includes('outbox_ping')).length;
    await drainOnePass();
    expect(received.filter((m) => m.includes('outbox_ping')).length).toBe(pingTallyBeforeExtraPass);

    expect((await room.pull()).ids).toEqual([keptId]); // only the kept frame is left
    expect(round).toBeLessThan(maxRounds); // came to rest on its own, not cut off by the limit
    // Measured for this 3-page, 6-entry mailbox: round (drain) loop = 2 (one pass to
    // clear the 5 normal frames across 3 pages, one more to confirm only the kept
    // frame — now fitting on 1 page — is left), pullCount = 6 (3 + 1 for those two
    // passes, plus the extra confirm-at-rest pass and the final check pull above). A
    // new app's own extra cost beyond the unavoidable one look at the mailbox is just
    // that one confirming pull, not another full n-page pass.
    expect(pullCount).toBeLessThan(20); // bounded: roughly 2x the mailbox's page count, not unbounded
  });
});

describe('pending count stays accurate without loading frame content', () => {
  it('leaves nothing about the recipient behind once every frame is collected or expired', async () => {
    const relayKeys = (room: TestRoom) => room.withStorage(async (storage) =>
      [...(await storage.list()).keys()].filter((key) => key.includes(room.recipientFp)));

    const collected = new TestRoom();
    await collected.upload(bytes(1));
    await collected.ack((await collected.pull()).ids);
    expect(await relayKeys(collected)).toEqual([]);
    await collected.pull(); // looking at an empty mailbox stores nothing either
    expect(await relayKeys(collected)).toEqual([]);

    const expired = new TestRoom();
    await expired.withStorage((storage) => storage.put(`relay:${expired.recipientFp}:01d`, { d: 'AA==', t: 0 }));
    await expired.runSweep();
    expect(await relayKeys(expired)).toEqual([]);
  });

  it('a full pull repairs a count that an older Worker version left too high', async () => {
    const room = new TestRoom();
    await room.withStorage((storage) => storage.put(`relay_count:${room.recipientFp}`, PENDING_CAP));
    expect((await room.upload(bytes(1))).status).toBe(429);

    expect((await room.pull()).ids).toEqual([]);

    expect((await room.upload(bytes(1))).status).toBe(200);
  });

  it('frees capacity on ack so new uploads can use it', async () => {
    const room = new TestRoom();
    await room.withStorage(async (storage) => {
      // Ids match the same [0-9a-f-] shape /ack and /pull's cursor validate against —
      // a plain "filler-N" id would be silently dropped by that check below.
      for (let i = 0; i < PENDING_CAP; i++) {
        await storage.put(`relay:${room.recipientFp}:fa11e${i}`, { d: 'AA==', t: Date.now() });
      }
    });
    // First touch: reconciles the count from the fillers above (no counter existed yet).
    expect((await room.upload(bytes(1))).status).toBe(429);

    const { ids } = await room.pull();
    await room.ack(ids.slice(0, 5)); // frees exactly 5 slots

    expect((await room.upload(bytes(1))).status).toBe(200);
    expect((await room.upload(bytes(2))).status).toBe(200);
    expect((await room.upload(bytes(3))).status).toBe(200);
    expect((await room.upload(bytes(4))).status).toBe(200);
    expect((await room.upload(bytes(5))).status).toBe(200);
    expect((await room.upload(bytes(6))).status).toBe(429); // exactly 5 freed, the 6th is refused again
  });

  it('reconciles the count one entry at a time on first touch, never with one unbounded list()', async () => {
    const room = new TestRoom();
    await room.withStorage(async (storage) => {
      for (let i = 0; i < PENDING_CAP; i++) {
        await storage.put(`relay:${room.recipientFp}:fa11e${i}`, { d: 'AA==', t: Date.now() });
      }
    });

    let maxLimitSeen = -1;
    let sawAnUnboundedCall = false;
    await room.withStorage(async (storage) => {
      const realList = storage.list.bind(storage);
      vi.spyOn(storage, 'list').mockImplementation((options?: Record<string, unknown>) => {
        const limit = options?.limit;
        if (typeof limit !== 'number') sawAnUnboundedCall = true;
        else maxLimitSeen = Math.max(maxLimitSeen, limit);
        return realList(options as never);
      });
    });

    // First touch: this is the unbounded list() pendingCount's fallback used to make —
    // exactly the "load every value just to count them" problem the counter exists to
    // avoid. Same recipient and DO instance as the spy above (same stub -> same storage
    // object), so the spy sees every call this makes.
    await room.upload(bytes(1));

    expect(sawAnUnboundedCall).toBe(false);
    expect(maxLimitSeen).toBeLessThanOrEqual(1);
  });

  it('frees capacity when the alarm sweep expires old frames', async () => {
    const room = new TestRoom();
    const expiredAt = Date.now() - RELAY_TTL_MS - 1000;
    await room.withStorage(async (storage) => {
      for (let i = 0; i < PENDING_CAP; i++) {
        await storage.put(`relay:${room.recipientFp}:fa11e${i}`, { d: 'AA==', t: expiredAt });
      }
      // Far future, not Date.now(): workerd runs a due alarm on its own schedule in the
      // background, independent of this test's own runSweep() call — an alarm armed for
      // "now" can fire before this test reaches its own assertions, racing them.
      await storage.setAlarm(Date.now() + 999_000_000); // direct injection above does not arm one
    });
    // First touch: reconciles the count from the (already expired, but not yet swept) fillers.
    expect((await room.upload(bytes(1))).status).toBe(429);

    await room.runSweep();

    expect((await room.pull()).ids).toEqual([]); // every expired filler is gone
    expect((await room.upload(bytes(1))).status).toBe(200); // capacity freed
  });

  it('clears a mailbox too big for one sweep chunk (each entry alone exceeds half the budget)', async () => {
    const room = new TestRoom();
    const expiredAt = Date.now() - RELAY_TTL_MS - 1000;
    const big = 'Z'.repeat(Math.floor(PAGE_BYTE_BUDGET * 0.6)); // over half the budget: one fits per chunk
    await room.withStorage(async (storage) => {
      for (const id of ['e1', 'e2', 'e3']) {
        await storage.put(`relay:${room.recipientFp}:${id}`, { d: big, t: expiredAt });
      }
      await storage.setAlarm(Date.now() + 999_000_000); // see the far-future note above
    });

    // Not asserted here: how many chunks this took. A chunk that re-arms for right now
    // (alarm()'s "continue right away") races workerd's own background alarm clock,
    // which can run the next chunk itself before this test's own loop gets a turn — so
    // a run count taken from outside is not a reliable signal in this real-engine test
    // environment. The bounded-chunk mechanism itself (pageByByteBudget) already has its
    // own dedicated proof in relay-paging.spec.ts; alarm() is seen by reading the code to
    // reuse it unchanged. What this test adds is that a mailbox too big for one chunk —
    // by construction, no chunk here can hold more than one of these three — still ends
    // up fully cleared, i.e. the resumable cursor correctly carries a pass across chunks
    // instead of only ever handling the first one.
    await room.runSweep();

    expect((await room.pull()).ids).toEqual([]); // the whole mailbox was still cleared
  });

  it('still schedules another sweep when a frame arrives mid-pass sorting before the cursor', async () => {
    // A frame that arrives (via /relay) between two chunks of one alarm pass, hashing
    // to an id that sorts before the cursor the pass has already advanced past, is
    // invisible to the rest of that pass — no later chunk will ever iterate back to
    // it. Reproduced here without racing workerd's own alarm clock (see
    // runOneAlarmChunk) by directly setting up "a previous chunk already stopped
    // here", so this chunk is deterministically the pass's last one.
    const room = new TestRoom();
    const expiredAt = Date.now() - RELAY_TTL_MS - 1000;
    const SWEEP_CURSOR_KEY = 'relay_sweep_cursor'; // mirrors src/index.ts, not exported
    await room.withStorage(async (storage) => {
      // Sorts before 'bbbb01': the frame this pass can no longer see once resumed
      // from that cursor. Already expired, so it should be swept the next chance.
      await storage.put(`relay:${room.recipientFp}:aaaa01`, { d: 'AA==', t: expiredAt });
      // Sorts after the cursor, also already expired: the last chunk deletes it and
      // sees nothing else, so its own per-chunk tally of "anything unexpired left"
      // is 0 — the exact state the old code mistook for "the whole mailbox is clear".
      await storage.put(`relay:${room.recipientFp}:bbbb02`, { d: 'AA==', t: expiredAt });
      await storage.put(SWEEP_CURSOR_KEY, `relay:${room.recipientFp}:bbbb01`);
    });

    await room.runOneAlarmChunk(); // the pass's last chunk: deletes bbbb02, reaches the end

    // aaaa01 is still there (unreachable from the resumed cursor) and now needs
    // another sweep to ever expire. Whether that happens again is decided by
    // whether an alarm is still scheduled, not by this chunk's own tally.
    expect(await room.withStorage((storage) => storage.get(`relay:${room.recipientFp}:aaaa01`)))
      .toBeDefined();
    expect(await room.withStorage((storage) => storage.getAlarm())).not.toBeNull();
  });

  it('restamps a legacy entry on sweep instead of deleting it, and keeps it counted', async () => {
    const room = new TestRoom();
    await room.withStorage(async (storage) => {
      await storage.put(`relay:${room.recipientFp}:legacy`, btoa('\x01'));
      await storage.setAlarm(Date.now() + 999_000_000); // see the far-future note above
    });

    await room.runSweep();

    expect((await room.pull()).ids).toEqual(['legacy']); // stamped with a fresh TTL, not dropped
  });
});

describe('a frame and its pending count are written together, not as two separate writes', () => {
  // A crash between two separately awaited storage writes can land the first and lose
  // the second, leaving the count permanently wrong (stuck 429, or a mailbox that can
  // grow past the cap). Cloudflare's storage API documents each individual method call
  // as already atomic "even when accessing multiple key-value pairs," and
  // storage.transaction() as committing or aborting a whole closure as one unit — so
  // the fix is to put the frame and its count in the same call (upload), or inside one
  // transaction() (ack, alarm), rather than as two writes with an await between them.
  // A real mid-write crash can't be injected into this test engine, so these check the
  // structural fact instead: that the actual API calls documented as atomic are the
  // ones being used, not two independent ones a crash could split.
  it('upload writes the frame and the new count in a single put() call', async () => {
    const room = new TestRoom();
    const putCalls: unknown[][] = [];
    await room.withStorage(async (storage) => {
      const realPut = storage.put.bind(storage);
      vi.spyOn(storage, 'put').mockImplementation((...args: unknown[]) => {
        putCalls.push(args);
        return (realPut as (...a: unknown[]) => unknown)(...args);
      });
    });

    await room.upload(bytes(1));

    const frameKeyPrefix = `relay:${room.recipientFp}:`;
    const countKey = `relay_count:${room.recipientFp}`;
    const combinedCalls = putCalls.filter((args) => {
      const entries = args[0] as Record<string, unknown>;
      return typeof entries === 'object' && entries !== null
        && Object.keys(entries).some((key) => key.startsWith(frameKeyPrefix))
        && Object.keys(entries).some((key) => key === countKey);
    });
    expect(combinedCalls).toHaveLength(1);
  });

  it('ack deletes and adjusts the count inside one transaction()', async () => {
    const room = new TestRoom();
    await room.upload(bytes(1));
    const { ids } = await room.pull();

    let transactionCalls = 0;
    let deleteCalledInsideTransaction = false;
    await room.withStorage(async (storage) => {
      const realTransaction = storage.transaction.bind(storage);
      vi.spyOn(storage, 'transaction').mockImplementation((closure: (txn: unknown) => unknown) => {
        transactionCalls++;
        const realDelete = storage.delete.bind(storage);
        const deleteSpy = vi.spyOn(storage, 'delete').mockImplementation((...args: unknown[]) => {
          deleteCalledInsideTransaction = true;
          return (realDelete as (...a: unknown[]) => unknown)(...args);
        });
        return realTransaction(closure as never).finally(() => deleteSpy.mockRestore());
      });
    });

    await room.ack(ids);

    expect(transactionCalls).toBe(1);
    expect(deleteCalledInsideTransaction).toBe(true);
  });

  it('the alarm sweep deletes and adjusts the count inside one transaction()', async () => {
    const room = new TestRoom();
    const expiredAt = Date.now() - RELAY_TTL_MS - 1000;
    await room.withStorage((storage) =>
      storage.put(`relay:${room.recipientFp}:aaaa01`, { d: 'AA==', t: expiredAt }));

    let transactionCalls = 0;
    await room.withStorage(async (storage) => {
      const realTransaction = storage.transaction.bind(storage);
      vi.spyOn(storage, 'transaction').mockImplementation((closure: (txn: unknown) => unknown) => {
        transactionCalls++;
        return realTransaction(closure as never);
      });
    });

    await room.runOneAlarmChunk();

    expect(transactionCalls).toBe(1);
  });
});

describe('a single /ack can name more frames than storage.delete() accepts at once', () => {
  // storage.delete() "supports up to 128 keys at a time" (Cloudflare docs, read
  // 2026-12-25). A mailbox holds up to PENDING_CAP (200) frames, and with small
  // frames (e.g. receipts) all 200 fit on one /pull page — so a real client can name
  // all 200 in one /ack request. The local test runtime does not itself enforce the
  // 128-key limit (confirmed separately against storage.delete() directly), so the
  // functional test below cannot go red on that enforcement by itself; the second
  // test checks the actual batching structurally instead.
  it('acknowledges all 200 frames of a full mailbox in one request', async () => {
    const room = new TestRoom();
    await room.withStorage(async (storage) => {
      for (let i = 0; i < PENDING_CAP; i++) {
        const id = i.toString(16).padStart(4, '0');
        await storage.put(`relay:${room.recipientFp}:${id}`, { d: 'AA==', t: Date.now() });
      }
    });

    const { ids, next } = await room.pull();
    expect(next).toBeUndefined(); // small enough that it all came back on one page
    expect(ids).toHaveLength(PENDING_CAP);

    const ackResponse = await room.ack(ids);
    expect(ackResponse.status).toBe(200);
    expect((await room.pull()).ids).toEqual([]); // every one of the 200 is gone
    expect((await room.upload(bytes(1))).status).toBe(200); // capacity freed, count is 0
  });

  it('deletes in batches of at most 128 keys, all counted, inside one transaction', async () => {
    const room = new TestRoom();
    await room.withStorage(async (storage) => {
      for (let i = 0; i < PENDING_CAP; i++) {
        const id = i.toString(16).padStart(4, '0');
        await storage.put(`relay:${room.recipientFp}:${id}`, { d: 'AA==', t: Date.now() });
      }
    });
    const { ids } = await room.pull();

    const deleteCallSizes: number[] = [];
    let transactionCalls = 0;
    await room.withStorage(async (storage) => {
      const realTransaction = storage.transaction.bind(storage);
      vi.spyOn(storage, 'transaction').mockImplementation((closure: (txn: unknown) => unknown) => {
        transactionCalls++;
        const realDelete = storage.delete.bind(storage);
        const deleteSpy = vi.spyOn(storage, 'delete').mockImplementation((keys: unknown) => {
          if (Array.isArray(keys)) deleteCallSizes.push(keys.length); // not the counter's own key
          return (realDelete as (k: unknown) => unknown)(keys);
        });
        return realTransaction(closure as never).finally(() => deleteSpy.mockRestore());
      });
    });

    await room.ack(ids);

    expect(transactionCalls).toBe(1); // one crash-safe unit, however many batches inside
    expect(deleteCallSizes.length).toBeGreaterThan(1); // 200 keys needs more than one call
    for (const size of deleteCallSizes) expect(size).toBeLessThanOrEqual(128);
    expect(deleteCallSizes.reduce((a, b) => a + b, 0)).toBe(PENDING_CAP);
  });

  it('a repeated id in the request is only ever deleted, and counted, once', async () => {
    const room = new TestRoom();
    // Fillers go in before the first real upload, same reason as the pre-existing cap
    // test above: the count is cached on first touch, so seeding storage behind its
    // back afterwards would leave that cache stale.
    const fillers = PENDING_CAP - 1;
    await room.withStorage(async (storage) => {
      for (let i = 0; i < fillers; i++) {
        await storage.put(`relay:${room.recipientFp}:filler${i.toString(16).padStart(4, '0')}`, {
          d: 'AA==', t: Date.now(),
        });
      }
    });
    // First touch: reconciles to the 199 fillers above, then this fills the last slot.
    expect((await room.upload(bytes(1))).status).toBe(200);
    const { ids } = await room.pull();
    const realId = ids.find((id) => !id.startsWith('filler'))!;

    await room.ack([realId, realId, realId]); // the same id three times in one request

    // Count correctness: exactly one slot freed, not three — the next upload takes the
    // mailbox right back to the cap, and the one after that is refused.
    expect((await room.upload(bytes(2))).status).toBe(200);
    expect((await room.upload(bytes(3))).status).toBe(429);
  });

  it('never passes a repeated id to delete() more than once', async () => {
    // The functional test above cannot tell a dedup bug from a correct implementation
    // on this engine: storage.delete() was found (separately) to already collapse
    // repeated keys within one call to a single deletion, so a once-per-id count would
    // come out right either way. This checks the actual input to delete() instead.
    const room = new TestRoom();
    await room.upload(bytes(1));
    const { ids } = await room.pull();
    const [id] = ids;

    const deleteCallKeys: string[][] = [];
    await room.withStorage(async (storage) => {
      const realDelete = storage.delete.bind(storage);
      vi.spyOn(storage, 'delete').mockImplementation((keys: unknown) => {
        deleteCallKeys.push(keys as string[]);
        return (realDelete as (k: unknown) => unknown)(keys);
      });
    });

    await room.ack([id, id, id]);

    const allKeysPassed = deleteCallKeys.flat();
    expect(allKeysPassed).toEqual([...new Set(allKeysPassed)]); // no duplicates anywhere
  });

  it('leaves ids past a generous per-request cap pending, instead of erroring', async () => {
    const room = new TestRoom();
    const MAX_ACK_IDS_PER_REQUEST = 1000; // mirrors src/index.ts
    await room.withStorage(async (storage) => {
      await storage.put(`relay:${room.recipientFp}:aaaa`, { d: 'AA==', t: Date.now() }); // within the cap
      await storage.put(`relay:${room.recipientFp}:bbbb`, { d: 'AA==', t: Date.now() }); // past it
    });

    const fillerIds = Array.from({ length: MAX_ACK_IDS_PER_REQUEST - 1 }, (_, i) =>
      i.toString(16).padStart(8, '0')); // valid shape, no matching frame
    const submitted = ['aaaa', ...fillerIds, 'bbbb']; // 'bbbb' lands just past the cap

    const ackResponse = await room.ack(submitted);
    expect(ackResponse.status).toBe(200); // never rejected for being long

    const { ids } = await room.pull();
    expect(ids).toEqual(['bbbb']); // left pending: delivered again, not an error
  });
});
