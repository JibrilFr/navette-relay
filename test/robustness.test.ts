/** What must hold when devices come and go at the wrong moment, or when somebody attacks the relay. */

import { reset, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Value } from "../src/cbor";
import { network as origin } from "../src/connection";
import { Close, frame, Limits } from "../src/frames";
import {
  authenticate,
  type Body,
  devices,
  Key,
  type Link,
  Link as Links,
  map,
  newNetwork,
  parts,
  random,
  setUp,
  signedOrder,
} from "./client";

const HELLO = new TextEncoder().encode("hello");
const stub = () => env.RELAY.get(env.RELAY.idFromName("relay"));
const sql = (query: string, ...values: SqlStorageValue[]) =>
  runInDurableObject(stub(), (_, { storage }) => storage.sql.exec(query, ...values).toArray());

async function send(link: Link, to: Key[]): Promise<Uint8Array> {
  const packetId = random(16);
  const [part] = parts(
    to.map((key) => key.id),
    packetId,
    HELLO,
  );
  link.send(20, part as Value);
  expect((await link.next(24)).get(2)).toBe(1);
  return packetId;
}

async function three() {
  const { network, keys, links } = await devices(3);
  const [laptop, phone, desktop] = keys as [Key, Key, Key];
  const [a, b, c] = links as [Link, Link, Link];
  return { network, laptop, phone, desktop, a, b, c };
}

afterEach(async () => {
  vi.restoreAllMocks();
  await reset();
});

describe("packets", () => {
  it("are sent even after another one was withdrawn", async () => {
    const { a, b, phone } = await three();
    const first = await send(a, [phone]);
    expect((await b.next(21)).get(2)).toEqual(first);
    a.send(27, map(first));
    const second = await send(a, [phone]);
    expect((await b.next(21)).get(2)).toEqual(second);
  });

  it("take the place of those that are withdrawn or expire", async () => {
    const { a, b, phone } = await three();
    const ids: Uint8Array[] = [];
    for (let i = 0; i < Limits.window + 2; i++) ids.push(await send(a, [phone]));
    for (let i = 0; i < Limits.window; i++) await b.next(21);
    a.send(27, map(ids[0] as Value));
    expect((await b.next(21)).get(2)).toEqual(ids[Limits.window]);
    await sql("UPDATE packet SET expires_at = 1 WHERE packet_id = ?", (ids[1] as Uint8Array).slice().buffer);
    expect(await runDurableObjectAlarm(stub())).toBe(true);
    expect((await b.next(21)).get(2)).toEqual(ids[Limits.window + 1]);
  });

  it("reach the others when one device has been away for too long", async () => {
    const { a, b, phone, desktop } = await three();
    await sql(
      `WITH RECURSIVE n(i) AS (SELECT 1000 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
       INSERT INTO delivery SELECT ?, i FROM n`,
      ...[999 + Limits.packetsPerDevice, desktop.id.slice().buffer],
    );
    const stranger = await Key.generate();
    a.send(20, parts([phone.id, desktop.id, stranger.id], random(16), HELLO)[0] as Value);
    const answer = await a.next(24);
    expect(answer.get(3)).toEqual([desktop.id, stranger.id]);
    await b.next(21);
    a.send(20, parts([desktop.id], random(16), HELLO)[0] as Value);
    expect((await a.next(25)).get(2)).toBe(1);
  });

  it("do not take room for long when they are not finished", async () => {
    const { a, phone } = await three();
    const [first] = parts([phone.id], random(16), new Uint8Array(Limits.partSize + 1), Limits.lifetime);
    a.send(20, first as Value);
    await a.next(24);
    const [row] = await sql("SELECT expires_at, size FROM packet");
    expect(Number(row?.expires_at)).toBeLessThanOrEqual(Date.now() + Limits.incompleteLifetime);
    expect(row?.size).toBe(Limits.partSize);
    const later = Date.now() + 2 * Limits.incompleteLifetime;
    vi.spyOn(Date, "now").mockImplementation(() => later);
    expect(await runDurableObjectAlarm(stub())).toBe(true);
    expect(await sql("SELECT * FROM packet")).toEqual([]);
    a.send(20, parts([phone.id], random(16), new Uint8Array(Limits.partSize + 1))[1] as Value);
    expect((await a.next(25)).get(2)).toBe(2);
  });
});

describe("connections", () => {
  /** Makes the relay slow to check signatures. */
  const slowChecks = () => {
    const verify = crypto.subtle.verify.bind(crypto.subtle);
    vi.spyOn(crypto.subtle, "verify").mockImplementation(async (...values: Parameters<typeof verify>) => {
      await new Promise((resolve) => setTimeout(resolve, 100));
      return verify(...values);
    });
  };

  it("treat the frames of a device in order", async () => {
    const { network, a, laptop } = await three();
    const tablet = await Key.generate();
    slowChecks();
    a.send(10, await signedOrder(network, laptop, tablet));
    a.send(20, parts([tablet.id], random(16), HELLO)[0] as Value);
    await a.next(11);
    expect((await a.next(24)).get(2)).toBe(1);
  });

  it("are closed for a revoked device, even if the one that revokes it leaves", async () => {
    const { network, a, b, laptop, phone } = await three();
    const order = await signedOrder(network, laptop, phone, { kind: 1 });
    slowChecks();
    a.send(10, order);
    a.close();
    expect(await b.isClosed()).toBe(Close.revoked);
    expect(await sql("SELECT * FROM device")).toHaveLength(2);
  });

  it("keep the good one when another one fails during its check", async () => {
    const { network, a, b, phone } = await three();
    slowChecks();
    const link = await authenticate(network, phone);
    link.send(33, map());
    expect(await link.isClosed()).toBe(Close.invalidFrame);
    await new Promise((resolve) => setTimeout(resolve, 200));
    await send(a, [phone]);
    await b.next(21);
  });

  it("say when the relay itself fails", async () => {
    const { a, phone } = await three();
    await sql("DROP TABLE part");
    a.send(20, parts([phone.id], random(16), HELLO)[0] as Value);
    expect(await a.isClosed()).toBe(Close.failed);
  });

  it("of strangers never lock the devices out", async () => {
    const { network, phone } = await three();
    const strangers = [];
    for (let i = 0; i < Limits.unauthenticated.connect + 8; i++) {
      strangers.push(await Links.open("connect", `198.51.100.${i % 8}`));
      await Links.open("pair", `198.51.100.${i % 8}`);
    }
    await (await authenticate(network, phone)).next(3);
    expect(await strangers[0]?.isClosed()).toBe(Close.tooMany);
    // One address only takes the place of its own connections.
    const [mine, theirs] = [await Links.open("pair", "192.0.2.7"), await Links.open("pair", "192.0.2.8")];
    for (let i = 0; i < Limits.unauthenticatedPerOrigin.pair; i++) await Links.open("pair", "192.0.2.8");
    expect(await theirs.isClosed()).toBe(Close.tooMany);
    expect(mine.closed).toBeUndefined();
  });

  it("are counted together for one home", () => {
    expect(origin("192.0.2.1")).toBe("192.0.2.1");
    expect(origin("2001:db8::a:1:2:3")).toBe("2001:db8:0:0");
    expect(origin("2001:db8:0:0:9:1:2:3")).toBe("2001:db8:0:0");
    expect(origin("2001:0db8:1:2::")).toBe(origin("2001:DB8:1:2:3:4:5:6"));
    expect(origin("::1")).toBe("0:0:0:0");
  });

  it("refuse messages that would fill the memory", async () => {
    await three();
    const link = await Links.open("recover");
    await link.next(1);
    const count = 1_000_000;
    const values = new Uint8Array(count + 7).fill(0x80);
    values.set([0x82, 0x18, 0x6f, 0x9a, count >>> 24, (count >> 16) & 255, (count >> 8) & 255, count & 255]);
    link.sendRaw(values);
    expect(await link.isClosed()).toBe(Close.invalidFrame);
  });

  it("for pairing cannot be used without end", async () => {
    await three();
    const [empty, busy] = [await Links.open("pair"), await Links.open("pair")];
    const rendezvous = random(16);
    empty.send(40, map(rendezvous, new Uint8Array()));
    for (let i = 0; i <= Limits.pairingMessages; i++) busy.send(40, map(rendezvous, HELLO));
    expect(await busy.isClosed()).toBe(Close.tooMany);
    const again = await Links.open("pair");
    again.send(40, map(random(16), new Uint8Array()));
    again.sendRaw(frame(40, map(random(16), new Uint8Array())));
    expect(await again.isClosed()).toBe(Close.invalidFrame);
  });
});

describe("the stored book", () => {
  it("has a limited size", async () => {
    const { a } = await three();
    const entries = Array.from({ length: 60 }, () => [random(32), new Uint8Array(Limits.entrySize)]);
    let stored = 0;
    for (let at = 0; at < entries.length; at += 12) {
      a.send(30, map(entries.slice(at, at + 12)));
      stored += (await a.next(34)).get(1) as number;
    }
    expect(stored).toBe(Math.floor(Limits.bookBytesPerDevice / Limits.entrySize));
  });
});

describe("recovery", () => {
  it("only needs the words and the address, and leaves time to choose", async () => {
    const { network } = await three();
    const link = await Links.open("recover");
    const challenge: Body = await link.next(1);
    expect([challenge.get(2), challenge.get(3)]).toEqual([2, 0]);
    const [nonce, networkId] = [challenge.get(1) as Value, challenge.get(4) as Value];
    link.send(111, map(await network.recovery.sign("relay-recover-read", [network.relay, nonce, networkId])));
    await link.next(112);
    const later = Date.now() + Limits.recoveryChoiceTime / 2;
    vi.spyOn(Date, "now").mockImplementation(() => later);
    link.send(111, map(await network.recovery.sign("relay-recover-read", [network.relay, nonce, networkId])));
    await link.next(112);
  });

  it("does not tell anything before the relay is set up", async () => {
    await expect(Links.open("recover")).rejects.toThrow("409");
    await (await setUp(await newNetwork(), await Key.generate())).next(3);
    await Links.open("recover");
  });
});
