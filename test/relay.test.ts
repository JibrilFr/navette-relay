import { evictDurableObject, reset, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Value } from "../src/cbor";
import { encode } from "../src/cbor";
import { hash, label } from "../src/crypto";
import { Close, Limits } from "../src/frames";
import {
  allow,
  authenticate,
  CODE,
  connect,
  devices,
  Key,
  type Link,
  Link as Links,
  map,
  type Network,
  newNetwork,
  parts,
  random,
  revoke,
  setUp,
  signedOrder,
} from "./client";

const HELLO = new TextEncoder().encode("hello");
const stub = () => env.RELAY.get(env.RELAY.idFromName("relay"));
const count = (table: string) =>
  runInDurableObject(stub(), (_, { storage }) =>
    Number(storage.sql.exec(`SELECT COUNT(*) AS n FROM ${table}`).one().n),
  );

type Devices = Awaited<ReturnType<typeof devices>>;
async function two(): Promise<Devices & { a: Link; b: Link; laptop: Key; phone: Key }> {
  const all = await devices(2);
  return {
    ...all,
    a: all.links[0] as Link,
    b: all.links[1] as Link,
    laptop: all.keys[0] as Key,
    phone: all.keys[1] as Key,
  };
}

/** Sends a small packet and waits until it is stored. */
async function send(link: Link, to: Key[], bytes = HELLO, lifetime?: number): Promise<Uint8Array> {
  const packetId = random(16);
  for (const part of parts(
    to.map((key) => key.id),
    packetId,
    bytes,
    lifetime,
  )) {
    link.send(20, part);
    await link.next(24);
  }
  return packetId;
}

afterEach(async () => {
  vi.restoreAllMocks();
  await reset();
});

describe("setup", () => {
  it("is accepted once", async () => {
    const [network, device] = [await newNetwork(), await Key.generate()];
    await (await setUp(network, device)).next(3);
    // The same again, because the answer was lost.
    await (await setUp(network, device)).next(3);
    expect(await (await setUp(await newNetwork(), device)).isClosed()).toBe(Close.refused);
    expect(await (await setUp(network, await Key.generate())).isClosed()).toBe(Close.refused);
    await connect(network, device);
  });

  it("needs the right code", async () => {
    const link = await setUp(await newNetwork(), await Key.generate(), `${CODE}!`);
    expect(await link.isClosed()).toBe(Close.refused);
    await expect(Links.open("connect")).rejects.toThrow("409");
  });

  it("starts over when the code changes", async () => {
    const { network, a, laptop, phone } = await two();
    await send(a, [phone]);
    await runInDurableObject(stub(), (_, { storage }) => storage.sql.exec("UPDATE claim SET setup_code = x'00'"));
    const [next, device] = [await newNetwork(), await Key.generate()];
    await (await setUp(next, device)).next(3);
    expect(await a.isClosed()).toBe(Close.revoked);
    expect(await (await authenticate(network, laptop)).isClosed()).toBe(Close.refused);
    expect(await count("packet")).toBe(0);
    await connect(next, device);
  });
});

describe("authentication", () => {
  it("only accepts allowed devices, with their own key", async () => {
    const { network, laptop } = await two();
    const stranger = await Key.generate();
    expect(await (await authenticate(network, stranger)).isClosed()).toBe(Close.refused);
    expect(await (await authenticate(network, stranger, laptop.id)).isClosed()).toBe(Close.refused);
    const elsewhere = { ...network, relay: random(32) };
    expect(await (await authenticate(elsewhere, laptop)).isClosed()).toBe(Close.refused);
  });

  it("keeps one connection per device", async () => {
    const { network, a, b, laptop, phone } = await two();
    const again = await connect(network, laptop);
    expect(await a.isClosed()).toBe(Close.replaced);
    await send(b, [laptop]);
    await again.next(21);
    await send(again, [phone]);
    await b.next(21);
  });

  it("tells the devices which other ones are connected", async () => {
    const { network, a, b, laptop, phone } = await two();
    await a.sees(phone.id);
    await b.sees(laptop.id);
    const again = await connect(network, laptop);
    await again.sees(phone.id);
    await b.sees(laptop.id);
    b.close();
    await again.sees();
    await connect(network, phone);
    await again.sees(phone.id);
    await revoke(network, again, laptop, phone);
    await again.sees();
  });

  it("closes the connection on anything unexpected", async () => {
    const { network, laptop, phone } = await two();
    const frames: (Uint8Array | string)[] = [
      "text",
      new Uint8Array(),
      encode([99, map()]),
      encode([22, map(1)]),
      encode([31, new Map([[1, 1]])]),
      encode([20, new Map([...(parts([phone.id, phone.id], random(16), HELLO)[0] ?? [])])]),
      new Uint8Array(Limits.frameSize + 1),
      Uint8Array.of(0x82, 0x18, 31, 0xa0, 0x00),
      Uint8Array.of(0x82, 0x19, 0, 31, 0xa0),
    ];
    for (const message of frames) {
      const link = await connect(network, laptop);
      link.sendRaw(message);
      expect(await link.isClosed()).toBe(Close.invalidFrame);
    }
    const early = await Links.open("connect");
    await early.next(1);
    early.send(31, map());
    expect(await early.isClosed()).toBe(Close.invalidFrame);
  });

  it("slows down a device that sends too much", async () => {
    const { a } = await two();
    vi.spyOn(Date, "now").mockReturnValue(Date.now());
    for (let i = 0; i <= Limits.framesPerMinute; i++) a.send(33, map());
    expect(await a.isClosed()).toBe(Close.tooMany);
  });

  it("does not wait for ever", async () => {
    const { network } = await two();
    const slow = await Links.open("connect");
    await slow.next(1);
    const later = Date.now() + Limits.authenticationTime + 1;
    vi.spyOn(Date, "now").mockReturnValue(later);
    await Links.open("connect");
    expect(await slow.isClosed()).toBe(Close.tooSlow);
    expect(network.sequence).toBe(1);
  });

  it("limits the connections of an address", async () => {
    await two();
    const attempts = Array.from({ length: 80 }, () =>
      Links.open("connect", "2001:db8:1:2::3").then(
        () => true,
        () => false,
      ),
    );
    const accepted = (await Promise.all(attempts)).filter(Boolean).length;
    expect(accepted).toBeLessThanOrEqual(60);
  });
});

describe("orders", () => {
  it("need the next number, and tell the current one", async () => {
    const { network, a, laptop } = await two();
    const other = await Key.generate();
    for (const sequence of [0, network.sequence, network.sequence + 2]) {
      a.send(10, await signedOrder(network, laptop, other, { sequence }));
      expect((await a.next(12)).get(1)).toBe(network.sequence);
    }
    await allow(network, a, laptop, other);
    await connect(network, other);
  });

  it("do not count when they change nothing", async () => {
    const { network, a, laptop, phone } = await two();
    const { sequence } = network;
    a.send(10, await signedOrder(network, laptop, phone));
    expect((await a.next(11)).get(1)).toBe(sequence);
    a.send(10, await signedOrder(network, laptop, await Key.generate(), { kind: 1 }));
    expect((await a.next(11)).get(1)).toBe(sequence);
  });

  it("need the signature of an allowed device", async () => {
    const { network, b, laptop } = await two();
    const [order] = (await signedOrder(network, laptop, await Key.generate())) as Value[];
    b.send(10, [order as Value, random(64)]);
    expect(await b.isClosed()).toBe(Close.refused);
    const { network: other, a, laptop: author } = await fresh();
    a.send(10, await signedOrder({ ...other, id: random(16) }, author, await Key.generate()));
    expect(await a.isClosed()).toBe(Close.refused);
  });

  it("revoke a device at once", async () => {
    const { network, a, b, laptop, phone } = await two();
    b.close();
    await send(a, [phone]);
    const back = await authenticate(network, phone);
    await back.next(3);
    await back.next(21);
    await back.next(23);
    await revoke(network, a, laptop, phone);
    expect(await back.isClosed()).toBe(Close.revoked);
    expect(await (await authenticate(network, phone)).isClosed()).toBe(Close.refused);
    expect([await count("packet"), await count("part"), await count("delivery")]).toEqual([0, 0, 0]);
  });

  it("can come from the recovery key", async () => {
    const { network, a, phone } = await two();
    a.send(10, await signedOrder(network, network.recovery, phone, { kind: 1, isRecovery: true }));
    expect((await a.next(11)).get(1)).toBe(2);
  });
});

/** Another network after a reset within the same test. */
async function fresh() {
  await reset();
  return two();
}

describe("packets", () => {
  it("go to connected devices, and are deleted once delivered", async () => {
    const { a, b, laptop, phone } = await two();
    const packetId = await send(a, [phone]);
    const received = await b.next(21);
    expect([1, 2, 3, 4, 5].map((field) => received.get(field))).toEqual([laptop.id, packetId, 0, 1, HELLO]);
    expect(received.get(6)).toBeGreaterThanOrEqual(5_000);
    expect(await count("packet")).toBe(1);
    b.send(22, map(laptop.id, packetId));
    await b.settle();
    expect([await count("packet"), await count("part"), await count("delivery")]).toEqual([0, 0, 0]);
  });

  it("wait for the devices that are away", async () => {
    const { network, a, b, phone } = await two();
    b.close();
    const first = await send(a, [phone]);
    const second = await send(a, [phone]);
    const back = await authenticate(network, phone);
    await back.next(3);
    expect((await back.next(21)).get(2)).toEqual(first);
    expect((await back.next(21)).get(2)).toEqual(second);
    await back.next(23);
    // Not confirmed: they come again at the next connection.
    const again = await authenticate(network, phone);
    await again.next(3);
    expect((await again.next(21)).get(2)).toEqual(first);
  });

  it("are kept until every recipient has them", async () => {
    const { links, keys } = await devices(3);
    const [a, b, c] = links as [Link, Link, Link];
    const [laptop, phone, desktop] = keys as [Key, Key, Key];
    const packetId = await send(a, [phone, desktop, await Key.generate()]);
    b.send(22, map(laptop.id, packetId));
    b.send(22, map(laptop.id, packetId)); // twice
    await b.next(21);
    await b.settle();
    expect(await count("packet")).toBe(1);
    await c.next(21);
    c.send(22, map(laptop.id, packetId));
    await c.settle();
    expect(await count("packet")).toBe(0);
  });

  it("are sent a few at a time", async () => {
    const { network, a, b, laptop, phone } = await two();
    b.close();
    for (let i = 0; i < Limits.window + 2; i++) await send(a, [phone]);
    const back = await authenticate(network, phone);
    await back.next(3);
    const ids: Value[] = [];
    for (let i = 0; i < Limits.window; i++) ids.push((await back.next(21)).get(2) as Value);
    await back.settle();
    back.send(22, map(laptop.id, ids[0] as Value));
    await back.next(21);
    // One that is withdrawn makes room for the next one too.
    a.send(27, map(ids[1] as Value));
    await a.settle();
    back.send(22, map(laptop.id, ids[2] as Value));
    await back.next(21);
    await back.next(23);
  });

  it("travel in parts, that the receiver asks for", async () => {
    const { a, b, laptop, phone } = await two();
    const bytes = new Uint8Array(2 * Limits.partSize + 10).map((_, at) => at % 251);
    const packetId = random(16);
    const frames = parts([phone.id], packetId, bytes);
    a.send(20, frames[0] as Value);
    expect((await a.next(24)).get(2)).toBe(1);
    a.send(20, frames[2] as Value); // one is missing
    expect((await a.next(24)).get(2)).toBe(1);
    a.send(20, frames[1] as Value);
    expect((await a.next(24)).get(2)).toBe(2);
    await b.settle();
    a.send(20, frames[0] as Value); // the sender starts again after a cut
    expect((await a.next(24)).get(2)).toBe(2);
    a.send(20, frames[2] as Value);
    await a.next(24);
    const received = [await b.next(21)];
    for (const index of [1, 2]) {
      b.send(26, map(laptop.id, packetId, index));
      received.push(await b.next(21));
    }
    const content = received.flatMap((part) => [...(part.get(5) as Uint8Array)]);
    expect(content.length === bytes.length && content.every((byte, at) => byte === bytes[at])).toBe(true);
    b.send(26, map(laptop.id, packetId, 3)); // there is no such part
    b.send(22, map(laptop.id, packetId));
    await b.settle();
    expect(await count("part")).toBe(0);
  });

  it("are refused when nobody can receive them, or when too many wait", async () => {
    const { a, phone } = await two();
    const [toNobody] = parts([random(16)], random(16), HELLO);
    a.send(20, toNobody as Value);
    expect((await a.next(25)).get(2)).toBe(0);
    await send(a, [phone]);
    await runInDurableObject(stub(), (_, { storage }) =>
      storage.sql.exec("UPDATE packet SET size = ?", Limits.waitingBytes),
    );
    a.send(20, parts([phone.id], random(16), HELLO)[0] as Value);
    expect((await a.next(25)).get(2)).toBe(1);
  });

  it("expire", async () => {
    const { network, a, b, phone } = await two();
    b.close();
    await send(a, [phone], HELLO, 1_000);
    const kept = await send(a, [phone], HELLO, 5_000_000);
    const later = Date.now() + 2_000;
    vi.spyOn(Date, "now").mockImplementation(() => later);
    expect(await runDurableObjectAlarm(stub())).toBe(true);
    expect(await count("packet")).toBe(1);
    const back = await authenticate(network, phone);
    await back.next(3);
    expect((await back.next(21)).get(2)).toEqual(kept);
    await back.next(23);
  });

  it("cannot be confirmed or withdrawn by others", async () => {
    const { links, keys } = await devices(3);
    const [a, b, c] = links as [Link, Link, Link];
    const packetId = await send(a, [keys[1] as Key]);
    c.send(22, map((keys[0] as Key).id, packetId));
    c.send(27, map(packetId));
    await c.settle();
    expect(await count("packet")).toBe(1);
    await b.next(21);
  });

  it("survive when the relay leaves the memory", async () => {
    const { a, b, laptop, phone } = await two();
    await evictDurableObject(stub());
    const packetId = await send(a, [phone]);
    expect((await b.next(21)).get(2)).toEqual(packetId);
    await evictDurableObject(stub());
    b.send(22, map(laptop.id, packetId));
    await b.settle();
    expect(await count("packet")).toBe(0);
  });
});

describe("the stored book", () => {
  it("keeps one version of an entry per device", async () => {
    const { a, b } = await two();
    const id = random(32);
    for (const [link, text] of [
      [a, 1],
      [b, 2],
      [a, 3],
    ] as const) {
      link.send(30, map([[id, Uint8Array.of(text)]]));
      expect((await link.next(34)).get(1)).toBe(1);
    }
    b.send(31, map());
    const stored = await b.next(35);
    expect(stored.get(1)).toEqual([
      [id, Uint8Array.of(3)],
      [id, Uint8Array.of(2)],
    ]);
    expect(stored.get(2)).toBe(1);
  });

  it("is sent in several frames when it is large", async () => {
    const { a } = await two();
    const entries = Array.from({ length: 30 }, () => [random(32), new Uint8Array(Limits.entrySize)]);
    for (const half of [entries.slice(0, 12), entries.slice(12, 24), entries.slice(24)]) {
      a.send(30, map(half));
      await a.next(34);
    }
    a.send(31, map());
    let received = 0;
    for (let isLast = false; !isLast; ) {
      const body = await a.next(35);
      received += (body.get(1) as Value[]).length;
      isLast = body.get(2) === 1;
    }
    expect(received).toBe(30);
  });

  it("keeps the last announcements of each device, until it is revoked", async () => {
    const { network, a, b, laptop, phone } = await two();
    a.send(32, map([HELLO]));
    b.send(32, map([HELLO, HELLO]));
    b.send(32, map([Uint8Array.of(1)]));
    await b.settle();
    a.send(33, map());
    const all = (await a.next(36)).get(1) as [Uint8Array, Uint8Array][];
    expect(new Set(all.map(([device]) => device.join()))).toEqual(new Set([laptop.id.join(), phone.id.join()]));
    expect(all).toContainEqual([phone.id, encode([Uint8Array.of(1)])]);
    await revoke(network, a, laptop, phone);
    a.send(33, map());
    expect((await a.next(36)).get(1)).toHaveLength(1);
  });
});

describe("recovery", () => {
  async function recover(
    network: Network,
    {
      signer = network.recovery,
      next = network.recovery,
      generation = 0,
      devices = [] as Key[],
      entries = [] as Value[],
    },
  ) {
    const link = await Links.open("recover");
    const nonce = (await link.next(1)).get(1) as Uint8Array;
    const list = devices.map((device) => [device.id, device.publicKey]);
    const book = await hash(label("relay-book"), encode(entries));
    const signed = [network.relay, nonce, network.id, generation, next.publicKey, list, book];
    link.send(110, map(generation, next.publicKey, list, entries, await signer.sign("relay-recover", signed)));
    return link;
  }

  it("gives the book to whoever has the words", async () => {
    const { network, a } = await two();
    const entry = [random(32), HELLO];
    a.send(30, map([entry]));
    await a.next(34);
    for (const [key, isAccepted] of [
      [network.recovery, true],
      [await Key.generate(), false],
    ] as const) {
      const link = await Links.open("recover");
      const nonce = (await link.next(1)).get(1) as Uint8Array;
      link.send(111, map(await key.sign("relay-recover-read", [network.relay, nonce, network.id])));
      if (isAccepted) expect((await link.next(112)).get(1)).toEqual([entry]);
      else expect(await link.isClosed()).toBe(Close.refused);
    }
  });

  it("takes the relay back, whatever the thief did", async () => {
    const { network, a, b, laptop, phone } = await two();
    await revoke(network, b, phone, laptop);
    expect(await a.isClosed()).toBe(Close.revoked);
    await send(b, [phone]);
    const next = await Key.generate();
    const entry = [random(32), HELLO];
    const link = await recover(network, { next, generation: 1, devices: [laptop], entries: [entry] });
    expect((await link.next(3)).get(1)).toBe(3);
    expect(await b.isClosed()).toBe(Close.revoked);
    expect(await (await authenticate(network, phone)).isClosed()).toBe(Close.refused);
    expect(await count("packet")).toBe(0);
    const back = await authenticate(network, laptop);
    expect([...(await back.next(3))]).toEqual([
      [1, 3],
      [2, 1],
    ]);
    await back.next(23);
    back.send(31, map());
    expect((await back.next(35)).get(1)).toEqual([entry]);
    // The old words have no power anymore.
    expect(await (await recover(network, { generation: 1, devices: [phone] })).isClosed()).toBe(Close.refused);
    expect(await (await recover(network, { generation: 2, devices: [phone] })).isClosed()).toBe(Close.refused);
  });

  it("does not skip a generation, nor change the key within one", async () => {
    const { network, laptop } = await two();
    const next = await Key.generate();
    for (const generation of [0, 2]) {
      const link = await recover(network, { next, generation, devices: [laptop] });
      expect(await link.isClosed()).toBe(Close.refused);
    }
    await (await recover(network, { devices: [laptop] })).next(3);
  });
});

describe("pairing", () => {
  it("connects the two devices that know the meeting point, and nobody else", async () => {
    await two();
    const rendezvous = random(16);
    const [inviter, joiner, third] = [await Links.open("pair"), await Links.open("pair"), await Links.open("pair")];
    inviter.send(40, map(rendezvous, new Uint8Array()));
    inviter.sendRaw("ping");
    expect(await inviter.text()).toBe("pong");
    joiner.send(40, map(rendezvous, HELLO));
    expect((await inviter.next(40)).get(2)).toEqual(HELLO);
    inviter.send(40, map(rendezvous, Uint8Array.of(1)));
    expect((await joiner.next(40)).get(2)).toEqual(Uint8Array.of(1));
    third.send(40, map(rendezvous, HELLO));
    expect(await third.isClosed()).toBe(Close.refused);
    joiner.close();
    expect(await inviter.isClosed()).toBe(Close.peerLeft);
  });

  it("does not keep a message for later", async () => {
    await two();
    const joiner = await Links.open("pair");
    joiner.send(40, map(random(16), HELLO));
    expect(await joiner.isClosed()).toBe(Close.peerLeft);
  });
});
