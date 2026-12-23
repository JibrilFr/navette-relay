/** A device, as the relay sees it: written from docs/protocol.md §8, for the tests. */

import { exports } from "cloudflare:workers";
import { expect } from "vitest";
import { concat, decode, encode, type Value } from "../src/cbor";
import { type Context, deviceId, label, relayId } from "../src/crypto";
import { frame, Limits } from "../src/frames";

export const HOST = "relay.test";
export const CODE = "a code of at least 128 bits";

export type Body = Map<number, Value>;

export const random = (length: number) => crypto.getRandomValues(new Uint8Array(length));
export const map = (...values: Value[]): Body => new Map(values.map((value, at) => [at + 1, value]));

/** A WebSocket whose messages are awaited one after the other. */
export class Link {
  readonly #socket: WebSocket;
  readonly #messages: MessageEvent["data"][] = [];
  #wake: () => void = () => {};
  /** The other devices that are connected, as the relay last told it. It can say it between any two frames. */
  connected: Uint8Array[] | undefined;
  closed: number | undefined;

  private constructor(socket: WebSocket) {
    this.#socket = socket;
    socket.binaryType = "arraybuffer";
    socket.addEventListener("message", ({ data }) => {
      const [type, body] = typeof data === "string" ? [] : (decode(new Uint8Array(data)) as [number, Body]);
      if (type === 28) this.connected = body?.get(1) as Uint8Array[];
      else this.#messages.push(data);
      this.#wake();
    });
    socket.addEventListener("close", ({ code }) => {
      this.closed = code;
      this.#wake();
    });
    socket.accept();
  }

  static async open(role: string, address = "192.0.2.1"): Promise<Link> {
    const headers = { Upgrade: "websocket", "CF-Connecting-IP": address };
    const response = await exports.default.fetch(`https://${HOST}/v1/${role}`, { headers });
    if (!response.webSocket) throw new Error(`status ${response.status}`);
    return new Link(response.webSocket);
  }

  send(type: number, body: Value): void {
    this.sendRaw(frame(type, body));
  }

  sendRaw(message: Uint8Array | string): void {
    this.#socket.send(message);
  }

  close(): void {
    this.#socket.close(1000);
  }

  async #wait(until: () => boolean): Promise<void> {
    const deadline = Date.now() + 3_000;
    while (!until()) {
      if (Date.now() > deadline) throw new Error("nothing came");
      await new Promise<void>((resolve) => {
        this.#wake = resolve;
        setTimeout(resolve, 100);
      });
    }
  }

  /** Waits until the relay says that these other devices are connected, and no other. */
  async sees(...devices: Uint8Array[]): Promise<void> {
    const sorted = (ids: Uint8Array[] = []) =>
      ids
        .map((id) => id.join())
        .sort()
        .join(" ");
    await this.#wait(() => this.connected !== undefined && sorted(this.connected) === sorted(devices));
  }

  async text(): Promise<string> {
    await this.#wait(() => this.#messages.length > 0);
    return this.#messages.shift() as string;
  }

  /** The body of the next frame, which must have this type. */
  async next(type: number): Promise<Body> {
    await this.#wait(() => this.#messages.length > 0 || this.closed !== undefined);
    if (this.#messages.length === 0) throw new Error(`closed with ${this.closed}`);
    const [actual, body] = decode(new Uint8Array(this.#messages.shift() as ArrayBuffer)) as [number, Body];
    expect(actual).toBe(type);
    return body;
  }

  async isClosed(): Promise<number | undefined> {
    await this.#wait(() => this.closed !== undefined);
    return this.closed;
  }

  /** Waits until the relay has treated what this device sent, and checks that nothing else came meanwhile. */
  async settle(): Promise<void> {
    this.send(33, map());
    await this.next(36);
    expect(this.#messages.length).toBe(0);
  }
}

export class Key {
  readonly #secret: CryptoKey;
  readonly publicKey: Uint8Array;
  readonly id: Uint8Array;

  private constructor(secret: CryptoKey, publicKey: Uint8Array, id: Uint8Array) {
    this.#secret = secret;
    this.publicKey = publicKey;
    this.id = id;
  }

  static async generate(): Promise<Key> {
    const pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const publicKey = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
    return new Key(pair.privateKey, publicKey, await deviceId(publicKey));
  }

  async sign(context: Context, data: Value): Promise<Uint8Array> {
    const message = concat([label(context), encode(data)]);
    return new Uint8Array(await crypto.subtle.sign("Ed25519", this.#secret, message));
  }
}

export interface Network {
  id: Uint8Array;
  recovery: Key;
  relay: Uint8Array;
  sequence: number;
}

export async function newNetwork(): Promise<Network> {
  return { id: random(16), recovery: await Key.generate(), relay: await relayId(HOST), sequence: 0 };
}

export async function setUp(network: Network, device: Key, code = CODE): Promise<Link> {
  const link = await Link.open("setup");
  const nonce = (await link.next(1)).get(1) as Uint8Array;
  const signed = [network.relay, nonce, network.id, network.recovery.publicKey, 0, device.id];
  const signature = await device.sign("relay-setup", signed);
  link.send(100, map(code, network.id, network.recovery.publicKey, 0, device.id, device.publicKey, signature));
  return link;
}

export async function authenticate(network: Network, device: Key, claimed = device.id): Promise<Link> {
  const link = await Link.open("connect");
  const nonce = (await link.next(1)).get(1) as Uint8Array;
  const clientNonce = random(32);
  const signature = await device.sign("relay-auth", [network.relay, nonce, clientNonce, claimed]);
  link.send(2, map(claimed, clientNonce, signature));
  return link;
}

/** Connects a device that is allowed, and waits until it received everything. */
export async function connect(network: Network, device: Key): Promise<Link> {
  const link = await authenticate(network, device);
  await link.next(3);
  await link.next(23);
  return link;
}

export async function signedOrder(
  network: Network,
  author: Key,
  target: Key,
  { kind = 0, sequence = network.sequence + 1, isRecovery = false } = {},
): Promise<Value> {
  const order = new Map<number, Value>([
    [1, network.id],
    [2, sequence],
    [3, kind],
    [4, target.id],
    ...(kind === 0 ? [[5, target.publicKey] as const] : []),
    [6, isRecovery ? "recovery" : author.id],
  ]);
  return [order, await author.sign("relay-order", [network.relay, order])];
}

export async function allow(network: Network, link: Link, author: Key, target: Key): Promise<void> {
  link.send(10, await signedOrder(network, author, target));
  network.sequence = (await link.next(11)).get(1) as number;
}

export async function revoke(network: Network, link: Link, author: Key, target: Key): Promise<void> {
  link.send(10, await signedOrder(network, author, target, { kind: 1 }));
  network.sequence = (await link.next(11)).get(1) as number;
}

/** A network with some devices, all allowed and connected. */
export async function devices(count: number): Promise<{ network: Network; keys: Key[]; links: Link[] }> {
  const network = await newNetwork();
  const keys = await Promise.all(Array.from({ length: count }, () => Key.generate()));
  const [first, ...others] = keys as [Key, ...Key[]];
  await (await setUp(network, first)).next(3);
  const links = [await connect(network, first)];
  for (const other of others) {
    await allow(network, links[0] as Link, first, other);
    links.push(await connect(network, other));
  }
  return { network, keys, links };
}

/** The frames of a packet. */
export function parts(recipients: Uint8Array[], packetId: Uint8Array, bytes: Uint8Array, lifetime = 3_600_000): Body[] {
  const count = Math.ceil(bytes.length / Limits.partSize);
  return Array.from({ length: count }, (_, index) => {
    const part = bytes.subarray(index * Limits.partSize, (index + 1) * Limits.partSize);
    const fields: [number, Value][] = [
      [2, packetId],
      [3, index],
      [4, count],
      [5, part],
    ];
    if (index === 0) fields.push([1, recipients], [6, 5_000], [7, lifetime]);
    return new Map(fields);
  });
}
