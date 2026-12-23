/** What travels between a device and the relay (`docs/protocol.md` §8 and §12.3). */

import { DecodeError, decode, encode, type Value } from "./cbor";

export const Frame = {
  challenge: 1,
  authenticate: 2,
  welcome: 3,
  order: 10,
  orderAccepted: 11,
  orderRefused: 12,
  send: 20,
  receive: 21,
  delivered: 22,
  caughtUp: 23,
  stored: 24,
  refused: 25,
  requestPart: 26,
  withdraw: 27,
  connected: 28,
  storeEntries: 30,
  fetchEntries: 31,
  storeAnnouncements: 32,
  fetchAnnouncements: 33,
  entriesStored: 34,
  entries: 35,
  announcements: 36,
  pairing: 40,
  setup: 100,
  recover: 110,
  recoverRead: 111,
  recoveredEntries: 112,
} as const;

/** Why the relay closes a connection. */
export const Close = {
  done: 1000,
  invalidFrame: 4000,
  refused: 4001,
  tooSlow: 4002,
  replaced: 4003,
  revoked: 4004,
  tooMany: 4005,
  peerLeft: 4006,
  /** The relay itself failed, for example because the free plan is used up for today. */
  failed: 1011,
} as const;

/** Why the relay does not keep a packet. Unknown: it expired or was withdrawn, so it must start again. */
export const Refusal = { noRecipient: 0, full: 1, unknown: 2 } as const;

/** Why the relay does not apply an order. */
export const OrderRefusal = { wrongSequence: 0, tooManyDevices: 1 } as const;

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;

export const Limits = {
  /** Every part of a packet has this size, except the last one. */
  partSize: 2 ** 20,
  /** How many entries of the book go in one frame: a device refuses more than 8 192. */
  entriesPerFrame: 4_096,
  /** The largest item, its padding and that of its packet. */
  parts: 128,
  /** What may wait for the whole network, in bytes: the free plan stores 1 GB. */
  waitingBytes: 640 * 2 ** 20,
  packetsPerDevice: 4000,
  /** How long a packet may stay incomplete after its last part. */
  incompleteLifetime: 60 * MINUTE,
  recipients: 32,
  devices: 64,
  lifetime: 7 * DAY,
  /** How many packets are sent before the device confirms the first one. */
  window: 8,
  entrySize: 80 * 1024,
  entriesPerDevice: 4096,
  /** The stored book, sent and received in one go for a recovery. */
  bookBytesPerDevice: 4 * 2 ** 20,
  bookBytes: 12 * 2 ** 20,
  recoveredEntries: 8192,
  announcements: 9,
  announcementSize: 1024,
  /** Any frame but those that carry a part or a whole book. */
  frameSize: 2 ** 20 + 4096,
  recoverFrameSize: 2 ** 24,
  /** How many CBOR values a frame may hold: they take much more memory than bytes. */
  values: 16_384,
  recoverValues: 32_768,
  pairingFrameSize: 2 ** 16 + 256,
  pairingBytes: 2 ** 24,
  pairingMessages: 512,
  pairingLifetime: 2 * MINUTE,
  authenticationTime: MINUTE / 2,
  /** To send the whole book, and to choose the devices to keep after reading it. */
  recoveryTime: 2 * MINUTE,
  recoveryChoiceTime: 15 * MINUTE,
  /** Connections that are not authenticated, in all and from one address. The oldest makes room. */
  unauthenticated: { setup: 16, connect: 64, recover: 16, pair: 32 },
  unauthenticatedPerOrigin: { setup: 4, connect: 16, recover: 4, pair: 4 },
  framesPerMinute: 1200,
  setupCodeLength: 16,
  setupCodeMaxLength: 256,
} as const;

export function frame(type: number, body: Value): Uint8Array {
  return encode([type, body]);
}

/** Splits a frame into its type and its body. */
export function open(message: Uint8Array, values: number = Limits.values): { type: number; body: Fields } {
  const value = decode(message, values);
  if (!Array.isArray(value) || value.length !== 2 || typeof value[0] !== "number") throw new DecodeError("not a frame");
  return { type: value[0], body: new Fields(value[1]) };
}

/** The fields of a map or the items of an array. Each must be read, and nothing else may be there. */
export class Fields {
  readonly raw: Value;
  readonly #values: Map<number, Value>;

  constructor(raw: Value | undefined) {
    if (raw instanceof Map) this.#values = new Map(raw);
    else if (Array.isArray(raw)) this.#values = new Map(raw.entries());
    else throw new DecodeError("neither a map nor an array");
    this.raw = raw;
  }

  has(key: number): boolean {
    return this.#values.has(key);
  }

  uint(key: number, max: number = Number.MAX_SAFE_INTEGER): number {
    const value = this.#take(key);
    if (typeof value !== "number" || value > max) throw new DecodeError(`field ${key} is not a valid number`);
    return value;
  }

  bytes(key: number, length: number): Uint8Array {
    const value = this.data(key, length);
    if (value.length !== length) throw new DecodeError(`field ${key} has a wrong length`);
    return value;
  }

  data(key: number, max: number): Uint8Array {
    const value = this.#take(key);
    if (!(value instanceof Uint8Array) || value.length > max) throw new DecodeError(`field ${key} is not valid data`);
    return value;
  }

  text(key: number, max: number): string {
    const value = this.#take(key);
    if (typeof value !== "string" || value.length > max) throw new DecodeError(`field ${key} is not a valid text`);
    return value;
  }

  /** The author of an order: a device or the recovery key. */
  author(key: number): Uint8Array | "recovery" {
    if (this.#values.get(key) === "recovery") {
      this.#take(key);
      return "recovery";
    }
    return this.bytes(key, 16);
  }

  list<T>(key: number, max: number, read: (items: Fields, index: number) => T): T[] {
    const value = this.#take(key);
    if (!Array.isArray(value) || value.length > max) throw new DecodeError(`field ${key} is not a valid list`);
    const items = new Fields(value);
    const result = value.map((_, index) => read(items, index));
    items.end();
    return result;
  }

  fields(key: number): Fields {
    return new Fields(this.#take(key));
  }

  /** Checks that nothing unknown remains. */
  end(): void {
    if (this.#values.size > 0) throw new DecodeError("unknown fields");
  }

  #take(key: number): Value {
    const value = this.#values.get(key);
    if (value === undefined) throw new DecodeError(`field ${key} is missing`);
    this.#values.delete(key);
    return value;
  }
}
