/**
 * The subset of CBOR that Navette uses, in its only valid encoding (`docs/protocol.md` §1.1).
 *
 * The decoder checks each rule while it reads, instead of encoding again and comparing, because packets are large.
 * Byte strings point into the input: nothing is copied.
 */

export type Value = number | string | boolean | null | Uint8Array | readonly Value[] | ReadonlyMap<number, Value>;

/** The input is not what the protocol allows. */
export class DecodeError extends Error {}

const MAX_DEPTH = 8;
const [UINT, BYTES, TEXT, ARRAY, MAP, SIMPLE] = [0, 2, 3, 4, 5, 7];
const [FALSE, TRUE, NULL] = [20, 21, 22];

class Reader {
  readonly #bytes: Uint8Array;
  readonly #view: DataView;
  #at = 0;
  /** How many more values may come. */
  #room: number;

  constructor(bytes: Uint8Array, maxValues: number) {
    this.#bytes = bytes;
    this.#room = maxValues;
    this.#view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  get isAtEnd(): boolean {
    return this.#at === this.#bytes.length;
  }

  value(depth = 0): Value {
    if (depth > MAX_DEPTH) throw new DecodeError("too deep");
    const initial = this.#take(1)[0] ?? 0;
    const major = initial >> 5;
    const short = initial & 31;
    if (major === SIMPLE) {
      if (short === FALSE || short === TRUE) return short === TRUE;
      if (short === NULL) return null;
      throw new DecodeError("not allowed");
    }
    const argument = this.#argument(short);
    switch (major) {
      case UINT:
        return argument;
      case BYTES:
        return this.#take(argument);
      case TEXT:
        return this.#text(argument);
      case ARRAY: {
        this.#checkCount(argument, 1);
        return Array.from({ length: argument }, () => this.value(depth + 1));
      }
      case MAP:
        return this.#map(argument, depth);
      default:
        throw new DecodeError("not allowed");
    }
  }

  #map(length: number, depth: number): Map<number, Value> {
    this.#checkCount(length, 2);
    const map = new Map<number, Value>();
    let previous = -1;
    for (let i = 0; i < length; i++) {
      const key = this.value(depth + 1);
      if (typeof key !== "number" || key <= previous) throw new DecodeError("wrong map key");
      previous = key;
      map.set(key, this.value(depth + 1));
    }
    return map;
  }

  #text(length: number): string {
    try {
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(this.#take(length));
    } catch (error) {
      throw error instanceof DecodeError ? error : new DecodeError("not UTF-8");
    }
  }

  #argument(short: number): number {
    if (short < 24) return short;
    if (short > 27) throw new DecodeError("not allowed");
    const size = 2 ** (short - 24);
    const at = this.#at;
    this.#take(size);
    const value = {
      1: () => this.#view.getUint8(at),
      2: () => this.#view.getUint16(at),
      4: () => this.#view.getUint32(at),
      8: () => Number(this.#view.getBigUint64(at)),
    }[size as 1 | 2 | 4 | 8]();
    if (value < (size === 1 ? 24 : 2 ** (4 * size))) throw new DecodeError("not the shortest form");
    if (!Number.isSafeInteger(value)) throw new DecodeError("too large");
    return value;
  }

  /** Every value takes at least one byte, and much more once in memory. */
  #checkCount(count: number, values: number): void {
    if (count * values > this.#bytes.length - this.#at) throw new DecodeError("too short");
    this.#room -= count * values;
    if (this.#room < 0) throw new DecodeError("too many values");
  }

  #take(length: number): Uint8Array {
    if (length > this.#bytes.length - this.#at) throw new DecodeError("too short");
    this.#at += length;
    return this.#bytes.subarray(this.#at - length, this.#at);
  }
}

/** Reads exactly one value, which may contain at most `maxValues` others. */
export function decode(bytes: Uint8Array, maxValues = 16_384): Value {
  const reader = new Reader(bytes, maxValues);
  const value = reader.value();
  if (!reader.isAtEnd) throw new DecodeError("trailing bytes");
  return value;
}

/** Returns the only encoding of a value. */
export function encode(value: Value): Uint8Array {
  const parts: Uint8Array[] = [];
  write(value, parts);
  return concat(parts);
}

function write(value: Value, parts: Uint8Array[]): void {
  if (typeof value === "number") {
    parts.push(head(UINT, value));
  } else if (typeof value === "string") {
    const bytes = new TextEncoder().encode(value);
    parts.push(head(TEXT, bytes.length), bytes);
  } else if (typeof value === "boolean" || value === null) {
    parts.push(head(SIMPLE, value === null ? NULL : value ? TRUE : FALSE));
  } else if (value instanceof Uint8Array) {
    parts.push(head(BYTES, value.length), value);
  } else if (value instanceof Map) {
    parts.push(head(MAP, value.size));
    for (const [key, item] of [...value].sort(([a], [b]) => a - b)) {
      parts.push(head(UINT, key));
      write(item, parts);
    }
  } else {
    const items = value as readonly Value[];
    parts.push(head(ARRAY, items.length));
    for (const item of items) write(item, parts);
  }
}

function head(major: number, argument: number): Uint8Array {
  const size = argument < 24 ? 0 : argument < 2 ** 8 ? 1 : argument < 2 ** 16 ? 2 : argument < 2 ** 32 ? 4 : 8;
  const bytes = new Uint8Array(1 + size);
  bytes[0] = (major << 5) | (size === 0 ? argument : 24 + Math.log2(size));
  let rest = argument;
  for (let at = size; at > 0; at--) {
    bytes[at] = rest % 256;
    rest = Math.floor(rest / 256);
  }
  return bytes;
}

export function concat(parts: readonly Uint8Array[]): Uint8Array {
  const bytes = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let at = 0;
  for (const part of parts) {
    bytes.set(part, at);
    at += part.length;
  }
  return bytes;
}
