/** What the relay keeps, in the SQLite database of its Durable Object. */

import { toHex } from "./crypto";
import { Limits, Refusal } from "./frames";

export interface Claim {
  networkId: Uint8Array;
  recoveryKey: Uint8Array;
  generation: number;
  sequence: number;
  /** The code that was used, hashed: when it changes, the relay can be claimed again. */
  setupCode: Uint8Array;
}

export interface Packet {
  sender: Uint8Array;
  packetId: Uint8Array;
  index: number;
  count: number;
  bytes: Uint8Array;
  /** Only with the first part. */
  start?: { recipients: Uint8Array[]; age: number; lifetime: number };
}

export interface Stored {
  /** How many parts are stored, from the first one. */
  stored: number;
  /** With the first part: the recipients that will not get the packet. */
  skipped: Uint8Array[];
  expiresAt: number;
}

export interface WaitingPart {
  sender: Uint8Array;
  packetId: Uint8Array;
  index: number;
  count: number;
  bytes: Uint8Array;
  age: number;
}

export type Entry = readonly [id: Uint8Array, bytes: Uint8Array];

type Row = Record<string, SqlStorageValue>;

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS claim (
    id INTEGER PRIMARY KEY CHECK (id = 0), network_id BLOB, recovery_key BLOB, generation INTEGER, sequence INTEGER,
    setup_code BLOB
  );
  CREATE TABLE IF NOT EXISTS device (id BLOB PRIMARY KEY, key BLOB, announcements BLOB) WITHOUT ROWID;
  CREATE TABLE IF NOT EXISTS packet (
    id INTEGER PRIMARY KEY AUTOINCREMENT, sender BLOB, packet_id BLOB, created_at INTEGER, expires_at INTEGER,
    keep_until INTEGER, parts INTEGER, stored INTEGER, size INTEGER, waiting INTEGER, UNIQUE (sender, packet_id)
  );
  CREATE TABLE IF NOT EXISTS part (id INTEGER PRIMARY KEY, bytes BLOB);
  CREATE TABLE IF NOT EXISTS delivery (recipient BLOB, packet INTEGER, PRIMARY KEY (recipient, packet)) WITHOUT ROWID;
  CREATE INDEX IF NOT EXISTS delivery_packet ON delivery (packet);
  CREATE TABLE IF NOT EXISTS entry (id BLOB, author BLOB, bytes BLOB, PRIMARY KEY (author, id));
`;

/** The rows of `part` of one packet follow each other. */
const partRow = (packet: number, index: number) => packet * Limits.parts + index;

export class Store {
  readonly #storage: DurableObjectStorage;

  constructor(storage: DurableObjectStorage) {
    this.#storage = storage;
    storage.sql.exec(SCHEMA);
  }

  // --- The network ---

  claim(): Claim | undefined {
    const row = this.#first("SELECT * FROM claim");
    if (!row) return undefined;
    return {
      networkId: bytes(row.network_id),
      recoveryKey: bytes(row.recovery_key),
      generation: Number(row.generation),
      sequence: Number(row.sequence),
      setupCode: bytes(row.setup_code),
    };
  }

  /** Forgets everything, then belongs to a new network. */
  start(claim: Claim, device: Uint8Array, key: Uint8Array): void {
    this.#storage.transactionSync(() => {
      for (const table of ["claim", "device", "packet", "part", "delivery", "entry"]) this.#run(`DELETE FROM ${table}`);
      this.#run(
        "INSERT INTO claim VALUES (0, ?, ?, ?, ?, ?)",
        ...[claim.networkId, claim.recoveryKey, claim.generation, claim.sequence, claim.setupCode],
      );
      this.#run("INSERT INTO device VALUES (?, ?, NULL)", device, key);
    });
  }

  /** §12.3: the recovery key replaces everything but the network itself. Returns the new order sequence. */
  recover(key: Uint8Array, generation: number, devices: readonly Entry[], entries: readonly Entry[]): number {
    return this.#storage.transactionSync(() => {
      for (const table of ["device", "packet", "part", "delivery", "entry"]) this.#run(`DELETE FROM ${table}`);
      this.#run("UPDATE claim SET recovery_key = ?, generation = ?, sequence = sequence + 1", key, generation);
      for (const [id, identity] of devices)
        this.#run("INSERT OR REPLACE INTO device VALUES (?, ?, NULL)", id, identity);
      // No device stored them: they stay until the next recovery.
      for (const [id, entry] of entries) this.#putEntry(new Uint8Array(), id, entry);
      return Number(this.#first("SELECT sequence FROM claim")?.sequence);
    });
  }

  // --- The allow list ---

  deviceKey(device: Uint8Array): Uint8Array | undefined {
    const row = this.#first("SELECT key FROM device WHERE id = ?", device);
    return row && bytes(row.key);
  }

  deviceCount(): number {
    return this.#count("SELECT COUNT(*) AS n FROM device");
  }

  allow(device: Uint8Array, key: Uint8Array): void {
    this.#run("INSERT INTO device VALUES (?, ?, NULL) ON CONFLICT DO UPDATE SET key = excluded.key", device, key);
  }

  /** Forgets a device, what was waiting for it, and its unfinished packets. The entries it stored may still be needed by the others. */
  revoke(device: Uint8Array): void {
    this.#run("DELETE FROM device WHERE id = ?", device);
    const waiting = this.#all("SELECT packet FROM delivery WHERE recipient = ?", device);
    for (const { packet } of waiting) this.#deliver(device, Number(packet));
    const unfinished = this.#all("SELECT id FROM packet WHERE sender = ? AND stored < parts", device);
    for (const { id } of unfinished) this.#deletePacket(Number(id));
  }

  nextSequence(): number {
    this.#run("UPDATE claim SET sequence = sequence + 1");
    return this.claim()?.sequence ?? 0;
  }

  // --- Packets ---

  /** Stores a part. Returns how many parts are stored now, or why the packet is refused. */
  putPart(packet: Packet, now: number): Stored | { refusal: number } {
    return this.#storage.transactionSync(() => {
      const known = this.#packet(packet.sender, packet.packetId);
      const started = known ? { ...known, skipped: [] } : this.#startPacket(packet, now);
      if (typeof started === "number") return { refusal: started };
      const { id, parts, stored, skipped, expiresAt } = started;
      // Parts come in order. Another one tells the device where to start again after a cut.
      if (packet.index !== stored || packet.count !== parts) return { stored, skipped, expiresAt };
      const used = this.#count("SELECT COALESCE(SUM(size), 0) AS n FROM packet");
      if (used + packet.bytes.length > Limits.waitingBytes) {
        this.#deletePacket(id);
        return { refusal: Refusal.full };
      }
      this.#run("INSERT INTO part VALUES (?, ?)", partRow(id, stored), packet.bytes);
      // A packet that its sender gave up must not take room for days.
      const row = this.#first(
        `UPDATE packet SET stored = stored + 1, size = size + ?,
         expires_at = CASE WHEN stored + 1 = parts THEN keep_until ELSE MIN(keep_until, ?) END
         WHERE id = ? RETURNING expires_at`,
        ...[packet.bytes.length, now + Limits.incompleteLifetime, id],
      );
      return { stored: stored + 1, skipped, expiresAt: Number(row?.expires_at) };
    });
  }

  #startPacket({ sender, packetId, count, start }: Packet, now: number) {
    if (!start) return Refusal.unknown;
    const allowed = start.recipients.filter((device) => this.deviceKey(device));
    if (allowed.length === 0) return Refusal.noRecipient;
    // A device that has been away for long must not prevent the others from receiving.
    const recipients = allowed.filter(
      (device) =>
        this.#count("SELECT COUNT(*) AS n FROM delivery WHERE recipient = ?", device) < Limits.packetsPerDevice,
    );
    if (recipients.length === 0) return Refusal.full;
    const keepUntil = now + start.lifetime;
    const id = Number(
      this.#first(
        "INSERT INTO packet VALUES (NULL, ?, ?, ?, ?, ?, ?, 0, 0, ?) RETURNING id",
        ...[sender, packetId, now - start.age, keepUntil, keepUntil, count, recipients.length],
      )?.id,
    );
    for (const device of recipients) this.#run("INSERT INTO delivery VALUES (?, ?)", device, id);
    const skipped = start.recipients.filter((device) => !recipients.includes(device));
    return { id, parts: count, stored: 0, skipped, expiresAt: keepUntil };
  }

  recipients(sender: Uint8Array, packetId: Uint8Array): Uint8Array[] {
    const packet = this.#packet(sender, packetId);
    if (!packet) return [];
    return this.#all("SELECT recipient FROM delivery WHERE packet = ?", packet.id).map((row) => bytes(row.recipient));
  }

  /** The next complete packets for a device, oldest first, except those already sent. */
  waiting(device: Uint8Array, sent: readonly number[], now: number): number[] {
    return this.#all(
      `SELECT id FROM delivery JOIN packet ON id = packet
       WHERE recipient = ? AND stored = parts AND expires_at > ? ORDER BY id LIMIT ?`,
      ...[device, now, Limits.window],
    )
      .map((row) => Number(row.id))
      .filter((id) => !sent.includes(id));
  }

  /** The number of a packet that waits for this device. */
  waitingPacket(device: Uint8Array, sender: Uint8Array, packetId: Uint8Array): number | undefined {
    const id = this.#packet(sender, packetId)?.id;
    if (id === undefined) return undefined;
    return this.isWaiting(device, id) ? id : undefined;
  }

  isWaiting(device: Uint8Array, packet: number): boolean {
    return this.#first("SELECT 1 FROM delivery WHERE recipient = ? AND packet = ?", device, packet) !== undefined;
  }

  part(packet: number, index: number, now: number): WaitingPart | undefined {
    const row = this.#first(
      "SELECT sender, packet_id, parts, created_at, bytes FROM packet, part WHERE packet.id = ? AND part.id = ?",
      ...[packet, partRow(packet, index)],
    );
    if (!row) return undefined;
    return {
      sender: bytes(row.sender),
      packetId: bytes(row.packet_id),
      index,
      count: Number(row.parts),
      bytes: bytes(row.bytes),
      age: Math.max(0, now - Number(row.created_at)),
    };
  }

  delivered(device: Uint8Array, packet: number): void {
    this.#storage.transactionSync(() => this.#deliver(device, packet));
  }

  /** Returns the devices that were waiting for the packet. */
  withdraw(sender: Uint8Array, packetId: Uint8Array): Uint8Array[] {
    const recipients = this.recipients(sender, packetId);
    const packet = this.#packet(sender, packetId);
    if (packet) this.#storage.transactionSync(() => this.#deletePacket(packet.id));
    return recipients;
  }

  /** Deletes what is too old. Returns when to come back, and the devices that were waiting for it. */
  expire(now: number): { next: number | undefined; recipients: Uint8Array[] } {
    const query = "SELECT DISTINCT recipient FROM delivery JOIN packet ON id = packet WHERE expires_at <= ?";
    const recipients = this.#all(query, now).map((row) => bytes(row.recipient));
    for (const { id } of this.#all("SELECT id FROM packet WHERE expires_at <= ?", now)) this.#deletePacket(Number(id));
    const next = this.#first("SELECT MIN(expires_at) AS next FROM packet")?.next;
    return { next: typeof next === "number" ? next : undefined, recipients };
  }

  // --- The book and the receive keys ---

  /** Stores entries of the device book, up to the limits. Returns how many are stored. */
  putEntries(author: Uint8Array, entries: readonly Entry[]): number {
    return this.#storage.transactionSync(() => {
      let room = Limits.entriesPerDevice - this.#count("SELECT COUNT(*) AS n FROM entry WHERE author = ?", author);
      const size = "SELECT COALESCE(SUM(LENGTH(bytes)), 0) AS n FROM entry";
      let bytesLeft = Math.min(
        Limits.bookBytes - this.#count(size),
        Limits.bookBytesPerDevice - this.#count(`${size} WHERE author = ?`, author),
      );
      let stored = 0;
      for (const [id, entry] of entries) {
        const known = this.#first("SELECT LENGTH(bytes) AS size FROM entry WHERE author = ? AND id = ?", author, id);
        bytesLeft -= entry.length - Number(known?.size ?? 0);
        if (bytesLeft < 0 || (!known && room-- <= 0)) break;
        this.#putEntry(author, id, entry);
        stored++;
      }
      return stored;
    });
  }

  *entries(): Generator<Entry> {
    for (const row of this.#storage.sql.exec("SELECT id, bytes FROM entry ORDER BY rowid")) {
      yield [bytes(row.id), bytes(row.bytes)];
    }
  }

  putAnnouncements(device: Uint8Array, announcements: Uint8Array): void {
    this.#run("UPDATE device SET announcements = ? WHERE id = ?", announcements, device);
  }

  announcements(): Entry[] {
    const rows = this.#all("SELECT id, announcements FROM device WHERE announcements IS NOT NULL ORDER BY id");
    return rows.map((row) => [bytes(row.id), bytes(row.announcements)]);
  }

  // --- Inside ---

  #packet(sender: Uint8Array, packetId: Uint8Array) {
    const row = this.#first("SELECT * FROM packet WHERE sender = ? AND packet_id = ?", sender, packetId);
    return (
      row && {
        id: Number(row.id),
        parts: Number(row.parts),
        stored: Number(row.stored),
        expiresAt: Number(row.expires_at),
      }
    );
  }

  #deliver(device: Uint8Array, packet: number): void {
    const { rowsWritten } = this.#run("DELETE FROM delivery WHERE recipient = ? AND packet = ?", device, packet);
    if (rowsWritten === 0) return;
    const left = this.#first("UPDATE packet SET waiting = waiting - 1 WHERE id = ? RETURNING waiting", packet)?.waiting;
    if (left === 0) this.#deletePacket(packet);
  }

  #deletePacket(packet: number): void {
    this.#run("DELETE FROM delivery WHERE packet = ?", packet);
    this.#run("DELETE FROM part WHERE id >= ? AND id < ?", partRow(packet, 0), partRow(packet + 1, 0));
    this.#run("DELETE FROM packet WHERE id = ?", packet);
  }

  #putEntry(author: Uint8Array, id: Uint8Array, entry: Uint8Array): void {
    this.#run(
      "INSERT INTO entry VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET bytes = excluded.bytes",
      ...[id, author, entry],
    );
  }

  #run(query: string, ...values: (number | Uint8Array)[]) {
    // A view on a frame would store the whole frame.
    const owned = values.map((value) => (typeof value === "number" ? value : value.slice().buffer));
    return this.#storage.sql.exec<Row>(query, ...owned);
  }

  #all(query: string, ...values: (number | Uint8Array)[]): Row[] {
    return this.#run(query, ...values).toArray();
  }

  #first(query: string, ...values: (number | Uint8Array)[]): Row | undefined {
    return this.#all(query, ...values)[0];
  }

  #count(query: string, ...values: (number | Uint8Array)[]): number {
    return Number(this.#first(query, ...values)?.n);
  }
}

function bytes(value: SqlStorageValue | undefined): Uint8Array {
  if (!(value instanceof ArrayBuffer)) throw new Error("the database holds an unexpected value");
  return new Uint8Array(value);
}

/** Tells whether a list names the same device twice. */
export function hasDuplicates(ids: readonly Uint8Array[]): boolean {
  return new Set(ids.map(toHex)).size !== ids.length;
}
