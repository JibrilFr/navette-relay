/** What the relay remembers about each connection, and how it reads the frames that carry data. */

import { DecodeError } from "./cbor";
import { type Fields, Limits } from "./frames";
import { type Entry, hasDuplicates, type Packet } from "./store";

const ROLES = ["setup", "connect", "recover", "pair"] as const;
export type Role = (typeof ROLES)[number];

export function isRole(text: string): text is Role {
  return (ROLES as readonly string[]).includes(text);
}

/** Kept in the attachment of the WebSocket, because the object leaves the memory between two messages. */
export interface Connection {
  role: Role;
  /** The identifier of the relay, for the address the device used. */
  relay: Uint8Array;
  openedAt: number;
  nonce: Uint8Array;
  /** Where it comes from. Forgotten once the device is authenticated. */
  origin?: string;
  /** The device, once it is authenticated. */
  device?: Uint8Array;
  /** The packets sent to the device and not confirmed yet. */
  sent: number[];
  isCaughtUp: boolean;
  /** Recovery: the book was sent, and the person is choosing the devices to keep. */
  hasRead?: boolean;
  /** The meeting point of two devices being paired. */
  rendezvous?: Uint8Array;
  /** Pairing: how many messages and bytes came. */
  messages: number;
  received: number;
  /** The relay closed it: what still comes is ignored. */
  isClosed?: boolean;
}

export function connection(socket: WebSocket): Connection {
  return socket.deserializeAttachment() as Connection;
}

/** Changes what is remembered about a connection. */
export function update(socket: WebSocket, changes: Partial<Connection>): void {
  socket.serializeAttachment({ ...connection(socket), ...changes });
}

/** How long a connection that is not authenticated may last. */
export function lifetime({ role, hasRead }: Connection): number {
  if (role === "recover") return hasRead ? Limits.recoveryChoiceTime : Limits.recoveryTime;
  return role === "pair" ? Limits.pairingLifetime : Limits.authenticationTime;
}

/** Sends a frame, unless the connection has just been closed. */
export function send(socket: WebSocket, message: Uint8Array): void {
  if (socket.readyState === WebSocket.OPEN) socket.send(message);
}

/** Where a connection comes from. One home has one IPv4 address, but many IPv6 addresses that share their first half. */
export function network(address: string): string {
  if (!address.includes(":")) return address;
  const [before = "", after] = address.toLowerCase().split("::");
  const split = (text: string) => (text === "" ? [] : text.split(":"));
  const [start, end] = [split(before), split(after ?? "")];
  const zeros = after === undefined ? 0 : 8 - start.length - end.length;
  const groups = [...start, ...Array.from({ length: Math.max(0, zeros) }, () => "0"), ...end];
  return groups
    .slice(0, 4)
    .map((group) => Number.parseInt(group, 16).toString(16))
    .join(":");
}

export function readEntry(items: Fields, at: number): Entry {
  const pair = items.fields(at);
  const entry = [pair.bytes(0, 32), pair.data(1, Limits.entrySize)] as const;
  pair.end();
  return entry;
}

export function readPacket(sender: Uint8Array, body: Fields): Packet {
  const index = body.uint(3, Limits.parts - 1);
  const count = body.uint(4, Limits.parts);
  const bytes = body.data(5, Limits.partSize);
  const isLast = index === count - 1;
  if (index >= count || (!isLast && bytes.length !== Limits.partSize) || bytes.length === 0) {
    throw new DecodeError("wrong part");
  }
  const packet: Packet = { sender, packetId: body.bytes(2, 16), index, count, bytes };
  if (index === 0) {
    const recipients = body.list(1, Limits.recipients, (items, at) => items.bytes(at, 16));
    if (recipients.length === 0 || hasDuplicates(recipients)) throw new DecodeError("wrong recipients");
    packet.start = { recipients, age: body.uint(6, Limits.lifetime), lifetime: body.uint(7, Limits.lifetime) };
  }
  body.end();
  return packet;
}
