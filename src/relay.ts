/**
 * The only Durable Object of the relay: it holds the connections of every device and the packets that wait.
 *
 * It uses the hibernation API: between two messages, the object leaves the memory and costs nothing. What it must
 * remember about a connection is therefore in the attachment of its WebSocket, and the rest in the database.
 */

import { DurableObject } from "cloudflare:workers";
import { DecodeError, encode, type Value } from "./cbor";
import {
  type Connection,
  connection,
  isRole,
  lifetime,
  network,
  type Role,
  readEntry,
  readPacket,
  send,
  update,
} from "./connection";
import { deviceId, hash, isEqual, isSameSecret, label, relayId, toHex, verify } from "./crypto";
import { Close, type Fields, Frame, frame, Limits, OrderRefusal, open } from "./frames";
import { type Entry, hasDuplicates, Store } from "./store";

/** The connection must be closed. */
class Rejection extends Error {
  readonly code: number;

  constructor(code: number) {
    super();
    this.code = code;
  }
}

export class Relay extends DurableObject<Env> {
  readonly #store: Store;
  /** Frames received this minute, by device. Losing it when the object leaves the memory does not matter. */
  readonly #activity = new Map<string, { minute: number; frames: number }>();
  /** The end of what each connection asked and that is not finished yet. */
  readonly #queues = new WeakMap<WebSocket, Promise<void>>();
  /** The connection of each authenticated device. */
  readonly #online = new Map<string, WebSocket>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.#store = new Store(ctx.storage);
    // Devices check their connection this way, without waking the object up.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    for (const socket of ctx.getWebSockets()) {
      const { device } = connection(socket);
      if (device && socket.readyState === WebSocket.OPEN) this.#online.set(toHex(device), socket);
    }
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const role = url.pathname.replace("/v1/", "");
    if (!isRole(role)) return new Response(null, { status: 404 });
    if (role !== "setup" && !this.#store.claim()) return new Response(null, { status: 409 });
    const relay = await relayId(url.host);
    const origin = network(request.headers.get("CF-Connecting-IP") ?? "");
    this.#makeRoom(role, origin);

    const { 0: client, 1: server } = new WebSocketPair();
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    const counters = { sent: [], isCaughtUp: false, messages: 0, received: 0 };
    this.ctx.acceptWebSocket(server, [role]);
    server.serializeAttachment({ role, relay, origin, openedAt: Date.now(), nonce, ...counters } satisfies Connection);
    if (role !== "pair") {
      const challenge = new Map<number, Value>([[1, nonce]]);
      // A device that lost everything has only the words and the address: it needs the rest.
      const claim = role === "recover" && this.#store.claim();
      if (claim) challenge.set(2, claim.sequence).set(3, claim.generation).set(4, claim.networkId);
      server.send(frame(Frame.challenge, challenge));
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  /**
   * Closes the connections that did not authenticate in time, then the oldest ones if there are too many: refusing the
   * new one instead would let a stranger lock the devices out.
   */
  #makeRoom(role: Role, origin: string): void {
    const waiting: { socket: WebSocket; state: Connection }[] = [];
    for (const socket of this.ctx.getWebSockets(role)) {
      const state = connection(socket);
      if (state.device || state.isClosed || socket.readyState !== WebSocket.OPEN) continue;
      if (Date.now() - state.openedAt > lifetime(state)) this.#close(socket, Close.tooSlow);
      else waiting.push({ socket, state });
    }
    waiting.sort((a, b) => a.state.openedAt - b.state.openedAt);
    const sameOrigin = waiting.filter(({ state }) => state.origin === origin);
    const isOriginFull = sameOrigin.length >= Limits.unauthenticatedPerOrigin[role];
    const oldest = isOriginFull
      ? sameOrigin[0]
      : waiting.length >= Limits.unauthenticated[role]
        ? waiting[0]
        : undefined;
    if (oldest) this.#close(oldest.socket, Close.tooMany);
  }

  override async webSocketMessage(socket: WebSocket, message: string | ArrayBuffer): Promise<void> {
    // The messages of a connection are treated one after the other, even while a signature is being checked.
    const previous = this.#queues.get(socket);
    // Before it is authenticated, a connection waits for each answer.
    if (previous && !connection(socket).device) return this.#close(socket, Close.invalidFrame);
    const current = (previous ?? Promise.resolve()).then(() => this.#treat(socket, message));
    this.#queues.set(socket, current);
    await current;
    if (this.#queues.get(socket) === current) this.#queues.delete(socket);
  }

  async #treat(socket: WebSocket, message: string | ArrayBuffer): Promise<void> {
    // What a device sent just before it left still counts.
    if (connection(socket).isClosed) return;
    try {
      if (typeof message === "string") throw new Rejection(Close.invalidFrame);
      await this.#receive(socket, new Uint8Array(message));
    } catch (error) {
      if (error instanceof Rejection) this.#close(socket, error.code);
      else this.#close(socket, error instanceof DecodeError ? Close.invalidFrame : Close.failed);
    }
  }

  async #receive(socket: WebSocket, message: Uint8Array): Promise<void> {
    const state = connection(socket);
    if (state.device) return this.#receiveFromDevice(socket, state, state.device, message);
    if (Date.now() - state.openedAt > lifetime(state)) throw new Rejection(Close.tooSlow);
    if (state.role === "pair") return this.#relayPairing(socket, state, message);
    const isRecovery = state.role === "recover";
    if (message.length > (isRecovery ? Limits.recoverFrameSize : 2048)) throw new Rejection(Close.invalidFrame);
    const { type, body } = open(message, isRecovery ? Limits.recoverValues : undefined);
    if (state.role === "connect" && type === Frame.authenticate) return this.#authenticate(socket, state, body);
    if (state.role === "setup" && type === Frame.setup) return this.#setUp(socket, state, body);
    if (isRecovery && type === Frame.recoverRead) return this.#readBook(socket, state, body);
    if (isRecovery && type === Frame.recover) return this.#recover(socket, state, body);
    throw new Rejection(Close.invalidFrame);
  }

  // --- §8.2: setup ---

  async #setUp(socket: WebSocket, { relay, nonce }: Connection, body: Fields): Promise<void> {
    const code = body.text(1, 256);
    const networkId = body.bytes(2, 16);
    const recoveryKey = body.bytes(3, 32);
    const generation = body.uint(4);
    const device = body.bytes(5, 16);
    const key = body.bytes(6, 32);
    const signature = body.bytes(7, 64);
    body.end();
    const signed = [relay, nonce, networkId, recoveryKey, generation, device];
    const isValid =
      (await isSameSecret(code, this.env.SETUP_CODE)) &&
      isEqual(await deviceId(key), device) &&
      (await verify(key, "relay-setup", signed, signature));
    const setupCode = await hash(label("setup-code"), new TextEncoder().encode(code));
    if (!isValid) throw new Rejection(Close.refused);

    const claim = this.#store.claim();
    if (claim && isEqual(claim.setupCode, setupCode)) {
      // The same setup again: its answer was lost.
      const isSame =
        isEqual(claim.networkId, networkId) &&
        isEqual(claim.recoveryKey, recoveryKey) &&
        claim.sequence === 0 &&
        this.#store.deviceKey(device);
      if (!isSame) throw new Rejection(Close.refused);
    } else {
      for (const other of this.ctx.getWebSockets()) if (other !== socket) this.#close(other, Close.revoked);
      this.#store.start({ networkId, recoveryKey, generation, sequence: 0, setupCode }, device, key);
    }
    send(socket, frame(Frame.welcome, new Map()));
    this.#close(socket, Close.done);
  }

  // --- §8.3: authentication ---

  async #authenticate(socket: WebSocket, state: Connection, body: Fields): Promise<void> {
    const device = body.bytes(1, 16);
    const clientNonce = body.bytes(2, 32);
    const signature = body.bytes(3, 64);
    body.end();
    const signed = [state.relay, state.nonce, clientNonce, device];
    const key = this.#store.deviceKey(device);
    if (!key || !(await verify(key, "relay-auth", signed, signature))) throw new Rejection(Close.refused);
    // The device may have been revoked during the verification.
    const claim = this.#store.claim();
    const current = this.#store.deviceKey(device);
    if (!claim || !current || !isEqual(current, key)) throw new Rejection(Close.refused);
    // The device may also have left: its other connection, if any, stays.
    if (connection(socket).isClosed || socket.readyState !== WebSocket.OPEN) return;

    const previous = this.#online.get(toHex(device));
    update(socket, { device, origin: "" });
    this.#online.set(toHex(device), socket);
    if (previous) this.#close(previous, Close.replaced);
    send(
      socket,
      frame(
        Frame.welcome,
        new Map([
          [1, claim.sequence],
          [2, claim.generation],
        ]),
      ),
    );
    this.#sendWaiting(device);
    // The others know it already if it only replaced its connection.
    this.#tellConnected(previous ? [socket] : this.#online.values());
  }

  /** Tells devices which other ones are connected. */
  #tellConnected(sockets: Iterable<WebSocket>): void {
    const connected = [...this.#online].map(([id, socket]) => ({ id, device: connection(socket).device }));
    for (const socket of sockets) {
      const own = toHex(connection(socket).device ?? new Uint8Array());
      const others = connected.flatMap(({ id, device }) => (device && id !== own ? [device] : []));
      send(socket, frame(Frame.connected, new Map([[1, others]])));
    }
  }

  // --- What an authenticated device sends ---

  async #receiveFromDevice(socket: WebSocket, state: Connection, device: Uint8Array, message: Uint8Array) {
    // It may have been revoked just before.
    if (!this.#store.deviceKey(device)) throw new Rejection(Close.revoked);
    this.#countFrame(device);
    if (message.length > Limits.frameSize) throw new Rejection(Close.invalidFrame);
    const { type, body } = open(message);
    switch (type) {
      case Frame.order:
        return this.#applyOrder(socket, state.relay, body);
      case Frame.send:
        return this.#storePart(socket, device, body);
      case Frame.delivered: {
        const packet = this.#waitingPacket(device, body);
        body.end();
        if (packet !== undefined) {
          this.#store.delivered(device, packet);
          update(socket, { sent: state.sent.filter((id) => id !== packet) });
        }
        return this.#sendWaiting(device);
      }
      case Frame.requestPart: {
        const packet = this.#waitingPacket(device, body);
        const index = body.uint(3, Limits.parts - 1);
        body.end();
        if (packet !== undefined && state.sent.includes(packet)) this.#sendPart(socket, packet, index);
        return;
      }
      case Frame.withdraw: {
        const packetId = body.bytes(1, 16);
        body.end();
        // The next packets take its place.
        for (const recipient of this.#store.withdraw(device, packetId)) this.#sendWaiting(recipient);
        return;
      }
      case Frame.storeEntries: {
        const entries = body.list(1, Limits.entriesPerDevice, readEntry);
        body.end();
        const stored = this.#store.putEntries(device, entries);
        send(socket, frame(Frame.entriesStored, new Map([[1, stored]])));
        return;
      }
      case Frame.fetchEntries:
        body.end();
        return this.#sendEntries(socket, Frame.entries);
      case Frame.storeAnnouncements: {
        const list = body.list(1, Limits.announcements, (items, at) => items.data(at, Limits.announcementSize));
        body.end();
        return this.#store.putAnnouncements(device, encode(list));
      }
      case Frame.fetchAnnouncements: {
        body.end();
        send(socket, frame(Frame.announcements, new Map([[1, this.#store.announcements()]])));
        return;
      }
      default:
        throw new Rejection(Close.invalidFrame);
    }
  }

  #countFrame(device: Uint8Array): void {
    const id = toHex(device);
    const minute = Math.floor(Date.now() / 60_000);
    const previous = this.#activity.get(id);
    const frames = previous?.minute === minute ? previous.frames + 1 : 1;
    this.#activity.set(id, { minute, frames });
    if (frames > Limits.framesPerMinute) throw new Rejection(Close.tooMany);
  }

  // --- §8.4: the allow list ---

  async #applyOrder(socket: WebSocket, relay: Uint8Array, body: Fields): Promise<void> {
    const order = body.fields(0);
    const signature = body.bytes(1, 64);
    body.end();
    const networkId = order.bytes(1, 16);
    const sequence = order.uint(2);
    const isAllow = order.uint(3, 1) === 0;
    const target = order.bytes(4, 16);
    const key = isAllow ? order.bytes(5, 32) : undefined;
    const author = order.author(6);
    order.end();
    if (key && !isEqual(await deviceId(key), target)) throw new Rejection(Close.invalidFrame);

    const authorKey = () => (author === "recovery" ? this.#store.claim()?.recoveryKey : this.#store.deviceKey(author));
    const verified = authorKey();
    const signed = [relay, order.raw];
    if (!verified || !(await verify(verified, "relay-order", signed, signature))) throw new Rejection(Close.refused);
    // Another order may have been applied during the verification.
    const claim = this.#store.claim();
    const current = authorKey();
    if (!claim || !current || !isEqual(current, verified) || !isEqual(claim.networkId, networkId)) {
      throw new Rejection(Close.refused);
    }
    const isTooMany = key && !this.#store.deviceKey(target) && this.#store.deviceCount() >= Limits.devices;
    if (sequence !== claim.sequence + 1 || isTooMany) {
      const reason = isTooMany ? OrderRefusal.tooManyDevices : OrderRefusal.wrongSequence;
      const fields = [claim.sequence, sequence !== claim.sequence + 1 ? OrderRefusal.wrongSequence : reason];
      send(socket, frame(Frame.orderRefused, new Map(fields.map((value, at) => [at + 1, value]))));
      return;
    }
    // An order that changes nothing does not count: otherwise, devices that check the list would disturb each other.
    // Sent again later, it still changes nothing, or its sequence is too old.
    if (isAllow === (this.#store.deviceKey(target) !== undefined)) {
      send(socket, frame(Frame.orderAccepted, new Map([[1, claim.sequence]])));
      return;
    }
    if (key) this.#store.allow(target, key);
    else this.#store.revoke(target);
    const accepted = this.#store.nextSequence();
    const revoked = isAllow ? undefined : this.#online.get(toHex(target));
    if (revoked && revoked !== socket) this.#close(revoked, Close.revoked);
    send(socket, frame(Frame.orderAccepted, new Map([[1, accepted]])));
    if (revoked === socket) this.#close(socket, Close.revoked);
  }

  // --- §8.5: packets ---

  async #storePart(socket: WebSocket, sender: Uint8Array, body: Fields): Promise<void> {
    const packet = readPacket(sender, body);
    const { packetId, count } = packet;
    const result = this.#store.putPart(packet, Date.now());
    if ("refusal" in result) {
      send(
        socket,
        frame(
          Frame.refused,
          new Map<number, Value>([
            [1, packetId],
            [2, result.refusal],
          ]),
        ),
      );
      return;
    }
    const { stored, skipped, expiresAt } = result;
    const answer = new Map<number, Value>([
      [1, packetId],
      [2, stored],
    ]);
    if (skipped.length > 0) answer.set(3, skipped);
    send(socket, frame(Frame.stored, answer));
    if (packet.index === 0) {
      const alarm = await this.ctx.storage.getAlarm();
      if (alarm === null || alarm > expiresAt) await this.ctx.storage.setAlarm(expiresAt);
    }
    if (stored === count) for (const device of this.#store.recipients(sender, packetId)) this.#sendWaiting(device);
  }

  /** Sends the first part of the next packets to a device, if it is connected. It asks for the other parts. */
  #sendWaiting(device: Uint8Array): void {
    const socket = this.#online.get(toHex(device));
    if (!socket) return;
    const state = connection(socket);
    // A packet that was withdrawn or that expired will never be confirmed.
    const sent = state.sent.filter((packet) => this.#store.isWaiting(device, packet));
    const next = this.#store.waiting(device, sent, Date.now()).slice(0, Limits.window - sent.length);
    const isCaughtUp = state.isCaughtUp || sent.length + next.length < Limits.window;
    update(socket, { sent: [...sent, ...next], isCaughtUp });
    for (const packet of next) this.#sendPart(socket, packet, 0);
    if (isCaughtUp && !state.isCaughtUp) send(socket, frame(Frame.caughtUp, new Map()));
  }

  #sendPart(socket: WebSocket, packet: number, index: number): void {
    const part = this.#store.part(packet, index, Date.now());
    if (!part) return;
    const fields = [part.sender, part.packetId, part.index, part.count, part.bytes, part.age];
    send(socket, frame(Frame.receive, new Map<number, Value>(fields.map((value, at) => [at + 1, value]))));
  }

  #waitingPacket(device: Uint8Array, body: Fields): number | undefined {
    return this.#store.waitingPacket(device, body.bytes(1, 16), body.bytes(2, 16));
  }

  override async alarm(): Promise<void> {
    const now = Date.now();
    const { next, recipients } = this.#store.expire(now);
    // Not more than once in ten minutes: an expired packet is never sent anyway.
    if (next !== undefined) await this.ctx.storage.setAlarm(Math.max(next, now + 600_000));
    for (const recipient of recipients) this.#sendWaiting(recipient);
  }

  /** Sends every stored entry, in as many frames as needed. */
  #sendEntries(socket: WebSocket, type: number): void {
    let batch: Entry[] = [];
    let size = 0;
    const flush = (isLast: boolean) => {
      send(
        socket,
        frame(
          type,
          new Map<number, Value>([
            [1, batch],
            [2, isLast ? 1 : 0],
          ]),
        ),
      );
      batch = [];
      size = 0;
    };
    for (const entry of this.#store.entries()) {
      if (size + entry[1].length > Limits.partSize || batch.length >= Limits.entriesPerFrame) flush(false);
      batch.push(entry);
      size += entry[1].length + 64;
    }
    flush(true);
  }

  // --- §12.3: recovery ---

  async #readBook(socket: WebSocket, { relay, nonce }: Connection, body: Fields): Promise<void> {
    const signature = body.bytes(1, 64);
    body.end();
    const claim = this.#store.claim();
    if (!claim) throw new Rejection(Close.refused);
    const signed = [relay, nonce, claim.networkId];
    if (!(await verify(claim.recoveryKey, "relay-recover-read", signed, signature))) {
      throw new Rejection(Close.refused);
    }
    // The person now chooses the devices to keep.
    update(socket, { hasRead: true });
    this.#sendEntries(socket, Frame.recoveredEntries);
  }

  async #recover(socket: WebSocket, { relay, nonce }: Connection, body: Fields): Promise<void> {
    const generation = body.uint(1);
    const key = body.bytes(2, 32);
    const devices = body.list(3, Limits.devices, (items, at): Entry => {
      const device = items.fields(at);
      const entry = [device.bytes(0, 16), device.bytes(1, 32)] as const;
      device.end();
      return entry;
    });
    const entries = body.list(4, Limits.recoveredEntries, readEntry);
    const signature = body.bytes(5, 64);
    body.end();
    const ids = await Promise.all(devices.map(([, identity]) => deviceId(identity)));
    const isConsistent = devices.every(([id], at) => isEqual(id, ids[at] ?? new Uint8Array()));
    if (!isConsistent || hasDuplicates(ids)) throw new Rejection(Close.invalidFrame);

    const before = this.#store.claim();
    if (!before) throw new Rejection(Close.refused);
    const book = await hash(label("relay-book"), encode(entries));
    const signed = [relay, nonce, before.networkId, generation, key, devices, book];
    const isSameKey = generation === before.generation && isEqual(key, before.recoveryKey);
    const isNextKey = generation === before.generation + 1;
    const isValid = await verify(before.recoveryKey, "relay-recover", signed, signature);
    const now = this.#store.claim();
    const isCurrent =
      now?.generation === before.generation &&
      isEqual(now.recoveryKey, before.recoveryKey) &&
      isEqual(now.networkId, before.networkId);
    if (!isValid || !isCurrent || !(isSameKey || isNextKey)) throw new Rejection(Close.refused);
    for (const other of this.ctx.getWebSockets()) if (other !== socket) this.#close(other, Close.revoked);
    const sequence = this.#store.recover(key, generation, devices, entries);
    send(socket, frame(Frame.welcome, new Map([[1, sequence]])));
    this.#close(socket, Close.done);
  }

  // --- §9.2: pairing ---

  /** Passes messages between the two connections that gave the same meeting point. */
  #relayPairing(socket: WebSocket, state: Connection, message: Uint8Array): void {
    if (message.length > Limits.pairingFrameSize) throw new Rejection(Close.invalidFrame);
    const received = state.received + message.length;
    const messages = state.messages + 1;
    if (received > Limits.pairingBytes || messages > Limits.pairingMessages) throw new Rejection(Close.tooMany);
    const { type, body } = open(message);
    const rendezvous = body.bytes(1, 16);
    const data = body.data(2, Limits.pairingFrameSize);
    body.end();
    const isExpected = !state.rendezvous || isEqual(state.rendezvous, rendezvous);
    if (type !== Frame.pairing || !isExpected) throw new Rejection(Close.invalidFrame);
    const others = this.#pairingPeers(socket, rendezvous);
    if (others.length > 1) throw new Rejection(Close.refused);
    // The first message of the inviter is empty: it only opens the meeting point.
    if (data.length === 0 && messages > 1) throw new Rejection(Close.invalidFrame);
    update(socket, { rendezvous, received, messages });
    if (data.length === 0) return;
    const [peer] = others;
    if (!peer) throw new Rejection(Close.peerLeft);
    send(peer, message);
  }

  #pairingPeers(socket: WebSocket, rendezvous: Uint8Array): WebSocket[] {
    return this.ctx.getWebSockets("pair").filter((other) => {
      const id = connection(other).rendezvous;
      return other !== socket && other.readyState === WebSocket.OPEN && id && isEqual(id, rendezvous);
    });
  }

  // --- Connections ---

  override webSocketClose(socket: WebSocket): void {
    this.#forget(socket);
  }

  override webSocketError(socket: WebSocket): void {
    this.#forget(socket);
  }

  #close(socket: WebSocket, code: number): void {
    this.#forget(socket);
    update(socket, { isClosed: true });
    if (socket.readyState === WebSocket.OPEN) socket.close(code);
  }

  #forget(socket: WebSocket): void {
    const { device, rendezvous } = connection(socket);
    if (device && this.#online.get(toHex(device)) === socket) {
      this.#online.delete(toHex(device));
      this.#tellConnected(this.#online.values());
    }
    if (rendezvous) {
      const peers = this.#pairingPeers(socket, rendezvous);
      // A third connection that is refused must not end the pairing of the two others.
      if (peers.length === 1) for (const peer of peers) peer.close(Close.peerLeft);
    }
  }
}
