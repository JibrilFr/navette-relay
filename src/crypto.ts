/** Hashes and signatures of the protocol (`docs/protocol.md` §1.2 and §1.3). The relay only ever verifies. */

import { concat, encode, type Value } from "./cbor";

export type Context = "relay-auth" | "relay-order" | "relay-setup" | "relay-recover-read" | "relay-recover";

export function label(name: string): Uint8Array {
  return new TextEncoder().encode(`navette/v1/${name}\0`);
}

export async function hash(...parts: Uint8Array[]): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", concat(parts)));
}

/** The identifier of a device, made from its identity key. */
export async function deviceId(identity: Uint8Array): Promise<Uint8Array> {
  return (await hash(label("device-id"), identity)).slice(0, 16);
}

export function relayId(host: string): Promise<Uint8Array> {
  return hash(label("relay-id"), new TextEncoder().encode(`https://${host}`));
}

/** Compares secrets without telling where they differ, nor their length. */
export async function isSameSecret(a: string, b: string): Promise<boolean> {
  const [first, second] = await Promise.all([a, b].map((text) => hash(new TextEncoder().encode(text))));
  return first !== undefined && second !== undefined && crypto.subtle.timingSafeEqual(first, second);
}

export async function verify(
  publicKey: Uint8Array,
  context: Context,
  data: Value,
  signature: Uint8Array,
): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey("raw", publicKey, "Ed25519", false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, signature, concat([label(context), encode(data)]));
  } catch {
    return false; // not a public key
  }
}

export function isEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, at) => byte === b[at]);
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
