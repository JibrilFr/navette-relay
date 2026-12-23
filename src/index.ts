/**
 * Navette relay: forwards end-to-end encrypted packets between the devices of one person, and keeps them until they
 * are delivered. It never sees a key, a content or a name (`docs/protocol.md` §8).
 */

import { isRole, network } from "./connection";
import { Limits } from "./frames";
import { HEALTH_PATH, PROTOCOL_VERSION } from "./version";

// Cloudflare refuses to start a Worker whose main file exports anything but handlers and classes.
export { Relay } from "./relay";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (request.method !== "GET") return new Response(null, { status: 404 });
    // Without a long enough code, anybody could claim the relay.
    const { length } = env.SETUP_CODE ?? "";
    const isReady = length >= Limits.setupCodeLength && length <= Limits.setupCodeMaxLength;
    if (pathname === HEALTH_PATH) {
      return Response.json({ service: "navette-relay", protocol: PROTOCOL_VERSION, ready: isReady });
    }
    if (!isRole(pathname.replace("/v1/", ""))) return new Response(null, { status: 404 });
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") return new Response(null, { status: 426 });
    if (!isReady) return new Response(null, { status: 503 });
    const { success } = await env.CONNECTIONS.limit({ key: network(request.headers.get("CF-Connecting-IP") ?? "") });
    if (!success) return new Response(null, { status: 429 });
    // A relay serves one network, so everything happens in one place.
    return env.RELAY.get(env.RELAY.idFromName("relay")).fetch(request);
  },
} satisfies ExportedHandler<Env>;
