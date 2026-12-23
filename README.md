# Navette relay

The relay Navette's apps talk through: a Cloudflare Worker that forwards end-to-end encrypted packets between your devices, without being able to read them.

It follows [`docs/protocol.md`](../docs/protocol.md) §8 and §12.3. It has **not been audited**.

| File                           | What it does                                                                       |
| ------------------------------ | ---------------------------------------------------------------------------------- |
| `src/index.ts`                 | receives the connections, limits them, and hands them to the relay                 |
| `src/connection.ts`            | what is remembered about each connection                                           |
| `src/relay.ts`                 | the only Durable Object: setup, authentication, orders, packets, recovery, pairing |
| `src/store.ts`                 | what it keeps, in SQLite                                                           |
| `src/frames.ts`                | frames and limits                                                                  |
| `src/cbor.ts`, `src/crypto.ts` | encoding, hashes and signatures                                                    |

The relay fits in Cloudflare's free plan and sleeps between two messages. It needs one secret, `SETUP_CODE`: the app
generates it when you add a relay.

## Deploy

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/JibrilFr/navette/tree/main/server)

Cloudflare copies this folder to a repository of yours, asks for `SETUP_CODE`, and gives you an address ending in
`workers.dev`: enter it in the app.

## Develop

Requires Node.js (LTS).

```sh
npm ci              # install the exact versions of package-lock.json
npm run check       # format and lint (Biome)
npm run typecheck   # TypeScript, strict mode
npm test            # tests inside workerd, Cloudflare's real runtime
cp .dev.vars.example .dev.vars   # then choose a SETUP_CODE of at least 16 characters
npm run dev         # local relay on http://localhost:8787
node ../scripts/end-to-end.mjs   # the real client against this relay (needs cargo and openssl)
```

After changing `wrangler.jsonc`, regenerate the runtime types with `npx wrangler types`.

## License

This folder is licensed under the **GNU Affero General Public License v3.0 or later** (see [LICENSE](LICENSE)), unlike the rest of the repository (GPL-3.0-or-later).
