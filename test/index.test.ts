import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { HEALTH_PATH, PROTOCOL_VERSION } from "../src/version";

const BASE = "https://relay.test";

describe("relay", () => {
  it("answers the health check with its protocol version", async () => {
    const response = await exports.default.fetch(`${BASE}${HEALTH_PATH}`);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ service: "navette-relay", protocol: PROTOCOL_VERSION, ready: true });
  });

  it("answers 404 to any other path", async () => {
    const response = await exports.default.fetch(`${BASE}/`);
    expect(response.status).toBe(404);
    expect(await response.text()).toBe("");
  });

  it("only accepts GET on the health check", async () => {
    const response = await exports.default.fetch(`${BASE}${HEALTH_PATH}`, { method: "POST" });
    expect(response.status).toBe(404);
  });
});
