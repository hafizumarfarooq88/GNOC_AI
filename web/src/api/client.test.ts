import { describe, expect, it, vi } from "vitest";
import { createGaiApiClient } from "./client";

describe("createGaiApiClient", () => {
  it("attaches Bearer token header when present and omits when null", async () => {
    const seenHeaders: Array<string | null> = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = vi.fn<typeof fetch>((input) => {
      const req = input instanceof Request ? input : new Request(input);
      seenHeaders.push(req.headers.get("Authorization"));
      return Promise.resolve(
        new Response(JSON.stringify({ status: "ok" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    });

    try {
      let token: string | null = "tok-123";
      const client = createGaiApiClient("https://api.example.com/", () => token);
      await client.GET("/api/v1/health");
      token = null;
      await client.GET("/api/v1/health");
      expect(seenHeaders).toEqual(["Bearer tok-123", null]);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
