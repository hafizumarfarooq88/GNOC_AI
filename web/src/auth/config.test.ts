import { describe, expect, it, vi } from "vitest";
import { getApiBaseUrl, getOidcAuthority, loadRuntimeConfig } from "./config";

describe("portal runtime config", () => {
  it("builds OIDC authority and API URLs from hostnames or explicit URLs", () => {
    const prod = {
      authHost: "auth.example.com",
      apiHost: "api.example.com",
      clientId: "gai-portal",
      envLabel: "PROD" as const,
      version: "1.2.3",
    };
    expect(getOidcAuthority(prod)).toBe("https://auth.example.com/realms/gai");
    expect(getApiBaseUrl(prod)).toBe("https://api.example.com");

    const local = {
      ...prod,
      authHost: "http://127.0.0.1:4174/",
      apiHost: "http://127.0.0.1:4174/",
    };
    expect(getOidcAuthority(local)).toBe("http://127.0.0.1:4174/realms/gai");
    expect(getApiBaseUrl(local)).toBe("http://127.0.0.1:4174");
  });

  it("loads /config.json and falls back safely on error", async () => {
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = vi.fn<typeof fetch>(() =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              authHost: "auth.gnoc.example.com",
              apiHost: "api.gnoc.example.com",
              clientId: "gai-portal",
              envLabel: "PROD",
              version: "2.0.0",
            }),
            { status: 200 },
          ),
        ),
      );
      const loaded = await loadRuntimeConfig();
      expect(loaded.envLabel).toBe("PROD");
      expect(loaded.authHost).toBe("auth.gnoc.example.com");

      globalThis.fetch = vi.fn<typeof fetch>(() => Promise.resolve(new Response("err", { status: 500 })));
      const fallbackStatus = await loadRuntimeConfig();
      expect(fallbackStatus.authHost).toBe("auth.gai.internal");

      globalThis.fetch = vi.fn<typeof fetch>(() => Promise.reject(new Error("offline")));
      const fallbackNet = await loadRuntimeConfig();
      expect(fallbackNet.envLabel).toBe("LAB");
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
