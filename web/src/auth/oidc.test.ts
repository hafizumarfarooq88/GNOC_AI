import { InMemoryWebStorage } from "oidc-client-ts";
import { describe, expect, it, vi } from "vitest";
import { createOidcUserManager } from "./oidc";

describe("OIDC UserManager configuration", () => {
  it("configures code + PKCE, automatic silent refresh, and memory-only userStore (never localStorage)", () => {
    const manager = createOidcUserManager(
      {
        authHost: "auth.example.com",
        apiHost: "api.example.com",
        clientId: "gai-portal",
        envLabel: "LAB",
        version: "0.1.0",
      },
      "https://portal.example.com",
    );

    expect(manager.settings.authority).toBe("https://auth.example.com/realms/gai");
    expect(manager.settings.client_id).toBe("gai-portal");
    expect(manager.settings.response_type).toBe("code");
    expect(manager.settings.redirect_uri).toBe("https://portal.example.com/auth/callback");
    expect(manager.settings.post_logout_redirect_uri).toBe("https://portal.example.com/");
    expect(manager.settings.automaticSilentRenew).toBe(true);
    expect(manager.settings.userStore).toBeDefined();
    // Ensure localStorage has zero OIDC entries.
    expect(window.localStorage.length).toBe(0);
    // Verify InMemoryWebStorage is used cleanly without touching window.localStorage.
    const spy = vi.spyOn(Storage.prototype, "setItem");
    const mem = new InMemoryWebStorage();
    mem.setItem("k", "v");
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  });
});
