import {
  InMemoryWebStorage,
  UserManager,
  WebStorageStateStore,
  type UserManagerSettings,
} from "oidc-client-ts";
import { getOidcAuthority, type PortalRuntimeConfig } from "./config";

export function createOidcUserManager(
  config: PortalRuntimeConfig,
  appOrigin: string = window.location.origin,
): UserManager {
  const cleanOrigin = appOrigin.replace(/\/+$/, "");
  const settings: UserManagerSettings = {
    authority: getOidcAuthority(config),
    client_id: config.clientId,
    redirect_uri: `${cleanOrigin}/auth/callback`,
    post_logout_redirect_uri: `${cleanOrigin}/`,
    response_type: "code",
    scope: "openid profile email",
    automaticSilentRenew: true,
    accessTokenExpiringNotificationTimeInSeconds: 60,
    monitorSession: false,
    // Keep OIDC tokens strictly in JavaScript memory; never persist across browser storage.
    userStore: new WebStorageStateStore({ store: new InMemoryWebStorage() }),
    // Transient PKCE state/code_verifier for the redirect round-trip only; cleared on callback.
    stateStore: new WebStorageStateStore({ store: window.sessionStorage }),
  };
  return new UserManager(settings);
}
