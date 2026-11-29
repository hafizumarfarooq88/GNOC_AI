export interface PortalRuntimeConfig {
  authHost: string;
  apiHost: string;
  clientId: string;
  envLabel: "LAB" | "PROD";
  version: string;
}

function toOrigin(hostOrUrl: string): string {
  const trimmed = hostOrUrl.trim().replace(/\/+$/, "");
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    return trimmed;
  }
  return `https://${trimmed}`;
}

export function getOidcAuthority(cfg: PortalRuntimeConfig): string {
  return `${toOrigin(cfg.authHost)}/realms/gai`;
}

export function getApiBaseUrl(cfg: PortalRuntimeConfig): string {
  return toOrigin(cfg.apiHost);
}

const DEFAULT_FALLBACK_CONFIG: PortalRuntimeConfig = {
  authHost: "auth.gai.internal",
  apiHost: "api.gai.internal",
  clientId: "gai-portal",
  envLabel: "LAB",
  version: "0.1.0",
};

export async function loadRuntimeConfig(): Promise<PortalRuntimeConfig> {
  try {
    const resp = await fetch("/config.json", { cache: "no-store" });
    if (!resp.ok) {
      return DEFAULT_FALLBACK_CONFIG;
    }
    const raw = (await resp.json()) as Partial<PortalRuntimeConfig>;
    return {
      authHost:
        typeof raw.authHost === "string" && raw.authHost.trim()
          ? raw.authHost.trim()
          : DEFAULT_FALLBACK_CONFIG.authHost,
      apiHost:
        typeof raw.apiHost === "string" && raw.apiHost.trim()
          ? raw.apiHost.trim()
          : DEFAULT_FALLBACK_CONFIG.apiHost,
      clientId:
        typeof raw.clientId === "string" && raw.clientId.trim()
          ? raw.clientId.trim()
          : DEFAULT_FALLBACK_CONFIG.clientId,
      envLabel: raw.envLabel === "PROD" ? "PROD" : "LAB",
      version:
        typeof raw.version === "string" && raw.version.trim()
          ? raw.version.trim()
          : DEFAULT_FALLBACK_CONFIG.version,
    };
  } catch {
    return DEFAULT_FALLBACK_CONFIG;
  }
}
