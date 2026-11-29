export interface MockOidcUser {
  username: string;
  subject: string;
  email: string;
  roles: string[];
  ttlSeconds?: number;
}

export interface MockOidcServerHandle {
  url: string;
  setUser: (user: MockOidcUser) => void;
  getMetrics: () => { refreshCount: number; logoutCount: number };
  resetMetrics: () => void;
  close: () => Promise<void>;
}

export function startMockOidcApiServer(opts?: {
  distDir?: string;
  port?: number;
  portalOrigin?: string;
}): Promise<MockOidcServerHandle>;
export function portalCspFromCaddyfile(caddyfile?: string): string;
