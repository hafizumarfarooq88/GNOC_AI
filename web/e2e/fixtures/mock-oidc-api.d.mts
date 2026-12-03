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
  setFcrListOverride: (override: { total: number; total_exact: boolean } | null) => void;
  setRunRateLimited: (limited: boolean) => void;
  setNetboxReachable: (reachable: boolean) => void;
  setDiffTooLarge: (tooLarge: boolean) => void;
  setBusyDeviceLock: (lock: { deviceId?: number; deviceName?: string; holder: string; runId: string } | null) => void;
  setScaleDevices: (extraCount: number) => void;
  emitRunLine: (runId: string, text: string, stepId?: number) => number;
  dropRunSseConnections: (runId: string) => void;
  finishRun: (runId: string, status?: string, summary?: Record<string, unknown>) => void;
  getRunSseRequests: (runId: string) => Array<{ lastEventId: string | null }>;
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
