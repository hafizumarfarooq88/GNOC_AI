import type { GaiApiClient } from "@/api/client";
import type { components } from "@/api/schema";

export type RunSummary = components["schemas"]["RunSummary"];
export type RunListPage = components["schemas"]["RunListPage"];
export type RunDetailData = components["schemas"]["RunDetailData"];
export type RunStepItem = components["schemas"]["RunStepItem"];

export interface RunLineEvent {
  seq: number;
  step_id: number | null;
  logged_at: string | null;
  text: string;
  script?: string;
}

export interface RunResultEvent {
  status: string;
  ok: boolean;
  exit_code?: number | null;
  summary?: Record<string, unknown>;
  text?: string | null;
}

export type RunStreamState =
  | "connecting"
  | "streaming"
  | "reconnecting"
  | "closed"
  | "rate_limited"
  | "error";

export interface RunStreamHandlers {
  onLines: (batch: RunLineEvent[]) => void;
  onResult: (result: RunResultEvent) => void;
  onStatusChange: (state: RunStreamState, detail?: string) => void;
}

export interface RunListFilters {
  status?: string;
  kind?: string;
  fcrId?: number;
  limit?: number;
  offset?: number;
}

function asString(val: unknown): string {
  if (typeof val === "string") return val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  return "";
}

function extractApiError(err: unknown, fallback: string): string {
  if (err && typeof err === "object" && "detail" in err) {
    const detail = (err as { detail?: unknown }).detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  return fallback;
}

export async function fetchRunsList(
  client: GaiApiClient,
  filters: RunListFilters = {},
): Promise<RunListPage> {
  const { data, error, response } = await client.GET("/api/v1/runs", {
    params: {
      query: {
        status: filters.status || undefined,
        kind: filters.kind || undefined,
        fcr_id: filters.fcrId,
        limit: filters.limit ?? 25,
        offset: filters.offset ?? 0,
      },
    },
  });
  if (!response.ok || !data) {
    throw new Error(extractApiError(error, `Failed to load runs (${response.status})`));
  }
  return data;
}

export async function fetchRunDetail(
  client: GaiApiClient,
  runId: string,
): Promise<RunDetailData> {
  const { data, error, response } = await client.GET("/api/v1/runs/{run_id}", {
    params: { path: { run_id: runId } },
  });
  if (!response.ok || !data) {
    throw new Error(extractApiError(error, `Failed to load run details (${response.status})`));
  }
  return data;
}

/** Running runs first, then the newest others, without duplicates, at most ``limit``. */
export function mergeRunningFirst(
  running: readonly RunSummary[],
  recent: readonly RunSummary[],
  limit: number,
): RunSummary[] {
  const seen = new Set<string>();
  const out: RunSummary[] = [];
  for (const run of [...running, ...recent]) {
    if (out.length >= limit) break;
    if (seen.has(run.id)) continue;
    seen.add(run.id);
    out.push(run);
  }
  return out;
}

export interface LineBatcher {
  push: (batch: readonly RunLineEvent[]) => void;
  /** Deliver anything still buffered now (used when the run ends). */
  flush: () => void;
  dispose: () => void;
}

/**
 * Buffer streamed lines and hand them over at most once per ``intervalMs``. Each hand-over copies
 * the shown log once, so the cost follows elapsed time, not the number of lines (QA T5 F2).
 */
export function createLineBatcher(
  deliver: (batch: RunLineEvent[]) => void,
  intervalMs = 100,
): LineBatcher {
  let pending: RunLineEvent[] = [];
  let timer: number | null = null;
  const flush = () => {
    if (timer !== null) {
      window.clearTimeout(timer);
      timer = null;
    }
    if (pending.length === 0) return;
    const out = pending;
    pending = [];
    deliver(out);
  };
  return {
    push: (batch) => {
      for (const item of batch) pending.push(item);
      if (timer === null) timer = window.setTimeout(flush, intervalMs);
    },
    flush,
    dispose: () => {
      if (timer !== null) window.clearTimeout(timer);
      timer = null;
      pending = [];
    },
  };
}

/** Merge new log lines into existing lines, dropping duplicates by ``seq`` and preserving ascending order. */
export function mergeDeduplicatedLines(
  existing: readonly RunLineEvent[],
  incoming: readonly RunLineEvent[],
): RunLineEvent[] {
  if (incoming.length === 0) return [...existing];
  // Live streaming appends one small batch at a time to a log that can hold 50,000 lines:
  // when every new line is after the last one shown, append without rescanning the log.
  const tail = existing.length > 0 ? existing[existing.length - 1]!.seq : 0;
  let inOrder = true;
  let prev = tail;
  for (const item of incoming) {
    if (item.seq <= prev) {
      inOrder = false;
      break;
    }
    prev = item.seq;
  }
  if (inOrder) return existing.concat(incoming);
  const seen = new Set<number>();
  const out: RunLineEvent[] = [];
  for (const item of existing) {
    if (!seen.has(item.seq)) {
      seen.add(item.seq);
      out.push(item);
    }
  }
  let appendedOutOfOrder = false;
  let lastSeq = out.length > 0 ? out[out.length - 1]!.seq : 0;
  for (const item of incoming) {
    if (item.seq <= 0 || seen.has(item.seq)) {
      continue;
    }
    seen.add(item.seq);
    if (item.seq < lastSeq) {
      appendedOutOfOrder = true;
    } else {
      lastSeq = item.seq;
    }
    out.push(item);
  }
  if (appendedOutOfOrder) {
    out.sort((a, b) => a.seq - b.seq);
  }
  return out;
}

export function formatRunLogText(lines: readonly RunLineEvent[]): string {
  return (
    lines
      .map((ln) => (ln.logged_at ? `[${ln.logged_at}] ${ln.text}` : ln.text))
      .join("\n") + (lines.length > 0 ? "\n" : "")
  );
}

export function triggerLogDownload(lines: readonly RunLineEvent[], runId: string): void {
  const blob = new Blob([formatRunLogText(lines)], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `gai-run-${runId}.log`;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function formatStepElapsed(
  step: Pick<RunStepItem, "started_at" | "finished_at" | "status">,
  nowMs: number,
): string {
  if (step.status.toLowerCase() === "waiting") {
    return "—";
  }
  const startMs = Date.parse(step.started_at);
  if (Number.isNaN(startMs)) return "—";
  const endMs = step.finished_at ? Date.parse(step.finished_at) : nowMs;
  if (Number.isNaN(endMs)) return "—";
  const totalSec = Math.max(0, Math.floor((endMs - startMs) / 1000));
  if (totalSec < 60) return `${totalSec}s`;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins < 60) return `${mins}m ${String(secs).padStart(2, "0")}s`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return `${hrs}h ${String(remMins).padStart(2, "0")}m`;
}

export function extractRunSummaryText(summary: Record<string, unknown> | null | undefined): string {
  if (!summary) return "";
  const errText = summary.error;
  if (typeof errText === "string" && errText.trim()) {
    return errText;
  }
  const msgText = summary.message;
  if (typeof msgText === "string" && msgText.trim()) {
    return msgText;
  }
  const parts: string[] = [];
  for (const [k, v] of Object.entries(summary)) {
    if (v === null || v === undefined) continue;
    if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
      parts.push(`${k}: ${String(v)}`);
    }
  }
  return parts.join(" · ");
}

function sleepAbortable(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = window.setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      window.clearTimeout(timer);
      resolve();
    };
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Connect to authenticated SSE run stream using Authorization Bearer header + Last-Event-ID
 * replay on reconnect, stopping cleanly once the terminal ``result`` event is received.
 */
export async function streamRunEventsWithReconnect(
  client: GaiApiClient,
  runId: string,
  handlers: RunStreamHandlers,
  signal: AbortSignal,
  opts?: { reconnectDelayMs?: number },
): Promise<void> {
  const baseDelayMs = opts?.reconnectDelayMs ?? 300;
  let lastSeq = 0;
  const seenSeqs = new Set<number>();
  let attempt = 0;

  while (!signal.aborted) {
    attempt += 1;
    handlers.onStatusChange(attempt === 1 ? "connecting" : "reconnecting", lastSeq > 0 ? `Resuming from line #${lastSeq}` : undefined);

    let gotResult = false;
    let shouldRetry = false;

    try {
      const { data, response } = await client.GET("/api/v1/runs/{run_id}/events", {
        params: { path: { run_id: runId } },
        headers: lastSeq > 0 ? { "Last-Event-ID": String(lastSeq) } : undefined,
        parseAs: "stream",
        signal,
      });

      if (response.status === 429) {
        handlers.onStatusChange(
          "rate_limited",
          "You have too many live consoles open at once. Close a console in another tab or window, then click Reconnect.",
        );
        return;
      }

      if (!response.ok || !data) {
        if (response.status >= 400 && response.status < 500) {
          handlers.onStatusChange("error", `Unable to open stream (HTTP ${response.status}).`);
          return;
        }
        shouldRetry = true;
      } else {
        handlers.onStatusChange("streaming");
        const reader = (data as ReadableStream<Uint8Array>).getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        let frameEvent = "message";
        let frameId: number | null = null;
        let frameData = "";

        const flushFrame = () => {
          const trimmed = frameData.trim();
          const evName = frameEvent;
          const evId = frameId;
          frameEvent = "message";
          frameId = null;
          frameData = "";
          if (!trimmed) return;

          try {
            const parsed = JSON.parse(trimmed) as Record<string, unknown>;
            const kind = typeof parsed.kind === "string" ? parsed.kind : evName;
            if (kind === "line") {
              const rawSeq = typeof parsed.seq === "number" ? parsed.seq : evId ?? 0;
              if (rawSeq > 0 && !seenSeqs.has(rawSeq)) {
                seenSeqs.add(rawSeq);
                if (rawSeq > lastSeq) lastSeq = rawSeq;
                handlers.onLines([
                  {
                    seq: rawSeq,
                    step_id: typeof parsed.step_id === "number" ? parsed.step_id : null,
                    logged_at: typeof parsed.logged_at === "string" ? parsed.logged_at : null,
                    text: asString(parsed.text),
                    script: typeof parsed.script === "string" ? parsed.script : undefined,
                  },
                ]);
              }
            } else if (kind === "result") {
              gotResult = true;
              const statusStr = asString(parsed.status) || (parsed.ok === true ? "ok" : "failed");
              handlers.onResult({
                status: statusStr,
                ok: Boolean(parsed.ok),
                exit_code: typeof parsed.exit_code === "number" ? parsed.exit_code : null,
                summary:
                  parsed.summary && typeof parsed.summary === "object"
                    ? (parsed.summary as Record<string, unknown>)
                    : undefined,
                text: typeof parsed.text === "string" ? parsed.text : null,
              });
            }
          } catch {
            // Ignore malformed keepalive fragments cleanly.
          }
        };

        while (!signal.aborted && !gotResult) {
          const { value, done } = await reader.read();
          if (done) {
            flushFrame();
            break;
          }
          buffer += decoder.decode(value, { stream: true });
          const rawLines = buffer.split(/\r?\n/);
          buffer = rawLines.pop() ?? "";
          const pendingLines: RunLineEvent[] = [];

          for (const rawLine of rawLines) {
            if (rawLine === "") {
              // Batch consecutive line frames parsed inside one chunk to avoid excess renders on 50k bursts.
              const prevLen = pendingLines.length;
              const trimmed = frameData.trim();
              if (trimmed && (frameEvent === "line" || trimmed.includes('"kind":"line"'))) {
                try {
                  const parsed = JSON.parse(trimmed) as Record<string, unknown>;
                  if (parsed.kind === "line" || frameEvent === "line") {
                    const rawSeq = typeof parsed.seq === "number" ? parsed.seq : frameId ?? 0;
                    frameEvent = "message";
                    frameId = null;
                    frameData = "";
                    if (rawSeq > 0 && !seenSeqs.has(rawSeq)) {
                      seenSeqs.add(rawSeq);
                      if (rawSeq > lastSeq) lastSeq = rawSeq;
                      pendingLines.push({
                        seq: rawSeq,
                        step_id: typeof parsed.step_id === "number" ? parsed.step_id : null,
                        logged_at: typeof parsed.logged_at === "string" ? parsed.logged_at : null,
                        text: asString(parsed.text),
                        script: typeof parsed.script === "string" ? parsed.script : undefined,
                      });
                    }
                    continue;
                  }
                } catch {
                  // Fall through to standard flushFrame
                }
              }
              if (prevLen === pendingLines.length) {
                if (pendingLines.length > 0) {
                  handlers.onLines(pendingLines.splice(0, pendingLines.length));
                }
                flushFrame();
              }
            } else if (rawLine.startsWith(":")) {
              continue;
            } else if (rawLine.startsWith("id:")) {
              const idNum = Number.parseInt(rawLine.slice(3).trim(), 10);
              if (Number.isFinite(idNum) && idNum > 0) {
                frameId = idNum;
              }
            } else if (rawLine.startsWith("event:")) {
              frameEvent = rawLine.slice(6).trim();
            } else if (rawLine.startsWith("data:")) {
              const piece = rawLine.slice(5).trim();
              frameData = frameData ? `${frameData}\n${piece}` : piece;
            }
          }
          if (pendingLines.length > 0) {
            handlers.onLines(pendingLines);
          }
        }

        if (gotResult) {
          handlers.onStatusChange("closed");
          return;
        }
        if (!signal.aborted) {
          shouldRetry = true;
        }
      }
    } catch {
      if (signal.aborted) return;
      shouldRetry = true;
    }

    if (!shouldRetry || signal.aborted) {
      return;
    }
    const backoffMs = Math.min(5000, baseDelayMs * Math.min(8, attempt));
    handlers.onStatusChange(
      "reconnecting",
      lastSeq > 0
        ? `Connection dropped — reconnecting from line #${lastSeq}...`
        : "Connection dropped — reconnecting...",
    );
    await sleepAbortable(backoffMs, signal);
  }
}
