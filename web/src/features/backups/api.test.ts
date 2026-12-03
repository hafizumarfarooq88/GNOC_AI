import { describe, expect, it, vi } from "vitest";
import type { GaiApiClient } from "@/api/client";
import {
  BackupApiError,
  cancelBackupJob,
  createBackupSchedule,
  deleteBackupSchedule,
  downloadConfigVersion,
  downloadJobZip,
  downloadShowOutput,
  downloadVersionsZip,
  pauseBackupSchedule,
  resumeBackupSchedule,
  startBackupJob,
  updateBackupSchedule,
  updateCommandSet,
} from "./api";

function makeClient(status = 200, data: unknown = {}, blob = false) {
  const payload = blob ? new Blob(["ok"]) : data;
  const ok = status >= 200 && status < 300;
  const resp = new Response(blob ? "ok" : JSON.stringify(data), { status });
  const error = ok ? undefined : { detail: `Err ${status}` };
  const fn = vi.fn().mockResolvedValue({ data: payload, error, response: resp });
  return {
    GET: fn,
    POST: fn,
    PUT: fn,
    DELETE: fn,
  } as unknown as GaiApiClient;
}

describe("backups API helpers and error handling", () => {
  it("calls job, schedule, command-set, and download endpoints cleanly", async () => {
    Object.defineProperty(URL, "createObjectURL", {
      value: vi.fn(() => "blob:mock"),
      configurable: true,
    });
    Object.defineProperty(URL, "revokeObjectURL", {
      value: vi.fn(),
      configurable: true,
    });

    const client = makeClient(200, {
      id: 1,
      name: "nightly",
      kind: "config",
      selector: {},
      rrule: "RRULE:FREQ=DAILY;BYHOUR=2;BYMINUTE=0",
      tz: "UTC",
      enabled: true,
      active: true,
      version: 1,
      created_by: "alice",
      created_at: "2026-12-03T00:00:00Z",
      updated_at: "2026-12-03T00:00:00Z",
      commands: ["show version"],
      platform: "nxos",
    });

    await startBackupJob(client, { kind: "config", all: true });
    await cancelBackupJob(client, "10");
    await createBackupSchedule(client, {
      name: "s1",
      kind: "config",
      rrule: "RRULE:FREQ=DAILY;BYHOUR=2;BYMINUTE=0",
      tz: "UTC",
      selector: {},
    });
    await updateBackupSchedule(client, 1, { tz: "UTC" });
    await pauseBackupSchedule(client, 1);
    await resumeBackupSchedule(client, 1);
    await deleteBackupSchedule(client, 1);
    await updateCommandSet(client, 2, { commands: ["show version"] });

    const blobClient = makeClient(200, undefined, true);
    await downloadConfigVersion(blobClient, 5, "v5.cfg");
    await downloadShowOutput(blobClient, 6, "s6.txt");
    await downloadVersionsZip(blobClient, { all: true }, "all.zip");
    await downloadJobZip(blobClient, "10", "j10.zip");
  });

  it("raises BackupApiError with extracted detail on HTTP errors", async () => {
    const errClient = makeClient(409, {});
    await expect(cancelBackupJob(errClient, "1")).rejects.toBeInstanceOf(BackupApiError);
    await expect(pauseBackupSchedule(errClient, 1)).rejects.toThrow(/Err 409/);
    await expect(resumeBackupSchedule(errClient, 1)).rejects.toThrow(/Err 409/);
    await expect(deleteBackupSchedule(errClient, 1)).rejects.toThrow(/Err 409/);
    await expect(downloadVersionsZip(errClient, { all: true })).rejects.toThrow(/Err 409/);
    await expect(downloadJobZip(errClient, "1")).rejects.toThrow(/Err 409/);
  });
});
