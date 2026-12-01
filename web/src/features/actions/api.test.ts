import { describe, expect, it, vi } from "vitest";
import type { GaiApiClient } from "@/api/client";
import {
  ActionRequestError,
  DuplicateFcrError,
  checkDuplicateGnocCr,
  previewWordFcr,
  rerunFcrAnalysis,
  runFlowCheck,
  syncDeviceNow,
  uploadApprovedFcr,
} from "./api";

const started = { run_id: "r1", workflow_id: "script-r1", channel: "gai:run:r1" };

function ok(data: unknown) {
  return { data, error: undefined, response: new Response(null, { status: 200 }) };
}

function fail(status: number, error: unknown, body = "") {
  return { data: undefined, error, response: new Response(body || null, { status }) };
}

type PostOptions = { body: FormData; bodySerializer: (b: FormData) => FormData };

function postOptions(c: GaiApiClient): PostOptions {
  const [first] = (c.POST as unknown as { mock: { calls: [string, PostOptions][] } }).mock.calls;
  if (!first) throw new Error("POST was not called");
  return first[1];
}

function client(get: unknown, post: unknown): GaiApiClient {
  return {
    GET: vi.fn().mockResolvedValue(get),
    POST: vi.fn().mockResolvedValue(post),
  } as unknown as GaiApiClient;
}

const word = new File(["PK"], "fcr.docx");
const email = new File(["From: a"], "hod.eml");

const uploadInput = {
  wordFile: word,
  approvalEmails: [email, email],
  sdTicket: " SD-1 ",
  emailSubject: " Approved ",
  gcrNumber: "GCR-1",
  gnocCrNumber: "GNOC-CR-1",
  businessReason: "Onboarding",
  ruleOwner: "Web Owner",
  accessUntil: " 2027-01-31 ",
  notes: " window ",
  summary: " Partner API ",
};

describe("actions api client", () => {
  it("returns data on success for every action", async () => {
    const c = client(ok({ duplicate: false }), ok(started));
    await expect(previewWordFcr(client(ok({}), ok({ summary: "x" })), word)).resolves.toEqual({ summary: "x" });
    await expect(checkDuplicateGnocCr(c, "GNOC-CR-1")).resolves.toEqual({ duplicate: false });
    await expect(rerunFcrAnalysis(c, 7)).resolves.toEqual(started);
    await expect(syncDeviceNow(c, 3)).resolves.toEqual(started);
    await expect(
      runFlowCheck(c, { source: "192.0.2.10", destination: "198.51.100.20", service: "tcp/443", device_id: 3 }),
    ).resolves.toEqual(started);
  });

  it("sends trimmed form fields and every approval email on upload", async () => {
    const c = client(ok({}), ok(started));
    await uploadApprovedFcr(c, uploadInput);
    expect(c.POST).toHaveBeenCalledWith("/api/v1/fcrs/upload", expect.anything());
    const opts = postOptions(c);
    const form = opts.body;
    expect(opts.bodySerializer(form)).toBe(form);
    expect(form.getAll("approval_emails")).toHaveLength(2);
    expect(form.get("sd_ticket")).toBe("SD-1");
    expect(form.get("access_until")).toBe("2027-01-31");
    expect(form.get("notes")).toBe("window");
    expect(form.get("summary")).toBe("Partner API");
  });

  it("leaves optional upload fields out when blank", async () => {
    const c = client(ok({}), ok(started));
    await uploadApprovedFcr(c, { ...uploadInput, accessUntil: " ", notes: null, summary: undefined });
    const form = postOptions(c).body;
    expect(form.has("access_until")).toBe(false);
    expect(form.has("notes")).toBe(false);
    expect(form.has("summary")).toBe(false);
  });

  it("raises a duplicate error with the existing FCR on 409", async () => {
    const c = client(
      ok({}),
      fail(409, { detail: "GNOC CR exists", existing_fcr_id: 12, existing_source: "jira", existing_ref: "GNOC-1" }),
    );
    const err = await uploadApprovedFcr(c, uploadInput).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DuplicateFcrError);
    expect(err).toMatchObject({ status: 409, message: "GNOC CR exists", existingFcrId: 12, existingSource: "jira" });
  });

  it("keeps duplicate fields null when the 409 body has none", async () => {
    const c = client(ok({}), fail(409, "text"));
    const err = (await uploadApprovedFcr(c, uploadInput).catch((e: unknown) => e)) as DuplicateFcrError;
    expect(err.existingFcrId).toBeNull();
    expect(err.existingRef).toBeNull();
  });

  it("uses the API detail, then the raw JSON body, then the HTTP status as the message", async () => {
    const withDetail = client(fail(422, { detail: "Bad file" }), fail(413, { detail: "Too large" }));
    await expect(checkDuplicateGnocCr(withDetail, "x")).rejects.toMatchObject({ message: "Bad file", status: 422 });
    await expect(previewWordFcr(withDetail, word)).rejects.toMatchObject({ message: "Too large", status: 413 });
    await expect(uploadApprovedFcr(withDetail, uploadInput)).rejects.toBeInstanceOf(ActionRequestError);

    const rawBody = client(ok({}), fail(409, undefined, JSON.stringify({ detail: "Device busy (bob)" })));
    await expect(syncDeviceNow(rawBody, 1)).rejects.toMatchObject({ message: "Device busy (bob)" });

    const noBody = client(ok({}), fail(500, undefined, "<html>oops</html>"));
    await expect(rerunFcrAnalysis(noBody, 1)).rejects.toMatchObject({ message: "Request failed (HTTP 500)" });
    await expect(
      runFlowCheck(client(ok({}), fail(502, undefined)), {
        source: "any",
        destination: "any",
        service: "tcp/22",
        device_id: 1,
      }),
    ).rejects.toMatchObject({ message: "Request failed (HTTP 502)" });
  });
});
