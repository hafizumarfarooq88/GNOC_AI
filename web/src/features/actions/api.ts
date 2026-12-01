import type { GaiApiClient } from "@/api/client";
import type { components } from "@/api/schema";

export type WordPrefill = components["schemas"]["WordPrefill"];
export type DuplicateCheckResult = components["schemas"]["DuplicateCheckResult"];
export type ActionStartedResponse = components["schemas"]["ActionStartedResponse"];
export type FlowCheckRequest = components["schemas"]["FlowCheckRequest"];

export class ActionRequestError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ActionRequestError";
    this.status = status;
  }
}

export class DuplicateFcrError extends ActionRequestError {
  readonly existingFcrId: number | null;
  readonly existingSource: string | null;
  readonly existingRef: string | null;

  constructor(
    message: string,
    opts: {
      existingFcrId?: number | null;
      existingSource?: string | null;
      existingRef?: string | null;
    },
  ) {
    super(message, 409);
    this.name = "DuplicateFcrError";
    this.existingFcrId = opts.existingFcrId ?? null;
    this.existingSource = opts.existingSource ?? null;
    this.existingRef = opts.existingRef ?? null;
  }
}

async function parseErrorDetail(response: Response, errorBody: unknown): Promise<string> {
  if (errorBody && typeof errorBody === "object" && "detail" in errorBody) {
    const d = (errorBody as { detail?: unknown }).detail;
    if (typeof d === "string" && d.trim()) return d;
  }
  try {
    const raw = await response.text();
    if (raw) {
      const parsed = JSON.parse(raw) as { detail?: unknown };
      if (typeof parsed.detail === "string" && parsed.detail.trim()) return parsed.detail;
    }
  } catch {
    // Ignore non-JSON body
  }
  return `Request failed (HTTP ${response.status})`;
}

export async function previewWordFcr(
  client: GaiApiClient,
  wordFile: File,
): Promise<WordPrefill> {
  const formData = new FormData();
  formData.append("word_file", wordFile);

  const { data, error, response } = await client.POST("/api/v1/fcrs/preview-word", {
    body: formData as unknown as { word_file: string },
    bodySerializer: (body) => body as unknown as FormData,
  });
  if (!response.ok || !data) {
    const msg = await parseErrorDetail(response, error);
    throw new ActionRequestError(msg, response.status);
  }
  return data;
}

export async function checkDuplicateGnocCr(
  client: GaiApiClient,
  gnocCrNumber: string,
): Promise<DuplicateCheckResult> {
  const { data, error, response } = await client.GET("/api/v1/fcrs/check-duplicate", {
    params: { query: { gnoc_cr_number: gnocCrNumber } },
  });
  if (!response.ok || !data) {
    const msg = await parseErrorDetail(response, error);
    throw new ActionRequestError(msg, response.status);
  }
  return data;
}

export interface UploadApprovedFcrInput {
  wordFile: File;
  approvalEmails: File[];
  sdTicket: string;
  emailSubject: string;
  gcrNumber: string;
  gnocCrNumber: string;
  businessReason: string;
  ruleOwner: string;
  accessUntil?: string | null;
  notes?: string | null;
  summary?: string | null;
}

export async function uploadApprovedFcr(
  client: GaiApiClient,
  input: UploadApprovedFcrInput,
): Promise<ActionStartedResponse> {
  const formData = new FormData();
  formData.append("word_file", input.wordFile);
  for (const em of input.approvalEmails) {
    formData.append("approval_emails", em);
  }
  formData.append("sd_ticket", input.sdTicket.trim());
  formData.append("email_subject", input.emailSubject.trim());
  formData.append("gcr_number", input.gcrNumber.trim());
  formData.append("gnoc_cr_number", input.gnocCrNumber.trim());
  formData.append("business_reason", input.businessReason.trim());
  formData.append("rule_owner", input.ruleOwner.trim());
  if (input.accessUntil && input.accessUntil.trim()) {
    formData.append("access_until", input.accessUntil.trim());
  }
  if (input.notes && input.notes.trim()) {
    formData.append("notes", input.notes.trim());
  }
  if (input.summary && input.summary.trim()) {
    formData.append("summary", input.summary.trim());
  }

  const { data, error, response } = await client.POST("/api/v1/fcrs/upload", {
    body: formData as unknown as components["schemas"]["Body_upload_approved_fcr_api_v1_fcrs_upload_post"],
    bodySerializer: (body) => body as unknown as FormData,
  });

  if (response.status === 409) {
    const errObj = (error && typeof error === "object" ? error : {}) as Record<string, unknown>;
    const msg = await parseErrorDetail(response, error);
    throw new DuplicateFcrError(msg, {
      existingFcrId: typeof errObj.existing_fcr_id === "number" ? errObj.existing_fcr_id : null,
      existingSource: typeof errObj.existing_source === "string" ? errObj.existing_source : null,
      existingRef: typeof errObj.existing_ref === "string" ? errObj.existing_ref : null,
    });
  }

  if (!response.ok || !data) {
    const msg = await parseErrorDetail(response, error);
    throw new ActionRequestError(msg, response.status);
  }
  return data;
}

export async function rerunFcrAnalysis(
  client: GaiApiClient,
  fcrId: number,
): Promise<ActionStartedResponse> {
  const { data, error, response } = await client.POST("/api/v1/fcrs/{fcr_id}/analyse", {
    params: { path: { fcr_id: fcrId } },
  });
  if (!response.ok || !data) {
    const msg = await parseErrorDetail(response, error);
    throw new ActionRequestError(msg, response.status);
  }
  return data;
}

export async function syncDeviceNow(
  client: GaiApiClient,
  deviceId: number,
): Promise<ActionStartedResponse> {
  const { data, error, response } = await client.POST("/api/v1/devices/{device_id}/sync", {
    params: { path: { device_id: deviceId } },
  });
  if (!response.ok || !data) {
    const msg = await parseErrorDetail(response, error);
    throw new ActionRequestError(msg, response.status);
  }
  return data;
}

export async function runFlowCheck(
  client: GaiApiClient,
  body: FlowCheckRequest,
): Promise<ActionStartedResponse> {
  const { data, error, response } = await client.POST("/api/v1/flow-check", {
    body,
  });
  if (!response.ok || !data) {
    const msg = await parseErrorDetail(response, error);
    throw new ActionRequestError(msg, response.status);
  }
  return data;
}
