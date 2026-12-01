import { useEffect, useState, type FormEvent } from "react";
import { AlertCircle, ArrowLeft, FileText, Trash2, Upload } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { ErrorState } from "@/components/StateViews";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  ActionRequestError,
  DuplicateFcrError,
  checkDuplicateGnocCr,
  previewWordFcr,
  uploadApprovedFcr,
  type DuplicateCheckResult,
  type WordPrefill,
} from "./api";

const MAX_WORD_BYTES = 10 * 1024 * 1024;
const MAX_EMAIL_BYTES = 25 * 1024 * 1024;
const SD_TICKET_RE = /^[A-Z][A-Z0-9]+-[0-9]+$/;

export interface FcrUploadPageProps {
  onBack: () => void;
  onRunStarted: (fcrId: number | null, runId: string) => void;
  onSelectFcr: (fcrId: number) => void;
}

export function FcrUploadPage({ onBack, onRunStarted, onSelectFcr }: FcrUploadPageProps) {
  const { apiClient, me } = useAuth();
  const canSubmit = hasPermission(me?.permissions ?? [], "fcr.submit");

  const [wordFile, setWordFile] = useState<File | null>(null);
  const [wordPreview, setWordPreview] = useState<WordPrefill | null>(null);
  const [wordError, setWordError] = useState<string | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);

  const [sdTicket, setSdTicket] = useState("");
  const [emailSubject, setEmailSubject] = useState("");
  const [gcrNumber, setGcrNumber] = useState("");
  const [gnocCrNumber, setGnocCrNumber] = useState("");

  const [duplicateInfo, setDuplicateInfo] = useState<DuplicateCheckResult | null>(null);
  const [approvalEmails, setApprovalEmails] = useState<File[]>([]);
  const [emailError, setEmailError] = useState<string | null>(null);

  const [businessReason, setBusinessReason] = useState("");
  const [ruleOwner, setRuleOwner] = useState("");
  const [permanentAccess, setPermanentAccess] = useState(false);
  const [accessUntil, setAccessUntil] = useState("");
  const [notes, setNotes] = useState("");

  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const trimmed = gnocCrNumber.trim();
    if (!apiClient || !canSubmit || !trimmed) {
      return;
    }
    let active = true;
    const timer = window.setTimeout(() => {
      void checkDuplicateGnocCr(apiClient, trimmed)
        .then((res) => {
          if (active) setDuplicateInfo(res.duplicate ? res : null);
        })
        .catch(() => {
          if (active) setDuplicateInfo(null);
        });
    }, 200);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [apiClient, canSubmit, gnocCrNumber]);

  const handleWordFileChange = async (file: File | null) => {
    setWordError(null);
    setWordPreview(null);
    setWordFile(file);
    if (!file) return;

    if (!file.name.toLowerCase().endsWith(".docx")) {
      setWordError("File must be a Word .docx document.");
      return;
    }
    if (file.size > MAX_WORD_BYTES) {
      setWordError(`Word .docx '${file.name}' exceeds the 10 MB maximum upload size.`);
      return;
    }
    if (!apiClient) return;

    setPreviewLoading(true);
    try {
      const prefill = await previewWordFcr(apiClient, file);
      setWordPreview(prefill);
      if (prefill.business_reason && !businessReason.trim()) {
        setBusinessReason(prefill.business_reason);
      }
      if (prefill.rule_owner && !ruleOwner.trim()) {
        setRuleOwner(prefill.rule_owner);
      }
      if (prefill.access_until && !accessUntil.trim() && !permanentAccess) {
        setAccessUntil(prefill.access_until);
      }
    } catch (err) {
      setWordError(
        err instanceof Error ? err.message : "Uploaded Word .docx could not be validated.",
      );
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleEmailsChange = (fileList: FileList | null) => {
    setEmailError(null);
    if (!fileList || fileList.length === 0) return;

    const accepted: File[] = [];
    for (const f of Array.from(fileList)) {
      const lower = f.name.toLowerCase();
      if (!lower.endsWith(".msg") && !lower.endsWith(".eml") && !lower.endsWith(".pdf")) {
        setEmailError(`Approval email '${f.name}' must be a .msg, .eml, or .pdf file.`);
        return;
      }
      if (f.size > MAX_EMAIL_BYTES) {
        setEmailError(`Approval email '${f.name}' exceeds the 25 MB maximum upload size.`);
        return;
      }
      accepted.push(f);
    }
    setApprovalEmails((prev) => [...prev, ...accepted]);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitError(null);
    if (!apiClient) return;

    if (!wordFile || wordError) {
      setSubmitError(wordError || "Please select a valid Word .docx FCR file.");
      return;
    }
    if (!SD_TICKET_RE.test(sdTicket.trim())) {
      setSubmitError("Service Desk ticket must match a format like SD-1234.");
      return;
    }
    if (!emailSubject.trim() || emailSubject.trim().length > 500) {
      setSubmitError("Approval email subject is required (max 500 characters).");
      return;
    }
    if (!gcrNumber.trim() || !gnocCrNumber.trim()) {
      setSubmitError("GCR number and GNOC CR number are both required.");
      return;
    }
    if (duplicateInfo?.duplicate && duplicateInfo.existing_fcr_id) {
      setSubmitError(
        `GNOC CR '${gnocCrNumber.trim()}' already exists as FCR #${duplicateInfo.existing_fcr_id}.`,
      );
      return;
    }
    if (approvalEmails.length === 0) {
      setSubmitError("Attach at least one approval email (.msg, .eml, or .pdf).");
      return;
    }
    if (!businessReason.trim() || !ruleOwner.trim()) {
      setSubmitError("Business reason and rule owner are both required.");
      return;
    }
    if (!permanentAccess && accessUntil.trim()) {
      const todayUtc = new Date().toISOString().slice(0, 10);
      if (accessUntil.trim() <= todayUtc) {
        setSubmitError("Access needed until must be strictly after today (UTC), or select Permanent.");
        return;
      }
    }

    setSubmitting(true);
    try {
      const started = await uploadApprovedFcr(apiClient, {
        wordFile,
        approvalEmails,
        sdTicket,
        emailSubject,
        gcrNumber,
        gnocCrNumber,
        businessReason,
        ruleOwner,
        accessUntil: permanentAccess ? null : accessUntil || null,
        notes: notes || null,
        summary: wordPreview?.summary ?? null,
      });
      onRunStarted(started.fcr_id ?? null, started.run_id);
    } catch (err) {
      if (err instanceof DuplicateFcrError) {
        setDuplicateInfo({
          duplicate: true,
          existing_fcr_id: err.existingFcrId,
          existing_source: err.existingSource,
          existing_ref: err.existingRef,
          existing_gnoc_cr_number: gnocCrNumber.trim(),
        });
        setSubmitError(err.message);
      } else if (err instanceof ActionRequestError || err instanceof Error) {
        setSubmitError(err.message);
      } else {
        setSubmitError("Upload failed.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  if (!canSubmit) {
    return (
      <PageContainer>
        <ErrorState
          title="Permission denied"
          description="Your role requires fcr.submit permission to upload an approved FCR."
        />
      </PageContainer>
    );
  }

  return (
    <PageContainer>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Button type="button" variant="outline" size="sm" onClick={onBack}>
          <ArrowLeft className="mr-1.5 h-4 w-4" aria-hidden="true" />
          Back to FCRs
        </Button>
      </div>

      <div className="space-y-1">
        <h1 className="text-2xl font-bold tracking-tight">Upload Approved FCR</h1>
        <p className="text-sm text-muted-foreground">
          Submit a Word FCR (.docx) with SD ticket, GCR, GNOC CR, and approval emails to start
          read-only firewall analysis.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-lg">
            <Upload className="h-5 w-5 text-primary" aria-hidden="true" />
            Approved FCR Intake Form
          </CardTitle>
          <CardDescription>
            Word files are validated for macros and external links (max 10 MB); approval emails may
            be .msg, .eml, or .pdf (max 25 MB each).
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form className="space-y-5" onSubmit={(e) => void handleSubmit(e)}>
            <div className="space-y-1.5">
              <Label htmlFor="upload-word-file">Word FCR (.docx) *</Label>
              <Input
                id="upload-word-file"
                type="file"
                accept=".docx"
                onChange={(e) => void handleWordFileChange(e.target.files?.[0] ?? null)}
              />
              {previewLoading ? (
                <p className="text-xs text-muted-foreground">Validating .docx and extracting fields...</p>
              ) : null}
              {wordPreview ? (
                <p className="text-xs text-foreground">
                  Detected {wordPreview.fcr_number || "FCR"} · {wordPreview.flow_count ?? 0} flow(s)
                  {wordPreview.requester ? ` · Requester: ${wordPreview.requester}` : ""}
                </p>
              ) : null}
              {wordError ? (
                <p role="alert" className="text-xs font-medium text-destructive">
                  {wordError}
                </p>
              ) : null}
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <div className="space-y-1.5">
                <Label htmlFor="upload-sd-ticket">Service Desk ticket *</Label>
                <Input
                  id="upload-sd-ticket"
                  placeholder="SD-1234"
                  value={sdTicket}
                  onChange={(e) => setSdTicket(e.target.value)}
                  required
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="upload-gcr-number">GCR number *</Label>
                <Input
                  id="upload-gcr-number"
                  placeholder="GCR-2026-1001"
                  value={gcrNumber}
                  onChange={(e) => setGcrNumber(e.target.value)}
                  required
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="upload-gnoc-cr">GNOC CR number *</Label>
                <Input
                  id="upload-gnoc-cr"
                  placeholder="GNOC-CR-2026-1001"
                  value={gnocCrNumber}
                  onChange={(e) => {
                    const val = e.target.value;
                    setGnocCrNumber(val);
                    if (!val.trim()) setDuplicateInfo(null);
                  }}
                  required
                />
              </div>
            </div>

            {duplicateInfo?.duplicate ? (
              <div
                role="alert"
                className="flex items-start gap-2.5 rounded-md border border-destructive bg-card p-3 text-sm text-foreground"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" aria-hidden="true" />
                <div>
                  <p className="font-semibold">
                    Duplicate GNOC CR ({duplicateInfo.existing_gnoc_cr_number})
                  </p>
                  <p className="text-xs text-muted-foreground">
                    Already exists as FCR #{duplicateInfo.existing_fcr_id} (
                    {duplicateInfo.existing_source}).{" "}
                    {duplicateInfo.existing_fcr_id ? (
                      <a
                        href={`/changes/${duplicateInfo.existing_fcr_id}`}
                        onClick={(ev) => {
                          ev.preventDefault();
                          if (duplicateInfo.existing_fcr_id) {
                            onSelectFcr(duplicateInfo.existing_fcr_id);
                          }
                        }}
                        className="font-semibold text-primary underline underline-offset-2 dark:text-sky-300"
                      >
                        Open existing FCR #{duplicateInfo.existing_fcr_id}
                      </a>
                    ) : null}
                  </p>
                </div>
              </div>
            ) : null}

            <div className="space-y-1.5">
              <Label htmlFor="upload-email-subject">Approval email subject *</Label>
              <Input
                id="upload-email-subject"
                maxLength={500}
                placeholder="RE: Approved firewall access for partner API"
                value={emailSubject}
                onChange={(e) => setEmailSubject(e.target.value)}
                required
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="upload-approval-emails">
                Approval emails (.msg, .eml, .pdf — 1 or more) *
              </Label>
              <Input
                id="upload-approval-emails"
                type="file"
                accept=".msg,.eml,.pdf"
                multiple
                onChange={(e) => {
                  handleEmailsChange(e.target.files);
                  e.target.value = "";
                }}
              />
              {emailError ? (
                <p role="alert" className="text-xs font-medium text-destructive">
                  {emailError}
                </p>
              ) : null}
              {approvalEmails.length > 0 ? (
                <ul className="space-y-1 rounded-md border p-2 text-xs">
                  {approvalEmails.map((em, idx) => (
                    <li
                      key={`${em.name}-${idx}`}
                      className="flex items-center justify-between gap-2 py-0.5"
                    >
                      <span className="flex items-center gap-1.5 font-mono">
                        <FileText className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                        {em.name} ({Math.max(1, Math.round(em.size / 1024))} KB)
                      </span>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        aria-label={`Remove ${em.name}`}
                        onClick={() =>
                          setApprovalEmails((prev) => prev.filter((_, i) => i !== idx))
                        }
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </Button>
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="upload-business-reason">Business reason *</Label>
                <Input
                  id="upload-business-reason"
                  placeholder="Why is this firewall rule needed?"
                  value={businessReason}
                  onChange={(e) => setBusinessReason(e.target.value)}
                  required
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="upload-rule-owner">Rule owner *</Label>
                <Input
                  id="upload-rule-owner"
                  placeholder="Application owner / team"
                  value={ruleOwner}
                  onChange={(e) => setRuleOwner(e.target.value)}
                  required
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="upload-access-until">Access needed until</Label>
                <Input
                  id="upload-access-until"
                  type="date"
                  disabled={permanentAccess}
                  value={permanentAccess ? "" : accessUntil}
                  onChange={(e) => setAccessUntil(e.target.value)}
                />
                <label className="flex items-center gap-2 text-xs text-muted-foreground">
                  <input
                    type="checkbox"
                    checked={permanentAccess}
                    onChange={(e) => setPermanentAccess(e.target.checked)}
                  />
                  Permanent access (no expiry date)
                </label>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="upload-notes">Notes (optional)</Label>
                <textarea
                  id="upload-notes"
                  rows={2}
                  className="flex w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  placeholder="Maintenance window or reviewer context..."
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                />
              </div>
            </div>

            {submitError ? (
              <div
                role="alert"
                className="flex items-start gap-2.5 rounded-md border border-destructive bg-card p-3 text-sm text-foreground"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" aria-hidden="true" />
                <p>{submitError}</p>
              </div>
            ) : null}

            <div className="flex flex-wrap items-center justify-end gap-2 border-t pt-4">
              <Button type="button" variant="outline" onClick={onBack}>
                Cancel
              </Button>
              <Button
                type="submit"
                disabled={submitting || previewLoading || Boolean(duplicateInfo?.duplicate)}
              >
                <Upload className="mr-1.5 h-4 w-4" aria-hidden="true" />
                {submitting ? "Submitting..." : "Submit and run analysis"}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </PageContainer>
  );
}
