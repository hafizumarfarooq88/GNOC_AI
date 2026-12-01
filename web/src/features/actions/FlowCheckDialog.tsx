import { useState, type FormEvent } from "react";
import { AlertCircle, Search } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { runFlowCheck } from "./api";

export interface FlowCheckDialogProps {
  deviceId: number;
  deviceName: string;
  onRunStarted: (runId: string) => void;
  onClose?: () => void;
}

export function FlowCheckDialog({
  deviceId,
  deviceName,
  onRunStarted,
  onClose,
}: FlowCheckDialogProps) {
  const { apiClient } = useAuth();
  const [source, setSource] = useState("");
  const [destination, setDestination] = useState("");
  const [service, setService] = useState("tcp/443");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!apiClient) return;
    if (!source.trim() || !destination.trim() || !service.trim()) {
      setError("Source, destination, and service are all required.");
      return;
    }
    setSubmitting(true);
    try {
      const started = await runFlowCheck(apiClient, {
        source: source.trim(),
        destination: destination.trim(),
        service: service.trim(),
        device_id: deviceId,
      });
      onRunStarted(started.run_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Flow check could not be started.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-lg">
          <Search className="h-5 w-5 text-primary" aria-hidden="true" />
          Check One Flow on {deviceName}
        </CardTitle>
        <CardDescription>
          Runs read-only ASA ACL &amp; route lookup against the latest collected discovery.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form className="space-y-4" onSubmit={(e) => void handleSubmit(e)}>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label htmlFor="flow-check-src">Source IP / CIDR *</Label>
              <Input
                id="flow-check-src"
                placeholder="192.0.2.10"
                value={source}
                onChange={(e) => setSource(e.target.value)}
                required
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="flow-check-dst">Destination IP / CIDR *</Label>
              <Input
                id="flow-check-dst"
                placeholder="198.51.100.20"
                value={destination}
                onChange={(e) => setDestination(e.target.value)}
                required
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="flow-check-svc">Service / port *</Label>
              <Input
                id="flow-check-svc"
                placeholder="tcp/443 or HTTPS"
                value={service}
                onChange={(e) => setService(e.target.value)}
                required
              />
            </div>
          </div>

          {error ? (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-md border border-destructive bg-card p-3 text-sm text-foreground"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" aria-hidden="true" />
              <p>{error}</p>
            </div>
          ) : null}

          <div className="flex flex-wrap items-center justify-end gap-2">
            {onClose ? (
              <Button type="button" variant="outline" size="sm" onClick={onClose}>
                Cancel
              </Button>
            ) : null}
            <Button type="submit" size="sm" disabled={submitting}>
              {submitting ? "Checking..." : "Run flow check"}
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
