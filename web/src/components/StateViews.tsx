import { AlertCircle, Inbox, Loader2, ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export function LoadingState({ label = "Loading..." }: { label?: string }) {
  return (
    <Card className="mx-auto max-w-xl" role="status" aria-live="polite">
      <CardContent className="flex items-center gap-3 py-8">
        <Loader2 className="h-5 w-5 animate-spin text-primary" aria-hidden="true" />
        <p className="text-sm font-medium text-foreground">{label}</p>
      </CardContent>
    </Card>
  );
}

export function EmptyState({
  title,
  description,
  actionLabel,
  onAction,
}: {
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <Card className="mx-auto max-w-xl">
      <CardHeader>
        <div className="flex items-center gap-2.5">
          <Inbox className="h-5 w-5 text-muted-foreground" aria-hidden="true" />
          <CardTitle className="text-lg">{title}</CardTitle>
        </div>
        <CardDescription>{description}</CardDescription>
      </CardHeader>
      {actionLabel && onAction ? (
        <CardContent>
          <Button onClick={onAction}>{actionLabel}</Button>
        </CardContent>
      ) : null}
    </Card>
  );
}

export function ErrorState({
  title,
  description,
  onRetry,
}: {
  title: string;
  description: string;
  onRetry?: () => void;
}) {
  return (
    <Card className="mx-auto max-w-xl" role="alert">
      <CardHeader>
        <div className="flex items-center gap-2.5">
          <AlertCircle className="h-5 w-5 text-destructive" aria-hidden="true" />
          <CardTitle className="text-lg">{title}</CardTitle>
        </div>
        <CardDescription>{description}</CardDescription>
      </CardHeader>
      {onRetry ? (
        <CardContent>
          <Button variant="outline" onClick={onRetry}>
            Retry
          </Button>
        </CardContent>
      ) : null}
    </Card>
  );
}

export function ForbiddenState({
  username,
  roles,
  onGoHome,
  onSignOut,
}: {
  username?: string;
  roles: readonly string[];
  onGoHome?: () => void;
  onSignOut: () => void;
}) {
  const hasNoRole = roles.length === 0;
  return (
    <Card className="mx-auto max-w-xl">
      <CardHeader>
        <div className="flex items-center gap-2.5">
          <ShieldAlert className="h-5 w-5 text-destructive" aria-hidden="true" />
          <h1 className="text-xl font-semibold leading-none tracking-tight">403 — Access denied</h1>
        </div>
        <CardDescription>
          {hasNoRole
            ? `Your account${username ? ` (${username})` : ""} is signed in but is not assigned to any GAI role group.`
            : `Your current role does not grant permission to view this page${username ? ` (${username})` : ""}.`}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <p className="text-sm text-muted-foreground">
          {hasNoRole
            ? "Ask a GAI administrator to assign your Keycloak role using gaictl user-add or your corporate directory group, then sign out and sign in again."
            : "Return to the portal home page or sign in with an account that holds the required role."}
        </p>
        <div className="flex flex-wrap gap-3">
          {onGoHome && !hasNoRole ? (
            <Button onClick={onGoHome}>Return home</Button>
          ) : null}
          <Button variant="outline" onClick={onSignOut}>
            Sign out
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
