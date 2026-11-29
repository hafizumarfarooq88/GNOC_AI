import { Shield } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export function SignInPage({
  envLabel,
  onSignIn,
}: {
  envLabel: "LAB" | "PROD";
  onSignIn: () => void;
}) {
  return (
    <main
      id="main-content"
      className="flex min-h-screen flex-col items-center justify-center bg-background px-4 py-12 text-foreground"
    >
      <Card className="w-full max-w-md shadow-sm">
        <CardHeader className="space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <span className="flex h-8 w-8 items-center justify-center rounded bg-brand-red text-white">
                <Shield className="h-4 w-4" aria-hidden="true" />
              </span>
              <span className="text-lg font-black tracking-tight text-foreground">GAI Portal</span>
            </div>
            <span className="rounded border bg-secondary px-2 py-0.5 font-mono text-xs font-bold uppercase text-secondary-foreground">
              {envLabel}
            </span>
          </div>
          <CardTitle className="text-xl">Sign in to GNOC AI Agent</CardTitle>
          <CardDescription>
            Authenticate with your Keycloak account and MFA device. Tokens stay in memory for this
            session only.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <Button type="button" className="w-full" onClick={onSignIn}>
            Sign in with Keycloak
          </Button>
          <p className="text-xs text-muted-foreground">
            Protected by OIDC Authorization Code + PKCE (S256).
          </p>
        </CardContent>
      </Card>
    </main>
  );
}
