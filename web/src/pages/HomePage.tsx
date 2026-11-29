import { Activity, Clock, FolderCheck, Network, ShieldCheck } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { getRoleLabel } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export function HomePage({ onNavigate }: { onNavigate: (path: string) => void }) {
  const { me, config } = useAuth();
  const roleLabel = getRoleLabel(me?.roles ?? []);

  return (
    <PageContainer>
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-foreground">
            GNOC Firewall Change Portal
          </h1>
          <p className="text-sm text-muted-foreground">
            Signed in as <span className="font-semibold text-foreground">{me?.username}</span> (
            {roleLabel}) in {config?.envLabel ?? "LAB"}.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge status="ok" />
          <Button variant="outline" size="sm" onClick={() => onNavigate("/about")}>
            System status
          </Button>
        </div>
      </div>

      <section aria-label="Changes overview">
        <h2 className="mb-3 text-xs font-bold uppercase tracking-wider text-muted-foreground">
          Changes (Phase 1–2)
        </h2>
        <div className="grid grid-cols-2 gap-3.5 lg:grid-cols-4">
          <Card className="p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                FCRs this week
              </span>
              <span className="rounded-md bg-brand-steelBlue-light p-1.5 text-brand-steelBlue-dark dark:bg-blue-950 dark:text-blue-300">
                <FolderCheck className="h-4 w-4" aria-hidden="true" />
              </span>
            </div>
            <div className="mt-2 font-mono text-2xl font-black text-foreground">0</div>
            <p className="mt-1 text-xs text-muted-foreground">Intake arrives in Phase 1</p>
          </Card>

          <Card className="p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                Already allowed
              </span>
              <span className="rounded-md bg-brand-teal-light p-1.5 text-brand-teal-dark dark:bg-teal-950 dark:text-teal-300">
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              </span>
            </div>
            <div className="mt-2 font-mono text-2xl font-black text-foreground">—</div>
            <p className="mt-1 text-xs text-muted-foreground">Packet-tracer proof in Phase 1</p>
          </Card>

          <Card className="p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                Pending review
              </span>
              <span className="rounded-md bg-brand-steelBlue-light p-1.5 text-brand-steelBlue-dark dark:bg-blue-950 dark:text-blue-300">
                <Clock className="h-4 w-4" aria-hidden="true" />
              </span>
            </div>
            <div className="mt-2 font-mono text-2xl font-black text-foreground">0</div>
            <p className="mt-1 text-xs text-muted-foreground">Approvals arrive in Phase 2</p>
          </Card>

          <Card className="p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
                Devices tracked
              </span>
              <span className="rounded-md bg-brand-teal-light p-1.5 text-brand-teal-dark dark:bg-teal-950 dark:text-teal-300">
                <Network className="h-4 w-4" aria-hidden="true" />
              </span>
            </div>
            <div className="mt-2 font-mono text-2xl font-black text-foreground">—</div>
            <p className="mt-1 text-xs text-muted-foreground">Backups & IPAM arrive in Phase 3</p>
          </Card>
        </div>
      </section>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Activity className="h-5 w-5 text-brand-deepBlue dark:text-sky-300" aria-hidden="true" />
            <CardTitle className="text-lg">Platform foundation active (Phase 0)</CardTitle>
          </div>
          <CardDescription>
            Authentication, role-based navigation, dark mode, command palette (Ctrl+K), and design
            system tokens are active. Feature screens populate in Phases 1–3b.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-2">
          <StatusBadge status="In review" />
          <StatusBadge status="Scheduled" />
          <StatusBadge status="Implemented" />
          <StatusBadge status="Pending implementation" />
        </CardContent>
      </Card>
    </PageContainer>
  );
}
