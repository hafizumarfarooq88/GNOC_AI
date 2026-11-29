import type { ReactNode } from "react";
import { Lock, ShieldCheck, Users, Plug, Sliders, PowerOff } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/auth/rbac";
import { PageContainer } from "@/components/layout/PageContainer";
import { cn } from "@/lib/utils";

export interface AdminLayoutProps {
  activeSection?: "integrations";
  onNavigateIntegrations?: () => void;
  children: ReactNode;
}

const DISABLED_ADMIN_SECTIONS = [
  { id: "users", label: "Users and roles", note: "Phase 2", icon: Users },
  { id: "settings", label: "Settings", note: "Phase 2", icon: Sliders },
  { id: "kill-switch", label: "Kill switch", note: "Phase 4", icon: PowerOff },
] as const;

export function AdminLayout({
  activeSection = "integrations",
  onNavigateIntegrations,
  children,
}: AdminLayoutProps) {
  const { me } = useAuth();
  const canManage = hasPermission(me?.permissions ?? [], "admin.integrations_manage");

  return (
    <PageContainer className="py-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3">
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <ShieldCheck className="h-4 w-4 text-primary" aria-hidden="true" />
          <span className="font-semibold text-foreground">System Administration</span>
        </div>
        {!canManage && (
          <div
            role="status"
            className="inline-flex items-center gap-1.5 rounded-md border border-border bg-muted px-3 py-1 text-xs font-medium text-foreground"
          >
            <Lock className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
            <span>Read-only Auditor view — changes and credential writes are disabled.</span>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 gap-6 md:grid-cols-[220px_1fr]">
        <nav aria-label="Admin sections" className="space-y-1">
          <button
            type="button"
            onClick={onNavigateIntegrations}
            aria-current={activeSection === "integrations" ? "page" : undefined}
            className={cn(
              "flex w-full items-center justify-between rounded-md px-3 py-2 text-left text-sm font-medium transition-colors",
              activeSection === "integrations"
                ? "bg-primary text-primary-foreground"
                : "text-foreground hover:bg-accent",
            )}
          >
            <span className="flex items-center gap-2">
              <Plug className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>External Integrations</span>
            </span>
          </button>

          {DISABLED_ADMIN_SECTIONS.map((item) => {
            const Icon = item.icon;
            return (
              <div
                key={item.id}
                aria-disabled="true"
                className="flex items-center justify-between rounded-md px-3 py-2 text-sm text-muted-foreground"
              >
                <span className="flex items-center gap-2">
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                </span>
                <span className="text-[11px]">{item.note}</span>
              </div>
            );
          })}
        </nav>

        <div className="min-w-0 space-y-6">{children}</div>
      </div>
    </PageContainer>
  );
}
