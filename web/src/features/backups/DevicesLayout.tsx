import type { ReactNode } from "react";
import {
  Activity,
  BarChart3,
  CalendarClock,
  GitCompare,
  Server,
  Terminal,
} from "lucide-react";
import { PageContainer } from "@/components/layout/PageContainer";
import { cn } from "@/lib/utils";

export type DevicesTabId =
  | "inventory"
  | "backups"
  | "schedules"
  | "command-sets"
  | "compare"
  | "reports";

const DEVICE_TABS: ReadonlyArray<{
  id: DevicesTabId;
  label: string;
  path: string;
  icon: typeof Server;
}> = [
  { id: "inventory", label: "Inventory", path: "/devices", icon: Server },
  { id: "backups", label: "Backup jobs", path: "/devices/backups", icon: Activity },
  { id: "schedules", label: "Schedules", path: "/devices/schedules", icon: CalendarClock },
  { id: "command-sets", label: "Command sets", path: "/devices/command-sets", icon: Terminal },
  { id: "compare", label: "Compare", path: "/devices/compare", icon: GitCompare },
  { id: "reports", label: "Reports & Drift", path: "/devices/reports", icon: BarChart3 },
];

export interface DevicesLayoutProps {
  activeTab: DevicesTabId;
  title: string;
  description: string;
  onNavigate?: (path: string) => void;
  actions?: ReactNode;
  children: ReactNode;
}

export function DevicesLayout({
  activeTab,
  title,
  description,
  onNavigate,
  actions,
  children,
}: DevicesLayoutProps) {
  return (
    <PageContainer className="py-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-foreground">{title}</h1>
          <p className="mt-1 text-sm text-muted-foreground">{description}</p>
        </div>
        {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
      </div>

      <nav
        aria-label="Devices sections"
        className="flex flex-wrap items-center gap-1 border-b border-border pb-2"
      >
        {DEVICE_TABS.map((tab) => {
          const Icon = tab.icon;
          const active = tab.id === activeTab;
          return (
            <a
              key={tab.id}
              href={tab.path}
              aria-current={active ? "page" : undefined}
              onClick={(ev) => {
                if (onNavigate) {
                  ev.preventDefault();
                  onNavigate(tab.path);
                }
              }}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                active
                  ? "bg-primary text-primary-foreground"
                  : "text-foreground hover:bg-accent hover:text-accent-foreground",
              )}
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{tab.label}</span>
            </a>
          );
        })}
      </nav>

      {children}
    </PageContainer>
  );
}
