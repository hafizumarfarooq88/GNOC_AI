import { Bell, ChevronDown, HelpCircle, Info, LogOut, Menu, Moon, Search, Shield, Sun } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { getNavItemsForPermissions, getRoleLabel } from "@/auth/rbac";
import { useTheme } from "@/auth/theme";
import { cn } from "@/lib/utils";

export interface TopBarProps {
  envLabel: "LAB" | "PROD";
  username: string;
  roles: readonly string[];
  permissions: readonly string[];
  currentPath: string;
  onNavigate: (path: string) => void;
  onOpenCommandPalette: () => void;
  onOpenShortcuts: () => void;
  onSignOut: () => void;
}

function isPathActive(currentPath: string, itemPath: string): boolean {
  if (itemPath === "/") {
    return currentPath === "/";
  }
  return currentPath === itemPath || currentPath.startsWith(`${itemPath}/`);
}

export function TopBar({
  envLabel,
  username,
  roles,
  permissions,
  currentPath,
  onNavigate,
  onOpenCommandPalette,
  onOpenShortcuts,
  onSignOut,
}: TopBarProps) {
  const { theme, toggleTheme } = useTheme();
  const navItems = getNavItemsForPermissions(permissions);
  const roleLabel = getRoleLabel(roles);

  return (
    <header className="sticky top-0 z-40 border-b border-brand-charcoal-light bg-brand-charcoal text-white">
      <div className="mx-auto flex h-14 max-w-7xl items-center justify-between gap-3 px-4 sm:px-6 lg:px-8">
        <div className="flex items-center gap-4">
          <button
            type="button"
            onClick={() => onNavigate("/")}
            className="flex items-center gap-2 rounded-md px-1.5 py-1 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white"
          >
            <span className="flex h-7 w-7 items-center justify-center rounded bg-brand-red text-white">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </span>
            <span className="text-base font-black tracking-tight text-white">GAI</span>
            <span className="rounded border border-zinc-500 bg-brand-charcoal-light px-1.5 py-0.5 font-mono text-[11px] font-bold uppercase tracking-wider text-white">
              {envLabel}
            </span>
          </button>

          <nav aria-label="Primary navigation" className="hidden items-center gap-1 lg:flex">
            {navItems.map((item) => {
              const active = isPathActive(currentPath, item.path);
              if (!item.children) {
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => onNavigate(item.path)}
                    className={cn(
                      "flex h-14 items-center gap-1.5 border-b-2 px-3 text-sm font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white",
                      active
                        ? "border-brand-red text-white"
                        : "border-transparent text-zinc-200 hover:text-white",
                    )}
                  >
                    <span>{item.label}</span>
                    {item.id === "queue" ? (
                      <span className="rounded-full bg-brand-charcoal-light px-1.5 py-0.5 font-mono text-[11px] text-white">
                        0
                      </span>
                    ) : null}
                  </button>
                );
              }
              return (
                <DropdownMenu key={item.id}>
                  <DropdownMenuTrigger asChild>
                    <button
                      type="button"
                      className={cn(
                        "flex h-14 items-center gap-1 border-b-2 px-3 text-sm font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white",
                        active
                          ? "border-brand-red text-white"
                          : "border-transparent text-zinc-200 hover:text-white",
                      )}
                    >
                      <span>{item.label}</span>
                      <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="start" className="w-60">
                    {item.children.map((child) => (
                      <DropdownMenuItem
                        key={child.id}
                        onSelect={() => onNavigate(child.path)}
                        className="flex items-center justify-between gap-2"
                      >
                        <span className={child.phaseNote ? "text-muted-foreground" : "text-foreground"}>
                          {child.label}
                        </span>
                        {child.phaseNote ? (
                          <span className="text-[11px] text-muted-foreground">
                            {child.phaseNote}
                          </span>
                        ) : null}
                      </DropdownMenuItem>
                    ))}
                  </DropdownMenuContent>
                </DropdownMenu>
              );
            })}
          </nav>
        </div>

        <div className="flex items-center gap-1.5">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={onOpenCommandPalette}
            title="Search or run command (Ctrl+K)"
            className="hidden h-8 gap-2 border border-zinc-600 bg-brand-charcoal-light px-2.5 text-xs text-zinc-100 hover:bg-brand-charcoal-muted hover:text-white sm:inline-flex"
          >
            <Search className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Search</span>
            <kbd
              aria-hidden="true"
              className="rounded bg-brand-charcoal px-1.5 py-0.5 font-mono text-[10px] text-zinc-200"
            >
              Ctrl K
            </kbd>
          </Button>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label="Notifications"
                className="h-8 w-8 text-zinc-100 hover:bg-brand-charcoal-light hover:text-white"
              >
                <Bell className="h-4 w-4" aria-hidden="true" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-72">
              <DropdownMenuLabel>Notifications</DropdownMenuLabel>
              <DropdownMenuSeparator />
              <div className="px-2 py-3 text-xs text-muted-foreground">
                No unread notifications. Portal alerts arrive in Phase 2.
              </div>
            </DropdownMenuContent>
          </DropdownMenu>

          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={toggleTheme}
            aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
            className="h-8 w-8 text-zinc-100 hover:bg-brand-charcoal-light hover:text-white"
          >
            {theme === "dark" ? (
              <Sun className="h-4 w-4" aria-hidden="true" />
            ) : (
              <Moon className="h-4 w-4" aria-hidden="true" />
            )}
          </Button>

          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={onOpenShortcuts}
            aria-label="Keyboard shortcuts"
            className="hidden h-8 w-8 text-zinc-100 hover:bg-brand-charcoal-light hover:text-white sm:inline-flex"
          >
            <HelpCircle className="h-4 w-4" aria-hidden="true" />
          </Button>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-8 gap-2 px-2 text-zinc-100 hover:bg-brand-charcoal-light hover:text-white"
              >
                <span className="max-w-[9rem] truncate text-xs font-semibold text-white">
                  {username}
                </span>
                <span className="rounded bg-brand-charcoal-light px-2 py-0.5 text-[11px] font-semibold text-zinc-100">
                  {roleLabel}
                </span>
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-52">
              <DropdownMenuLabel className="font-normal">
                <div className="text-xs font-semibold text-foreground">{username}</div>
                <div className="text-xs text-muted-foreground">{roleLabel}</div>
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={() => onNavigate("/about")}>
                <Info className="mr-2 h-4 w-4" aria-hidden="true" />
                <span>About GAI Portal</span>
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={onSignOut}>
                <LogOut className="mr-2 h-4 w-4" aria-hidden="true" />
                <span>Sign out</span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>

          <Sheet>
            <SheetTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-label="Open navigation menu"
                className="h-8 w-8 text-zinc-100 hover:bg-brand-charcoal-light hover:text-white lg:hidden"
              >
                <Menu className="h-4 w-4" aria-hidden="true" />
              </Button>
            </SheetTrigger>
            <SheetContent side="left" className="w-72">
              <SheetHeader>
                <SheetTitle>Navigation</SheetTitle>
                <SheetDescription>
                  Signed in as {username} ({roleLabel})
                </SheetDescription>
              </SheetHeader>
              <div className="mt-4 flex flex-col gap-3">
                {navItems.map((item) => (
                  <div key={item.id} className="flex flex-col gap-1">
                    <button
                      type="button"
                      onClick={() => onNavigate(item.path)}
                      className="rounded-md px-2 py-1.5 text-left text-sm font-semibold text-foreground hover:bg-accent"
                    >
                      {item.label}
                    </button>
                    {item.children ? (
                      <div className="ml-3 flex flex-col gap-0.5 border-l pl-2">
                        {item.children.map((child) => (
                          <button
                            key={child.id}
                            type="button"
                            onClick={() => onNavigate(child.path)}
                            className="flex items-center justify-between rounded px-2 py-1 text-left text-xs text-muted-foreground hover:bg-accent hover:text-foreground"
                          >
                            <span>{child.label}</span>
                            {child.phaseNote ? <span>{child.phaseNote}</span> : null}
                          </button>
                        ))}
                      </div>
                    ) : null}
                  </div>
                ))}
                <button
                  type="button"
                  onClick={() => onNavigate("/about")}
                  className="rounded-md px-2 py-1.5 text-left text-sm font-semibold text-foreground hover:bg-accent"
                >
                  About GAI Portal
                </button>
              </div>
            </SheetContent>
          </Sheet>
        </div>
      </div>
    </header>
  );
}
