import { Compass, Info, Keyboard, LogOut, Moon, Sun } from "lucide-react";
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command";
import { DialogDescription, DialogTitle } from "@/components/ui/dialog";
import type { NavItem } from "@/auth/rbac";
import { useTheme } from "@/auth/theme";

export interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  navItems: readonly NavItem[];
  onNavigate: (path: string) => void;
  onOpenShortcuts: () => void;
  onSignOut: () => void;
}

export function CommandPalette({
  open,
  onOpenChange,
  navItems,
  onNavigate,
  onOpenShortcuts,
  onSignOut,
}: CommandPaletteProps) {
  const { theme, toggleTheme } = useTheme();

  const runAndClose = (fn: () => void) => {
    onOpenChange(false);
    fn();
  };

  return (
    <CommandDialog open={open} onOpenChange={onOpenChange}>
      <DialogTitle className="sr-only">Command palette</DialogTitle>
      <DialogDescription className="sr-only">
        Search portal pages and shell actions.
      </DialogDescription>
      <CommandInput placeholder="Type a command or page..." />
      <CommandList>
        <CommandEmpty>No matching pages or actions.</CommandEmpty>
        <CommandGroup heading="Navigation">
          {navItems.map((item) =>
            item.children ? (
              item.children.map((child) => (
                <CommandItem
                  key={child.id}
                  value={`${item.label} ${child.label}`}
                  onSelect={() => runAndClose(() => onNavigate(child.path))}
                >
                  <Compass className="mr-2 h-4 w-4" aria-hidden="true" />
                  <span>
                    {item.label} / {child.label}
                  </span>
                  {child.phaseNote ? (
                    <span className="ml-auto text-xs text-muted-foreground">
                      {child.phaseNote}
                    </span>
                  ) : null}
                </CommandItem>
              ))
            ) : (
              <CommandItem
                key={item.id}
                value={item.label}
                onSelect={() => runAndClose(() => onNavigate(item.path))}
              >
                <Compass className="mr-2 h-4 w-4" aria-hidden="true" />
                <span>{item.label}</span>
              </CommandItem>
            ),
          )}
          <CommandItem
            value="About GAI Portal"
            onSelect={() => runAndClose(() => onNavigate("/about"))}
          >
            <Info className="mr-2 h-4 w-4" aria-hidden="true" />
            <span>About GAI Portal</span>
          </CommandItem>
        </CommandGroup>
        <CommandSeparator />
        <CommandGroup heading="Actions">
          <CommandItem
            value="Toggle theme dark light mode"
            onSelect={() => runAndClose(toggleTheme)}
          >
            {theme === "dark" ? (
              <Sun className="mr-2 h-4 w-4" aria-hidden="true" />
            ) : (
              <Moon className="mr-2 h-4 w-4" aria-hidden="true" />
            )}
            <span>Switch to {theme === "dark" ? "light" : "dark"} mode</span>
          </CommandItem>
          <CommandItem
            value="Keyboard shortcuts help"
            onSelect={() => runAndClose(onOpenShortcuts)}
          >
            <Keyboard className="mr-2 h-4 w-4" aria-hidden="true" />
            <span>Keyboard shortcuts</span>
          </CommandItem>
          <CommandItem value="Sign out" onSelect={() => runAndClose(onSignOut)}>
            <LogOut className="mr-2 h-4 w-4" aria-hidden="true" />
            <span>Sign out</span>
          </CommandItem>
        </CommandGroup>
      </CommandList>
    </CommandDialog>
  );
}
