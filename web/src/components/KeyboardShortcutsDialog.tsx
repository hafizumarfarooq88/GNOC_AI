import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

const SHORTCUTS = [
  { keys: "Ctrl + K / Cmd + K", description: "Open command palette and search" },
  { keys: "?", description: "Show keyboard shortcuts" },
  { keys: "Esc", description: "Close active dialog or menu" },
  { keys: "Tab / Shift + Tab", description: "Move focus across controls" },
];

export function KeyboardShortcutsDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Keyboard shortcuts</DialogTitle>
          <DialogDescription>
            Quick keyboard navigation available throughout the GAI portal.
          </DialogDescription>
        </DialogHeader>
        <dl className="divide-y divide-border text-sm">
          {SHORTCUTS.map((s) => (
            <div key={s.keys} className="flex items-center justify-between py-2.5">
              <dt className="text-foreground">{s.description}</dt>
              <dd className="rounded border bg-muted px-2 py-0.5 font-mono text-xs font-semibold text-foreground">
                {s.keys}
              </dd>
            </div>
          ))}
        </dl>
      </DialogContent>
    </Dialog>
  );
}
