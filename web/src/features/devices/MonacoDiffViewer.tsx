import { useEffect, useRef } from "react";
import { ensureMonacoAsaConfigured, monaco } from "@/lib/monaco-asa";

export interface MonacoDiffViewerProps {
  title: string;
  original: string;
  modified: string;
  language?: "cisco-asa" | "plaintext";
  heightClass?: string;
  renderSideBySide?: boolean;
}

export function MonacoDiffViewer({
  title,
  original,
  modified,
  language = "cisco-asa",
  heightClass = "h-96",
  renderSideBySide = true,
}: MonacoDiffViewerProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    ensureMonacoAsaConfigured();
    const isDark = document.documentElement.classList.contains("dark");
    const origModel = monaco.editor.createModel(original, language);
    const modModel = monaco.editor.createModel(modified, language);
    const diffEditor = monaco.editor.createDiffEditor(el, {
      theme: isDark ? "gai-dark" : "gai-light",
      readOnly: true,
      originalEditable: false,
      renderGutterMenu: false,
      automaticLayout: true,
      renderSideBySide,
      useInlineViewWhenSpaceIsLimited: renderSideBySide,
      minimap: { enabled: false },
      scrollBeyondLastLine: false,
      fontFamily: '"JetBrains Mono", ui-monospace, monospace',
      fontSize: 13,
      originalAriaLabel: `${title} original snapshot`,
      modifiedAriaLabel: `${title} modified snapshot`,
      ariaLabel: `${title} read-only diff editor`,
    });
    diffEditor.setModel({ original: origModel, modified: modModel });

    // Monaco's DiffEditorEditors autorun resets inner ariaLabel to "" on mount and on
    // responsive side-by-side <-> inline switches; restore non-empty accessible names.
    const origEditor = diffEditor.getOriginalEditor();
    const modEditor = diffEditor.getModifiedEditor();
    const origLabel = `${title} original snapshot`;
    const modLabel = `${title} modified snapshot`;
    let disposed = false;
    const ensureAriaLabels = () => {
      if (disposed) return;
      if (!origEditor.getOption(monaco.editor.EditorOption.ariaLabel)) {
        origEditor.updateOptions({ ariaLabel: origLabel });
      }
      if (!modEditor.getOption(monaco.editor.EditorOption.ariaLabel)) {
        modEditor.updateOptions({ ariaLabel: modLabel });
      }
    };
    ensureAriaLabels();
    const origCfgSub = origEditor.onDidChangeConfiguration(ensureAriaLabels);
    const modCfgSub = modEditor.onDidChangeConfiguration(ensureAriaLabels);

    const obs = new MutationObserver(() => {
      monaco.editor.setTheme(
        document.documentElement.classList.contains("dark") ? "gai-dark" : "gai-light",
      );
    });
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });

    return () => {
      // Tear down in an order that leaves Monaco's async diff/layout work nothing disposed to touch
      // (QA WP-20 T10: "AbstractContextKeyService has been disposed" when the view re-rendered).
      disposed = true;
      origCfgSub.dispose();
      modCfgSub.dispose();
      obs.disconnect();
      diffEditor.setModel(null);
      diffEditor.dispose();
      origModel.dispose();
      modModel.dispose();
    };
  }, [title, original, modified, language, renderSideBySide]);

  return (
    <div className="rounded-md border bg-card">
      <div className="border-b px-3 py-2">
        <span className="text-xs font-semibold text-muted-foreground">{title}</span>
      </div>
      <div
        ref={containerRef}
        className={`w-full ${heightClass}`}
        data-testid="monaco-diff-viewer"
      />
    </div>
  );
}
