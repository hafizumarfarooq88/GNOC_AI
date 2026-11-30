import { useEffect, useRef, useState } from "react";
import * as monaco from "monaco-editor";
import EditorWorker from "monaco-editor/editor/editor.worker?worker";
import { Check, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import { registerGaiMonacoThemes } from "@/lib/monaco-theme";

declare global {
  interface Window {
    MonacoEnvironment?: {
      getWorker: (_moduleId: string, label: string) => Worker;
    };
  }
}

let ciscoRegistered = false;

function ensureMonacoConfigured(): void {
  if (typeof window !== "undefined" && !window.MonacoEnvironment) {
    window.MonacoEnvironment = {
      getWorker: () => new EditorWorker(),
    };
  }
  registerGaiMonacoThemes(monaco);
  if (!ciscoRegistered) {
    ciscoRegistered = true;
    monaco.languages.register({ id: "cisco-asa" });
    monaco.languages.setMonarchTokensProvider("cisco-asa", {
      tokenizer: {
        root: [
          [/!.*$/, "comment"],
          [
            /\b(access-list|access-group|object-group|object|network-object|service-object|interface|nameif|vlan|ip|address|permit|deny|remark|extended|write|memory|no|route|nat|policy-route|route-map)\b/,
            "keyword",
          ],
          [/\b\d+\.\d+\.\d+\.\d+\b/, "number"],
          [/\/\d+\b/, "number"],
          [/\b\d+\b/, "number"],
          [/"[^"]*"/, "string"],
        ],
      },
    });
  }
}

export interface MonacoCodeViewerProps {
  title: string;
  code: string;
  language?: "cisco-asa" | "markdown" | "plaintext";
  heightClass?: string;
}

export function MonacoCodeViewer({
  title,
  code,
  language = "cisco-asa",
  heightClass = "h-72",
}: MonacoCodeViewerProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const editorRef = useRef<monaco.editor.IStandaloneCodeEditor | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    ensureMonacoConfigured();
    const isDark = document.documentElement.classList.contains("dark");
    const instance = monaco.editor.create(el, {
      value: code,
      language,
      theme: isDark ? "gai-dark" : "gai-light",
      readOnly: true,
      automaticLayout: true,
      minimap: { enabled: false },
      lineNumbers: "on",
      scrollBeyondLastLine: false,
      wordWrap: "on",
      fontFamily: '"JetBrains Mono", ui-monospace, monospace',
      fontSize: 13,
      ariaLabel: `${title} read-only editor`,
    });
    editorRef.current = instance;

    const obs = new MutationObserver(() => {
      monaco.editor.setTheme(
        document.documentElement.classList.contains("dark") ? "gai-dark" : "gai-light",
      );
    });
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });

    return () => {
      obs.disconnect();
      instance.dispose();
      editorRef.current = null;
    };
  }, [language, title, code]);

  const handleCopy = () => {
    void navigator.clipboard?.writeText(code).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    });
  };

  return (
    <div className="rounded-md border bg-card">
      <div className="flex items-center justify-between border-b px-3 py-2">
        <span className="text-xs font-semibold text-muted-foreground">{title}</span>
        <Button type="button" size="sm" variant="outline" onClick={handleCopy}>
          {copied ? (
            <>
              <Check className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              Copied
            </>
          ) : (
            <>
              <Copy className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />
              Copy
            </>
          )}
        </Button>
      </div>
      <div
        ref={containerRef}
        className={`w-full ${heightClass}`}
        data-testid="monaco-code-viewer"
      />
    </div>
  );
}
