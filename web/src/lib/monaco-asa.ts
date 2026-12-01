import * as monaco from "monaco-editor";
import EditorWorker from "monaco-editor/editor/editor.worker?worker";
import { registerGaiMonacoThemes } from "@/lib/monaco-theme";

declare global {
  interface Window {
    MonacoEnvironment?: {
      getWorker: (_moduleId: string, label: string) => Worker;
    };
  }
}

let ciscoRegistered = false;

export function ensureMonacoAsaConfigured(): void {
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

export { monaco };
