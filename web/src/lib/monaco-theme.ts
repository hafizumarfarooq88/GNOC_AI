import type { editor } from "monaco-editor";

export const GAI_MONACO_LIGHT_THEME: editor.IStandaloneThemeData = {
  base: "vs",
  inherit: true,
  rules: [
    { token: "comment", foreground: "59524B" },
    { token: "keyword", foreground: "045081", fontStyle: "bold" },
    { token: "number", foreground: "026262" },
    { token: "string", foreground: "026262" },
  ],
  colors: {
    "editor.background": "#FFFFFF",
    "editor.foreground": "#211E1F",
    "editor.lineHighlightBackground": "#EDF3FA",
    "editorLineNumber.foreground": "#766E65",
    "editor.selectionBackground": "#E6EFF5",
    "diffEditor.insertedTextBackground": "#E6F3F3",
    "diffEditor.removedTextBackground": "#FDF2F2",
  },
};

export const GAI_MONACO_DARK_THEME: editor.IStandaloneThemeData = {
  base: "vs-dark",
  inherit: true,
  rules: [
    { token: "comment", foreground: "C8C4C0" },
    { token: "keyword", foreground: "93C5FD", fontStyle: "bold" },
    { token: "number", foreground: "5EEAD4" },
    { token: "string", foreground: "7DD3FC" },
  ],
  colors: {
    "editor.background": "#211E1F",
    "editor.foreground": "#F8F9FA",
    "editor.lineHighlightBackground": "#353133",
    "editorLineNumber.foreground": "#C8C4C0",
    "editor.selectionBackground": "#3B699C",
    "diffEditor.insertedTextBackground": "#042F2E",
    "diffEditor.removedTextBackground": "#450A0A",
  },
};

export function registerGaiMonacoThemes(monacoApi: {
  editor: { defineTheme: (name: string, data: editor.IStandaloneThemeData) => void };
}): void {
  monacoApi.editor.defineTheme("gai-light", GAI_MONACO_LIGHT_THEME);
  monacoApi.editor.defineTheme("gai-dark", GAI_MONACO_DARK_THEME);
}
