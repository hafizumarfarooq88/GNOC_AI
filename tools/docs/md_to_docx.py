#!/usr/bin/env python3
"""Turn a how-to guide written in Markdown into a Word document (.docx).

Handles what the guides use: headings, paragraphs, **bold**, `code`, bullet and numbered lists
(one level of nesting), tables and fenced code blocks. A ```mermaid diagram becomes the plain
text flow in its place, since Word can't draw it.

    .venv/bin/python tools/docs/md_to_docx.py docs/how-to/00-gai-in-plain-words.md \\
        docs/how-to/00-gai-in-plain-words.docx
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor
from docx.text.paragraph import Paragraph

ACCENT = RGBColor(0x0B, 0x6B, 0x74)
MONO = "Consolas"
INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))")


def _shade(element: object, fill: str) -> None:
    """Background colour of a paragraph or table cell."""
    props = element._p.get_or_add_pPr() if isinstance(element, Paragraph) else element._tc.get_or_add_tcPr()  # type: ignore[attr-defined]
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    props.append(shd)


def add_inline(par: Paragraph, text: str, bold: bool = False) -> None:
    """**bold**, `code` and [links](url) inside a paragraph."""
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            add_inline(par, part[2:-2], bold=True)
        elif part.startswith("`") and part.endswith("`"):
            run = par.add_run(part[1:-1])
            run.font.name = MONO
            run.font.size = Pt(9.5)
            run.font.color.rgb = ACCENT
            run.bold = bold
        elif part.startswith("[") and (m := re.match(r"\[([^\]]+)\]\(([^)]+)\)", part)):
            run = par.add_run(m.group(1))
            run.bold = bold
        else:
            run = par.add_run(part)
            run.bold = bold


def mermaid_as_text(src: str) -> list[str]:
    """`A[x] --> B[y] --> C[z]` lines of a flowchart as `x -> y -> z`, one per subgraph."""
    lines: list[str] = []
    for raw in src.splitlines():
        line = raw.strip()
        if m := re.match(r'subgraph \w+\["([^"]+)"\]', line):
            lines.append(m.group(1))
        elif "-->" in line:
            names = re.findall(r"\[([^\]]+)\]", line)
            if len(names) > 1:
                lines.append("    " + " -> ".join(names))
            elif names:  # continues the chain above: `F4 --> F5[...]`
                lines.append("        -> " + names[0])
    return lines


def convert(md: str, out: Path) -> None:
    doc = Document()
    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(11)
    for level in (1, 2, 3):
        doc.styles[f"Heading {level}"].font.color.rgb = ACCENT

    lines = md.splitlines()
    i = 0
    para: list[str] = []

    def flush() -> None:
        if para:
            add_inline(doc.add_paragraph(), " ".join(s.strip() for s in para))
            para.clear()

    def code_block(body: list[str]) -> None:
        p = doc.add_paragraph()
        _shade(p, "EEF3F4")
        p.paragraph_format.space_after = Pt(8)
        run = p.add_run("\n".join(body))
        run.font.name = MONO
        run.font.size = Pt(9)

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("```"):
            flush()
            lang = stripped[3:].strip()
            body = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                body.append(lines[i])
                i += 1
            code_block(mermaid_as_text("\n".join(body)) if lang == "mermaid" else body)
        elif m := re.match(r"(#{1,4}) (.*)", line):
            flush()
            level = len(m.group(1))
            if level == 1:
                doc.add_heading(m.group(2), level=0)
            else:
                h = doc.add_heading("", level=min(level - 1, 3))
                add_inline(h, m.group(2))
        elif stripped.startswith("|") and i + 1 < len(lines) \
                and re.match(r"^\|[\s:|-]+\|$", lines[i + 1].strip()):
            flush()
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not re.match(r"^[\s:-]+$", "".join(cells)):
                    rows.append(cells)
                i += 1
            table = doc.add_table(rows=0, cols=len(rows[0]))
            table.style = "Table Grid"
            table.alignment = WD_TABLE_ALIGNMENT.LEFT
            for r, cells in enumerate(rows):
                row = table.add_row().cells
                for c, text in enumerate(cells[:len(row)]):
                    p = row[c].paragraphs[0]
                    add_inline(p, text, bold=(r == 0))
                    if r == 0:
                        _shade(row[c], "E2F1F2")
            doc.add_paragraph()
            continue
        elif m := re.match(r"^( *)(- |\d+\. )(.*)", line):
            flush()
            indent, marker, text = m.groups()
            nested = len(indent) >= 2
            numbered = marker[0].isdigit()
            # Continuation lines: indented further than the marker, and not a new item.
            i += 1
            while i < len(lines) and lines[i].strip() and not re.match(r"^ *(- |\d+\. |```)", lines[i]) \
                    and lines[i].startswith(" "):
                text += " " + lines[i].strip()
                i += 1
            if numbered:
                # Numbers as text: Word's own numbering would run on from one list into the next.
                p = doc.add_paragraph()
                p.paragraph_format.left_indent = Pt(36 if nested else 18)
                p.paragraph_format.first_line_indent = Pt(-18)
                add_inline(p, f"{marker.strip()}\t{text}")
            else:
                add_inline(doc.add_paragraph(style="List Bullet" + (" 2" if nested else "")), text)
            continue
        elif not stripped:
            flush()
        else:
            para.append(line)
        i += 1
    flush()
    doc.save(out)


if __name__ == "__main__":
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    convert(src.read_text(encoding="utf-8"), dst)
    print(f"wrote {dst}")
