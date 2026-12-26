#!/usr/bin/env python3
"""Minimal pure-Python stdlib PDF 1.4 writer for offline ProofSI evidence bundles.

$0 burn, zero external dependencies, zero fonts/images fetched externally.
Uses built-in PDF Type1 Helvetica and Helvetica-Bold fonts with exact byte-offset
xref table generation.
"""
from __future__ import annotations

from pathlib import Path


def _pdf_escape(text: str) -> str:
    # Keep printable ASCII only for built-in Type1 Helvetica portability
    safe = "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in str(text))
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_line(text: str, width: int = 86) -> list[str]:
    text = str(text or "")
    if not text:
        return [""]
    words = text.split(" ")
    out: list[str] = []
    cur = ""
    for w in words:
        if len(w) > width:
            if cur:
                out.append(cur)
                cur = ""
            for i in range(0, len(w), width):
                out.append(w[i : i + width])
            continue
        cand = f"{cur} {w}".strip() if cur else w
        if len(cand) <= width:
            cur = cand
        else:
            out.append(cur)
            cur = w
    if cur:
        out.append(cur)
    return out or [""]


def build_pdf_bytes(title: str, subtitle: str, sections: list[tuple[str, list[str]]]) -> bytes:
    """Build a valid multi-page PDF 1.4 document as bytes."""
    # Flatten into styled lines: (font_key, font_size, text)
    styled: list[tuple[str, int, str]] = []
    styled.append(("F2", 16, title))
    if subtitle:
        for ln in _wrap_line(subtitle, 92):
            styled.append(("F1", 10, ln))
    styled.append(("F1", 10, ""))

    for heading, lines in sections:
        styled.append(("F2", 12, heading))
        for raw in lines:
            for ln in _wrap_line(raw, 88):
                styled.append(("F1", 9, ln))
        styled.append(("F1", 9, ""))

    # Paginate (Letter: 612 x 792 pt, margins 50pt)
    pages: list[list[tuple[str, int, str, int]]] = []
    cur_page: list[tuple[str, int, str, int]] = []
    y = 742
    for font, size, txt in styled:
        leading = size + 4
        if y - leading < 56:
            pages.append(cur_page)
            cur_page = []
            y = 742
        cur_page.append((font, size, txt, y))
        y -= leading
    if cur_page or not pages:
        pages.append(cur_page)

    # Assemble PDF objects
    # Obj 1: Catalog, Obj 2: Pages, Obj 3: Helvetica, Obj 4: Helvetica-Bold
    # For each page i: Obj (5 + 2*i) = Page, Obj (6 + 2*i) = Contents stream
    objects: list[bytes] = []
    page_obj_nums = [5 + 2 * i for i in range(len(pages))]
    kids = " ".join(f"{n} 0 R" for n in page_obj_nums)

    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode("ascii"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    for idx, p_lines in enumerate(pages):
        content_obj_num = 6 + 2 * idx
        page_dict = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_obj_num} 0 R >>"
        ).encode("ascii")
        cmds = ["BT"]
        for font, size, txt, y_pos in p_lines:
            if txt:
                cmds.append(f"/{font} {size} Tf 50 {y_pos} Td ({_pdf_escape(txt)}) Tj -50 {-y_pos} Td")
        # Footer page number
        footer = f"ProofSI GovCleanRoom v1.2.0 Offline Evidence - Page {idx + 1} of {len(pages)}"
        cmds.append(f"/F1 8 Tf 50 28 Td ({_pdf_escape(footer)}) Tj")
        cmds.append("ET")
        stream_bytes = ("\n".join(cmds) + "\n").encode("ascii")
        content_obj = (
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"endstream"
        )
        objects.append(page_dict)
        objects.append(content_obj)

    # Write header + objects with exact byte offsets
    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj_num, body in enumerate(objects, start=1):
        offsets.append(len(buf))
        buf.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        buf.extend(body)
        buf.extend(b"\nendobj\n")

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


def write_pdf(path: Path, title: str, subtitle: str, sections: list[tuple[str, list[str]]]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(build_pdf_bytes(title, subtitle, sections))
    return path
