#!/usr/bin/env python3
"""Shared offline helpers for the GovCleanRoom contract-upgrade suite.

$0 burn, Python stdlib only, zero network access. Provides hashing, canonical
JSON, Zero-Egress Execution Receipt writing (modeled on FRE 902(14)), offline
HTML rendering with strict Content-Security-Policy, and PII scrubbing used by
every module in this folder.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import html
import json
import platform
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GOV = HERE.parent
SAMPLE = HERE / "sample_data"
OUT = HERE / "output"
MBOM_TEMPLATE = GOV / "trust-badges" / "mbom-template.json"

RECEIPT_TYPE = "Zero-Egress Execution Receipt"
RECEIPT_MODELED_ON = ("FRE 902(14) - certified data copied from an electronic device, storage medium, "
                      "or file, authenticated by a process of digital identification (hash)")
RECEIPT_STATEMENT = ("Records the SHA-256 hashes of the inputs and generated outputs for this offline run so a "
                     "reviewer can confirm each output is an unaltered copy of what the tool produced. It is a "
                     "hash record, not a government certification or accreditation.")

OFFLINE_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; "
               "connect-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'")

INVISIBLE_RE = re.compile(r"[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
EXT_URL_RE = re.compile(r'(?:https?://[^\s"\'<>)]+|javascript:[^\s"\'<>)]*|data:text/html[^\s"\'<>)]*)', re.IGNORECASE)
CSS_IMPORT_RE = re.compile(r"@import\b[^;\n]*;?", re.IGNORECASE)


def strip_invisible(text: str) -> str:
    return INVISIBLE_RE.sub("", str(text or ""))


def has_invisible(text: str) -> bool:
    return bool(INVISIBLE_RE.search(str(text or "")))


def defang_untrusted(text: str) -> str:
    """Neutralize external URLs, javascript:/data: schemes, and CSS @import in untrusted text."""
    out = strip_invisible(text)
    out = EXT_URL_RE.sub("[REDACTED-EXTERNAL-REF]", out)
    out = CSS_IMPORT_RE.sub("[REDACTED-CSS-IMPORT]", out)
    return out


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def write_json(path: Path, obj) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def now_stamps() -> tuple[str, str]:
    local = _dt.datetime.now().astimezone()
    utc = local.astimezone(_dt.timezone.utc)
    return local.isoformat(timespec="seconds"), utc.isoformat(timespec="seconds")


def file_record(path: Path, label: str = "") -> dict:
    rec = {"file": path.name, "bytes": path.stat().st_size, "sha256": sha256_file(path)}
    if label:
        rec["label"] = label
    return rec


def make_receipt(tool_path: Path, tool_version: str, inputs: list[dict], outputs: list[dict],
                extra: dict | None = None) -> dict:
    local, utc = now_stamps()
    receipt = {
        "receipt_type": RECEIPT_TYPE,
        "modeled_on": RECEIPT_MODELED_ON,
        "statement": RECEIPT_STATEMENT,
        "tool": {
            "name": tool_path.name,
            "version": tool_version,
            "sha256": sha256_file(tool_path),
            "python": platform.python_version(),
        },
        "generated_at_local": local,
        "generated_at_utc": utc,
        "hash_algorithm": "SHA-256",
        "inputs": inputs,
        "outputs": outputs,
        "egress": {
            "status": "not_recorded",
            "label": "OS egress measurement not recorded for this run",
            "detail": ("No OS-level egress report was supplied. Run gov-tech/scripts/verify-zero-egress.ps1 "
                       "and a pktmon capture on the GovCleanRoom workstation to record OS-measured egress."),
        },
        "network_calls_by_tool": 0,
    }
    if extra:
        receipt.update(extra)
    return receipt


def esc(s) -> str:
    return html.escape(str(s), quote=True)


CSS = """
:root{--ink:#1d1d1f;--muted:#6e6e73;--line:#e5e5ea;--bg:#f5f5f7;--card:#fff;--ok:#1f7a3a;--bad:#b3261e;--warn:#8a5a00;--accent:#0b3d91}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1080px;margin:0 auto;padding:28px 20px 60px}h1{font-size:26px;margin:0 0 6px}h2{font-size:19px;margin:28px 0 10px}
.banner{background:#fff4d6;border:1px solid #f0d58a;border-radius:12px;padding:10px 14px;font-weight:600;margin:14px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin:12px 0}
.muted{color:var(--muted)}.pill{display:inline-block;border-radius:999px;padding:3px 10px;font-weight:700;font-size:13px}
.ok{background:#e3f4e8;color:var(--ok)}.bad{background:#fbe4e2;color:var(--bad)}.warn{background:#fff1d6;color:var(--warn)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:14px}th{background:#fafafa}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;word-break:break-all}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:12px}@media(max-width:760px){.cols{grid-template-columns:1fr}}
.added{background:#e3f4e8}.removed{background:#fbe4e2}.changed{background:#fff6e0}
blockquote{margin:6px 0;padding:6px 12px;border-left:3px solid var(--accent);background:#f7f9fd}
"""


def html_page(title: str, body: str) -> str:
    return ("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<meta http-equiv=\"Content-Security-Policy\" content=\"{OFFLINE_CSP}\">"
            f"<title>{esc(title)}</title><style>{CSS}</style></head><body><main>\n{body}\n</main></body></html>\n")


# ---- PII detection / scrubbing (deterministic, stdlib regex) ----
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
OBFUSCATED_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\sat\s)\s*"
    r"[A-Za-z0-9.-]+\s*(?:\[\s*dot\s*\]|\(\s*dot\s*\)|\sdot\s)\s*[A-Za-z]{2,}\b",
    re.IGNORECASE,
)
SSN_RE = re.compile(r"(?<!\d)\d{3}[-\s]\d{2}[-\s]\d{4}(?!\d)")
EIN_RE = re.compile(r"(?<!\d)\d{2}-\d{7}(?!\d)")
PHONE_RE = re.compile(
    r"(?<!\d)(?:\+1\d{10}|(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s*|\d{3}[\s.-])\d{3}[\s.-]\d{4})(?!\d)"
)
STREET_RE = re.compile(
    r"(?:(?<![\d,$.])\b\d{1,6}\s+(?!(?:for|of|in|to|and|the|or|by|on|at|with|per|from)\b)"
    r"(?:(?:[NSEW]\.?|\d+(?:st|nd|rd|th)?|[A-Za-z]+)\s+){1,4}"
    r"(?:Street|St|Avenue|Ave|Road|Rd|Drive|Dr|Lane|Ln|Boulevard|Blvd|Court|Ct|Way|Place|Pl|Terrace|Ter|Circle|Cir|Parkway|Pkwy|Highway|Hwy)\b\.?"
    r"(?:\s*(?:Apt|Suite|Ste|Unit|#)\s*[A-Za-z0-9-]+)?|\bP\.?\s*O\.?\s*Box\s+\d+\b)",
    re.IGNORECASE,
)
DOB_RE = re.compile(
    r"\b(?:(?:DOB|date of birth|born)\s*[:#-]?\s*(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}-\d{2}-\d{2})"
    r"|(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12]\d|3[01])/(?:19|20)\d{2})\b",
    re.IGNORECASE,
)
DL_RE = re.compile(r"\b(?:driver'?s?\s+license|DL)\s*(?:no\.?|number|#)?\s*[:#-]?\s*[A-Z]?\d{6,12}\b", re.IGNORECASE)

PII_PATTERNS = [
    ("EMAIL", EMAIL_RE),
    ("EMAIL", OBFUSCATED_EMAIL_RE),
    ("SSN", SSN_RE),
    ("EIN", EIN_RE),
    ("PHONE", PHONE_RE),
    ("STREET_ADDRESS", STREET_RE),
    ("DOB", DOB_RE),
    ("DL_NUMBER", DL_RE),
]


def find_pii(text: str) -> list[dict]:
    hits = []
    clean = strip_invisible(text)
    for label, rx in PII_PATTERNS:
        for m in rx.finditer(clean):
            hits.append({"type": label, "value": m.group(0)})
    return hits


def scrub_pii(text: str) -> tuple[str, list[dict]]:
    """Replace PII with typed placeholders. Returns scrubbed text and a list of
    {type, valueSha256} records (never the raw value)."""
    removed: list[dict] = []

    def make_sub(label):
        def _sub(m):
            removed.append({"type": label, "valueSha256": sha256_bytes(m.group(0).encode("utf-8"))})
            return f"[REDACTED-{label}]"
        return _sub

    out = strip_invisible(text)
    for label, rx in PII_PATTERNS:
        out = rx.sub(make_sub(label), out)
    return out, removed


def scrub_filename(name: str) -> tuple[str, list[dict]]:
    """Scrub any PII embedded in a filename before displaying it in reports or HTML."""
    return scrub_pii(Path(name).name)


def normalize_ws(s: str) -> str:
    return re.sub(r"\s+", " ", strip_invisible(s)).strip()


def split_sentences(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        for part in re.split(r"(?<=[.!?])\s+(?=[A-Z\"\u201c])", line):
            part = part.strip()
            if part:
                out.append(part)
    return out


NUM_RE = re.compile(r"\$?\d[\d,]*(?:\.\d+)?%?")


def numbers(s: str) -> set[str]:
    vals = set()
    for n in NUM_RE.findall(strip_invisible(s)):
        n = n.rstrip(".").replace(",", "").lstrip("$")
        if n:
            vals.add(n)
    return vals


if __name__ == "__main__":
    print("suite_common is a helper module; run run_reviewer_test_kit.py", file=sys.stderr)
