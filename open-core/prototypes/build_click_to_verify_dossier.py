#!/usr/bin/env python3
"""BOOM 1 - Click-to-Verify Dossier builder (offline, $0 burn, Python stdlib only).

Reads a clearly labeled fictional/public-sample Oklahoma municipal text fixture,
extracts structured findings deterministically (regex rules, no LLM, no network),
runs deterministic Citation-or-Strip (every finding must quote a sentence that
appears verbatim in the source, otherwise it is stripped and logged), and writes:

  output/click-to-verify-dossier.html      self-contained offline dossier
  output/zero-egress-execution-receipt.json  SHA-256 Zero-Egress Execution Receipt
                                             (modeled on FRE 902(14))

Usage:
  python3 build_click_to_verify_dossier.py [--input PATH] [--outdir DIR]
         [--egress-report PATH]

--egress-report (optional): JSON written by the workstation's OS-level egress
check (e.g. gov-tech/scripts/verify-zero-egress.ps1 + pktmon). Only when that
report is present and says PASS with 0 outbound packets is the pill shown as
"OS-measured". Without it the pill honestly says the OS measurement was not
recorded for this run.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import platform
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_INPUT = HERE / "sample_data" / "sample_ok_town_ordinance_budget.txt"
DEFAULT_OUT = HERE / "output"
TOOL_NAME = "build_click_to_verify_dossier.py"
TOOL_VERSION = "1.0.0"
RECEIPT_NAME = "Zero-Egress Execution Receipt"

# Deterministic extraction rules: (category, regex over one source sentence).
RULES = [
    ("Budget", re.compile(r"\b(budget|allocation|appropriations|sets aside)\b", re.I)),
    ("Ordinance", re.compile(r"\bordinance\b|\bmobile food vendors?\b", re.I)),
    ("Open Records", re.compile(r"\bopen records\b|\bpublic records\b", re.I)),
    ("Community Services", re.compile(r"\bpantry\b|\blibrary\b", re.I)),
]

# Candidate findings. In a live GovCleanRoom job these come from the local model.
# Here they are a fixed fixture so the test is repeatable. C-06 is intentionally
# unverifiable (its quote does not exist in the source) and C-07 cites a real
# sentence but states a figure that sentence does not contain.
CANDIDATES = [
    {"id": "C-01", "category": "Budget",
     "claim": "Total general fund appropriations for FY 2026 are $1,842,500.",
     "quote": "The Town of Cedar Creek sample budget for fiscal year 2026 sets total general fund appropriations at $1,842,500."},
    {"id": "C-02", "category": "Budget",
     "claim": "Public works receives $412,000 for street maintenance and drainage.",
     "quote": "The sample public works allocation is $412,000 for street maintenance and drainage."},
    {"id": "C-03", "category": "Budget",
     "claim": "The annual Harvest Festival set-aside is $18,750.",
     "quote": "The sample budget sets aside $18,750 for the annual Cedar Creek Harvest Festival on the fairgrounds."},
    {"id": "C-04", "category": "Ordinance",
     "claim": "The annual mobile food vendor permit fee is $75.",
     "quote": "The sample ordinance sets the annual mobile food vendor permit fee at $75."},
    {"id": "C-05", "category": "Ordinance",
     "claim": "Propane vendors need a yearly fire safety check by the volunteer fire department.",
     "quote": "Vendors using propane must pass a fire safety check by the Cedar Creek Volunteer Fire Department each permit year."},
    {"id": "C-06", "category": "Budget",
     "claim": "The town approved $250,000 to build a new downtown parking garage.",
     "quote": "The Town of Cedar Creek approved $250,000 for construction of a downtown parking garage."},
    {"id": "C-07", "category": "Ordinance",
     "claim": "The annual mobile food vendor permit fee is $150.",
     "quote": "The sample ordinance sets the annual mobile food vendor permit fee at $75."},
    {"id": "C-08", "category": "Open Records",
     "claim": "Public record copies cost $0.25 per page.",
     "quote": "The sample fee schedule lists copies of public records at $0.25 per page."},
    {"id": "C-09", "category": "Community Services",
     "claim": "The community pantry is free and open on the second Saturday of each month.",
     "quote": "Community pantry distributions at the sample civic hall are listed as free and open to the public on the second Saturday of each month."},
]

NUM_RE = re.compile(r"\$?\d[\d,]*(?:\.\d+)?")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def split_sentences(text: str) -> list[str]:
    """One sentence per source line in the fixture; split defensively anyway."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        for part in re.split(r"(?<=[.!?])\s+(?=[A-Z])", line):
            part = part.strip()
            if part:
                out.append(part)
    return out


def norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def numbers(s: str) -> set[str]:
    return {n.rstrip(".").replace(",", "").lstrip("$") for n in NUM_RE.findall(s)}


def citation_or_strip(candidates, sentences):
    """Keep a finding only if (a) its quote is verbatim in the source and
    (b) every number in the claim also appears in the quoted sentence."""
    index = {}
    for i, s in enumerate(sentences):
        index.setdefault(norm(s), i)
    kept, stripped = [], []
    for c in candidates:
        q = norm(c["quote"])
        if q not in index:
            stripped.append({**c, "reason": "Quote not found verbatim in the source document."})
            continue
        missing = sorted(numbers(c["claim"]) - numbers(q))
        if missing:
            stripped.append({**c, "reason": "Claim states figure(s) not present in the cited sentence: " + ", ".join(missing) + "."})
            continue
        kept.append({**c, "sentence_index": index[q]})
    return kept, stripped


def extract_structured(sentences):
    rows = []
    for i, s in enumerate(sentences):
        for cat, rx in RULES:
            if rx.search(s):
                rows.append({"category": cat, "sentence_index": i, "sentence": s})
                break
    return rows


def read_egress_report(path: Path | None):
    if not path:
        return {"status": "not_recorded",
                "label": "OS egress measurement not recorded for this run",
                "detail": "No OS-level egress report was supplied. Run gov-tech/scripts/verify-zero-egress.ps1 and a pktmon capture on the GovCleanRoom workstation, then rebuild with --egress-report."}
    data = json.loads(path.read_text(encoding="utf-8"))
    packets = data.get("outbound_packets_non_loopback")
    nbytes = data.get("outbound_bytes_non_loopback")
    ok = str(data.get("result", "")).upper() == "PASS" and packets == 0 and nbytes == 0
    return {"status": "os_measured_zero" if ok else "os_measured_not_zero",
            "label": ("OS-measured: 0 outbound packets · 0 bytes out" if ok
                      else f"OS-measured: {packets} outbound packets · {nbytes} bytes out"),
            "detail": f"Source report: {path.name} (SHA-256 {sha256_bytes(path.read_bytes())})",
            "report_sha256": sha256_bytes(path.read_bytes()),
            "outbound_packets_non_loopback": packets,
            "outbound_bytes_non_loopback": nbytes}


CSS = """
:root{--bg:#f6f5f2;--surface:#fff;--ink:#16181d;--muted:#5b606b;--line:#e3e1db;--accent:#0f5c4c;--accent-soft:#e4f1ec;--warn:#8a4b08;--warn-soft:#fbf0df;--bad:#9b1c1c;--bad-soft:#fbe7e7;--hl:#fff1a8}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--surface:#171a20;--ink:#eceef2;--muted:#a1a7b3;--line:#2a2e37;--accent:#5fc4a8;--accent-soft:#14302a;--warn:#f0b35a;--warn-soft:#33260f;--bad:#f28b8b;--bad-soft:#3a1717;--hl:#6b5a12}}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:1180px;margin:0 auto;padding:28px 20px 64px}
.banner{background:var(--warn-soft);color:var(--warn);border:1px solid var(--warn);border-radius:10px;padding:10px 14px;font-weight:600;font-size:14px;letter-spacing:.01em}
header.top{display:flex;flex-wrap:wrap;gap:16px;align-items:flex-end;justify-content:space-between;margin:22px 0 18px}
h1{font-size:30px;line-height:1.15;margin:0 0 6px;letter-spacing:-.02em}
.sub{color:var(--muted);margin:0}
.pill{display:inline-flex;align-items:center;gap:8px;border-radius:999px;padding:8px 14px;font-size:14px;font-weight:600;border:1px solid var(--line);background:var(--surface)}
.pill .dot{width:9px;height:9px;border-radius:50%;background:var(--muted)}
.pill.zero .dot{background:#1f9d55}.pill.bad .dot{background:#d33}
.pill small{display:block;font-weight:400;color:var(--muted)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:0 0 22px}
.stat{background:var(--surface);border:1px solid var(--line);border-radius:14px;padding:14px 16px}
.stat b{display:block;font-size:26px;letter-spacing:-.02em}.stat span{color:var(--muted);font-size:13px}
.grid{display:grid;grid-template-columns:minmax(0,5fr) minmax(0,6fr);gap:20px;align-items:start}
@media (max-width:860px){.grid{grid-template-columns:1fr}}
.card{background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:18px}
.card h2{font-size:18px;margin:0 0 12px;letter-spacing:-.01em}
.source{position:sticky;top:16px;max-height:calc(100vh - 32px);overflow:auto}
@media (max-width:860px){.source{position:static;max-height:none}}
.finding{display:block;width:100%;text-align:left;background:transparent;border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin:0 0 10px;color:inherit;font:inherit;cursor:pointer;transition:border-color .15s,background .15s}
.finding:hover,.finding:focus-visible{border-color:var(--accent);outline:none}
.finding.active{border-color:var(--accent);background:var(--accent-soft)}
.tag{display:inline-block;font-size:12px;font-weight:600;border-radius:6px;padding:2px 7px;background:var(--accent-soft);color:var(--accent);margin-right:6px}
.cite{display:block;color:var(--muted);font-size:13px;margin-top:6px}
.sent{padding:6px 8px;border-radius:8px;margin:2px 0;scroll-margin-top:80px;transition:background .2s}
.sent.head{font-weight:700;margin-top:14px;color:var(--muted);font-size:13px;letter-spacing:.04em;text-transform:uppercase}
.sent.hl{background:var(--hl);box-shadow:0 0 0 2px var(--hl)}
.badge{display:inline-flex;gap:6px;align-items:center;border-radius:999px;padding:4px 10px;font-size:13px;font-weight:600;background:var(--accent-soft);color:var(--accent)}
table{width:100%;border-collapse:collapse;font-size:14px}td,th{border-bottom:1px solid var(--line);padding:8px 6px;text-align:left;vertical-align:top}th{color:var(--muted);font-weight:600}
.stripped td:first-child{color:var(--bad);font-weight:700}
code{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-all}
.note{color:var(--muted);font-size:13px}
section.block{margin-top:22px}
"""

JS = """
(function(){
  var findings=document.querySelectorAll('.finding');
  function go(btn){
    var id=btn.getAttribute('data-target');
    var el=document.getElementById(id);
    if(!el){return;}
    document.querySelectorAll('.sent.hl').forEach(function(s){s.classList.remove('hl');});
    findings.forEach(function(f){f.classList.remove('active');f.setAttribute('aria-pressed','false');});
    btn.classList.add('active');btn.setAttribute('aria-pressed','true');
    el.classList.add('hl');
    el.scrollIntoView({behavior:'smooth',block:'center'});
  }
  findings.forEach(function(b){
    b.addEventListener('click',function(){go(b);});
    b.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();go(b);}});
  });
  // Page-level check only (not an OS measurement): counts resources this page loaded.
  var pill=document.getElementById('page-net');
  if(pill&&window.performance&&performance.getEntriesByType){
    var ext=performance.getEntriesByType('resource').filter(function(r){return !/^file:|^data:/.test(r.name);});
    pill.textContent=ext.length===0?'Page self-check: 0 network resources loaded by this page':'Page self-check: '+ext.length+' network resource(s) loaded';
  }
})();
"""


def esc(s) -> str:
    return html.escape(str(s), quote=True)


def render_dossier(src_name, src_sha, sentences, structured, kept, stripped, egress, generated_at) -> str:
    sid = lambda i: f"src-{i+1}"
    pill_cls = {"os_measured_zero": "zero", "os_measured_not_zero": "bad"}.get(egress["status"], "")
    findings_html = "\n".join(
        f'<button class="finding" type="button" aria-pressed="false" data-id="{esc(k["id"])}" data-target="{sid(k["sentence_index"])}">'
        f'<span class="tag">{esc(k["category"])}</span>{esc(k["claim"])}'
        f'<span class="cite">Cited: sentence {k["sentence_index"]+1} &middot; click to jump to the exact source sentence</span></button>'
        for k in kept)
    src_html = []
    for i, s in enumerate(sentences):
        head = s.isupper() or s.startswith("SECTION ")
        src_html.append(f'<p class="sent{" head" if head else ""}" id="{sid(i)}">{esc(s)}</p>')
    stripped_html = "\n".join(
        f'<tr class="stripped" data-id="{esc(s["id"])}"><td>{esc(s["id"])} &middot; STRIPPED</td><td>{esc(s["claim"])}</td>'
        f'<td>&ldquo;{esc(s["quote"])}&rdquo;</td><td>{esc(s["reason"])}</td></tr>' for s in stripped)
    kept_rows = "\n".join(
        f'<tr data-id="{esc(k["id"])}"><td>{esc(k["id"])} &middot; VERIFIED</td><td>{esc(k["claim"])}</td><td>Sentence {k["sentence_index"]+1}</td></tr>'
        for k in kept)
    struct_rows = "\n".join(
        f'<tr><td>{esc(r["category"])}</td><td>{esc(r["sentence"])}</td><td>{r["sentence_index"]+1}</td></tr>' for r in structured)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Click-to-Verify Dossier - Town of Cedar Creek, OK (Sample)</title>
<style>{CSS}</style>
</head>
<body>
<main class="wrap">
  <div class="banner">FICTIONAL SAMPLE PUBLIC-DATA PREVIEW &middot; Town of Cedar Creek, Oklahoma (Sample) &middot; Not a real municipal record &middot; No resident personal information</div>
  <header class="top">
    <div>
      <h1>Click-to-Verify Dossier</h1>
      <p class="sub">Source: {esc(src_name)} &middot; Generated {esc(generated_at)} &middot; Offline prototype</p>
    </div>
    <div class="pill {pill_cls}" id="egress-pill" data-egress-status="{esc(egress["status"])}"><span class="dot"></span><span>{esc(egress["label"])}<small id="page-net">Page self-check: runs locally</small></span></div>
  </header>
  <div class="stats">
    <div class="stat"><b>{len(kept)}</b><span>Verified findings shown</span></div>
    <div class="stat"><b>{len(stripped)}</b><span>Unverified claims stripped</span></div>
    <div class="stat"><b>{len(structured)}</b><span>Source sentences indexed</span></div>
    <div class="stat"><b>SHA-256</b><span><code>{esc(src_sha[:16])}&hellip;</code> input hash</span></div>
  </div>
  <div class="grid">
    <section class="card" aria-label="Findings">
      <h2>Findings <span class="badge">Citation-or-Strip enforced</span></h2>
      <p class="note">Select any finding to scroll to and highlight the exact sentence it cites.</p>
      {findings_html}
    </section>
    <section class="card source" aria-label="Source document">
      <h2>Source document (verbatim)</h2>
      {''.join(src_html)}
    </section>
  </div>
  <section class="card block" aria-label="Citation-or-Strip audit">
    <h2>Citation-or-Strip audit <span class="badge">{len(kept)} kept &middot; {len(stripped)} stripped</span></h2>
    <p class="note">Rule: a finding is kept only when its quoted sentence appears verbatim in the source and every figure in the claim appears in that sentence. Anything else is removed from Findings and logged here.</p>
    <table><thead><tr><th>ID</th><th>Claim</th><th>Quote as submitted</th><th>Reason stripped</th></tr></thead><tbody>
    {stripped_html}
    </tbody></table>
    <table style="margin-top:14px"><thead><tr><th>ID</th><th>Verified claim</th><th>Citation</th></tr></thead><tbody>
    {kept_rows}
    </tbody></table>
  </section>
  <section class="card block" aria-label="Structured extraction">
    <h2>Structured extraction (deterministic rules)</h2>
    <table><thead><tr><th>Category</th><th>Source sentence</th><th>#</th></tr></thead><tbody>
    {struct_rows}
    </tbody></table>
  </section>
  <section class="card block">
    <h2>Integrity</h2>
    <p class="note">Input SHA-256: <code>{esc(src_sha)}</code></p>
    <p class="note">{esc(egress["detail"])}</p>
    <p class="note">Verify this file against its {RECEIPT_NAME} with the offline <code>verify-receipt.html</code> page. The receipt is modeled on FRE 902(14) self-authentication of electronic records by hash; it is a hash record, not a government certification.</p>
  </section>
</main>
<script>{JS}</script>
</body>
</html>
"""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    ap.add_argument("--outdir", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--egress-report", type=Path, default=None)
    a = ap.parse_args(argv)

    src_bytes = a.input.read_bytes()
    text = src_bytes.decode("utf-8")
    if "FICTIONAL" not in text.upper() and "SAMPLE" not in text.upper():
        print("Refusing: prototype input must be labeled SAMPLE/FICTIONAL.", file=sys.stderr)
        return 2
    sentences = split_sentences(text)
    structured = extract_structured(sentences)
    kept, stripped = citation_or_strip(CANDIDATES, sentences)
    egress = read_egress_report(a.egress_report)
    now = dt.datetime.now().astimezone()
    generated_at = now.strftime("%Y-%m-%d %H:%M:%S %Z (UTC%z)")
    src_sha = sha256_bytes(src_bytes)

    dossier = render_dossier(a.input.name, src_sha, sentences, structured, kept, stripped, egress, generated_at)
    a.outdir.mkdir(parents=True, exist_ok=True)
    dossier_path = a.outdir / "click-to-verify-dossier.html"
    dossier_bytes = dossier.encode("utf-8")
    dossier_path.write_bytes(dossier_bytes)

    tool_sha = sha256_bytes(Path(__file__).read_bytes())
    receipt = {
        "receipt_type": RECEIPT_NAME,
        "modeled_on": "FRE 902(14) - certified data copied from an electronic device, storage medium, or file, authenticated by a process of digital identification (hash)",
        "statement": "Records the SHA-256 hashes of the input and the generated dossier for this offline run so a reviewer can confirm the dossier is an unaltered copy of the generated output. It is a hash record, not a government certification or accreditation.",
        "tool": {"name": TOOL_NAME, "version": TOOL_VERSION, "sha256": tool_sha, "python": platform.python_version()},
        "generated_at_local": now.isoformat(timespec="seconds"),
        "generated_at_utc": now.astimezone(dt.timezone.utc).isoformat(timespec="seconds"),
        "hash_algorithm": "SHA-256",
        "input": {"file": a.input.name, "bytes": len(src_bytes), "sha256": src_sha, "label": "Fictional sample public-data fixture"},
        "output": {"file": dossier_path.name, "bytes": len(dossier_bytes), "sha256": sha256_bytes(dossier_bytes)},
        "citation_or_strip": {
            "candidates": len(CANDIDATES),
            "kept": [k["id"] for k in kept],
            "stripped": [{"id": s["id"], "reason": s["reason"]} for s in stripped],
        },
        "egress": egress,
        "network_calls_by_tool": 0,
    }
    receipt_path = a.outdir / "zero-egress-execution-receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"dossier: {dossier_path}")
    print(f"receipt: {receipt_path}")
    print(f"kept={len(kept)} stripped={len(stripped)} egress={egress['status']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
