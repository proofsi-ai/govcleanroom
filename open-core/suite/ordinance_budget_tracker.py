#!/usr/bin/env python3
"""Module 6 - Ordinance & Budget Change Tracker (GovCleanRoom suite).

$0, stdlib only, fully offline, deterministic. Compares two clearly labeled sample
public versions of a municipal budget/ordinance summary (FY2026 vs FY2027) and:
  * matches clauses by their bracketed clause id (e.g. [BUD-02]) or, without ids,
    by sequence alignment,
  * reports added, removed, changed, and unchanged clauses,
  * computes exact dollar deltas (old, new, change, percent) for every changed figure,
  * scrubs PII and defangs untrusted external URLs/CSS imports before verification
    and rendering,
  * verifies every cited clause verbatim against its scrubbed source version,
  * records the run in the tamper-evident hash-chained log, and
  * writes an offline side-by-side change brief (output/ordinance-budget-diff.html)
    plus a Zero-Egress Execution Receipt (modeled on FRE 902(14)).
"""
from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from suite_common import (OUT, SAMPLE, defang_untrusted, esc, file_record, html_page,  # noqa: E402
                          make_receipt, normalize_ws, scrub_filename, scrub_pii, write_json)
from tamper_evident_log import TamperEvidentLog, verify_chain  # noqa: E402

VERSION = "1.1.0"
ID_RE = re.compile(r"^\[([A-Z]+-\d+)\]\s*(.*)$")
MONEY_RE = re.compile(r"\$\s?(\d[\d,]*(?:\.\d+)?)")


def _clean_source_text(path: Path) -> tuple[str, int]:
    raw = Path(path).read_text(encoding="utf-8")
    scrubbed, rem = scrub_pii(raw)
    return defang_untrusted(scrubbed), len(rem)


def parse_clauses(path: Path) -> tuple[list[dict], int]:
    cleaned_src, redactions = _clean_source_text(path)
    clauses = []
    auto = 0
    for raw in cleaned_src.splitlines():
        line = raw.strip()
        if not line or line.upper().startswith("SAMPLE PUBLIC-DATA FIXTURE"):
            continue
        m = ID_RE.match(line)
        if m:
            clauses.append({"id": m.group(1), "text": normalize_ws(m.group(2)), "line": normalize_ws(line)})
        else:
            auto += 1
            clauses.append({"id": None, "text": normalize_ws(line), "line": normalize_ws(line), "auto": auto})
    if any(c["id"] for c in clauses):
        clauses = [c for c in clauses if c["id"]]
    return clauses, redactions


def money(text: str) -> list[Decimal]:
    return [Decimal(m.replace(",", "")) for m in MONEY_RE.findall(text)]


def fmt_money(d: Decimal) -> str:
    sign = "-" if d < 0 else ""
    return f"{sign}${abs(d):,.2f}"


def dollar_deltas(old: str, new: str) -> list[dict]:
    a, b = money(old), money(new)
    out = []
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else None
        y = b[i] if i < len(b) else None
        if x is not None and y is not None and x == y:
            continue
        delta = (y or Decimal(0)) - (x or Decimal(0))
        pct = None
        if x not in (None, Decimal(0)) and y is not None:
            pct = (delta / x * 100).quantize(Decimal("0.01"))
        out.append({
            "old": fmt_money(x) if x is not None else None,
            "new": fmt_money(y) if y is not None else None,
            "change": ("+" if delta > 0 else "") + fmt_money(delta),
            "changeValue": str(delta),
            "percentChange": (f"{'+' if pct > 0 else ''}{pct}%" if pct is not None else None),
        })
    return out


def diff(old_path: Path, new_path: Path) -> dict:
    old, red_a = parse_clauses(old_path)
    new, red_b = parse_clauses(new_path)
    old_src = normalize_ws(_clean_source_text(old_path)[0])
    new_src = normalize_ws(_clean_source_text(new_path)[0])
    rows = []
    if all(c["id"] for c in old + new):
        om = {c["id"]: c for c in old}
        nm = {c["id"]: c for c in new}
        order = [c["id"] for c in old] + [c["id"] for c in new if c["id"] not in om]
        for cid in order:
            o, n = om.get(cid), nm.get(cid)
            if o and n:
                status = "UNCHANGED" if o["text"] == n["text"] else "CHANGED"
            elif o:
                status = "REMOVED"
            else:
                status = "ADDED"
            rows.append({"id": cid, "status": status, "old": o["line"] if o else None, "new": n["line"] if n else None,
                         "dollarDeltas": dollar_deltas(o["text"] if o else "", n["text"] if n else "") if status != "UNCHANGED" else []})
    else:
        sm = difflib.SequenceMatcher(a=[c["text"] for c in old], b=[c["text"] for c in new], autojunk=False)
        k = 0
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal":
                for i in range(i1, i2):
                    k += 1
                    rows.append({"id": f"L-{k:02d}", "status": "UNCHANGED", "old": old[i]["line"], "new": new[j1 + i - i1]["line"], "dollarDeltas": []})
            elif tag == "replace":
                span = max(i2 - i1, j2 - j1)
                for t in range(span):
                    k += 1
                    o = old[i1 + t]["line"] if i1 + t < i2 else None
                    n = new[j1 + t]["line"] if j1 + t < j2 else None
                    st = "CHANGED" if o and n else ("REMOVED" if o else "ADDED")
                    rows.append({"id": f"L-{k:02d}", "status": st, "old": o, "new": n, "dollarDeltas": dollar_deltas(o or "", n or "")})
            elif tag == "delete":
                for i in range(i1, i2):
                    k += 1
                    rows.append({"id": f"L-{k:02d}", "status": "REMOVED", "old": old[i]["line"], "new": None, "dollarDeltas": dollar_deltas(old[i]["text"], "")})
            elif tag == "insert":
                for j in range(j1, j2):
                    k += 1
                    rows.append({"id": f"L-{k:02d}", "status": "ADDED", "old": None, "new": new[j]["line"], "dollarDeltas": dollar_deltas("", new[j]["text"])})

    unverified = []
    for r in rows:
        r["oldVerified"] = (r["old"] in old_src) if r["old"] else None
        r["newVerified"] = (r["new"] in new_src) if r["new"] else None
        if r["oldVerified"] is False or r["newVerified"] is False:
            unverified.append(r["id"])
            r["status"] = "UNVERIFIED_STRIPPED"
    counts = {s: sum(1 for r in rows if r["status"] == s) for s in ["ADDED", "REMOVED", "CHANGED", "UNCHANGED", "UNVERIFIED_STRIPPED"]}
    return {"rows": rows, "counts": counts, "unverified": unverified, "piiRedactions": red_a + red_b}


def render(old_path: Path, new_path: Path, result: dict, log_result: dict, receipt_name: str, labels: tuple[str, str]) -> str:
    cls = {"ADDED": "added", "REMOVED": "removed", "CHANGED": "changed", "UNVERIFIED_STRIPPED": "removed"}
    pill = {"ADDED": "ok", "CHANGED": "warn", "REMOVED": "bad", "UNVERIFIED_STRIPPED": "bad"}
    trs = []
    for r in result["rows"]:
        deltas = "<br>".join(
            f"{esc(d['old'] or '-')} &rarr; {esc(d['new'] or '-')} (<b>{esc(d['change'])}</b>{', ' + esc(d['percentChange']) if d['percentChange'] else ''})"
            for d in r["dollarDeltas"]) or "<span class=\"muted\">-</span>"

        def cell(txt, ok):
            if txt is None:
                return '<span class="muted">-</span>'
            mark = ' <span class="pill ok">verbatim</span>' if ok else ' <span class="pill bad">not verbatim</span>'
            return esc(defang_untrusted(txt)) + mark

        trs.append(f'<tr class="{cls.get(r["status"], "")}"><td><b>{esc(r["id"])}</b><br><span class="pill {pill.get(r["status"], "")}">{esc(r["status"])}</span></td>'
                   f'<td>{cell(r["old"], r["oldVerified"])}</td><td>{cell(r["new"], r["newVerified"])}</td><td>{deltas}</td></tr>')
    c = result["counts"]
    old_disp = scrub_filename(old_path.name)[0]
    new_disp = scrub_filename(new_path.name)[0]
    body = f"""
<h1>Ordinance &amp; Budget Change Brief</h1>
<div class="muted">GovCleanRoom Ordinance &amp; Budget Change Tracker - offline, deterministic</div>
<div class="banner">SAMPLE FICTIONAL DATA - {esc(defang_untrusted(labels[0]))} vs {esc(defang_untrusted(labels[1]))}. Not a real budget or ordinance of any Oklahoma town.</div>
<div class="card"><b>{c['CHANGED']}</b> changed &nbsp; <b>{c['ADDED']}</b> added &nbsp; <b>{c['REMOVED']}</b> removed &nbsp; <b>{c['UNCHANGED']}</b> unchanged &nbsp; <b>{c['UNVERIFIED_STRIPPED']}</b> unverified (stripped)<br>
<span class="muted">Old: {esc(old_disp)} &nbsp; New: {esc(new_disp)}</span></div>
<table><tr><th>Clause</th><th>{esc(defang_untrusted(labels[0]))}</th><th>{esc(defang_untrusted(labels[1]))}</th><th>Dollar change</th></tr>{''.join(trs)}</table>
<h2>Tamper-evident log</h2>
<div class="card"><span class="pill {'ok' if log_result['ok'] else 'bad'}">{esc(log_result['reasonCode'])}</span> {esc(log_result['detail'])}<br><span class="muted">Head SHA-256:</span> <code>{esc(log_result.get('headSha256', ''))}</code></div>
<h2>Zero-Egress Execution Receipt</h2>
<div class="card">Receipt file: <code>{esc(receipt_name)}</code>. Modeled on FRE 902(14); a SHA-256 hash record, not a government certification.<br><span class="muted">OS egress measurement not recorded for this run.</span></div>
"""
    return html_page("Ordinance & Budget Change Brief (SAMPLE)", body)


def run(old_path: Path, new_path: Path, outdir: Path, labels=("FY2026 sample", "FY2027 sample"),
        log_path: Path | None = None) -> dict:
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    log_path = Path(log_path) if log_path else outdir / "ordinance-budget-audit-log.jsonl"
    for p in [log_path, Path(str(log_path) + ".head.json")]:
        if p.exists():
            p.unlink()
    log = TamperEvidentLog(log_path)
    old_rec = file_record(Path(old_path))
    new_rec = file_record(Path(new_path))
    old_rec["file"] = scrub_filename(Path(old_path).name)[0]
    new_rec["file"] = scrub_filename(Path(new_path).name)[0]
    log.append("VERSIONS_LOADED", {"old": old_rec, "new": new_rec})
    result = diff(Path(old_path), Path(new_path))
    log.append("DIFF_COMPUTED", {"counts": result["counts"], "unverified": result["unverified"],
                                "piiRedactions": result["piiRedactions"]})
    json_path = write_json(outdir / "ordinance-budget-diff.json", {
        "label": "SAMPLE FICTIONAL DATA",
        "old": old_rec, "new": new_rec, **result})
    receipt_path = outdir / "ordinance-budget-zero-egress-execution-receipt.json"
    html_path = outdir / "ordinance-budget-diff.html"
    log_result = verify_chain(log_path)
    html_path.write_text(render(Path(old_path), Path(new_path), result, log_result, receipt_path.name, labels), encoding="utf-8")
    log.append("BRIEF_WRITTEN", {"brief": html_path.name, "sha256": file_record(html_path)["sha256"]})
    log_result = verify_chain(log_path)
    in_old = dict(old_rec, label=labels[0] + " - fictional sample")
    in_new = dict(new_rec, label=labels[1] + " - fictional sample")
    receipt = make_receipt(Path(__file__).resolve(), VERSION,
                           [in_old, in_new],
                           [file_record(json_path), file_record(html_path), file_record(log_path)],
                           {"diff_counts": result["counts"],
                            "verbatim_verification": {"unverified": result["unverified"]},
                            "audit_log": {"file": log_path.name, "verification": log_result["reasonCode"],
                                          "headSha256": log_result.get("headSha256")}})
    write_json(receipt_path, receipt)
    return {"result": result, "html": html_path, "json": json_path, "receipt": receipt_path,
            "log": log_path, "logResult": log_result}


def main(argv=None) -> int:
    d = SAMPLE / "ordinance_budget"
    ap = argparse.ArgumentParser(description="Ordinance & Budget Change Tracker (offline)")
    ap.add_argument("--old", type=Path, default=d / "sample_fy2026_budget_ordinance.txt")
    ap.add_argument("--new", type=Path, default=d / "sample_fy2027_budget_ordinance.txt")
    ap.add_argument("--outdir", type=Path, default=OUT)
    a = ap.parse_args(argv)
    res = run(a.old, a.new, a.outdir)
    print(json.dumps(res["result"]["counts"]))
    for r in res["result"]["rows"]:
        if r["status"] != "UNCHANGED":
            print(r["id"], r["status"], [(x["old"], x["new"], x["change"], x["percentChange"]) for x in r["dollarDeltas"]])
    print("Log:", res["logResult"]["reasonCode"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
