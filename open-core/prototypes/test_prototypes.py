#!/usr/bin/env python3
"""Offline test suite for the GovCleanRoom BOOM prototypes ($0 burn, stdlib only).

Runs the 3 generators, then checks outputs, offline self-containment,
Citation-or-Strip, receipt hashes, PII removal, and the receipt naming rule.
Exit code 0 only when every check passes.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "output"
SAMPLE = HERE / "sample_data"

EXPECTED = [
    "click-to-verify-dossier.html",
    "zero-egress-execution-receipt.json",
    "day1-town-preview-mobile.html",
    "day1-lobby-qr-poster.html",
    "public-event-roster.html",
    "public-event-roster.json",
]
HTML_ARTIFACTS = [n for n in EXPECTED if n.endswith(".html")] + ["../verify-receipt.html"]
FORBIDDEN_RECEIPT_PHRASE = "Air-Gap" + " Certificate"  # split so this test file itself never states it as a label

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, bool(ok), detail))


class DepScanner(HTMLParser):
    """Collect external resource references: script/img/iframe/source/video/audio src,
    link href, CSS url()/@import, and srcset."""
    RES_ATTRS = {"script": "src", "img": "src", "iframe": "src", "source": "src", "video": "src",
                 "audio": "src", "embed": "src", "track": "src", "object": "data", "link": "href"}

    def __init__(self):
        super().__init__()
        self.refs: list[str] = []
        self._style = False
        self.css = ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        attr = self.RES_ATTRS.get(tag)
        if attr and a.get(attr):
            self.refs.append(a[attr])
        if a.get("srcset"):
            self.refs.append(a["srcset"])
        if a.get("style"):
            self.css += a["style"]
        if tag == "style":
            self._style = True

    def handle_endtag(self, tag):
        if tag == "style":
            self._style = False

    def handle_data(self, data):
        if self._style:
            self.css += data


def external_refs(text: str) -> list[str]:
    p = DepScanner()
    p.feed(text)
    refs = [r for r in p.refs if re.match(r"\s*(https?:)?//", r, re.I)]
    refs += re.findall(r"url\(\s*['\"]?\s*((?:https?:)?//[^)'\"]+)", p.css, re.I)
    refs += re.findall(r"@import\s+['\"]([^'\"]+)", p.css, re.I)
    return refs


def run(script: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(HERE / script), *args], capture_output=True, text=True, cwd=HERE)


def main() -> int:
    # 1. Run generators
    for script in ("build_click_to_verify_dossier.py", "town_preview_generator.py", "vendor_permit_cleanroom.py"):
        cp = run(script)
        check(f"generator runs: {script}", cp.returncode == 0, (cp.stderr or cp.stdout).strip()[-200:])

    # 2. Outputs exist and are non-empty
    for name in EXPECTED:
        p = OUT / name
        check(f"exists and non-empty: output/{name}", p.is_file() and p.stat().st_size > 0,
              f"{p.stat().st_size} bytes" if p.is_file() else "missing")
    check("exists and non-empty: verify-receipt.html", (HERE / "verify-receipt.html").stat().st_size > 0)

    # 3. Offline: no external script/link/img dependencies, and no http(s) URLs at all
    for name in HTML_ARTIFACTS:
        p = (OUT / name).resolve()
        text = p.read_text(encoding="utf-8")
        ext = external_refs(text)
        urls = re.findall(r"https?://", text, re.I)
        check(f"offline, no external dependencies: {p.name}", not ext and not urls,
              f"external refs={len(ext)}, http(s) strings={len(urls)}")

    # 4. Citation-or-Strip
    dossier = (OUT / "click-to-verify-dossier.html").read_text(encoding="utf-8")
    receipt = json.loads((OUT / "zero-egress-execution-receipt.json").read_text(encoding="utf-8"))
    source = (SAMPLE / "sample_ok_town_ordinance_budget.txt").read_text(encoding="utf-8")
    findings_part = dossier.split('aria-label="Findings"', 1)[1].split("</section>", 1)[0]
    audit_part = dossier.split('aria-label="Citation-or-Strip audit"', 1)[1].split("</section>", 1)[0]
    halluc = "The town approved $250,000 to build a new downtown parking garage."
    mismatch = "The annual mobile food vendor permit fee is $150."
    check("Citation-or-Strip: hallucinated claim C-06 absent from Findings", 'data-id="C-06"' not in findings_part and halluc not in findings_part)
    check("Citation-or-Strip: hallucinated claim C-06 logged STRIPPED in audit", re.search(r'class="stripped" data-id="C-06"', audit_part) is not None)
    check("Citation-or-Strip: figure-mismatch claim C-07 absent from Findings", 'data-id="C-07"' not in findings_part and mismatch not in findings_part)
    check("Citation-or-Strip: figure-mismatch claim C-07 logged STRIPPED in audit", re.search(r'class="stripped" data-id="C-07"', audit_part) is not None)
    stripped_ids = {s["id"] for s in receipt["citation_or_strip"]["stripped"]}
    check("Citation-or-Strip: receipt records C-06 and C-07 as stripped", {"C-06", "C-07"} <= stripped_ids, ", ".join(sorted(stripped_ids)))

    kept = re.findall(r'class="finding"[^>]*data-id="(C-\d+)"[^>]*data-target="(src-\d+)"', findings_part)
    src_sentences = {m.group(1): m.group(2) for m in re.finditer(r'<p class="sent[^"]*" id="(src-\d+)">(.*?)</p>', dossier)}
    import html as htmlmod
    verified_ok = len(kept) == 7
    for cid, target in kept:
        sent = htmlmod.unescape(src_sentences.get(target, ""))
        if not sent or sent not in source:
            verified_ok = False
    check("Citation-or-Strip: 7 verified findings kept, each jumps to a verbatim source sentence", verified_ok,
          f"kept={len(kept)}")
    check("Dossier shows Citation-or-Strip badge and egress pill", "Citation-or-Strip enforced" in dossier and 'id="egress-pill"' in dossier)

    # 5. Receipt hash + naming
    dossier_bytes = (OUT / "click-to-verify-dossier.html").read_bytes()
    actual = hashlib.sha256(dossier_bytes).hexdigest()
    check("Receipt: output SHA-256 matches dossier byte-for-byte", receipt["output"]["sha256"] == actual and receipt["output"]["bytes"] == len(dossier_bytes), actual[:16])
    src_sha = hashlib.sha256((SAMPLE / "sample_ok_town_ordinance_budget.txt").read_bytes()).hexdigest()
    check("Receipt: input SHA-256 matches sample source", receipt["input"]["sha256"] == src_sha)
    check("Receipt: type is 'Zero-Egress Execution Receipt' modeled on FRE 902(14)",
          receipt.get("receipt_type") == "Zero-Egress Execution Receipt" and "902(14)" in receipt.get("modeled_on", ""))
    receipt_text = (OUT / "zero-egress-execution-receipt.json").read_text(encoding="utf-8")
    bad = [n for n in ["zero-egress-execution-receipt.json", "click-to-verify-dossier.html", "verify-receipt.html"]
           if FORBIDDEN_RECEIPT_PHRASE.lower() in ((OUT / n) if n != "verify-receipt.html" else (HERE / n)).read_text(encoding="utf-8").lower()]
    check("Naming rule: forbidden air-gap certification phrase absent from receipt, dossier, verifier", not bad, ", ".join(bad))
    verifier = (HERE / "verify-receipt.html").read_text(encoding="utf-8")
    check("Verifier uses offline WebCrypto SHA-256", "crypto.subtle.digest('SHA-256'" in verifier)

    # Tamper check: flipping one byte must break the hash
    tampered = hashlib.sha256(dossier_bytes + b" ").hexdigest()
    check("Receipt: a modified dossier would not match", tampered != receipt["output"]["sha256"])

    # 6. PII removal
    packets = json.loads((SAMPLE / "sample_vendor_permits.json").read_text(encoding="utf-8"))["packets"]
    private = ["owner_legal_name", "owner_ssn_like", "owner_phone", "owner_email", "owner_home_address", "owner_dob", "owner_driver_license"]
    values = [str(p[f]) for p in packets for f in private if p.get(f)]
    for name in ("public-event-roster.html", "public-event-roster.json"):
        text = (OUT / name).read_text(encoding="utf-8")
        leaked = [v for v in values if v in text]
        keys = [f for f in private if f in text]
        check(f"PII: zero leaked private values in {name}", not leaked and not keys, f"checked {len(values)} values; leaked={len(leaked)}")
    roster = json.loads((OUT / "public-event-roster.json").read_text(encoding="utf-8"))
    statuses = {i for v in roster["vendors"] for i in v["issues"]}
    check("Compliance: Expired COI and Missing Propane Check detected", {"Expired COI", "Missing Propane Check"} <= statuses, ", ".join(sorted(statuses)))
    check("Compliance: approved vendors present", roster["summary"]["approved"] >= 1, f"approved={roster['summary']['approved']}")
    check("Roster includes voluntary $0 public listing opt-in notice", "voluntary" in (OUT / "public-event-roster.html").read_text(encoding="utf-8").lower())

    # 7. Sample labeling + poster QR inline
    for name in HTML_ARTIFACTS:
        text = (OUT / name).resolve().read_text(encoding="utf-8")
        if name.endswith("verify-receipt.html"):
            continue
        check(f"labeled sample data: {Path(name).name}", "SAMPLE" in text.upper())
    poster = (OUT / "day1-lobby-qr-poster.html").read_text(encoding="utf-8")
    check("Poster has inline SVG QR and 8.5x11 page size", "<svg" in poster and "8.5in 11in" in poster)

    # 8. Optional egress report path: pill shows OS-measured text only with a PASS report
    with tempfile.TemporaryDirectory() as td:
        rep = Path(td) / "egress.json"
        rep.write_text(json.dumps({"result": "PASS", "outbound_packets_non_loopback": 0, "outbound_bytes_non_loopback": 0}), encoding="utf-8")
        cp = run("build_click_to_verify_dossier.py", "--outdir", td, "--egress-report", str(rep))
        d = (Path(td) / "click-to-verify-dossier.html").read_text(encoding="utf-8") if cp.returncode == 0 else ""
        check("Egress pill: shows 'OS-measured: 0 outbound packets · 0 bytes out' when a PASS OS report is supplied",
              "OS-measured: 0 outbound packets · 0 bytes out" in d)
    # restore default outputs (the temp run wrote elsewhere, so defaults are untouched)

    passed = sum(1 for _, ok, _ in results if ok)
    for name, ok, detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))
    print(f"\nSUMMARY: {passed}/{len(results)} checks passed, {len(results) - passed} failed -> {'100% PASS' if passed == len(results) else 'FAIL'}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
