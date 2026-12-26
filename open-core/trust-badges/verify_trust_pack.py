#!/usr/bin/env python3
"""Agency Readiness Test Harness for the GovCleanRoom trust-badges pack.

$0, stdlib only, offline. Checks:
  1. mbom-template.json structure and required fields (CycloneDX-style, AI SBOM clusters).
  2. Every file in trust-badges/ and prototypes/output/: no forbidden compliance claims.
  3. Same files: no private founder home address, personal email, phone, SSN, or secrets.
  4. Required deliverables exist and carry required honest wording.
  5. Runs prototypes/test_prototypes.py as part of the full check.
Exit code 0 only when every check passes.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GOV = HERE.parent
PROTO = GOV / "prototypes"
OUT = PROTO / "output"

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, bool(ok), detail))


# Forbidden claim patterns are assembled from parts so this harness file does not
# itself contain the phrases it forbids.
def _p(*parts: str) -> re.Pattern[str]:
    return re.compile("".join(parts), re.IGNORECASE)

FORBIDDEN_CLAIMS = {
    "SOC 2 audit-status claim": _p(r"soc\s*-?\s*2\s*(type\s*(i|1|ii|2)\s*)?(certified|compliant|certification|attestation report)"),
    "ISO 27001 status claim": _p(r"iso[\s/-]*27001\s*(certified|compliant|certification)"),
    "FedRAMP authorization claim": _p(r"fedramp\s*(authorized|certified|compliant|ready status)"),
    "GovRAMP/StateRAMP claim": _p(r"(govramp|stateramp)\s*(authorized|certified|compliant)"),
    "CMMC status claim": _p(r"cmmc\s*(level\s*\d\s*)?(certified|compliant|certification)"),
    "NIST 800-171 compliance claim": _p(r"800-171\s*(compliant|certified)"),
    "air-gap label claim": _p(r"air[\s-]?gap\s*(certificate|certified|certification)"),
}

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
ALLOWED_EMAIL_DOMAINS = ("proofsisecurity.com", "cisa.dhs.gov", "example.com", "example.invalid", "omes.ok.gov")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
PHONE_RE = re.compile(r"(?<!\d)(\(\d{3}\)\s?|\d{3}[-.])\d{3}[-.]\d{4}(?!\d)")
STREET_RE = re.compile(r"\b\d{1,6}\s+(?:(?:[NSEW]\.?|\d+(?:st|nd|rd|th)?|[A-Z][a-z]+)\s+){1,5}(?:Street|St|Avenue|Ave|Road|Rd|Drive|Dr|Lane|Ln|Boulevard|Blvd|Court|Ct|Way|Place|Pl|Terrace|Ter|Circle|Cir|Parkway|Pkwy|Highway|Hwy)\b\.?")
SECRET_RE = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----|\bsk-[A-Za-z0-9]{20,}|\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{30,})")
TEXT_EXT = {".md", ".json", ".html", ".py", ".txt", ".ps1", ".csv"}


def scan_files() -> list[Path]:
    files = [p for p in HERE.rglob("*") if p.is_file() and p.suffix.lower() in TEXT_EXT]
    files += [p for p in OUT.rglob("*") if p.is_file() and p.suffix.lower() in TEXT_EXT]
    return sorted(files)


def validate_mbom() -> None:
    path = HERE / "mbom-template.json"
    try:
        m = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        check("MBOM: parses as JSON", False, str(e))
        return
    check("MBOM: parses as JSON", True)
    check("MBOM: CycloneDX bomFormat and specVersion", m.get("bomFormat") == "CycloneDX" and bool(m.get("specVersion")))
    md = m.get("metadata", {})
    check("MBOM: metadata timestamp, authors, component", bool(md.get("timestamp")) and bool(md.get("authors")) and md.get("component", {}).get("name") == "GovCleanRoom")
    props = {p.get("name"): p.get("value", "") for p in md.get("properties", [])}
    clusters = ["Metadata", "System Level Properties", "Models", "Datasets", "Infrastructure", "Security Properties", "Key Performance Indicators"]
    missing = [c for c in clusters if c not in props.get("govcleanroom:clusters", "")]
    check("MBOM: declares all 7 CISA/G7 AI SBOM clusters", not missing, ", ".join(missing))
    comps = m.get("components", [])
    models = [c for c in comps if c.get("type") == "machine-learning-model"]
    check("MBOM: has machine-learning-model components", len(models) >= 2, f"models={len(models)}")
    bad = []
    for c in models:
        cp = {p.get("name"): p.get("value", "") for p in c.get("properties", [])}
        hashes = c.get("hashes", [])
        sha_ok = any(h.get("alg") == "SHA-256" and (h.get("content") == "PENDING_COMPUTE_FROM_APPROVED_FILE" or re.fullmatch(r"[0-9a-f]{64}", h.get("content", ""))) for h in hashes)
        if not (c.get("name") and c.get("licenses") and sha_ok and cp.get("govcleanroom:originCountry") and cp.get("govcleanroom:originOrg") and "govcleanroom:distilledFromBlockedOrigin" in cp):
            bad.append(c.get("name", "?"))
    check("MBOM: every model has name, license, SHA-256 hash field, origin country/org, distillate flag", not bad, ", ".join(bad))
    x = m.get("x-govcleanroom", {})
    for key in ["systemLevelProperties", "datasets", "infrastructure", "securityProperties", "keyPerformanceIndicators", "modelOriginPolicy"]:
        check(f"MBOM: section present: {key}", key in x)
    block = [b.lower() for b in x.get("modelOriginPolicy", {}).get("prohibitedOriginBlocklist", [])]
    check("MBOM: prohibited-origin blocklist includes DeepSeek and Qwen", "deepseek" in block and "qwen" in block)
    names = " ".join(c.get("name", "").lower() for c in comps)
    hit = [b for b in block if b and b in names]
    check("MBOM: no blocklisted-origin model listed as a component", not hit, ", ".join(hit))
    check("MBOM: no certifications claimed", x.get("securityProperties", {}).get("certificationsClaimed") == [])
    allowed_origin = [c.get("name") for c in models if {p.get("name"): p.get("value") for p in c.get("properties", [])}.get("govcleanroom:approvalStatus") == "planned-allowlisted" and {p.get("name"): p.get("value") for p in c.get("properties", [])}.get("govcleanroom:originCountry") != "US"]
    check("MBOM: allowlisted planned models are US-origin", not allowed_origin, ", ".join(allowed_origin))


def main() -> int:
    # Auditor Kit ships only public-safe trust material; internal drafts are excluded.
    required = [
        "cisa-secure-by-design-pledge-packet.md",
        "mbom-template.json",
        "verify_trust_pack.py",
    ]
    for n in required:
        p = HERE / n
        check(f"Deliverable exists: {n}", p.is_file() and p.stat().st_size > 0)

    validate_mbom()

    files = scan_files()
    check("Scan set includes trust-badges and prototypes/output", any(f.is_relative_to(HERE) for f in files) and any(f.is_relative_to(OUT) for f in files), f"files={len(files)}")
    claim_hits, pii_hits = [], []
    for f in files:
        text = f.read_text(encoding="utf-8", errors="replace")
        rel = f.relative_to(GOV)
        for label, rx in FORBIDDEN_CLAIMS.items():
            for mt in rx.finditer(text):
                claim_hits.append(f"{rel}: {label}: {mt.group(0)}")
        for em in EMAIL_RE.findall(text):
            if not em.lower().endswith(ALLOWED_EMAIL_DOMAINS):
                pii_hits.append(f"{rel}: email {em}")
        for rx, label in [(SSN_RE, "SSN-like"), (PHONE_RE, "phone-like"), (STREET_RE, "street address"), (SECRET_RE, "secret-like")]:
            for mt in rx.finditer(text):
                pii_hits.append(f"{rel}: {label}: {mt.group(0)}")
    check(f"Claims: zero forbidden compliance claims across {len(files)} files", not claim_hits, "; ".join(claim_hits[:8]))
    check(f"Privacy: zero private address, personal email, phone, SSN, or secret leaks across {len(files)} files", not pii_hits, "; ".join(pii_hits[:8]))

    pledge = (HERE / "cisa-secure-by-design-pledge-packet.md").read_text(encoding="utf-8") if (HERE / "cisa-secure-by-design-pledge-packet.md").exists() else ""
    goals = ["Multi-factor authentication", "Default passwords", "Reducing entire classes of vulnerability", "Security patches", "Vulnerability disclosure policy", "CVEs", "Evidence of intrusions"]
    miss = [g for g in goals if g not in pledge]
    check("Pledge packet: all 7 CISA pledge goals mapped", not miss, ", ".join(miss))
    check("Pledge packet: marked NOT SUBMITTED and gives official URL", "NOT SUBMITTED" in pledge and "https://www.cisa.gov/securebydesign/pledge" in pledge)
    receipt = OUT / "zero-egress-execution-receipt.json"
    try:
        rt = json.loads(receipt.read_text(encoding="utf-8")).get("receipt_type")
    except Exception:  # noqa: BLE001
        rt = None
    check("Receipt naming: prototype receipt_type is 'Zero-Egress Execution Receipt'", rt == "Zero-Egress Execution Receipt", str(rt))

    cp = subprocess.run([sys.executable, "test_prototypes.py"], cwd=PROTO, capture_output=True, text=True)
    summ = next((l for l in cp.stdout.splitlines() if l.startswith("SUMMARY:")), "")
    mt = re.search(r"(\d+)/(\d+) checks passed", summ)
    proto_ok = cp.returncode == 0 and mt is not None and mt.group(1) == mt.group(2)
    check("Prototypes: test_prototypes.py passes", proto_ok, summ or (cp.stderr.strip()[-200:]))

    passed = sum(1 for _, ok, _ in results if ok)
    print("GovCleanRoom Agency Readiness Scorecard")
    print("=" * 44)
    for name, ok, detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  -> {detail}" if detail and not ok else (f"  ({detail})" if detail else "")))
    print("=" * 44)
    pct = round(100 * passed / len(results)) if results else 0
    print(f"SCORECARD: {passed}/{len(results)} checks passed, {len(results) - passed} failed -> {pct}% {'PASS' if passed == len(results) else 'NOT READY'}")
    if mt:
        print(f"Prototype suite: {summ}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
