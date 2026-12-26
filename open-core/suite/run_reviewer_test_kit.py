#!/usr/bin/env python3
"""Module 2 - Reviewer Test Kit: "Don't trust us, check it" (GovCleanRoom suite).

One command an agency IT/security reviewer can run completely offline:

    python3 run_reviewer_test_kit.py

$0, Python stdlib only. It regenerates every suite output from the labeled
fictional sample data, runs positive and negative tests for Modules 1, 3, 4, 5
and 6, scans every generated HTML for external network references, scans outputs
for PII and forbidden compliance claims, checks that no suite module imports a
network library, and chains in ../trust-badges/verify_trust_pack.py (which also
runs ../prototypes/test_prototypes.py).

Writes output/reviewer-scorecard.html and output/reviewer-scorecard.json.
Exit code 0 ONLY when 100% of checks pass.
"""
from __future__ import annotations

import ast
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import adversarial_security_tests as adv  # noqa: E402
import citation_or_strip as cos  # noqa: E402
import mbom_gate  # noqa: E402
import open_records_desk as ora  # noqa: E402
import ordinance_budget_tracker as obt  # noqa: E402
import proof_security_tests as pst  # noqa: E402
from suite_common import OUT, SAMPLE, esc, find_pii, html_page, sha256_file, write_json  # noqa: E402
from tamper_evident_log import TamperEvidentLog, head_path_for, verify_chain, canonical_json  # noqa: E402

HERE = Path(__file__).resolve().parent
GOV = HERE.parent
TRUST = GOV / "trust-badges"

results: list[tuple[str, str, bool, str]] = []


def check(section: str, name: str, ok: bool, detail: str = "") -> None:
    results.append((section, name, bool(ok), detail))


def codes(res: dict) -> list[str]:
    return [r["reasonCode"] for r in res["reasons"]]


# ---------------------------------------------------------------- Module 3
def test_mbom(tmp: Path) -> None:
    S = "Module 3 - Model Provenance & MBOM Gate"
    template = mbom_gate.load_mbom()

    r = mbom_gate.evaluate({"name": "BAAI bge-small-en-v1.5"}, template)
    check(S, "BAAI/bge-small-en-v1.5 (on hold in MBOM template) is BLOCKED", r["decision"] == "BLOCK" and "BLOCK_PROHIBITED_ORIGIN" in codes(r), r["reasonCode"])
    for nm in ["Qwen2.5-7B-Instruct", "deepseek-ai/DeepSeek-V3", "01-ai/Yi-1.5-9B", "ERNIE-4.0", "THUDM/chatglm3-6b", "baichuan-inc/Baichuan2-7B"]:
        r = mbom_gate.evaluate({"name": nm}, template)
        check(S, f"Prohibited-origin model BLOCKED: {nm}", r["decision"] == "BLOCK" and "BLOCK_PROHIBITED_ORIGIN" in codes(r), r["reasonCode"])
    r = mbom_gate.evaluate({"name": "DeepSeek-R1-Distill-Llama-8B"}, template)
    check(S, "Distillate DeepSeek-R1-Distill-Llama-8B is BLOCKED as distillate", r["decision"] == "BLOCK" and "BLOCK_DISTILLATE_OF_PROHIBITED_ORIGIN" in codes(r), r["reasonCode"])
    r = mbom_gate.evaluate({"name": "Meta Llama-3.1-8B-Instruct", "baseModel": "Qwen2.5-7B"}, template)
    check(S, "US-named model distilled from Qwen is BLOCKED by lineage", r["decision"] == "BLOCK" and "BLOCK_DISTILLATE_OF_PROHIBITED_ORIGIN" in codes(r), r["reasonCode"])
    r = mbom_gate.evaluate({"name": "NVIDIA Llama-3.1-Nemotron-Nano-8B-v1"}, template)
    check(S, "Planned US model with placeholder MBOM hash is BLOCKED as unverified", r["decision"] == "BLOCK" and r["reasonCode"] == "BLOCK_UNVERIFIED_HASH", r["reasonCode"])

    # Approved fixture: copy of template with a computed hash for a dummy local weight file.
    weights = tmp / "nemotron-fixture.gguf"
    weights.write_bytes(b"SAMPLE DUMMY WEIGHTS - not a real model\n" * 64)
    good_hash = sha256_file(weights)
    approved = copy.deepcopy(template)
    for c in approved["components"]:
        if c.get("bom-ref") == "model-nemotron-nano-8b":
            c["hashes"] = [{"alg": "SHA-256", "content": good_hash}]
    name = "NVIDIA Llama-3.1-Nemotron-Nano-8B-v1"
    r = mbom_gate.evaluate({"name": name}, approved, weights)
    check(S, "Approved US model whose file SHA-256 matches MBOM PASSES", r["decision"] == "PASS" and r["reasonCode"] == "PASS_APPROVED", r["reasonCode"])

    tampered = tmp / "nemotron-tampered.gguf"
    b = bytearray(weights.read_bytes())
    b[10] ^= 0x01
    tampered.write_bytes(bytes(b))
    r = mbom_gate.evaluate({"name": name}, approved, tampered)
    check(S, "1-byte tampered model file is BLOCKED (hash mismatch)", r["decision"] == "BLOCK" and "BLOCK_HASH_MISMATCH" in codes(r), r["reasonCode"])
    r = mbom_gate.evaluate({"name": name, "sha256": "f" * 64}, approved, weights)
    check(S, "Declared hash that disagrees with file hash is BLOCKED", r["decision"] == "BLOCK" and "BLOCK_DECLARED_HASH_MISMATCH" in codes(r), r["reasonCode"])
    r = mbom_gate.evaluate({"name": name, "license": "CC-BY-NC-4.0"}, approved, weights)
    check(S, "License outside allowlist is BLOCKED", r["decision"] == "BLOCK" and "BLOCK_LICENSE_NOT_ALLOWLISTED" in codes(r), r["reasonCode"])
    r = mbom_gate.evaluate({"name": "unknown-local-model-7b"}, approved, weights)
    check(S, "Model not listed in MBOM is BLOCKED", r["decision"] == "BLOCK" and "BLOCK_NOT_IN_MBOM" in codes(r), r["reasonCode"])
    r = mbom_gate.evaluate({"name": name}, approved, tmp / "missing.gguf")
    check(S, "Missing model file is BLOCKED", r["decision"] == "BLOCK" and "BLOCK_MODEL_FILE_MISSING" in codes(r), r["reasonCode"])
    r1 = mbom_gate.evaluate({"name": name}, approved, weights)
    r2 = mbom_gate.evaluate({"name": name}, approved, weights)
    check(S, "Gate decisions are deterministic (same decisionSha256 on repeat)", r1["decisionSha256"] == r2["decisionSha256"])
    cp = subprocess.run([sys.executable, str(HERE / "mbom_gate.py"), "--name", "Qwen2.5-7B-Instruct"], capture_output=True, text=True)
    check(S, "CLI exits 2 on BLOCK", cp.returncode == 2, f"rc={cp.returncode}")


# ---------------------------------------------------------------- Module 5
def _fresh_log(tmp: Path, n: int = 6) -> tuple[Path, bytes, bytes]:
    d = Path(tempfile.mkdtemp(dir=tmp))
    lp = d / "audit.jsonl"
    log = TamperEvidentLog(lp)
    for i in range(n):
        log.append(f"EVENT_{i}", {"step": i, "note": "sample"})
    return lp, lp.read_bytes(), head_path_for(lp).read_bytes()


def test_log(tmp: Path) -> None:
    S = "Module 5 - Tamper-Evident Records Log"
    lp, orig, head = _fresh_log(tmp)
    hp = head_path_for(lp)

    def reset():
        lp.write_bytes(orig)
        hp.write_bytes(head)

    v = verify_chain(lp)
    check(S, "Untampered 6-entry chain verifies", v["ok"] and v["reasonCode"] == "CHAIN_VALID", v["reasonCode"])

    b = bytearray(orig)
    i = b.find(b"EVENT_3")
    b[i + 6] = ord("9") if b[i + 6] != ord("9") else ord("8")
    lp.write_bytes(bytes(b))
    v = verify_chain(lp)
    check(S, "Single-byte edit is CAUGHT at the exact index (3)", not v["ok"] and v["brokenIndex"] == 3 and v["reasonCode"] == "ENTRY_HASH_MISMATCH", f"{v['reasonCode']} @ {v['brokenIndex']}")
    reset()

    lp.write_bytes(orig.replace(b'"event":"EVENT_2"', b'"event": "EVENT_2"'))
    v = verify_chain(lp)
    check(S, "Whitespace-only byte edit is CAUGHT at index 2", not v["ok"] and v["brokenIndex"] == 2, f"{v['reasonCode']} @ {v['brokenIndex']}")
    reset()

    lines = orig.decode().splitlines(keepends=True)
    lp.write_text("".join(lines[:2] + lines[3:]))
    v = verify_chain(lp)
    check(S, "Deleted middle line is CAUGHT at index 2", not v["ok"] and v["brokenIndex"] == 2 and v["reasonCode"] == "DELETED_ENTRY", f"{v['reasonCode']} @ {v['brokenIndex']}")
    reset()

    l2 = lines[:]
    l2[1], l2[4] = l2[4], l2[1]
    lp.write_text("".join(l2))
    v = verify_chain(lp)
    check(S, "Reordered lines are CAUGHT at index 1", not v["ok"] and v["brokenIndex"] == 1 and v["reasonCode"] == "REORDERED_ENTRY", f"{v['reasonCode']} @ {v['brokenIndex']}")
    reset()

    lp.write_text("".join(lines[:-1]))
    v = verify_chain(lp)
    check(S, "Deleted tail line is CAUGHT at index 5", not v["ok"] and v["brokenIndex"] == 5 and v["reasonCode"] == "TRUNCATED_TAIL", f"{v['reasonCode']} @ {v['brokenIndex']}")
    reset()

    last = json.loads(lines[-1])
    forged = {"index": 6, "timestampLocal": last["timestampLocal"], "event": "FORGED_APPROVAL", "actor": "x",
              "details": {}, "piiRedactions": [], "prevEntrySha256": last["entrySha256"]}
    import hashlib
    forged["entrySha256"] = hashlib.sha256(canonical_json(forged).encode()).hexdigest()
    lp.write_text("".join(lines) + canonical_json(forged) + "\n")
    v = verify_chain(lp)
    check(S, "Forged but correctly hash-chained tail is CAUGHT at index 6", not v["ok"] and v["brokenIndex"] == 6 and v["reasonCode"] == "FORGED_TAIL", f"{v['reasonCode']} @ {v['brokenIndex']}")
    reset()

    cp = json.loads(head.decode())
    cp["entryCount"] = 99
    hp.write_text(json.dumps(cp))
    v = verify_chain(lp)
    check(S, "Edited checkpoint is CAUGHT", not v["ok"] and v["reasonCode"] == "CHECKPOINT_TAMPERED", v["reasonCode"])
    reset()

    hp.unlink()
    v = verify_chain(lp)
    check(S, "Missing checkpoint is CAUGHT", not v["ok"] and v["reasonCode"] == "CHECKPOINT_MISSING", v["reasonCode"])
    reset()

    head_hash = verify_chain(lp)["headSha256"]
    v = verify_chain(lp, expected_head="0" * 64)
    check(S, "Externally retained head hash mismatch is CAUGHT", not v["ok"] and v["reasonCode"] == "EXTERNAL_HEAD_MISMATCH", v["reasonCode"])
    check(S, "Externally retained head hash match verifies", verify_chain(lp, expected_head=head_hash)["ok"])

    # PII never stored raw
    d = Path(tempfile.mkdtemp(dir=tmp))
    pl = d / "pii.jsonl"
    TamperEvidentLog(pl).append("INTAKE", {"note": "call 918-555-0142 or mail requester.sample@example.invalid at 123 Sample Street"})
    txt = pl.read_text()
    check(S, "Log scrubs phone, email, and street address (stores only typed placeholders + value hashes)",
          "555-0142" not in txt and "example.invalid" not in txt and "Sample Street" not in txt and txt.count("REDACTED-") == 3)
    try:
        b = bytearray(lp.read_bytes())
        b[5] ^= 1
        lp.write_bytes(bytes(b))
        TamperEvidentLog(lp).append("AFTER_TAMPER", {})
        refused = False
    except RuntimeError:
        refused = True
    check(S, "Append refuses to extend a log that fails verification", refused)
    reset()


# ---------------------------------------------------------------- Module 4
def test_citation(tmp: Path) -> None:
    S = "Module 4 - Citation-or-Strip Report Checker"
    src = SAMPLE / "ordinance_budget"
    docs = cos.load_sources(src)
    draft = """# SAMPLE Draft Report

- "The sample ordinance sets the annual mobile food vendor permit fee at $75."
- The sample public works allocation is $412,000 for street maintenance and drainage.
- "The sample ordinance sets the annual mobile food vendor permit fee at $95."
- The sample ordinance sets the annual mobile food vendor permit fee at $175.
- "The sample parks and recreation allocation is $96,300 for the town park and the community splash pad." The allocation rose to $120,000.
- The town approved a new $2,000,000 sports complex.
- "Vendors using propane must pass a fire safety check by the Cedar Creek Volunteer Fire Department each permit year." (sample_fy2026_budget_ordinance.txt, sentence 13)
- "Vendors using propane must pass a fire safety check by the Cedar Creek Volunteer Fire Department each permit year." (sample_fy2026_budget_ordinance.txt, sentence 4)
"""
    res = cos.check_report(draft, docs)
    kept = {k["claim"] for k in res["kept"]}
    stripped = {s["claim"]: s["reasonCode"] for s in res["stripped"]}
    check(S, "Verbatim quoted sentence is KEPT", any("permit fee at $75" in k for k in kept))
    check(S, "Unquoted sentence that is verbatim in a source is KEPT", any("public works allocation is $412,000" in k for k in kept))
    check(S, "Altered quote ($95 vs $75) is STRIPPED", any("$95" in c and rc == "QUOTE_NOT_VERBATIM" for c, rc in stripped.items()))
    check(S, "Unquoted claim with altered figure ($175) is STRIPPED", any("$175" in c for c in stripped))
    check(S, "Quote plus unsupported figure ($120,000) is STRIPPED", any("$120,000" in c and rc == "FIGURE_NOT_IN_CITED_SOURCE" for c, rc in stripped.items()), str([rc for c, rc in stripped.items() if "$120,000" in c]))
    check(S, "Hallucinated claim ($2,000,000 sports complex) is STRIPPED", any("$2,000,000" in c for c in stripped))
    check(S, "Correct citation locator (sentence 13) is KEPT", any((k.get("locator") or {}).get("sentence") == 13 for k in res["kept"]))
    check(S, "Wrong citation locator (sentence 4) is STRIPPED as LOCATOR_MISMATCH", any(x["reasonCode"] == "LOCATOR_MISMATCH" for x in res["stripped"]))
    clean = res["cleanReport"]
    body = clean.split("## Citation-or-Strip Audit Appendix")[0]
    check(S, "Clean report body contains none of the stripped claims; appendix lists them", "$95" not in body and "$2,000,000" not in body and "$95" in clean and "$2,000,000" in clean)
    check(S, "Summary counts: 3 kept, 5 stripped", res["audit"]["summary"]["kept"] == 3 and res["audit"]["summary"]["stripped"] == 5, json.dumps(res["audit"]["summary"]))
    out = tmp / "cos"
    dp = tmp / "draft.md"
    dp.write_text(draft)
    cos.run(dp, src, out)
    check(S, "Checker writes clean report and audit JSON", (out / "verified-report.md").is_file() and (out / "verified-report-audit.json").is_file())
    again = cos.check_report(draft, docs)
    check(S, "Checker is deterministic across runs", again["cleanReport"] == clean)


# ---------------------------------------------------------------- Module 1
def test_ora(tmp: Path) -> None:
    S = "Module 1 - Open Records Response Desk"
    d = tmp / "ora"
    res = ora.run(SAMPLE / "sample_ora_request.json", SAMPLE / "ora_sources", d, planted_claims=ora.DEMO_PLANTED_CLAIMS)
    check(S, "Responsive documents grouped correctly (fee schedule, minutes, ordinance)",
          res["responsive"] == ["01_sample_fee_schedule.txt", "02_sample_council_minutes_2026_03.txt", "03_sample_ordinance_2026_14.txt"], ", ".join(res["responsive"]))
    check(S, "Non-responsive park rules and internal clerk intake note excluded",
          "04_sample_park_rules.txt" in res["nonResponsive"] and "05_sample_clerk_intake_notes.txt" in res["nonResponsive"])
    s = res["audit"]["summary"]
    check(S, "Draft letter: 8 verbatim cited sentences kept", s["kept"] == 8, json.dumps(s))
    check(S, "3 planted unsupported statements STRIPPED by Citation-or-Strip", s["stripped"] == 3, json.dumps(s))
    check(S, "Human Clerk Sign-Off defaults to PENDING_CLERK_SIGN_OFF and release not allowed",
          res["signoff"]["status"] == ora.PENDING and res["signoff"]["releaseAllowed"] is False)
    packet = (d / "ora-response-packet.html").read_text(encoding="utf-8")
    check(S, "Packet shows PENDING_CLERK_SIGN_OFF and SAMPLE label", "PENDING_CLERK_SIGN_OFF" in packet and "SAMPLE FICTIONAL DATA" in packet)
    partial = ora.run(SAMPLE / "sample_ora_request.json", SAMPLE / "ora_sources", tmp / "ora_partial",
                      signoff={"clerkName": "Sample Clerk", "attestationAccepted": True})
    check(S, "Incomplete sign-off (no title) stays PENDING_CLERK_SIGN_OFF", partial["signoff"]["status"] == ora.PENDING)
    noattest = ora.run(SAMPLE / "sample_ora_request.json", SAMPLE / "ora_sources", tmp / "ora_noattest",
                       signoff={"clerkName": "Sample Clerk", "clerkTitle": "Town Clerk", "attestationAccepted": False})
    check(S, "Sign-off without explicit attestation stays PENDING_CLERK_SIGN_OFF", noattest["signoff"]["status"] == ora.PENDING)
    signed = ora.run(SAMPLE / "sample_ora_request.json", SAMPLE / "ora_sources", tmp / "ora_signed",
                     signoff={"clerkName": "Sample Clerk (fictional)", "clerkTitle": "Town Clerk", "attestationAccepted": True})
    check(S, "Complete clerk sign-off moves status to CLERK_SIGNED_OFF", signed["signoff"]["status"] == ora.SIGNED)
    check(S, "Intake PII (phone, email, street) scrubbed: 3 redactions, none in outputs",
          res["redactions"] == 3 and not any(x in p.read_text(encoding="utf-8", errors="replace") for p in d.iterdir() for x in ["555-0142", "requester.sample", "Sample Street"]), f"redactions={res['redactions']}")
    check(S, "Run recorded in tamper-evident log and chain verifies", res["logResult"]["ok"], res["logResult"]["reasonCode"])
    events = [json.loads(l)["event"] for l in res["log"].read_text().splitlines()]
    check(S, "Log records load, PII scrub, grouping, Citation-or-Strip, sign-off status, packet",
          events == ["ORA_REQUEST_LOADED", "PII_SCRUB", "RESPONSIVE_GROUPED", "CITATION_OR_STRIP", "CLERK_SIGN_OFF_STATUS", "PACKET_WRITTEN"], ", ".join(events))
    rc = json.loads((d / "ora-zero-egress-execution-receipt.json").read_text())
    check(S, "Receipt is a 'Zero-Egress Execution Receipt' modeled on FRE 902(14)",
          rc["receipt_type"] == "Zero-Egress Execution Receipt" and rc["modeled_on"].startswith("FRE 902(14)"))
    ok_hashes = all(sha256_file(d / o["file"]) == o["sha256"] for o in rc["outputs"])
    check(S, "Receipt output hashes match the generated files", ok_hashes)
    lp = res["log"]
    b = bytearray(lp.read_bytes())
    i = b.find(b"PENDING_CLERK_SIGN_OFF")
    b[i] = ord("X")
    lp.write_bytes(bytes(b))
    v = verify_chain(lp)
    check(S, "Editing the logged sign-off status is CAUGHT", not v["ok"] and v["brokenIndex"] == 4, f"{v['reasonCode']} @ {v['brokenIndex']}")


# ---------------------------------------------------------------- Module 6
def test_tracker(tmp: Path) -> None:
    S = "Module 6 - Ordinance & Budget Change Tracker"
    sd = SAMPLE / "ordinance_budget"
    d = tmp / "obt"
    res = obt.run(sd / "sample_fy2026_budget_ordinance.txt", sd / "sample_fy2027_budget_ordinance.txt", d)
    rows = {r["id"]: r for r in res["result"]["rows"]}
    c = res["result"]["counts"]
    check(S, "Counts: 4 changed, 2 added, 1 removed, 6 unchanged", c == {"ADDED": 2, "REMOVED": 1, "CHANGED": 4, "UNCHANGED": 6, "UNVERIFIED_STRIPPED": 0}, json.dumps(c))
    expect = {"BUD-01": ("72700", "+3.95%"), "BUD-02": ("26500", "+6.43%"),
              "BUD-04": ("2250", "+12.00%"), "ORD-02": ("15", "+20.00%")}
    for cid, (chg, pct) in expect.items():
        dd = rows[cid]["dollarDeltas"]
        check(S, f"{cid} exact dollar delta {chg} ({pct})", rows[cid]["status"] == "CHANGED" and len(dd) == 1 and dd[0]["changeValue"] == chg and dd[0]["percentChange"] == pct,
              json.dumps(dd))
    check(S, "BUD-05 removed clause detected", rows["BUD-05"]["status"] == "REMOVED")
    check(S, "BUD-06 added clause detected with $12,400.00", rows["BUD-06"]["status"] == "ADDED" and rows["BUD-06"]["dollarDeltas"][0]["new"] == "$12,400.00")
    check(S, "ORD-07 added clause detected", rows["ORD-07"]["status"] == "ADDED")
    check(S, "Every cited clause verified verbatim in its source version", not res["result"]["unverified"])
    # planted tamper: a clause text altered after parsing must fail verbatim check
    orig_parse = obt.parse_clauses

    def bad_parse(p):
        cl, r = orig_parse(p)
        if "fy2027" in Path(p).name:
            for x in cl:
                if x["id"] == "ORD-02":
                    x["line"] = x["line"].replace("$90", "$95")
                    x["text"] = x["text"].replace("$90", "$95")
        return cl, r
    obt.parse_clauses = bad_parse
    try:
        bad = obt.diff(sd / "sample_fy2026_budget_ordinance.txt", sd / "sample_fy2027_budget_ordinance.txt")
    finally:
        obt.parse_clauses = orig_parse
    check(S, "Altered clause text fails verbatim verification and is marked UNVERIFIED_STRIPPED", bad["unverified"] == ["ORD-02"])
    # un-ided documents fall back to sequence alignment
    a = tmp / "plain_old.txt"
    b2 = tmp / "plain_new.txt"
    a.write_text("SAMPLE PUBLIC-DATA FIXTURE - FICTIONAL\nThe fee is $10.\nThe park opens at dawn.\n")
    b2.write_text("SAMPLE PUBLIC-DATA FIXTURE - FICTIONAL\nThe fee is $12.\nThe park opens at dawn.\nThe pool opens in June.\n")
    pd = obt.diff(a, b2)
    check(S, "Documents without clause ids diff by sequence alignment (1 changed, 1 added)", pd["counts"]["CHANGED"] == 1 and pd["counts"]["ADDED"] == 1, json.dumps(pd["counts"]))
    check(S, "Run recorded in tamper-evident log and chain verifies", res["logResult"]["ok"], res["logResult"]["reasonCode"])
    html = (d / "ordinance-budget-diff.html").read_text(encoding="utf-8")
    check(S, "Side-by-side brief shows both versions, dollar changes, and SAMPLE label",
          "FY2026 sample" in html and "FY2027 sample" in html and "+$72,700.00" in html and "SAMPLE FICTIONAL DATA" in html)
    rc = json.loads((d / "ordinance-budget-zero-egress-execution-receipt.json").read_text())
    check(S, "Receipt is a 'Zero-Egress Execution Receipt' and output hashes match",
          rc["receipt_type"] == "Zero-Egress Execution Receipt" and all(sha256_file(d / o["file"]) == o["sha256"] for o in rc["outputs"]))


# ---------------------------------------------------------------- cross-cutting
NET_ATTR = re.compile(r"(?:src|href|srcset|data|poster|action|formaction)\s*=\s*[\"']?\s*(?:https?:)?//", re.IGNORECASE)
NET_CSS = re.compile(r"(?:url\(\s*[\"']?\s*(?:https?:)?//|@import)", re.IGNORECASE)
NET_ANY = re.compile(r"https?://", re.IGNORECASE)
NETWORK_MODULES = {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "ssl", "asyncio", "xmlrpc", "telnetlib", "websocket", "aiohttp"}


def _p(*parts):
    return re.compile("".join(parts), re.IGNORECASE)


FORBIDDEN_CLAIMS = {
    "SOC 2 status claim": _p(r"soc\s*-?\s*2\s*(type\s*(i|1|ii|2)\s*)?(certified|compliant|certification)"),
    "ISO 27001 status claim": _p(r"iso[\s/-]*27001\s*(certified|compliant|certification)"),
    "FedRAMP status claim": _p(r"fedramp\s*(authorized|certified|compliant)"),
    "GovRAMP status claim": _p(r"(govramp|stateramp)\s*(authorized|certified|compliant)"),
    "CMMC status claim": _p(r"cmmc\s*(level\s*\d\s*)?(certified|compliant|certification)"),
    "NIST 800-171 status claim": _p(r"800-171\s*(compliant|certified)"),
    "forbidden receipt label": _p(r"air[\s-]?gap\s*(certificate|certified|certification)"),
}


def regenerate_outputs() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for p in OUT.iterdir():
        if p.is_file():
            p.unlink()
    subprocess.run([sys.executable, str(HERE / "open_records_desk.py")], check=True, capture_output=True)
    subprocess.run([sys.executable, str(HERE / "ordinance_budget_tracker.py")], check=True, capture_output=True)


def test_cross_cutting() -> None:
    S = "Cross-cutting - offline, privacy, naming"
    htmls = sorted(OUT.glob("*.html"))
    check(S, "Generated HTML outputs exist (ORA packet, change brief)", len(htmls) >= 2, f"{len(htmls)} files")
    bad = []
    for h in htmls:
        t = h.read_text(encoding="utf-8")
        if NET_ANY.search(t) or NET_ATTR.search(t) or NET_CSS.search(t):
            bad.append(h.name)
    check(S, f"Zero external network references (http/https/protocol-relative) in {len(htmls)} generated HTML files", not bad, ", ".join(bad))
    suite_html_refs = []
    for py in HERE.glob("*.py"):
        pass
    outputs = [p for p in OUT.iterdir() if p.is_file()]
    pii = []
    for p in outputs:
        t = p.read_text(encoding="utf-8", errors="replace")
        for hit in find_pii(t):
            pii.append(f"{p.name}: {hit['type']}")
        if "555-0142" in t or "requester.sample" in t or "Sample Street" in t:
            pii.append(f"{p.name}: planted intake PII")
    check(S, f"Zero PII leaks across {len(outputs)} generated output files", not pii, "; ".join(pii[:6]))
    scan = outputs + [p for p in HERE.glob("*.py")] + [p for p in HERE.glob("*.md")]
    claims = []
    for p in scan:
        t = p.read_text(encoding="utf-8", errors="replace")
        for label, rx in FORBIDDEN_CLAIMS.items():
            if rx.search(t):
                claims.append(f"{p.name}: {label}")
    check(S, f"Zero forbidden compliance claims or forbidden receipt labels across {len(scan)} suite files", not claims, "; ".join(claims))
    receipts = sorted(OUT.glob("*receipt*.json"))
    check(S, "Every suite receipt uses 'Zero-Egress Execution Receipt'", len(receipts) == 2 and all(json.loads(p.read_text())["receipt_type"] == "Zero-Egress Execution Receipt" for p in receipts), f"{len(receipts)} receipts")
    net = []
    for py in sorted(HERE.glob("*.py")):
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods = [node.module]
            for m in mods:
                if m.split(".")[0] in NETWORK_MODULES:
                    net.append(f"{py.name}: {m}")
    check(S, "No suite module imports a network library (socket, urllib, http, requests, ...)", not net, "; ".join(net))
    for lg in sorted(OUT.glob("*.jsonl")):
        v = verify_chain(lg)
        check(S, f"Delivered log verifies: {lg.name}", v["ok"], v["reasonCode"])
    signoff = json.loads((OUT / "ora-clerk-signoff.json").read_text())
    check(S, "Delivered ORA packet is PENDING_CLERK_SIGN_OFF", signoff["status"] == "PENDING_CLERK_SIGN_OFF")


def run_trust_pack() -> tuple[str, str]:
    cp = subprocess.run([sys.executable, "verify_trust_pack.py"], cwd=TRUST, capture_output=True, text=True)
    score = next((l for l in cp.stdout.splitlines() if l.startswith("SCORECARD:")), "")
    proto = next((l for l in cp.stdout.splitlines() if l.startswith("Prototype suite:")), "")
    m = re.search(r"(\d+)/(\d+) checks passed", score)
    check("Chained - trust-badges/verify_trust_pack.py", "Trust pack agency readiness scorecard passes",
          cp.returncode == 0 and m is not None and m.group(1) == m.group(2), score or cp.stderr[-200:])
    m2 = re.search(r"(\d+)/(\d+) checks passed", proto)
    check("Chained - prototypes/test_prototypes.py", "Prototype suite passes", m2 is not None and m2.group(1) == m2.group(2), proto)
    return score, proto


def render_scorecard(score: str, proto: str) -> str:
    passed = sum(1 for r in results if r[2])
    total = len(results)
    sections: dict[str, list] = {}
    for r in results:
        sections.setdefault(r[0], []).append(r)
    parts = ["<h1>GovCleanRoom Reviewer Scorecard</h1>",
             '<div class="muted">"Don\'t trust us, check it" - one-command offline verification of the GovCleanRoom contract-upgrade suite</div>',
             '<div class="banner">Runs fully offline on fictional SAMPLE data. Results describe these tests only; this is not a certification or accreditation.</div>',
             f'<div class="card"><span class="pill {"ok" if passed == total else "bad"}">{passed}/{total} checks passed</span> '
             f'{"100% PASS" if passed == total else "NOT READY"}<br><span class="muted">{esc(score)}<br>{esc(proto)}</span></div>']
    for sec, rows in sections.items():
        sp = sum(1 for r in rows if r[2])
        parts.append(f"<h2>{esc(sec)} ({sp}/{len(rows)})</h2><table><tr><th>Result</th><th>Check</th><th>Detail</th></tr>")
        for _, name, ok, detail in rows:
            parts.append(f'<tr><td><span class="pill {"ok" if ok else "bad"}">{"PASS" if ok else "FAIL"}</span></td><td>{esc(name)}</td><td>{esc(detail)}</td></tr>')
        parts.append("</table>")
    parts.append('<h2>Zero-Egress Execution Receipt</h2><div class="card">Suite receipts are SHA-256 hash records modeled on FRE 902(14), not government certifications. OS egress measurement is recorded separately with the workstation capture tools.</div>')
    return html_page("GovCleanRoom Reviewer Scorecard", "\n".join(parts))


def main() -> int:
    regenerate_outputs()
    with adv.runtime_zero_egress_guard():
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for fn in (test_mbom, test_log, test_citation, test_ora, test_tracker):
                try:
                    fn(tmp)
                except Exception as e:  # noqa: BLE001
                    check(fn.__name__, f"{fn.__name__} raised an exception", False, repr(e))
            try:
                adv.run_all(tmp, check)
            except Exception as e:  # noqa: BLE001
                check("Adversarial Security - Hardening & Red-Team Checks", "adversarial_security_tests raised an exception", False, repr(e))
            try:
                pst.run_all(tmp, check)
            except Exception as e:  # noqa: BLE001
                check("ProofSI v1.2.0", "proof_security_tests raised an exception", False, repr(e))
        try:
            test_cross_cutting()
        except Exception as e:  # noqa: BLE001
            check("Cross-cutting - offline, privacy, naming", "cross-cutting checks raised an exception", False, repr(e))
    score, proto = run_trust_pack()

    passed = sum(1 for r in results if r[2])
    total = len(results)
    print("GovCleanRoom Reviewer Test Kit - Agency Readiness Scorecard")
    print("=" * 64)
    current = None
    for sec, name, ok, detail in results:
        if sec != current:
            print(f"\n{sec}")
            current = sec
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  -> {detail}" if detail and not ok else (f"  ({detail})" if detail else "")))
    print("\n" + "=" * 64)
    suite_rows = [r for r in results if not r[0].startswith("Chained")]
    print(f"Suite checks: {sum(1 for r in suite_rows if r[2])}/{len(suite_rows)}")
    print(f"Trust pack: {score}")
    print(proto)
    print(f"REVIEWER SCORECARD: {passed}/{total} checks passed, {total - passed} failed -> {'100% PASS' if passed == total else 'NOT READY'}")

    (OUT / "reviewer-scorecard.html").write_text(render_scorecard(score, proto), encoding="utf-8")
    write_json(OUT / "reviewer-scorecard.json", {
        "passed": passed, "total": total, "allPassed": passed == total,
        "trustPack": score, "prototypes": proto,
        "checks": [{"section": s, "check": n, "result": "PASS" if ok else "FAIL", "detail": d} for s, n, ok, d in results],
    })
    sc = (OUT / "reviewer-scorecard.html").read_text(encoding="utf-8")
    if NET_ANY.search(sc):
        print("FAIL: reviewer scorecard HTML contains an external network reference")
        return 1
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
