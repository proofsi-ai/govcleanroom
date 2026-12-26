#!/usr/bin/env python3
"""Module 1 - Open Records Response Desk for 1-person clerk offices (GovCleanRoom suite).

$0, stdlib only, fully offline. For a clearly labeled fictional sample Oklahoma
Open Records Act (51 O.S. Section 24A) request and a folder of sample public
municipal documents, the desk:
  1. scrubs personal contact details from intake material, request fields, and
     filenames (raw values never written out),
  2. groups responsive documents by deterministic search-term matching,
  3. drafts a cited clerk response letter in which every quoted sentence is verbatim,
  4. runs the draft through citation_or_strip.py (unsupported claims are stripped),
  5. adds a mandatory Human Clerk Sign-Off attestation block that stays
     PENDING_CLERK_SIGN_OFF until a clerk signs and cryptographically binds the
     sign-off to the SHA-256 of ora-verified-letter.md and ora-response-packet.html,
  6. records each step in the tamper-evident hash-chained log, and
  7. writes an offline response packet (output/ora-response-packet.html) and a
     Zero-Egress Execution Receipt (modeled on FRE 902(14)).

The desk drafts; the clerk decides. It never releases records or sends anything.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import citation_or_strip as cos  # noqa: E402
from suite_common import (OUT, SAMPLE, canonical_json, defang_untrusted, esc, file_record,  # noqa: E402
                          find_pii, html_page, make_receipt, normalize_ws, now_stamps,
                          scrub_filename, scrub_pii, sha256_bytes, sha256_file,
                          split_sentences, write_json)
from tamper_evident_log import TamperEvidentLog, verify_chain  # noqa: E402

VERSION = "1.1.0"
DEMO_PLANTED_CLAIMS = [
    '"The annual mobile food vendor permit fee is $150." (01_sample_fee_schedule.txt, sentence 7)',
    '"Mobile food vendors may operate on Main Street without a town permit."',
    "The Town Council waived all mobile food vendor fees for 2026.",
]
PENDING = "PENDING_CLERK_SIGN_OFF"
SIGNED = "CLERK_SIGNED_OFF"
ATTESTATION_TEXT = ("I am the clerk responsible for this request. I reviewed every quoted sentence against the "
                    "source records, decided which records are released or withheld, and approve this response "
                    "for release.")


def _seal_signoff(block: dict) -> str:
    body = {k: v for k, v in block.items() if k != "signoffSealSha256"}
    return sha256_bytes(canonical_json(body).encode("utf-8"))


def _scrub_request(request: dict) -> tuple[dict, list[dict]]:
    removed: list[dict] = []
    clean = dict(request)
    for k in ("requestId", "statuteReference", "publicBody", "receivedDate", "requester", "requestText", "label", "responseDeadlineNote"):
        if k in clean and isinstance(clean[k], str):
            s, rem = scrub_pii(clean[k])
            removed.extend(rem)
            clean[k] = defang_untrusted(s)
    return clean, removed


def group_responsive(sources_dir: Path, terms: list[str]) -> tuple[list[dict], list[dict]]:
    responsive, non_responsive = [], []
    for p in sorted(Path(sources_dir).glob("*.txt")):
        raw = p.read_text(encoding="utf-8")
        text, redactions = scrub_pii(raw)
        text = defang_untrusted(text)
        disp_name, name_redactions = scrub_filename(p.name)
        redactions = redactions + name_redactions
        low = text.lower()
        matched = sorted({t for t in terms if t.lower() in low})
        sents = split_sentences(text)
        hits = []
        for i, s in enumerate(sents):
            mt = sorted({t for t in terms if t.lower() in s.lower()})
            if mt and i >= 3 and not s.upper().startswith("SAMPLE PUBLIC-DATA FIXTURE"):
                hits.append({"sentence": i + 1, "text": s, "matchedTerms": mt})
        internal = "INTERNAL CLERK NOTE" in raw.upper() or p.name.endswith("_intake_notes.txt")
        rec = {"file": disp_name, "sourcePath": p, "internal": internal, "matchedTerms": matched,
               "responsiveSentences": hits, "piiRedactions": redactions, "scrubbedText": text}
        (responsive if matched and not internal else non_responsive).append(rec)
    return responsive, non_responsive


def draft_letter(request: dict, responsive: list[dict], planted_claims: list[str] | None = None) -> str:
    lines = [
        "# SAMPLE Draft Open Records Response (fictional)",
        "",
        f"::meta:: Request ID: {request['requestId']}",
        f"::meta:: Authority: {request['statuteReference']}",
        f"::meta:: Prepared By: {request['publicBody']}",
        f"::meta:: Date: {request['receivedDate']}",
        f"::meta:: Source Count: {len(responsive)}",
        "",
        "## Records located",
        "",
    ]
    for d in responsive:
        lines.append(f"::meta:: Subject: {d['file']}")
        for h in d["responsiveSentences"]:
            lines.append(f'- "{h["text"]}" ({d["file"]}, sentence {h["sentence"]})')
        lines.append("")
    if planted_claims:
        lines.append("## Additional draft statements (checked by Citation-or-Strip)")
        lines.append("")
        for c in planted_claims:
            lines.append(f"- {c}")
        lines.append("")
    lines += [
        "## Clerk decision",
        "",
        "::meta:: Status: Pending Human Clerk Sign-Off",
    ]
    return "\n".join(lines) + "\n"


def sign_off_block(signoff: dict | None, verified_letter_sha256: str | None = None,
                   response_packet_sha256: str | None = None) -> dict:
    block = {
        "required": True,
        "status": PENDING,
        "attestationText": ATTESTATION_TEXT,
        "clerkName": None,
        "clerkTitle": None,
        "signedAtLocal": None,
        "releaseAllowed": False,
        "verifiedLetterSha256": verified_letter_sha256,
        "responsePacketSha256": response_packet_sha256,
        "note": "This draft response cannot be released until the responsible clerk signs this attestation.",
    }
    if signoff:
        name = defang_untrusted(str(signoff.get("clerkName", ""))).strip()
        title = defang_untrusted(str(signoff.get("clerkTitle", ""))).strip()
        attested = signoff.get("attestationAccepted") is True
        if name and title and attested:
            local, _ = now_stamps()
            block.update({"status": SIGNED, "clerkName": name, "clerkTitle": title,
                          "signedAtLocal": local, "releaseAllowed": True,
                          "note": "Signed by the responsible clerk and cryptographically bound to packet artifacts."})
        else:
            block["note"] = ("Sign-off rejected: clerk name, clerk title, and explicit attestation acceptance are all "
                             "required. Status remains PENDING_CLERK_SIGN_OFF.")
    block["signoffSealSha256"] = _seal_signoff(block)
    return block


def bind_signoff_artifacts(block: dict, verified_letter_path: Path, response_packet_path: Path) -> dict:
    bound = dict(block)
    bound["verifiedLetterSha256"] = sha256_file(Path(verified_letter_path))
    bound["responsePacketSha256"] = sha256_file(Path(response_packet_path))
    bound["signoffSealSha256"] = _seal_signoff(bound)
    return bound


def verify_clerk_signoff(signoff_path: Path, verified_letter_path: Path, response_packet_path: Path) -> dict:
    """Verify that a signed clerk attestation is complete, sealed, and matches both
    ora-verified-letter.md and ora-response-packet.html byte-for-byte."""
    sp, lp, pp = Path(signoff_path), Path(verified_letter_path), Path(response_packet_path)
    if not sp.is_file():
        return {"ok": False, "reasonCode": "SIGNOFF_MISSING", "detail": "Sign-off JSON file not found."}
    try:
        block = json.loads(sp.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"ok": False, "reasonCode": "SIGNOFF_MALFORMED", "detail": "Sign-off JSON is not valid JSON."}
    if block.get("signoffSealSha256") != _seal_signoff(block):
        return {"ok": False, "reasonCode": "SIGNOFF_SEAL_TAMPERED", "detail": "Sign-off JSON seal does not match its contents."}
    if block.get("status") != SIGNED or block.get("releaseAllowed") is not True:
        return {"ok": False, "reasonCode": "SIGNOFF_NOT_SIGNED", "detail": f"Status is {block.get('status')}; release is not allowed."}
    if not str(block.get("clerkName") or "").strip() or not str(block.get("clerkTitle") or "").strip():
        return {"ok": False, "reasonCode": "SIGNOFF_BLANK_CLERK", "detail": "Clerk name or title is blank."}
    if not lp.is_file() or block.get("verifiedLetterSha256") != sha256_file(lp):
        return {"ok": False, "reasonCode": "LETTER_TAMPERED_POST_SIGNOFF",
                "detail": "ora-verified-letter.md SHA-256 does not match the hash bound at clerk sign-off."}
    if not pp.is_file() or block.get("responsePacketSha256") != sha256_file(pp):
        return {"ok": False, "reasonCode": "PACKET_TAMPERED_POST_SIGNOFF",
                "detail": "ora-response-packet.html SHA-256 does not match the hash bound at clerk sign-off."}
    return {"ok": True, "reasonCode": "SIGNOFF_VERIFIED",
            "detail": "Clerk sign-off seal, clerk identity, verified letter hash, and HTML packet hash all agree."}


def _md_to_html(md: str) -> str:
    out = []
    in_list = False
    for line in md.splitlines():
        s = line.strip()
        if s.startswith("- "):
            if not in_list:
                out.append("<ul>")
                in_list = True
            body = esc(defang_untrusted(s[2:]))
            body = re.sub(r"\[STRIPPED (K-\d+)", r"<span class=\"pill bad\">STRIPPED \1</span>", body)
            out.append(f"<li>{body}</li>")
            continue
        if in_list:
            out.append("</ul>")
            in_list = False
        if not s:
            continue
        if s.startswith("### "):
            out.append(f"<h3>{esc(defang_untrusted(s[4:]))}</h3>")
        elif s.startswith("## "):
            out.append(f"<h3>{esc(defang_untrusted(s[3:]))}</h3>")
        elif s.startswith("# "):
            out.append(f"<h2>{esc(defang_untrusted(s[2:]))}</h2>")
        elif s == "---":
            out.append("<hr>")
        else:
            out.append(f"<p>{esc(defang_untrusted(s))}</p>")
    if in_list:
        out.append("</ul>")
    return "\n".join(out)


def render_packet(request, responsive, non_responsive, clean_md, audit, signoff, log_result, receipt_name) -> str:
    st = signoff["status"]
    pill = "ok" if st == SIGNED else "warn"
    rows = []
    for d in responsive:
        cites = "<br>".join(f"S{h['sentence']}: {esc(defang_untrusted(h['text']))}" for h in d["responsiveSentences"])
        rows.append(f"<tr><td>{esc(d['file'])}</td><td>{esc(', '.join(d['matchedTerms']))}</td><td>{cites}</td>"
                    f"<td>{len(d['piiRedactions'])}</td></tr>")
    nr = ", ".join(esc(d["file"]) + (" (internal clerk note - not a responsive public record)" if d.get("internal") else "")
                  for d in non_responsive) or "None"
    stripped_rows = "".join(
        f"<tr><td>{esc(r['id'])}</td><td>{esc(r['reasonCode'])}</td><td>{esc(defang_untrusted(r['claim']))}</td><td>{esc(defang_untrusted(r['reason']))}</td></tr>"
        for r in audit["stripped"]) or '<tr><td colspan="4">No claims were stripped.</td></tr>'
    s = audit["summary"]
    body = f"""
<h1>Open Records Response Packet</h1>
<div class="muted">GovCleanRoom Open Records Response Desk - offline draft for clerk review</div>
<div class="banner">SAMPLE FICTIONAL DATA - not a real request or record. Draft only; the clerk decides every release.</div>
<div class="card">
  <b>Request:</b> {esc(request['requestId'])}<br>
  <b>Statute reference:</b> {esc(request['statuteReference'])}<br>
  <b>Public body:</b> {esc(request['publicBody'])}<br>
  <b>Received:</b> {esc(request['receivedDate'])}<br>
  <b>Request text:</b> <blockquote>{esc(request['requestText'])}</blockquote>
</div>
<h2>Human Clerk Sign-Off (mandatory)</h2>
<div class="card">
  <span class="pill {pill}">{esc(st)}</span>
  <p>{esc(signoff['attestationText'])}</p>
  <p><b>Clerk:</b> {esc(signoff['clerkName'] or '________________________')} &nbsp; <b>Title:</b> {esc(signoff['clerkTitle'] or '________________')} &nbsp; <b>Signed:</b> {esc(signoff['signedAtLocal'] or '____________')}</p>
  <p class="muted">{esc(signoff['note'])} Release allowed: {'yes' if signoff['releaseAllowed'] else 'no'}.</p>
</div>
<h2>Responsive documents ({len(responsive)})</h2>
<table><tr><th>Document</th><th>Matched terms</th><th>Responsive sentences</th><th>PII redactions</th></tr>{''.join(rows)}</table>
<p class="muted">Reviewed but not responsive: {nr}</p>
<h2>Draft clerk response letter (Citation-or-Strip enforced)</h2>
<div class="card">{_md_to_html(clean_md)}</div>
<h2>Citation-or-Strip results</h2>
<p>{s['kept']} claims verified and kept, {s['stripped']} stripped, of {s['claimsChecked']} checked.</p>
<table><tr><th>ID</th><th>Reason code</th><th>Removed claim</th><th>Why</th></tr>{stripped_rows}</table>
<h2>Tamper-evident log</h2>
<div class="card"><span class="pill {'ok' if log_result['ok'] else 'bad'}">{esc(log_result['reasonCode'])}</span> {esc(log_result['detail'])}<br>
<span class="muted">Head SHA-256:</span> <code>{esc(log_result.get('headSha256', ''))}</code></div>
<h2>Zero-Egress Execution Receipt</h2>
<div class="card">Receipt file: <code>{esc(receipt_name)}</code>. Modeled on FRE 902(14); a SHA-256 hash record, not a government certification.<br>
<span class="muted">OS egress measurement not recorded for this run.</span></div>
"""
    return html_page("Open Records Response Packet (SAMPLE)", body)


def run(request_path: Path, sources_dir: Path, outdir: Path, signoff: dict | None = None,
        planted_claims: list[str] | None = None, log_path: Path | None = None) -> dict:
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    log_path = Path(log_path) if log_path else outdir / "ora-audit-log.jsonl"
    for p in [log_path, Path(str(log_path) + ".head.json")]:
        if p.exists():
            p.unlink()
    log = TamperEvidentLog(log_path)

    raw_request = json.loads(Path(request_path).read_text(encoding="utf-8"))
    request, req_redactions = _scrub_request(raw_request)
    log.append("ORA_REQUEST_LOADED", {"requestId": request["requestId"], "sha256": file_record(Path(request_path))["sha256"],
                                     "label": request.get("label", "")})

    responsive, non_responsive = group_responsive(sources_dir, request["searchTerms"])
    all_redactions = req_redactions + [r for d in responsive + non_responsive for r in d["piiRedactions"]]
    redaction_count = len(all_redactions)
    log.append("PII_SCRUB", {"redactions": redaction_count,
                             "types": sorted({r["type"] for r in all_redactions})})
    log.append("RESPONSIVE_GROUPED", {"responsive": [d["file"] for d in responsive],
                                     "nonResponsive": [d["file"] for d in non_responsive],
                                     "internalNotesExcluded": [d["file"] for d in non_responsive if d.get("internal")]})

    draft = draft_letter(request, responsive, planted_claims)
    draft_path = outdir / "ora-draft-letter.md"
    draft_path.write_text(draft, encoding="utf-8")

    # Citation check runs against the PII-scrubbed source text.
    docs = []
    for d in responsive + non_responsive:
        sents = split_sentences(d["scrubbedText"])
        docs.append({"file": d["file"], "sha256": sha256_bytes(d["scrubbedText"].encode("utf-8")),
                     "sentences": [{"n": i + 1, "text": s, "norm": normalize_ws(s)} for i, s in enumerate(sents)]})
    docs.sort(key=lambda x: x["file"])
    checked = cos.check_report(draft, docs)
    clean_path = outdir / "ora-verified-letter.md"
    clean_path.write_text(checked["cleanReport"], encoding="utf-8")
    audit = checked["audit"]
    audit["draft"] = {"file": draft_path.name, "sha256": file_record(draft_path)["sha256"]}
    audit_path = write_json(outdir / "ora-citation-audit.json", audit)
    log.append("CITATION_OR_STRIP", {**audit["summary"], "strippedIds": [r["id"] for r in audit["stripped"]]})

    block = sign_off_block(signoff, verified_letter_sha256=sha256_file(clean_path))
    receipt_path = outdir / "ora-zero-egress-execution-receipt.json"
    packet_path = outdir / "ora-response-packet.html"
    log_result = verify_chain(log_path)
    packet_path.write_text(render_packet(request, responsive, non_responsive, checked["cleanReport"], audit,
                                         block, log_result, receipt_path.name), encoding="utf-8")
    block = bind_signoff_artifacts(block, clean_path, packet_path)
    signoff_path = write_json(outdir / "ora-clerk-signoff.json", block)
    log.append("CLERK_SIGN_OFF_STATUS", {"status": block["status"], "releaseAllowed": block["releaseAllowed"],
                                         "verifiedLetterSha256": block["verifiedLetterSha256"],
                                         "responsePacketSha256": block["responsePacketSha256"]})
    log.append("PACKET_WRITTEN", {"packet": packet_path.name, "sha256": file_record(packet_path)["sha256"]})
    log_result = verify_chain(log_path)

    req_rec = file_record(Path(request_path), "Fictional sample request")
    req_rec["file"] = scrub_filename(Path(request_path).name)[0]
    inputs = [req_rec]
    for d in sorted(responsive + non_responsive, key=lambda x: x["file"]):
        rec = file_record(d["sourcePath"], "Fictional sample public document")
        rec["file"] = d["file"]
        inputs.append(rec)
    outputs = [file_record(p) for p in [draft_path, clean_path, audit_path, signoff_path, packet_path, log_path]]
    receipt = make_receipt(Path(__file__).resolve(), VERSION, inputs, outputs, {
        "citation_or_strip": audit["summary"],
        "clerk_sign_off": {"status": block["status"], "releaseAllowed": block["releaseAllowed"],
                           "verifiedLetterSha256": block["verifiedLetterSha256"],
                           "responsePacketSha256": block["responsePacketSha256"]},
        "pii_redactions": redaction_count,
        "audit_log": {"file": log_path.name, "verification": log_result["reasonCode"],
                      "headSha256": log_result.get("headSha256")},
    })
    write_json(receipt_path, receipt)
    return {"packet": packet_path, "receipt": receipt_path, "signoff": block, "signoffPath": signoff_path,
            "verifiedLetter": clean_path, "audit": audit,
            "responsive": [d["file"] for d in responsive], "nonResponsive": [d["file"] for d in non_responsive],
            "log": log_path, "logResult": log_result, "redactions": redaction_count}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Open Records Response Desk (offline)")
    ap.add_argument("--request", type=Path, default=SAMPLE / "sample_ora_request.json")
    ap.add_argument("--sources", type=Path, default=SAMPLE / "ora_sources")
    ap.add_argument("--outdir", type=Path, default=OUT)
    ap.add_argument("--clerk-signoff", type=Path, default=None,
                    help="Optional JSON with clerkName, clerkTitle, attestationAccepted=true")
    ap.add_argument("--no-demo-planted-claims", action="store_true",
                    help="Do not add the planted unsupported demo statements to the draft")
    a = ap.parse_args(argv)
    signoff = json.loads(a.clerk_signoff.read_text(encoding="utf-8")) if a.clerk_signoff else None
    res = run(a.request, a.sources, a.outdir, signoff,
              None if a.no_demo_planted_claims else DEMO_PLANTED_CLAIMS)
    print(f"Responsive: {', '.join(res['responsive'])}")
    print(f"Citation-or-Strip: {res['audit']['summary']}")
    print(f"Clerk sign-off: {res['signoff']['status']}")
    print(f"Log: {res['logResult']['reasonCode']}")
    print(f"Packet: {res['packet']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
