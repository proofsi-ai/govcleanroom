#!/usr/bin/env python3
"""Module 9 - Offline Audit & Evidence Exporter (ProofSI GovCleanRoom v1.2.0).

$0 burn, Python stdlib only, 100% offline.
Verifies a ProofSI action ledger and exports a signed, auditor-ready evidence
bundle (JSON + offline HTML + minimal stdlib PDF + signed manifest +
export-zero-egress-record.json). Refuses export on a tampered ledger unless
--include-failed is explicitly passed.

All framework references strictly state "maps evidence to" or "supports evidence
for" — never certification, authorization, or accreditation.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ed25519_pure as ed  # noqa: E402
import pdf_min  # noqa: E402
import proof_ledger as pl  # noqa: E402
from suite_common import (  # noqa: E402
    canonical_json,
    esc,
    file_record,
    html_page,
    make_receipt,
    now_stamps,
    sha256_bytes,
    sha256_file,
    write_json,
)

VERSION = "1.2.0"

CONTROL_MAPPINGS = [
    {
        "framework": "NIST SP 800-53 Rev. 5",
        "control": "AU-9 (Protection of Audit Information)",
        "relationship": "maps evidence to",
        "evidence": "SHA-256 hash-chained JSONL ledger + Module 5 sealed checkpoint + Ed25519-signed checkpoint (.signed-head.json); offline verifier reports exact broken index.",
        "note": "Evidence mapped to this control. Not a certification, audit opinion, or authorization.",
    },
    {
        "framework": "NIST SP 800-53 Rev. 5",
        "control": "AU-10 (Non-Repudiation)",
        "relationship": "maps evidence to",
        "evidence": "Ed25519 human approver signature bound to action_id, action_class, action_payload_sha256, ai_recommendation_hash, 32-byte nonce, and expiry.",
        "note": "Evidence mapped to this control. Not a certification, audit opinion, or authorization.",
    },
    {
        "framework": "NIST SP 800-53 Rev. 5",
        "control": "AC-3 (Access Enforcement)",
        "relationship": "maps evidence to",
        "evidence": "Default-deny fail-closed policy gate (approval_gate.py); high-consequence action classes require cryptographic approval and reject voice/email/SMS/chat.",
        "note": "Evidence mapped to this control. Not a certification, audit opinion, or authorization.",
    },
    {
        "framework": "NIST AI RMF 1.0",
        "control": "GOVERN 1.4 / MEASURE 2.5 / MANAGE 2.2",
        "relationship": "maps evidence to",
        "evidence": "Paired AI recommendation hash, policy verdict, cryptographic human approval, and verified execution hash with automatic divergence flagging.",
        "note": "Evidence mapped to this control. Not a certification, audit opinion, or authorization.",
    },
    {
        "framework": "NIST SP 800-171 Rev. 3",
        "control": "03.03.01 / 03.03.08 / 03.01.01",
        "relationship": "maps evidence to",
        "evidence": "Offline zero-egress execution, tamper-evident audit logging with cryptographic checkpoint protection, and default-deny action gating.",
        "note": "Evidence mapped to this control. Not a certification, audit opinion, or authorization.",
    },
    {
        "framework": "OWASP Top 10 for LLM Applications",
        "control": "LLM06 (Excessive Agency) / LLM01 (Prompt Injection)",
        "relationship": "supports evidence for",
        "evidence": "Fail-closed default-deny gate prevents untrusted model outputs from triggering money, schema, or external-send actions without out-of-band Ed25519 human approval.",
        "note": "Evidence mapped to this control. Not a certification, audit opinion, or authorization.",
    },
    {
        "framework": "Federal Rules of Evidence",
        "control": "FRE 902(14) (Certified Data Copied from an Electronic Device)",
        "relationship": "modeled on",
        "evidence": "Deterministic SHA-256 input/output hash records and Ed25519-signed receipts enabling independent offline authentication of unaltered copies.",
        "note": "Hash record modeled on FRE 902(14) authentication concepts; not legal advice or a court certification.",
    },
    {
        "framework": "CISA Secure by Design",
        "control": "Secure Defaults / Intrusion Evidence / Radical Transparency",
        "relationship": "maps evidence to",
        "evidence": "Default-deny gate, tamper-evident Ed25519-signed logs, zero third-party subprocessors, and one-command offline verifier.",
        "note": "Evidence mapped to this control. Not a certification, audit opinion, or authorization.",
    },
]


def _summarize_receipts(entries: list[dict]) -> tuple[list[dict], dict[str, int], dict[str, int]]:
    rows = []
    by_class: dict[str, int] = {}
    by_verdict: dict[str, int] = {}
    for e in entries:
        r = (e.get("details") or {}).get("receipt") or {}
        ac = r.get("action_class", "UNKNOWN")
        vd = r.get("policy_gate_verdict", "UNKNOWN")
        by_class[ac] = by_class.get(ac, 0) + 1
        by_verdict[vd] = by_verdict.get(vd, 0) + 1
        ha = r.get("human_approval") or {}
        rows.append({
            "receipt_id": r.get("receipt_id"),
            "action_id": r.get("action_id"),
            "action_class": ac,
            "policy_gate_verdict": vd,
            "approval_status": ha.get("status"),
            "approver_key_id": ha.get("approver_key_id"),
            "execution_matches_approval": r.get("execution_matches_approval"),
            "timestamp_utc": r.get("timestamp_utc"),
            "receipt_sha256": r.get("receipt_sha256"),
        })
    return rows, by_class, by_verdict


def _render_html(bundle: dict, audience: str) -> str:
    ver = bundle["verification"]
    ok = ver["ok"]
    status_pill = (
        '<span class="pill ok">LEDGER VERIFIED</span>'
        if ok
        else '<span class="pill bad">VERIFICATION_FAILED</span>'
    )
    parts = [
        "<h1>ProofSI Offline Audit &amp; Evidence Bundle</h1>",
        '<div class="muted">ProofSI &middot; 3171 S 129th E Ave, Ste A #5354, Tulsa, OK 74134 &middot; hello@proofsisecurity.com</div>',
        '<div class="banner">Offline evidence bundle generated with Python stdlib only and zero network egress. Evidence is mapped to listed controls; this is not a certification, audit opinion, or authorization.</div>',
        f'<div class="card">{status_pill} &nbsp; <strong>Audience:</strong> {esc(audience)} &middot; <strong>Receipts:</strong> {bundle["counts"]["total_receipts"]} &middot; <strong>Head SHA-256:</strong> <code>{esc(ver.get("headSha256", ""))}</code><br><span class="muted">{esc(ver.get("detail", ""))}</span></div>',
        '<div class="card"><strong>Don\'t trust us, check it (offline verification command):</strong><br><code>python3 proof_ledger.py verify --ledger proof-ledger.jsonl --ledger-pubkey ledger-public.json --approver-registry approvers.json</code></div>',
    ]

    # Counts summary
    parts.append("<h2>Aggregate Decision Counts</h2><table><tr><th>Metric</th><th>Count</th></tr>")
    for k, v in bundle["counts"].items():
        if isinstance(v, int):
            parts.append(f"<tr><td>{esc(k)}</td><td><strong>{v}</strong></td></tr>")
    parts.append("</table>")

    # Control mapping
    parts.append("<h2>Control Evidence Mapping (Evidence Mapped To, Not Certified)</h2>")
    parts.append("<table><tr><th>Framework</th><th>Control</th><th>Relationship</th><th>Evidence in Bundle</th></tr>")
    for cm in bundle["control_mapping"]:
        parts.append(
            f"<tr><td>{esc(cm['framework'])}</td><td>{esc(cm['control'])}</td>"
            f"<td>{esc(cm['relationship'])}</td><td>{esc(cm['evidence'])}</td></tr>"
        )
    parts.append("</table>")

    # Receipt table (omitted for investor aggregate-only view)
    if audience != "investor":
        parts.append("<h2>Signed Proof of Safe Action Receipts</h2>")
        parts.append("<table><tr><th>Receipt ID</th><th>Action Class</th><th>Verdict</th><th>Approval</th><th>Timestamp (UTC)</th><th>Receipt SHA-256</th></tr>")
        for r in bundle["receipts"]:
            cls = "ok" if str(r["policy_gate_verdict"]).startswith("ALLOW_") else "bad"
            parts.append(
                f"<tr><td><code>{esc(r['receipt_id'])}</code></td><td>{esc(r['action_class'])}</td>"
                f'<td><span class="pill {cls}">{esc(r["policy_gate_verdict"])}</span></td>'
                f"<td>{esc(r['approval_status'])}</td><td>{esc(r['timestamp_utc'])}</td>"
                f"<td><code>{esc(str(r['receipt_sha256'])[:16])}...</code></td></tr>"
            )
        parts.append("</table>")

    return html_page("ProofSI Offline Audit & Evidence Bundle", "\n".join(parts))


def export_bundle(
    ledger_path: Path,
    ledger_pubkey: Path | bytes | str,
    ledger_seed: bytes,
    out_dir: Path,
    approver_registry: dict | None = None,
    audience: str = "govcon",
    include_failed: bool = False,
) -> dict:
    """Verify ledger and write JSON, HTML, PDF, signed manifest, and zero-egress execution record."""
    if audience not in ("govcon", "agency", "investor"):
        raise ValueError("audience must be govcon, agency, or investor")
    ledger_path = Path(ledger_path)
    out_dir = Path(out_dir)
    ver = pl.verify_ledger(ledger_path, ledger_pubkey, approver_registry=approver_registry)
    if not ver["ok"] and not include_failed:
        raise RuntimeError(f"Export refused: ledger verification failed ({ver['reasonCode']}): {ver['detail']}")

    entries = pl._read_ledger_entries(ledger_path)
    rows, by_class, by_verdict = _summarize_receipts(entries)
    local_ts, utc_ts = now_stamps()

    allowed_n = sum(1 for r in rows if str(r["policy_gate_verdict"]).startswith("ALLOW_"))
    denied_n = sum(1 for r in rows if str(r["policy_gate_verdict"]).startswith("DENY_"))
    diverged_n = sum(1 for r in rows if r.get("execution_matches_approval") is False)

    bundle = {
        "bundle_version": "1.2.0",
        "publisher": "ProofSI",
        "public_address": "3171 S 129th E Ave, Ste A #5354, Tulsa, OK 74134",
        "public_email": "hello@proofsisecurity.com",
        "audience": audience,
        "status": "VERIFIED" if ver["ok"] else "VERIFICATION_FAILED",
        "generated_at_local": local_ts,
        "generated_at_utc": utc_ts,
        "verification": ver,
        "counts": {
            "total_receipts": len(rows),
            "allowed_actions": allowed_n,
            "denied_actions": denied_n,
            "divergences_flagged": diverged_n,
            "by_action_class": by_class,
            "by_verdict": by_verdict,
        },
        "control_mapping": CONTROL_MAPPINGS,
        "receipts": [] if audience == "investor" else rows,
        "honest_disclaimer": (
            "Evidence mapped to listed frameworks; not a certification, audit opinion, or authorization."
        ),
    }
    bundle["bundle_sha256"] = sha256_bytes(canonical_json(bundle).encode("utf-8"))

    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = write_json(out_dir / "evidence-bundle.json", bundle)
    html_path = out_dir / "evidence-bundle.html"
    html_path.write_text(_render_html(bundle, audience), encoding="utf-8")

    # Minimal stdlib PDF
    pdf_sections = [
        ("1. Verification Summary", [
            f"Status: {bundle['status']} ({ver['reasonCode']})",
            f"Receipts checked: {ver['receiptsChecked']} | Head SHA-256: {ver.get('headSha256')}",
            f"Allowed: {allowed_n} | Denied: {denied_n} | Divergences: {diverged_n}",
            "Disclaimer: Evidence mapped to listed frameworks; not a certification or authorization.",
        ]),
        ("2. Control Evidence Mapping", [
            f"{cm['framework']} - {cm['control']} ({cm['relationship']}): {cm['evidence']}"
            for cm in CONTROL_MAPPINGS
        ]),
    ]
    if audience != "investor":
        pdf_sections.append((
            "3. Receipt Index",
            [
                f"{r['receipt_id']} | {r['action_class']} | {r['policy_gate_verdict']} | {r['timestamp_utc']} | {str(r['receipt_sha256'])[:16]}"
                for r in rows
            ],
        ))
    pdf_path = pdf_min.write_pdf(
        out_dir / "evidence-bundle.pdf",
        "ProofSI Offline Audit & Evidence Bundle (v1.2.0)",
        f"Audience: {audience} | Generated UTC: {utc_ts} | Zero-Egress Offline Build",
        pdf_sections,
    )

    # Signed manifest
    manifest_files = [file_record(json_path, "bundle_json"), file_record(html_path, "bundle_html"), file_record(pdf_path, "bundle_pdf")]
    manifest_body = {
        "manifest_version": "1.0",
        "generated_at_utc": utc_ts,
        "bundle_status": bundle["status"],
        "files": manifest_files,
    }
    manifest_sha = sha256_bytes(canonical_json(manifest_body).encode("utf-8"))
    pub = ed.public_key_from_seed(ledger_seed)
    manifest = dict(
        manifest_body,
        manifest_sha256=manifest_sha,
        signer_key_id=ed.key_id(pub),
        manifest_signature=ed.b64_encode(ed.sign(ledger_seed, manifest_sha.encode("utf-8"))),
    )
    manifest_path = write_json(out_dir / "evidence-manifest.json", manifest)

    # Zero-Egress Execution Record (filename avoids *receipt*.json glob in output/)
    exec_rec = make_receipt(
        Path(__file__).resolve(),
        VERSION,
        inputs=[file_record(ledger_path, "proof_ledger")],
        outputs=[
            file_record(json_path, "evidence_bundle_json"),
            file_record(html_path, "evidence_bundle_html"),
            file_record(pdf_path, "evidence_bundle_pdf"),
            file_record(manifest_path, "evidence_manifest"),
        ],
    )
    exec_rec_path = write_json(out_dir / "export-zero-egress-record.json", exec_rec)

    return {
        "bundle": bundle,
        "manifest": manifest,
        "paths": {
            "json": str(json_path),
            "html": str(html_path),
            "pdf": str(pdf_path),
            "manifest": str(manifest_path),
            "zero_egress_record": str(exec_rec_path),
        },
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ProofSI Module 9 - Offline Evidence Pack Exporter")
    ap.add_argument("--ledger", type=Path, required=True)
    ap.add_argument("--ledger-pubkey", type=Path, required=True)
    ap.add_argument("--ledger-key-file", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--approver-registry", type=Path, default=None)
    ap.add_argument("--audience", choices=["govcon", "agency", "investor"], default="govcon")
    ap.add_argument("--include-failed", action="store_true")
    args = ap.parse_args(argv)
    reg = json.loads(args.approver_registry.read_text(encoding="utf-8")) if args.approver_registry else None
    seed = pl._load_key_bytes(args.ledger_key_file)
    res = export_bundle(
        args.ledger, args.ledger_pubkey, seed, args.out_dir,
        approver_registry=reg, audience=args.audience, include_failed=args.include_failed,
    )
    print(json.dumps({"status": res["bundle"]["status"], "paths": res["paths"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
