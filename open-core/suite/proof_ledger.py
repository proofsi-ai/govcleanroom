#!/usr/bin/env python3
"""Module 7 - Hash-Chained Verifiable Action Ledger (ProofSI GovCleanRoom v1.2.0).

$0 burn, Python stdlib only, 100% offline.
Wraps Module 5 (tamper_evident_log.py) with Ed25519-signed Proof of Safe Action
receipts and an Ed25519-signed ledger checkpoint (.signed-head.json), closing
the unkeyed checkpoint rewrite gap.

CLI:
  python3 proof_ledger.py keygen --out-dir <dir>
  python3 proof_ledger.py append --ledger <path> --receipt <json> --ledger-key-file <path>
  python3 proof_ledger.py verify --ledger <path> --ledger-pubkey <path> [--approver-registry <json>] [--expected-head HEX]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ed25519_pure as ed  # noqa: E402
from suite_common import canonical_json, now_stamps, scrub_pii, sha256_bytes, write_json  # noqa: E402
from tamper_evident_log import GENESIS, TamperEvidentLog, head_path_for, verify_chain  # noqa: E402

VERSION = "1.2.0"
RECEIPT_VERSION = "1.0"
HASH_EXCLUDED_FIELDS = ("receipt_id", "receipt_sha256", "ledger_signature")


def signed_head_path_for(ledger_path: Path) -> Path:
    s = str(ledger_path)
    if s.endswith(".jsonl"):
        return Path(s[:-6] + ".signed-head.json")
    return Path(s + ".signed-head.json")


def compute_receipt_sha256(receipt: dict) -> str:
    body = {k: v for k, v in receipt.items() if k not in HASH_EXCLUDED_FIELDS}
    return sha256_bytes(canonical_json(body).encode("utf-8"))


def _scrub_optional_text(val: str | None) -> str | None:
    if val is None:
        return None
    cleaned, _ = scrub_pii(str(val))
    return cleaned


def _scrub_nested(obj):
    if isinstance(obj, str):
        cleaned, _ = scrub_pii(obj)
        return cleaned
    if isinstance(obj, dict):
        return {k: _scrub_nested(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_nested(x) for x in obj]
    return obj


def _read_ledger_entries(ledger_path: Path) -> list[dict]:
    if not ledger_path.exists():
        return []
    raw = ledger_path.read_text(encoding="utf-8")
    out = []
    for ln in raw.splitlines():
        if ln.strip():
            out.append(json.loads(ln))
    return out


def _last_receipt_sha256(ledger_path: Path) -> tuple[int, str]:
    entries = _read_ledger_entries(ledger_path)
    if not entries:
        return 0, GENESIS
    last = entries[-1]
    rec = (last.get("details") or {}).get("receipt") or {}
    return len(entries), rec.get("receipt_sha256", GENESIS)


def _sign_checkpoint(ledger_path: Path, ledger_seed: bytes) -> dict:
    hp = head_path_for(ledger_path)
    cp = json.loads(hp.read_text(encoding="utf-8"))
    pub = ed.public_key_from_seed(ledger_seed)
    cp_sha = cp["checkpointSha256"]
    sig = ed.sign(ledger_seed, cp_sha.encode("utf-8"))
    _, utc = now_stamps()
    signed_head = {
        "signed_head_version": "1.0",
        "algorithm": "Ed25519",
        "ledgerFile": ledger_path.name,
        "entryCount": cp["entryCount"],
        "headSha256": cp["headSha256"],
        "checkpointSha256": cp_sha,
        "signer_key_id": ed.key_id(pub),
        "signed_at_utc": utc,
        "checkpoint_signature": ed.b64_encode(sig),
    }
    write_json(signed_head_path_for(ledger_path), signed_head)
    return signed_head


def append_receipt(
    ledger_path: Path,
    receipt_input: dict,
    ledger_seed: bytes,
    actor: str = "ProofSI ledger",
) -> dict:
    """Seal, Ed25519-sign, and append a PoSA receipt to the hash-chained ledger."""
    ledger_path = Path(ledger_path)
    pub = ed.public_key_from_seed(ledger_seed)
    signer_kid = ed.key_id(pub)

    # Verify existing chain integrity before extending (TamperEvidentLog also checks)
    next_index, prev_r_sha = _last_receipt_sha256(ledger_path)
    local_ts, utc_ts = now_stamps()

    ha = dict(receipt_input.get("human_approval") or {})
    ha_norm = {
        "status": ha.get("status", "MISSING"),
        "approver_key_id": ha.get("approver_key_id"),
        "approval_method": ha.get("approval_method"),
        "challenge_sha256": ha.get("challenge_sha256"),
        "human_approval_signature": ha.get("human_approval_signature"),
        "decision": ha.get("decision"),
    }
    if ha.get("challenge") is not None:
        ha_norm["challenge"] = _scrub_nested(ha["challenge"])
    if ha.get("approvals"):
        ha_norm["approvals"] = _scrub_nested(ha["approvals"])

    receipt = {
        "receipt_version": RECEIPT_VERSION,
        "action_id": str(receipt_input["action_id"]),
        "action_class": str(receipt_input["action_class"]),
        "ai_recommendation_hash": str(receipt_input["ai_recommendation_hash"]),
        "ai_recommendation_summary": _scrub_optional_text(receipt_input.get("ai_recommendation_summary")),
        "model_provenance_decision_sha256": receipt_input.get("model_provenance_decision_sha256"),
        "citation_audit_sha256": receipt_input.get("citation_audit_sha256"),
        "approved_action_payload_sha256": receipt_input.get("approved_action_payload_sha256"),
        "executed_action_payload_sha256": receipt_input.get("executed_action_payload_sha256"),
        "policy_gate_verdict": str(receipt_input["policy_gate_verdict"]),
        "policy_version_sha256": str(receipt_input["policy_version_sha256"]),
        "human_approval": ha_norm,
        "verified_execution_hash": receipt_input.get("verified_execution_hash"),
        "execution_matches_approval": receipt_input.get("execution_matches_approval"),
        "timestamp_utc": receipt_input.get("timestamp_utc") or utc_ts,
        "timestamp_local": receipt_input.get("timestamp_local") or local_ts,
        "prev_receipt_sha256": prev_r_sha,
        "ledger_signer_key_id": signer_kid,
    }
    r_sha = compute_receipt_sha256(receipt)
    receipt["receipt_id"] = f"PSA-{next_index}-{r_sha[:12]}"
    receipt["receipt_sha256"] = r_sha
    receipt["ledger_signature"] = ed.b64_encode(ed.sign(ledger_seed, r_sha.encode("utf-8")))

    log = TamperEvidentLog(ledger_path)
    log.append(event="POSA_RECEIPT", details={"receipt": receipt}, actor=actor)
    _sign_checkpoint(ledger_path, ledger_seed)
    return receipt


def _load_key_bytes(path_or_bytes: Path | bytes | str) -> bytes:
    if isinstance(path_or_bytes, (bytes, bytearray)):
        return bytes(path_or_bytes)
    p = Path(path_or_bytes)
    txt = p.read_text(encoding="utf-8").strip()
    if txt.startswith("{"):
        obj = json.loads(txt)
        raw = obj.get("public_key_b64") or obj.get("private_seed_b64") or obj.get("pubkey_hex") or obj.get("seed_hex")
        if raw:
            return bytes.fromhex(raw) if len(raw) == 64 else ed.b64_decode(raw)
    if len(txt) == 64:
        try:
            return bytes.fromhex(txt)
        except ValueError:
            pass
    return ed.b64_decode(txt)


def _lookup_approver(registry: dict, key_id_val: str) -> dict | None:
    approvers = registry.get("approvers") if isinstance(registry, dict) else None
    if isinstance(approvers, dict):
        return approvers.get(key_id_val)
    if isinstance(approvers, list):
        for item in approvers:
            if item.get("key_id") == key_id_val:
                return item
    return None


def _fail(broken_index: int | None, code: str, detail: str, checked: int, head: str | None = None) -> dict:
    return {
        "ok": False,
        "brokenIndex": broken_index,
        "reasonCode": code,
        "detail": detail,
        "receiptsChecked": checked,
        "headSha256": head,
    }


def _verify_single_approval_item(item: dict, receipt: dict, registry: dict, seen_nonces: set[str], idx: int) -> tuple[bool, str, str]:
    kid = item.get("approver_key_id")
    sig_b64 = item.get("human_approval_signature")
    challenge = item.get("challenge")
    decision = item.get("decision")
    method = item.get("approval_method")

    if method != "ED25519_DEVICE_KEY":
        return False, "APPROVAL_METHOD_INVALID", f"Approval at index {idx} used unsupported method {method!r}."
    if not kid or not sig_b64 or not isinstance(challenge, dict):
        return False, "APPROVAL_MISSING_FIELDS", f"Approval at index {idx} missing key_id, signature, or challenge."
    rec_app = _lookup_approver(registry, kid)
    if not rec_app:
        return False, "APPROVAL_KEY_UNKNOWN", f"Approver key_id {kid} not found in approver registry."
    if rec_app.get("status") != "active":
        return False, "APPROVER_NOT_ACTIVE", f"Approver key_id {kid} status is {rec_app.get('status')!r}, not 'active'."
    if decision != "APPROVE":
        return False, "APPROVAL_DECISION_NOT_APPROVE", f"Approval at index {idx} decision is {decision!r}, not APPROVE."
    pub_raw = rec_app.get("public_key_b64") or rec_app.get("public_key_hex")
    pub = ed.b64_decode(pub_raw) if rec_app.get("public_key_b64") else bytes.fromhex(pub_raw)

    # Binding check
    if (challenge.get("action_id") != receipt.get("action_id")
            or challenge.get("action_class") != receipt.get("action_class")
            or challenge.get("ai_recommendation_hash") != receipt.get("ai_recommendation_hash")):
        return False, "APPROVAL_BINDING_MISMATCH", f"Signed challenge at index {idx} does not bind receipt action/recommendation."

    nonce = challenge.get("nonce")
    if not nonce or nonce in seen_nonces:
        return False, "APPROVAL_NONCE_REPLAYED", f"Approval nonce at index {idx} is missing or replayed."

    payload = canonical_json({"challenge": challenge, "decision": decision}).encode("utf-8")
    try:
        sig = ed.b64_decode(sig_b64)
    except Exception:
        return False, "APPROVAL_SIGNATURE_INVALID", f"Approval signature at index {idx} is not valid base64."
    if not ed.verify(pub, payload, sig):
        return False, "APPROVAL_SIGNATURE_INVALID", f"Ed25519 approval signature failed verification at index {idx}."

    seen_nonces.add(nonce)
    return True, "OK", ""


def verify_ledger(
    ledger_path: Path,
    ledger_pubkey: Path | bytes | str,
    approver_registry: dict | None = None,
    expected_head: str | None = None,
    structure_only: bool = False,
) -> dict:
    """Verify Module 5 chain, Ed25519 receipt signatures, signed checkpoint, and execution bindings.

    Fail-closed approvals: if any receipt has policy_gate_verdict ALLOW_WITH_APPROVAL
    and no approver_registry is supplied, verification returns ok=False with
    reasonCode APPROVALS_UNVERIFIED, unless structure_only=True is passed
    explicitly (structure-only mode checks chain/signature integrity only and
    reports approvalsVerified=False).
    """
    ledger_path = Path(ledger_path)
    pub = _load_key_bytes(ledger_pubkey)
    expected_kid = ed.key_id(pub)

    # 1. Module 5 chain verification
    m5 = verify_chain(ledger_path, expected_head=expected_head)
    if not m5["ok"]:
        return _fail(m5["brokenIndex"], m5["reasonCode"], m5["detail"], m5["entriesChecked"], m5.get("headSha256"))

    head_sha = m5["headSha256"]
    entries = _read_ledger_entries(ledger_path)
    n = len(entries)

    # 2. Signed checkpoint verification (catches full-chain rewrite + recomputed Module 5 checkpoint)
    sh_path = signed_head_path_for(ledger_path)
    if not sh_path.exists():
        return _fail(n - 1 if n else None, "SIGNED_HEAD_MISSING", "Ed25519 signed head checkpoint file is missing.", n, head_sha)
    try:
        sh = json.loads(sh_path.read_text(encoding="utf-8"))
        cp = json.loads(head_path_for(ledger_path).read_text(encoding="utf-8"))
    except Exception as exc:
        return _fail(None, "SIGNED_HEAD_UNREADABLE", f"Could not read checkpoint files: {exc}", n, head_sha)

    if (sh.get("checkpointSha256") != cp.get("checkpointSha256")
            or sh.get("headSha256") != cp.get("headSha256")
            or sh.get("entryCount") != cp.get("entryCount")):
        return _fail(n - 1 if n else None, "SIGNED_HEAD_MISMATCH",
                     "Signed checkpoint does not match Module 5 checkpoint (possible full-chain rewrite).", n, head_sha)
    if sh.get("signer_key_id") != expected_kid:
        return _fail(n - 1 if n else None, "SIGNED_HEAD_KEY_MISMATCH",
                     "Signed checkpoint signer_key_id does not match ledger public key.", n, head_sha)
    try:
        cp_sig = ed.b64_decode(sh["checkpoint_signature"])
    except Exception:
        return _fail(n - 1 if n else None, "SIGNED_HEAD_BAD_SIGNATURE", "Checkpoint signature is malformed.", n, head_sha)
    if not ed.verify(pub, sh["checkpointSha256"].encode("utf-8"), cp_sig):
        return _fail(n - 1 if n else None, "SIGNED_HEAD_BAD_SIGNATURE",
                     "Ed25519 signature over checkpointSha256 failed verification.", n, head_sha)

    # 3-8. Per-receipt verification
    prev_r_sha = GENESIS
    seen_nonces: set[str] = set()
    approvals_verified = True
    for idx, entry in enumerate(entries):
        rec = (entry.get("details") or {}).get("receipt")
        if not isinstance(rec, dict):
            return _fail(idx, "RECEIPT_MISSING", f"Ledger entry {idx} does not contain details.receipt.", n, head_sha)

        # Recompute receipt_sha256
        recomputed = compute_receipt_sha256(rec)
        if rec.get("receipt_sha256") != recomputed:
            return _fail(idx, "RECEIPT_HASH_MISMATCH", f"Receipt {idx} SHA-256 mismatch.", n, head_sha)

        # Verify ledger signature
        if rec.get("ledger_signer_key_id") != expected_kid:
            return _fail(idx, "LEDGER_KEY_MISMATCH", f"Receipt {idx} signer_key_id mismatch.", n, head_sha)
        try:
            r_sig = ed.b64_decode(rec.get("ledger_signature", ""))
        except Exception:
            return _fail(idx, "LEDGER_SIGNATURE_INVALID", f"Receipt {idx} ledger_signature malformed.", n, head_sha)
        if not ed.verify(pub, recomputed.encode("utf-8"), r_sig):
            return _fail(idx, "LEDGER_SIGNATURE_INVALID", f"Receipt {idx} Ed25519 ledger signature invalid.", n, head_sha)

        # Verify prev_receipt_sha256
        if rec.get("prev_receipt_sha256") != prev_r_sha:
            return _fail(idx, "PREV_RECEIPT_HASH_MISMATCH", f"Receipt {idx} prev_receipt_sha256 broken.", n, head_sha)
        prev_r_sha = recomputed

        # Execution vs verdict check
        verdict = rec.get("policy_gate_verdict", "")
        exec_hash = rec.get("verified_execution_hash")
        if exec_hash is not None and not verdict.startswith("ALLOW_"):
            return _fail(idx, "EXECUTED_WITHOUT_APPROVAL",
                         f"Receipt {idx} has verified_execution_hash despite non-ALLOW verdict {verdict}.", n, head_sha)

        # Divergence check
        app_payload = rec.get("approved_action_payload_sha256")
        exe_payload = rec.get("executed_action_payload_sha256")
        if rec.get("execution_matches_approval") is False or (
            app_payload and exe_payload and app_payload != exe_payload
        ):
            return _fail(idx, "EXECUTION_DIVERGED",
                         f"Receipt {idx} executed payload diverged from approved payload.", n, head_sha)

        # Approval signature verification for ALLOW_WITH_APPROVAL (fail closed without registry)
        if verdict == "ALLOW_WITH_APPROVAL" and approver_registry is None:
            if not structure_only:
                return _fail(idx, "APPROVALS_UNVERIFIED",
                             f"Receipt {idx} is ALLOW_WITH_APPROVAL but no approver registry was supplied; approvals not verified.", n, head_sha)
            approvals_verified = False
        if verdict == "ALLOW_WITH_APPROVAL" and approver_registry is not None:
            ha = rec.get("human_approval") or {}
            items = ha.get("approvals") if ha.get("approvals") else [ha]
            for item in items:
                ok, code, detail = _verify_single_approval_item(item, rec, approver_registry, seen_nonces, idx)
                if not ok:
                    return _fail(idx, code, detail, n, head_sha)

    return {
        "ok": True,
        "brokenIndex": None,
        "reasonCode": "LEDGER_VALID",
        "detail": f"{n} receipts verified; Module 5 hash chain, Ed25519 receipt signatures, signed checkpoint, and execution bindings agree."
                  + ("" if approvals_verified else " STRUCTURE-ONLY: human approvals were NOT verified."),
        "receiptsChecked": n,
        "headSha256": head_sha,
        "approvalsVerified": approvals_verified,
    }


def generate_and_write_keypair(out_dir: Path, prefix: str = "ledger") -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    seed, pub = ed.generate_keypair()
    kid = ed.key_id(pub)
    priv_path = out_dir / f"{prefix}-{kid}.private.json"
    pub_path = out_dir / f"{prefix}-{kid}.public.json"
    write_json(priv_path, {
        "algorithm": "Ed25519",
        "key_id": kid,
        "private_seed_b64": ed.b64_encode(seed),
        "public_key_b64": ed.b64_encode(pub),
        "warning": "KEEP OUTSIDE REPO AND OUTPUT FOLDERS",
    })
    write_json(pub_path, {
        "algorithm": "Ed25519",
        "key_id": kid,
        "public_key_b64": ed.b64_encode(pub),
        "public_key_hex": pub.hex(),
    })
    return {"key_id": kid, "private_path": str(priv_path), "public_path": str(pub_path)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ProofSI Module 7 - Hash-Chained Verifiable Action Ledger")
    sub = ap.add_subparsers(dest="cmd", required=True)

    kg = sub.add_parser("keygen")
    kg.add_argument("--out-dir", type=Path, required=True)
    kg.add_argument("--prefix", default="ledger")

    app = sub.add_parser("append")
    app.add_argument("--ledger", type=Path, required=True)
    app.add_argument("--receipt", type=Path, required=True)
    app.add_argument("--ledger-key-file", type=Path, required=True)

    ver = sub.add_parser("verify")
    ver.add_argument("--ledger", type=Path, required=True)
    ver.add_argument("--ledger-pubkey", type=Path, required=True)
    ver.add_argument("--approver-registry", type=Path, default=None)
    ver.add_argument("--expected-head", default=None)
    ver.add_argument("--structure-only", action="store_true",
                     help="Check chain/signature integrity only; ALLOW_WITH_APPROVAL receipts are reported as approvals NOT verified.")

    args = ap.parse_args(argv)
    if args.cmd == "keygen":
        info = generate_and_write_keypair(args.out_dir, args.prefix)
        print(json.dumps({"key_id": info["key_id"], "public_path": info["public_path"]}, indent=2))
        return 0
    if args.cmd == "append":
        seed = _load_key_bytes(args.ledger_key_file)
        rec_in = json.loads(args.receipt.read_text(encoding="utf-8"))
        out = append_receipt(args.ledger, rec_in, seed)
        print(json.dumps({"receipt_id": out["receipt_id"], "receipt_sha256": out["receipt_sha256"]}, indent=2))
        return 0
    reg = json.loads(args.approver_registry.read_text(encoding="utf-8")) if args.approver_registry else None
    res = verify_ledger(args.ledger, args.ledger_pubkey, approver_registry=reg, expected_head=args.expected_head,
                        structure_only=args.structure_only)
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
