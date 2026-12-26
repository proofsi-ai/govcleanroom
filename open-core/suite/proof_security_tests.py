#!/usr/bin/env python3
"""Positive, negative, and red-team security tests for ProofSI v1.2.0.

Covers:
  - Pure-Python RFC 8032 Ed25519 (ed25519_pure.py)
  - Module 7: Hash-Chained Verifiable Action Ledger (proof_ledger.py)
  - Module 8: Fail-Closed Policy Gate & Deepfake-Resistant Approval (approval_gate.py)
  - Module 9: Offline Audit & Evidence Exporter (evidence_pack.py) + verify-receipt.html
  - Signed Security-Update Request Gate (signed_update_gate.py: Mode A & Mode B)
  - Local Zero-Leak Learning Loop & IP Firewall (local_learning_loop.py + CONTRACT_PURGE)

All tests run 100% offline inside runtime_zero_egress_guard() using Python stdlib only.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import shutil
import tempfile
from pathlib import Path

import approval_gate as gate
import ed25519_pure as ed
import evidence_pack as evpack
import local_learning_loop as lll
import proof_ledger as pl
import signed_update_gate as sug
from suite_common import OUT, canonical_json, find_pii, sha256_bytes, sha256_file, write_json
from tamper_evident_log import TamperEvidentLog, head_path_for

HERE = Path(__file__).resolve().parent
POLICY_PATH = HERE / "proof_policy.json"
PROOF_OUT = OUT / "proof"

NET_ANY = re.compile(r"https?://", re.IGNORECASE)


def _mk_registry(entries: list[tuple[str, bytes, str]]) -> dict:
    approvers = {}
    for label, seed, status in entries:
        pub = ed.public_key_from_seed(seed)
        kid = ed.key_id(pub)
        approvers[kid] = {
            "key_id": kid,
            "label": label,
            "public_key_b64": ed.b64_encode(pub),
            "public_key_hex": pub.hex(),
            "status": status,
        }
    return {"registry_version": "1.0", "approvers": approvers}


def _mk_event(action_id: str, action_class: str, payload: dict, rec_obj: dict, **extra) -> dict:
    ev = {
        "action_id": action_id,
        "action_class": action_class,
        "action_payload_sha256": sha256_bytes(canonical_json(payload).encode("utf-8")),
        "ai_recommendation_hash": sha256_bytes(canonical_json(rec_obj).encode("utf-8")),
        "ai_recommendation_summary": f"SAMPLE {action_class} recommendation for {action_id}",
    }
    ev.update(extra)
    return ev


def generate_sample_proof_outputs() -> dict:
    """Generate clean SAMPLE v1.2.0 artifacts under output/proof/ (no private keys saved)."""
    if PROOF_OUT.exists():
        shutil.rmtree(PROOF_OUT)
    PROOF_OUT.mkdir(parents=True, exist_ok=True)

    # Throwaway in-memory SAMPLE keys (private seeds never written to disk)
    ledger_seed, ledger_pub = ed.generate_keypair()
    app1_seed, app1_pub = ed.generate_keypair()
    app2_seed, app2_pub = ed.generate_keypair()
    registry = _mk_registry([
        ("SAMPLE Approver Alpha", app1_seed, "active"),
        ("SAMPLE Approver Beta", app2_seed, "active"),
    ])

    ledger_path = PROOF_OUT / "proof-ledger.jsonl"
    nonce_path = PROOF_OUT / "used-nonces.jsonl"
    now = _dt.datetime.now(_dt.timezone.utc)

    # 1. Approved REFUND
    ev1 = _mk_event("SAMPLE-ACT-001", "REFUND", {"order": "ORD-1001", "amount_usd": 42.50}, {"suggest": "refund_full"})
    ch1 = gate.issue_challenge(ev1["action_id"], ev1["action_class"], ev1["action_payload_sha256"], ev1["ai_recommendation_hash"], POLICY_PATH, "Refund $42.50 for SAMPLE order ORD-1001", now_utc=now)
    ap1 = gate.sign_approval(ch1, app1_seed, "APPROVE")
    r1 = gate.evaluate_action(
        ev1, POLICY_PATH, registry, ledger_path, ledger_seed, nonce_path,
        approvals=ap1, now_utc=now,
        verified_execution_hash=sha256_bytes(b"SAMPLE-EXEC-001"),
        executed_action_payload_sha256=ev1["action_payload_sha256"],
    )

    # 2. Denied EXTERNAL_SEND (voice channel attempted)
    ev2 = _mk_event("SAMPLE-ACT-002", "EXTERNAL_SEND", {"target": "vendor_group"}, {"suggest": "send_notice"})
    gate.evaluate_action(
        ev2, POLICY_PATH, registry, ledger_path, ledger_seed, nonce_path,
        approvals={"approval_method": "voice", "transcript": "yes send it"}, now_utc=now,
    )

    # 3. Two-person approved PAYOUT_ACCOUNT_CHANGE
    ev3 = _mk_event("SAMPLE-ACT-003", "PAYOUT_ACCOUNT_CHANGE", {"vendor": "V-09", "acct_hash": "abc"}, {"suggest": "flag_high_risk"})
    ch3a = gate.issue_challenge(ev3["action_id"], ev3["action_class"], ev3["action_payload_sha256"], ev3["ai_recommendation_hash"], POLICY_PATH, "Two-person payout account change V-09", now_utc=now)
    ch3b = gate.issue_challenge(ev3["action_id"], ev3["action_class"], ev3["action_payload_sha256"], ev3["ai_recommendation_hash"], POLICY_PATH, "Two-person payout account change V-09", now_utc=now)
    gate.evaluate_action(
        ev3, POLICY_PATH, registry, ledger_path, ledger_seed, nonce_path,
        approvals=[gate.sign_approval(ch3a, app1_seed, "APPROVE"), gate.sign_approval(ch3b, app2_seed, "APPROVE")],
        now_utc=now,
        verified_execution_hash=sha256_bytes(b"SAMPLE-EXEC-003"),
        executed_action_payload_sha256=ev3["action_payload_sha256"],
    )

    # Write public keys only + standalone sample receipt + copy verify-receipt.html
    write_json(PROOF_OUT / "sample-ledger-public.json", {
        "algorithm": "Ed25519",
        "key_id": ed.key_id(ledger_pub),
        "public_key_b64": ed.b64_encode(ledger_pub),
        "public_key_hex": ledger_pub.hex(),
        "note": "SAMPLE public verification key only; private seed discarded after generation.",
    })
    write_json(PROOF_OUT / "sample-approvers.json", registry)
    write_json(PROOF_OUT / "sample-posa-receipt.json", r1["receipt"])
    shutil.copy2(HERE / "verify-receipt.html", PROOF_OUT / "verify-receipt.html")

    # Export Module 9 evidence bundle
    ev_res = evpack.export_bundle(
        ledger_path, ledger_pub, ledger_seed, PROOF_OUT / "evidence",
        approver_registry=registry, audience="govcon",
    )
    return {
        "ledger_path": ledger_path,
        "ledger_pub": ledger_pub,
        "registry": registry,
        "sample_receipt": r1["receipt"],
        "evidence": ev_res,
    }


def run_all(tmp: Path, check) -> None:
    # ------------------------------------------------------------ Ed25519
    S_ED = "ProofSI v1.2.0 - Pure-Python RFC 8032 Ed25519"
    check(S_ED, "RFC 8032 Section 7.1 test vectors 1-3 derive pubkey, sign, and verify", ed.self_test())
    s_seed, s_pub = ed.generate_keypair()
    msg = b"ProofSI offline Ed25519 round-trip test"
    sig = ed.sign(s_seed, msg)
    check(S_ED, "Fresh keypair sign and verify round trip", ed.verify(s_pub, msg, sig))
    bad_sig = bytearray(sig)
    bad_sig[31] ^= 0x80
    check(S_ED, "1-bit signature flip fails verification", not ed.verify(s_pub, msg, bytes(bad_sig)))
    _, other_pub = ed.generate_keypair()
    check(S_ED, "Wrong public key fails verification", not ed.verify(other_pub, msg, sig))
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # type: ignore
        c_key = Ed25519PrivateKey.from_private_bytes(s_seed)
        c_sig = c_key.sign(msg)
        check(S_ED, "Optional cross-check matches cryptography.Ed25519PrivateKey", c_sig == sig)
    except Exception:
        check(S_ED, "Optional cross-check skipped cleanly when cryptography absent", True, "stdlib-only")

    # ------------------------------------------------------------ Module 7
    S_M7 = "Module 7 - Hash-Chained Verifiable Action Ledger"
    m7_dir = Path(tempfile.mkdtemp(dir=tmp))
    l_seed, l_pub = ed.generate_keypair()
    a1_seed, _ = ed.generate_keypair()
    reg = _mk_registry([("Approver-1", a1_seed, "active")])
    lp = m7_dir / "proof-ledger.jsonl"
    np_ = m7_dir / "used-nonces.jsonl"
    now = _dt.datetime.now(_dt.timezone.utc)

    for i in range(5):
        ev = _mk_event(f"ACT-{i}", "REFUND", {"step": i}, {"rec": i})
        ch = gate.issue_challenge(ev["action_id"], ev["action_class"], ev["action_payload_sha256"], ev["ai_recommendation_hash"], POLICY_PATH, f"Refund step {i}", now_utc=now)
        ap = gate.sign_approval(ch, a1_seed, "APPROVE")
        gate.evaluate_action(
            ev, POLICY_PATH, reg, lp, l_seed, np_, approvals=ap, now_utc=now,
            verified_execution_hash=sha256_bytes(f"exec-{i}".encode()),
            executed_action_payload_sha256=ev["action_payload_sha256"],
        )

    orig_l = lp.read_bytes()
    orig_h = head_path_for(lp).read_bytes()
    orig_sh = pl.signed_head_path_for(lp).read_bytes()

    def reset_m7():
        lp.write_bytes(orig_l)
        head_path_for(lp).write_bytes(orig_h)
        pl.signed_head_path_for(lp).write_bytes(orig_sh)

    v = pl.verify_ledger(lp, l_pub, approver_registry=reg)
    check(S_M7, "Append 5 SAMPLE receipts and verify full chain + Ed25519 signatures", v["ok"] and v["receiptsChecked"] == 5, v["reasonCode"])

    # 1-byte tamper in receipt
    b = bytearray(orig_l)
    pos = b.find(b"ACT-2")
    b[pos + 4] = ord("9")
    lp.write_bytes(bytes(b))
    v = pl.verify_ledger(lp, l_pub, approver_registry=reg)
    check(S_M7, "1-byte receipt tamper detected at exact index (2)", not v["ok"] and v["brokenIndex"] == 2, f"{v['reasonCode']} @ {v['brokenIndex']}")
    reset_m7()

    # Tamper ledger signature + recompute Module 5 chain/head (simulates unkeyed rewrite attacker)
    entries = [json.loads(ln) for ln in orig_l.decode().splitlines()]
    entries[1]["details"]["receipt"]["ledger_signature"] = ed.b64_encode(b"\x00" * 64)
    rw_dir = Path(tempfile.mkdtemp(dir=tmp))
    rw_lp = rw_dir / "rewritten.jsonl"
    rw_log = TamperEvidentLog(rw_lp)
    for e in entries:
        rw_log.append(event=e["event"], details=e["details"], actor=e["actor"])
    shutil.copy2(pl.signed_head_path_for(lp), pl.signed_head_path_for(rw_lp))
    v = pl.verify_ledger(rw_lp, l_pub, approver_registry=reg)
    check(S_M7, "Full-chain rewrite with recomputed Module 5 checkpoint caught by Ed25519 signed head", not v["ok"] and v["reasonCode"] == "SIGNED_HEAD_MISMATCH", v["reasonCode"])

    # Tamper signed-head signature directly
    sh_obj = json.loads(orig_sh.decode())
    sh_obj["checkpoint_signature"] = ed.b64_encode(b"\x01" * 64)
    pl.signed_head_path_for(lp).write_text(json.dumps(sh_obj))
    v = pl.verify_ledger(lp, l_pub, approver_registry=reg)
    check(S_M7, "Forged signed-head Ed25519 signature caught", not v["ok"] and v["reasonCode"] == "SIGNED_HEAD_BAD_SIGNATURE", v["reasonCode"])
    reset_m7()

    # Deleted receipt
    lines = orig_l.decode().splitlines(keepends=True)
    lp.write_text("".join(lines[:2] + lines[3:]))
    v = pl.verify_ledger(lp, l_pub, approver_registry=reg)
    check(S_M7, "Deleted receipt detected (Module 5 DELETED_ENTRY)", not v["ok"] and v["reasonCode"] == "DELETED_ENTRY", v["reasonCode"])
    reset_m7()

    # Reordered receipts
    l2 = lines[:]
    l2[1], l2[3] = l2[3], l2[1]
    lp.write_text("".join(l2))
    v = pl.verify_ledger(lp, l_pub, approver_registry=reg)
    check(S_M7, "Reordered receipts detected (REORDERED_ENTRY)", not v["ok"] and v["reasonCode"] == "REORDERED_ENTRY", v["reasonCode"])
    reset_m7()

    # Truncated tail
    lp.write_text("".join(lines[:-1]))
    v = pl.verify_ledger(lp, l_pub, approver_registry=reg)
    check(S_M7, "Truncated tail detected (TRUNCATED_TAIL)", not v["ok"] and v["reasonCode"] == "TRUNCATED_TAIL", v["reasonCode"])
    reset_m7()

    # Approval signature tamper (valid ledger signature, bad approver signature)
    bad_app_dir = Path(tempfile.mkdtemp(dir=tmp))
    bad_app_lp = bad_app_dir / "bad-app.jsonl"
    ev_ba = _mk_event("ACT-BA", "REFUND", {"x": 1}, {"r": 1})
    ch_ba = gate.issue_challenge(ev_ba["action_id"], ev_ba["action_class"], ev_ba["action_payload_sha256"], ev_ba["ai_recommendation_hash"], POLICY_PATH, "bad app", now_utc=now)
    ap_ba = gate.sign_approval(ch_ba, a1_seed, "APPROVE")
    ap_ba["human_approval_signature"] = ed.b64_encode(b"\x02" * 64)
    pl.append_receipt(bad_app_lp, {
        "action_id": ev_ba["action_id"], "action_class": "REFUND",
        "ai_recommendation_hash": ev_ba["ai_recommendation_hash"],
        "policy_gate_verdict": "ALLOW_WITH_APPROVAL", "policy_version_sha256": "a" * 64,
        "human_approval": ap_ba, "verified_execution_hash": None, "execution_matches_approval": True,
    }, l_seed)
    v = pl.verify_ledger(bad_app_lp, l_pub, approver_registry=reg)
    check(S_M7, "Tampered human approval Ed25519 signature caught by ledger verifier", not v["ok"] and v["reasonCode"] == "APPROVAL_SIGNATURE_INVALID", v["reasonCode"])

    # Executed without approval
    ewa_lp = bad_app_dir / "ewa.jsonl"
    pl.append_receipt(ewa_lp, {
        "action_id": "ACT-EWA", "action_class": "REFUND",
        "ai_recommendation_hash": "b" * 64,
        "policy_gate_verdict": "DENY_NO_APPROVAL", "policy_version_sha256": "a" * 64,
        "human_approval": {"status": "MISSING"},
        "verified_execution_hash": "c" * 64, "execution_matches_approval": False,
    }, l_seed)
    v = pl.verify_ledger(ewa_lp, l_pub)
    check(S_M7, "Execution under DENY verdict flagged as EXECUTED_WITHOUT_APPROVAL", not v["ok"] and v["reasonCode"] == "EXECUTED_WITHOUT_APPROVAL", v["reasonCode"])

    # Execution diverged from approved payload
    div_lp = bad_app_dir / "div.jsonl"
    pl.append_receipt(div_lp, {
        "action_id": "ACT-DIV", "action_class": "REFUND",
        "ai_recommendation_hash": "b" * 64,
        "approved_action_payload_sha256": "1" * 64,
        "executed_action_payload_sha256": "2" * 64,
        "policy_gate_verdict": "ALLOW_LOGGED_NOT_REQUIRED", "policy_version_sha256": "a" * 64,
        "human_approval": {"status": "NOT_REQUIRED"},
        "verified_execution_hash": "c" * 64, "execution_matches_approval": True,
    }, l_seed)
    v = pl.verify_ledger(div_lp, l_pub)
    check(S_M7, "Execution diverging from approved payload flagged as EXECUTION_DIVERGED", not v["ok"] and v["reasonCode"] == "EXECUTION_DIVERGED", v["reasonCode"])

    # PII scrubbed in summary
    pii_lp = bad_app_dir / "pii.jsonl"
    pl.append_receipt(pii_lp, {
        "action_id": "ACT-PII", "action_class": "REFUND",
        "ai_recommendation_hash": "b" * 64,
        "ai_recommendation_summary": "Call 918-555-0199 or email alice.sample@example.invalid SSN 123-45-6789",
        "policy_gate_verdict": "DENY_NO_APPROVAL", "policy_version_sha256": "a" * 64,
        "human_approval": {"status": "MISSING"},
        "verified_execution_hash": None, "execution_matches_approval": None,
    }, l_seed)
    pii_txt = pii_lp.read_text(encoding="utf-8")
    check(S_M7, "Planted PII in receipt summary is scrubbed before writing to ledger",
          "555-0199" not in pii_txt and "alice.sample" not in pii_txt and "123-45-6789" not in pii_txt and "REDACTED-" in pii_txt)

    # Schema required fields check
    schema = json.loads((HERE / "posa-receipt.v1.json").read_text(encoding="utf-8"))
    sample_r = json.loads(orig_l.decode().splitlines()[0])["details"]["receipt"]
    missing_req = [k for k in schema["required"] if k not in sample_r]
    check(S_M7, "Signed receipt contains every required field from posa-receipt.v1.json", not missing_req, ", ".join(missing_req))

    # ------------------------------------------------------------ Module 8
    S_M8 = "Module 8 - Fail-Closed Policy Gate & Deepfake-Resistant Approval"
    m8_dir = Path(tempfile.mkdtemp(dir=tmp))
    g_lp = m8_dir / "gate-ledger.jsonl"
    g_np = m8_dir / "gate-nonces.jsonl"
    a2_seed, _ = ed.generate_keypair()
    rev_seed, _ = ed.generate_keypair()
    unk_seed, _ = ed.generate_keypair()
    g_reg = _mk_registry([
        ("Approver-A", a1_seed, "active"),
        ("Approver-B", a2_seed, "active"),
        ("Approver-Revoked", rev_seed, "revoked"),
    ])

    # Default deny across all high-consequence classes
    high_classes = [
        "DRIVER_PAYOUT", "REFUND", "NONPARTNER_FLOAT_DISBURSEMENT", "PAYOUT_ACCOUNT_CHANGE",
        "CATERING_BID_AWARD", "DISPATCH_OVERRIDE", "EXTERNAL_SEND", "SCHEMA_DB_MUTATION",
    ]
    all_denied = True
    for hc in high_classes:
        ev = _mk_event(f"NOAPP-{hc}", hc, {"k": hc}, {"r": hc})
        r = gate.evaluate_action(ev, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=None, now_utc=now)
        if r["allowed"] or r["verdict"] != "DENY_NO_APPROVAL":
            all_denied = False
    check(S_M8, "All 8 high-consequence action classes DENY by default without approval", all_denied)

    # Routine deterministic DRIVER_PAYOUT allowed & logged
    ev_rt = _mk_event("RT-1", "DRIVER_PAYOUT", {"amt": 45.0}, {"r": "settle"}, routine_deterministic=True, amount_usd=45.0)
    r_rt = gate.evaluate_action(ev_rt, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=None, now_utc=now)
    check(S_M8, "Routine deterministic DRIVER_PAYOUT <= threshold logs ALLOW_LOGGED_NOT_REQUIRED", r_rt["allowed"] and r_rt["verdict"] == "ALLOW_LOGGED_NOT_REQUIRED")

    # Valid Ed25519 approval allows
    ev_ok = _mk_event("OK-1", "REFUND", {"amt": 20}, {"r": "ok"})
    ch_ok = gate.issue_challenge(ev_ok["action_id"], ev_ok["action_class"], ev_ok["action_payload_sha256"], ev_ok["ai_recommendation_hash"], POLICY_PATH, "ok", now_utc=now)
    ap_ok = gate.sign_approval(ch_ok, a1_seed, "APPROVE")
    r_ok = gate.evaluate_action(ev_ok, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=ap_ok, now_utc=now)
    check(S_M8, "Valid Ed25519 device-key approval returns ALLOW_WITH_APPROVAL", r_ok["allowed"] and r_ok["verdict"] == "ALLOW_WITH_APPROVAL")

    # Replay same nonce denied
    r_rep = gate.evaluate_action(ev_ok, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=ap_ok, now_utc=now)
    check(S_M8, "Replayed approval nonce is DENIED (DENY_NONCE_REPLAYED)", not r_rep["allowed"] and r_rep["verdict"] == "DENY_NONCE_REPLAYED", r_rep["verdict"])

    # Expired challenge denied
    ch_exp = gate.issue_challenge(ev_ok["action_id"], ev_ok["action_class"], ev_ok["action_payload_sha256"], ev_ok["ai_recommendation_hash"], POLICY_PATH, "exp", ttl_seconds=60, now_utc=now - _dt.timedelta(minutes=5))
    ap_exp = gate.sign_approval(ch_exp, a1_seed, "APPROVE")
    r_exp = gate.evaluate_action(ev_ok, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=ap_exp, now_utc=now)
    check(S_M8, "Expired challenge is DENIED (DENY_CHALLENGE_EXPIRED)", not r_exp["allowed"] and r_exp["verdict"] == "DENY_CHALLENGE_EXPIRED", r_exp["verdict"])

    # Action mismatch denied
    ev_other = _mk_event("OTHER-1", "REFUND", {"amt": 999}, {"r": "ok"})
    ch_mm = gate.issue_challenge(ev_ok["action_id"], ev_ok["action_class"], ev_ok["action_payload_sha256"], ev_ok["ai_recommendation_hash"], POLICY_PATH, "mm", now_utc=now)
    ap_mm = gate.sign_approval(ch_mm, a1_seed, "APPROVE")
    r_mm = gate.evaluate_action(ev_other, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=ap_mm, now_utc=now)
    check(S_M8, "Approval signed for a different action is DENIED (DENY_ACTION_MISMATCH)", not r_mm["allowed"] and r_mm["verdict"] == "DENY_ACTION_MISMATCH", r_mm["verdict"])

    # Recommendation mismatch denied
    ev_rmm = dict(ev_ok, ai_recommendation_hash="f" * 64)
    r_rmm = gate.evaluate_action(ev_rmm, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=ap_mm, now_utc=now)
    check(S_M8, "Approval bound to different AI recommendation is DENIED (DENY_RECOMMENDATION_MISMATCH)", not r_rmm["allowed"] and r_rmm["verdict"] == "DENY_RECOMMENDATION_MISMATCH", r_rmm["verdict"])

    # Unknown & revoked approver keys denied
    ap_unk = gate.sign_approval(ch_mm, unk_seed, "APPROVE")
    r_unk = gate.evaluate_action(ev_ok, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=ap_unk, now_utc=now)
    check(S_M8, "Unknown approver key is DENIED (DENY_UNKNOWN_APPROVER_KEY)", not r_unk["allowed"] and r_unk["verdict"] == "DENY_UNKNOWN_APPROVER_KEY", r_unk["verdict"])

    ap_rev = gate.sign_approval(ch_mm, rev_seed, "APPROVE")
    r_rev = gate.evaluate_action(ev_ok, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=ap_rev, now_utc=now)
    check(S_M8, "Revoked approver key is DENIED (DENY_REVOKED_APPROVER_KEY)", not r_rev["allowed"] and r_rev["verdict"] == "DENY_REVOKED_APPROVER_KEY", r_rev["verdict"])

    # All non-cryptographic channels denied (voice, phone_call, email, sms, chat, typed_name, checkbox)
    non_crypto_ok = True
    for ch_name in ("voice", "phone_call", "email", "sms", "chat", "typed_name", "checkbox"):
        r_nc = gate.evaluate_action(ev_ok, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals={"approval_method": ch_name}, now_utc=now)
        if r_nc["allowed"] or r_nc["verdict"] != "DENY_NON_CRYPTOGRAPHIC_APPROVAL":
            non_crypto_ok = False
    check(S_M8, "Voice/phone/email/SMS/chat/typed/checkbox approvals all DENIED (DENY_NON_CRYPTOGRAPHIC_APPROVAL)", non_crypto_ok)

    # Unknown action class & missing policy denied
    r_uac = gate.evaluate_action(_mk_event("U-1", "LAUNCH_NUKES", {}, {}), POLICY_PATH, g_reg, g_lp, l_seed, g_np, now_utc=now)
    check(S_M8, "Unknown action class fails closed (DENY_UNKNOWN_ACTION_CLASS)", not r_uac["allowed"] and r_uac["verdict"] == "DENY_UNKNOWN_ACTION_CLASS", r_uac["verdict"])

    r_mp = gate.evaluate_action(ev_ok, m8_dir / "missing_policy.json", g_reg, g_lp, l_seed, g_np, now_utc=now)
    check(S_M8, "Missing policy file fails closed (DENY_POLICY_UNREADABLE)", not r_mp["allowed"] and r_mp["verdict"] == "DENY_POLICY_UNREADABLE", r_mp["verdict"])

    # Internal exception fails closed
    r_exc = gate.evaluate_action(ev_ok, POLICY_PATH, "NOT_A_DICT", g_lp, l_seed, g_np, approvals=ap_mm, now_utc=now)  # type: ignore[arg-type]
    check(S_M8, "Internal exception fails closed (DENY_INTERNAL_ERROR)", not r_exc["allowed"] and r_exc["verdict"] == "DENY_INTERNAL_ERROR", r_exc["verdict"])

    # Two-person rule (PAYOUT_ACCOUNT_CHANGE)
    ev_2p = _mk_event("2P-1", "PAYOUT_ACCOUNT_CHANGE", {"acct": "new"}, {"r": "risk"})
    ch_2a = gate.issue_challenge(ev_2p["action_id"], ev_2p["action_class"], ev_2p["action_payload_sha256"], ev_2p["ai_recommendation_hash"], POLICY_PATH, "2p", now_utc=now)
    ch_2b = gate.issue_challenge(ev_2p["action_id"], ev_2p["action_class"], ev_2p["action_payload_sha256"], ev_2p["ai_recommendation_hash"], POLICY_PATH, "2p", now_utc=now)
    r_1of2 = gate.evaluate_action(ev_2p, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=[gate.sign_approval(ch_2a, a1_seed, "APPROVE")], now_utc=now)
    check(S_M8, "Two-person rule denies single approver (DENY_SECOND_APPROVER_REQUIRED)", not r_1of2["allowed"] and r_1of2["verdict"] == "DENY_SECOND_APPROVER_REQUIRED", r_1of2["verdict"])

    r_same = gate.evaluate_action(ev_2p, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=[gate.sign_approval(ch_2a, a1_seed, "APPROVE"), gate.sign_approval(ch_2b, a1_seed, "APPROVE")], now_utc=now)
    check(S_M8, "Two-person rule denies same approver twice (DENY_SAME_APPROVER_TWICE)", not r_same["allowed"] and r_same["verdict"] == "DENY_SAME_APPROVER_TWICE", r_same["verdict"])

    r_2ok = gate.evaluate_action(ev_2p, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=[gate.sign_approval(ch_2a, a1_seed, "APPROVE"), gate.sign_approval(ch_2b, a2_seed, "APPROVE")], now_utc=now)
    check(S_M8, "Two-person rule allows two distinct cryptographic approvers", r_2ok["allowed"] and r_2ok["verdict"] == "ALLOW_WITH_APPROVAL", r_2ok["verdict"])

    # Explicit human REJECT
    ch_rj = gate.issue_challenge(ev_ok["action_id"], ev_ok["action_class"], ev_ok["action_payload_sha256"], ev_ok["ai_recommendation_hash"], POLICY_PATH, "rj", now_utc=now)
    r_rj = gate.evaluate_action(ev_ok, POLICY_PATH, g_reg, g_lp, l_seed, g_np, approvals=gate.sign_approval(ch_rj, a1_seed, "REJECT"), now_utc=now)
    check(S_M8, "Explicit human rejection recorded as DENY_APPROVAL_REJECTED", not r_rj["allowed"] and r_rj["verdict"] == "DENY_APPROVAL_REJECTED", r_rj["verdict"])

    # Ledger integrity after all gate verdicts
    gv = pl.verify_ledger(g_lp, l_pub, approver_registry=g_reg)
    check(S_M8, "Every ALLOW and DENY gate verdict sealed into intact signed ledger", gv["ok"] and gv["receiptsChecked"] >= 20, f"{gv['receiptsChecked']} receipts")
    gv_noreg = pl.verify_ledger(g_lp, l_pub)
    check(S_M8, "Ledger with ALLOW_WITH_APPROVAL receipts fails closed without approver registry (APPROVALS_UNVERIFIED)",
          not gv_noreg["ok"] and gv_noreg["reasonCode"] == "APPROVALS_UNVERIFIED", gv_noreg["reasonCode"])
    gv_struct = pl.verify_ledger(g_lp, l_pub, structure_only=True)
    check(S_M8, "Explicit structure-only mode verifies chain but reports approvalsVerified=False",
          gv_struct["ok"] and gv_struct.get("approvalsVerified") is False, gv_struct["reasonCode"])

    # ------------------------------------------------------------ Module 9
    S_M9 = "Module 9 - Offline Audit & Evidence Exporter + verify-receipt.html"
    sample_info = generate_sample_proof_outputs()
    ev_paths = sample_info["evidence"]["paths"]
    manifest = sample_info["evidence"]["manifest"]
    check(S_M9, "Exporter writes JSON, HTML, PDF, signed manifest, and zero-egress record",
          all(Path(p).exists() for p in ev_paths.values()))
    ev_dir = Path(ev_paths["json"]).parent
    hashes_ok = all(sha256_file(ev_dir / f["file"]) == f["sha256"] for f in manifest["files"])
    msig_ok = ed.verify(sample_info["ledger_pub"], manifest["manifest_sha256"].encode("utf-8"), ed.b64_decode(manifest["manifest_signature"]))
    check(S_M9, "Signed evidence manifest SHA-256 hashes and Ed25519 signature verify", hashes_ok and msig_ok)

    # Export refuses tampered ledger
    tamp_dir = Path(tempfile.mkdtemp(dir=tmp))
    tamp_lp = tamp_dir / "t.jsonl"
    tamp_lp.write_bytes(orig_l[:-5] + b"XXXXX")
    head_path_for(tamp_lp).write_bytes(orig_h)
    pl.signed_head_path_for(tamp_lp).write_bytes(orig_sh)
    refused = False
    try:
        evpack.export_bundle(tamp_lp, l_pub, l_seed, tamp_dir / "out")
    except RuntimeError:
        refused = True
    check(S_M9, "Exporter refuses tampered ledger by default", refused)

    ev_html = Path(ev_paths["html"]).read_text(encoding="utf-8")
    check(S_M9, "Evidence HTML has strict offline CSP and zero external network references",
          "default-src 'none'" in ev_html and not NET_ANY.search(ev_html))

    pdf_bytes = Path(ev_paths["pdf"]).read_bytes()
    check(S_M9, "Evidence PDF is valid %PDF-1.4 with xref table and %%EOF",
          pdf_bytes.startswith(b"%PDF-1.4") and b"\nxref\n" in pdf_bytes and pdf_bytes.rstrip().endswith(b"%%EOF"))

    vr_html = (HERE / "verify-receipt.html").read_text(encoding="utf-8")
    check(S_M9, "Single-file verify-receipt.html has strict offline CSP and zero external URLs",
          "default-src 'none'" in vr_html and "connect-src 'none'" in vr_html and not NET_ANY.search(vr_html))

    # ------------------------------------------------------------ Signed Update Gate (Mode A & Mode B)
    S_UPD = "ProofSI v1.2.0 - Signed updates.proofsisecurity.com Security-Update Gate"
    u_dir = Path(tempfile.mkdtemp(dir=tmp))
    u_lp = u_dir / "upd-ledger.jsonl"
    root_seed, root_pub = ed.generate_keypair()
    rel_seeds = [ed.generate_keypair()[0] for _ in range(3)]
    keyring = sug.build_release_keyring(root_seed, rel_seeds)
    op_seed, op_pub = ed.generate_keypair()
    op_reg = {"operators": {ed.key_id(op_pub): {"public_key_b64": ed.b64_encode(op_pub), "status": "active"}}}
    payload = b"SAMPLE SIGNED SECURITY UPDATE PAYLOAD v1.2.1"
    good_url = "https://updates.proofsisecurity.com/security-updates/proofsi-1.2.1.tar.gz"
    exp_utc = (now + _dt.timedelta(hours=1)).isoformat(timespec="seconds")
    manifest_ok = sug.create_signed_update_manifest(
        "1.2.1", 2, payload, sha256_bytes(b"sbom"), sha256_bytes(b"mbom"),
        [rel_seeds[0], rel_seeds[2]], exp_utc, origin_url=good_url,
    )
    state = {"activeSlot": "A", "version": "1.2.0", "sequenceNumber": 1}
    used_u_nonces: set[str] = set()
    u_state = u_dir / "update-state.json"
    u_nonces = u_dir / "update-nonces.jsonl"
    P = {"state_path": u_state, "nonce_log_path": u_nonces}

    # Mode A valid 60s window
    op_app_a = sug.sign_operator_window_approval("op-sample", op_seed, "MODE_A_GATED_UPDATE", "1.2.1", 2, good_url, 60, now_utc=now)
    req_a = {
        "action_id": "UPD-A-1", "url": good_url, "method": "GET", "redirect": "error",
        "tlsMinVersion": "TLSv1.3", "clientVolumesMounted": False, "bytesSent": 0,
    }
    ra = sug.authorize_and_verify_update(
        "MODE_A_GATED_UPDATE", req_a, manifest_ok, payload, state, keyring, root_pub,
        op_reg, op_app_a, u_lp, l_seed, now_utc=now, used_nonces=used_u_nonces, **P,
    )
    check(S_UPD, "Mode A valid <=60s window + 2-of-3 Ed25519 signatures swaps slot A->B and emits signed receipt",
          ra["ok"] and ra["new_state"]["activeSlot"] == "B" and ra["window_receipt"]["clientVolumesMounted"] is False, ra["verdict"])

    # Mode B True Air-Gap / Sneakernet
    manifest_b = sug.create_signed_update_manifest(
        "1.2.2", 3, payload + b"-v2", sha256_bytes(b"sbom2"), sha256_bytes(b"mbom2"),
        [rel_seeds[1], rel_seeds[2]], exp_utc,
    )
    op_app_b = sug.sign_operator_window_approval("op-sample", op_seed, "MODE_B_AIRGAP_SNEAKERNET", "1.2.2", 3, None, 60, now_utc=now)
    rb = sug.authorize_and_verify_update(
        "MODE_B_AIRGAP_SNEAKERNET", {"action_id": "UPD-B-1", "clientVolumesMounted": False},
        manifest_b, payload + b"-v2", ra["new_state"], keyring, root_pub,
        op_reg, op_app_b, u_lp, l_seed, now_utc=now, used_nonces=used_u_nonces, **P,
    )
    check(S_UPD, "Mode B True Air-Gap / Sneakernet verifies 2-of-3 bundle offline and swaps slot B->A",
          rb["ok"] and rb["new_state"]["activeSlot"] == "A" and rb["window_receipt"]["origin"] == "OFFLINE_AIRGAP_MEDIA", rb["verdict"])

    # Host pinning & URL attacks rejected
    bad_urls = [
        "https://evil.com/security-updates/x.tar.gz",
        "https://evil.updates.proofsisecurity.com/security-updates/x.tar.gz",
        "https://proofsisecurity.com/security-updates/x.tar.gz",
        "http://updates.proofsisecurity.com/security-updates/x.tar.gz",
        "https://updates.proofsisecurity.com/security-updates/x.tar.gz?telemetry=1",
        "https://updates.proofsisecurity.com/security-updates/../secret.tar.gz",
    ]
    all_urls_blocked = all(not sug.validate_pinned_update_url(u)[0] for u in bad_urls)
    check(S_UPD, "Non-pinned hosts, subdomain spoofs, HTTP, query telemetry, and path traversal all blocked", all_urls_blocked)

    # clientVolumesMounted=True rejected
    r_vol = sug.authorize_and_verify_update(
        "MODE_A_GATED_UPDATE", dict(req_a, clientVolumesMounted=True), manifest_ok, payload, state,
        keyring, root_pub, op_reg, op_app_a, u_lp, l_seed, now_utc=now, **P)
    check(S_UPD, "Updater refuses if clientVolumesMounted is True (DENY_CLIENT_VOLUMES_MOUNTED)",
          not r_vol["ok"] and r_vol["verdict"] == "DENY_CLIENT_VOLUMES_MOUNTED", r_vol["verdict"])

    # Window > 60s rejected
    op_long = sug.sign_operator_window_approval("op-sample", op_seed, "MODE_A_GATED_UPDATE", "1.2.1", 2, good_url, 120, now_utc=now)
    r_long = sug.authorize_and_verify_update(
        "MODE_A_GATED_UPDATE", req_a, manifest_ok, payload, state, keyring, root_pub,
        op_reg, op_long, u_lp, l_seed, now_utc=now, **P)
    check(S_UPD, "Mode A window > 60s rejected (DENY_WINDOW_TOO_LONG)", not r_long["ok"] and r_long["verdict"] == "DENY_WINDOW_TOO_LONG", r_long["verdict"])

    # Missing operator approval rejected
    r_noop = sug.authorize_and_verify_update(
        "MODE_A_GATED_UPDATE", req_a, manifest_ok, payload, state, keyring, root_pub,
        op_reg, None, u_lp, l_seed, now_utc=now, **P)
    check(S_UPD, "Unapproved update window denied (DENY_NO_OPERATOR_APPROVAL)", not r_noop["ok"] and r_noop["verdict"] == "DENY_NO_OPERATOR_APPROVAL", r_noop["verdict"])

    # 1-of-3 threshold signature rejected
    manifest_1of3 = sug.create_signed_update_manifest(
        "1.2.3", 4, payload, sha256_bytes(b"s"), sha256_bytes(b"m"), [rel_seeds[0]], exp_utc, origin_url=good_url,
    )
    op_app_4 = sug.sign_operator_window_approval("op-sample", op_seed, "MODE_A_GATED_UPDATE", "1.2.3", 4, good_url, 60, now_utc=now)
    r_1of3 = sug.authorize_and_verify_update(
        "MODE_A_GATED_UPDATE", req_a, manifest_1of3, payload, rb["new_state"], keyring, root_pub,
        op_reg, op_app_4, u_lp, l_seed, now_utc=now, **P)
    check(S_UPD, "1-of-3 release signature rejected (2-of-3 threshold enforced)",
          not r_1of3["ok"] and r_1of3["verdict"] == "DENY_THRESHOLD_SIGNATURES_INSUFFICIENT", r_1of3["verdict"])

    # Anti-rollback (sequenceNumber <= current) rejected
    op_app_rb = sug.sign_operator_window_approval("op-sample", op_seed, "MODE_A_GATED_UPDATE", "1.2.1", 2, good_url, 60, now_utc=now)
    r_rb = sug.authorize_and_verify_update(
        "MODE_A_GATED_UPDATE", req_a, manifest_ok, payload, rb["new_state"], keyring, root_pub,
        op_reg, op_app_rb, u_lp, l_seed, now_utc=now, **P)
    check(S_UPD, "Version rollback (seq 2 <= current 3) rejected (DENY_VERSION_ROLLBACK)",
          not r_rb["ok"] and r_rb["verdict"] == "DENY_VERSION_ROLLBACK", r_rb["verdict"])

    # Tampered payload rejected
    op_app_tp = sug.sign_operator_window_approval("op-sample", op_seed, "MODE_A_GATED_UPDATE", "1.2.1", 2, good_url, 60, now_utc=now)
    tp_state = u_dir / "tamper-state.json"  # fresh persisted state so anti-rollback does not mask the payload check
    r_tp = sug.authorize_and_verify_update(
        "MODE_A_GATED_UPDATE", req_a, manifest_ok, payload + b"TAMPER", state, keyring, root_pub,
        op_reg, op_app_tp, u_lp, l_seed, now_utc=now, state_path=tp_state, nonce_log_path=u_dir / "tamper-nonces.jsonl")
    check(S_UPD, "Tampered update payload rejected (DENY_PAYLOAD_HASH_MISMATCH)",
          not r_tp["ok"] and r_tp["verdict"] == "DENY_PAYLOAD_HASH_MISMATCH", r_tp["verdict"])

    # ------------------------------------------------------------ Local Zero-Leak Learning Loop
    S_LLL = "ProofSI v1.2.0 - Local Zero-Leak Learning Loop & IP Firewall"
    l_root = Path(tempfile.mkdtemp(dir=tmp))
    l_lp = l_root / "learn-ledger.jsonl"
    store = lll.EnclaveLearningStore(l_root / "enclaves", client_id="agency_ok_01", enclave_id="clerk_enclave_a")
    store.ingest_event({
        "clientId": "agency_ok_01", "enclaveId": "clerk_enclave_a",
        "signal_type": "DENIED_ACTION", "action_class": "EXTERNAL_SEND",
        "reason_code": "DENY_NON_CRYPTOGRAPHIC_APPROVAL",
        "note": "Voice spoof attempt from 918-555-0188 / spoof@example.invalid at 456 Oak Street",
    })
    sig_txt = store.events_log_path.read_text(encoding="utf-8")
    check(S_LLL, "Local learning scrubs all PII before writing to enclave store",
          "555-0188" not in sig_txt and "spoof@example.invalid" not in sig_txt and "Oak Street" not in sig_txt and "REDACTED-" in sig_txt)

    # Cross-enclave write blocked
    cross_blocked = False
    try:
        store.ingest_event({"clientId": "agency_ok_02", "enclaveId": "other_enclave", "note": "cross-tenant"})
    except PermissionError:
        cross_blocked = True
    check(S_LLL, "Cross-client/cross-enclave isolation violation blocked", cross_blocked)

    # Deterministic proposal generation (PENDING_OPERATOR_APPROVAL, auto_apply_permitted=False)
    props = store.generate_proposals()
    check(S_LLL, "Generates deterministic PENDING_OPERATOR_APPROVAL proposal with auto_apply_permitted=False",
          len(props) == 1 and props[0]["status"] == "PENDING_OPERATOR_APPROVAL" and props[0]["auto_apply_permitted"] is False)

    # Auto-apply without Ed25519 operator approval blocked
    r_auto = store.apply_proposal(props[0], None, op_reg, l_lp, l_seed)
    check(S_LLL, "Auto-applying learned policy without Ed25519 approval blocked (DENY_UNAPPROVED_POLICY_MUTATION)",
          not r_auto["ok"] and r_auto["verdict"] == "DENY_UNAPPROVED_POLICY_MUTATION", r_auto["verdict"])

    # Valid Ed25519 operator approval applies proposal
    prop_app = store.sign_proposal_approval(props[0], "op-sample", op_seed)
    r_app = store.apply_proposal(props[0], prop_app, op_reg, l_lp, l_seed)
    check(S_LLL, "Signed Ed25519 operator approval applies proposal and logs signed receipt",
          r_app["ok"] and store.applied_path.exists(), r_app["verdict"])

    # CONTRACT_PURGE without auth denied; signed CONTRACT_PURGE wipes enclave and emits signed receipt
    r_np = store.contract_purge(None, op_reg, l_lp, l_seed)
    check(S_LLL, "Unsigned CONTRACT_PURGE denied", not r_np["ok"] and r_np["verdict"] == "DENY_NO_PURGE_AUTHORIZATION")

    purge_auth = store.sign_contract_purge("op-sample", op_seed)
    r_pg = store.contract_purge(purge_auth, op_reg, l_lp, l_seed)
    check(S_LLL, "Signed CONTRACT_PURGE wipes all client enclave state and emits signed purge receipt",
          r_pg["ok"] and r_pg["files_removed"] >= 3 and not store.enclave_dir.exists()
          and pl.verify_ledger(l_lp, l_pub, structure_only=True)["ok"]
          and r_pg["purge_receipt"]["deletion_method"] == "LOGICAL_DELETE_SHUTIL_RMTREE_NOT_CRYPTOGRAPHIC_ERASURE", r_pg["verdict"])



    # ------------------------------------------------------------ RC1 adversarial hardening (CISO + Product Security)
    S_RC = "ProofSI v1.2.0-rc1 - CISO / Product Security hardening"
    IDENT = b"\x01" + b"\x00" * 31
    ORDER2 = ((1 << 255) - 20).to_bytes(32, "little")
    fmsg = b"RC1 small-order forgery probe"
    check(S_RC, "Ed25519 rejects identity public key with R=identity, S=0 forgery",
          not ed.verify(IDENT, fmsg, IDENT + b"\x00" * 32))
    check(S_RC, "Ed25519 rejects order-2 public key forgery (R=identity, S=0)",
          not ed.verify(ORDER2, fmsg, IDENT + b"\x00" * 32))
    check(S_RC, "Ed25519 rejects order-2 public key forgery (R=order-2, S=0)",
          not ed.verify(ORDER2, fmsg, ORDER2 + b"\x00" * 32))
    legit_sig = bytearray(ed.sign(s_seed, fmsg))
    check(S_RC, "Ed25519 rejects small-order R even with valid public key",
          not ed.verify(s_pub, fmsg, IDENT + bytes(legit_sig[32:])))
    check(S_RC, "Ed25519 still accepts legitimate signatures after small-order rejection", ed.verify(s_pub, fmsg, bytes(legit_sig)))

    # ---- Signed update gate probes
    rc_dir = Path(tempfile.mkdtemp(dir=tmp))
    rc_lp = rc_dir / "rc-ledger.jsonl"
    ctr = {"n": 0}

    def fresh_paths():
        ctr["n"] += 1
        return {"state_path": rc_dir / f"st-{ctr['n']}.json", "nonce_log_path": rc_dir / f"nl-{ctr['n']}.jsonl"}

    def resign_keyring(kr):
        body = {k: v for k, v in kr.items() if k not in ("keyring_sha256", "root_signature")}
        h = sha256_bytes(canonical_json(body).encode("utf-8"))
        return dict(body, keyring_sha256=h, root_signature=ed.b64_encode(ed.sign(root_seed, h.encode("utf-8"))))

    def resign_manifest(m, seeds):
        body = {k: v for k, v in m.items() if k not in ("manifestSha256", "threshold_signatures")}
        h = sha256_bytes(canonical_json(body).encode("utf-8"))
        sigs = [{"key_id": ed.key_id(ed.public_key_from_seed(s)), "signature": ed.b64_encode(ed.sign(s, h.encode("utf-8")))} for s in seeds]
        return dict(body, manifestSha256=h, threshold_signatures=sigs)

    def upd(mode, req, man, pay, st, kr, appr, **kw):
        paths = kw.pop("paths", None) or fresh_paths()
        return sug.authorize_and_verify_update(mode, req, man, pay, st, kr, root_pub, kw.pop("op_reg", op_reg), appr,
                                              rc_lp, l_seed, now_utc=now, **paths, **kw)

    base_state = {"activeSlot": "A", "version": "1.2.0", "sequenceNumber": 1}

    # Duplicate pubkey under two key IDs (root re-signs the tampered keyring)
    kr_dup = json.loads(json.dumps(keyring))
    kr_dup["release_keys"][1]["public_key_b64"] = kr_dup["release_keys"][0]["public_key_b64"]
    kr_dup["release_keys"][1]["key_id"] = "dup-" + kr_dup["release_keys"][0]["key_id"]
    kr_dup = resign_keyring(kr_dup)
    ok_dup, code_dup = sug.verify_release_keyring(kr_dup, root_pub)
    check(S_RC, "Keyring with same public key under two key IDs rejected", not ok_dup and code_dup in ("DENY_KEYRING_DUPLICATE_PUBKEY", "DENY_KEYRING_KEY_ID_BINDING"), code_dup)
    kr_dup2 = json.loads(json.dumps(keyring))
    kr_dup2["release_keys"][1]["public_key_b64"] = kr_dup2["release_keys"][0]["public_key_b64"]
    kr_dup2["release_keys"][1]["key_id"] = kr_dup2["release_keys"][0]["key_id"]
    ok_dup2, code_dup2 = sug.verify_release_keyring(resign_keyring(kr_dup2), root_pub)
    check(S_RC, "Keyring listing the same release key twice rejected", not ok_dup2 and code_dup2 in ("DENY_KEYRING_DUPLICATE_PUBKEY", "DENY_KEYRING_DUPLICATE_KEY_ID"), code_dup2)

    kr_bind = json.loads(json.dumps(keyring))
    kr_bind["release_keys"][2]["key_id"] = "0000000000000000"
    kr_bind = resign_keyring(kr_bind)
    ok_bind, code_bind = sug.verify_release_keyring(kr_bind, root_pub)
    check(S_RC, "Keyring key_id not bound to its public key rejected", not ok_bind and code_bind == "DENY_KEYRING_KEY_ID_BINDING", code_bind)

    kr_thr = resign_keyring(dict(json.loads(json.dumps(keyring)), threshold=1))
    ok_thr, code_thr = sug.verify_release_keyring(kr_thr, root_pub)
    check(S_RC, "Keyring with threshold != 2 rejected", not ok_thr and code_thr == "DENY_KEYRING_THRESHOLD_INVALID", code_thr)

    kr_cnt = json.loads(json.dumps(keyring))
    kr_cnt["release_keys"] = kr_cnt["release_keys"][:2]
    kr_cnt = resign_keyring(kr_cnt)
    ok_cnt, code_cnt = sug.verify_release_keyring(kr_cnt, root_pub)
    check(S_RC, "Keyring without exactly 3 release keys rejected", not ok_cnt and code_cnt == "DENY_KEYRING_KEY_COUNT", code_cnt)
    check(S_RC, "Genuine 2-of-3 keyring still valid", sug.verify_release_keyring(keyring, root_pub)[0])

    # Manifest TTL 2099
    m_2099 = sug.create_signed_update_manifest("1.2.1", 2, payload, sha256_bytes(b"sbom"), sha256_bytes(b"mbom"),
                                               [rel_seeds[0], rel_seeds[2]], "2099-01-01T00:00:00+00:00", origin_url=good_url,
                                               issued_at_utc=now.isoformat(timespec="seconds"))
    ap_2099 = sug.sign_operator_window_approval("op-rc", op_seed, "MODE_A_GATED_UPDATE", "1.2.1", 2, good_url, 60, now_utc=now)
    r_2099 = upd("MODE_A_GATED_UPDATE", req_a, m_2099, payload, base_state, keyring, ap_2099)
    check(S_RC, "Manifest expiring in 2099 rejected (TTL > 7 days)", not r_2099["ok"] and r_2099["verdict"] == "DENY_MANIFEST_TTL_TOO_LONG", r_2099["verdict"])

    m_noissued = resign_manifest({k: v for k, v in manifest_ok.items() if k != "issuedAtUtc"}, [rel_seeds[0], rel_seeds[2]])
    ap_ni = sug.sign_operator_window_approval("op-rc", op_seed, "MODE_A_GATED_UPDATE", "1.2.1", 2, good_url, 60, now_utc=now)
    r_ni = upd("MODE_A_GATED_UPDATE", req_a, m_noissued, payload, base_state, keyring, ap_ni)
    check(S_RC, "Manifest without issuedAtUtc rejected (TTL cannot be bounded)", not r_ni["ok"] and r_ni["verdict"] == "DENY_MANIFEST_TTL_INVALID", r_ni["verdict"])

    # Mode B 30-day window
    ap_b30 = sug.sign_operator_window_approval("op-rc", op_seed, "MODE_B_AIRGAP_SNEAKERNET", "1.2.2", 3, None, 30 * 86400, now_utc=now)
    r_b30 = upd("MODE_B_AIRGAP_SNEAKERNET", {"action_id": "RC-B30", "clientVolumesMounted": False}, manifest_b, payload + b"-v2",
                base_state, keyring, ap_b30)
    check(S_RC, "Mode B 30-day approval window rejected (cap 24h)", not r_b30["ok"] and r_b30["verdict"] == "DENY_WINDOW_TOO_LONG", r_b30["verdict"])

    # bytesSent and body
    ap_bs = sug.sign_operator_window_approval("op-rc", op_seed, "MODE_A_GATED_UPDATE", "1.2.1", 2, good_url, 60, now_utc=now)
    r_bs = upd("MODE_A_GATED_UPDATE", dict(req_a, bytesSent=10**9), manifest_ok, payload, base_state, keyring, ap_bs)
    check(S_RC, "Mode A bytesSent=1e9 rejected", not r_bs["ok"] and r_bs["verdict"] == "DENY_BYTES_SENT_OUT_OF_BOUNDS", r_bs["verdict"])
    ap_bd = sug.sign_operator_window_approval("op-rc", op_seed, "MODE_A_GATED_UPDATE", "1.2.1", 2, good_url, 60, now_utc=now)
    r_bd = upd("MODE_A_GATED_UPDATE", dict(req_a, body="exfiltrate=1"), manifest_ok, payload, base_state, keyring, ap_bd)
    check(S_RC, "Mode A non-empty request body rejected", not r_bd["ok"] and r_bd["verdict"] == "DENY_NONEMPTY_REQUEST_BODY", r_bd["verdict"])

    # origin_url binding
    m_origin = resign_manifest(dict(manifest_ok, origin_url="https://updates.proofsisecurity.com/security-updates/other.tar.gz"), [rel_seeds[0], rel_seeds[2]])
    ap_or = sug.sign_operator_window_approval("op-rc", op_seed, "MODE_A_GATED_UPDATE", "1.2.1", 2, good_url, 60, now_utc=now)
    r_or = upd("MODE_A_GATED_UPDATE", req_a, m_origin, payload, base_state, keyring, ap_or)
    check(S_RC, "Manifest origin_url different from pinned request URL rejected", not r_or["ok"] and r_or["verdict"] == "DENY_ORIGIN_URL_MISMATCH", r_or["verdict"])

    # operator status must be active
    susp_reg = {"operators": {ed.key_id(op_pub): {"public_key_b64": ed.b64_encode(op_pub), "status": "suspended"}}}
    ap_su = sug.sign_operator_window_approval("op-rc", op_seed, "MODE_A_GATED_UPDATE", "1.2.1", 2, good_url, 60, now_utc=now)
    r_su = upd("MODE_A_GATED_UPDATE", req_a, manifest_ok, payload, base_state, keyring, ap_su, op_reg=susp_reg)
    check(S_RC, "Operator with status != active rejected", not r_su["ok"] and r_su["verdict"] == "DENY_UNKNOWN_OR_REVOKED_OPERATOR", r_su["verdict"])

    # Missing persisted nonce tracker / state
    ap_nn = sug.sign_operator_window_approval("op-rc", op_seed, "MODE_A_GATED_UPDATE", "1.2.1", 2, good_url, 60, now_utc=now)
    r_nn = sug.authorize_and_verify_update("MODE_A_GATED_UPDATE", req_a, manifest_ok, payload, base_state, keyring, root_pub,
                                           op_reg, ap_nn, rc_lp, l_seed, now_utc=now, state_path=rc_dir / "nn-state.json")
    check(S_RC, "Omitted persisted nonce_log_path rejected (DENY_NONCE_TRACKER_REQUIRED)",
          not r_nn["ok"] and r_nn["verdict"] == "DENY_NONCE_TRACKER_REQUIRED", r_nn["verdict"])
    r_ns = sug.authorize_and_verify_update("MODE_A_GATED_UPDATE", req_a, manifest_ok, payload, base_state, keyring, root_pub,
                                           op_reg, ap_nn, rc_lp, l_seed, now_utc=now, nonce_log_path=rc_dir / "ns-nonces.jsonl")
    check(S_RC, "Omitted persisted state_path rejected (DENY_PERSISTENT_STATE_REQUIRED)",
          not r_ns["ok"] and r_ns["verdict"] == "DENY_PERSISTENT_STATE_REQUIRED", r_ns["verdict"])
    bad_nl = rc_dir / "corrupt-nonces.jsonl"
    bad_nl.write_text("{not json\n", encoding="utf-8")
    r_bad = sug.authorize_and_verify_update("MODE_A_GATED_UPDATE", req_a, manifest_ok, payload, base_state, keyring, root_pub,
                                            op_reg, ap_nn, rc_lp, l_seed, now_utc=now, state_path=rc_dir / "nn-state.json", nonce_log_path=bad_nl)
    check(S_RC, "Unreadable persisted nonce log fails closed", not r_bad["ok"] and r_bad["verdict"] == "DENY_PERSISTENT_STATE_UNREADABLE", r_bad["verdict"])

    # Replay + rollback across separate invocations (fresh in-memory sets, same persisted files), Mode A and Mode B
    for mode_name, man_x, pay_x, url_x in (("MODE_A_GATED_UPDATE", manifest_ok, payload, good_url),
                                           ("MODE_B_AIRGAP_SNEAKERNET", manifest_b, payload + b"-v2", None)):
        pp = fresh_paths()
        ver_x = man_x["version"]
        seq_x = man_x["sequenceNumber"]
        ap_x = sug.sign_operator_window_approval("op-rc", op_seed, mode_name, ver_x, seq_x, url_x, 60, now_utc=now)
        req_x = dict(req_a) if mode_name == "MODE_A_GATED_UPDATE" else {"action_id": "RC-B", "clientVolumesMounted": False}
        r1 = upd(mode_name, req_x, man_x, pay_x, base_state, keyring, ap_x, paths=pp)
        r2 = upd(mode_name, req_x, man_x, pay_x, base_state, keyring, ap_x, paths=pp, used_nonces=set())
        check(S_RC, f"{mode_name}: first update succeeds and persists state + nonce", r1["ok"] and Path(pp["state_path"]).exists(), r1["verdict"])
        check(S_RC, f"{mode_name}: replayed operator approval across invocations rejected",
              not r2["ok"] and r2["verdict"] in ("DENY_OPERATOR_NONCE_REPLAYED", "DENY_VERSION_ROLLBACK"), r2["verdict"])
        ap_x2 = sug.sign_operator_window_approval("op-rc", op_seed, mode_name, ver_x, seq_x, url_x, 60, now_utc=now)
        r3 = upd(mode_name, req_x, man_x, pay_x, base_state, keyring, ap_x2, paths=pp)
        check(S_RC, f"{mode_name}: sequenceNumber rollback via stale caller state rejected using persisted state",
              not r3["ok"] and r3["verdict"] == "DENY_VERSION_ROLLBACK", r3["verdict"])
        check(S_RC, f"{mode_name}: window receipt tags transport fields as caller_declared_offline_gate",
              r1["ok"] and r1["window_receipt"].get("transport_assertions_mode") == "caller_declared_offline_gate")

    # ---- Local learning loop probes
    rc_lroot = rc_dir / "learn"
    st2 = lll.EnclaveLearningStore(rc_lroot, client_id="agency_rc", enclave_id="enclave_rc")
    raw_note = "Caller 918-555-0199 at 789 Pine Street"
    s_sig = st2.ingest_event({"clientId": "agency_rc", "enclaveId": "enclave_rc", "signal_type": "DENIED_ACTION",
                              "action_class": "EXTERNAL_SEND", "reason_code": "DENY_X", "note": raw_note,
                              "control_gap": "Gap: callback to 918-555-0177 or visit 321 Elm Street"})
    stored = st2.events_log_path.read_text(encoding="utf-8")
    check(S_RC, "control_gap scrubbed before storage (phone/address removed)",
          "555-0177" not in stored and "Elm Street" not in stored and "REDACTED-" in str(s_sig["control_gap"]))
    raw_hash = sha256_bytes(raw_note.encode("utf-8"))
    check(S_RC, "note_sha256 is computed over post-scrub text, not raw pre-scrub PII",
          raw_hash not in stored and s_sig["note_sha256"] == sha256_bytes(s_sig["scrubbed_note"].encode("utf-8"))
          and s_sig["note_sha256"] != raw_hash)

    uni_blocked = 0
    for bad_id in ("agency\u0430", "\u212aelvin", "a/b", ".."):
        try:
            lll.EnclaveLearningStore(rc_lroot, client_id=bad_id, enclave_id="e")
        except ValueError:
            uni_blocked += 1
    check(S_RC, "Unicode look-alike and non-ASCII client/enclave identifiers rejected", uni_blocked == 4, f"blocked={uni_blocked}")

    props2 = st2.generate_proposals()
    good_prop = props2[0]
    appr_good = st2.sign_proposal_approval(good_prop, "op-rc", op_seed)
    mutated = dict(good_prop, proposed_policy_change=good_prop["proposed_policy_change"] + " Also export logs.")
    r_mut = st2.apply_proposal(mutated, appr_good, op_reg, rc_lp, l_seed)
    check(S_RC, "Mutated proposal text rejected (proposal hash recomputed)",
          not r_mut["ok"] and r_mut["verdict"] == "DENY_PROPOSAL_HASH_MISMATCH", r_mut["verdict"])

    def resign_prop(pr):
        body = {k: v for k, v in pr.items() if k not in ("proposal_id", "proposal_sha256")}
        h = sha256_bytes(canonical_json(body).encode("utf-8"))
        return dict(body, proposal_id=f"PROP-{h[:12]}", proposal_sha256=h)

    weak_cases = {
        "turning off require_human_approval": dict(good_prop, proposed_policy_change="Set require_human_approval=false for EXTERNAL_SEND."),
        "adding voice approval": dict(good_prop, proposed_policy_change="Accept voice approval for low-risk sends."),
        "adding email approval": dict(good_prop, proposed_policy_change="Accept email approval from the clerk."),
        "loosening Mode A pinned host": dict(good_prop, proposed_policy_change="Loosen Mode A pinned host to allow mirrors."),
        "policy_patch disabling human approval": dict(good_prop, policy_patch={"require_human_approval": False}),
    }
    for label, wp in weak_cases.items():
        wp = resign_prop(wp)
        r_w = st2.apply_proposal(wp, st2.sign_proposal_approval(wp, "op-rc", op_seed), op_reg, rc_lp, l_seed)
        check(S_RC, f"Policy-weakening proposal rejected: {label}",
              not r_w["ok"] and r_w["verdict"] == "DENY_POLICY_WEAKENING_PROPOSAL", r_w["verdict"])

    r_susp = st2.apply_proposal(good_prop, appr_good, susp_reg, rc_lp, l_seed)
    check(S_RC, "apply_proposal rejects operator with status != active",
          not r_susp["ok"] and r_susp["verdict"] == "DENY_UNKNOWN_OR_REVOKED_OPERATOR", r_susp["verdict"])
    r_ok2 = st2.apply_proposal(good_prop, appr_good, op_reg, rc_lp, l_seed)
    check(S_RC, "Genuine signed proposal still applies", r_ok2["ok"], r_ok2["verdict"])

    # CONTRACT_PURGE nonce / expiry / replay
    pa = st2.sign_contract_purge("op-rc", op_seed)
    check(S_RC, "CONTRACT_PURGE approval carries nonce and short expiresAtUtc", bool(pa.get("nonce")) and bool(pa.get("expiresAtUtc")))
    r_pa = st2.contract_purge(pa, op_reg, rc_lp, l_seed)
    check(S_RC, "Signed CONTRACT_PURGE with nonce succeeds and records nonce outside enclave",
          r_pa["ok"] and st2.purge_nonce_log_path.exists() and rc_lroot in st2.purge_nonce_log_path.parents
          and not str(st2.purge_nonce_log_path).startswith(str(st2.enclave_dir)), r_pa["verdict"])
    st2.ingest_event({"clientId": "agency_rc", "enclaveId": "enclave_rc", "note": "new data after purge"})
    r_replay = st2.contract_purge(pa, op_reg, rc_lp, l_seed)
    check(S_RC, "Replayed CONTRACT_PURGE cannot delete newly added enclave data",
          not r_replay["ok"] and r_replay["verdict"] == "DENY_PURGE_NONCE_REPLAYED" and st2.events_log_path.exists(), r_replay["verdict"])

    def resign_purge(auth):
        body = {k: v for k, v in auth.items() if k not in ("purge_request_sha256", "operator_signature")}
        h = sha256_bytes(canonical_json(body).encode("utf-8"))
        return dict(body, purge_request_sha256=h, operator_signature=ed.b64_encode(ed.sign(op_seed, h.encode("utf-8"))))

    pa_nononce = resign_purge({k: v for k, v in st2.sign_contract_purge("op-rc", op_seed).items() if k != "nonce"})
    r_nononce = st2.contract_purge(pa_nononce, op_reg, rc_lp, l_seed)
    check(S_RC, "CONTRACT_PURGE approval without nonce rejected", not r_nononce["ok"] and r_nononce["verdict"] == "DENY_PURGE_NONCE_MISSING", r_nononce["verdict"])
    pa_exp = st2.sign_contract_purge("op-rc", op_seed, now_utc=_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(hours=2))
    r_exp = st2.contract_purge(pa_exp, op_reg, rc_lp, l_seed)
    check(S_RC, "Expired CONTRACT_PURGE approval rejected", not r_exp["ok"] and r_exp["verdict"] == "DENY_PURGE_APPROVAL_EXPIRED", r_exp["verdict"])
    pa_long = st2.sign_contract_purge("op-rc", op_seed, ttl_seconds=7 * 86400)
    r_longp = st2.contract_purge(pa_long, op_reg, rc_lp, l_seed)
    check(S_RC, "Long-lived (7-day) CONTRACT_PURGE approval rejected", not r_longp["ok"] and r_longp["verdict"] == "DENY_PURGE_TTL_TOO_LONG", r_longp["verdict"])
    pa_susp = st2.sign_contract_purge("op-rc", op_seed)
    r_psusp = st2.contract_purge(pa_susp, susp_reg, rc_lp, l_seed)
    check(S_RC, "CONTRACT_PURGE rejects operator with status != active",
          not r_psusp["ok"] and r_psusp["verdict"] == "DENY_UNKNOWN_OR_REVOKED_OPERATOR", r_psusp["verdict"])


def main() -> int:
    """Run all ProofSI v1.2.0 security tests directly and print pass/fail counts."""
    results: list[tuple[str, str, bool, str]] = []

    def check(section: str, name: str, ok, detail: str = "") -> None:
        results.append((section, name, bool(ok), str(detail)))

    import adversarial_security_tests as adv
    with tempfile.TemporaryDirectory(prefix="proofsi-security-tests-") as td:
        with adv.runtime_zero_egress_guard():
            run_all(Path(td), check)
    passed = sum(1 for r in results if r[2])
    for section, name, ok, detail in results:
        if not ok:
            print(f"[FAIL] {section}: {name}" + (f" -> {detail}" if detail else ""))
    print(f"PROOF SECURITY TESTS: {passed}/{len(results)} passed, {len(results) - passed} failed -> "
          + ("100% PASS" if passed == len(results) else "NOT READY"))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    import sys
    sys.exit(main())
