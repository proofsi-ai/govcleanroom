#!/usr/bin/env python3
"""1-Command Offline Tamper Test for ProofSI GovCleanRoom v1.2.0 Auditor Kit.

Proves deterministic offline tamper detection in <2 seconds with Python stdlib only:
  1. Verifies clean signed PoSA receipt + clean hash-chained ledger + signed checkpoint -> PASS
  2. Flips 1 byte in a temporary copy of the signed PoSA receipt -> CAUGHT (FAIL)
  3. Flips 1 byte in a temporary copy of the hash-chained ledger -> CAUGHT at exact index (FAIL)
  4. Simulates a full-chain unkeyed rewrite (recomputed Module 5 checkpoint without Ed25519 key) -> CAUGHT (SIGNED_HEAD_MISMATCH)
  5. Verifies the kit's own Ed25519-signed MBOM/SBOM and Zero-Subprocessor Attestation -> PASS
Cleans up all temporary files automatically. Exit code 0 ONLY if all 5 steps succeed.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent
SUITE_DIR = KIT_ROOT / "suite"
PROOF_DIR = SUITE_DIR / "output" / "proof"

sys.path.insert(0, str(SUITE_DIR))
import ed25519_pure as ed  # noqa: E402
import proof_ledger as pl  # noqa: E402
from suite_common import canonical_json, sha256_bytes, sha256_file  # noqa: E402
from tamper_evident_log import TamperEvidentLog, head_path_for  # noqa: E402


def verify_single_receipt(receipt: dict, pubkey_bytes: bytes) -> tuple[bool, str]:
    recomputed = pl.compute_receipt_sha256(receipt)
    if recomputed != receipt.get("receipt_sha256"):
        return False, "RECEIPT_HASH_MISMATCH"
    try:
        sig = ed.b64_decode(receipt.get("ledger_signature", ""))
    except Exception:
        return False, "LEDGER_SIGNATURE_INVALID"
    if not ed.verify(pubkey_bytes, recomputed.encode("utf-8"), sig):
        return False, "LEDGER_SIGNATURE_INVALID"
    return True, "RECEIPT_VALID"


def main() -> int:
    print("ProofSI GovCleanRoom v1.2.0 — 1-Command Offline Tamper Test")
    print("=" * 64)

    pub_path = PROOF_DIR / "sample-ledger-public.json"
    receipt_path = PROOF_DIR / "sample-posa-receipt.json"
    approvers_path = PROOF_DIR / "sample-approvers.json"
    ledger_path = PROOF_DIR / "proof-ledger.jsonl"

    pub_bytes = pl._load_key_bytes(pub_path)
    approvers = json.loads(approvers_path.read_text(encoding="utf-8"))
    orig_receipt = json.loads(receipt_path.read_text(encoding="utf-8"))

    all_ok = True

    # 1. Clean baseline verification
    r_ok, r_code = verify_single_receipt(orig_receipt, pub_bytes)
    l_res = pl.verify_ledger(ledger_path, pub_path, approver_registry=approvers)
    step1 = r_ok and l_res["ok"]
    print(f"[{'PASS' if step1 else 'FAIL'}] Step 1: Clean baseline receipt ({r_code}) + {l_res['receiptsChecked']}-entry signed ledger ({l_res['reasonCode']})")
    all_ok &= step1

    with tempfile.TemporaryDirectory(prefix="proofsi-tamper-test-") as td:
        tmp = Path(td)

        # 2. Flip 1 byte in a temporary copy of the signed PoSA receipt
        t_rec = dict(orig_receipt)
        aid = t_rec["action_id"]
        t_rec["action_id"] = aid[:-1] + ("9" if aid[-1] != "9" else "8")
        tr_ok, tr_code = verify_single_receipt(t_rec, pub_bytes)
        step2 = (not tr_ok) and tr_code == "RECEIPT_HASH_MISMATCH"
        print(f"[{'PASS' if step2 else 'FAIL'}] Step 2: 1-byte tamper in PoSA receipt CAUGHT immediately -> {tr_code}")
        all_ok &= step2

        # 3. Flip 1 byte in a temporary copy of the hash-chained ledger (entry index 1)
        tlp = tmp / "proof-ledger.jsonl"
        shutil.copy2(ledger_path, tlp)
        shutil.copy2(head_path_for(ledger_path), head_path_for(tlp))
        shutil.copy2(pl.signed_head_path_for(ledger_path), pl.signed_head_path_for(tlp))
        raw = bytearray(tlp.read_bytes())
        pos = raw.find(b"SAMPLE-ACT-002")
        raw[pos + 13] = ord("9")
        tlp.write_bytes(bytes(raw))
        tl_res = pl.verify_ledger(tlp, pub_path, approver_registry=approvers)
        step3 = (not tl_res["ok"]) and tl_res["brokenIndex"] == 1 and tl_res["reasonCode"] == "ENTRY_HASH_MISMATCH"
        print(f"[{'PASS' if step3 else 'FAIL'}] Step 3: 1-byte tamper in hash-chained ledger CAUGHT -> {tl_res['reasonCode']} @ brokenIndex={tl_res['brokenIndex']}")
        all_ok &= step3

        # 4. Full-chain rewrite with recomputed Module 5 checkpoint (no Ed25519 private key)
        rw_lp = tmp / "rewritten-ledger.jsonl"
        entries = [json.loads(ln) for ln in ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        entries[0]["details"]["receipt"]["action_id"] = "FORGED-ACTION-999"
        rw_log = TamperEvidentLog(rw_lp)
        for e in entries:
            rw_log.append(event=e["event"], details=e["details"], actor=e["actor"])
        shutil.copy2(pl.signed_head_path_for(ledger_path), pl.signed_head_path_for(rw_lp))
        rw_res = pl.verify_ledger(rw_lp, pub_path, approver_registry=approvers)
        step4 = (not rw_res["ok"]) and rw_res["reasonCode"] == "SIGNED_HEAD_MISMATCH"
        print(f"[{'PASS' if step4 else 'FAIL'}] Step 4: Full-chain unkeyed checkpoint rewrite CAUGHT -> {rw_res['reasonCode']}")
        all_ok &= step4

    # 5. Verify Kit Signed MBOM/SBOM and Zero-Subprocessor Attestation
    kit_pub = pl._load_key_bytes(KIT_ROOT / "kit-release-public.json")
    mbom_sbom = json.loads((KIT_ROOT / "signed-mbom-sbom.json").read_text(encoding="utf-8"))
    mbom_sig = json.loads((KIT_ROOT / "signed-mbom-sbom.sig.json").read_text(encoding="utf-8"))
    ms_sha = sha256_bytes(canonical_json(mbom_sbom).encode("utf-8"))
    ms_sig_ok = (ms_sha == mbom_sig["manifest_sha256"]) and ed.verify(
        kit_pub, ms_sha.encode("utf-8"), ed.b64_decode(mbom_sig["signature"])
    )
    files_ok = all(sha256_file(KIT_ROOT / f["path"]) == f["sha256"] for f in mbom_sbom["files"])

    zsa = json.loads((KIT_ROOT / "zero-subprocessor-attestation.json").read_text(encoding="utf-8"))
    zsa_body = {k: v for k, v in zsa.items() if k not in ("attestation_sha256", "ed25519_signature")}
    zsa_sha = sha256_bytes(canonical_json(zsa_body).encode("utf-8"))
    zsa_ok = (zsa_sha == zsa["attestation_sha256"]) and ed.verify(
        kit_pub, zsa_sha.encode("utf-8"), ed.b64_decode(zsa["ed25519_signature"])
    )

    step5 = ms_sig_ok and files_ok and zsa_ok
    print(f"[{'PASS' if step5 else 'FAIL'}] Step 5: Kit Ed25519-signed MBOM/SBOM ({len(mbom_sbom['files'])} files) & Zero-Subprocessor Attestation verified")
    all_ok &= step5

    print("=" * 64)
    print(f"TAMPER TEST RESULT: {'5/5 PASS — DETERMINISTIC TAMPER DETECTION VERIFIED' if all_ok else 'FAILED'}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
