#!/usr/bin/env python3
"""Module 8 - Fail-Closed Policy Gate & Deepfake-Resistant Approval (ProofSI v1.2.0).

$0 burn, Python stdlib only, 100% offline.
Default-deny policy engine for high-consequence actions. Requires an out-of-band
Ed25519 cryptographic signature bound to exact action payload hash, recommendation
hash, random 32-byte nonce, and short expiry window. Explicitly rejects voice,
phone_call, email, sms, chat, typed_name, and checkbox approval factors.
Every verdict (ALLOW or DENY) is sealed into the Proof Ledger before returning.
"""
from __future__ import annotations

import datetime as _dt
import json
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ed25519_pure as ed  # noqa: E402
import proof_ledger as pl  # noqa: E402
from suite_common import canonical_json, now_stamps, scrub_pii, sha256_bytes  # noqa: E402
from tamper_evident_log import TamperEvidentLog  # noqa: E402

VERSION = "1.2.0"
DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "proof_policy.json"
REJECTED_CHANNELS = frozenset({"voice", "phone_call", "email", "sms", "chat", "typed_name", "checkbox"})
ALLOWED_METHODS = frozenset({"ED25519_DEVICE_KEY"})


def _parse_utc(iso_str: str) -> _dt.datetime:
    s = iso_str.replace("Z", "+00:00")
    dt = _dt.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.astimezone(_dt.timezone.utc)


def load_policy(policy_path: Path = DEFAULT_POLICY_PATH) -> tuple[dict | None, str | None]:
    try:
        raw = Path(policy_path).read_bytes()
        obj = json.loads(raw.decode("utf-8"))
        if not isinstance(obj, dict) or "action_classes" not in obj:
            return None, None
        return obj, sha256_bytes(raw)
    except Exception:
        return None, None


def issue_challenge(
    action_id: str,
    action_class: str,
    action_payload_sha256: str,
    ai_recommendation_hash: str,
    policy_path: Path = DEFAULT_POLICY_PATH,
    display_summary: str = "",
    ttl_seconds: int | None = None,
    now_utc: _dt.datetime | None = None,
) -> dict:
    policy, policy_sha = load_policy(policy_path)
    if policy is None or policy_sha is None:
        raise RuntimeError("DENY_POLICY_UNREADABLE: cannot issue challenge without readable policy")
    ttl = ttl_seconds if ttl_seconds is not None else int(policy.get("challenge_ttl_seconds", 600))
    now = (now_utc or _dt.datetime.now(_dt.timezone.utc)).astimezone(_dt.timezone.utc)
    exp = now + _dt.timedelta(seconds=ttl)
    clean_summary, _ = scrub_pii(display_summary)
    challenge = {
        "challenge_version": "1.0",
        "action_id": str(action_id),
        "action_class": str(action_class),
        "action_payload_sha256": str(action_payload_sha256),
        "ai_recommendation_hash": str(ai_recommendation_hash),
        "policy_version_sha256": policy_sha,
        "nonce": secrets.token_hex(32),
        "issued_at_utc": now.isoformat(timespec="seconds"),
        "expires_at_utc": exp.isoformat(timespec="seconds"),
        "display_summary": clean_summary,
    }
    return challenge


def challenge_sha256(challenge: dict) -> str:
    return sha256_bytes(canonical_json(challenge).encode("utf-8"))


def sign_approval(challenge: dict, approver_seed: bytes, decision: str = "APPROVE") -> dict:
    if decision not in ("APPROVE", "REJECT"):
        raise ValueError("decision must be APPROVE or REJECT")
    pub = ed.public_key_from_seed(approver_seed)
    payload = canonical_json({"challenge": challenge, "decision": decision}).encode("utf-8")
    sig = ed.sign(approver_seed, payload)
    return {
        "approval_method": "ED25519_DEVICE_KEY",
        "approver_key_id": ed.key_id(pub),
        "challenge_sha256": challenge_sha256(challenge),
        "challenge": challenge,
        "decision": decision,
        "human_approval_signature": ed.b64_encode(sig),
    }


def _load_used_nonces(nonce_log_path: Path) -> set[str]:
    if not nonce_log_path.exists():
        return set()
    used: set[str] = set()
    for ln in nonce_log_path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        obj = json.loads(ln)
        n = (obj.get("details") or {}).get("nonce")
        if n:
            used.add(n)
    return used


def _record_used_nonce(nonce_log_path: Path, nonce: str, action_id: str, approver_key_id: str) -> None:
    TamperEvidentLog(nonce_log_path).append(
        event="NONCE_CONSUMED",
        details={"nonce": nonce, "action_id": action_id, "approver_key_id": approver_key_id},
        actor="ProofSI approval_gate",
    )


def _lookup_approver(registry: dict, kid: str) -> dict | None:
    approvers = (registry or {}).get("approvers")
    if isinstance(approvers, dict):
        return approvers.get(kid)
    if isinstance(approvers, list):
        for item in approvers:
            if item.get("key_id") == kid:
                return item
    return None


def _build_and_log(
    ledger_path: Path,
    ledger_seed: bytes,
    action_event: dict,
    policy_sha: str,
    verdict: str,
    human_approval: dict,
    detail: str,
    verified_execution_hash: str | None = None,
    execution_matches_approval: bool | None = None,
    executed_action_payload_sha256: str | None = None,
) -> dict:
    rec_in = {
        "action_id": str(action_event.get("action_id", "UNKNOWN")),
        "action_class": str(action_event.get("action_class", "UNKNOWN")),
        "ai_recommendation_hash": str(
            action_event.get("ai_recommendation_hash")
            or sha256_bytes(canonical_json(action_event.get("ai_recommendation", {})).encode("utf-8"))
        ),
        "ai_recommendation_summary": action_event.get("ai_recommendation_summary"),
        "model_provenance_decision_sha256": action_event.get("model_provenance_decision_sha256"),
        "citation_audit_sha256": action_event.get("citation_audit_sha256"),
        "approved_action_payload_sha256": action_event.get("action_payload_sha256"),
        "executed_action_payload_sha256": executed_action_payload_sha256,
        "policy_gate_verdict": verdict,
        "policy_version_sha256": policy_sha,
        "human_approval": human_approval,
        "verified_execution_hash": verified_execution_hash,
        "execution_matches_approval": execution_matches_approval,
    }
    receipt = pl.append_receipt(ledger_path, rec_in, ledger_seed, actor="ProofSI approval_gate")
    return {
        "verdict": verdict,
        "allowed": verdict.startswith("ALLOW_"),
        "detail": detail,
        "receipt": receipt,
    }


def evaluate_action(
    action_event: dict,
    policy_path: Path,
    approver_registry: dict,
    ledger_path: Path,
    ledger_seed: bytes,
    nonce_log_path: Path,
    approvals: list[dict] | dict | None = None,
    now_utc: _dt.datetime | None = None,
    verified_execution_hash: str | None = None,
    executed_action_payload_sha256: str | None = None,
) -> dict:
    """Evaluate a high-consequence action fail-closed and seal the verdict into the Proof Ledger."""
    empty_ha = {
        "status": "MISSING",
        "approver_key_id": None,
        "approval_method": None,
        "challenge_sha256": None,
        "human_approval_signature": None,
        "decision": None,
    }
    zero_sha = "0" * 64
    try:
        policy, policy_sha = load_policy(policy_path)
        if policy is None or policy_sha is None:
            return _build_and_log(
                ledger_path, ledger_seed, action_event, zero_sha,
                "DENY_POLICY_UNREADABLE", empty_ha,
                "Policy file is missing, unreadable, or malformed; failing closed.",
            )

        action_id = str(action_event.get("action_id", ""))
        action_class = str(action_event.get("action_class", ""))
        action_payload_sha = str(action_event.get("action_payload_sha256", ""))
        ai_rec_hash = str(action_event.get("ai_recommendation_hash", ""))

        class_rule = (policy.get("action_classes") or {}).get(action_class)
        if not isinstance(class_rule, dict):
            return _build_and_log(
                ledger_path, ledger_seed, action_event, policy_sha,
                "DENY_UNKNOWN_ACTION_CLASS", empty_ha,
                f"Action class {action_class!r} is not defined in policy; failing closed.",
            )

        # Normalize approvals list
        if approvals is None:
            app_list: list[dict] = []
        elif isinstance(approvals, dict):
            app_list = [approvals]
        else:
            app_list = list(approvals)

        # Routine deterministic settlement exception (still logged and receipted)
        if (not app_list
                and class_rule.get("allow_not_required_when_routine")
                and action_event.get("routine_deterministic") is True
                and float(action_event.get("amount_usd", 1e9)) <= float(class_rule.get("routine_deterministic_threshold_usd", 0))):
            ha_nr = dict(empty_ha, status="NOT_REQUIRED")
            exec_match = (
                executed_action_payload_sha256 == action_payload_sha
                if executed_action_payload_sha256 else True
            )
            return _build_and_log(
                ledger_path, ledger_seed, action_event, policy_sha,
                "ALLOW_LOGGED_NOT_REQUIRED", ha_nr,
                "Routine deterministic settlement within policy threshold; logged without human approval.",
                verified_execution_hash=verified_execution_hash,
                execution_matches_approval=exec_match,
                executed_action_payload_sha256=executed_action_payload_sha256,
            )

        if not app_list:
            return _build_and_log(
                ledger_path, ledger_seed, action_event, policy_sha,
                "DENY_NO_APPROVAL", empty_ha,
                f"Action class {action_class} requires cryptographic human approval; none supplied.",
            )

        now = (now_utc or _dt.datetime.now(_dt.timezone.utc)).astimezone(_dt.timezone.utc)
        used_nonces = _load_used_nonces(nonce_log_path)
        required_approvers = int(class_rule.get("required_approvers", 1))
        verified_items: list[dict] = []
        seen_approvers: set[str] = set()

        for item in app_list:
            if not isinstance(item, dict):
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_NON_CRYPTOGRAPHIC_APPROVAL", empty_ha,
                    "Approval object is malformed.",
                )
            method = str(item.get("approval_method") or item.get("channel") or "").strip()
            if method.lower() in REJECTED_CHANNELS or method not in ALLOWED_METHODS:
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_NON_CRYPTOGRAPHIC_APPROVAL",
                    dict(empty_ha, approval_method=method or "UNKNOWN"),
                    f"Approval channel/method {method!r} is non-cryptographic and explicitly rejected.",
                )

            kid = item.get("approver_key_id")
            rec_app = _lookup_approver(approver_registry, kid or "")
            if not rec_app:
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_UNKNOWN_APPROVER_KEY",
                    dict(empty_ha, approver_key_id=kid, approval_method=method),
                    f"Approver key {kid!r} is not in the registered approver registry.",
                )
            if rec_app.get("status") == "revoked" or rec_app.get("revoked") is True:
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_REVOKED_APPROVER_KEY",
                    dict(empty_ha, approver_key_id=kid, approval_method=method),
                    f"Approver key {kid!r} has been revoked.",
                )

            challenge = item.get("challenge")
            if not isinstance(challenge, dict):
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_BAD_SIGNATURE",
                    dict(empty_ha, approver_key_id=kid, approval_method=method),
                    "Approval is missing signed challenge object.",
                )

            # Expiry check
            try:
                exp_dt = _parse_utc(challenge["expires_at_utc"])
            except Exception:
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_CHALLENGE_EXPIRED",
                    dict(empty_ha, approver_key_id=kid, approval_method=method),
                    "Challenge expiry timestamp is missing or invalid.",
                )
            if now > exp_dt:
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_CHALLENGE_EXPIRED",
                    dict(empty_ha, approver_key_id=kid, approval_method=method, challenge_sha256=challenge_sha256(challenge)),
                    f"Challenge expired at {challenge['expires_at_utc']}.",
                )

            # Action binding check
            if (challenge.get("action_id") != action_id
                    or challenge.get("action_class") != action_class
                    or challenge.get("action_payload_sha256") != action_payload_sha):
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_ACTION_MISMATCH",
                    dict(empty_ha, approver_key_id=kid, approval_method=method, challenge_sha256=challenge_sha256(challenge)),
                    "Signed challenge does not match this action_id, action_class, or action_payload_sha256.",
                )

            # Recommendation binding check
            if challenge.get("ai_recommendation_hash") != ai_rec_hash:
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_RECOMMENDATION_MISMATCH",
                    dict(empty_ha, approver_key_id=kid, approval_method=method, challenge_sha256=challenge_sha256(challenge)),
                    "Signed challenge does not match ai_recommendation_hash.",
                )

            # Nonce replay check
            nonce = challenge.get("nonce")
            if not nonce or nonce in used_nonces:
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_NONCE_REPLAYED",
                    dict(empty_ha, approver_key_id=kid, approval_method=method, challenge_sha256=challenge_sha256(challenge)),
                    "Challenge nonce has already been consumed (replay blocked).",
                )

            # Cryptographic Ed25519 signature check
            decision = item.get("decision")
            sig_b64 = item.get("human_approval_signature") or ""
            pub_raw = rec_app.get("public_key_b64") or rec_app.get("public_key_hex")
            pub = ed.b64_decode(pub_raw) if rec_app.get("public_key_b64") else bytes.fromhex(pub_raw)
            payload = canonical_json({"challenge": challenge, "decision": decision}).encode("utf-8")
            try:
                sig_bytes = ed.b64_decode(sig_b64)
            except Exception:
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_BAD_SIGNATURE",
                    dict(empty_ha, approver_key_id=kid, approval_method=method, challenge_sha256=challenge_sha256(challenge)),
                    "Approval signature is not valid base64.",
                )
            if not ed.verify(pub, payload, sig_bytes):
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_BAD_SIGNATURE",
                    dict(empty_ha, approver_key_id=kid, approval_method=method, challenge_sha256=challenge_sha256(challenge)),
                    "Ed25519 approval signature failed cryptographic verification.",
                )

            # Explicit human rejection
            if decision == "REJECT":
                _record_used_nonce(nonce_log_path, nonce, action_id, kid)
                ha_rej = {
                    "status": "REJECTED",
                    "approver_key_id": kid,
                    "approval_method": method,
                    "challenge_sha256": challenge_sha256(challenge),
                    "human_approval_signature": sig_b64,
                    "decision": "REJECT",
                    "challenge": challenge,
                }
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_APPROVAL_REJECTED", ha_rej,
                    f"Approver {kid} cryptographically rejected the action.",
                )

            if kid in seen_approvers:
                return _build_and_log(
                    ledger_path, ledger_seed, action_event, policy_sha,
                    "DENY_SAME_APPROVER_TWICE",
                    dict(empty_ha, approver_key_id=kid, approval_method=method, challenge_sha256=challenge_sha256(challenge)),
                    f"Two-person rule violation: approver {kid} cannot approve the same action twice.",
                )
            seen_approvers.add(kid)
            used_nonces.add(nonce)
            verified_items.append({
                "status": "APPROVED",
                "approver_key_id": kid,
                "approval_method": method,
                "challenge_sha256": challenge_sha256(challenge),
                "human_approval_signature": sig_b64,
                "decision": "APPROVE",
                "challenge": challenge,
            })

        if len(verified_items) < required_approvers:
            return _build_and_log(
                ledger_path, ledger_seed, action_event, policy_sha,
                "DENY_SECOND_APPROVER_REQUIRED",
                verified_items[0] if verified_items else empty_ha,
                f"Action class {action_class} requires {required_approvers} distinct approvers; got {len(verified_items)}.",
            )

        # Record all consumed nonces
        for vi in verified_items:
            _record_used_nonce(nonce_log_path, vi["challenge"]["nonce"], action_id, vi["approver_key_id"])

        primary = dict(verified_items[0])
        if len(verified_items) > 1:
            primary["approvals"] = verified_items

        exec_match = (
            executed_action_payload_sha256 == action_payload_sha
            if executed_action_payload_sha256 else True
        )
        return _build_and_log(
            ledger_path, ledger_seed, action_event, policy_sha,
            "ALLOW_WITH_APPROVAL", primary,
            f"Cryptographic approval verified ({len(verified_items)}/{required_approvers} distinct approver(s)).",
            verified_execution_hash=verified_execution_hash,
            execution_matches_approval=exec_match,
            executed_action_payload_sha256=executed_action_payload_sha256,
        )
    except Exception as exc:  # noqa: BLE001
        try:
            return _build_and_log(
                ledger_path, ledger_seed, action_event or {}, zero_sha,
                "DENY_INTERNAL_ERROR", empty_ha,
                f"Internal error in policy gate (failing closed): {type(exc).__name__}",
            )
        except Exception:
            return {
                "verdict": "DENY_INTERNAL_ERROR",
                "allowed": False,
                "detail": f"Internal error in policy gate (failing closed): {type(exc).__name__}",
                "receipt": None,
            }


if __name__ == "__main__":
    print("ProofSI Module 8 (approval_gate.py) ready; run run_reviewer_test_kit.py", file=sys.stderr)
