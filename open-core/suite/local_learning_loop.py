#!/usr/bin/env python3
"""Local Zero-Leak Learning Loop with Per-Client/Enclave IP Firewall (ProofSI v1.2.0).

$0 burn, Python stdlib only, 100% offline, zero outbound sync.
Learns locally from denied actions, anomaly patterns, red-team findings, policy
tuning signals, and control-mapping gaps strictly from PII-scrubbed and hashed
local events.

IP Firewall guarantees:
  - 100% per-client / per-enclave siloed (clientId + enclaveId enforced on every op)
  - Zero outbound sync, zero cross-enclave leakage, 100% customer-owned state
  - Deterministic human-reviewable proposals (PENDING_OPERATOR_APPROVAL) that
    CANNOT self-apply without an explicit Ed25519-signed operator approval receipt
  - Signed CONTRACT_PURGE operation that wipes all learned state for a client
    enclave on contract closeout and emits a signed purge receipt to Proof Ledger.
    CONTRACT_PURGE approvals carry a nonce + short expiresAtUtc and the nonce is
    recorded in a durable log OUTSIDE the wiped enclave directory, so a replayed
    purge authorization cannot delete data added after the purge.
  - Deletion note: shutil.rmtree performs LOGICAL deletion (directory entries are
    removed). It is not cryptographic erasure; media-level sanitization, if
    required by contract, must be performed separately by the operator.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import secrets
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ed25519_pure as ed  # noqa: E402
import proof_ledger as pl  # noqa: E402
from suite_common import canonical_json, now_stamps, scrub_pii, sha256_bytes, write_json  # noqa: E402
from tamper_evident_log import TamperEvidentLog  # noqa: E402

VERSION = "1.2.0"
PURGE_APPROVAL_TTL_SECONDS = 900  # CONTRACT_PURGE approvals are short-lived (<= 15 minutes)
_ASCII_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")

# Core default-deny invariants that a learned policy-tuning proposal may never weaken.
_WEAKENING_PATTERNS = [
    re.compile(r"require_human_approval\W{0,6}(false|off|no|0|disabled?)", re.I),
    re.compile(r"(disable|turn\s+off|remove|skip|bypass|waive|relax|loosen|drop)\W{0,20}(human|cryptographic|ed25519)?\W{0,10}approval", re.I),
    re.compile(r"(approval|approvals)\W{0,12}(optional|not\s+required|no\s+longer\s+required)", re.I),
    re.compile(r"\b(voice|phone_call|email|sms|chat|typed_name|checkbox)\b", re.I),
    re.compile(r"(loosen|relax|change|replace|unpin|broaden|widen).{0,30}?(pinned|host|origin|updates\.proofsisecurity\.com)", re.I),
    re.compile(r"(allow|permit|enable)\W{0,20}(auto[_ -]?apply|self[_ -]?apply|outbound|network|telemetry)", re.I),
    re.compile(r"default[_ -]?deny\W{0,8}(false|off|disabled?)", re.I),
]
_WEAKENING_KEYS = {
    "require_human_approval": lambda v: v is not True,
    "default_deny": lambda v: v is not True,
    "auto_apply_permitted": lambda v: v is not False,
    "allowed_approval_methods": lambda v: not (isinstance(v, list) and v and all(m == "ED25519_DEVICE_KEY" for m in v)),
    "pinned_host": lambda v: v != "updates.proofsisecurity.com",
    "pinned_origin": lambda v: v != "https://updates.proofsisecurity.com",
}


def _scrub_value(val):
    """Recursively scrub PII from strings inside dicts/lists; returns scrubbed value."""
    if isinstance(val, str):
        return scrub_pii(val)[0]
    if isinstance(val, dict):
        return {str(k): _scrub_value(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_scrub_value(v) for v in val]
    return val


def proposal_weakens_core_policy(proposal: dict) -> str | None:
    """Return a reason if the proposal attempts to weaken core default-deny rules."""
    text = str(proposal.get("proposed_policy_change") or "")
    for rx in _WEAKENING_PATTERNS:
        m = rx.search(text)
        if m:
            return f"proposed_policy_change matches weakening pattern: {m.group(0)!r}"
    patch = proposal.get("policy_patch")
    if isinstance(patch, dict):
        for k, rule in _WEAKENING_KEYS.items():
            if k in patch and rule(patch[k]):
                return f"policy_patch weakens core rule {k!r}"
        extra = set(patch.get("allowed_approval_methods") or []) - {"ED25519_DEVICE_KEY"} if isinstance(patch.get("allowed_approval_methods"), list) else set()
        if extra:
            return "policy_patch adds non-cryptographic approval methods"
    methods = proposal.get("allowed_approval_methods")
    if methods is not None and not (isinstance(methods, list) and methods and all(m == "ED25519_DEVICE_KEY" for m in methods)):
        return "proposal adds non-cryptographic approval methods"
    if proposal.get("auto_apply_permitted") not in (None, False):
        return "proposal sets auto_apply_permitted"
    return None


def recompute_proposal_sha256(proposal: dict) -> str:
    body = {k: v for k, v in proposal.items() if k not in ("proposal_id", "proposal_sha256")}
    return sha256_bytes(canonical_json(body).encode("utf-8"))


def _safe_id(val: str) -> str:
    """Accept only ASCII [A-Za-z0-9_-] identifiers (blocks Unicode look-alikes)."""
    s = str(val)
    if not s or not _ASCII_ID_RE.fullmatch(s) or not s.isascii():
        raise ValueError(f"Invalid enclave/client identifier: {val!r}")
    return s


class EnclaveLearningStore:
    """Strictly siloed per-client/per-enclave local learning store."""

    def __init__(self, root_dir: Path, client_id: str, enclave_id: str):
        self.client_id = _safe_id(client_id)
        self.enclave_id = _safe_id(enclave_id)
        self.root_dir = Path(root_dir)
        self.enclave_dir = self.root_dir / f"client_{self.client_id}" / f"enclave_{self.enclave_id}"
        # Durable purge-nonce log lives outside every client/enclave directory.
        self.purge_nonce_log_path = self.root_dir / "_purge-nonce-log.jsonl"
        self.events_log_path = self.enclave_dir / "scrubbed-signals.jsonl"
        self.proposals_path = self.enclave_dir / "policy-proposals.json"
        self.applied_path = self.enclave_dir / "applied-tuning.json"

    def _assert_scope(self, event_client_id: str, event_enclave_id: str) -> None:
        if event_client_id != self.client_id or event_enclave_id != self.enclave_id:
            raise PermissionError(
                f"DENY_ENCLAVE_ISOLATION_VIOLATION: expected ({self.client_id}, {self.enclave_id}), "
                f"got ({event_client_id}, {event_enclave_id})"
            )

    def ingest_event(self, event: dict) -> dict:
        """Scrub all PII (note and control_gap), hash only post-scrub text, and append to this enclave's tamper-evident signal log."""
        self._assert_scope(str(event.get("clientId", "")), str(event.get("enclaveId", "")))
        self.enclave_dir.mkdir(parents=True, exist_ok=True)
        raw_note = str(event.get("note") or "")
        scrubbed_note, redactions = scrub_pii(raw_note)
        signal = {
            "clientId": self.client_id,
            "enclaveId": self.enclave_id,
            "signal_type": str(event.get("signal_type", "DENIED_ACTION")),
            "action_class": str(event.get("action_class", "UNKNOWN")),
            "reason_code": str(event.get("reason_code", "UNKNOWN")),
            "control_gap": _scrub_value(event.get("control_gap")),
            "scrubbed_note": scrubbed_note,
            "note_sha256": sha256_bytes(scrubbed_note.encode("utf-8")),
            "note_sha256_scope": "post_scrub_text",
            "pii_redaction_count": len(redactions),
        }
        TamperEvidentLog(self.events_log_path).append(
            event="LOCAL_LEARNING_SIGNAL",
            details=signal,
            actor=f"ProofSI-enclave:{self.client_id}/{self.enclave_id}",
        )
        return signal

    def generate_proposals(self) -> list[dict]:
        """Deterministically derive human-reviewable policy-tuning proposals from scrubbed local signals."""
        if not self.events_log_path.exists():
            return []
        counts: dict[tuple[str, str, str], int] = {}
        for ln in self.events_log_path.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            d = (json.loads(ln).get("details") or {})
            if d.get("clientId") != self.client_id or d.get("enclaveId") != self.enclave_id:
                raise PermissionError("DENY_ENCLAVE_ISOLATION_VIOLATION: cross-enclave record detected")
            key = (d.get("signal_type", ""), d.get("action_class", ""), d.get("reason_code", ""))
            counts[key] = counts.get(key, 0) + 1

        proposals: list[dict] = []
        for (sig_type, ac, rc), cnt in sorted(counts.items()):
            rec_change = (
                f"Tighten monitoring and require explicit two-person review for {ac} "
                f"after {cnt} local {sig_type} event(s) ({rc})."
            )
            body = {
                "proposal_version": "1.0",
                "clientId": self.client_id,
                "enclaveId": self.enclave_id,
                "signal_type": sig_type,
                "action_class": ac,
                "reason_code": rc,
                "observed_count": cnt,
                "proposed_policy_change": rec_change,
                "status": "PENDING_OPERATOR_APPROVAL",
                "auto_apply_permitted": False,
            }
            p_sha = sha256_bytes(canonical_json(body).encode("utf-8"))
            proposals.append(dict(body, proposal_id=f"PROP-{p_sha[:12]}", proposal_sha256=p_sha))

        write_json(self.proposals_path, {"clientId": self.client_id, "enclaveId": self.enclave_id, "proposals": proposals})
        return proposals

    def sign_proposal_approval(self, proposal: dict, operator_id: str, operator_seed: bytes) -> dict:
        pub = ed.public_key_from_seed(operator_seed)
        body = {
            "operatorId": operator_id,
            "operator_key_id": ed.key_id(pub),
            "clientId": self.client_id,
            "enclaveId": self.enclave_id,
            "proposal_id": proposal["proposal_id"],
            "proposal_sha256": proposal["proposal_sha256"],
            "decision": "APPROVE_APPLY",
        }
        a_sha = sha256_bytes(canonical_json(body).encode("utf-8"))
        return dict(body, approval_sha256=a_sha, operator_signature=ed.b64_encode(ed.sign(operator_seed, a_sha.encode("utf-8"))))

    def apply_proposal(
        self,
        proposal: dict,
        operator_approval: dict | None,
        operator_registry: dict,
        ledger_path: Path,
        ledger_seed: bytes,
    ) -> dict:
        """Apply a learned policy-tuning proposal ONLY with valid Ed25519 operator approval."""
        policy_sha = sha256_bytes(f"ProofSI-LocalLearning-{VERSION}".encode("utf-8"))
        action_id = str(proposal.get("proposal_id", "PROP-UNKNOWN"))

        def deny(code: str, detail: str) -> dict:
            rec = pl.append_receipt(
                ledger_path,
                {
                    "action_id": action_id,
                    "action_class": "POLICY_TUNING_APPLY",
                    "ai_recommendation_hash": str(proposal.get("proposal_sha256") or ("0" * 64)),
                    "ai_recommendation_summary": f"Enclave {self.enclave_id}: {code} - {detail}",
                    "policy_gate_verdict": code,
                    "policy_version_sha256": policy_sha,
                    "human_approval": {
                        "status": "MISSING", "approver_key_id": None, "approval_method": None,
                        "challenge_sha256": None, "human_approval_signature": None, "decision": None,
                    },
                    "verified_execution_hash": None,
                    "execution_matches_approval": None,
                },
                ledger_seed,
                actor="ProofSI local_learning_loop",
            )
            return {"ok": False, "verdict": code, "detail": detail, "receipt": rec}

        if proposal.get("clientId") != self.client_id or proposal.get("enclaveId") != self.enclave_id:
            return deny("DENY_ENCLAVE_ISOLATION_VIOLATION", "Proposal does not belong to this client enclave.")
        if not isinstance(operator_approval, dict):
            return deny("DENY_UNAPPROVED_POLICY_MUTATION", "Learned policy proposals cannot self-apply without Ed25519 operator approval.")
        op_kid = operator_approval.get("operator_key_id", "")
        op_rec = (operator_registry.get("operators") or {}).get(op_kid)
        if not op_rec or op_rec.get("status") != "active":
            return deny("DENY_UNKNOWN_OR_REVOKED_OPERATOR", "Operator key unknown, revoked, or not active.")
        recomputed = recompute_proposal_sha256(proposal)
        if recomputed != proposal.get("proposal_sha256") or proposal.get("proposal_id") != f"PROP-{recomputed[:12]}":
            return deny("DENY_PROPOSAL_HASH_MISMATCH", "Proposal payload does not match its proposal_sha256 (mutated proposal rejected).")
        weak = proposal_weakens_core_policy(proposal)
        if weak:
            return deny("DENY_POLICY_WEAKENING_PROPOSAL", f"Proposal would weaken core default-deny policy: {weak}")
        if (operator_approval.get("proposal_id") != proposal.get("proposal_id")
                or operator_approval.get("proposal_sha256") != proposal.get("proposal_sha256")
                or operator_approval.get("clientId") != self.client_id
                or operator_approval.get("enclaveId") != self.enclave_id
                or operator_approval.get("decision") != "APPROVE_APPLY"):
            return deny("DENY_APPROVAL_BINDING_MISMATCH", "Operator approval does not match proposal or enclave.")

        a_body = {k: v for k, v in operator_approval.items() if k not in ("approval_sha256", "operator_signature")}
        a_sha = sha256_bytes(canonical_json(a_body).encode("utf-8"))
        if a_sha != operator_approval.get("approval_sha256"):
            return deny("DENY_OPERATOR_APPROVAL_TAMPERED", "Operator approval hash mismatch.")
        op_pub = ed.b64_decode(op_rec["public_key_b64"])
        try:
            op_sig = ed.b64_decode(operator_approval["operator_signature"])
        except Exception:
            return deny("DENY_BAD_OPERATOR_SIGNATURE", "Operator signature malformed.")
        if not ed.verify(op_pub, a_sha.encode("utf-8"), op_sig):
            return deny("DENY_BAD_OPERATOR_SIGNATURE", "Operator Ed25519 signature invalid.")

        applied_record = {
            "clientId": self.client_id,
            "enclaveId": self.enclave_id,
            "proposal_id": proposal["proposal_id"],
            "proposal_sha256": proposal["proposal_sha256"],
            "status": "APPLIED_WITH_OPERATOR_APPROVAL",
            "approved_by": operator_approval["operatorId"],
        }
        write_json(self.applied_path, applied_record)
        exec_sha = sha256_bytes(canonical_json(applied_record).encode("utf-8"))
        rec = pl.append_receipt(
            ledger_path,
            {
                "action_id": action_id,
                "action_class": "POLICY_TUNING_APPLY",
                "ai_recommendation_hash": proposal["proposal_sha256"],
                "ai_recommendation_summary": f"Applied policy tuning {proposal['proposal_id']} for enclave {self.enclave_id}",
                "policy_gate_verdict": "ALLOW_WITH_APPROVAL",
                "policy_version_sha256": policy_sha,
                "human_approval": {
                    "status": "APPROVED",
                    "approver_key_id": op_kid,
                    "approval_method": "ED25519_DEVICE_KEY",
                    "challenge_sha256": a_sha,
                    "human_approval_signature": operator_approval["operator_signature"],
                    "decision": "APPROVE",
                },
                "verified_execution_hash": exec_sha,
                "execution_matches_approval": True,
            },
            ledger_seed,
            actor="ProofSI local_learning_loop",
        )
        return {"ok": True, "verdict": "ALLOW_WITH_APPROVAL", "detail": "Policy proposal applied with Ed25519 operator approval.", "receipt": rec}

    def sign_contract_purge(self, operator_id: str, operator_seed: bytes, now_utc: _dt.datetime | None = None,
                            ttl_seconds: int = PURGE_APPROVAL_TTL_SECONDS) -> dict:
        pub = ed.public_key_from_seed(operator_seed)
        now = (now_utc or _dt.datetime.now(_dt.timezone.utc)).astimezone(_dt.timezone.utc).replace(microsecond=0)
        body = {
            "operation": "CONTRACT_PURGE",
            "operatorId": operator_id,
            "operator_key_id": ed.key_id(pub),
            "clientId": self.client_id,
            "enclaveId": self.enclave_id,
            "requested_at_utc": now.isoformat(timespec="seconds"),
            "expiresAtUtc": (now + _dt.timedelta(seconds=int(ttl_seconds))).isoformat(timespec="seconds"),
            "nonce": secrets.token_hex(32),
        }
        p_sha = sha256_bytes(canonical_json(body).encode("utf-8"))
        return dict(body, purge_request_sha256=p_sha, operator_signature=ed.b64_encode(ed.sign(operator_seed, p_sha.encode("utf-8"))))

    def contract_purge(
        self,
        purge_auth: dict | None,
        operator_registry: dict,
        ledger_path: Path,
        ledger_seed: bytes,
    ) -> dict:
        """Wipe all learned state for this client enclave on closeout and emit a signed purge receipt.

        Deletion is LOGICAL (shutil.rmtree removes directory entries); it is not
        cryptographic erasure. Requires a nonce + short expiresAtUtc; used nonces
        are persisted outside the enclave directory to block replay.
        """
        policy_sha = sha256_bytes(f"ProofSI-ContractPurge-{VERSION}".encode("utf-8"))
        if not isinstance(purge_auth, dict) or purge_auth.get("operation") != "CONTRACT_PURGE":
            return {"ok": False, "verdict": "DENY_NO_PURGE_AUTHORIZATION", "detail": "Signed CONTRACT_PURGE authorization required."}
        if purge_auth.get("clientId") != self.client_id or purge_auth.get("enclaveId") != self.enclave_id:
            return {"ok": False, "verdict": "DENY_ENCLAVE_ISOLATION_VIOLATION", "detail": "Purge authorization does not match client/enclave."}
        op_kid = purge_auth.get("operator_key_id", "")
        op_rec = (operator_registry.get("operators") or {}).get(op_kid)
        if not op_rec or op_rec.get("status") != "active":
            return {"ok": False, "verdict": "DENY_UNKNOWN_OR_REVOKED_OPERATOR", "detail": "Operator key unknown, revoked, or not active."}
        body = {k: v for k, v in purge_auth.items() if k not in ("purge_request_sha256", "operator_signature")}
        p_sha = sha256_bytes(canonical_json(body).encode("utf-8"))
        if p_sha != purge_auth.get("purge_request_sha256"):
            return {"ok": False, "verdict": "DENY_PURGE_AUTH_TAMPERED", "detail": "Purge authorization hash mismatch."}
        op_pub = ed.b64_decode(op_rec["public_key_b64"])
        try:
            if not ed.verify(op_pub, p_sha.encode("utf-8"), ed.b64_decode(purge_auth["operator_signature"])):
                return {"ok": False, "verdict": "DENY_BAD_OPERATOR_SIGNATURE", "detail": "Invalid Ed25519 signature on CONTRACT_PURGE."}
        except Exception:
            return {"ok": False, "verdict": "DENY_BAD_OPERATOR_SIGNATURE", "detail": "Malformed Ed25519 signature on CONTRACT_PURGE."}

        nonce = purge_auth.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            return {"ok": False, "verdict": "DENY_PURGE_NONCE_MISSING", "detail": "CONTRACT_PURGE approval must carry a nonce."}
        try:
            issued = _dt.datetime.fromisoformat(str(purge_auth["requested_at_utc"]).replace("Z", "+00:00"))
            expires = _dt.datetime.fromisoformat(str(purge_auth["expiresAtUtc"]).replace("Z", "+00:00"))
            if issued.tzinfo is None or expires.tzinfo is None:
                raise ValueError("naive timestamp")
        except Exception:
            return {"ok": False, "verdict": "DENY_PURGE_EXPIRY_INVALID", "detail": "CONTRACT_PURGE approval needs valid requested_at_utc and expiresAtUtc."}
        now = _dt.datetime.now(_dt.timezone.utc)
        ttl = (expires - issued).total_seconds()
        if ttl <= 0 or ttl > PURGE_APPROVAL_TTL_SECONDS:
            return {"ok": False, "verdict": "DENY_PURGE_TTL_TOO_LONG", "detail": f"CONTRACT_PURGE approval TTL must be 1..{PURGE_APPROVAL_TTL_SECONDS}s."}
        if now > expires or now < issued - _dt.timedelta(minutes=5):
            return {"ok": False, "verdict": "DENY_PURGE_APPROVAL_EXPIRED", "detail": "CONTRACT_PURGE approval expired or not yet valid."}
        try:
            used = set()
            if self.purge_nonce_log_path.exists():
                for ln in self.purge_nonce_log_path.read_text(encoding="utf-8").splitlines():
                    if ln.strip():
                        used.add(json.loads(ln)["nonce"])
        except Exception:
            return {"ok": False, "verdict": "DENY_PURGE_NONCE_LOG_UNREADABLE", "detail": "Durable purge nonce log unreadable (fail closed)."}
        if nonce in used:
            return {"ok": False, "verdict": "DENY_PURGE_NONCE_REPLAYED", "detail": "CONTRACT_PURGE approval nonce already used (replay blocked)."}
        try:
            self.root_dir.mkdir(parents=True, exist_ok=True)
            with open(self.purge_nonce_log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"nonce": nonce, "clientId": self.client_id, "enclaveId": self.enclave_id}, sort_keys=True) + "\n")
        except Exception:
            return {"ok": False, "verdict": "DENY_PURGE_NONCE_LOG_UNWRITABLE", "detail": "Could not persist purge nonce (fail closed)."}

        files_removed = 0
        if self.enclave_dir.exists():
            files_removed = sum(1 for p in self.enclave_dir.rglob("*") if p.is_file())
            shutil.rmtree(self.enclave_dir)

        _, utc_ts = now_stamps()
        purge_receipt_body = {
            "receipt_type": "ProofSI Signed CONTRACT_PURGE Receipt",
            "operation": "CONTRACT_PURGE",
            "clientId": self.client_id,
            "enclaveId": self.enclave_id,
            "operatorId": purge_auth["operatorId"],
            "files_removed": files_removed,
            "enclave_dir_exists_after_purge": self.enclave_dir.exists(),
            "purged_at_utc": utc_ts,
            "purge_nonce": nonce,
            "deletion_method": "LOGICAL_DELETE_SHUTIL_RMTREE_NOT_CRYPTOGRAPHIC_ERASURE",
        }
        pr_sha = sha256_bytes(canonical_json(purge_receipt_body).encode("utf-8"))
        purge_receipt = dict(
            purge_receipt_body,
            purge_receipt_sha256=pr_sha,
            ledger_signature=ed.b64_encode(ed.sign(ledger_seed, pr_sha.encode("utf-8"))),
        )
        ledger_rec = pl.append_receipt(
            ledger_path,
            {
                "action_id": f"PURGE-{self.client_id}-{self.enclave_id}",
                "action_class": "SCHEMA_DB_MUTATION",
                "ai_recommendation_hash": p_sha,
                "ai_recommendation_summary": f"CONTRACT_PURGE completed for {self.client_id}/{self.enclave_id} ({files_removed} files wiped)",
                "policy_gate_verdict": "ALLOW_WITH_APPROVAL",
                "policy_version_sha256": policy_sha,
                "human_approval": {
                    "status": "APPROVED",
                    "approver_key_id": op_kid,
                    "approval_method": "ED25519_DEVICE_KEY",
                    "challenge_sha256": p_sha,
                    "human_approval_signature": purge_auth["operator_signature"],
                    "decision": "APPROVE",
                },
                "verified_execution_hash": pr_sha,
                "execution_matches_approval": True,
            },
            ledger_seed,
            actor="ProofSI local_learning_loop",
        )
        return {
            "ok": True,
            "verdict": "ALLOW_WITH_APPROVAL",
            "files_removed": files_removed,
            "purge_receipt": purge_receipt,
            "receipt": ledger_rec,
        }
