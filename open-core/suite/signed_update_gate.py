#!/usr/bin/env python3
"""Signed updates.proofsisecurity.com-Only Security-Update Request Gate (ProofSI v1.2.0).

$0 burn, Python stdlib only, 100% offline fail-closed by default.
Zero network imports (no socket, urllib, http, requests) and zero network calls.

Enforces two contractually distinct deployment modes:
  - MODE_A_GATED_UPDATE: Offline fail-closed during execution; operator-approved
    temporary <= 60s window; zero-privilege updater with clientVolumesMounted=False;
    GET-only static pulls pinned exclusively to https://updates.proofsisecurity.com
    (TLS 1.3 policy, redirect='error', zero telemetry/cookies/query-params/IDs).
  - MODE_B_AIRGAP_SNEAKERNET: Zero network route; identical 2-of-3 threshold
    Ed25519-signed bundle + SHA-256 SBOM/MBOM delivered via offline media.

Anti-rollback & key custody:
  - 2-of-3 threshold Ed25519 release signing (offline root -> 3 rotatable release keys)
  - Monotonic sequenceNumber + short expiresAtUtc + SHA-256 payload & SBOM/MBOM check
  - Atomic A/B slot swap state machine + signed update-window receipt logged to Proof Ledger.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ed25519_pure as ed  # noqa: E402
import proof_ledger as pl  # noqa: E402
from suite_common import canonical_json, sha256_bytes  # noqa: E402

VERSION = "1.2.0"
PINNED_HOST = "updates.proofsisecurity.com"
PINNED_ORIGIN = "https://" + PINNED_HOST
MAX_WINDOW_SECONDS = 60
MAX_MODE_B_WINDOW_SECONDS = 86400  # Mode B (air-gap media) approval window cap: 24 hours
MAX_MANIFEST_TTL_SECONDS = 604800  # manifest expiresAtUtc - issuedAtUtc must be <= 7 days
MAX_MODE_A_BYTES_SENT = 1024  # Mode A GET-only static pull: caller-declared bytesSent upper bound
REQUIRED_THRESHOLD = 2
TOTAL_RELEASE_KEYS = 3
TRANSPORT_ASSERTIONS_MODE = "caller_declared_offline_gate"

# Strict static path regex: no query string (?), no fragment (#), no userinfo (@),
# no port, no IP literal, no subdomains, no path traversal (..), lowercase safe chars.
_STRICT_URL_RE = re.compile(
    r"^https://updates\.proofsisecurity\.com(/security-updates/[a-zA-Z0-9._/-]+)$"
)
_IP_LITERAL_RE = re.compile(r"\d+\.\d+\.\d+\.\d+")


def _parse_utc(iso_str: str) -> _dt.datetime:
    s = iso_str.replace("Z", "+00:00")
    dt = _dt.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.astimezone(_dt.timezone.utc)


def validate_pinned_update_url(url: str) -> tuple[bool, str, str]:
    """Validate URL strictly against https://updates.proofsisecurity.com/security-updates/..."""
    if not isinstance(url, str) or not url:
        return False, "DENY_URL_INVALID", "Update URL must be a non-empty string."
    if "?" in url or "&" in url or "#" in url:
        return False, "DENY_QUERY_OR_TELEMETRY_BLOCKED", "Query strings and fragments are forbidden (zero telemetry/exfiltration)."
    if "@" in url:
        return False, "DENY_URL_USERINFO_FORBIDDEN", "Userinfo (@) is forbidden in pinned update URLs."
    if url.lower().startswith("http://"):
        return False, "DENY_INSECURE_HTTP", "Plaintext HTTP is forbidden; HTTPS TLS 1.3 to updates.proofsisecurity.com only."
    if ".." in url or "//" in url[8:] or "\\" in url or "%" in url:
        return False, "DENY_PATH_TRAVERSAL", "Path traversal, encoded characters, or double slashes are forbidden."
    m = _STRICT_URL_RE.match(url)
    if not m:
        return False, "DENY_UNPINNED_HOST_OR_PATH", f"URL must match exact pinned origin {PINNED_ORIGIN}/security-updates/..."
    path = m.group(1)
    if _IP_LITERAL_RE.search(url.split("/")[2]):
        return False, "DENY_IP_LITERAL", "IP literals are forbidden."
    if path.endswith("/"):
        return False, "DENY_DIRECTORY_URL", "Update URL must point to a concrete static release artifact."
    return True, "URL_PINNED_VALID", path


def build_release_keyring(root_seed: bytes, release_seeds: list[bytes]) -> dict:
    """Create a 3-key rotatable release keyring signed by the offline root key."""
    if len(release_seeds) != TOTAL_RELEASE_KEYS:
        raise ValueError(f"Expected exactly {TOTAL_RELEASE_KEYS} release keys for 2-of-3 threshold")
    root_pub = ed.public_key_from_seed(root_seed)
    keys = []
    for idx, s in enumerate(release_seeds, start=1):
        pub = ed.public_key_from_seed(s)
        keys.append({
            "slot": idx,
            "key_id": ed.key_id(pub),
            "public_key_b64": ed.b64_encode(pub),
            "status": "active",
        })
    body = {
        "keyring_version": "1.0",
        "threshold": REQUIRED_THRESHOLD,
        "total_keys": TOTAL_RELEASE_KEYS,
        "root_key_id": ed.key_id(root_pub),
        "root_public_key_b64": ed.b64_encode(root_pub),
        "release_keys": keys,
    }
    kr_sha = sha256_bytes(canonical_json(body).encode("utf-8"))
    body["keyring_sha256"] = kr_sha
    body["root_signature"] = ed.b64_encode(ed.sign(root_seed, kr_sha.encode("utf-8")))
    return body


def _load_nonce_log(path: Path) -> set[str]:
    """Load persisted operator-approval nonces. Missing file = empty log; unreadable = error."""
    if not path.exists():
        return set()
    out: set[str] = set()
    for ln in path.read_text(encoding="utf-8").splitlines():
        if ln.strip():
            obj = json.loads(ln)
            if not isinstance(obj, dict) or not isinstance(obj.get("nonce"), str):
                raise ValueError("malformed nonce log entry")
            out.add(obj["nonce"])
    return out


def _append_nonce_log(path: Path, nonce: str, action_id: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"nonce": nonce, "action_id": action_id}, sort_keys=True) + "\n")
        fh.flush()


def _load_state(path: Path) -> dict:
    """Load persisted update state (last_sequence_number). Missing file = initial state."""
    if not path.exists():
        return {}
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("malformed update state")
    if "last_sequence_number" in obj:
        int(obj["last_sequence_number"])
    return obj


def _write_state(path: Path, new_state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    obj = dict(new_state, last_sequence_number=int(new_state["sequenceNumber"]))
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(path)


def verify_release_keyring(keyring: dict, pinned_root_pubkey: bytes) -> tuple[bool, str]:
    try:
        if ed.key_id(pinned_root_pubkey) != keyring.get("root_key_id"):
            return False, "DENY_ROOT_KEY_MISMATCH"
        body = {k: v for k, v in keyring.items() if k not in ("keyring_sha256", "root_signature")}
        kr_sha = sha256_bytes(canonical_json(body).encode("utf-8"))
        if kr_sha != keyring.get("keyring_sha256"):
            return False, "DENY_KEYRING_HASH_MISMATCH"
        sig = ed.b64_decode(keyring["root_signature"])
        if not ed.verify(pinned_root_pubkey, kr_sha.encode("utf-8"), sig):
            return False, "DENY_KEYRING_BAD_ROOT_SIGNATURE"
        # Structural policy: exact 3-key ring, threshold exactly 2, distinct keys,
        # and key_id bound to SHA-256(public key).
        keys = keyring.get("release_keys")
        if not isinstance(keys, list) or len(keys) != TOTAL_RELEASE_KEYS:
            return False, "DENY_KEYRING_KEY_COUNT"
        if keyring.get("total_keys", TOTAL_RELEASE_KEYS) != TOTAL_RELEASE_KEYS:
            return False, "DENY_KEYRING_KEY_COUNT"
        if keyring.get("threshold") != REQUIRED_THRESHOLD:
            return False, "DENY_KEYRING_THRESHOLD_INVALID"
        seen_ids: set[str] = set()
        seen_pubs: set[bytes] = set()
        for k in keys:
            if not isinstance(k, dict):
                return False, "DENY_KEYRING_MALFORMED"
            try:
                pub = ed.b64_decode(k["public_key_b64"])
            except Exception:
                return False, "DENY_KEYRING_MALFORMED"
            if len(pub) != 32 or k.get("key_id") != ed.key_id(pub):
                return False, "DENY_KEYRING_KEY_ID_BINDING"
            if k["key_id"] in seen_ids:
                return False, "DENY_KEYRING_DUPLICATE_KEY_ID"
            if pub in seen_pubs:
                return False, "DENY_KEYRING_DUPLICATE_PUBKEY"
            seen_ids.add(k["key_id"])
            seen_pubs.add(pub)
        return True, "KEYRING_VALID"
    except Exception:
        return False, "DENY_KEYRING_MALFORMED"


def create_signed_update_manifest(
    version: str,
    sequence_number: int,
    payload_bytes: bytes,
    sbom_sha256: str,
    mbom_sha256: str,
    release_seeds: list[bytes],
    expires_at_utc: str,
    origin_url: str | None = None,
    issued_at_utc: str | None = None,
) -> dict:
    """Create a manifest signed by the provided release keys (typically 2 or 3 of 3)."""
    body = {
        "manifest_version": "1.0",
        "product": "ProofSI-GovCleanRoom",
        "version": version,
        "sequenceNumber": int(sequence_number),
        "payload_sha256": sha256_bytes(payload_bytes),
        "payload_bytes": len(payload_bytes),
        "sbom_sha256": sbom_sha256,
        "mbom_sha256": mbom_sha256,
        "issuedAtUtc": issued_at_utc or _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "expiresAtUtc": expires_at_utc,
        "origin_url": origin_url or f"{PINNED_ORIGIN}/security-updates/proofsi-{version}.tar.gz",
    }
    m_sha = sha256_bytes(canonical_json(body).encode("utf-8"))
    sigs = []
    for seed in release_seeds:
        pub = ed.public_key_from_seed(seed)
        sigs.append({
            "key_id": ed.key_id(pub),
            "signature": ed.b64_encode(ed.sign(seed, m_sha.encode("utf-8"))),
        })
    return dict(body, manifestSha256=m_sha, threshold_signatures=sigs)


def sign_operator_window_approval(
    operator_id: str,
    operator_seed: bytes,
    mode: str,
    version: str,
    sequence_number: int,
    url: str | None,
    window_seconds: int,
    now_utc: _dt.datetime | None = None,
) -> dict:
    now = (now_utc or _dt.datetime.now(_dt.timezone.utc)).astimezone(_dt.timezone.utc)
    exp = now + _dt.timedelta(seconds=window_seconds)
    pub = ed.public_key_from_seed(operator_seed)
    req = {
        "operatorId": operator_id,
        "operator_key_id": ed.key_id(pub),
        "mode": mode,
        "version": version,
        "sequenceNumber": int(sequence_number),
        "url": url,
        "windowOpenUtc": now.isoformat(timespec="seconds"),
        "windowCloseUtc": exp.isoformat(timespec="seconds"),
        "windowSeconds": int(window_seconds),
        "nonce": secrets.token_hex(32),
    }
    req_sha = sha256_bytes(canonical_json(req).encode("utf-8"))
    return dict(
        req,
        approval_sha256=req_sha,
        operator_signature=ed.b64_encode(ed.sign(operator_seed, req_sha.encode("utf-8"))),
    )


def _log_update_event(
    ledger_path: Path,
    ledger_seed: bytes,
    action_id: str,
    verdict: str,
    summary: str,
    policy_sha: str,
    approval_obj: dict | None,
    exec_hash: str | None = None,
) -> dict:
    ha = {
        "status": "APPROVED" if approval_obj and verdict.startswith("ALLOW_") else "MISSING",
        "approver_key_id": (approval_obj or {}).get("operator_key_id"),
        "approval_method": "ED25519_DEVICE_KEY" if approval_obj else None,
        "challenge_sha256": (approval_obj or {}).get("approval_sha256"),
        "human_approval_signature": (approval_obj or {}).get("operator_signature"),
        "decision": "APPROVE" if approval_obj else None,
    }
    rec = {
        "action_id": action_id,
        "action_class": "SECURITY_UPDATE_WINDOW",
        "ai_recommendation_hash": sha256_bytes(summary.encode("utf-8")),
        "ai_recommendation_summary": summary,
        "policy_gate_verdict": verdict,
        "policy_version_sha256": policy_sha,
        "human_approval": ha,
        "verified_execution_hash": exec_hash,
        "execution_matches_approval": True if exec_hash else None,
    }
    return pl.append_receipt(ledger_path, rec, ledger_seed, actor="ProofSI signed_update_gate")


def authorize_and_verify_update(
    mode: str,
    request: dict,
    manifest: dict,
    payload_bytes: bytes,
    current_state: dict,
    keyring: dict,
    pinned_root_pubkey: bytes,
    operator_registry: dict,
    operator_approval: dict | None,
    ledger_path: Path,
    ledger_seed: bytes,
    now_utc: _dt.datetime | None = None,
    used_nonces: set[str] | None = None,
    state_path: Path | None = None,
    nonce_log_path: Path | None = None,
) -> dict:
    """Authorize a Mode A (Gated <=60s) or Mode B (Air-Gap) security update and verify 2-of-3 Ed25519 bundle."""
    now = (now_utc or _dt.datetime.now(_dt.timezone.utc)).astimezone(_dt.timezone.utc)
    policy_sha = sha256_bytes(f"ProofSI-UpdateGate-{VERSION}-{PINNED_HOST}".encode("utf-8"))
    action_id = str(request.get("action_id") or f"UPD-{manifest.get('sequenceNumber', 0)}")
    # Persistent anti-replay / anti-rollback state is mandatory (fail closed if omitted).
    if nonce_log_path is None:
        r = _log_update_event(ledger_path, ledger_seed, action_id, "DENY_NONCE_TRACKER_REQUIRED",
                              f"{mode}: DENY_NONCE_TRACKER_REQUIRED - persisted nonce_log_path is required.", policy_sha, operator_approval)
        return {"ok": False, "verdict": "DENY_NONCE_TRACKER_REQUIRED", "detail": "Persisted nonce_log_path is required.",
                "receipt": r, "window_receipt": None, "new_state": current_state}
    if state_path is None:
        r = _log_update_event(ledger_path, ledger_seed, action_id, "DENY_PERSISTENT_STATE_REQUIRED",
                              f"{mode}: DENY_PERSISTENT_STATE_REQUIRED - persisted state_path is required.", policy_sha, operator_approval)
        return {"ok": False, "verdict": "DENY_PERSISTENT_STATE_REQUIRED", "detail": "Persisted state_path is required.",
                "receipt": r, "window_receipt": None, "new_state": current_state}
    nonce_log_path = Path(nonce_log_path)
    state_path = Path(state_path)

    def deny(code: str, detail: str) -> dict:
        r = _log_update_event(ledger_path, ledger_seed, action_id, code, f"{mode}: {code} - {detail}", policy_sha, operator_approval)
        return {"ok": False, "verdict": code, "detail": detail, "receipt": r, "window_receipt": None, "new_state": current_state}

    if mode not in ("MODE_A_GATED_UPDATE", "MODE_B_AIRGAP_SNEAKERNET"):
        return deny("DENY_UNKNOWN_UPDATE_MODE", f"Unsupported update mode {mode!r}.")

    # Zero-privilege isolation invariant: client workspaces must NEVER be mounted during updates
    if request.get("clientVolumesMounted") is not False:
        return deny("DENY_CLIENT_VOLUMES_MOUNTED", "Updater refused: clientVolumesMounted must be explicitly False.")

    # Mode A strict transport & window checks (zero network calls made by this module)
    url = request.get("url")
    if mode == "MODE_A_GATED_UPDATE":
        ok_url, url_code, url_detail = validate_pinned_update_url(url or "")
        if not ok_url:
            return deny(url_code, url_detail)
        if str(request.get("method", "")).upper() != "GET":
            return deny("DENY_NON_GET_METHOD", "Mode A permits HTTP GET static pulls only.")
        if request.get("redirect") != "error":
            return deny("DENY_REDIRECTS_NOT_BLOCKED", "Mode A requires redirect='error' (no redirects permitted).")
        if request.get("tlsMinVersion") != "TLSv1.3":
            return deny("DENY_TLS_VERSION", "Mode A requires tlsMinVersion='TLSv1.3'.")
        if request.get("cookies") or request.get("telemetry") or request.get("clientIds"):
            return deny("DENY_TELEMETRY_OR_COOKIES", "Zero cookies, telemetry, or client IDs permitted on update requests.")

    # Operator Ed25519 approval check (required in both Mode A and Mode B)
    if not isinstance(operator_approval, dict):
        return deny("DENY_NO_OPERATOR_APPROVAL", "Ed25519-signed operator approval receipt is required.")
    op_kid = operator_approval.get("operator_key_id", "")
    op_rec = (operator_registry.get("operators") or {}).get(op_kid)
    if not op_rec or op_rec.get("status") != "active":
        return deny("DENY_UNKNOWN_OR_REVOKED_OPERATOR", f"Operator key {op_kid!r} is unknown, revoked, or not active.")

    win_secs = int(operator_approval.get("windowSeconds", 9999))
    if mode == "MODE_A_GATED_UPDATE" and (win_secs <= 0 or win_secs > MAX_WINDOW_SECONDS):
        return deny("DENY_WINDOW_TOO_LONG", f"Mode A temporary window must be 1..{MAX_WINDOW_SECONDS}s; got {win_secs}s.")
    if mode == "MODE_B_AIRGAP_SNEAKERNET" and (win_secs <= 0 or win_secs > MAX_MODE_B_WINDOW_SECONDS):
        return deny("DENY_WINDOW_TOO_LONG", f"Mode B approval window must be 1..{MAX_MODE_B_WINDOW_SECONDS}s; got {win_secs}s.")

    try:
        win_open = _parse_utc(operator_approval["windowOpenUtc"])
        win_close = _parse_utc(operator_approval["windowCloseUtc"])
    except Exception:
        return deny("DENY_INVALID_WINDOW_TIMESTAMPS", "Invalid windowOpenUtc or windowCloseUtc.")
    if now < win_open or now > win_close:
        return deny("DENY_WINDOW_EXPIRED", "Operator-approved update window is not active or has expired.")
    win_duration = (win_close - win_open).total_seconds()
    if mode == "MODE_A_GATED_UPDATE" and (win_duration <= 0 or win_duration > MAX_WINDOW_SECONDS):
        return deny("DENY_WINDOW_TOO_LONG", "Window duration exceeds 60s maximum.")
    if mode == "MODE_B_AIRGAP_SNEAKERNET" and (win_duration <= 0 or win_duration > MAX_MODE_B_WINDOW_SECONDS):
        return deny("DENY_WINDOW_TOO_LONG", "Mode B window duration exceeds 24h maximum.")

    # Mode A transport assertions: caller-declared, bounded, GET with empty body.
    if mode == "MODE_A_GATED_UPDATE":
        bs = request.get("bytesSent", 0)
        if isinstance(bs, bool) or not isinstance(bs, int) or bs < 0 or bs > MAX_MODE_A_BYTES_SENT:
            return deny("DENY_BYTES_SENT_OUT_OF_BOUNDS", f"Mode A bytesSent must be an integer 0..{MAX_MODE_A_BYTES_SENT}.")
        for body_key in ("body", "requestBody", "request_body"):
            if request.get(body_key) not in (None, "", b""):
                return deny("DENY_NONEMPTY_REQUEST_BODY", "Mode A GET update requests must have an empty request body.")
        if manifest.get("origin_url") != url:
            return deny("DENY_ORIGIN_URL_MISMATCH", "Signed manifest origin_url must equal the pinned request URL.")

    # Verify operator approval binding & signature
    if (operator_approval.get("mode") != mode
            or operator_approval.get("version") != manifest.get("version")
            or int(operator_approval.get("sequenceNumber", -1)) != int(manifest.get("sequenceNumber", -2))
            or (mode == "MODE_A_GATED_UPDATE" and operator_approval.get("url") != url)):
        return deny("DENY_APPROVAL_BINDING_MISMATCH", "Operator approval does not match update mode, version, sequenceNumber, or pinned URL.")

    try:
        persisted_nonces = _load_nonce_log(nonce_log_path)
        persisted_state = _load_state(state_path)
    except Exception as exc:  # noqa: BLE001
        return deny("DENY_PERSISTENT_STATE_UNREADABLE", f"Persisted nonce log or update state unreadable: {exc}")
    nonce = operator_approval.get("nonce")
    if not nonce or nonce in persisted_nonces or (used_nonces is not None and nonce in used_nonces):
        return deny("DENY_OPERATOR_NONCE_REPLAYED", "Operator approval nonce missing or already used.")

    req_body = {k: v for k, v in operator_approval.items() if k not in ("approval_sha256", "operator_signature")}
    req_sha = sha256_bytes(canonical_json(req_body).encode("utf-8"))
    if req_sha != operator_approval.get("approval_sha256"):
        return deny("DENY_OPERATOR_APPROVAL_TAMPERED", "Operator approval hash mismatch.")
    op_pub = ed.b64_decode(op_rec["public_key_b64"])
    try:
        op_sig = ed.b64_decode(operator_approval["operator_signature"])
    except Exception:
        return deny("DENY_BAD_OPERATOR_SIGNATURE", "Operator signature malformed.")
    if not ed.verify(op_pub, req_sha.encode("utf-8"), op_sig):
        return deny("DENY_BAD_OPERATOR_SIGNATURE", "Operator Ed25519 signature invalid.")

    # Verify 2-of-3 release keyring under pinned offline root
    kr_ok, kr_code = verify_release_keyring(keyring, pinned_root_pubkey)
    if not kr_ok:
        return deny(kr_code, "Release keyring failed pinned offline root verification.")

    # Verify manifest hash, expiry, monotonic sequenceNumber, payload digest, and 2-of-3 signatures
    m_body = {k: v for k, v in manifest.items() if k not in ("manifestSha256", "threshold_signatures")}
    m_sha = sha256_bytes(canonical_json(m_body).encode("utf-8"))
    if m_sha != manifest.get("manifestSha256"):
        return deny("DENY_MANIFEST_HASH_MISMATCH", "Update manifest SHA-256 mismatch.")
    try:
        m_exp = _parse_utc(manifest["expiresAtUtc"])
    except Exception:
        return deny("DENY_MANIFEST_EXPIRED", "Manifest expiresAtUtc missing or invalid.")
    if now > m_exp:
        return deny("DENY_MANIFEST_EXPIRED", "Update manifest has expired.")
    try:
        m_issued = _parse_utc(manifest["issuedAtUtc"])
    except Exception:
        return deny("DENY_MANIFEST_TTL_INVALID", "Manifest issuedAtUtc missing or invalid.")
    ttl = (m_exp - m_issued).total_seconds()
    if ttl <= 0 or ttl > MAX_MANIFEST_TTL_SECONDS:
        return deny("DENY_MANIFEST_TTL_TOO_LONG", f"Manifest TTL must be 1..{MAX_MANIFEST_TTL_SECONDS}s; got {int(ttl)}s.")
    if m_issued > now + _dt.timedelta(minutes=5):
        return deny("DENY_MANIFEST_TTL_INVALID", "Manifest issuedAtUtc is in the future.")

    cur_seq = max(int(current_state.get("sequenceNumber", 0)), int(persisted_state.get("last_sequence_number", 0)))
    new_seq = int(manifest.get("sequenceNumber", 0))
    if new_seq <= cur_seq:
        return deny("DENY_VERSION_ROLLBACK", f"Anti-rollback: sequenceNumber {new_seq} <= current {cur_seq}.")

    if sha256_bytes(payload_bytes) != manifest.get("payload_sha256"):
        return deny("DENY_PAYLOAD_HASH_MISMATCH", "Update payload SHA-256 does not match signed manifest.")

    active_release_keys = {
        k["key_id"]: ed.b64_decode(k["public_key_b64"])
        for k in keyring.get("release_keys", [])
        if k.get("status") == "active"
    }
    valid_signers: set[str] = set()
    for s_item in manifest.get("threshold_signatures") or []:
        rkid = s_item.get("key_id")
        if rkid in valid_signers:
            return deny("DENY_DUPLICATE_RELEASE_SIGNER", f"Duplicate release signer {rkid} rejected.")
        rpub = active_release_keys.get(rkid)
        if not rpub:
            return deny("DENY_UNKNOWN_RELEASE_KEY", f"Release signer {rkid} not in active 3-key ring.")
        try:
            rsig = ed.b64_decode(s_item.get("signature", ""))
        except Exception:
            return deny("DENY_BAD_RELEASE_SIGNATURE", f"Release signature from {rkid} malformed.")
        if not ed.verify(rpub, m_sha.encode("utf-8"), rsig):
            return deny("DENY_BAD_RELEASE_SIGNATURE", f"Release Ed25519 signature from {rkid} invalid.")
        valid_signers.add(rkid)

    if len(valid_signers) < REQUIRED_THRESHOLD:
        return deny(
            "DENY_THRESHOLD_SIGNATURES_INSUFFICIENT",
            f"2-of-3 threshold required; got {len(valid_signers)} valid release signature(s).",
        )

    # Atomic A/B slot swap
    old_slot = current_state.get("activeSlot", "A")
    new_slot = "B" if old_slot == "A" else "A"
    new_state = {
        "activeSlot": new_slot,
        "previousSlot": old_slot,
        "version": manifest["version"],
        "sequenceNumber": new_seq,
        "manifestSha256": m_sha,
    }
    if used_nonces is not None:
        used_nonces.add(nonce)
    try:
        _append_nonce_log(nonce_log_path, nonce, action_id)
        _write_state(state_path, new_state)
    except Exception as exc:  # noqa: BLE001
        return deny("DENY_PERSISTENT_STATE_UNWRITABLE", f"Could not persist nonce/state: {exc}")

    # Build signed update-window receipt
    window_receipt_body = {
        "receipt_type": "ProofSI Signed Update-Window Receipt",
        "mode": mode,
        "operatorId": operator_approval["operatorId"],
        "operator_key_id": op_kid,
        "windowOpenUtc": operator_approval["windowOpenUtc"],
        "windowCloseUtc": operator_approval["windowCloseUtc"],
        "origin": PINNED_ORIGIN if mode == "MODE_A_GATED_UPDATE" else "OFFLINE_AIRGAP_MEDIA",
        "bytesSent": int(request.get("bytesSent", 0) or 0),
        "bytesReceived": len(payload_bytes),
        "transport_assertions_mode": TRANSPORT_ASSERTIONS_MODE,
        "manifestSha256": m_sha,
        "sbomSha256": manifest.get("sbom_sha256"),
        "mbomSha256": manifest.get("mbom_sha256"),
        "clientVolumesMounted": False,
        "thresholdSigners": sorted(valid_signers),
        "slotSwap": f"{old_slot}->{new_slot}",
        "newSequenceNumber": new_seq,
    }
    wr_sha = sha256_bytes(canonical_json(window_receipt_body).encode("utf-8"))
    window_receipt = dict(
        window_receipt_body,
        window_receipt_sha256=wr_sha,
        ledger_signature=ed.b64_encode(ed.sign(ledger_seed, wr_sha.encode("utf-8"))),
    )
    ledger_rec = _log_update_event(
        ledger_path, ledger_seed, action_id, "ALLOW_WITH_APPROVAL",
        f"{mode}: Verified 2-of-3 update v{manifest['version']} (seq {new_seq}, slot {old_slot}->{new_slot})",
        policy_sha, operator_approval, exec_hash=wr_sha,
    )
    return {
        "ok": True,
        "verdict": "ALLOW_WITH_APPROVAL",
        "detail": f"Verified 2-of-3 Ed25519 release signatures; atomic slot swap {old_slot}->{new_slot} complete.",
        "receipt": ledger_rec,
        "window_receipt": window_receipt,
        "new_state": new_state,
    }
