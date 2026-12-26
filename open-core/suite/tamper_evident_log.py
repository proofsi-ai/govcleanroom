#!/usr/bin/env python3
"""Module 5 - Tamper-Evident Records Log + Offline Chain Verifier (GovCleanRoom suite).

$0, stdlib only, fully offline. Append-only SHA-256 hash-chained JSONL audit log.
Each entry stores prevEntrySha256 -> entrySha256 and never stores raw PII (PII in
details is replaced by typed placeholders plus the SHA-256 of the removed value).

Files written per log:
  <log>.jsonl        the hash chain
  <log>.head.json    sealed checkpoint: entry count, head hash, file hash, chain id
                     (+ optional HMAC-SHA256 seal when an external key is supplied)

verify_chain(path) detects single-byte edits, whitespace/encoding edits, duplicate
JSON keys, trailing garbage bytes, timestamp rollbacks, deleted/reordered/inserted
lines, truncated tails, forged appended tails, and checkpoint tampering, reporting
the exact broken index with a reason code.

CLI:
  python3 tamper_evident_log.py verify <log.jsonl> [--expected-head HEX] [--hmac-key-file KEY]
  python3 tamper_evident_log.py append <log.jsonl> --event NAME --detail key=value [--hmac-key-file KEY]
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import hmac
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from suite_common import canonical_json, now_stamps, scrub_pii, sha256_bytes, write_json  # noqa: E402

VERSION = "1.1.0"
GENESIS = "0" * 64


class DuplicateKeyError(ValueError):
    pass


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    obj: dict = {}
    for k, v in pairs:
        if k in obj:
            raise DuplicateKeyError(f"Duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def _strict_loads(s: str):
    return json.loads(s, object_pairs_hook=_no_duplicate_keys)


def head_path_for(log_path: Path) -> Path:
    return Path(str(log_path) + ".head.json")


def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "entrySha256"}
    return sha256_bytes(canonical_json(body).encode("utf-8"))


def _checkpoint_hash(cp: dict) -> str:
    body = {k: v for k, v in cp.items() if k not in ("checkpointSha256", "checkpointHmacSha256")}
    return sha256_bytes(canonical_json(body).encode("utf-8"))


def _checkpoint_hmac(cp: dict, key: bytes) -> str:
    body = {k: v for k, v in cp.items() if k != "checkpointHmacSha256"}
    return hmac.new(key, canonical_json(body).encode("utf-8"), hashlib.sha256).hexdigest()


def _scrub_details(details: dict) -> tuple[dict, list[dict]]:
    removed_all: list[dict] = []

    def walk(v):
        if isinstance(v, str):
            s, rem = scrub_pii(v)
            removed_all.extend(rem)
            return s
        if isinstance(v, dict):
            return {k: walk(x) for k, x in v.items()}
        if isinstance(v, list):
            return [walk(x) for x in v]
        return v

    return walk(details or {}), removed_all


def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    raw = path.read_bytes().decode("utf-8", errors="replace")
    if raw == "":
        return []
    lines = raw.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    return lines


def _chain_id(first_entry_sha: str) -> str:
    return sha256_bytes(("GovCleanRoom-chain:" + first_entry_sha).encode("utf-8"))[:16]


class TamperEvidentLog:
    def __init__(self, path: Path, hmac_key: bytes | None = None):
        self.path = Path(path)
        self.head_path = head_path_for(self.path)
        self.hmac_key = hmac_key

    def _entries(self) -> list[dict]:
        out = []
        for ln in _read_lines(self.path):
            try:
                out.append(_strict_loads(ln))
            except (json.JSONDecodeError, DuplicateKeyError):
                out.append({})
        return out

    def append(self, event: str, details: dict | None = None, actor: str = "GovCleanRoom suite") -> dict:
        if self.path.exists() or self.head_path.exists():
            v = verify_chain(self.path, hmac_key=self.hmac_key)
            if not v["ok"]:
                raise RuntimeError(f"Refusing to append to a log that fails verification: {v['reasonCode']} at index {v['brokenIndex']}")
        entries = self._entries()
        prev = entries[-1]["entrySha256"] if entries else GENESIS
        local, _ = now_stamps()
        clean, removed = _scrub_details(details or {})
        entry = {
            "index": len(entries),
            "timestampLocal": local,
            "event": event,
            "actor": actor,
            "details": clean,
            "piiRedactions": removed,
            "prevEntrySha256": prev,
        }
        entry["entrySha256"] = _entry_hash(entry)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(canonical_json(entry) + "\n")
        first = entries[0]["entrySha256"] if entries else entry["entrySha256"]
        cp = {
            "checkpointType": "GovCleanRoom sealed chain checkpoint",
            "log": self.path.name,
            "chainId": _chain_id(first),
            "entryCount": len(entries) + 1,
            "headSha256": entry["entrySha256"],
            "logFileSha256": sha256_bytes(self.path.read_bytes()),
            "sealedAtLocal": local,
            "hashAlgorithm": "SHA-256",
        }
        cp["checkpointSha256"] = _checkpoint_hash(cp)
        if self.hmac_key is not None:
            cp["checkpointHmacSha256"] = _checkpoint_hmac(cp, self.hmac_key)
        write_json(self.head_path, cp)
        return entry


def _fail(broken: int | None, code: str, detail: str, checked: int) -> dict:
    return {"ok": False, "brokenIndex": broken, "reasonCode": code, "detail": detail, "entriesChecked": checked}


def verify_chain(path, expected_head: str | None = None, hmac_key: bytes | None = None) -> dict:
    """Verify a hash-chained log offline. Returns
    {ok, brokenIndex, reasonCode, detail, entriesChecked, headSha256}."""
    path = Path(path)
    hp = head_path_for(path)
    if not path.exists():
        return _fail(None, "LOG_MISSING", f"Log file not found: {path.name}", 0)

    raw_bytes = path.read_bytes()
    if b"\x00" in raw_bytes or b"\r" in raw_bytes:
        return _fail(None, "TRAILING_GARBAGE", "Log file contains NUL bytes or non-canonical CR line endings.", 0)
    if raw_bytes:
        if not raw_bytes.endswith(b"\n") or raw_bytes.endswith(b"\n\n"):
            return _fail(None, "TRAILING_GARBAGE", "Log file has missing trailing newline or trailing blank/garbage bytes.", 0)

    lines = _read_lines(path)
    entries: list[dict] = []
    for i, ln in enumerate(lines):
        try:
            e = _strict_loads(ln)
        except DuplicateKeyError as exc:
            return _fail(i, "DUPLICATE_JSON_KEY", f"Line {i} contains duplicate JSON keys ({exc}).", i)
        except json.JSONDecodeError:
            return _fail(i, "MALFORMED_LINE", f"Line {i} is not valid JSON (edited or corrupted).", i)
        if not isinstance(e, dict):
            return _fail(i, "MALFORMED_LINE", f"Line {i} is not a JSON object.", i)
        entries.append(e)

    cp = None
    if hp.exists():
        try:
            cp = _strict_loads(hp.read_text(encoding="utf-8"))
        except DuplicateKeyError as exc:
            return _fail(None, "DUPLICATE_JSON_KEY", f"Checkpoint contains duplicate JSON keys ({exc}).", 0)
        except json.JSONDecodeError:
            return _fail(None, "CHECKPOINT_MALFORMED", "Checkpoint file is not valid JSON.", 0)
        if cp.get("checkpointSha256") != _checkpoint_hash(cp):
            return _fail(None, "CHECKPOINT_TAMPERED", "Checkpoint seal does not match its contents.", 0)
        if hmac_key is not None:
            stored_hmac = str(cp.get("checkpointHmacSha256", "") or "")
            expected_hmac = _checkpoint_hmac(cp, hmac_key)
            if not stored_hmac or not hmac.compare_digest(stored_hmac, expected_hmac):
                return _fail(None, "HMAC_VERIFICATION_FAILED",
                             "Checkpoint HMAC-SHA256 is missing or does not match the external verification key.", 0)
    elif entries:
        return _fail(None, "CHECKPOINT_MISSING", "Sealed checkpoint file is missing; tail integrity cannot be confirmed.", 0)

    n = len(entries)
    sealed_count = cp.get("entryCount") if cp else 0

    idxs = [e.get("index") for e in entries]
    if all(isinstance(x, int) for x in idxs) and idxs != list(range(n)):
        if len(set(idxs)) < n:
            i = next(i for i, x in enumerate(idxs) if x in idxs[:i])
            return _fail(i, "DUPLICATED_ENTRY", f"Entry at position {i} repeats index {idxs[i]}.", i)
        if sorted(idxs) == list(range(n)):
            i = next(i for i, x in enumerate(idxs) if x != i)
            return _fail(i, "REORDERED_ENTRY", f"Entry at position {i} carries index {idxs[i]}; lines were reordered.", i)
        if min(idxs) == 0 and max(idxs) >= n:
            missing = sorted(set(range(max(idxs) + 1)) - set(idxs))
            if missing and idxs == sorted(idxs):
                i = next((i for i, x in enumerate(idxs) if x != i), n)
                return _fail(i, "DELETED_ENTRY", f"Missing entr{'y' if len(missing) == 1 else 'ies'} with index {', '.join(map(str, missing))}; found index {idxs[i] if i < n else 'end of log'} at position {i}.", i)

    prev_ts = None
    for i, e in enumerate(entries):
        idx = e.get("index")
        if idx != i:
            if isinstance(idx, int) and idx > i:
                return _fail(i, "DELETED_ENTRY", f"Entry at position {i} carries index {idx}; {idx - i} earlier entr{'y' if idx - i == 1 else 'ies'} deleted.", i)
            if isinstance(idx, int) and idx < i:
                later = [x.get("index") for x in entries[i + 1:]]
                if i in later or (isinstance(idx, int) and idx in [x.get("index") for x in entries[:i]]):
                    return _fail(i, "REORDERED_OR_DUPLICATED_ENTRY", f"Entry at position {i} carries index {idx}, which is out of order or duplicated.", i)
                return _fail(i, "INSERTED_OR_REORDERED_ENTRY", f"Entry at position {i} carries index {idx}.", i)
            return _fail(i, "INDEX_INVALID", f"Entry at position {i} has a non-integer index.", i)
        if e.get("entrySha256") != _entry_hash(e):
            return _fail(i, "ENTRY_HASH_MISMATCH", f"Entry {i} content does not match its stored SHA-256 (edited).", i)
        expected_prev = GENESIS if i == 0 else entries[i - 1].get("entrySha256")
        if e.get("prevEntrySha256") != expected_prev:
            return _fail(i, "PREV_HASH_MISMATCH", f"Entry {i} prevEntrySha256 does not match entry {i - 1}." if i else "Genesis prevEntrySha256 is not the zero hash.", i)
        if canonical_json(e) != lines[i]:
            return _fail(i, "RAW_BYTES_MISMATCH", f"Line {i} bytes differ from the canonical sealed form (whitespace or encoding edit).", i)
        ts_raw = e.get("timestampLocal")
        try:
            cur_ts = _dt.datetime.fromisoformat(str(ts_raw))
        except (TypeError, ValueError):
            return _fail(i, "TIMESTAMP_INVALID", f"Entry {i} has an invalid ISO-8601 timestamp: {ts_raw!r}.", i)
        if prev_ts is not None and cur_ts < prev_ts:
            return _fail(i, "TIMESTAMP_ROLLBACK", f"Entry {i} timestamp ({ts_raw}) is earlier than entry {i - 1} ({entries[i - 1].get('timestampLocal')}).", i)
        prev_ts = cur_ts

    if cp:
        if n > sealed_count:
            return _fail(sealed_count, "FORGED_TAIL", f"Log has {n} entries but the sealed checkpoint records {sealed_count}; {n - sealed_count} unsealed entr{'y' if n - sealed_count == 1 else 'ies'} appended.", n)
        if n < sealed_count:
            return _fail(n, "TRUNCATED_TAIL", f"Log has {n} entries but the sealed checkpoint records {sealed_count}; {sealed_count - n} tail entr{'y' if sealed_count - n == 1 else 'ies'} deleted.", n)
        head = entries[-1]["entrySha256"] if entries else GENESIS
        if cp.get("headSha256") != head:
            return _fail(n - 1 if n else None, "HEAD_MISMATCH", "Final entry hash does not match the sealed checkpoint head.", n)
        if cp.get("logFileSha256") != sha256_bytes(raw_bytes):
            return _fail(None, "LOG_FILE_HASH_MISMATCH", "Log file SHA-256 does not match the sealed checkpoint.", n)
        if entries and cp.get("chainId") != _chain_id(entries[0]["entrySha256"]):
            return _fail(0, "CHAIN_ID_MISMATCH", "Checkpoint chain id does not match the genesis entry.", n)
        if expected_head and expected_head != head:
            return _fail(n - 1 if n else None, "EXTERNAL_HEAD_MISMATCH", "Head hash does not match the externally retained head hash.", n)
    return {"ok": True, "brokenIndex": None, "reasonCode": "CHAIN_VALID",
            "detail": f"{n} entries verified; hash chain, indices, timestamps, raw bytes, and sealed checkpoint agree.",
            "entriesChecked": n, "headSha256": entries[-1]["entrySha256"] if entries else GENESIS}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="GovCleanRoom tamper-evident records log (offline)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify")
    v.add_argument("log", type=Path)
    v.add_argument("--expected-head", default=None)
    v.add_argument("--hmac-key-file", type=Path, default=None)
    a_ = sub.add_parser("append")
    a_.add_argument("log", type=Path)
    a_.add_argument("--event", required=True)
    a_.add_argument("--detail", action="append", default=[])
    a_.add_argument("--hmac-key-file", type=Path, default=None)
    a = ap.parse_args(argv)
    hkey = a.hmac_key_file.read_bytes().strip() if a.hmac_key_file else None
    if a.cmd == "verify":
        res = verify_chain(a.log, a.expected_head, hmac_key=hkey)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    details = dict(d.split("=", 1) for d in a.detail if "=" in d)
    e = TamperEvidentLog(a.log, hmac_key=hkey).append(a.event, details)
    print(json.dumps({"appended": e["index"], "entrySha256": e["entrySha256"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
