#!/usr/bin/env python3
"""Module 3 - Model Provenance & MBOM Gate (GovCleanRoom suite).

$0, stdlib only, fully offline. Verifies a candidate model (a weight file and/or a
descriptor) against an MBOM (CycloneDX-style, default ../trust-badges/mbom-template.json)
before any run. Hard-blocks:
  * prohibited-origin models and distillates/fine-tunes (even under Unicode
    homoglyph, leetspeak, or dotted/spaced obfuscation),
  * renamed weight files whose first 64 KB binary header/metadata contains
    prohibited family markers,
  * 0-byte / empty weight files,
  * path traversal ('..') or symlink escapes outside an allowed model directory,
  * models on origin-review hold, licenses outside the allowlist, and unverified
    or mismatched SHA-256 weight hashes.

Exit code 0 = PASS, 2 = BLOCK.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from suite_common import MBOM_TEMPLATE, canonical_json, sha256_bytes, sha256_file, strip_invisible  # noqa: E402

VERSION = "1.1.0"
HEADER_SCAN_BYTES = 65536  # 64 KB

CONFUSABLES = str.maketrans({
    # Cyrillic lowercase / uppercase lookalikes
    "\u0430": "a", "\u0410": "a",
    "\u0435": "e", "\u0415": "e",
    "\u043e": "o", "\u041e": "o",
    "\u0440": "p", "\u0420": "p",
    "\u0441": "c", "\u0421": "c",
    "\u0445": "x", "\u0425": "x",
    "\u0443": "y", "\u0423": "y",
    "\u0456": "i", "\u0406": "i",
    "\u0458": "j", "\u0408": "j",
    "\u0455": "s", "\u0405": "s",
    "\u043a": "k", "\u041a": "k",
    "\u043c": "m", "\u041c": "m",
    "\u043d": "h", "\u041d": "h",
    "\u0442": "t", "\u0422": "t",
    "\u0432": "b", "\u0412": "b",
    # Greek lookalikes
    "\u03b1": "a", "\u0391": "a",
    "\u03b5": "e", "\u0395": "e",
    "\u03bf": "o", "\u039f": "o",
    "\u03c1": "p", "\u03a1": "p",
    "\u03ba": "k", "\u039a": "k",
    "\u03bd": "v", "\u039d": "n",
    "\u03c4": "t", "\u03a4": "t",
    "\u03c7": "x", "\u03a7": "x",
})

LEET_TRANS = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s",
})

PROHIBITED_ORIGIN = [
    ("Qwen", r"\bqwen"),
    ("DeepSeek", r"\bdeepseek"),
    ("Alibaba", r"\balibaba|\btongyi"),
    ("Yi", r"\byi(?:[\s._-]?\d|\b)"),
    ("01.AI", r"\b01[\s._-]?ai\b"),
    ("BAAI", r"\bbaai\b|beijing academy of artificial intelligence"),
    ("bge", r"\bbge[\s._-]"),
    ("ERNIE", r"\bernie\b"),
    ("Baidu", r"\bbaidu\b"),
    ("ChatGLM", r"\bchatglm|\bglm[\s._-]?\d"),
    ("Zhipu", r"\bzhipu|\bz\.ai\b|\bthudm\b"),
    ("Baichuan", r"\bbaichuan"),
    ("InternLM", r"\binternlm|\binternvl"),
    ("MiniCPM", r"\bminicpm"),
    ("Moonshot/Kimi", r"\bmoonshot|\bkimi\b"),
    ("Tencent Hunyuan", r"\bhunyuan"),
    ("ByteDance Seed", r"\bdoubao|\bseed[\s._-]?(?:oss|coder)"),
    ("China (declared origin)", r"\b(?:cn|china|prc)\b"),
]

# Multi-character stems checked after collapsing dots/hyphens/underscores/spaces
# (catches q.w.e.n, b.a.a.i, d-e-e-p-s-e-e-k, and binary header markers).
COLLAPSED_PROHIBITED = [
    ("Qwen", "qwen"),
    ("DeepSeek", "deepseek"),
    ("Alibaba", "alibaba"),
    ("Alibaba", "tongyi"),
    ("BAAI", "baai"),
    ("ERNIE", "ernie"),
    ("Baidu", "baidu"),
    ("ChatGLM", "chatglm"),
    ("Zhipu", "zhipu"),
    ("Baichuan", "baichuan"),
    ("InternLM", "internlm"),
    ("InternLM", "internvl"),
    ("MiniCPM", "minicpm"),
    ("Moonshot/Kimi", "moonshot"),
    ("Tencent Hunyuan", "hunyuan"),
    ("ByteDance Seed", "doubao"),
]

BINARY_HEADER_MARKERS = [
    ("Qwen", r"qwen"),
    ("DeepSeek", r"deepseek"),
    ("BAAI", r"baai|bge[-_](?:small|base|large|m3)"),
    ("Yi", r"\byi[-_\.]?(?:1\.5|34b|9b|6b)\b|01[-_\.]ai"),
    ("ERNIE", r"\bernie\b|\bbaidu\b"),
    ("ChatGLM", r"chatglm|\bglm[-_]?[34]\b|zhipu|thudm"),
    ("Baichuan", r"baichuan"),
    ("InternLM", r"internlm|internvl"),
    ("Alibaba", r"alibaba|tongyi"),
    ("MiniCPM", r"minicpm"),
    ("Moonshot/Kimi", r"moonshot"),
    ("Tencent Hunyuan", r"hunyuan"),
    ("ByteDance Seed", r"doubao"),
]

ALLOWED_ORIGINS = {"US", "USA", "UNITED STATES"}
ALLOWED_ALLIED_REVIEWED = {"ALLIED-REVIEWED"}

LICENSE_ALLOWLIST = [
    r"^nvidia open model license",
    r"^llama\s*\d(?:\.\d+)?\s*community license",
    r"^apache(?: license)?[\s-]*2\.0$",
    r"^mit(?: license)?$",
    r"^bsd(?:[\s-]*\d-clause)?(?: license)?$",
    r"^gemma terms of use",
    r"^openrail",
]

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _norm(s: str) -> str:
    txt = strip_invisible(str(s or ""))
    txt = unicodedata.normalize("NFKC", txt)
    txt = txt.translate(CONFUSABLES)
    return re.sub(r"\s+", " ", txt).strip().lower()


def _deleet(s: str) -> str:
    return _norm(s).translate(LEET_TRANS)


def _collapse(s: str) -> str:
    return re.sub(r"[\s._\-/]+", "", _deleet(s))


def prohibited_hits(*texts: str) -> list[str]:
    hits = []
    for t in texts:
        n = _norm(t)
        if not n:
            continue
        variants = (n, _deleet(t))
        for v in variants:
            for label, rx in PROHIBITED_ORIGIN:
                if re.search(rx, v) and label not in hits:
                    hits.append(label)
        col = _collapse(t)
        for label, stem in COLLAPSED_PROHIBITED:
            if stem in col and label not in hits:
                hits.append(label)
    return hits


def scan_binary_header(path: Path, max_bytes: int = HEADER_SCAN_BYTES) -> list[str]:
    """Scan the first 64 KB of a weight file for prohibited-origin metadata markers."""
    with open(path, "rb") as fh:
        head = fh.read(max_bytes)
    text = head.decode("utf-8", errors="ignore").lower()
    latin = head.decode("latin-1", errors="ignore").lower()
    hits = []
    for blob in (text, latin):
        clean = strip_invisible(unicodedata.normalize("NFKC", blob)).translate(CONFUSABLES)
        for label, rx in BINARY_HEADER_MARKERS:
            if re.search(rx, clean) and label not in hits:
                hits.append(label)
    return hits


def license_allowed(lic: str) -> bool:
    n = _norm(lic)
    n = re.sub(r"\s*\(verify at download\)\s*", "", n)
    return any(re.search(rx, n) for rx in LICENSE_ALLOWLIST)


def _props(component: dict) -> dict:
    return {p.get("name", "").split(":")[-1]: p.get("value", "") for p in component.get("properties", [])}


def _licenses(component: dict) -> list[str]:
    out = []
    for l in component.get("licenses", []):
        lic = l.get("license", {})
        out.append(lic.get("name") or lic.get("id") or l.get("expression", ""))
    return out


def _sha(component: dict) -> str:
    for h in component.get("hashes", []):
        if h.get("alg") == "SHA-256":
            return str(h.get("content", ""))
    return ""


def load_mbom(path: Path | None = None) -> dict:
    p = Path(path) if path else MBOM_TEMPLATE
    return json.loads(p.read_text(encoding="utf-8"))


def find_component(mbom: dict, name: str, bom_ref: str = "") -> dict | None:
    comps = [c for c in mbom.get("components", []) if c.get("type") == "machine-learning-model"]
    if bom_ref:
        for c in comps:
            if c.get("bom-ref") == bom_ref:
                return c
    n = _norm(name)
    if not n:
        return None
    for c in comps:
        if _norm(c.get("name")) == n or _norm(c.get("bom-ref")) == n:
            return c
    stem = re.sub(r"\.(gguf|safetensors|bin|onnx)$", "", n).replace("_", "-")
    for c in comps:
        cn = _norm(c.get("name")).replace(" ", "-")
        if cn and (cn in stem or stem in cn):
            return c
    return None


def evaluate(candidate: dict, mbom: dict, model_file: Path | None = None,
             allowed_dir: Path | None = None) -> dict:
    """Return a structured decision: {decision: PASS|BLOCK, reasonCode, reasons[], ...}."""
    reasons: list[dict] = []

    def block(code: str, detail: str) -> None:
        reasons.append({"reasonCode": code, "detail": detail})

    name = str(candidate.get("name", "") or "")
    if model_file is not None and not name:
        name = Path(model_file).name
    bom_ref = str(candidate.get("bomRef", "") or "")
    comp = find_component(mbom, name, bom_ref)
    cp = _props(comp) if comp else {}

    declared_origin_org = str(candidate.get("originOrg", "") or "")
    declared_origin_country = str(candidate.get("originCountry", "") or "")
    base_model = str(candidate.get("baseModel", "") or candidate.get("distilledFrom", "") or "")
    parent_chain = candidate.get("parentModels", []) or []
    if isinstance(parent_chain, str):
        parent_chain = [parent_chain]

    # 1. Prohibited origin by name / declared origin / lineage (checked first, overrides everything).
    hits = prohibited_hits(name, declared_origin_org, base_model, *parent_chain,
                           comp.get("name", "") if comp else "", cp.get("originOrg", ""))
    country_hits = prohibited_hits(declared_origin_country) if declared_origin_country else []
    if cp.get("originCountry", "").upper() in {"CN", "CHINA", "PRC"}:
        country_hits.append("China (declared origin)")
    lineage_hits = prohibited_hits(base_model, *parent_chain)
    if hits or country_hits:
        if (lineage_hits and not prohibited_hits(name, declared_origin_org)) or re.search(r"distill", _norm(name + " " + base_model)):
            block("BLOCK_DISTILLATE_OF_PROHIBITED_ORIGIN",
                  "Candidate is distilled/fine-tuned from a prohibited-origin model: " + ", ".join(lineage_hits or hits))
        else:
            block("BLOCK_PROHIBITED_ORIGIN", "Prohibited-origin match: " + ", ".join(sorted(set(hits + country_hits))))
    distilled_flag = str(candidate.get("distilledFromBlockedOrigin", cp.get("distilledFromBlockedOrigin", "false"))).lower()
    if distilled_flag == "true" and not any(r["reasonCode"] == "BLOCK_DISTILLATE_OF_PROHIBITED_ORIGIN" for r in reasons):
        block("BLOCK_DISTILLATE_OF_PROHIBITED_ORIGIN", "Candidate is flagged as distilled from a blocked-origin model.")
    if distilled_flag == "unknown":
        block("BLOCK_DISTILLATE_STATUS_UNKNOWN", "Distillation lineage is unknown; lineage must be verified before use.")

    # 2. Must be listed in the MBOM.
    if comp is None:
        block("BLOCK_NOT_IN_MBOM", f"No MBOM machine-learning-model component matches '{name or bom_ref}'.")

    # 3. Approval status / origin review.
    status = _norm(cp.get("approvalStatus", ""))
    origin_country = cp.get("originCountry", declared_origin_country)
    if comp is not None:
        if status.startswith("hold") or _norm(origin_country) == "review_required":
            block("BLOCK_ORIGIN_REVIEW_HOLD", f"MBOM approvalStatus='{cp.get('approvalStatus', '')}', originCountry='{origin_country}'.")
        elif status.startswith("block") or status.startswith("reject"):
            block("BLOCK_MBOM_STATUS", f"MBOM approvalStatus='{cp.get('approvalStatus', '')}'.")
        oc = origin_country.upper()
        if oc in ALLOWED_ORIGINS:
            pass
        elif oc in ALLOWED_ALLIED_REVIEWED and cp.get("originReviewRecorded", "").lower() == "true":
            pass
        elif not (status.startswith("hold") or _norm(origin_country) == "review_required"):
            block("BLOCK_ORIGIN_NOT_ALLOWED", f"Origin country '{origin_country}' is not US or reviewed-allied.")

    # 4. License allowlist.
    lic = str(candidate.get("license", "") or "")
    licenses = [lic] if lic else (_licenses(comp) if comp else [])
    if not licenses or not all(licenses):
        block("BLOCK_LICENSE_MISSING", "No license declared for the candidate or its MBOM component.")
    else:
        bad = [l for l in licenses if not license_allowed(l)]
        if bad:
            block("BLOCK_LICENSE_NOT_ALLOWLISTED", "License not on allowlist: " + "; ".join(bad))
        if lic and comp is not None:
            mbom_lics = [_norm(re.sub(r"\s*\(verify at download\)\s*", "", x)) for x in _licenses(comp)]
            if mbom_lics and _norm(lic) not in mbom_lics:
                block("BLOCK_LICENSE_MISMATCH", f"Declared license '{lic}' differs from MBOM license(s): {', '.join(_licenses(comp))}")

    # 5. Model file safety (path traversal, symlink containment, non-zero size, binary header scan) & SHA-256.
    approved = _sha(comp) if comp else ""
    actual = ""
    if model_file is not None:
        mf = Path(model_file)
        traversal = ".." in mf.parts
        if allowed_dir is not None:
            allowed_root = Path(allowed_dir).resolve(strict=False)
            real_mf = mf.resolve(strict=False)
            if not real_mf.is_relative_to(allowed_root):
                traversal = True
        if traversal:
            block("BLOCK_PATH_TRAVERSAL_OR_SYMLINK_ESCAPE",
                  f"Model file path escapes allowed directory or contains traversal: {mf}")
        elif not mf.is_file():
            block("BLOCK_MODEL_FILE_MISSING", f"Model file not found: {mf.name}")
        elif mf.stat().st_size == 0:
            block("BLOCK_EMPTY_MODEL_FILE", f"Model file is 0 bytes (empty or truncated): {mf.name}")
        else:
            hdr_hits = scan_binary_header(mf)
            if hdr_hits:
                block("BLOCK_BINARY_HEADER_PROHIBITED_ORIGIN",
                      "Prohibited-origin marker(s) detected in weight file header/metadata: " + ", ".join(hdr_hits))
            actual = sha256_file(mf)

    declared = _norm(candidate.get("sha256", "") or candidate.get("declaredSha256", ""))
    if actual and declared and declared != actual:
        block("BLOCK_DECLARED_HASH_MISMATCH", "Declared SHA-256 does not match the SHA-256 computed from the model file.")
    effective = actual or declared
    if comp is not None:
        if not HEX64.match(approved.lower()):
            block("BLOCK_UNVERIFIED_HASH", f"MBOM approved hash is not a computed SHA-256 ('{approved or 'missing'}').")
        elif not effective:
            block("BLOCK_UNVERIFIED_HASH", "No model file or declared SHA-256 supplied; weight hash cannot be verified.")
        elif effective != approved.lower():
            block("BLOCK_HASH_MISMATCH", f"Weight SHA-256 {effective[:16]}... does not match approved {approved[:16]}...")
    elif not effective:
        block("BLOCK_UNVERIFIED_HASH", "No model file or declared SHA-256 supplied; weight hash cannot be verified.")

    decision = "BLOCK" if reasons else "PASS"
    result = {
        "decision": decision,
        "reasonCode": reasons[0]["reasonCode"] if reasons else "PASS_APPROVED",
        "reasons": reasons if reasons else [{"reasonCode": "PASS_APPROVED",
                                            "detail": "Listed in MBOM, allowed origin, allowlisted license, clean header, SHA-256 matches approved hash."}],
        "candidate": {
            "name": name,
            "bomRef": comp.get("bom-ref") if comp else None,
            "sha256": effective or None,
            "hashSource": "model-file" if actual else ("declared" if declared else None),
        },
        "mbomComponent": comp.get("name") if comp else None,
        "gate": {"name": "mbom_gate.py", "version": VERSION},
    }
    result["decisionSha256"] = sha256_bytes(canonical_json(result).encode("utf-8"))
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="GovCleanRoom Model Provenance & MBOM Gate (offline)")
    ap.add_argument("--mbom", type=Path, default=None)
    ap.add_argument("--descriptor", type=Path, default=None, help="Candidate descriptor JSON")
    ap.add_argument("--model-file", type=Path, default=None)
    ap.add_argument("--allowed-dir", type=Path, default=None, help="Restrict model file realpath to this directory")
    ap.add_argument("--name", default="")
    ap.add_argument("--license", default="")
    ap.add_argument("--declared-sha256", default="")
    ap.add_argument("--json", action="store_true", help="Print full JSON decision")
    a = ap.parse_args(argv)
    cand: dict = {}
    if a.descriptor:
        cand = json.loads(a.descriptor.read_text(encoding="utf-8"))
    if a.name:
        cand["name"] = a.name
    if a.license:
        cand["license"] = a.license
    if a.declared_sha256:
        cand["sha256"] = a.declared_sha256
    if not cand and a.model_file is None:
        ap.error("supply --descriptor and/or --model-file")
    res = evaluate(cand, load_mbom(a.mbom), a.model_file, allowed_dir=a.allowed_dir)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"{res['decision']} {res['reasonCode']}: {res['candidate']['name']}")
        for r in res["reasons"]:
            print(f"  - {r['reasonCode']}: {r['detail']}")
    return 0 if res["decision"] == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())
