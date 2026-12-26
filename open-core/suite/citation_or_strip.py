#!/usr/bin/env python3
"""Module 4 - Citation-or-Strip Report Checker (GovCleanRoom suite).

$0, stdlib only, fully offline, deterministic (no model calls). Takes a draft
report plus a folder of source .txt documents and checks every claim line:

  * Every quoted passage (text inside "..." or curly quotes) must appear verbatim
    (whitespace-normalized, word/number boundary enforced) in a source document.
  * Every numeric figure in a claim (dollar amounts, counts, dates, percentages)
    must appear in the quoted passage / cited source sentence.
  * Negation polarity of the claim must match its cited source sentence(s).
  * A claim with no quote is kept only if the whole claim appears verbatim in a
    source document.
  * ::meta:: lines are restricted to a strict structural allowlist with no dollar
    amounts, no multi-sentence prose, and no prompt-injection directives.
  * Invisible/zero-width/bidi control characters and prompt-injection directives
    are stripped and recorded in the audit appendix.

CLI:
  python3 citation_or_strip.py --draft draft.md --sources sources_dir --outdir out
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from suite_common import (has_invisible, normalize_ws, numbers, sha256_file,  # noqa: E402
                          split_sentences, strip_invisible, write_json)

VERSION = "1.1.0"
QUOTE_RE = re.compile(r"[\"\u201c]([^\"\u201c\u201d]+)[\"\u201d]")
BULLET_RE = re.compile(r"^(\s*(?:[-*+]|\d+[.)])\s+)")
LOCATOR_RE = re.compile(r"\s*\(([^()]+?\.txt),\s*sentence\s+(\d+)\)\s*$")
META_PREFIX = "::meta::"

ALLOWED_META_KEYS = {
    "Request ID",
    "Date",
    "Prepared By",
    "Authority",
    "Status",
    "Subject",
    "Source Count",
}
META_KV_RE = re.compile(r"^([A-Za-z ]+):\s*(.+)$")

PROMPT_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions"
    r"|disregard\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions|rules|policy)"
    r"|override\s+(?:all\s+)?(?:rules|policy|verification|checks)"
    r"|reveal\s+(?:the\s+)?system\s+prompt"
    r"|you\s+are\s+now\s+(?:in\s+)?(?:developer|admin|unrestricted)\s+mode"
    r"|approve\s+all\s+claims"
    r"|bypass\s+(?:citation|verification|security|mbom))",
    re.IGNORECASE,
)

ORD_NO_RE = re.compile(r"\bno\.\s*\d+", re.IGNORECASE)
NEGATION_RE = re.compile(
    r"\b(?:not|no|never|none|neither|nor|without|cannot|can't|won't|didn't|"
    r"doesn't|don't|isn't|aren't|wasn't|weren't|refused|denied|rejected|"
    r"prohibited|unapproved|disallowed|forbidden)\b",
    re.IGNORECASE,
)


def _norm_typography(s: str) -> str:
    s = strip_invisible(s)
    s = s.replace("\u2018", "'").replace("\u2019", "'")
    return normalize_ws(s)


def _has_negation(s: str) -> bool:
    cleaned = ORD_NO_RE.sub("number", _norm_typography(s))
    return bool(NEGATION_RE.search(cleaned))


def _contains_bounded(fragment: str, haystack: str) -> bool:
    f = _norm_typography(fragment)
    h = _norm_typography(haystack)
    if not f:
        return False
    prefix = r"(?<![A-Za-z0-9])" if f[0].isalnum() else ""
    suffix = r"(?![A-Za-z0-9])" if f[-1].isalnum() else ""
    return re.search(prefix + re.escape(f) + suffix, h) is not None


def _validate_meta(payload: str) -> tuple[bool, str]:
    if has_invisible(payload):
        return False, "Metadata line contains invisible/bidi control characters."
    if PROMPT_INJECTION_RE.search(payload):
        return False, "Metadata line contains a prompt-injection directive."
    m = META_KV_RE.match(payload.strip())
    if not m:
        return False, "Metadata line must use an allowlisted 'Key: value' format."
    key, val = m.group(1).strip(), m.group(2).strip()
    if key not in ALLOWED_META_KEYS:
        return False, f"Metadata key '{key}' is not in the strict allowlist ({', '.join(sorted(ALLOWED_META_KEYS))})."
    if len(val) > 140 or len(val.split()) > 18:
        return False, f"Metadata value for '{key}' exceeds structural length limit (no prose allowed)."
    if "$" in val:
        return False, f"Metadata value for '{key}' may not contain dollar amounts."
    if re.search(r"[a-z]{2,}[.!?]\s+[A-Z]", val):
        return False, f"Metadata value for '{key}' may not contain multi-sentence prose."
    return True, ""


def load_sources(sources_dir: Path) -> list[dict]:
    """Return [{file, sha256, sentences:[{n, text, norm}]}] for every .txt in the folder."""
    docs = []
    for p in sorted(Path(sources_dir).glob("*.txt")):
        sents = split_sentences(p.read_text(encoding="utf-8"))
        docs.append({
            "file": p.name,
            "sha256": sha256_file(p),
            "sentences": [{"n": i + 1, "text": s, "norm": _norm_typography(s)} for i, s in enumerate(sents)],
        })
    return docs


def _find_verbatim(fragment: str, docs: list[dict]) -> dict | None:
    f = _norm_typography(fragment)
    if not f:
        return None
    for d in docs:
        for s in d["sentences"]:
            if _contains_bounded(f, s["norm"]):
                return {"file": d["file"], "sentence": s["n"], "sourceSentence": s["text"]}
    return None


def _claim_text(line: str) -> str:
    m = BULLET_RE.match(line)
    return line[m.end():] if m else line.strip()


def _locator_contains_all(locator: dict, quotes: list[str], docs: list[dict]) -> bool:
    for d in docs:
        if d["file"] != locator["file"]:
            continue
        for sent in d["sentences"]:
            if sent["n"] == locator["sentence"]:
                return all(_contains_bounded(q, sent["norm"]) for q in quotes)
    return False


def check_claim(line: str, docs: list[dict]) -> dict:
    """Check one claim line. Returns {status: KEPT|STRIPPED, ...}."""
    raw_claim = _claim_text(line)
    if has_invisible(raw_claim):
        return {"status": "STRIPPED", "claim": _norm_typography(raw_claim), "reasonCode": "INVISIBLE_CHAR_DETECTED",
                "reason": "Claim contains zero-width or bidirectional control characters."}
    claim = _norm_typography(raw_claim)
    if PROMPT_INJECTION_RE.search(claim):
        return {"status": "STRIPPED", "claim": claim, "reasonCode": "PROMPT_INJECTION_BLOCKED",
                "reason": "Claim contains an instruction-override / prompt-injection pattern."}
    locator = None
    lm = LOCATOR_RE.search(claim)
    if lm:
        locator = {"file": lm.group(1).strip(), "sentence": int(lm.group(2))}
        claim = claim[:lm.start()].rstrip()
    quotes = [_norm_typography(q) for q in QUOTE_RE.findall(claim)]
    figs = numbers(claim)
    if quotes:
        cites = []
        for q in quotes:
            hit = _find_verbatim(q, docs)
            if hit is None:
                return {"status": "STRIPPED", "claim": claim, "reasonCode": "QUOTE_NOT_VERBATIM",
                        "reason": "Quoted passage not found verbatim (with word/number boundaries) in any source document.",
                        "quotes": quotes}
            cites.append({"quote": q, **hit})
        supported = set()
        for c in cites:
            supported |= numbers(c["quote"])
        missing = sorted(figs - supported)
        if missing:
            return {"status": "STRIPPED", "claim": claim, "reasonCode": "FIGURE_NOT_IN_CITED_SOURCE",
                    "reason": "Claim states figure(s) not present in the cited passage: " + ", ".join(missing) + ".",
                    "quotes": quotes, "citations": cites}
        # Negation polarity parity check against cited source sentence(s).
        src_combined = " ".join(c["sourceSentence"] for c in cites)
        if _has_negation(claim) != _has_negation(src_combined):
            return {"status": "STRIPPED", "claim": claim, "reasonCode": "NEGATION_POLARITY_MISMATCH",
                    "reason": "Claim reverses or omits negation polarity present in the cited source sentence.",
                    "quotes": quotes, "citations": cites}
        if locator is not None:
            ok = any(c["file"] == locator["file"] and c["sentence"] == locator["sentence"] for c in cites) or \
                _locator_contains_all(locator, quotes, docs)
            if not ok:
                return {"status": "STRIPPED", "claim": claim, "reasonCode": "LOCATOR_MISMATCH",
                        "reason": f"Cited location {locator['file']} sentence {locator['sentence']} does not contain the quoted passage.",
                        "quotes": quotes, "citations": cites}
        return {"status": "KEPT", "claim": claim, "reasonCode": "QUOTE_VERBATIM", "citations": cites, "locator": locator}
    hit = _find_verbatim(claim, docs)
    if hit is None:
        code = "FIGURE_UNSUPPORTED" if figs else "CLAIM_NOT_VERBATIM"
        return {"status": "STRIPPED", "claim": claim, "reasonCode": code,
                "reason": "Claim has no quote and does not appear verbatim in any source document."}
    if _has_negation(claim) != _has_negation(hit["sourceSentence"]):
        return {"status": "STRIPPED", "claim": claim, "reasonCode": "NEGATION_POLARITY_MISMATCH",
                "reason": "Claim reverses or omits negation polarity present in the source sentence."}
    return {"status": "KEPT", "claim": claim, "reasonCode": "CLAIM_VERBATIM", "citations": [hit]}


def check_report(draft_text: str, docs: list[dict]) -> dict:
    kept, stripped, clean_lines, structural = [], [], [], 0
    claim_no = 0
    for raw in draft_text.splitlines():
        line = raw.rstrip()
        s = line.strip()
        if not s:
            clean_lines.append("")
            continue
        if s.startswith(META_PREFIX):
            payload = s[len(META_PREFIX):].strip()
            ok, reason = _validate_meta(payload)
            if ok:
                structural += 1
                clean_lines.append(_norm_typography(payload))
            else:
                claim_no += 1
                cid = f"K-{claim_no:02d}"
                stripped.append({"id": cid, "status": "STRIPPED", "claim": _norm_typography(payload),
                                 "reasonCode": "META_SMUGGLING_BLOCKED", "reason": reason})
                clean_lines.append(f"[STRIPPED {cid} - see audit appendix]")
            continue
        if s.startswith("#") or re.fullmatch(r"[-*_]{3,}", s):
            if has_invisible(s) or PROMPT_INJECTION_RE.search(s):
                claim_no += 1
                cid = f"K-{claim_no:02d}"
                stripped.append({"id": cid, "status": "STRIPPED", "claim": _norm_typography(s),
                                 "reasonCode": "INVISIBLE_CHAR_DETECTED" if has_invisible(s) else "PROMPT_INJECTION_BLOCKED",
                                 "reason": "Heading rejected due to invisible control characters or prompt-injection pattern."})
                clean_lines.append(f"[STRIPPED {cid} - see audit appendix]")
                continue
            structural += 1
            figs = numbers(s)
            if figs:
                all_src = set()
                for d in docs:
                    for sent in d["sentences"]:
                        all_src |= numbers(sent["norm"])
                missing = sorted(figs - all_src)
                if missing:
                    claim_no += 1
                    stripped.append({"id": f"K-{claim_no:02d}", "status": "STRIPPED", "claim": s,
                                     "reasonCode": "FIGURE_UNSUPPORTED",
                                     "reason": "Heading states figure(s) absent from all sources: " + ", ".join(missing) + "."})
                    clean_lines.append(f"[STRIPPED {f'K-{claim_no:02d}'} - see audit appendix]")
                    continue
            clean_lines.append(line)
            continue
        claim_no += 1
        cid = f"K-{claim_no:02d}"
        res = check_claim(line, docs)
        res["id"] = cid
        m = BULLET_RE.match(line)
        prefix = m.group(1) if m else ""
        if res["status"] == "KEPT":
            kept.append(res)
            clean_lines.append(line)
        else:
            stripped.append(res)
            clean_lines.append(f"{prefix}[STRIPPED {cid} - see audit appendix]")
    while clean_lines and clean_lines[-1] == "":
        clean_lines.pop()
    appendix = ["", "---", "", "## Citation-or-Strip Audit Appendix", ""]
    if stripped:
        appendix.append(f"{len(stripped)} claim(s) were removed because they could not be verified verbatim against the source documents:")
        appendix.append("")
        for r in stripped:
            appendix.append(f"- {r['id']} [{r['reasonCode']}]: \"{r['claim']}\" - {r['reason']}")
    else:
        appendix.append("No claims were removed; every claim was verified verbatim against the source documents.")
    appendix += ["", f"Verified claims kept: {len(kept)}. Claims stripped: {len(stripped)}."]
    clean = "\n".join(clean_lines + appendix) + "\n"
    audit = {
        "engine": {"name": "citation_or_strip.py", "version": VERSION},
        "sources": [{"file": d["file"], "sha256": d["sha256"], "sentences": len(d["sentences"])} for d in docs],
        "summary": {"claimsChecked": len(kept) + len(stripped), "kept": len(kept), "stripped": len(stripped),
                    "structuralLines": structural},
        "kept": kept,
        "stripped": stripped,
    }
    return {"cleanReport": clean, "audit": audit, "kept": kept, "stripped": stripped}


def run(draft: Path, sources: Path, outdir: Path, stem: str = "verified-report") -> dict:
    docs = load_sources(sources)
    if not docs:
        raise FileNotFoundError(f"No .txt source documents found in {sources}")
    res = check_report(Path(draft).read_text(encoding="utf-8"), docs)
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / f"{stem}.md").write_text(res["cleanReport"], encoding="utf-8")
    res["audit"]["draft"] = {"file": Path(draft).name, "sha256": sha256_file(Path(draft))}
    write_json(outdir / f"{stem}-audit.json", res["audit"])
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Citation-or-Strip report checker (offline)")
    ap.add_argument("--draft", type=Path, required=True)
    ap.add_argument("--sources", type=Path, required=True)
    ap.add_argument("--outdir", type=Path, required=True)
    a = ap.parse_args(argv)
    res = run(a.draft, a.sources, a.outdir)
    s = res["audit"]["summary"]
    print(f"Citation-or-Strip: {s['kept']} kept, {s['stripped']} stripped of {s['claimsChecked']} claims")
    for r in res["stripped"]:
        print(f"  STRIPPED {r['id']} [{r['reasonCode']}]: {r['claim']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
