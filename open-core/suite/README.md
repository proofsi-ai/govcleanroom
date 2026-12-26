# GovCleanRoom Contract-Upgrade Suite (6 modules, $0, 100% offline)

Built Dec 25, 2026 — ProofSI GovCleanRoom offline suite. Python standard library only. No cloud or LLM API calls, no network libraries, $0 burn. All sample data is fictional and labeled SAMPLE. Nothing here has been sent, submitted, or published.

## Run the reviewer test kit (one command, offline)

```
cd ./suite
python3 run_reviewer_test_kit.py
```

Prints the Agency Readiness Scorecard and writes `output/reviewer-scorecard.html` and `output/reviewer-scorecard.json`. Exit code is 0 only when every check passes. The kit regenerates the suite outputs, runs positive and negative tests for Modules 1, 3, 4, 5 and 6, checks for external references in HTML, PII leaks, forbidden compliance claims and network imports, and chains in `../trust-badges/verify_trust_pack.py` (which runs `../prototypes/test_prototypes.py`).

## Modules

| # | Module | File | Output |
|---|---|---|---|
| 1 | Open Records Response Desk for 1-person clerk offices | `open_records_desk.py` | `output/ora-response-packet.html`, `output/ora-zero-egress-execution-receipt.json`, `output/ora-clerk-signoff.json`, `output/ora-verified-letter.md`, `output/ora-citation-audit.json`, `output/ora-audit-log.jsonl` |
| 2 | Reviewer Test Kit ("Don't trust us, check it") | `run_reviewer_test_kit.py` | `output/reviewer-scorecard.html`, `output/reviewer-scorecard.json` |
| 3 | Model Provenance & MBOM Gate | `mbom_gate.py` | JSON PASS/BLOCK decision with reason codes (exit 0 = PASS, 2 = BLOCK) |
| 4 | Citation-or-Strip Report Checker | `citation_or_strip.py` | clean verified report `.md` + audit JSON |
| 5 | Tamper-Evident Records Log + offline chain verifier | `tamper_evident_log.py` | `<log>.jsonl` + sealed `<log>.jsonl.head.json` |
| 6 | Ordinance & Budget Change Tracker | `ordinance_budget_tracker.py` | `output/ordinance-budget-diff.html`, `output/ordinance-budget-diff.json`, `output/ordinance-budget-zero-egress-execution-receipt.json`, `output/ordinance-budget-audit-log.jsonl` |

Shared helpers: `suite_common.py` (hashing, Zero-Egress Execution Receipt writer modeled on FRE 902(14), offline HTML shell, PII scrubber).

## Sample data (fictional, labeled)

- `sample_data/sample_ora_request.json` and `sample_data/ora_sources/*.txt`: sample Oklahoma Open Records Act (51 O.S. Section 24A) request for the fictional Town of Cedar Creek. `05_sample_clerk_intake_notes.txt` holds invented contact details only to prove PII scrubbing; it is treated as an internal clerk note and excluded from responsive records.
- `sample_data/ordinance_budget/sample_fy2026_budget_ordinance.txt` and `sample_fy2027_budget_ordinance.txt`: two sample versions with clause ids.

## Behavior notes for reviewers

- **MBOM gate:** blocks prohibited-origin families (Qwen, DeepSeek, Alibaba, Yi, 01.AI, BAAI/bge-*, ERNIE, Baidu, ChatGLM, Zhipu, Baichuan, InternLM, MiniCPM, Moonshot/Kimi, Hunyuan) and their distillates or fine-tunes, models on origin-review hold, licenses outside the allowlist, models missing from the MBOM, and unverified or mismatched SHA-256 weight hashes. The shipped MBOM template still has placeholder weight hashes, so every planned model is BLOCKED as `BLOCK_UNVERIFIED_HASH` until the approved file hashes are computed and recorded.
- **Tamper-evident log:** detects single-byte edits, whitespace edits, deleted lines, reordered lines, duplicated lines, truncated tails, forged appended tails, and edited or missing checkpoints, reporting the broken index. Honest limit: the checkpoint is an unkeyed SHA-256 seal. Someone who rewrites the whole chain and recomputes the checkpoint would not be caught unless the head hash is also kept outside the workstation (printed or on write-once media); `verify --expected-head` checks that external copy.
- **Citation-or-Strip:** deterministic string checks, no model. Quoted passages must appear verbatim in a source; figures must appear in the cited passage; unquoted claims must appear verbatim; citation locators `(file.txt, sentence N)` must point at the quote. Lines marked `::meta::` in a draft are document metadata (request id, dates, file names), not factual claims, and pass through.
- **Open Records desk:** drafts only. Status stays `PENDING_CLERK_SIGN_OFF` and release stays disallowed until a clerk supplies name, title, and explicit attestation. Optional sign-off file: `python3 open_records_desk.py --clerk-signoff signoff.json`.
- **Receipts:** every receipt is a "Zero-Egress Execution Receipt" (SHA-256 hash record modeled on FRE 902(14)), not a certification. OS egress measurement is recorded separately by the workstation capture tools.
- No SOC 2, ISO 27001, FedRAMP, GovRAMP, NIST 800-171, or CMMC status is claimed anywhere in this suite.

## Hardening & Adversarial Test Coverage

Every suite module is tested against red-team inputs in `adversarial_security_tests.py`, which runs automatically inside `python3 run_reviewer_test_kit.py` while a runtime zero-egress guard blocks `socket.socket`, `socket.create_connection`, and `urllib.request.urlopen` (raising `RuntimeError` on any attempted network call):

- **Citation-or-Strip (`citation_or_strip.py`):** Locks `::meta::` to a strict 7-key allowlist (`Request ID`, `Date`, `Prepared By`, `Authority`, `Status`, `Subject`, `Source Count`) with zero dollar figures or multi-sentence prose allowed; strips/blocks zero-width and bidi control characters (`\u200b`–`\u202e`, etc.); enforces word/number boundary matching so `$50` cannot match `$500` and `202` cannot match `2026`; verifies negation polarity between each claim and its cited source sentence(s); and blocks prompt-injection directives.
- **Model Provenance & MBOM Gate (`mbom_gate.py`):** Normalizes Unicode NFKC, Cyrillic/Greek confusables, leetspeak, and dotted/spaced obfuscation (`Qwеn`, `D33pS33k`, `q.w.e.n`, `B.A.A.I`); scans the first 64 KB of weight files for prohibited-origin binary header/metadata markers (catching renamed GGUF files); blocks 0-byte/truncated weight files; and enforces `..` path-traversal rejection plus `allowed_dir` symlink containment.
- **Tamper-Evident Records Log (`tamper_evident_log.py`):** Rejects duplicate JSON keys on parse, trailing garbage/NUL/CR bytes, and timestamp rollbacks (`TIMESTAMP_ROLLBACK`); supports both external `--expected-head` anchor verification and optional external HMAC-SHA256 checkpoint verification (`--hmac-key-file`) to catch full-chain rewrites.
- **Open Records Desk & Ordinance/Budget Tracker (`open_records_desk.py`, `ordinance_budget_tracker.py`, `suite_common.py`):** Embeds a strict offline Content-Security-Policy meta tag (`default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; script-src 'none'`) in every generated HTML file; escapes all HTML and neutralizes untrusted external URLs, `javascript:`, `data:text/html`, and CSS `@import`; expands PII scrubbing to SSNs (hyphen/space), EINs, DOBs, obfuscated emails, all phone formats, street addresses/PO boxes, ORA `requestText`, and filenames; and cryptographically binds Clerk Sign-Off (`verifiedLetterSha256` + `responsePacketSha256` + `signoffSealSha256`) with `verify_clerk_signoff()` catching any 1-byte post-signoff edit.


## ProofSI v1.2.0 Additions (Modules 7–9 + Gated Update & Local Zero-Leak Learning)

| # | Module / Component | File | Output / Purpose |
|---|---|---|---|
| 7 | Hash-Chained Verifiable Action Ledger | `proof_ledger.py` + `ed25519_pure.py` | `output/proof/proof-ledger.jsonl`, `.head.json`, `.signed-head.json` (Ed25519-signed receipts + Ed25519-signed checkpoint closing the unkeyed rewrite gap) |
| 8 | Fail-Closed Policy Gate & Deepfake-Resistant Approval | `approval_gate.py` + `proof_policy.json` | Default-deny gate for high-consequence actions; Ed25519 device-key approval over bound challenge + nonce + expiry; rejects voice/email/SMS/chat |
| 9 | Offline Audit & Evidence Exporter + Browser Verifier | `evidence_pack.py` + `pdf_min.py` + `verify-receipt.html` | `output/proof/evidence/` (JSON, HTML, stdlib PDF, signed manifest, zero-egress record) + single-file zero-install `verify-receipt.html` |
| — | Signed `updates.proofsisecurity.com` Security-Update Gate | `signed_update_gate.py` | Mode A (operator-approved <=60s window, GET-only, TLS 1.3, `redirect='error'`, `clientVolumesMounted=false`, zero telemetry) & Mode B (True Air-Gap/Sneakernet), 2-of-3 Ed25519 release threshold, monotonic anti-rollback, atomic A/B slot swap |
| — | Local Zero-Leak Learning Loop & IP Firewall | `local_learning_loop.py` | Per-client/per-enclave siloed PII-scrubbed local learning, `PENDING_OPERATOR_APPROVAL` proposals (never self-apply), signed `CONTRACT_PURGE` closeout wipe |
| — | PoSA Receipt Schema | `posa-receipt.v1.json` | Canonical JSON Schema for Proof of Safe Action receipts |

*All framework references state "maps evidence to" or "supports evidence for" — not a certification, audit opinion, or authorization.*
