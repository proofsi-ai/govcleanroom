# ProofSI GovCleanRoom v1.2.0 — Offline Auditor Kit

**Publisher:** ProofSI  
**Public Mailing Address:** 3171 S 129th E Ave, Ste A #5354, Tulsa, OK 74134  
**Public Contact:** hello@proofsisecurity.com  
**Runtime Requirements:** Python 3 standard library only (zero pip packages, zero GPU, zero containers, zero network calls)

> **Honest Evidence Notice:** ProofSI GovCleanRoom v1.2.0 produces offline-verifiable cryptographic records that **map evidence to** listed security and governance controls. This kit is **not** a third-party audit report, certification, authorization, or accreditation.

---

## 3-Step Offline Quickstart

### Step 1 — Run the 1-Command "Tamper Test" (run FIRST, on a freshly extracted kit)
```bash
./run_tamper_test.sh
# or: python3 tamper_test.py
```
1. Verifies the clean Ed25519-signed PoSA receipt and hash-chained ledger (**PASS**).
2. Flips **1 byte** in a temporary copy of the signed PoSA receipt -> immediately caught (**FAIL: RECEIPT_HASH_MISMATCH + LEDGER_SIGNATURE_INVALID**).
3. Flips **1 byte** in a temporary copy of the hash-chained ledger -> immediately caught at the exact broken index (**FAIL: ENTRY_HASH_MISMATCH @ index 1**).
4. Simulates a full-chain unkeyed rewrite (recomputing Module 5 hashes and `.head.json` without the Ed25519 key) -> immediately caught (**FAIL: SIGNED_HEAD_MISMATCH**).
5. Verifies the kit's own sealed Ed25519-signed MBOM/SBOM and Zero-Subprocessor Attestation (**PASS**), then cleans up all temporary files.

Run Step 1 before Step 2: it verifies the sealed manifest, the Zero-Subprocessor Attestation, and 1-byte tamper detection BEFORE the reviewer kit regenerates sample outputs.

### Step 2 — Run the One-Command Reviewer Test Kit (223 checks)
```bash
cd suite
python3 run_reviewer_test_kit.py
```
Run this AFTER Step 1. It regenerates all SAMPLE outputs (so the sealed manifest hashes of those generated files will no longer match afterwards; re-extract the kit to re-run Step 1), runs all positive, negative, and adversarial red-team checks inside `runtime_zero_egress_guard()`, verifies zero network imports, zero PII leaks, and zero forbidden compliance claims, and exits `0` only on 100% PASS.

### Step 3 — Verify a Receipt in 5 Seconds in Any Browser (Zero Install)
Open `verify-receipt.html` directly in any browser (offline, `file://`), drag & drop `suite/output/proof/sample-posa-receipt.json`, paste `suite/output/proof/sample-ledger-public.json`, and click **Verify Offline (5s Check)**. For an ALLOW_WITH_APPROVAL receipt, also paste suite/output/proof/sample-approvers.json into the approver registry box; without it the verifier fails closed with **APPROVAL NOT VERIFIED**. Then click **Simulate 1-Byte Tamper** to watch it turn red immediately.

---

## Two Contractually Distinct Deployment Modes

1. **Mode A — Gated Update Mode:** Offline fail-closed during all execution. Updates require an explicit Ed25519-signed operator approval opening a temporary **<= 60-second window** in a zero-privilege updater with `clientVolumesMounted: false`, performing **GET-only** static pulls exclusively from pinned `https://updates.proofsisecurity.com` (TLS 1.3 policy, `redirect: 'error'`, zero telemetry/cookies/query params/IDs; (standard DNS/TLS/IP transport headers inherent to HTTPS connections to `updates.proofsisecurity.com` still occur during the <=60s window; use Mode B for zero network packets)). Every bundle requires **2-of-3 threshold Ed25519 release signatures**, monotonic `sequenceNumber` anti-rollback, SHA-256 payload/SBOM/MBOM checks, and an atomic A/B slot swap, emitting a signed update-window receipt.
2. **Mode B — True Air-Gap / Sneakernet Mode:** Zero network route. Accepts the identical 2-of-3 Ed25519-signed update bundle and SHA-256 SBOM/MBOM via offline physical media with the exact same verification and atomic A/B slot swap.

**Offline kit scope:** `suite/signed_update_gate.py` enforces and tests the Mode A/B manifest, signature, anti-rollback, and A/B swap logic **offline** in this kit, consistent with the stdlib-only, zero-network-import guarantee of `suite/`. Live HTTPS fetch runs in the separate zero-privilege host updater once deployed (`updates.proofsisecurity.com` is not live yet).

## Local Zero-Leak Learning Loop & IP Firewall

`suite/local_learning_loop.py` learns locally from denied actions, anomaly patterns, red-team findings, and control-mapping gaps strictly from PII-scrubbed, hashed local events:
- **100% per-client / per-enclave siloed** (`clientId` + `enclaveId` isolation enforced).
- **Zero outbound sync** — 100% customer-owned local state.
- Emits deterministic `PENDING_OPERATOR_APPROVAL` proposals (`auto_apply_permitted: false`) that **cannot self-apply** without an explicit Ed25519-signed operator approval receipt.
- Supports a signed **`CONTRACT_PURGE`** operation on contract closeout that wipes all learned state for that client enclave and emits an Ed25519-signed purge receipt.

---

## Kit Contents

- `suite/` — Complete GovCleanRoom v1.2.0 suite (Modules 1–9, `ed25519_pure.py`, `posa-receipt.v1.json`, `signed_update_gate.py`, `local_learning_loop.py`, `verify-receipt.html`, SAMPLE fixtures & outputs)
- `verify-receipt.html` — Single-file zero-install offline browser verifier
- `tamper_test.py` & `run_tamper_test.sh` — 1-command deterministic tamper test
- `signed-mbom-sbom.json`, `signed-mbom-sbom.sig.json`, `kit-release-public.json` — Ed25519-signed SHA-256 file manifest, stdlib-only SBOM, and MBOM provenance policy
- `ZERO-SUBPROCESSOR-ATTESTATION.md` & `zero-subprocessor-attestation.json` — Plain-language + Ed25519-signed Zero-Subprocessor Attestation
- `EVIDENCE-MAPPING.md` & `evidence-mapping.json` — Control-by-control evidence mapping (NIST AI RMF, NIST SP 800-171, NIST SP 800-53, OWASP LLM Top 10, FRE 902(14), CISA Secure by Design)
