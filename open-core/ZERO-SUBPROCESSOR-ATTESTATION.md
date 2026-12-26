# Zero-Subprocessor & Zero-Egress Attestation — ProofSI GovCleanRoom v1.2.0

**Publisher:** ProofSI  
**Public Address:** 3171 S 129th E Ave, Ste A #5354, Tulsa, OK 74134  
**Public Email:** hello@proofsisecurity.com  
**Effective Version:** GovCleanRoom v1.2.0 (December 26, 2026)

---

## 1. Plain-Language Attestation

ProofSI GovCleanRoom v1.2.0 executes **100% offline on customer-controlled hardware** using only the Python 3 standard library. During execution:
- **Zero cloud LLM APIs** are called.
- **Zero third-party subprocessors** receive, process, store, or transit customer data.
- **Zero telemetry, analytics, crash reports, cookies, or device identifiers** are collected or transmitted.
- **Zero external Python (`pip`), npm, container, or CDN dependencies** are required at runtime.

## 2. Technical Verification Controls Included in This Kit

1. **Static AST Network-Import Ban:** `suite/run_reviewer_test_kit.py` parses every `.py` file in `suite/` and fails if any module imports `socket`, `urllib`, `http`, `requests`, `ftplib`, `smtplib`, `ssl`, `asyncio`, `xmlrpc`, `telnetlib`, `websocket`, or `aiohttp`.
2. **Runtime Zero-Egress Guard:** All test suites run inside `adversarial_security_tests.runtime_zero_egress_guard()`, which intercepts and fails immediately on any attempted socket or URL call.
3. **Strict Offline HTML CSP:** All generated HTML reports and `verify-receipt.html` enforce `default-src 'none'; connect-src 'none'` with zero external URLs.
4. **Two Contractually Distinct Update Modes (`suite/signed_update_gate.py`):**
   - **Mode A — Gated Update Mode:** Offline fail-closed during all execution. Updates occur only when an operator signs an Ed25519 approval opening a temporary **<= 60-second window** inside a zero-privilege updater with `clientVolumesMounted: false`, performing **GET-only** static pulls exclusively from pinned `https://updates.proofsisecurity.com` (TLS 1.3 policy, `redirect: 'error'`, zero telemetry/cookies/query parameters/client IDs; (standard DNS/TLS/IP transport headers inherent to HTTPS connections to `updates.proofsisecurity.com` still occur during the <=60s window; use Mode B for zero network packets)). Requires **2-of-3 threshold Ed25519 release signatures**, monotonic `sequenceNumber` anti-rollback, SHA-256 payload/SBOM/MBOM verification, and atomic A/B slot swap.
   - **Mode B — True Air-Gap / Sneakernet Mode:** Zero network route. Verifies the identical 2-of-3 Ed25519-signed bundle and SHA-256 SBOM/MBOM from offline physical media.
   - **Offline kit scope:** `suite/signed_update_gate.py` enforces and tests the Mode A/B manifest, signature, anti-rollback, and A/B swap logic **offline** in this kit, consistent with the stdlib-only, zero-network-import guarantee of `suite/`. Live HTTPS fetch runs in the separate zero-privilege host updater once deployed (`updates.proofsisecurity.com` is not live yet).
5. **Local Zero-Leak Learning IP Firewall (`suite/local_learning_loop.py`):** All local learning is 100% per-client/per-enclave siloed, PII-scrubbed, customer-owned, never synced outbound, never self-applied without Ed25519 operator approval, and supports a signed `CONTRACT_PURGE` wipe on closeout.

## 3. Scope & Honest Boundary

This attestation describes the technical architecture and offline test behavior of GovCleanRoom v1.2.0. OS-level network capture on customer workstations is verified separately using customer firewall rules or packet captures. This attestation is **not** a third-party audit report, certification, authorization, or accreditation.
