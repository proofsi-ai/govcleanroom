# ProofSI GovCleanRoom v1.2.0 — Control Evidence Mapping

**Publisher:** ProofSI  
**Public Address:** 3171 S 129th E Ave, Ste A #5354, Tulsa, OK 74134  
**Public Email:** hello@proofsisecurity.com

> **Important Scope Notice:** Every row below describes how ProofSI GovCleanRoom v1.2.0 artifacts **map evidence to** or **support evidence for** the listed controls (or are **modeled on** FRE 902(14)). ProofSI holds **no** third-party certification, audit opinion, authorization, or accreditation for any framework listed.

| Framework | Controls | Relationship | ProofSI Modules & Artifacts | How Evidence Maps |
|---|---|---|---|---|
| **NIST AI RMF 1.0** | GOVERN 1.4, GOVERN 4.1, MAP 1.5, MEASURE 2.5, MANAGE 2.2, MANAGE 4.1 | maps evidence to | Module 3 (mbom_gate.py), Module 7 (proof_ledger.py), Module 8 (approval_gate.py), local_learning_loop.py | Binds model provenance decisions, AI recommendations, default-deny policy verdicts, cryptographic human approvals, and verified executions into an offline-auditable ledger with automatic divergence detection and human-gated local learning proposals. |
| **NIST SP 800-171 Rev. 3** | 03.01.01 (Account/Access Enforcement), 03.03.01 (System Auditing), 03.03.08 (Protection of Audit Information), 03.04.01 (Baseline Configuration / Integrity) | maps evidence to | Module 5 (tamper_evident_log.py), Module 7 (proof_ledger.py), Module 8 (approval_gate.py), signed_update_gate.py | Enforces default-deny action gating, protects audit logs against unauthorized modification via SHA-256 hash chaining plus Ed25519-signed checkpoints, and enforces 2-of-3 Ed25519 threshold-signed anti-rollback updates with atomic A/B slot swap. |
| **NIST SP 800-53 Rev. 5** | AU-9 (Protection of Audit Information), AU-10 (Non-Repudiation), AC-3 (Access Enforcement), AU-2 / AU-3 / AU-12 | maps evidence to | Module 7 (proof_ledger.py), Module 8 (approval_gate.py), Module 9 (evidence_pack.py) | Provides cryptographic non-repudiation via Ed25519 device-key signatures over bound action challenges, tamper-evident hash chains with signed checkpoints, and reviewer-verifiable offline evidence bundles. |
| **OWASP Top 10 for LLM Applications** | LLM01 (Prompt Injection), LLM02 (Sensitive Information Disclosure), LLM06 (Excessive Agency), LLM09 (Misinformation) | supports evidence for | Module 4 (citation_or_strip.py), Module 8 (approval_gate.py), suite_common.py (scrub_pii), local_learning_loop.py | Mitigates excessive agency and prompt-injection escalation via default-deny cryptographic human gating (rejecting voice/email/chat spoofing), strips unverified claims against source documents, and scrubs PII prior to logging or local learning. |
| **Federal Rules of Evidence (FRE 902(14))** | FRE 902(14) — Certified Data Copied from an Electronic Device, Storage Medium, or File | modeled on | suite_common.py (make_receipt), Module 7 (proof_ledger.py), verify-receipt.html | Records deterministic SHA-256 input/output hashes and Ed25519 signatures so any third party can independently verify the cryptographic integrity of unaltered electronic copies (supporting a qualified person's FRE 902(14) certification) offline in 5 seconds. |
| **CISA Secure by Design** | Secure Defaults, Intrusion Evidence, Radical Transparency | maps evidence to | Module 2 (run_reviewer_test_kit.py), Module 7-9, tamper_test.py, signed_update_gate.py | Ships default-deny fail-closed gates, zero third-party subprocessors, one-command offline tamper testing, and transparent zero-install browser receipt verification. |

**Cryptography note:** `ed25519_pure.py` is a pure-Python standard-library RFC 8032 implementation and is **not** a FIPS 140-3 validated cryptographic module. Receipt verification proves cryptographic integrity of the signed record; it does not by itself establish court admissibility.

Machine-readable copy: `evidence-mapping.json`.
