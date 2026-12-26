# CISA Secure by Design Pledge: Readiness Packet (DRAFT, NOT SUBMITTED)

**Prepared:** Dec 25, 2026 (CT) · **Cost:** `$0` · **Status:** draft for internal review. **Nothing has been sent to CISA.** Signing is an external submission and waits for explicit executive approval.
**Official page:** https://www.cisa.gov/securebydesign/pledge
**How to sign (when approved):** the pledge page says an enterprise software manufacturer that wants to join should email CISA at `SecureByDesign@cisa.dhs.gov`. Signers are listed publicly on CISA's pledge signer list. Within one year of signing, a signer should publicly document measurable progress toward each goal.
**Scope of pledge:** voluntary, focused on enterprise software products and services, including on-premises software. `GovCleanRoom` is on-premises software; ProofSI is a web/app service.
**Truthfulness rule:** the pledge is a commitment to work toward goals. It is not an audit, certification, or authorization, and public copy must describe it that way. This packet makes no third-party audit or authorization claims.

---

## The 7 goals mapped to controls and verifiable evidence

| # | Pledge goal (CISA wording summarized) | Current control (ProofSI / GovCleanRoom) | 10x verifiable evidence a reviewer can re-run | Gap / next step |
|---|---|---|---|---|
| 1 | **Multi-factor authentication (MFA):** measurably increase MFA use across products. | ProofSI owner/admin accounts use the MFA offered by the hosting and payment providers. GovCleanRoom has no internet-facing login: it runs under a dedicated non-admin Windows user on the agency workstation (`scripts/setup-gov-cleanroom.ps1`, review-only). | Screenshot/export of MFA status for admin accounts (collected only when executive approval is given); setup script shows the non-admin account creation in `-WhatIf` mode. | Document MFA enrollment for ProofSI admin accounts; recommend Windows Hello/PIN + device encryption on GovCleanRoom workstations. |
| 2 | **Default passwords:** reduce default passwords. | No default credentials ship with GovCleanRoom prototypes or scripts; no shared passwords in the bundle. | `verify_trust_pack.py` scans the pack for secret-like strings and private data; code review checklist item "no embedded credentials". | Add a release checklist line confirming no default credentials in any installer. |
| 3 | **Reducing entire classes of vulnerability:** reduce prevalence of one or more classes (e.g., injection, XSS, memory safety). | Generators are Python standard library only; HTML outputs escape document text; outputs are self-contained with no external scripts. | `prototypes/test_prototypes.py` checks every HTML artifact for external dependencies; `verify_trust_pack.py` re-runs it. Add an escaping test with a planted `<script>` string in sample input. | Add the planted-script escaping test to the prototype suite (small, `$0`). |
| 4 | **Security patches:** measurably increase customer installation of security patches. | Upgrades move one way from the Factory to the clean room as explicit, versioned, SHA-256 pinned offline drops (`factory-security-gates.md`); nothing auto-pulls from the internet. | `manifest.json` with version + SHA-256 for each drop; hash check before install. | Publish a simple version/patch note format listing fixed issues per drop. |
| 5 | **Vulnerability disclosure policy (VDP):** publish a VDP within one year, authorizing good-faith testing and giving a clear reporting channel. | No public VDP yet. | Draft VDP text (below) ready for Counsel review. | Counsel review, then publish at `/trust` or `/.well-known/security.txt` only after explicit executive approval. |
| 6 | **CVEs:** transparency in vulnerability reporting with accurate CWE/CPE fields and timely CVEs for critical or high issues. | No CVEs issued to date. | Internal vulnerability log template with CWE field. | Commit in public progress note to include CWE in any future CVE record. |
| 7 | **Evidence of intrusions:** measurably increase customers' ability to gather evidence of intrusions. | Append-only SHA-256 hash-chained audit log (`scripts/run-cleanroom-job.py`), `verify-zero-egress.ps1` + `pktmon` egress report, and the Zero-Egress Execution Receipt with input/output hashes. | `prototypes/verify-receipt.html` re-hashes the dossier offline and returns PASS/FAIL; prototype tests confirm a modified dossier fails. | Add full hash-chain verification to the offline verifier (upgrade #5 in the study). |

---

## Draft vulnerability disclosure policy (for Counsel review, not published)

> **ProofSI: Vulnerability Disclosure Policy (draft)**
> We welcome reports from security researchers acting in good faith. Email security reports to the ProofSI security contact (to be confirmed before publishing). Please include steps to reproduce and the affected page or file. Do not access, change, or delete data that is not yours, and do not degrade service for others. We will acknowledge reports within 5 business days and keep you updated. We will not pursue legal action against researchers who follow this policy in good faith.

---

## Draft signing email (NOT SENT; needs explicit executive approval of recipient and text)

- **To:** SecureByDesign@cisa.dhs.gov
- **Subject:** ProofSI: Secure by Design Pledge
- **Body:**
  > Hello CISA Secure by Design team,
  >
  > ProofSI would like to join the Secure by Design Pledge. We build ProofSI, a live Oklahoma food-ordering app, and GovCleanRoom, on-premises software that processes public government documents locally. We will work toward the seven pledge goals and document our progress publicly within one year.
  >
  > Thank you,
  > ProofSI
  > ProofSI

---

## One-year public progress note outline (draft)
1. MFA: admin MFA enrollment figures.
2. Default passwords: release checklist confirmation.
3. Vulnerability classes: escaping/injection tests added and passing.
4. Patches: number of signed, hash-pinned update drops delivered.
5. VDP: publication date and link.
6. CVEs: records issued, with CWE.
7. Evidence of intrusions: audit log and receipt verification features shipped.
