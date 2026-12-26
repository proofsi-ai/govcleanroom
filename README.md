# ProofSI GovCleanRoom — Open-Core Offline Auditor & Guard Core

Offline, fail-closed AI governance for public offices. ProofSI GovCleanRoom runs on a local machine with the Python 3 standard library only: no pip packages, no GPU, no containers, and no network calls. It produces Ed25519-signed receipts and a hash-chained ledger that an auditor can verify offline, plus a zero-install browser verifier.

**Publisher:** ProofSI  
**Public mailing address:** 3171 S 129th E Ave, Ste A #5354, Tulsa, OK 74134  
**Contact:** hello@proofsisecurity.com · security@proofsisecurity.com  
**Website:** https://proofsisecurity.com

> **Honest evidence notice:** ProofSI GovCleanRoom produces offline-verifiable records that **map evidence to** listed security and governance controls. It is not a third-party audit, certification, authorization, or accreditation.

## Independent website security grades

[![Qualys SSL Labs: A+](https://img.shields.io/badge/Qualys_SSL_Labs-A%2B-2ea44f?style=flat-square)](https://www.ssllabs.com/ssltest/analyze.html?d=proofsisecurity.com)
[![SecurityHeaders.com: A+](https://img.shields.io/badge/SecurityHeaders.com-A%2B-2ea44f?style=flat-square)](https://securityheaders.com/?q=https%3A%2F%2Fproofsisecurity.com&followRedirects=on)
[![MDN HTTP Observatory: A+ (145/100)](https://img.shields.io/badge/MDN_HTTP_Observatory-A%2B_(145%2F100)-2ea44f?style=flat-square)](https://developer.mozilla.org/en-US/observatory/analyze?host=proofsisecurity.com)


<sub>Independent scans of proofsisecurity.com. Grades describe the public website's TLS and HTTP security headers, not a certification of the software. · ProofSI · 3171 S 129th E Ave, Ste A #5354, Tulsa, OK 74134 · security@proofsisecurity.com</sub>

## Licensing (open core)

- **Open core — Apache-2.0.** The Offline Auditor & Guard Core in this repository (the `open-core/` directory, derived from the frozen ProofSI GovCleanRoom v1.2.0-rc1 Offline Auditor Kit) is licensed under the Apache License 2.0. See [`LICENSE`](LICENSE).
- **ProofSI Desktop — commercial license.** ProofSI Desktop is a separate commercial product and is **not** included in this repository. Contact hello@proofsisecurity.com for commercial licensing.

## What is in this repository

| Path | Contents |
|---|---|
| `open-core/` | Open-core source: citation-or-strip checker, MBOM origin/license/hash gate, Ed25519 receipts, hash-chained tamper-evident ledger, approval gate, signed update gate, adversarial security tests, offline browser verifier, synthetic sample data |
| `open-core/suite/run_reviewer_test_kit.py` | Reviewer test kit (chains the trust-pack and prototype checks) |
| `open-core/run_tamper_test.sh` | 1-command offline tamper test |
| `tests/` | pytest unit tests for the open core |
| `fuzz/` | Atheris coverage-guided fuzz harness for the citation checker, Ed25519 verifier, strict JSON loader, and MBOM gate |
| `.clusterfuzzlite/` | ClusterFuzzLite build configuration (builder image pinned by digest) |
| `release-keys/` | Public key used to sign release archives |

The open-core source snapshot is derived from the frozen v1.2.0-rc1 kit. Publisher branding in the snapshot was normalized to ProofSI only, so the snapshot's manifest is re-signed with a dedicated open-core key (`open-core/kit-release-public.json`). The frozen release zip below is unchanged and keeps its original signature and checksum.

## Download the frozen release

- Offline Auditor Kit: [GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip](https://github.com/proofsi-ai/govcleanroom/releases/download/v1.2.0-rc1/GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip) (also at https://proofsisecurity.com/downloads/GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip)
- Checksum file: [GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip.sha256](https://github.com/proofsi-ai/govcleanroom/releases/download/v1.2.0-rc1/GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip.sha256)
- Release page: https://github.com/proofsi-ai/govcleanroom/releases/tag/v1.2.0-rc1

## Verify the download (SHA-256)

Expected SHA-256:

```
8a1b25d182a45da6f3eff50b0b4ca0199aed5be45c44f8051303c7cf8ee529f2
```

```bash
sha256sum -c GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip.sha256
# macOS:   shasum -a 256 GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip
# Windows: certutil -hashfile GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip SHA256
```

The printed hash must match the expected SHA-256 above. If it does not, do not run the kit.

## Verify the release signature

The v1.2.0-rc1 kit archive also has a detached OpenPGP signature:
[GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip.asc](https://github.com/proofsi-ai/govcleanroom/releases/download/v1.2.0-rc1/GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip.asc).

Public key: [`release-keys/proofsi-release-signing-key.asc`](release-keys/proofsi-release-signing-key.asc)
Fingerprint: `B92A E804 7100 4028 D160 5BA6 CA53 B34B AF93 1384`
Signer: ProofSI Release Signing <security@proofsisecurity.com>

```bash
gpg --import release-keys/proofsi-release-signing-key.asc
gpg --verify GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip.asc GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip
```

Confirm the fingerprint printed by GnuPG matches the fingerprint above before trusting the signature.

## Run the open core offline

```bash
git clone https://github.com/proofsi-ai/govcleanroom.git
cd govcleanroom/open-core

# 1. Tamper test, run first on a fresh copy
./run_tamper_test.sh

# 2. Reviewer test kit, run after the tamper test
cd suite && python3 run_reviewer_test_kit.py
```

The tamper test confirms the clean Ed25519-signed receipt and hash-chained ledger pass, then flips 1 byte in temporary copies and confirms each change is caught. It also verifies the signed manifest and attestation, then removes its temporary files.

Run the tamper test before the reviewer kit. The reviewer kit regenerates sample outputs, so use a fresh copy before running the tamper test again.

## Run the unit tests

```bash
python3 -m pip install pytest
python3 -m pytest -q tests
```

## Verify a receipt in the browser

Open `open-core/verify-receipt.html` directly from disk, or use the hosted verifier at https://proofsisecurity.com/verify. Drop in `open-core/suite/output/proof/sample-posa-receipt.json`, paste `open-core/suite/output/proof/sample-ledger-public.json`, and click **Verify Offline (5s Check)**. Then click **Simulate 1-Byte Tamper** to see verification fail.

## Contributing and security

- Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Code of conduct: [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- Security policy: [`SECURITY.md`](SECURITY.md) · https://proofsisecurity.com/security-policy
- Report a vulnerability: security@proofsisecurity.com

## Links

- Website: https://proofsisecurity.com
- Offline receipt verifier: https://proofsisecurity.com/verify
- Break ProofSI Arena: https://proofsisecurity.com/challenge
- Security policy: https://proofsisecurity.com/security-policy

---

ProofSI · 3171 S 129th E Ave, Ste A #5354, Tulsa, OK 74134 · hello@proofsisecurity.com · security@proofsisecurity.com
