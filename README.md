# ProofSI GovCleanRoom v1.2.0-rc1

Offline, fail-closed AI governance for public offices. ProofSI GovCleanRoom runs on a local machine with the Python 3 standard library only: no pip packages, no GPU, no containers, and no network calls. It produces Ed25519-signed receipts and a hash-chained ledger that an auditor can verify offline, plus a zero-install browser verifier.

**Publisher:** ProofSI  
**Public mailing address:** 3171 S 129th E Ave, Ste A #5354, Tulsa, OK 74134  
**Contact:** hello@proofsisecurity.com · security@proofsisecurity.com  
**Website:** https://proofsisecurity.com

> **Honest evidence notice:** ProofSI GovCleanRoom produces offline-verifiable records that **map evidence to** listed security and governance controls. It is not a third-party audit, certification, authorization, or accreditation.

This repository is the public release page for the frozen **v1.2.0-rc1** Offline Auditor Kit. The kit itself is published as a release asset, not as files in this repository, so the sealed archive stays byte-for-byte identical to the published checksum.

## Download

- Offline Auditor Kit: [GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip](https://github.com/proofsi-ai/govcleanroom/releases/download/v1.2.0-rc1/GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip) (also at https://proofsisecurity.com/downloads/GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip)
- Checksum file: [GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip.sha256](https://github.com/proofsi-ai/govcleanroom/releases/download/v1.2.0-rc1/GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip.sha256)
- Release page: https://github.com/proofsi-ai/govcleanroom/releases/tag/v1.2.0-rc1

## Verify the download (SHA-256)

Expected SHA-256:

```
8a1b25d182a45da6f3eff50b0b4ca0199aed5be45c44f8051303c7cf8ee529f2
```

One command, after downloading the zip into the current folder:

```bash
sha256sum -c GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip.sha256
# or: sha256sum GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip
# macOS:   shasum -a 256 GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip
# Windows: certutil -hashfile GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip SHA256
```

The printed hash must match the expected SHA-256 above. If it does not, do not run the kit.

## Run the kit offline

```bash
unzip GovCleanRoom-v1.2.0-rc1-Offline-Auditor-Kit.zip
cd GovCleanRoom-v1.2.0-Offline-Auditor-Kit

# 1. Tamper test, run first on a freshly extracted kit
./run_tamper_test.sh

# 2. Reviewer test kit, run after the tamper test
cd suite && python3 run_reviewer_test_kit.py
```

The tamper test confirms the clean Ed25519-signed receipt and hash-chained ledger pass, then flips 1 byte in temporary copies and confirms each change is caught. It also verifies the kit's own signed manifest and attestation, then removes its temporary files.

Run the tamper test before the reviewer kit. The reviewer kit regenerates sample outputs, so re-extract the kit before running the tamper test again.

## Verify a receipt in the browser

Extract the kit and open `verify-receipt.html` directly from disk, or use the hosted verifier at https://proofsisecurity.com/verify. Drop in `suite/output/proof/sample-posa-receipt.json`, paste `suite/output/proof/sample-ledger-public.json`, and click **Verify Offline (5s Check)**. Then click **Simulate 1-Byte Tamper** to see verification fail.

## Links

- Website: https://proofsisecurity.com
- Offline receipt verifier: https://proofsisecurity.com/verify
- Break ProofSI Arena: https://proofsisecurity.com/challenge
- Security policy: https://proofsisecurity.com/security-policy
- Report a vulnerability: security@proofsisecurity.com

---

ProofSI · 3171 S 129th E Ave, Ste A #5354, Tulsa, OK 74134 · hello@proofsisecurity.com · security@proofsisecurity.com
