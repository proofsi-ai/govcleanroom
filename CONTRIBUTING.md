# Contributing to ProofSI GovCleanRoom (Open-Core)

Thank you for helping improve the ProofSI open-core Offline Auditor & Guard Core.

## How contributions work

- Contributions are made through **GitHub pull requests** against the `main` branch.
- `main` is protected: changes land through pull requests, and the automated checks (pytest, CodeQL, OpenSSF Scorecard) must pass.
- A maintainer reviews each pull request before merging. Please keep each pull request focused on one change.
- By submitting a contribution, you agree that it is licensed under the **Apache License 2.0** (see `LICENSE`), as described in section 5 of that license.

## Requirements for acceptable contributions

1. **Offline only.** Code in `open-core/` must keep working with the Python 3 standard library and must not import network libraries (`socket`, `urllib`, `http`, `requests`, `ssl`, and similar). The reviewer kit checks this.
2. **Tests.** Add or update tests in `tests/` for any behavior change, and make sure the full suite passes:
   ```bash
   python3 -m pip install pytest
   python3 -m pytest -q tests
   ```
   Also run the offline tamper test on a freshly extracted tree:
   ```bash
   cd open-core && ./run_tamper_test.sh
   ```
3. **Signed manifest.** If you change files inside `open-core/` that are listed in `open-core/signed-mbom-sbom.json`, say so in the pull request. Maintainers refresh and re-sign the manifest at release time.
4. **No secrets or real personal data.** Use only the synthetic sample data in the repository.
5. **Branding.** Public files use ProofSI branding only: ProofSI, proofsisecurity.com, hello@proofsisecurity.com, security@proofsisecurity.com, and 3171 S 129th E Ave, Ste A #5354, Tulsa, OK 74134.
6. **Honest claims.** Do not add wording that describes ProofSI output as a third-party audit, certification, authorization, or accreditation.

## Reporting bugs and security issues

- Bugs and feature requests: open a GitHub issue at https://github.com/proofsi-ai/govcleanroom/issues
- Security vulnerabilities: email **security@proofsisecurity.com** instead of opening a public issue. See `SECURITY.md`.

## Scope

This repository contains the open-core Offline Auditor & Guard Core. ProofSI Desktop is a separate commercial product and is not part of this repository.
