#!/usr/bin/env python3
"""Atheris coverage-guided fuzz harness for the ProofSI GovCleanRoom open-core parsers.

Targets (all stdlib, offline):
  * citation_or_strip.check_claim / check_report  - untrusted draft claim text
  * ed25519_pure.verify                          - untrusted public key, message, signature bytes
  * tamper_evident_log._strict_loads             - untrusted JSON with duplicate-key rejection
  * mbom_gate.prohibited_hits                    - untrusted model names

Run locally (requires atheris and a clang-built libFuzzer runtime):
  python3 fuzz/fuzz_open_core.py -max_total_time=60

Atheris is detected by OpenSSF Scorecard through the "import atheris" line below.
"""
from __future__ import annotations

import sys
from pathlib import Path

import atheris

if getattr(sys, "frozen", False):
    # PyInstaller bundle built by ClusterFuzzLite: suite modules are frozen in and
    # bundled sample data (if any) lives under sys._MEIPASS.
    SUITE = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent)) / "open-core" / "suite"
else:
    ROOT = Path(__file__).resolve().parents[1]
    SUITE = ROOT / "open-core" / "suite"
sys.path.insert(0, str(SUITE))

with atheris.instrument_imports():
    import citation_or_strip
    import ed25519_pure
    import mbom_gate
    import tamper_evident_log

DOCS = citation_or_strip.load_sources(SUITE / "sample_data" / "ora_sources")


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    choice = fdp.ConsumeIntInRange(0, 3)
    if choice == 0:
        text = fdp.ConsumeUnicodeNoSurrogates(4096)
        result = citation_or_strip.check_claim(text, DOCS)
        assert result["status"] in ("KEPT", "STRIPPED")
        report = citation_or_strip.check_report(text, DOCS)
        assert isinstance(report, dict)
    elif choice == 1:
        pub = fdp.ConsumeBytes(32)
        sig = fdp.ConsumeBytes(64)
        msg = fdp.ConsumeBytes(512)
        assert ed25519_pure.verify(pub, msg, sig) in (True, False)
    elif choice == 2:
        text = fdp.ConsumeUnicodeNoSurrogates(4096)
        try:
            tamper_evident_log._strict_loads(text)
        except (ValueError, RecursionError):
            pass
    else:
        text = fdp.ConsumeUnicodeNoSurrogates(1024)
        hits = mbom_gate.prohibited_hits(text)
        assert isinstance(hits, list)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
