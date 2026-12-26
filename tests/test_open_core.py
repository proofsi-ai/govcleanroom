"""pytest unit tests for the ProofSI GovCleanRoom open-core Offline Auditor & Guard Core.

Run from the repository root:  python3 -m pytest -q tests
The end-to-end checks run on a temporary copy so regenerated sample outputs never
change the working tree or the signed manifest.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "open-core"
SUITE = CORE / "suite"
sys.path.insert(0, str(SUITE))

import citation_or_strip  # noqa: E402
import ed25519_pure  # noqa: E402
import mbom_gate  # noqa: E402


@pytest.fixture()
def core_copy(tmp_path: Path) -> Path:
    dst = tmp_path / "open-core"
    shutil.copytree(CORE, dst, ignore=shutil.ignore_patterns("__pycache__"))
    return dst


def test_ed25519_sign_and_verify_roundtrip():
    seed, pub = ed25519_pure.generate_keypair()
    msg = b"proofsi open-core test message"
    sig = ed25519_pure.sign(seed, msg)
    assert ed25519_pure.verify(pub, msg, sig)


def test_ed25519_rejects_modified_message_and_signature():
    seed, pub = ed25519_pure.generate_keypair()
    sig = ed25519_pure.sign(seed, b"original")
    assert not ed25519_pure.verify(pub, b"modified", sig)
    bad = bytearray(sig)
    bad[0] ^= 0x01
    assert not ed25519_pure.verify(pub, b"original", bytes(bad))


def test_ed25519_rejects_wrong_public_key():
    seed, _ = ed25519_pure.generate_keypair()
    _, other_pub = ed25519_pure.generate_keypair()
    sig = ed25519_pure.sign(seed, b"message")
    assert not ed25519_pure.verify(other_pub, b"message", sig)


def test_mbom_gate_flags_prohibited_origin_models():
    assert "Qwen" in mbom_gate.prohibited_hits("Qwen2.5-3B-Instruct")
    assert mbom_gate.prohibited_hits("DeepSeek-R1-Distill")
    assert mbom_gate.prohibited_hits("NVIDIA Nemotron") == []


def test_citation_or_strip_strips_unsupported_figure():
    docs = citation_or_strip.load_sources(SUITE / "sample_data" / "ora_sources")
    result = citation_or_strip.check_claim("The fee is $999,999 per page.", docs)
    assert result["status"] == "STRIPPED"


def test_citation_or_strip_keeps_verbatim_source_sentence():
    docs = citation_or_strip.load_sources(SUITE / "sample_data" / "ora_sources")
    sentence = docs[0]["sentences"][0]["text"]
    result = citation_or_strip.check_claim(sentence, docs)
    assert result["status"] == "KEPT"


def test_suite_has_no_network_imports():
    import ast
    banned = {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "ssl", "asyncio", "xmlrpc", "telnetlib", "websocket", "aiohttp"}
    offenders = []
    for py in sorted(SUITE.glob("*.py")):
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module.split(".")[0]]
            for n in names:
                if n in banned:
                    offenders.append(f"{py.name}:{n}")
    assert offenders == []


def test_tamper_test_passes_on_fresh_copy(core_copy: Path):
    proc = subprocess.run([sys.executable, "tamper_test.py"], cwd=core_copy, capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "5/5 PASS" in proc.stdout


def test_reviewer_test_kit_passes_on_fresh_copy(core_copy: Path):
    proc = subprocess.run([sys.executable, "run_reviewer_test_kit.py"], cwd=core_copy / "suite", capture_output=True, text=True, timeout=600)
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]
    assert "223/223 checks passed" in proc.stdout


def test_public_branding_is_proofsi_only():
    hits = []
    for p in ROOT.rglob("*"):
        if not p.is_file() or ".git" in p.parts or "__pycache__" in p.parts:
            continue
        try:
            text = p.read_text(encoding="utf-8").lower()
        except (UnicodeDecodeError, OSError):
            continue
        if ("co" + "uch") in text or ("roe" + "che") in text:
            hits.append(str(p.relative_to(ROOT)))
    assert hits == []
