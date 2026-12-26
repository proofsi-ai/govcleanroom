#!/bin/bash -eu
# ClusterFuzzLite build script for the ProofSI GovCleanRoom open-core Atheris harness.
pip3 install --require-hashes -r $SRC/govcleanroom/fuzz/requirements-fuzz.txt
# Make the open-core suite modules importable so PyInstaller bundles them.
export PYTHONPATH="$SRC/govcleanroom/open-core/suite:${PYTHONPATH:-}"
compile_python_fuzzer $SRC/govcleanroom/fuzz/fuzz_open_core.py \
    --paths "$SRC/govcleanroom/open-core/suite" \
    --hidden-import citation_or_strip \
    --hidden-import ed25519_pure \
    --hidden-import mbom_gate \
    --hidden-import tamper_evident_log \
    --hidden-import suite_common \
    --add-data "$SRC/govcleanroom/open-core/suite/sample_data:open-core/suite/sample_data"
