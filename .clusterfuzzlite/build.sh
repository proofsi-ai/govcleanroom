#!/bin/bash -eu
# ClusterFuzzLite build script for the ProofSI GovCleanRoom open-core Atheris harness.
pip3 install --require-hashes -r $SRC/govcleanroom/fuzz/requirements-fuzz.txt
compile_python_fuzzer $SRC/govcleanroom/fuzz/fuzz_open_core.py
