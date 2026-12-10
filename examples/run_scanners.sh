#!/bin/sh
# Run the conformance harness against locally installed scanners and build the matrix.
# Requires trivy and/or grype on PATH (with their vulnerability databases downloaded).
set -eu
mkdir -p results
vex-conformance run --tool reference --out results/reference.json
vex-conformance run --tool trivy --out results/trivy.json -v
vex-conformance run --tool grype --out results/grype.json -v
vex-conformance matrix results/*.json --md results/matrix.md --failures-only
