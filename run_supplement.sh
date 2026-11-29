#!/bin/sh
# Runs the targeted evidence and certificate experiments on the shipped corpus.
set -eu
cd "$(dirname "$0")"
mkdir -p results
temp=$(mktemp -d results/.supplement.XXXXXX)
trap 'rm -rf "$temp"' EXIT
node experiments/check_reference.js > "$temp/reference_validation.json"
mv "$temp/reference_validation.json" results/reference_validation.json
node experiments/benchmark_certificates.js > "$temp/certificate_benchmark.json"
mv "$temp/certificate_benchmark.json" results/certificate_benchmark.json
if [ "$#" -gt 0 ]; then
    python3 experiments/check_external_pdp.py "$1" > "$temp/authzforce_validation.json"
    mv "$temp/authzforce_validation.json" results/authzforce_validation.json
    node experiments/write_external_evidence.js
fi
if command -v dot >/dev/null 2>&1; then
    node experiments/render_figure2.js
    node experiments/render_nested_diagnosis.js
fi
