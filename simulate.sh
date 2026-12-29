#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
python3 tests.py
mkdir -p results
out=$(mktemp -d results/run-XXXXXX)
python3 vm1-kali/run.py --out "$out/events.jsonl" > "$out/progress.txt"
python3 vm3-wazuh/verify.py "$out/events.jsonl" "$out/check.csv"
python3 vm3-wazuh/evaluate.py "$out/check.csv" > "$out/metrics.csv"
echo "$out"
