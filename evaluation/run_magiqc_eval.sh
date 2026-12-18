#!/usr/bin/env bash
# Usage: evaluation/run_magiqc_eval.sh [XMSS_ALGO] [REPS] [--classical-tls]
set -euo pipefail

cd "$(dirname "$0")/.."
XMSS="${1:-XMSS-SHA2_16_256}"
REPS="${2:-8}"
TLS_FLAG="${3:-}"
ROUNDS=10

cp config.json config.json.bak
trap 'mv config.json.bak config.json' EXIT

python evaluation/bench_commitment.py

for variant in magiq magiqc; do
    python evaluation/bench_table1.py --xmss "$XMSS" --reps "$REPS" \
        --rounds "$ROUNDS" --variant "$variant" $TLS_FLAG
    MAGIQ_VARIANT="$variant" python evaluation/bw_harness.py "$ROUNDS" 0 1
done

python evaluation/compare_variants.py
