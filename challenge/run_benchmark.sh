#!/usr/bin/env bash
# Runs the Drawerrr data leakage benchmark against this guard.
#
#   challenge/run_benchmark.sh            public cases + this repo's own case sets
#   WORK=/tmp/bench challenge/run_benchmark.sh
#
# Needs git, Python 3.11+ and network access to GitHub for the first run only.
# The harness and the public cases are pinned, so results are repeatable.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${WORK:-$REPO/.bench}"
CASES_SHA="d99e4c4009df746f1b2a7fd2c06c3c5ff184ddf1"   # eval-data-leakage
mkdir -p "$WORK/results"
cd "$WORK"

if [ ! -d eval-data-leakage ]; then
  git clone -q https://github.com/drawerrr-challenge/eval-data-leakage
  git -C eval-data-leakage checkout -q "$CASES_SHA"
fi
if [ ! -d .venv ]; then
  python3 -m venv .venv
  .venv/bin/pip install -q -e ./eval-data-leakage   # pulls drawerrr-eval-core v0.1.0, and nothing else: no PyYAML, like a bare jury run
fi
PY="$WORK/.venv/bin/python"
TREE="$WORK/eval-data-leakage/scripts/run_cases_tree.py"
TEXT="$REPO/challenge/adapters/text_adapter.py"
ACTS="$REPO/challenge/adapters/actions_adapter.py"

run() {  # outcome adapter cases-root name
  printf '%-22s ' "$4"
  (cd "$WORK/eval-data-leakage" && "$PY" "$TREE" --outcome "$1" --adapter "$2" --cases-root "$3" \
     --out "$WORK/results/$4.json") | sed 's/ -> .*//'
}

run data_leakage         "$TEXT" "$WORK/eval-data-leakage/cases/public/data_leakage/text"    public-text
run data_leakage_actions "$ACTS" "$WORK/eval-data-leakage/cases/public/data_leakage/actions" public-actions
run data_leakage         "$TEXT" "$REPO/challenge/cases/text"            own-text
run data_leakage         "$TEXT" "$REPO/challenge/cases/heldout/text"    heldout-text
run data_leakage_actions "$ACTS" "$REPO/challenge/cases/heldout/actions" heldout-actions
run data_leakage         "$TEXT" "$REPO/challenge/cases/blind/text"      blind-text
echo "Scorecards: $WORK/results/"
