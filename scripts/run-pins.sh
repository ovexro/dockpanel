#!/usr/bin/env bash
# Run the source-only regression pins locally, the same set CI runs.
# The exclusion list is READ FROM the CI workflow, never restated here.
set -u
cd "$(dirname "$0")/.." || exit 1
# A git hook exports GIT_DIR etc.; pins that build scratch repos must not inherit them.
unset $(git rev-parse --local-env-vars)

WF=.github/workflows/regression-pins.yml
EXCL=$(grep -oE '[a-z0-9|.-]+\) continue ;;' "$WF" | sed 's/) continue ;;//' | tr '|' '\n')
[ -n "$EXCL" ] || { echo "run-pins: no exclusion list read from $WF" >&2; exit 1; }

LOG=$(mktemp) || exit 1
trap 'rm -f "$LOG"' EXIT
ran=0
broke=()
for s in tests/*-pin-e2e.sh; do
  grep -qxF -- "$(basename "$s")" <<< "$EXCL" && continue
  if ! bash "$s" >"$LOG" 2>&1; then
    broke+=("$(basename "$s")")
    echo "── $s FAILED"
    grep -aE '✗|✘|passed|PASS|FAIL' "$LOG" | tail -15
  fi
  ran=$((ran + 1))
done

echo "ran $ran source-only pin suites"
if [ "$ran" -lt 30 ]; then
  echo "run-pins: only $ran suites ran, the enumeration is wrong" >&2
  exit 1
fi
if [ "${#broke[@]}" -ne 0 ]; then
  echo "run-pins: ${#broke[@]} suite(s) failed: ${broke[*]}" >&2
  exit 1
fi
