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

# CI runs the pins under gawk; mawk reads escapes in `awk -v` differently, so a
# pin can be green under it and red on CI. Point DP_GAWK_BIN at a dir holding a
# gawk named `awk` on boxes whose default awk is something else.
[ -n "${DP_GAWK_BIN:-}" ] && PATH="$DP_GAWK_BIN:$PATH"
case $(awk --version 2>/dev/null) in
  'GNU Awk'*) ;;
  *) echo "run-pins: awk is not GNU Awk; install gawk or set DP_GAWK_BIN" >&2; exit 1 ;;
esac

suites=()
for s in tests/*-pin-e2e.sh; do
  grep -qxF -- "$(basename "$s")" <<< "$EXCL" || suites+=("$s")
done
if [ "${#suites[@]}" -lt 30 ]; then
  echo "run-pins: only ${#suites[@]} suites found, the enumeration is wrong" >&2
  exit 1
fi

# The suites only read the tree (scratch work goes to their own mktemp dirs), so
# they run in parallel. A suite that writes a tracked file, even to restore it
# afterwards, lets a neighbour read it half-written, so that fails the run (below).
# Each worker reports a failure in a single write.
run_one() {
  local out
  out=$(bash "$1" 2>&1) && return 0
  printf 'BROKE %s\n%s\n' "$1" "$(grep -aE '✗|✘|passed|PASS|FAIL' <<< "$out" | tail -15)"
}
export -f run_one
jobs=$(( $(nproc) - 2 ))
[ "$jobs" -ge 1 ] || jobs=1

marker=$(mktemp)
trap 'rm -f -- "${marker:?}"' EXIT
report=$(printf '%s\0' "${suites[@]}" | xargs -0 -n1 -P "$jobs" bash -c 'run_one "$1"' _)
rc=$?

touched=$(git ls-files -z | while IFS= read -r -d '' f; do [ "$f" -nt "$marker" ] && printf '%s\n' "$f"; done)

[ -z "$report" ] || printf '%s\n' "$report"
echo "ran ${#suites[@]} source-only pin suites ($jobs in parallel)"
if [ "$rc" -ne 0 ]; then
  echo "run-pins: a worker did not finish (xargs exit $rc)" >&2
  exit 1
fi
if grep -q '^BROKE ' <<< "$report"; then
  echo "run-pins: failed: $(grep '^BROKE ' <<< "$report" | cut -d' ' -f2 | tr '\n' ' ')" >&2
  exit 1
fi
if [ -n "$touched" ]; then
  echo "run-pins: tracked files were written during the run (a suite mutating the tree, or an edit made meanwhile):" >&2
  printf '%s\n' "$touched" >&2
  exit 1
fi
