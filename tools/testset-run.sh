#!/usr/bin/env bash
# Hour 20: run the Test Set exactly as PLAN.md §15.1 says, so a tired person only presses Enter.
#
#   tools/testset-run.sh <TESTSET_DIR> [REF]        REF = the tag/commit to run (default: rc)
#
# 1. fresh clone of REF into ~/testset-run-<time>/clone (never the working copy you edit)
# 2. inventory (if the command exists) so you can read every service before uploading
# 3. export twice and compare the two runs byte for byte (determinism)
# 4. sanity checks on the CSVs (tools/check_results.py)
# 5. writes RUN.txt with the commit, the exact command and the SHA-256 of both files
# It never uploads, never tags and never edits a CSV: those stay human steps (§15.1, 7-8).
set -euo pipefail

if [ $# -lt 1 ] || [ ! -d "$1" ]; then
    echo "usage: $0 <TESTSET_DIR> [REF]   (REF default: rc)" >&2
    exit 2
fi
TESTSET="$(cd "$1" && pwd)"
REF="${2:-rc}"
REPO="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
WORK="$HOME/testset-run-$(date +%Y%m%d-%H%M%S)"

echo "== 1. fresh clone of $REF"
git -C "$REPO" fetch -q --tags origin || echo "WARNING: could not fetch from origin - using the local refs"
SHA="$(git -C "$REPO" rev-parse --verify "$REF^{commit}")"
mkdir -p "$WORK"
git clone -q "$REPO" "$WORK/clone"
git -C "$WORK/clone" checkout -q "$SHA"
cd "$WORK/clone/netcheck"
echo "   commit $SHA in $WORK/clone"

echo "== 2. inventory"
if python3 -m netcheck inventory --help >/dev/null 2>&1; then
    python3 -m netcheck inventory "$TESTSET" | tee "$WORK/inventory.txt"
else
    echo "   (no inventory command in this commit - skipped)"
fi

echo "== 3. export, twice"
CMD=(python3 -m netcheck export "$TESTSET" -o "$WORK/results")
"${CMD[@]}"
python3 -m netcheck export "$TESTSET" -o "$WORK/results-again" >/dev/null
cmp "$WORK/results/findings.csv" "$WORK/results-again/findings.csv"
cmp "$WORK/results/scores.csv" "$WORK/results-again/scores.csv"
echo "   two runs are byte-identical"

echo "== 4. sanity checks"
python3 -I "$WORK/clone/tools/check_results.py" "$WORK/results" "$TESTSET" --code "$WORK/clone/netcheck"

{
    echo "commit:  $SHA ($REF)"
    echo "testset: $TESTSET"
    echo "command: (cd $WORK/clone/netcheck && ${CMD[*]})"
    (cd "$WORK/results" && sha256sum findings.csv scores.csv)
} > "$WORK/RUN.txt"

echo
echo "== DONE. Upload these two files and a UI screenshot:"
echo "   $WORK/results/findings.csv"
echo "   $WORK/results/scores.csv"
echo "   Record: $WORK/RUN.txt"
echo "   Then tag 'final' on $SHA (PLAN.md §15.1 step 8) and keep the results for the re-run check:"
echo "   cp -r $WORK/results ~/testset-results"
