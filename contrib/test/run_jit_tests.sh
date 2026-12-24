#!/usr/bin/env bash
# run_jit_tests.sh LIBRARY UNIT_TEST_DIR [options of run_unit_tests.sh]
#
# Runs the unit tests of native sBPF code, traces and calls on traces with
# trjitt's libleansvm_jit.so.  Without a library these tests have nothing
# to test and `make run-unit-test` lists them as skipped; here that is a
# failure.  README.md, section 5, says how to build the library.

set -euo pipefail

LIB="${1:-}"
DIR="${2:-}"
if [[ ! -r "$LIB" || ! -d "$DIR" ]]; then
  echo "usage: run_jit_tests.sh /path/to/libleansvm_jit.so UNIT_TEST_DIR [options]" >&2
  echo "       make run-jit-test TRJITT=/path/to/libleansvm_jit.so" >&2
  exit 2
fi
shift 2
LIB="$(realpath "$LIB")"

LIST="$(mktemp)"
trap 'rm -f "$LIST"' EXIT
RUN="$(dirname "$0")/run_unit_tests.sh"
unset EMBERDANCER_TRJITT_LIB TRJITT_LIB
RC=0

printf '%s\n' "$DIR"/test_{vm_trjitt,vm_jitcode,vm_memfd,exec_fission,exec_call,exec_conveyor,exec_wave} > "$LIST"
for mode in quick tiered; do
  echo "vm mode: $mode" >&2
  EMBERDANCER_TRJITT_LIB="$LIB" EMBERDANCER_VM_MODE="$mode" "$RUN" --tests "$LIST" --no-skip "$@" || RC=1
done

# Its children load the library themselves, so it has to be told by another name.
echo "$DIR/test_sandbox_tile_exec" > "$LIST"
SANDBOX_TEST_JIT_LIB="$LIB" "$RUN" --tests "$LIST" --no-skip "$@" || RC=1

exit "$RC"
