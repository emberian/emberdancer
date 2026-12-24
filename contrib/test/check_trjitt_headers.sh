#!/bin/bash
# check_trjitt_headers.sh TRJITT_DIR
#
# The kernels that decide SPL Token transfers, and whether the result of
# a transaction that ran before its turn may be taken, are written in
# Lean and proved in trjitt; this tree has a copy of the headers they
# become in C.  Fails if a copy differs from TRJITT_DIR's.  In TRJITT_DIR,
# scripts/kernel_c.py --check compares them with the Lean sources.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 TRJITT_DIR" >&2; exit 2; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../src/flamenco/runtime" && pwd)"
rc=0
for f in trjitt_token.h trjitt_token_kernel.h trjitt_early.h; do
  diff -u "$1/include/$f" "$here/$f" || rc=1
done
[ $rc -eq 0 ] && echo "the kernels are the ones in $1" || echo "copy the headers from $1/include" >&2
exit $rc
