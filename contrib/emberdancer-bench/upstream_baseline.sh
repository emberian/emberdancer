#!/usr/bin/env bash
# upstream_baseline.sh DIR [REV]
#
# Writes a tree of upstream Firedancer at REV (default: the commit this
# fork is based on) to the new directory DIR, with test_replay_multitile
# added.  Build it there with `make -j test_replay_multitile` and run it
# with the same options as here, minus the ones about native code, token
# instructions and paths.  Nothing the validator executes is changed.
#
# Three changes make the test run under the same conditions:
#  - the target in src/app/firedancer-dev/Local.mk
#  - the backtest topology says that execrp tiles use the program cache,
#    which only matters when tiles are processes and not threads
#  - fd_shmem_user.c maps large workspaces aligned to 2 MiB, so that the
#    test's tmpfs gives both trees huge pages (with the header it needs)
#
# upstream_block_harness.patch is for single stress blocks: it gives the
# block harness in src/flamenco/runtime/tests room for them, no block
# limits, and a timer around execution.
set -euo pipefail
dir=$1
rev=${2:-dc59571f2a551cd31aefda6e087f857188fcc730}
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
mkdir "$dir"
dir=$(realpath "$dir")
git -C "$repo" archive "$rev" | tar -x -C "$dir"
git -C "$repo" diff "$rev" HEAD -- src/app/firedancer-dev/Local.mk src/util/shmem/fd_shmem.h src/util/shmem/fd_shmem_user.c | git -C "$dir" apply --unsafe-paths --directory="$dir"
topo="$dir/src/app/firedancer-dev/commands/backtest.c"
line='  FOR(execrp_tile_cnt) fd_topob_tile( topo, "execrp", "execrp", "metric_in", NEXT_CPU, 0, 0, 0 );'
use='  FOR(execrp_tile_cnt) fd_topob_tile_uses( topo, &topo->tiles[ fd_topo_find_tile( topo, "execrp", i ) ], &topo->objs[ progcache_obj_id ], FD_SHMEM_JOIN_MODE_READ_WRITE );'
[ "$(grep -cxF "$line" "$topo")" = 1 ]
n=$(grep -nxF "$line" "$topo" | cut -d: -f1)
{ head -n "$n" "$topo"; printf '%s\n' "$use"; tail -n +"$((n+1))" "$topo"; } > "$topo.new"
mv "$topo.new" "$topo"
mkdir -p "$dir/src/app/firedancer-dev/tests"
cp "$repo/src/app/firedancer-dev/tests/test_replay_multitile.c" "$dir/src/app/firedancer-dev/tests/"
git -C "$dir" apply --unsafe-paths --directory="$dir" "$repo/contrib/emberdancer-bench/upstream_block_harness.patch"
