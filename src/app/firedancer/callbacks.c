#include "../../flamenco/runtime/fd_zk_execwit.h"
#include "../../util/pod/fd_pod_format.h"

#include "../../disco/topo/fd_topo.h"
#include "../../disco/store/fd_store.h"
#include "../../flamenco/runtime/fd_bank.h"
#include "../../flamenco/runtime/fd_txncache_shmem.h"
#include "../../flamenco/progcache/fd_progcache.h"
#include "../../flamenco/vm/fd_vm_jitcode.h"
#include "../../flamenco/runtime/fd_exec_fission.h"
#include "../../flamenco/runtime/fd_exec_early.h"
#include "../../flamenco/accdb/fd_wavestate.h"
#include "../../flamenco/vm/syscall/fd_vm_syscall.h"
#include "../../flamenco/runtime/fd_bpf_frames.h"
#include "../../flamenco/alpenglow/fd_footer_cache.h"
#include "../../flamenco/runtime/fd_lthash_memo.h"
#include "../../ballet/lthash/fd_lthash_tree_cache.h"
#include "../../ballet/ed25519/fd_ed25519_lane_cache.h"
#include "../../disco/shred/fd_rnonce_ss.h"
#include "../../discof/backup/fd_backup_shmem.h"

#include "../../discof/admin/fd_adminctl.h"

#define VAL(name) (__extension__({                                                             \
  ulong __x = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "obj.%lu.%s", obj->id, name );      \
  if( FD_UNLIKELY( __x==ULONG_MAX ) ) FD_LOG_ERR(( "obj.%lu.%s was not set", obj->id, name )); \
  __x; }))

static ulong
banks_footprint( fd_topo_t const *     topo,
                 fd_topo_obj_t const * obj ) {
  return fd_banks_footprint( VAL("max_live_slots"), VAL("cache_cnt"), VAL("stake_delegation_cache_cnt"), FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS );
}

static ulong
banks_align( fd_topo_t const *     topo FD_FN_UNUSED,
             fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_banks_align();
}

static void
banks_new( fd_topo_t const *     topo,
           fd_topo_obj_t const * obj ) {
  ulong seed = fd_pod_queryf_ulong( topo->props, 0UL, "obj.%lu.seed", obj->id );
  FD_TEST( fd_banks_new( fd_topo_obj_laddr( topo, obj->id ), FD_STAKE_DELEGATIONS_FD, VAL("max_live_slots"), VAL("cache_cnt"), VAL("stake_delegation_cache_cnt"), FD_RUNTIME_MAX_STAKE_DELEGATION_DISK_RECORDS, FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS, VAL("bench_max_cost_per_block"), seed ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_banks = {
  .name      = "banks",
  .footprint = banks_footprint,
  .align     = banks_align,
  .new       = banks_new,
};

static ulong
progcache_align( fd_topo_t const *     topo,
                 fd_topo_obj_t const * obj ) {
  (void)topo; (void)obj;
  return fd_progcache_shmem_align();
}

static ulong
progcache_footprint( fd_topo_t const *     topo,
                     fd_topo_obj_t const * obj ) {
  return fd_progcache_shmem_footprint( VAL("txn_max"), VAL("progcache_sz") );
}

static void
progcache_new( fd_topo_t const *     topo,
               fd_topo_obj_t const * obj ) {
  ulong seed = fd_pod_queryf_ulong( topo->props, 0UL, "obj.%lu.seed", obj->id );
  if( !seed ) FD_TEST( fd_rng_secure( &seed, sizeof(ulong) ) );
  FD_TEST( fd_progcache_shmem_new( fd_topo_obj_laddr( topo, obj->id ), 2UL, seed, VAL("txn_max"), VAL("progcache_sz") ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_progcache = {
  .name      = "progcache",
  .footprint = progcache_footprint,
  .align     = progcache_align,
  .new       = progcache_new,
};

static ulong
jitcode_align( fd_topo_t const *     topo FD_FN_UNUSED,
               fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_vm_jitcode_align();
}

static ulong
jitcode_footprint( fd_topo_t const *     topo,
                   fd_topo_obj_t const * obj ) {
  return fd_vm_jitcode_footprint( VAL("code_sz") );
}

static void
jitcode_new( fd_topo_t const *     topo,
             fd_topo_obj_t const * obj ) {
  FD_TEST( fd_vm_jitcode_new( fd_topo_obj_laddr( topo, obj->id ), VAL("code_sz"), (uint)VAL("policy") ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_jitcode = {
  .name      = "jitcode",
  .footprint = jitcode_footprint,
  .align     = jitcode_align,
  .new       = jitcode_new,
};

static ulong
jitctl_align( fd_topo_t const *     topo FD_FN_UNUSED,
              fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_vm_jitcode_ctl_align();
}

static ulong
jitctl_footprint( fd_topo_t const *     topo FD_FN_UNUSED,
                  fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_vm_jitcode_ctl_footprint();
}

static void
jitctl_new( fd_topo_t const *     topo,
            fd_topo_obj_t const * obj ) {
  FD_TEST( fd_vm_jitcode_ctl_new( fd_topo_obj_laddr( topo, obj->id ) ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_jitctl = {
  .name      = "jitctl",
  .footprint = jitctl_footprint,
  .align     = jitctl_align,
  .new       = jitctl_new,
};

static ulong
fission_align( fd_topo_t const *     topo FD_FN_UNUSED,
               fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_exec_fission_shm_align();
}

static ulong
fission_footprint( fd_topo_t const *     topo,
                   fd_topo_obj_t const * obj ) {
  return fd_exec_fission_shm_footprint( VAL("tile_cnt") );
}

static void
fission_new( fd_topo_t const *     topo,
             fd_topo_obj_t const * obj ) {
  FD_TEST( fd_exec_fission_shm_new( fd_topo_obj_laddr( topo, obj->id ), VAL("tile_cnt") ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_fission = {
  .name      = "fission",
  .footprint = fission_footprint,
  .align     = fission_align,
  .new       = fission_new,
};

static ulong
fissioncode_align( fd_topo_t const *     topo FD_FN_UNUSED,
                   fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return 4096UL;
}

static ulong
fissioncode_footprint( fd_topo_t const *     topo FD_FN_UNUSED,
                       fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return FD_EXEC_FISSION_CODE_SZ;
}

fd_topo_obj_callbacks_t fd_obj_cb_fissioncode = {
  .name      = "fissioncode",
  .footprint = fissioncode_footprint,
  .align     = fissioncode_align,
};

static ulong
exec_early_align( fd_topo_t const *     topo FD_FN_UNUSED,
                  fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return FD_EXEC_EARLY_ALIGN;
}

static ulong
exec_early_footprint( fd_topo_t const *     topo,
                      fd_topo_obj_t const * obj ) {
  return fd_exec_early_footprint( VAL("tile_cnt") );
}

static void
exec_early_new( fd_topo_t const *     topo,
                fd_topo_obj_t const * obj ) {
  FD_TEST( fd_exec_early_new( fd_topo_obj_laddr( topo, obj->id ), VAL("tile_cnt"), fd_pod_queryf_int( topo->props, FD_EXEC_EARLY_ON, "obj.%lu.mode", obj->id ) ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_exec_early = {
  .name      = "exec_early",
  .footprint = exec_early_footprint,
  .align     = exec_early_align,
  .new       = exec_early_new,
};

static ulong
execwit_footprint( fd_topo_t const * topo FD_FN_UNUSED, fd_topo_obj_t const * obj FD_FN_UNUSED ) {
  return fd_zk_execwit_footprint();
}

static ulong
execwit_align( fd_topo_t const * topo FD_FN_UNUSED, fd_topo_obj_t const * obj FD_FN_UNUSED ) {
  return 128UL;
}

static void
execwit_new( fd_topo_t const * topo, fd_topo_obj_t const * obj ) {
  FD_TEST( fd_zk_execwit_new( fd_topo_obj_laddr( topo, obj->id ) ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_zk_execwit = {
  .name = "zk_execwit", .footprint = execwit_footprint, .align = execwit_align, .new = execwit_new,
};

static ulong
wavestate_align( fd_topo_t const *     topo FD_FN_UNUSED,
                 fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_wavestate_align();
}

static ulong
wavestate_footprint( fd_topo_t const *     topo,
                     fd_topo_obj_t const * obj ) {
  return fd_wavestate_footprint( VAL("rec_max"), VAL("txn_max"), VAL("block_max") );
}

static void
wavestate_new( fd_topo_t const *     topo,
               fd_topo_obj_t const * obj ) {
  FD_TEST( fd_wavestate_new( fd_topo_obj_laddr( topo, obj->id ), VAL("rec_max"), VAL("txn_max"), VAL("block_max"), VAL("seed") ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_wavestate = {
  .name      = "wavestate",
  .footprint = wavestate_footprint,
  .align     = wavestate_align,
  .new       = wavestate_new,
};

static ulong
pda_cache_align( fd_topo_t const *     topo FD_FN_UNUSED,
                 fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_vm_pda_shared_align();
}

static ulong
pda_cache_footprint( fd_topo_t const *     topo FD_FN_UNUSED,
                     fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_vm_pda_shared_footprint();
}

static void
pda_cache_new( fd_topo_t const *     topo,
               fd_topo_obj_t const * obj ) {
  FD_TEST( fd_vm_pda_shared_new( fd_topo_obj_laddr( topo, obj->id ) ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_pda_cache = {
  .name      = "pda_cache",
  .footprint = pda_cache_footprint,
  .align     = pda_cache_align,
  .new       = pda_cache_new,
};

static ulong
lthash_memo_align( fd_topo_t const *     topo FD_FN_UNUSED,
                   fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_lthash_memo_align();
}

static ulong
lthash_memo_footprint( fd_topo_t const *     topo FD_FN_UNUSED,
                       fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_lthash_memo_footprint( FD_LTHASH_MEMO_ENT_CNT_DEFAULT );
}

static void
lthash_memo_new( fd_topo_t const *     topo,
                 fd_topo_obj_t const * obj ) {
  FD_TEST( fd_lthash_memo_new( fd_topo_obj_laddr( topo, obj->id ), FD_LTHASH_MEMO_ENT_CNT_DEFAULT ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_lthash_memo = {
  .name      = "lthash_memo",
  .footprint = lthash_memo_footprint,
  .align     = lthash_memo_align,
  .new       = lthash_memo_new,
};

static ulong
lthash_trees_align( fd_topo_t const *     topo FD_FN_UNUSED,
                    fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_lthash_tree_cache_align();
}

static ulong
lthash_trees_footprint( fd_topo_t const *     topo FD_FN_UNUSED,
                        fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_lthash_tree_cache_footprint();
}

static void
lthash_trees_new( fd_topo_t const *     topo,
                  fd_topo_obj_t const * obj ) {
  FD_TEST( fd_lthash_tree_cache_new( fd_topo_obj_laddr( topo, obj->id ) ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_lthash_trees = {
  .name      = "lthash_trees",
  .footprint = lthash_trees_footprint,
  .align     = lthash_trees_align,
  .new       = lthash_trees_new,
};

static ulong
signer_cache_align( fd_topo_t const *     topo FD_FN_UNUSED,
                    fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return FD_ED25519_LANE_CACHE_ALIGN;
}

static ulong
signer_cache_footprint( fd_topo_t const *     topo FD_FN_UNUSED,
                        fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_ed25519_lane_cache_footprint( FD_ED25519_LANE_CACHE_ENT_CNT_DEFAULT );
}

static void
signer_cache_new( fd_topo_t const *     topo,
                  fd_topo_obj_t const * obj ) {
  ulong seed;
  FD_TEST( fd_rng_secure( &seed, sizeof(ulong) ) );
  FD_TEST( fd_ed25519_lane_cache_new( fd_topo_obj_laddr( topo, obj->id ), FD_ED25519_LANE_CACHE_ENT_CNT_DEFAULT, seed ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_signer_cache = {
  .name      = "signer_cache",
  .footprint = signer_cache_footprint,
  .align     = signer_cache_align,
  .new       = signer_cache_new,
};

static ulong
bpf_frames_align( fd_topo_t const *     topo,
                  fd_topo_obj_t const * obj ) {
  (void)topo; (void)obj;
  return fd_bpf_frames_shmem_align();
}

static ulong
bpf_frames_footprint( fd_topo_t const *     topo,
                      fd_topo_obj_t const * obj ) {
  return fd_bpf_frames_shmem_footprint( VAL("frame_cnt"), VAL("joiner_cnt_max"), VAL("local_cnt") );
}

static void
bpf_frames_new( fd_topo_t const *     topo,
                fd_topo_obj_t const * obj ) {
  FD_TEST( fd_bpf_frames_shmem_new( fd_topo_obj_laddr( topo, obj->id ), VAL("frame_cnt"), VAL("joiner_cnt_max"), VAL("local_cnt") ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_bpf_frames = {
  .name      = "bpf_frames",
  .footprint = bpf_frames_footprint,
  .align     = bpf_frames_align,
  .new       = bpf_frames_new,
};

/* adminctl: admin tile command channel */

static ulong
adminctl_align( fd_topo_t const *     topo,
                fd_topo_obj_t const * obj ) {
  (void)topo; (void)obj;
  return fd_adminctl_align();
}

static ulong
adminctl_footprint( fd_topo_t const *     topo,
                    fd_topo_obj_t const * obj ) {
  (void)topo; (void)obj;
  return fd_adminctl_footprint();
}

static void
adminctl_new( fd_topo_t const *     topo,
              fd_topo_obj_t const * obj ) {
  FD_TEST( fd_adminctl_new( fd_topo_obj_laddr( topo, obj->id ) ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_adminctl = {
  .name      = "adminctl",
  .footprint = adminctl_footprint,
  .align     = adminctl_align,
  .new       = adminctl_new,
};

static ulong
fec_sets_footprint( fd_topo_t const *     topo,
                    fd_topo_obj_t const * obj ) {
  return VAL("sz");
}

static ulong
fec_sets_align( fd_topo_t const *     topo FD_FN_UNUSED,
                  fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_dcache_align();
}

static void
fec_sets_new( FD_PARAM_UNUSED fd_topo_t const *     topo,
              FD_PARAM_UNUSED fd_topo_obj_t const * obj ) {
  FD_TEST( fd_topo_obj_laddr( topo, obj->id ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_fec_sets = {
  .name      = "fec_sets",
  .footprint = fec_sets_footprint,
  .align     = fec_sets_align,
  .new       = fec_sets_new,
};

static ulong
store_footprint( fd_topo_t const * topo,
                 fd_topo_obj_t const * obj ) {
  return fd_store_footprint( VAL("fec_max"), VAL("fec_data_max"), VAL("shred_storage_gib"), VAL("shred_cache_bytes"), VAL("fec_set_cnt"), VAL("shred_tile_cnt") );
}

static ulong
store_align( fd_topo_t const *     topo FD_FN_UNUSED,
             fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_store_align();
}

static void
store_new( fd_topo_t const *     topo,
           fd_topo_obj_t const * obj ) {
  ulong        disk_seed = fd_pod_queryf_ulong( topo->props, 0UL, "obj.%lu.seed",      obj->id );
  FD_TEST( fd_store_new( fd_topo_obj_laddr( topo, obj->id ),
                         VAL("fec_max"), VAL("fec_data_max"),
                         VAL("shred_storage_gib"), VAL("shred_cache_bytes"),
                         VAL("fec_set_cnt"), VAL("max_shreds_per_block"),
                         disk_seed, VAL("shred_tile_cnt") ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_store = {
  .name      = "store",
  .footprint = store_footprint,
  .align     = store_align,
  .new       = store_new,
};

static ulong
accdb_footprint( fd_topo_t const *     topo,
                 fd_topo_obj_t const * obj ) {
  return fd_accdb_shmem_footprint( VAL("max_accounts"), VAL("max_live_slots"), VAL("max_account_writes_per_slot"), VAL("partition_cnt"), VAL("cache_footprint"), VAL("acquire_acct_max"), VAL("joiner_cnt"), VAL("max_incremental_accounts") );
}

static ulong
accdb_align( fd_topo_t const *     topo FD_FN_UNUSED,
             fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_accdb_shmem_align();
}

static void
accdb_new( fd_topo_t const *     topo,
           fd_topo_obj_t const * obj ) {
  FD_TEST( fd_accdb_shmem_new( fd_topo_obj_laddr( topo, obj->id ), VAL("max_accounts"), VAL("max_live_slots"), VAL("max_account_writes_per_slot"), VAL("partition_cnt"), VAL("partition_sz"), VAL("cache_footprint"), VAL("acquire_acct_max"), (int)VAL("bundle_enabled"), VAL("seed"), VAL("joiner_cnt"), VAL("max_incremental_accounts") ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_accdb = {
  .name      = "accdb",
  .footprint = accdb_footprint,
  .align     = accdb_align,
  .new       = accdb_new,
};

static ulong
txncache_footprint( fd_topo_t const *     topo,
                    fd_topo_obj_t const * obj ) {
  return fd_txncache_shmem_footprint( VAL("max_live_slots"), VAL("max_txn_per_slot"), VAL("cache_footprint") );
}

static ulong
txncache_align( fd_topo_t const *     topo FD_FN_UNUSED,
                fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_txncache_shmem_align();
}

static void
txncache_new( fd_topo_t const *     topo,
              fd_topo_obj_t const * obj ) {
  FD_TEST( fd_txncache_shmem_new( fd_topo_obj_laddr( topo, obj->id ), VAL("max_live_slots"), VAL("max_txn_per_slot"), VAL("cache_footprint"), VAL("seed") ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_txncache = {
  .name      = "txncache",
  .footprint = txncache_footprint,
  .align     = txncache_align,
  .new       = txncache_new,
};

static ulong
footer_cache_footprint( fd_topo_t const *     topo FD_FN_UNUSED,
                        fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_footer_cache_footprint();
}

static ulong
footer_cache_align( fd_topo_t const *     topo FD_FN_UNUSED,
                    fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_footer_cache_align();
}

static void
footer_cache_new( fd_topo_t const *     topo,
                  fd_topo_obj_t const * obj ) {
  FD_TEST( fd_footer_cache_new( fd_topo_obj_laddr( topo, obj->id ) ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_footer_cache = {
  .name      = "footer_cache",
  .footprint = footer_cache_footprint,
  .align     = footer_cache_align,
  .new       = footer_cache_new,
};

static ulong
rnonce_ss_footprint( fd_topo_t const *     topo FD_FN_UNUSED,
                     fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return sizeof(fd_rnonce_ss_t);
}

static ulong
rnonce_ss_align( fd_topo_t const *     topo FD_FN_UNUSED,
                fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return alignof(fd_rnonce_ss_t);
}

static void
rnonce_ss_new( fd_topo_t const *     topo,
               fd_topo_obj_t const * obj ) {
  FD_TEST( fd_rng_secure( fd_topo_obj_laddr( topo, obj->id ), sizeof(fd_rnonce_ss_t) ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_rnonce_ss = {
  .name      = "rnonce_ss",
  .footprint = rnonce_ss_footprint,
  .align     = rnonce_ss_align,
  .new       = rnonce_ss_new,
};

static ulong
backup_footprint_cb( fd_topo_t const *     topo,
                         fd_topo_obj_t const * obj ) {
  return fd_backup_footprint( VAL("max_accounts") );
}

static ulong
backup_align_cb( fd_topo_t const *     topo FD_FN_UNUSED,
                     fd_topo_obj_t const * obj  FD_FN_UNUSED ) {
  return fd_backup_align();
}

static void
backup_new_cb( fd_topo_t const *     topo,
                   fd_topo_obj_t const * obj ) {
  FD_TEST( fd_backup_new( fd_topo_obj_laddr( topo, obj->id ), VAL("max_accounts") ) );
}

fd_topo_obj_callbacks_t fd_obj_cb_backup = {
  .name      = "backup",
  .footprint = backup_footprint_cb,
  .align     = backup_align_cb,
  .new       = backup_new_cb,
};

#undef VAL
