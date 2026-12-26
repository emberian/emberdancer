#ifndef HEADER_fd_src_app_firedancer_topology_h
#define HEADER_fd_src_app_firedancer_topology_h

/* topology.h contains APIs for constructing a Firedancer topology. */

#include "../shared/fd_config.h"

FD_PROTOTYPES_BEGIN

/* fd_topo_initialize constructs a full validator config according to
   the given topology.  Populates config->topo. */

void
fd_topo_initialize( fd_config_t * config );

fd_topo_obj_t *
setup_topo_banks( fd_topo_t *  topo,
                  char const * wksp_name,
                  ulong        max_live_slots,
                  ulong        cache_cnt,
                  ulong        stake_delegation_cache_cnt,
                  ulong        bench_max_cost_per_block );

fd_topo_obj_t *
setup_topo_footer_cache( fd_topo_t *  topo,
                         char const * wksp_name );

/* setup_topo_pda_cache adds the table through which the execution tiles
   share derived program addresses.  They must exist already. */
fd_topo_obj_t *
setup_topo_pda_cache( fd_topo_t *  topo,
                      char const * wksp_name );

/* setup_topo_lthash_memo adds the table through which the execrp tiles
   share the LtHash of account versions.  They must exist already. */
fd_topo_obj_t *
setup_topo_lthash_memo( fd_topo_t *  topo,
                        char const * wksp_name );

/* setup_topo_lthash_trees adds the hash trees of large accounts, which
   the execrp tiles share.  They must exist already. */
fd_topo_obj_t *
setup_topo_lthash_trees( fd_topo_t *  topo,
                         char const * wksp_name );

/* setup_topo_signer_cache adds the tables of keys that sign often, which
   the execrp tiles share.  They must exist already. */
fd_topo_obj_t *
setup_topo_signer_cache( fd_topo_t *  topo,
                         char const * wksp_name );

fd_topo_obj_t *
setup_topo_execrp_result( fd_topo_t *  topo,
                          char const * wksp_name,
                          ulong        execrp_tile_cnt );

fd_topo_obj_t *
setup_topo_execrp_chain( fd_topo_t * topo,
                         ulong       execrp_tile_cnt );

/* setup_topo_exec_early adds the memory in which the replay tile leaves
   transactions that execrp tiles can run before their turn, and these
   leave the results (fd_exec_early.h).  The tiles must exist already. */
fd_topo_obj_t *
setup_topo_exec_early( fd_topo_t *         topo,
                       fd_config_t const * config );

fd_topo_obj_t *
setup_topo_txn_memo( fd_topo_t *         topo,
                     fd_config_t const * config );

fd_topo_obj_t *
setup_topo_wavestate( fd_topo_t *         topo,
                      fd_config_t const * config );

/* Smallest program_cache_size that setup_topo_progcache accepts: a huge-page
   multiple that is locked exactly.  0 if txn_max is invalid. */
ulong
setup_topo_progcache_min_sz( ulong txn_max );

void
setup_topo_progcache( fd_topo_t *  topo,
                      char const * wksp_name,
                      ulong        txn_max,
                      ulong        wksp_size );

/* Native code (see discof/jit).  setup_topo_jit_enabled validates the
   configuration and returns whether it is on.  If so, the caller adds
   the jit tiles and then calls setup_topo_jit once all execution tiles
   and the program cache exist. */
int
setup_topo_jit_enabled( fd_config_t const * config );

void
setup_topo_jit( fd_topo_t *         topo,
                fd_config_t const * config );

fd_topo_obj_t *
setup_topo_bpf_frames( fd_topo_t *  topo,
                       char const * wksp_name,
                       ulong        frame_cnt,
                       ulong        local_cnt,
                       ulong        join_cnt );

fd_topo_obj_t *
setup_topo_store( fd_topo_t *  topo,
                  char const * wksp_name,
                  ulong        fec_max,
                  ulong        fec_data_max,
                  ulong        shred_storage_gib,
                  ulong        shred_cache_mib,
                  ulong        fec_set_cnt,
                  ulong        max_shreds_per_block,
                  char const * db_path,
                  ulong        shred_tile_cnt );

fd_topo_obj_t *
setup_topo_fec_sets( fd_topo_t *  topo,
                     char const * wksp_name,
                     ulong        sz );

fd_topo_obj_t *
setup_topo_accdb( fd_topo_t *  topo,
                  char const * wksp_name,
                  ulong        max_accounts,
                  ulong        max_live_slots,
                  ulong        max_account_writes_per_slot,
                  ulong        partition_cnt,
                  ulong        partition_sz,
                  ulong        cache_footprint,
                  int          bundle_enabled,
                  ulong        joiner_cnt,
                  ulong        max_incremental_accounts );

fd_topo_obj_t *
setup_topo_txncache( fd_topo_t *  topo,
                     char const * wksp_name,
                     ulong        max_live_slots,
                     ulong        max_txn_per_slot,
                     ulong        cache_footprint );

void
fd_topo_configure_tile( fd_topo_tile_t * tile,
                        fd_config_t *    config );

void
wire_event_links( fd_topo_t * topo );

void
wire_replay_diff_link( fd_topo_t * topo );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_app_firedancer_topology_h */
