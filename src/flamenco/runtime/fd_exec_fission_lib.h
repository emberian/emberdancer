#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_fission_lib_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_fission_lib_h

/* The simulation library that comes with the JIT, as fd_exec_fission and
   fd_exec_call use it. */

#include "../fd_flamenco_base.h"

/* ============================================================================
 * The library's interface (its include/trjitt_sim_engine.h and
 * sim/pool_fission.h).  trjitt_fission_abi vouches for the sizes.
 * ============================================================================ */

#define SIM_MAX_TX_ACCOUNTS   (128U)
#define SIM_HOST_LIMITS       (1U) /* the limits are in the transaction, not in its instructions */
#define SIM_HOST_FEE          (2U) /* the fee has been taken */
#define SIM_HOST_NONCE        (0x80000000U) /* the first instruction advances a nonce, and that has been done */
#define SIM_HOST_CALL( h )    ((uint)(h)<<8) /* one instruction at this stack height, with all that it calls */
#define SIM_OK                (0U)
#define SIM_ERR_CUSTOM        (10U)
#define SIM_ERR_OTHER         (33U)
#define FISSION_CERTIFY_PATHS (1U)
#define FISSION_CERTIFY_ALL   (2U)
#define FISSION_HOW_FULL      (1U)
#define FISSION_BAIL_CNT      (16U)
#define FISSION_JIT_QUICK     (2U) /* LEAN_SVM_MODE_QUICK */
#define FISSION_JIT_NONE      (0x100U) /* TRJITT_SIM_MODE_INTERPRET: decoded only, which is all that recording needs */

typedef struct { uint kind; uint ix_index; uint custom_code; } sim_err_t;
typedef struct { ulong slot; long epoch_start_timestamp; ulong epoch; ulong leader_schedule_epoch; long unix_timestamp; } sim_clock_t;
typedef struct { ulong lamports_per_byte_year; double exemption_threshold; uchar burn_percent; } sim_rent_t;
typedef struct { ulong slots_per_epoch; ulong leader_schedule_slot_offset; uchar warmup; ulong first_normal_epoch; ulong first_normal_slot; } sim_epoch_schedule_t;
typedef struct { uchar const * pubkey; uchar const * owner; ulong lamports; uchar const * data; ulong data_len; ulong rent_epoch; uchar executable; } sim_acct_t;
typedef struct { uchar program_id_index; uchar const * accounts; uint accounts_len; uchar const * data; uint data_len; } sim_ix_t;

typedef struct {
  uchar            num_required_signatures;
  uchar            num_readonly_signed;
  uchar            num_readonly_unsigned;
  uchar            static_accounts_len;
  uchar const *    static_accounts; /* 32 bytes each */
  uchar            recent_blockhash[ 32 ];
  sim_ix_t const * instructions;
  uint             instructions_len;
  uint             host_rules;
  void const *     address_table_lookups;
  uint             address_table_lookups_len;
  uint             cu_limit;
  void const *     signatures;
  uint             signatures_len;
  uint             heap_bytes;
  uchar const *    message_bytes;
  uint             message_bytes_len;
} sim_tx_t;

typedef struct {
  uchar        sig_verify;
  uchar        replace_recent_blockhash;
  uchar        check_blockhash;
  uchar        collect_logs;
  uchar        collect_inner_ixs;
  uchar        collect_return_data;
  uint         default_cu_limit;
  ulong        lamports_per_signature;
  void const * requested_accounts;
  uint         requested_accounts_len;
} sim_options_t;

typedef struct {
  uchar   exists;
  uchar   executable;
  uchar   pubkey[ 32 ];
  uchar   owner[ 32 ];
  ulong   lamports;
  ulong   rent_epoch;
  ulong   data_len;
  uchar * data;
} sim_post_t;

typedef struct {
  sim_err_t  err;
  uint       tag;
  ulong      units_consumed;
  ulong      fee_lamports;
  uint       n_post;
  uint       pad;
  sim_post_t post[ SIM_MAX_TX_ACCOUNTS ];
} fission_run_t;

typedef struct {
  uint          threads;
  uint const *  cpus;
  uint          n_cpus;
  uint          max_paths;
  uint          min_members;
  uint          native;
  uint          summarize_guards;
  ulong         native_division;
  sim_options_t sim;
  int        (* execute)( void * user, uint thread, size_t tx, sim_acct_t const * state, size_t n_state, fission_run_t * out );
  void *        execute_user;
  uint          certify;
  uint          keep_rent_exempt;
  uint          external_threads;
} fission_options_t;

typedef struct {
  sim_err_t err;
  uint      how;
  ulong     units_consumed;
  ulong     fee_lamports;
  uchar     path;
  uchar     bail;
  uchar     pad[ 2 ];
  uint      tag;
} fission_result_t;

typedef struct {
  ulong n_tx, n_hot, hot_bytes, written_bytes;
  ulong group_ns, extract_ns, fold_ns, reduce_ns, post_ns;
  ulong admit_ns, derive_ns, build_ns;
  ulong n_rounds, n_refolds;
  ulong n_path0, n_alt, n_noop, n_fallback;
  ulong n_settled, settle_ns;
  ulong n_bail[ FISSION_BAIL_CNT ];
  ulong n_digests, n_shapes;
  ulong n_families;
  ulong n_classes;
  ulong n_slices;
  ulong n_derivations;
  ulong code_bytes, n_native;
  ulong ops_evaluated, guard_misses, calls_replayed, calls_native;
  ulong raw_nodes, raw_guards;
  ulong insns, tainted_insns, sliced_frames, native_frames, summarized_calls;
  ulong fallback_ns;
  ulong native_mismatches;
  ulong claims_refuted;
  ulong n_certified, certify_ns;
  ulong n_contradicted;
  ulong fold_invalidated;
} fission_stats_t;

/* Synthesized traces (paths) */
typedef struct {
  ulong *       lamports;  /* both are read in place, and written by a path that holds unless there is path_call_t.write */
  uchar *       data;
  uchar const * owner;
  ulong         data_len;
  void *        program;
  uchar         executable;
  uchar         pad[ 7 ];
} path_acct_t;

/* A version of an account other than its lamports, and the words that
   may have been written since: bit i%64 for the 8 bytes at 8*i of the
   lamports and the data behind them.  Version 0: not known. */
typedef struct { ulong version; ulong dirty; } path_stamp_t;

typedef struct {
  sim_err_t err;
  uint      path;
  uint      tag;
  uint      pad;
  ulong     units_consumed;
  ulong     fee_lamports;
  ulong     wrote[ 2 ];
} path_outcome_t;

typedef struct {
  ulong n_structures, n_paths, n_native;
  ulong n_run, n_held, n_tried;
  ulong n_recorded, n_published, n_given_up, n_dropped, record_ns;
  ulong ops;
  ulong windows;
  ulong n_unproved;        /* of those given up, not proved to do what the programs do */
  ulong certify_ns;        /* part of record_ns */
  ulong n_no_code;         /* of those given up, without code that is proved to do what they do */
  ulong code_ns;           /* part of record_ns */
} path_stats_t;

/* One instruction or inner call on a synthesized trace */
#define PATH_LAMPORTS ULONG_MAX
typedef struct {
  /* Stores sz bytes at off of the data of an account, or its lamports if off is PATH_LAMPORTS.  Called for a path that holds,
     for each run of bytes it changes, once nothing can fail any more.  NULL: the library writes. */
  void (* write)( void * user, uint acct, ulong off, void const * bytes, ulong sz );
  void * user;
  uint   room;                   /* instructions the transaction may still have */
  uint   n_calls;                /* calls made, at any depth */
  uint   ret_len;                /* return data */
  uint   pad;
  uchar  ret_program[ 32 ];
  uchar  ret[ 1024 ];
} path_call_t;

/* The result of a trace that ran before its transaction's turn: what
   it read, and what it would store.  One piece of memory without
   pointers.  form, read, move and store are offsets of arrays in it. */
typedef struct { ulong data_len; uchar owner[ 32 ]; uint account; uint executable; } path_form_t;
typedef struct { ulong offset; uint account; uint len; uint at; uint pad; } path_bytes_t;                    /* offset: in the data, or PATH_LAMPORTS */
typedef struct { ulong offset; ulong found; ulong least; ulong most; uint account; uint pad; } path_move_t;  /* a word that may be anything from least to most */
typedef struct { uint at; uint move; } path_adjust_t;
typedef struct {
  path_outcome_t out;
  ulong          whole[ 2 ];     /* accounts, by position, whose version must be the same */
  uint           size;           /* 0 once it was taken */
  uint           n_form, n_read, n_move, n_store, n_adjust;
  uint           form,   read,   move,   store,   adjust;
  uint           pad;
} path_receipt_t;

/* Where a store that several processes share lies */
typedef struct {
  void *         data;
  ulong          data_sz;
  void *         code_w;
  void *         code_x;
  ulong          code_sz;
  void const * * calls;
} path_region_t;

#define PATH_BAIL_FULL     (102L)
#define PATH_BAIL_UNPROVED (103L)

typedef struct { uint shape, next, param_off, n_params; } fission_digest_t;
typedef struct { uint taken, out_off; } fission_out_t;

struct fission_lib {
  ulong    (* path_abi         )( void );
  void *   (* path_store_new   )( sim_options_t const * sim, uint keep_rent_exempt, uint max_paths );
  void     (* path_store_free  )( void * ps );
  int      (* path_run         )( void * ps, sim_tx_t const * tx, path_acct_t const * accts, void * stamps, sim_clock_t const * clock, void * memo, path_outcome_t * out );
  int      (* path_run_write   )( void * ps, sim_tx_t const * tx, path_acct_t const * accts, void * stamps, sim_clock_t const * clock, void * memo,
                                  void (* write)( void * user, uint acct, ulong off, void const * bytes, ulong sz ), void * user, path_outcome_t * out );
  ulong    (* path_memo_sz     )( uint entries );
  void *   (* path_memo_init   )( void * mem, ulong sz );
  long     (* path_record      )( void * ps, void const * snap, sim_tx_t const * tx, path_acct_t const * accts );
  int      (* path_try         )( void * ps, uint path, sim_tx_t const * tx, path_acct_t const * accts, sim_clock_t const * clock, path_outcome_t * out );
  int      (* path_run_call    )( void * ps, sim_tx_t const * tx, path_acct_t const * accts, void * stamps, sim_clock_t const * clock, void * memo, path_call_t * call, path_outcome_t * out );
  int      (* path_try_call    )( void * ps, uint path, sim_tx_t const * tx, path_acct_t const * accts, sim_clock_t const * clock, path_call_t * call, path_outcome_t * out );
  /* As path_run, but changes nothing and writes a receipt of at most room bytes.  Returns 0 if there is no trace, or no room. */
  int      (* path_run_receipt )( void * ps, sim_tx_t const * tx, path_acct_t const * accts, sim_clock_t const * clock, path_receipt_t * receipt, ulong room );
  /* At the transaction's turn: stores the result and returns 1 if it is still what the trace gives on accts, else changes nothing and returns 0, and why
     is the account that is in the way.  Bit i of same says that account i is of the version that the trace ran on: it is not looked at. */
  int      (* path_take        )( path_receipt_t * receipt, ulong const same[ 2 ], path_acct_t const * accts,
                                  void (* write)( void * user, uint acct, ulong off, void const * bytes, ulong sz ), void * user, uint * why );
  /* As path_take, with per-account 64-bit dirty_chunks masks (indexed by transaction account position, or NULL for all chunks
     dirty) at canonical chunk shift fd_wavestate_chunk_shift(data_len).  Non-lamports reads and data moves whose chunk range
     is disjoint from dirty_chunks[acct] skip reading accts[acct].data; overlapping chunks and lamports still validate exactly. */
  int      (* path_take_chunks )( path_receipt_t * receipt, ulong const same[ 2 ], ulong const * dirty_chunks,
                                  path_acct_t const * accts,
                                  void (* write)( void * user, uint acct, ulong off, void const * bytes, ulong sz ), void * user, uint * why );
  void     (* path_publish     )( void * ps, uint path, uint tag );
  void     (* path_drop        )( void * ps, uint path );
  void     (* path_stats       )( void * ps, path_stats_t * out );
  void *   (* path_store_shared)( sim_options_t const * sim, uint keep_rent_exempt, uint max_paths, path_region_t const * region );
  void     (* path_attach      )( void const * * calls );
  void     (* program_retain   )( void * prog );
  ulong    (* abi              )( void );
  void *   (* store_new        )( void );
  void     (* store_free       )( void * store );
  int      (* store_get        )( void * store, uchar const * elf, ulong elf_len, uint jit_mode, void ** out );
  void     (* program_release  )( void * prog );
  void *   (* snap_new         )( void * store, ulong slot, ulong last_valid_block_height );
  void     (* snap_free        )( void * snap );
  int      (* snap_clock       )( void * snap, sim_clock_t const * clock );
  int      (* snap_rent        )( void * snap, sim_rent_t const * rent );
  int      (* snap_schedule    )( void * snap, sim_epoch_schedule_t const * sched );
  int      (* snap_add_accounts)( void * snap, sim_acct_t const * accts, size_t cnt, int borrow );
  int      (* snap_add_program )( void * snap, uchar const * program_id, void * prog );
  int      (* snap_seal        )( void * snap );
  void *   (* new_             )( void const * snap, sim_tx_t const * txs, size_t n, fission_options_t const * opts );
  void     (* free_            )( void * b );
  void     (* open             )( void * b );
  void     (* serve            )( void * b, uint thread );
  void     (* close            )( void * b );
  int      (* rebind           )( void * b, void const * snap, sim_tx_t const * txs, size_t n );
  int      (* set_full         )( void * b, uchar const * full );
  int      (* extract          )( void * b );
  int      (* reduce           )( void * b );
  int      (* post             )( void * b );
  fission_result_t const * (* results)( void const * b );
  void     (* stats            )( void const * b, fission_stats_t * out );
  size_t   (* changed          )( void const * b, sim_acct_t const ** out );
  fission_digest_t const * (* digests)( void const * b, size_t * cnt );
  fission_out_t const *    (* outs   )( void const * b );
  uchar const *            (* arena  )( void const * b, size_t * sz );
  int                      (* eval   )( void const * b, fission_digest_t const * d, uchar * arena, ulong * out );
};
typedef struct fission_lib fission_lib_t;

FD_PROTOTYPES_BEGIN

/* fission_load_lib finds the library's functions.  path is the library,
   or NULL for EMBERDANCER_SIM_LIB or else the one the JIT was loaded
   from.  Only for who was asked to use kept paths or call traces: if
   there is no library, or one of another version, the process ends.  To
   go on without them would be to do something else than was asked for. */

void
fission_load_lib( fission_lib_t * lib,
                  char const *    path );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_fission_lib_h */
