#define _GNU_SOURCE
#include "fd_accdb.h"
#include "fd_accdb_shmem.h"
#include "fd_accdb_private.h"
#include "../runtime/trjitt_early.h"
#include "fd_wavestate.h"
#include "../../ballet/lthash/fd_lthash_adder.h"
#include "../../util/fd_hash32.h"
#include <fcntl.h>

#if defined(__linux__) && defined(POSIX_FADV_WILLNEED)
FD_STATIC_ASSERT( POSIX_FADV_WILLNEED==3, posix_fadv_willneed );
#endif

#if FD_TMPL_USE_HANDHOLDING
#include "../../ballet/txn/fd_txn.h"
#include "../../ballet/base58/fd_base58.h"
#endif
#include "../../util/racesan/fd_racesan_target.h"
#if FD_HAS_AVX512
#include "../../util/simd/fd_avx512.h"
#endif

#include "../../disco/events/generated/fd_event_gen.h"
#include "../../disco/sleep/fd_sleep.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../runtime/fd_runtime_const.h" /* FD_RUNTIME_ACC_SZ_MAX */
#include "../runtime/fd_system_ids.h"

FD_STATIC_ASSERT( sizeof(fd_accdb_cache_line_t)==FD_ACCDB_CACHE_META_SZ, cache_meta_sz );

#define FD_ACCDB_BOUNCE_SZ (16UL<<20)
FD_STATIC_ASSERT( FD_ACCDB_BOUNCE_SZ>=FD_RUNTIME_ACC_SZ_MAX+sizeof(fd_accdb_disk_meta_t), bounce_fits_any_record );

/* Minimum ticks (tens of microseconds) between a join's wakeups of the
   accdb tile (cache_free_ring), and the default between its
   background_preevict watermark scans. */
#define FD_ACCDB_BG_RATE_TICKS (100000L)

/* SPIN_UNTIL( cond, hook ) spins until cond holds, and logs a
   rate-limited warning past SPIN_WARN_TICKS (~1s) so a hung wait shows
   up instead of a silent hang.  The clock is read once per 1024
   pauses. */

#define SPIN_WARN_TICKS (3000000000L)

#define SPIN_UNTIL( cond, hook ) do {                                                   \
    if( FD_LIKELY( (cond) ) ) break;                                                    \
    long _warn = fd_tickcount()+SPIN_WARN_TICKS;                                        \
    for( ulong _k=1UL; !(cond); _k++ ) {                                                \
      fd_racesan_hook( hook );                                                          \
      FD_SPIN_PAUSE();                                                                  \
      if( FD_UNLIKELY( !( _k&1023UL ) && fd_tickcount()>_warn ) ) {                     \
        FD_LOG_WARNING(( "accdb: slow wait (%s), still waiting", hook ));               \
        _warn = fd_tickcount()+SPIN_WARN_TICKS;                                         \
      }                                                                                 \
    }                                                                                   \
  } while(0)

#if FD_HAS_RACESAN
/* Test-only telemetry: background_compact publishes the pubkey + dest
   offset of the record it is about to relocation-CAS at the
   accdb_compact:pre_offset_cas hook, so test_accdb_racesan can PROVE the
   parked relocation is the account it set up (avoiding a vacuous test).
   Zero-cost / absent in production (racesan off). */
uchar fd_accdb_dbg_reloc_pubkey[ 32UL ];
ulong fd_accdb_dbg_reloc_dest;
ulong fd_accdb_dbg_reloc_cnt;
ulong fd_accdb_dbg_compact_scanned; /* bytes compaction stepped over */
#endif

#include <stddef.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/uio.h>

struct fd_accdb_fork {
  fd_accdb_fork_shmem_t * shmem;
  descends_set_t * descends;
};

typedef struct fd_accdb_fork fd_accdb_fork_t;

#define STASH_MAX  (FD_ACCDB_HAZARD_MAX)  /* every line a bracket can free (staging, commit spares) */
/* RECLAIM_FG is the size of a join's own CLOCK batch: one line for now,
   the rest stashed, sharing one scan and one writeback. */
#define RECLAIM_FG (16UL)

/* RECLAIM_LARGE_SZ: classes with slots this large take one line per
   batch instead (foreground and pre-eviction), so no batch writes back
   more than one large line, and a new holder of a claimed line waits
   for at most that one write. */
#define RECLAIM_LARGE_SZ (128UL<<10)

/* Keep at most an eighth of a large class in private stashes across
   all joins, subject to a minimum of one line per join.  Every writer
   needs a staging line from the largest class. */
#define STASH_LARGE (16UL)

/* HUNGRY_LARGE: lines of such a class that pre-eviction frees for a join
   that ran out (RECLAIM_MAX in the other classes) */
#define HUNGRY_LARGE (4UL)

/* RECLAIM_MAX: most lines that are claimed for one scan */
#define RECLAIM_MAX (64UL)

/* Resident staging lines.  A commit copies the account from its staging
   line to the line it is bound to, so when both are released they hold
   the same data.  The next writer can reuse the staging line even
   on a child fork.  Keep hints for large accounts in shared memory,
   smaller ones on the join that committed them.

   Nothing is reserved.  The staging line is FREE, and
   anyone may take it.  The bytes of a line only change after its seq
   has (a FREE line is not written, and whoever takes one or rewrites a
   bound one opens seq first), and seq never goes back except in
   fd_accdb_reset.  So if both seqs are the ones remembered, both lines
   still hold the data that was committed.

   Accounts below RESIDENT_SZ_MIN are cheaper to copy. */
#define RESIDENT_MAX    (8UL)
#define RESIDENT_SZ_MIN (4096UL)
#define RESIDENT_SHARED (128UL<<10)

/* Accounts of at least LAZY_SZ_MIN are copied on first write by
   fd_accdb_acc_own rather than eagerly by acquire_ab, so untouched
   write-locked accounts pay zero copy bytes in-turn. */
#define LAZY_SZ_MIN (1UL)

/* Accounts of at least TRACK_SZ_MIN that acquire_ab hands out keep track
   of the chunks written (fd_accdb_acc_own_range).  Chunks have
   1<<TRACK_SHIFT_MIN bytes, or more if the account has more than 256 of
   those.  With TRACK_CHECK, every byte of an account is compared where
   the marks say that it is equal. */
#ifndef TRACK_SZ_MIN
#define TRACK_SZ_MIN (32768UL)
#endif
#ifndef TRACK_SHIFT_MIN
#define TRACK_SHIFT_MIN (12U)
#endif
#ifndef TRACK_CHECK
#define TRACK_CHECK FD_TMPL_USE_HANDHOLDING
#endif

#define FD_ACCDB_ACQUIRE_STATE_IDLE    (0)
#define FD_ACCDB_ACQUIRE_STATE_OPEN    (1)

struct __attribute__((aligned(FD_ACCDB_ALIGN))) fd_accdb_private {
  int fd;

  int acquire_state;

  /* fd_accdb_find opened the epoch.  The acquire or fd_accdb_find_end
     ends it. */
  int lookup_open;

  fd_accdb_shmem_t * shmem;

  /* Doorbell for the parked accdb tile, NULL when nobody parks */
  fd_sleep_t * sleep;
  ulong        sleep_tile_id;

  fd_accdb_fork_t * fork_pool;
  fork_pool_t fork_shmem_pool[1];

  fd_accdb_accmeta_t * acc_pool;
  acc_pool_t acc_pool_join[1];
  uint * acc_map;
  uint * overwrites;

  uchar * cache [ FD_ACCDB_CACHE_CLASS_CNT ];

  fd_accdb_partition_t * partition_pool;
  compaction_dlist_t * compaction_dlist[ FD_ACCDB_COMPACTION_LAYER_CNT ];
  deferred_free_dlist_t * deferred_free_dlist;

  chunk_pool_t chunk_pool[1];

  /* Pointer into shmem->joiner_epochs[ my_slot ].val for writer
     joiners, or into a private per-tile fseq for read-only joiners.
     Set to the current global epoch on entry to an epoch-protected
     operation, and ULONG_MAX on exit.  Used to determine when
     deferred frees are safe. */
  ulong * my_epoch_slot;

  /* Read-only pointers to external epoch slots (e.g. fseqs owned by
     RO consumer tiles like the rpc tile).  Scanned in addition to
     shmem->joiner_epochs[] by compaction's deferred-free
     reclamation.  Borrowed; the caller of fd_accdb_new owns the
     storage. */
  ulong const * const * external_epoch_slots;
  ulong                 external_epoch_cnt;

  fd_accdb_metrics_t metrics[1];

  ulong prealloc_failed_at;

  /* Compaction bounce buffer. */
  uchar * bounce;
  ulong   carry_off;
  ulong   carry_sz;
  ulong   carry_layer;

  /* This join's index into the per-join shmem arrays (joiner_epochs,
     cache_ring, cache_hazard, join_cred), and the last time it woke the
     accdb tile (cache_free_ring). */
  ulong join_idx;
  long  free_ring_ticks;

  /* Free line hints (fd_accdb.c "Free lines"): this join's rings, and
     a stash of the lines it freed itself, newest last. */
  fd_accdb_ring_t * ring     [ FD_ACCDB_CACHE_CLASS_CNT ];
  uint              stash    [ FD_ACCDB_CACHE_CLASS_CNT ][ STASH_MAX ];
  ulong             stash_cnt[ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong             stash_max[ FD_ACCDB_CACHE_CLASS_CNT ];

  fd_accdb_resident_t resident[ RESIDENT_MAX ];

  fd_accdb_meta_ring_t * meta_ring;
  ulong      resident_next;       /* entry to replace next */
  ulong      resident_reset_cnt;  /* shmem->cache_reset_cnt the local resident/stash/orphan handles belong to */

  /* Entries in this join's hazard list (the bracket so far). */
  ulong hazard_cnt;

  /* Lines that the open bracket's commits moved an account away from,
     freed when it ends (orphans_free) */
  uint  orphan[ RECLAIM_MAX ];
  ulong orphan_cnt;

  /* Last background_preevict pass (rate-limited to preevict_interval:
     it reads every join's rings), and whether it left a class short,
     so throttled calls keep reporting busy and the tile does not park
     mid-refill. */
  long  preevict_ticks;
  long  preevict_interval;
  int   preevict_pending;

  /* Reservation state (res_*).  res_limit[c] is ULONG_MAX if class c
     is untracked, so the hot path never loads the shared counter just
     to learn that.  cred points at this join's shmem->join_cred line.
     res_held is what the open bracket took. */
  ulong   res_limit[ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong   cred_max [ FD_ACCDB_CACHE_CLASS_CNT ];   /* idle credits kept per class */
  ulong * cred;
  ulong   res_held [ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong   largest_class_acct_max;                  /* fd_accdb_cache_largest_class_acct_max */

  /* Track account addresses changed since a full snap.
     Used to determine which accounts should be packed into an incremental
     snapshot (including tombstones for accounts no longer present in
     accdb, but present in the full snapshot). */
  struct {
    uint *             chains;
    fd_accdb_delta_t * pool;
    struct {
      uchar const * pubkey;
      uint          chain;
    } scratch[ FD_ACCDB_MAX_ACQUIRE_CNT ];
  } delta;

  /* Attached WaveState table (fd_wavestate.h), or NULL. */
  fd_wavestate_t *       ws;
  ulong                  ws_pin_max[ FD_ACCDB_CACHE_CLASS_CNT ];
  fd_wavestate_metrics_t ws_metrics[ 1 ];
  int                    ws_open;     /* 0: closed, 1: active cur.fork, 2: parent of cur.fork */
  fd_wavestate_cur_t     ws_cur;
  uchar *                ws_stage;    /* FD_WAVESTATE_STAGE_SZ private staging space, or NULL */
  int                    ws_verify;
  int                    find_open;
  fd_wavestate_txn_t const * ws_expect;
  ulong                  ws_put_name; /* see fd_wavestate_put_name */
  uint                   ws_put_line; /* the line of that version, or REC_NOLINE */

  /* Batch metric updates to avoid shared atomics per write. */
  struct {
    ulong bytes;                /* bytes reserved on partition_idx */
    ulong num_ops;              /* reservations behind those bytes */
    ulong partition_idx;        /* set while num_ops>0 */
    ulong disk_used_added;
    ulong disk_used_removed;
    ulong accounts_total_added;
  } write_stats __attribute__((aligned(64)));
};

static inline fd_accdb_cache_line_t *
cache_line( fd_accdb_t * accdb,
            ulong        cls,
            ulong        idx ) {
  return (fd_accdb_cache_line_t *)( accdb->cache[ cls ] + idx * fd_accdb_cache_slot_sz[ cls ] );
}

/* Bump the per-partition read counters for the partition that contains
   file_offset.  Called at preadv2 sites.  Writes are counted at
   allocate time (see fd_accdb_partition_write_bump) so that they reflect
   bytes committed to a partition rather than syscalls — the snapshot
   loader bypasses pwritev2 entirely, but every write still goes through
   reserve_next_write. */
static inline void
fd_accdb_partition_read_bump( fd_accdb_t * accdb,
                              ulong        file_offset,
                              ulong        bytes ) {
  if( FD_UNLIKELY( !bytes ) ) return;
  /* Readonly joiners have no partition_pool join (see
     fd_accdb_join_readonly) and do not contribute to per-partition
     read telemetry today; their disk reads still show up in the
     joiner-local fd_accdb_metrics_t bytes_read/read_ops. */
  if( FD_UNLIKELY( !accdb->partition_pool ) ) return;
  ulong partition_idx = file_offset / accdb->shmem->partition_sz;
  ulong partition_cnt = partition_pool_max( accdb->partition_pool );
  FD_CHECK_CRIT( partition_idx<partition_cnt, "read partition index out of range" );
  fd_accdb_partition_t * p = partition_pool_ele( accdb->partition_pool, partition_idx );
  FD_ATOMIC_FETCH_AND_ADD( &p->bytes_read, bytes );
  FD_ATOMIC_FETCH_AND_ADD( &p->read_ops,   1UL   );
}

/* Bump the per-partition write counters.  bytes is how much landed on
   this partition, over num_ops reservations. */
static inline void
fd_accdb_partition_write_bump( fd_accdb_t * accdb,
                               ulong        partition_idx,
                               ulong        bytes,
                               ulong        num_ops ) {
  if( FD_UNLIKELY( !bytes ) ) return;
  ulong partition_cnt = partition_pool_max( accdb->partition_pool );
  FD_CHECK_CRIT( partition_idx<partition_cnt, "write partition index out of range" );
  fd_accdb_partition_t * p = partition_pool_ele( accdb->partition_pool, partition_idx );
  FD_ATOMIC_FETCH_AND_ADD( &p->bytes_written, bytes   );
  FD_ATOMIC_FETCH_AND_ADD( &p->write_ops,     num_ops );
}

void
fd_accdb_flush_metrics( fd_accdb_t * accdb ) {
  ulong bytes                = accdb->write_stats.bytes;
  ulong num_ops              = accdb->write_stats.num_ops;
  ulong part_idx             = accdb->write_stats.partition_idx;
  ulong disk_used_added      = accdb->write_stats.disk_used_added;
  ulong disk_used_removed    = accdb->write_stats.disk_used_removed;
  ulong accounts_total_added = accdb->write_stats.accounts_total_added;

  memset( &accdb->write_stats, 0, sizeof(accdb->write_stats) );

  if( num_ops ) {
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->disk_current_bytes, bytes );
    fd_accdb_partition_write_bump( accdb, part_idx, bytes, num_ops );
  }

  if( disk_used_added      ) FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->disk_used_bytes, disk_used_added      );
  if( disk_used_removed    ) FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->disk_used_bytes, disk_used_removed    );
  if( accounts_total_added ) FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->accounts_total,  accounts_total_added );
}

FD_FN_CONST ulong
fd_accdb_align( void ) {
  return FD_ACCDB_ALIGN;
}

FD_FN_CONST ulong
fd_accdb_footprint( ulong max_live_slots,
                    int   compaction ) {
  ulong l;
  l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, FD_ACCDB_ALIGN,           sizeof(fd_accdb_t)                     );
  l = FD_LAYOUT_APPEND( l, alignof(fd_accdb_fork_t), max_live_slots*sizeof(fd_accdb_fork_t) );
  if( compaction ) l = FD_LAYOUT_APPEND( l, FD_ACCDB_ALIGN, FD_ACCDB_BOUNCE_SZ );
  return FD_LAYOUT_FINI( l, FD_ACCDB_ALIGN );
}

void *
fd_accdb_new( void *              ljoin,
              fd_accdb_shmem_t *  shmem,
              int                 fd,
              ulong               external_epoch_cnt,
              ulong const **      external_epoch_slots,
              fd_sleep_t *        sleep,
              ulong               sleep_tile_id,
              int                 compaction ) {
  if( FD_UNLIKELY( !ljoin ) ) {
    FD_LOG_WARNING(( "NULL ljoin" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)ljoin, fd_accdb_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned ljoin" ));
    return NULL;
  }

  if( FD_UNLIKELY( fd<0 ) ) {
    FD_LOG_WARNING(( "fd must be a valid file descriptor" ));
    return NULL;
  }

  ulong max_live_slots = shmem->max_live_slots;
  ulong max_accounts = shmem->max_accounts;
  ulong chunk_max = shmem->chunk_max;
  ulong partition_cnt = shmem->partition_cnt;

  ulong chain_cnt = fd_ulong_pow2_up( (max_accounts>>1) + (max_accounts&1UL) );

  FD_SCRATCH_ALLOC_INIT( l, shmem );
                             FD_SCRATCH_ALLOC_APPEND( l, FD_ACCDB_SHMEM_ALIGN,           sizeof(fd_accdb_shmem_t)                                );
  void * _fork_pool_ele    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_fork_shmem_t), max_live_slots*sizeof(fd_accdb_fork_shmem_t)            );
  void * _descends_sets    = FD_SCRATCH_ALLOC_APPEND( l, descends_set_align(),           max_live_slots*descends_set_footprint( max_live_slots ) );
  void * _acc_map          = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                  chain_cnt*sizeof(uint)                                  );
  void * _acc_pool_ele     = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_accmeta_t),        max_accounts*sizeof(fd_accdb_accmeta_t)             );
  void * _chunk_pool_ele   = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_chunk_t),      chunk_max*sizeof(fd_accdb_chunk_t)                      );
  void * _partition_pool   = FD_SCRATCH_ALLOC_APPEND( l, partition_pool_align(),         partition_pool_footprint( partition_cnt )               );
  void * _compaction_dlists[ FD_ACCDB_COMPACTION_LAYER_CNT ];
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
    _compaction_dlists[ k ] = FD_SCRATCH_ALLOC_APPEND( l, compaction_dlist_align(), compaction_dlist_footprint()                                 );
  }
  void * _deferred_free_dlist = FD_SCRATCH_ALLOC_APPEND( l, deferred_free_dlist_align(), deferred_free_dlist_footprint()                         );

  FD_SCRATCH_ALLOC_INIT( l2, ljoin );
  fd_accdb_t * accdb      = FD_SCRATCH_ALLOC_APPEND( l2, fd_accdb_align(),           sizeof(fd_accdb_t)                     );
  void * _local_fork_pool = FD_SCRATCH_ALLOC_APPEND( l2, alignof(fd_accdb_fork_t),   max_live_slots*sizeof(fd_accdb_fork_t) );
  uchar * _bounce         = compaction ? FD_SCRATCH_ALLOC_APPEND( l2, FD_ACCDB_ALIGN, FD_ACCDB_BOUNCE_SZ ) : NULL;

  accdb->fd = fd;
  accdb->acquire_state = FD_ACCDB_ACQUIRE_STATE_IDLE;
  accdb->lookup_open   = 0;
  accdb->sleep         = sleep;
  accdb->sleep_tile_id = sleep_tile_id;

  accdb->shmem = (fd_accdb_shmem_t *)shmem;
  FD_TEST( acc_pool_join( accdb->acc_pool_join, shmem->acc_pool, _acc_pool_ele, max_accounts ) );
  accdb->acc_pool = accdb->acc_pool_join->ele;
  accdb->acc_map = _acc_map;
  accdb->overwrites = (uint *)( (uchar *)shmem + shmem->overwrites_off );
  FD_TEST( chunk_pool_join( accdb->chunk_pool, shmem->chunk_pool, _chunk_pool_ele, chunk_max ) );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) accdb->cache[ c ] = (uchar *)shmem + shmem->cache_region_off[ c ];
  accdb->partition_pool = partition_pool_join( _partition_pool );
  FD_TEST( accdb->partition_pool );
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
    accdb->compaction_dlist[ k ] = compaction_dlist_join( _compaction_dlists[ k ] );
    FD_TEST( accdb->compaction_dlist[ k ] );
  }
  accdb->deferred_free_dlist = deferred_free_dlist_join( _deferred_free_dlist );
  FD_TEST( accdb->deferred_free_dlist );

  FD_TEST( fork_pool_join( accdb->fork_shmem_pool, shmem->fork_pool, _fork_pool_ele, max_live_slots ) );
  accdb->fork_pool = _local_fork_pool;
  for( ulong i=0UL; i<max_live_slots; i++ ) {
    fd_accdb_fork_t * fork = &accdb->fork_pool[ i ];
    fork->shmem = fork_pool_ele( accdb->fork_shmem_pool, i );
    fork->descends = descends_set_join( (uchar *)_descends_sets + i*descends_set_footprint( max_live_slots ) );
    FD_TEST( fork->shmem );
    FD_TEST( fork->descends );
  }

  ulong epoch_idx = FD_ATOMIC_FETCH_AND_ADD( &shmem->joiner_cnt, 1UL );
  FD_TEST( epoch_idx<shmem->joiner_cnt_max );
  accdb->my_epoch_slot   = &shmem->joiner_epochs[ epoch_idx ].val;
  accdb->join_idx        = epoch_idx;
  accdb->free_ring_ticks = 0L;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    int tracked = FD_VOLATILE_CONST( shmem->cache_class_used[ c ].val )!=ULONG_MAX;
    accdb->res_limit[ c ] = tracked ? shmem->cache_class_max[ c ] : ULONG_MAX;
    accdb->cred_max [ c ] = tracked ? fd_ulong_min( 64UL, shmem->cache_class_max[ c ]/( 2UL*shmem->joiner_cnt_max ) ) : 0UL;
    accdb->res_held [ c ] = 0UL;
    accdb->ring     [ c ] = &shmem->cache_ring[ epoch_idx ][ c ];
    accdb->stash_cnt[ c ] = 0UL;
    accdb->stash_max[ c ] = fd_accdb_cache_slot_sz[ c ]<RECLAIM_LARGE_SZ ? STASH_MAX :
                            fd_ulong_min( STASH_LARGE, fd_ulong_max( 1UL, shmem->cache_class_max[ c ]/( 8UL*shmem->joiner_cnt_max ) ) );
  }

  for( ulong k=0UL; k<RESIDENT_MAX; k++ ) accdb->resident[ k ].acc = UINT_MAX;
  accdb->meta_ring          = &shmem->meta_ring[ epoch_idx ];
  accdb->resident_next      = 0UL;
  accdb->resident_reset_cnt = shmem->cache_reset_cnt;

  accdb->largest_class_acct_max = fd_accdb_cache_largest_class_acct_max( shmem->acquire_acct_max );

  accdb->cred              = shmem->join_cred[ epoch_idx ].val;
  accdb->hazard_cnt        = 0UL;
  accdb->orphan_cnt        = 0UL;
  accdb->preevict_ticks    = 0L;
  accdb->preevict_interval = FD_ACCDB_BG_RATE_TICKS;
  accdb->preevict_pending  = 0;

  accdb->external_epoch_slots = external_epoch_slots;
  accdb->external_epoch_cnt   = external_epoch_cnt;

  accdb->bounce      = _bounce;
  accdb->carry_off   = 0UL;
  accdb->carry_sz    = 0UL;
  accdb->carry_layer = 0UL;

  accdb->delta.chains = (uint *)             ( (uchar *)shmem + shmem->delta.chain_off );
  accdb->delta.pool   = (fd_accdb_delta_t *) ( (uchar *)shmem + shmem->delta.ele_off   );

  accdb->prealloc_failed_at  = ULONG_MAX;

  accdb->ws        = NULL;
  accdb->ws_open   = 0;
  accdb->ws_stage  = NULL;
  accdb->ws_verify = 0;
  accdb->find_open = 0;
  accdb->ws_expect = NULL;
  memset( accdb->ws_metrics, 0, sizeof(accdb->ws_metrics) );
  memset( accdb->metrics,      0, sizeof(fd_accdb_metrics_t) );
  memset( &accdb->write_stats, 0, sizeof(accdb->write_stats) );
  fd_histf_new( accdb->metrics->disk_read_duration,  FD_MHIST_MIN( ACCDB, DISK_READ_DURATION_NANOS  ), FD_MHIST_MAX( ACCDB, DISK_READ_DURATION_NANOS  ) );
  fd_histf_new( accdb->metrics->disk_write_duration, FD_MHIST_MIN( ACCDB, DISK_WRITE_DURATION_NANOS ), FD_MHIST_MAX( ACCDB, DISK_WRITE_DURATION_NANOS ) );

  return accdb;
}

static void delta_reset( fd_accdb_t * accdb );

/* wait_idle waits until the accdb tile has applied every published
   root / purge request and released everything they retired.  The
   accdb tile then does not touch the fork, acc or chunk pools until the
   next request. */

static void
wait_idle( fd_accdb_t * accdb ) {
  while( fd_accdb_requests_pending( accdb ) ) {
    fd_racesan_hook( "accdb_wait_idle:spin" );
    FD_SPIN_PAUSE();
  }
  FD_COMPILER_MFENCE();
}

/* publish_req publishes a new request word, after the fork tree
   updates it describes. */

static void
publish_req( fd_accdb_t *   accdb,
             fd_accdb_req_t req ) {
  FD_COMPILER_MFENCE();
  FD_VOLATILE( accdb->shmem->req.u ) = req.u;
  FD_COMPILER_MFENCE();
  if( FD_UNLIKELY( accdb->sleep ) ) fd_sleep_ring( accdb->sleep, accdb->sleep_tile_id );
}

/* accdb_sync_reset drops join-local cached line handles (stash, orphans,
   resident table) whenever shmem->cache_reset_cnt has advanced since
   this join last checked, so post-reset line_spare cannot collide with
   stale pre-reset local handles. */

static inline void
accdb_sync_reset( fd_accdb_t * accdb ) {
  ulong cnt = __atomic_load_n( &accdb->shmem->cache_reset_cnt, __ATOMIC_ACQUIRE );
  if( FD_LIKELY( accdb->resident_reset_cnt==cnt ) ) return;
  accdb->resident_reset_cnt = cnt;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) accdb->stash_cnt[ c ] = 0UL;
  accdb->orphan_cnt = 0UL;
  for( ulong k=0UL; k<RESIDENT_MAX; k++ ) accdb->resident[ k ].acc = UINT_MAX;
}

/* meta_acquire takes an accmeta for a new version */

static fd_accdb_accmeta_t *
meta_acquire( fd_accdb_t * accdb ) {
  fd_accdb_meta_ring_t * r    = accdb->meta_ring;
  uint *                 slot = &r->e[ r->c.cons%FD_ACCDB_META_RING_N ];
  uint                   idx  = FD_VOLATILE_CONST( *slot );
  if( FD_UNLIKELY( idx==UINT_MAX ) ) {
    if( FD_UNLIKELY( !r->c.want ) ) FD_VOLATILE( r->c.want ) = 1UL;
    return acc_pool_acquire( accdb->acc_pool_join );
  }
  FD_VOLATILE( *slot ) = UINT_MAX;
  r->c.cons++;
  return &accdb->acc_pool[ idx ];
}

/* meta_give gives freed accmetas from the chain that starts at head and
   ends at tail to the joins that want some, and returns the new head,
   or UINT_MAX if none are left.  accdb tile only. */

static uint
meta_give( fd_accdb_t * accdb,
           uint         head,
           uint         tail ) {
  fd_accdb_shmem_t * shmem      = accdb->shmem;
  ulong              joiner_cnt = fd_ulong_min( FD_VOLATILE_CONST( shmem->joiner_cnt ), FD_ACCDB_MAX_JOINERS );
  /* Not in a database so small that they would be missed */
  if( FD_UNLIKELY( 100UL*joiner_cnt*FD_ACCDB_META_RING_N>shmem->max_accounts ) ) return head;
  for( ulong j=0UL; j<joiner_cnt; j++ ) {
    fd_accdb_meta_ring_t * r = &shmem->meta_ring[ j ];
    if( FD_LIKELY( !FD_VOLATILE_CONST( r->c.want ) ) ) continue;
    for(;;) {
      uint * slot = &r->e[ r->p.prod%FD_ACCDB_META_RING_N ];
      if( FD_VOLATILE_CONST( *slot )!=UINT_MAX ) break; /* full */
      uint next = accdb->acc_pool[ head ].map.next;
      FD_COMPILER_MFENCE();  /* our use of the accmeta before it is the join's */
      FD_VOLATILE( *slot ) = head;
      r->p.prod++;
      if( FD_UNLIKELY( head==tail ) ) return UINT_MAX;
      head = next;
    }
  }
  return head;
}

void
fd_accdb_reset( fd_accdb_t * accdb ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;

  /* Once idle, the accdb tile holds nothing that refers to the pools
     rebuilt below.  Compaction keeps a carried tail between steps, so
     it must not be running either.  Partitions are only queued for
     compaction once a snapshot load ends, and snapin resets only before
     loading a full snapshot. */
  wait_idle( accdb );
  /* Stop background_preevict and background_prefetch from starting new
     passes, then wait until every joiner's epoch slot is idle before
     rebuilding pools or resetting cache_class_init and free rings. */
  FD_VOLATILE( shmem->root_fork_id.val ) = USHORT_MAX;
  FD_HW_MFENCE(); /* StoreLoad: matches my_epoch_slot store -> root_fork_id load */
  for(;;) {
    ulong jcnt = fd_ulong_min( FD_VOLATILE_CONST( shmem->joiner_cnt ), FD_ACCDB_MAX_JOINERS );
    int   busy = 0;
    for( ulong i=0UL; i<jcnt; i++ ) {
      if( FD_UNLIKELY( FD_VOLATILE_CONST( shmem->joiner_epochs[ i ].val )!=ULONG_MAX ) ) { busy = 1; break; }
    }
    if( FD_LIKELY( !busy ) ) break;
    fd_racesan_hook( "accdb_reset:wait_epoch" );
    FD_SPIN_PAUSE();
  }
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
    FD_CHECK_CRIT( compaction_dlist_is_empty( accdb->compaction_dlist[ k ], accdb->partition_pool ),
                   "accdb reset while compaction is queued" );
  }

  /* Reset pools through the joiner's existing pointers.  acc_pool and
     chunk_pool use POOL_LAZY=1 so reset is O(1).  fork_pool and
     partition_pool rebuild their free lists in O(max_live_slots) and
     O(partition_cnt), both small. */
  fd_spinlock_acquire( &shmem->grow_lock );
  acc_pool_reset( accdb->acc_pool_join );
  chunk_pool_reset( accdb->chunk_pool );
  fork_pool_reset( accdb->fork_shmem_pool );
  partition_pool_reset( accdb->partition_pool );

  delta_reset( accdb );

  /* Clear hash chains */
  fd_memset( accdb->acc_map, 0xFF, shmem->chain_cnt*sizeof(uint) );

  /* Empty dlists */
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
    compaction_dlist_remove_all( accdb->compaction_dlist[ k ], accdb->partition_pool );
  }
  deferred_free_dlist_remove_all( accdb->deferred_free_dlist, accdb->partition_pool );

  /* Null descends_sets. */
  for( ulong i=0UL; i<shmem->max_live_slots; i++ ) {
    descends_set_null( accdb->fork_pool[ i ].descends );
  }

  /* Reset shmem scalar fields. */
  /* generation keeps counting.  req and done name roots by generation,
     so reusing generations would make a new root look already applied. */
  shmem->root_fork_id   = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  fd_spinlock_new( &shmem->partition_lock );
  shmem->partition_max  = 0UL;
  shmem->partition_fallocated = 0UL;
  fd_spinlock_release( &shmem->grow_lock );

  /* Write heads: sentinel values that force partition-switch on first
     write. */
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
    shmem->whead[ k ] = accdb_offset( shmem->partition_cnt, shmem->partition_sz );
    shmem->has_partition[ k ] = 0;
  }

  /* Cache state: reset watermark to 0 so lines are lazily initialized
     on first use, then bump cache_reset_cnt with release ordering so
     every join drops stale local stashes/orphans/resident handles. */
  fd_accdb_shmem_cache_alloc_reset( shmem );
  __atomic_store_n( &shmem->cache_reset_cnt, shmem->cache_reset_cnt+1UL, __ATOMIC_RELEASE );
  accdb_sync_reset( accdb );

  /* Epoch system: reset epoch and all slot values to idle, but
     preserve joiner_cnt and each tile's my_epoch_slot pointer so that
     tiles which joined during init keep their original slot indices. */
  shmem->epoch = 1UL;
  for( ulong i=0UL; i<FD_ACCDB_MAX_JOINERS; i++ ) shmem->joiner_epochs[ i ].val = ULONG_MAX;

  /* Deferred acc stack. */
  shmem->deferred_acc_head    = UINT_MAX;
  shmem->deferred_acc_tail    = UINT_MAX;
  shmem->deferred_epoch       = 0UL;
  shmem->deferred_fork_head   = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  shmem->deferred_fork_tail   = (fd_accdb_fork_id_t){ .val = USHORT_MAX };

  /* Shared metrics: zero gauges that reflect current state (now empty)
     but preserve counters and capacities. */
  shmem->shmetrics->accounts_total       = 0UL;
  shmem->shmetrics->chunks_used          = 0UL;
  shmem->shmetrics->disk_allocated_bytes = 0UL;
  shmem->shmetrics->disk_current_bytes   = 0UL;
  shmem->shmetrics->disk_used_bytes      = 0UL;
  shmem->shmetrics->in_compaction        = 0;

  shmem->snapshot_loading = 0;

  FD_COMPILER_MFENCE();

  /* Reset local state */
  accdb->acquire_state       = FD_ACCDB_ACQUIRE_STATE_IDLE;
  accdb->lookup_open         = 0;
  memset( &accdb->write_stats, 0, sizeof(accdb->write_stats) );
}

void
fd_accdb_snapshot_load_begin( fd_accdb_t * accdb ) {
  FD_CHECK_CRIT( fd_accdb_snapshot_sync_state( &accdb->shmem->snapshot_sync )==FD_ACCDB_SNAPSHOT_SYNC_IDLE,
                 "snapshot load started while snapshot production active" );
  FD_VOLATILE( accdb->shmem->snapshot_loading ) = 1;
}

static inline void
change_partition( fd_accdb_t *           accdb,
                  accdb_offset_t const * offset_before,
                  accdb_offset_t *       out_offset,
                  int *                  has_partition,
                  uchar                  layer );

void
fd_accdb_snapshot_load_end( fd_accdb_t * accdb ) {
  fd_accdb_flush_metrics( accdb );

  /* Wait for any pending incremental root / purge request to finish so
     its fork chunks and replaced accounts are released and its freed
     partition bytes are visible to the compaction sweep below. */
  wait_idle( accdb );

  /* Once the snapshot is done loading, the cold partition we were
     writing into is left open as the layer 2 head, and we switch the
     layer 0 head to a new hot partition. */
  ulong const cold = FD_ACCDB_COMPACTION_LAYER_CNT-1UL;
  if( FD_LIKELY( accdb->shmem->has_partition[ 0 ] ) ) {
    if( FD_LIKELY( !accdb->shmem->has_partition[ cold ] ) ) {
      accdb_offset_t snap_head = accdb->shmem->whead[ 0 ];
      int            no_head   = 0;
      change_partition( accdb, &snap_head, &accdb->shmem->whead[ 0 ], &no_head, 0 );
      fd_spinlock_acquire( &accdb->shmem->partition_lock );
      accdb->shmem->whead[ cold ]         = snap_head;
      accdb->shmem->has_partition[ cold ] = 1;
      fd_spinlock_release( &accdb->shmem->partition_lock );
    } else {
      change_partition( accdb, &accdb->shmem->whead[ 0 ], &accdb->shmem->whead[ 0 ], &accdb->shmem->has_partition[ 0 ], 0 );
    }
  }

  fd_spinlock_acquire( &accdb->shmem->partition_lock );
  if( FD_LIKELY( accdb->shmem->has_partition[ 0 ] ) ) {
    ulong new_idx = packed_partition_idx( &accdb->shmem->whead[ 0 ] );
    fd_accdb_partition_t * newp = partition_pool_ele( accdb->partition_pool, new_idx );
    FD_VOLATILE( newp->layer ) = 0;
  }

  FD_VOLATILE( accdb->shmem->snapshot_loading ) = 0;

  /* Sweep all partitions written during the load — any that crossed
     the fragmentation threshold while enqueue was suppressed are
     re-checked now and pushed onto the compaction queue. */
  ulong partition_max = accdb->shmem->partition_max;
  for( ulong p=0UL; p<partition_max; p++ ) {
    fd_accdb_shmem_try_enqueue_compaction( accdb->shmem, p );
  }

  fd_spinlock_release( &accdb->shmem->partition_lock );
}

static inline uint
delta_chain( fd_accdb_shmem_t const * accdb,
             uchar const              pubkey[ 32 ] ) {
  uint hash = (uint)fd_hash32( pubkey, accdb->delta.seed );
  return hash & accdb->delta.chain_mask;
}

static int
delta_insert( fd_accdb_t * accdb,
              uchar const  pubkey[ 32 ] ) {
  /* FIXME consider batch inserting */
  fd_accdb_shmem_t * shmem = accdb->shmem;
  if( FD_UNLIKELY( shmem->delta.head >= shmem->delta.ele_max ) ) return 0;

  uint *             chains = accdb->delta.chains;
  uint *             chain  = &chains[ delta_chain( shmem, pubkey ) ];
  fd_accdb_delta_t * pool   = accdb->delta.pool;

  uint head = *chain;
  for( uint cur=head; cur!=UINT_MAX; cur=pool[ cur ].next ) {
    if( FD_UNLIKELY( !memcmp( pool[ cur ].pubkey, pubkey, 32UL ) ) ) return 1;
  }

  ulong idx = shmem->delta.head++;
  fd_accdb_delta_t * delta = &pool[ idx ];
  delta->next = head;
  memcpy( delta->pubkey, pubkey, 32UL );
  *chain = (uint)idx;
  return 1;
}

int
fd_accdb_snapshot_recover_delta( fd_accdb_t *       accdb,
                                 fd_accdb_fork_id_t fork_id ) {
  if( FD_UNLIKELY( fork_id.val>=fork_pool_ele_max( accdb->fork_shmem_pool ) ) ) {
    FD_LOG_CRIT(( "fd_accdb_snapshot_recover_delta: invalid fork id %u (capacity %lu)",
                  (uint)fork_id.val, fork_pool_ele_max( accdb->fork_shmem_pool ) ));
  }

  uint chunk_idx = accdb->fork_pool[ fork_id.val ].shmem->chunk_head;
  while( chunk_idx!=UINT_MAX ) {
    fd_accdb_chunk_t const * chunk = chunk_pool_ele( accdb->chunk_pool, (ulong)chunk_idx );
    ulong        cnt;
    uint const * accs = fd_accdb_chunk_accs( chunk, &cnt );
    for( ulong i=0UL; i<cnt; i++ ) {
      fd_accdb_accmeta_t const * acc = &accdb->acc_pool[ accs[ i ] ];
      if( FD_UNLIKELY( !delta_insert( accdb, acc->key.pubkey ) ) ) return -1;
    }
    chunk_idx = chunk->next;
  }
  return 0;
}

void
fd_accdb_snapshot_save_whead( fd_accdb_t *                   accdb,
                              fd_accdb_snapshot_recovery_t * out ) {
  /* Flush metrics to update disk_current_bytes. */
  fd_accdb_flush_metrics( accdb );

  out->whead_val          = FD_VOLATILE_CONST( accdb->shmem->whead[ 0 ].val );
  out->has_partition      = FD_VOLATILE_CONST( accdb->shmem->has_partition[ 0 ] );
  out->partition_max      = FD_VOLATILE_CONST( accdb->shmem->partition_max );
  out->disk_current_bytes = FD_VOLATILE_CONST( accdb->shmem->shmetrics->disk_current_bytes );

  if( out->has_partition ) {
    accdb_offset_t whead = { .val = out->whead_val };
    ulong idx = packed_partition_idx( &whead );
    fd_accdb_partition_t * part = partition_pool_ele( accdb->partition_pool, idx );
    out->savepoint_bytes_freed = FD_VOLATILE_CONST( part->bytes_freed );
  } else {
    out->savepoint_bytes_freed = 0UL;
  }
}

void
fd_accdb_snapshot_revert_whead( fd_accdb_t *                         accdb,
                                fd_accdb_snapshot_recovery_t const * recover ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;

  /* Partitions are about to be released, so flush metrics first. */
  fd_accdb_flush_metrics( accdb );

  /* The incremental fork purge must be applied, and its accounts
     released, before its partitions are. */
  wait_idle( accdb );

  ulong cur_partition_max = shmem->partition_max;

  /* Materialize the active partition's write_offset from the whead
     before releasing.  Closed partitions have write_offset set by
     change_partition, but the last active partition still has
     write_offset == 0 from its initialization.  The real byte offset
     is encoded in whead[0]. */
  if( shmem->has_partition[ 0 ] && cur_partition_max>recover->partition_max ) {
    ulong active_idx = packed_partition_idx( &shmem->whead[ 0 ] );
    if( active_idx>=recover->partition_max && active_idx<cur_partition_max ) {
      fd_accdb_partition_t * active = partition_pool_ele( accdb->partition_pool, active_idx );
      active->write_offset = packed_partition_offset( &shmem->whead[ 0 ] );
    }
  }

  /* Release partitions that have been previously allocated.  Must hold
     partition_lock because partition_pool_ele_release mutates the
     pool free list.  Before releasing, unlink any partition that sits
     on a compaction dlist (queued flag).

     Release in descending index order so that the LIFO free list
     re-acquires them in ascending order (P, P+1, P+2, ...).  This
     preserves the ascending partition index order expected when the
     released suffix is allocated again. */
  fd_spinlock_acquire( &shmem->partition_lock );
  for( ulong p=cur_partition_max; p>recover->partition_max; p-- ) {
    fd_accdb_partition_t * part = partition_pool_ele( accdb->partition_pool, p-1UL );
    if( FD_UNLIKELY( part->queued ) ) {
      compaction_dlist_ele_remove( accdb->compaction_dlist[ part->layer ], part, accdb->partition_pool );
    }
    FD_VOLATILE( part->write_offset ) = 0UL;
    partition_pool_ele_release( accdb->partition_pool, part );
  }

  shmem->whead[ 0 ].val     = recover->whead_val;
  shmem->has_partition[ 0 ] = recover->has_partition;
  shmem->partition_max      = recover->partition_max;

  /* disk_used_bytes is NOT saved/restored here.  It is implicitly
     reverted by purge_inner -> acc_unlink, which decrements
     disk_used_bytes for each unlinked entry.  The caller must
     complete the purge before calling revert_whead. */

  shmem->shmetrics->disk_current_bytes = recover->disk_current_bytes;

  if( recover->has_partition ) {
    accdb_offset_t sp_off = (accdb_offset_t){ .val = recover->whead_val };
    ulong sp_idx = packed_partition_idx( &sp_off );
    fd_accdb_partition_t * sp = partition_pool_ele( accdb->partition_pool, sp_idx );
    sp->bytes_freed   = recover->savepoint_bytes_freed;
    sp->write_offset  = 0UL;
  }

  fd_spinlock_release( &shmem->partition_lock );
}

fd_accdb_t *
fd_accdb_join( void * shaccdb ) {
  if( FD_UNLIKELY( !shaccdb ) ) {
    FD_LOG_WARNING(( "NULL shaccdb" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shaccdb, fd_accdb_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shaccdb" ));
    return NULL;
  }

  return (fd_accdb_t*)shaccdb;
}

fd_accdb_t *
fd_accdb_join_readonly( void *             ljoin,
                        fd_accdb_shmem_t * shmem,
                        ulong *            my_epoch_slot_rw,
                        int                fd_ro ) {
  if( FD_UNLIKELY( !ljoin ) ) {
    FD_LOG_WARNING(( "NULL ljoin" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)ljoin, fd_accdb_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned ljoin" ));
    return NULL;
  }

  if( FD_UNLIKELY( !my_epoch_slot_rw ) ) {
    FD_LOG_WARNING(( "NULL my_epoch_slot_rw" ));
    return NULL;
  }

  ulong max_live_slots               = shmem->max_live_slots;
  ulong max_accounts                 = shmem->max_accounts;
  ulong chunk_max                    = shmem->chunk_max;
  ulong partition_cnt                = shmem->partition_cnt;

  ulong chain_cnt = fd_ulong_pow2_up( (max_accounts>>1) + (max_accounts&1UL) );

  /* Recompute the same shmem scratch layout that fd_accdb_shmem_new
     used.  All FD_SCRATCH_ALLOC_APPEND calls here only compute pointer
     offsets — they do not write to shmem. */
  FD_SCRATCH_ALLOC_INIT( l, shmem );
                             FD_SCRATCH_ALLOC_APPEND( l, FD_ACCDB_SHMEM_ALIGN,           sizeof(fd_accdb_shmem_t)                                );
  void * _fork_pool_ele    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_fork_shmem_t), max_live_slots*sizeof(fd_accdb_fork_shmem_t)            );
  void * _descends_sets    = FD_SCRATCH_ALLOC_APPEND( l, descends_set_align(),           max_live_slots*descends_set_footprint( max_live_slots ) );
  void * _acc_map          = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                  chain_cnt*sizeof(uint)                                  );
  void * _acc_pool_ele     = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_accmeta_t),    max_accounts*sizeof(fd_accdb_accmeta_t)                 );
                             FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_chunk_t),      chunk_max*sizeof(fd_accdb_chunk_t)                      );
                             FD_SCRATCH_ALLOC_APPEND( l, partition_pool_align(),         partition_pool_footprint( partition_cnt )               );
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
                             FD_SCRATCH_ALLOC_APPEND( l, compaction_dlist_align(),       compaction_dlist_footprint()                            );
  }
                             FD_SCRATCH_ALLOC_APPEND( l, deferred_free_dlist_align(),    deferred_free_dlist_footprint()                         );

  FD_SCRATCH_ALLOC_INIT( l2, ljoin );
  fd_accdb_t * accdb      = FD_SCRATCH_ALLOC_APPEND( l2, fd_accdb_align(),         sizeof(fd_accdb_t)                     );
  void * _local_fork_pool = FD_SCRATCH_ALLOC_APPEND( l2, alignof(fd_accdb_fork_t), max_live_slots*sizeof(fd_accdb_fork_t) );

  accdb->fd    = fd_ro;
  accdb->acquire_state = FD_ACCDB_ACQUIRE_STATE_IDLE;
  accdb->lookup_open   = 0;
  accdb->shmem = shmem;
  FD_TEST( acc_pool_join( accdb->acc_pool_join, shmem->acc_pool, _acc_pool_ele, max_accounts ) );
  accdb->acc_pool = accdb->acc_pool_join->ele;
  accdb->acc_map  = _acc_map;
  accdb->overwrites = (uint *)( (uchar *)shmem + shmem->overwrites_off );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) accdb->cache[ c ] = (uchar *)shmem + shmem->cache_region_off[ c ];

  /* Writer-only structures: leave NULL so any accidental writer-path
     call from a readonly joiner crashes loudly rather than corrupting
     state. */
  accdb->partition_pool      = NULL;
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) accdb->compaction_dlist[ k ] = NULL;
  accdb->deferred_free_dlist = NULL;
  accdb->delta.chains        = NULL;
  accdb->delta.pool          = NULL;

  FD_TEST( fork_pool_join( accdb->fork_shmem_pool, shmem->fork_pool, _fork_pool_ele, max_live_slots ) );
  accdb->fork_pool = _local_fork_pool;
  for( ulong i=0UL; i<max_live_slots; i++ ) {
    fd_accdb_fork_t * fork = &accdb->fork_pool[ i ];
    fork->shmem    = fork_pool_ele( accdb->fork_shmem_pool, i );
    fork->descends = descends_set_join( (uchar *)_descends_sets + i*descends_set_footprint( max_live_slots ) );
    FD_TEST( fork->shmem );
    FD_TEST( fork->descends );
  }

  /* my_epoch_slot_rw points at memory owned by this joiner (e.g. a
     private per-tile fseq) that the joiner can write to.  The
     accdb tile sees it via its external_epoch_slots[] array (mapped
     read-only) and includes it in its compaction epoch scan.
     Storing through this pointer is the only side effect a readonly
     joiner has on shared state. */
  accdb->my_epoch_slot = my_epoch_slot_rw;

  /* Readonly joiners do not own external slots themselves; only the
     compaction tile / writer joiners do. */
  accdb->external_epoch_slots = NULL;
  accdb->external_epoch_cnt   = 0UL;
  accdb->bounce               = NULL;

  accdb->prealloc_failed_at  = ULONG_MAX;

  accdb->ws        = NULL;
  accdb->ws_open   = 0;
  accdb->ws_stage  = NULL;
  accdb->ws_verify = 0;
  accdb->find_open = 0;
  accdb->ws_expect = NULL;
  memset( accdb->ws_metrics, 0, sizeof(accdb->ws_metrics) );
  memset( accdb->metrics,      0, sizeof(fd_accdb_metrics_t) );
  memset( &accdb->write_stats, 0, sizeof(accdb->write_stats) );
  fd_histf_new( accdb->metrics->disk_read_duration,  FD_MHIST_MIN( ACCDB, DISK_READ_DURATION_NANOS  ), FD_MHIST_MAX( ACCDB, DISK_READ_DURATION_NANOS  ) );
  fd_histf_new( accdb->metrics->disk_write_duration, FD_MHIST_MIN( ACCDB, DISK_WRITE_DURATION_NANOS ), FD_MHIST_MAX( ACCDB, DISK_WRITE_DURATION_NANOS ) );

  return accdb;
}

fd_accdb_fork_id_t
fd_accdb_attach_child( fd_accdb_t *       accdb,
                       fd_accdb_fork_id_t parent_fork_id ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;

  if( FD_UNLIKELY( shmem->generation==UINT_MAX ) ) FD_LOG_ERR(( "accdb ran out of generation sequence numbers, restart required" ));

  /* The pool can be exhausted by forks that are purged or rooted past
     but not yet released.  The accdb tile releases them once concurrent
     readers drain. */
  fd_accdb_fork_shmem_t * acquired = fork_pool_acquire( accdb->fork_shmem_pool );
  if( FD_UNLIKELY( !acquired ) ) {
    wait_idle( accdb );
    acquired = fork_pool_acquire( accdb->fork_shmem_pool );
    FD_CHECK_CRIT( acquired, "accdb fork pool exhausted" );
  }
  ulong idx = fork_pool_idx( accdb->fork_shmem_pool, acquired );

  fd_accdb_fork_t * fork = &accdb->fork_pool[ idx ];
  fd_accdb_fork_id_t fork_id = { .val = (ushort)idx };

  /* The slot's previous fork may still have its bit set in the
     descends_set of a fork that descended from it.  That bit was
     harmless while the slot was retired (a rooted fork's accounts are
     visible by generation, a purged fork had no live descendants), but
     it would make the new fork look like an ancestor.  Clear it before
     the new fork can write any account. */
  for( ulong i=0UL; i<shmem->max_live_slots; i++ ) descends_set_remove( accdb->fork_pool[ i ].descends, idx );

  fork->shmem->child_id   = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  fork->shmem->sibling_id = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  fork->shmem->generation = shmem->generation++;
  fork->shmem->chunk_head = UINT_MAX;

  if( FD_UNLIKELY( parent_fork_id.val==USHORT_MAX ) ) {
    /* Published as both the applied and the requested root, so the
       accdb tile has nothing to root.  The request keeps purge_seq
       (the accdb tile is idle, so every purge is applied). */
    FD_CHECK_CRIT( shmem->root_fork_id.val==USHORT_MAX, "accdb root fork already exists" );
    fork->shmem->parent_id = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
    descends_set_null( fork->descends );
    FD_VOLATILE( shmem->root_fork_id ) = fork_id;
    fd_accdb_req_t req = shmem->req;
    req.root_gen = fork->shmem->generation;
    publish_req( accdb, req );
  } else {
    /* Forks below the requested root have a single child that the
       accdb tile may be rooting.  Every other live fork descends from
       the requested root and so is newer. */
    fd_accdb_fork_t * parent = &accdb->fork_pool[ parent_fork_id.val ];
    FD_CHECK_CRIT( shmem->root_fork_id.val!=USHORT_MAX, "attach_child before the root fork exists" );
    FD_CHECK_CRIT( parent->shmem->generation>=shmem->req.root_gen, "attach_child parent is an ancestor of the root" );
    fork->shmem->parent_id  = parent_fork_id;
    fork->shmem->sibling_id = parent->shmem->child_id;
    descends_set_copy( fork->descends, parent->descends );
    descends_set_insert( fork->descends, parent_fork_id.val );
    parent->shmem->child_id = fork_id;
  }

  FD_TEST( !descends_set_test( fork->descends, fork_id.val ) );

  return fork_id;
}

static int
grow_locked( fd_accdb_t * accdb,
             ulong        partition_idx,
             uchar        layer,
             ulong        prior_partition_idx,
             int          preallocated ) {
  for( ulong p=accdb->shmem->partition_fallocated; p<=partition_idx; p++ ) {
    FD_LOG_INFO(( "growing accounts database from %lu GiB to %lu GiB", p*accdb->shmem->partition_sz/(1UL<<30UL), (p+1UL)*accdb->shmem->partition_sz/(1UL<<30UL) ));

    long fallocate_nanos = -fd_log_wallclock();
    int  result          = fallocate( accdb->fd, 0, (long)(p*accdb->shmem->partition_sz), (long)accdb->shmem->partition_sz );
    fallocate_nanos     += fd_log_wallclock();
    if( FD_UNLIKELY( -1==result ) ) {
      if( FD_LIKELY( preallocated ) ) return errno;
      if( FD_LIKELY( errno==ENOSPC ) ) FD_LOG_ERR(( "fallocate() failed (%d-%s). The accounts database filled "
                                                    "the disk it is on, trying to grow from %lu GiB to %lu GiB. Please "
                                                    "free up disk space and restart the validator.",
                                                    errno, fd_io_strerror( errno ), p*accdb->shmem->partition_sz/(1UL<<30UL), (p+1UL)*accdb->shmem->partition_sz/(1UL<<30UL) ));
      else FD_LOG_ERR(( "fallocate() failed (%d-%s)", errno, fd_io_strerror( errno ) ));
    }

    FD_VOLATILE( accdb->shmem->partition_fallocated ) = p+1UL;
    accdb->shmem->shmetrics->disk_allocated_bytes = (p+1UL)*accdb->shmem->partition_sz;

    fd_event_accdb_partition_added_t ev = {
      .partition_idx        = p,
      .prior_partition_idx  = p==partition_idx ? prior_partition_idx : ULONG_MAX,
      .layer                = layer,
      .old_partition_max    = p,
      .new_partition_max    = p+1UL,
      .partition_sz         = accdb->shmem->partition_sz,
      .disk_allocated_bytes = (p+1UL)*accdb->shmem->partition_sz,
      .duration_fallocate_nanos = (ulong)fd_long_max( fallocate_nanos, 0L ),
      .preallocated         = preallocated,
    };
    fd_event_report_accdb_partition_added( &ev );
  }
  return 0;
}

static inline void
change_partition( fd_accdb_t *           accdb,
                  accdb_offset_t const * offset_before,
                  accdb_offset_t *       out_offset,
                  int *                  has_partition,
                  uchar                  layer ) {
  /* New data will not fit in the current partition, so we need to
     move to the next one.  */
  fd_spinlock_acquire( &accdb->shmem->partition_lock );
  ulong partition_idx_before = packed_partition_idx( offset_before );
  ulong partition_offset_before = packed_partition_offset( offset_before );
  if( FD_LIKELY( *has_partition ) ) {
    fd_accdb_partition_t * before = partition_pool_ele( accdb->partition_pool, partition_idx_before );
    before->write_offset = partition_offset_before;
  }

  /* Single rdtsc per partition lifecycle event: stamp the closing
     partition's filled time and the new partition's created time off
     the same sample. */
  long now_ticks = (long)fd_tickcount();

  ulong free_size = accdb->shmem->partition_sz - partition_offset_before;
  if( FD_LIKELY( *has_partition ) ) {
    fd_accdb_partition_t * old = partition_pool_ele( accdb->partition_pool, partition_idx_before );
    FD_ATOMIC_FETCH_AND_ADD( &old->bytes_freed, free_size );
    FD_VOLATILE( old->filled_ticks ) = now_ticks;
    /* The tail slack is now committed dead — count it as current
       (written-through) so fragmentation reflects it. */
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->disk_current_bytes, free_size );
  }

  if( FD_UNLIKELY( !partition_pool_free( accdb->partition_pool ) ) ) FD_LOG_ERR(( "accounts database file is at capacity" ));
  fd_accdb_partition_t * partition = partition_pool_ele_acquire( accdb->partition_pool );
  partition->bytes_freed       = 0UL;
  partition->marked_compaction = 0;
  partition->layer             = layer;
  partition->read_ops          = 0UL;
  partition->bytes_read        = 0UL;
  partition->write_ops         = 0UL;
  partition->bytes_written     = 0UL;
  partition->write_offset      = 0UL;
  partition->compaction_offset = 0UL;
  partition->created_ticks     = now_ticks;
  partition->filled_ticks      = 0L;
  partition->queued            = 0;
  partition->compacting_now    = 0;

  ulong new_partition_idx = partition_pool_idx( accdb->partition_pool, partition );
  int had_partition = *has_partition;

  /* Snapshot-load tiering: accounts loaded from a snapshot never get
     a second write, so compaction-driven promotion never fires and
     they would otherwise live in Hot forever.  When snapshot_loading
     is set, tag the new partition as Cold up front.
     fd_accdb_snapshot_load_end transfers the last snapshot partition
     to the Cold write head if that head is not already set. */
  if( FD_UNLIKELY( FD_VOLATILE_CONST( accdb->shmem->snapshot_loading ) && layer==0 ) ) {
    FD_VOLATILE( partition->layer ) = FD_ACCDB_COMPACTION_LAYER_CNT-1UL;
  }

  if( FD_UNLIKELY( new_partition_idx>=accdb->shmem->partition_max ) ) FD_VOLATILE( accdb->shmem->partition_max ) = new_partition_idx+1UL;
  fd_spinlock_release( &accdb->shmem->partition_lock );

  /* Back the partition before publishing the head, so no writer
     reserves into it while fallocate is running.  Layer-0 writers spin
     on the head until then. */
  if( FD_UNLIKELY( new_partition_idx>=FD_VOLATILE_CONST( accdb->shmem->partition_fallocated ) ) ) {
    fd_spinlock_acquire( &accdb->shmem->grow_lock );
    grow_locked( accdb, new_partition_idx, layer, had_partition ? partition_idx_before : ULONG_MAX, 0 );
    fd_spinlock_release( &accdb->shmem->grow_lock );
  }

  fd_spinlock_acquire( &accdb->shmem->partition_lock );
  *out_offset   = accdb_offset( new_partition_idx, 0UL );
  FD_COMPILER_MFENCE();
  *has_partition = 1;
  if( FD_LIKELY( had_partition && partition_idx_before!=new_partition_idx ) ) {
    fd_accdb_shmem_try_enqueue_compaction( accdb->shmem, partition_idx_before );
  }
  fd_spinlock_release( &accdb->shmem->partition_lock );
}

/* Reserve sz bytes in the layer-0 write head and set
   out_partition_idx to where they landed.  Bumps no counters. */

static inline ulong
reserve_next_write( fd_accdb_t * accdb,
                    ulong        sz,
                    ulong *      out_partition_idx ) {
  for(;;) {
    accdb_offset_t offset = { .val = FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->whead[ 0 ].val, sz ) };
    if( FD_LIKELY( packed_partition_offset( &offset )+sz<=accdb->shmem->partition_sz ) ) {
      *out_partition_idx = packed_partition_idx( &offset );
      return packed_partition_file_offset( &offset, accdb->shmem->partition_sz );
    }

    if( FD_UNLIKELY( packed_partition_offset( &offset )>accdb->shmem->partition_sz ) ) {
      /* This can happen if another thread also raced to allocate the
         next write and won.  Wait for the partition switch to finish
         before retrying, so we do not keep doing fetch-and-adds that
         advance the offset further past the boundary.

         A switch is detected by the head moving to a different
         partition index OR its offset dropping back to a valid position
         (a switch resets the offset to 0).  We must not key the wait
         solely on the index changing: the initial write head is a
         sentinel whose packed index can coincide with a real pool
         index. */
      ulong stale_partition = packed_partition_idx( &offset );
      for(;;) {
        accdb_offset_t cur = { .val = FD_VOLATILE_CONST( accdb->shmem->whead[ 0 ].val ) };
        if( packed_partition_idx( &cur )!=stale_partition ) break;
        if( packed_partition_offset( &cur )<=accdb->shmem->partition_sz ) break;
        fd_racesan_hook( "accdb_reserve:switch_wait" );
        FD_SPIN_PAUSE();
      }
      continue;
    }

    change_partition( accdb, &offset, &accdb->shmem->whead[ 0 ], &accdb->shmem->has_partition[ 0 ], 0 );
  }
}

/* Reserve sz bytes.  Layer-0 write metrics are deferred until
   explicitly flushed. */

static inline ulong
allocate_next_write( fd_accdb_t * accdb,
                     ulong        sz ) {
  ulong partition_idx;
  ulong file_offset = reserve_next_write( accdb, sz, &partition_idx );

  /* Very rarely the reservation crosses into a new partition.  Since
     stats are aggregated per-partition, any accumulated stats are
     flushed and reset to accommodate the new partition. */
  if( FD_LIKELY( accdb->write_stats.num_ops ) &&
      FD_UNLIKELY( accdb->write_stats.partition_idx!=partition_idx ) ) {
    fd_accdb_flush_metrics( accdb );
  }

  accdb->write_stats.partition_idx  = partition_idx;
  accdb->write_stats.bytes         += sz;
  accdb->write_stats.num_ops++;
  return file_offset;
}

/* write_iov writes iov[0,n) (sz bytes in all) at file offset off,
   retrying partial writes.  n<=IOV_MAX. */

static void
write_iov( fd_accdb_t *   accdb,
           ulong          off,
           struct iovec * iov,
           ulong          n,
           ulong          sz ) {
  ulong i0 = 0UL;
  for( ulong done=0UL; done<sz; ) {
    long before = fd_log_wallclock();
    long r      = pwritev2( accdb->fd, iov+i0, (int)( n-i0 ), (long)( off+done ), 0 );
    if( FD_UNLIKELY( -1==r && ( errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK ) ) ) continue;
    else if( FD_UNLIKELY( -1==r ) ) FD_LOG_ERR(( "pwritev2() failed (%d-%s)", errno, fd_io_strerror( errno ) ));
    else if( FD_UNLIKELY( !r ) ) FD_LOG_ERR(( "accounts database is corrupt, pwritev2() returned 0 at offset %lu", off+done ));
    fd_histf_sample( accdb->metrics->disk_write_duration, (ulong)fd_long_max( fd_log_wallclock()-before, 0L ) );
    done += (ulong)r;
    accdb->metrics->bytes_written += (ulong)r;
    accdb->metrics->write_ops++;
    for( ulong u=(ulong)r; u; ) {
      if( u>=iov[ i0 ].iov_len ) { u -= iov[ i0 ].iov_len; iov[ i0 ].iov_len = 0UL; i0++; }
      else { iov[ i0 ].iov_base = (uchar *)iov[ i0 ].iov_base + u; iov[ i0 ].iov_len -= u; u = 0UL; }
    }
  }
}

/* fadvise_willneed hints the kernel to queue asynchronous NVMe reads
   for [off, off+sz) without blocking. */

static inline void
fadvise_willneed( fd_accdb_t * accdb,
                  ulong        off,
                  ulong        sz ) {
# if defined(__linux__) && defined(POSIX_FADV_WILLNEED)
  if( FD_LIKELY( accdb->fd>=0 && sz ) ) {
    (void)posix_fadvise( accdb->fd, (off_t)off, (off_t)sz, POSIX_FADV_WILLNEED );
  }
# else
  (void)accdb; (void)off; (void)sz;
# endif
}

/* read_full reads sz bytes at file offset off into buf.  preadv2, not
   pread: callers such as exec tiles allow only preadv2 on the accounts fd. */

static void
read_full( fd_accdb_t * accdb,
           ulong        off,
           void *       buf,
           ulong        sz ) {
  for( ulong done=0UL; done<sz; ) {
    struct iovec iov = { .iov_base = (uchar *)buf+done, .iov_len = sz-done };
    long before = fd_log_wallclock();
    long r      = preadv2( accdb->fd, &iov, 1, (long)( off+done ), 0 );
    if( FD_UNLIKELY( -1==r && ( errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK ) ) ) continue;
    else if( FD_UNLIKELY( -1==r ) ) FD_LOG_ERR(( "preadv2() failed (%d-%s)", errno, fd_io_strerror( errno ) ));
    else if( FD_UNLIKELY( !r ) ) FD_LOG_ERR(( "accounts database is corrupt, data expected at offset %lu with size %lu exceeded file extents", off+done, sz ));
    fd_histf_sample( accdb->metrics->disk_read_duration, (ulong)fd_long_max( fd_log_wallclock()-before, 0L ) );
    fd_accdb_partition_read_bump( accdb, off+done, (ulong)r );
    done += (ulong)r;
    accdb->metrics->bytes_read += (ulong)r;
    accdb->metrics->read_ops++;
  }
}

/* Data word and disk offset.  A version is bound to a line while its
   data word is VALID and names it.  The offset is DIRTY(line) while that
   line holds the only copy.  Only clean versions are unbound, so a cold
   load always finds its record on disk. */

static inline ulong
rec_sz( uint es ) {
  return sizeof(fd_accdb_disk_meta_t)+(ulong)FD_ACCDB_SIZE_DATA( es );
}

/* off_swap sets the offset to `to` and frees the record it replaced,
   if any (es: its size word). */

static void
off_swap( fd_accdb_t *         accdb,
          fd_accdb_accmeta_t * meta,
          ulong                to,
          uint                 es ) {
  ulong old = fd_accdb_acc_xchg_offset( meta, to );
  if( FD_LIKELY( !FD_ACCDB_OFF_CLEAN( old ) ) ) return;
  fd_accdb_shmem_bytes_freed( accdb->shmem, old, rec_sz( es ) );
  FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->disk_used_bytes, rec_sz( es ) );
}

/* off_publish swaps DIRTY(cidx) for the written-back record off.  If a
   commit or unlink got there first, the record is freed instead. */

static void
off_publish( fd_accdb_t *         accdb,
             fd_accdb_accmeta_t * meta,
             uint                 cidx,
             ulong                off,
             ulong                sz ) {
  ushort f    = fd_accdb_acc_fork_id( meta );
  ulong  dirty = fd_accdb_acc_pack_offset_fork( FD_ACCDB_OFF_DIRTY( cidx ), f );
  if( FD_LIKELY( FD_ATOMIC_CAS( &meta->offset_fork, dirty, fd_accdb_acc_pack_offset_fork( off, f ) )==dirty ) ) return;
  fd_accdb_shmem_bytes_freed( accdb->shmem, off, sz );
  FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->disk_used_bytes, sz );
}

/* Cache lines.  An acquire holds a line by an entry in its join's
   hazard list.

   Hold vs evict (Dekker): the holder stores its entry, fences, then
   waits out EVICTING and checks the binding.  The evictor claims
   (SHARED -> EVICTING), fences, then scans every list.  Either the scan
   sees the entry (the line goes back) or the holder sees the unbind.

   In-place commit vs evict (Dekker): the committer swaps the offset to
   UPDATING then loads the state; the evictor claims then loads the
   offset.  Whoever loses backs off. */

static inline fd_accdb_cache_line_t *
line_at( fd_accdb_t * accdb,
         uint         cidx ) {
  return cache_line( accdb, FD_ACCDB_ACC_CIDX_CLASS( cidx ), FD_ACCDB_ACC_CIDX_IDX( cidx ) );
}

/* line_seq_open / close bracket a rewrite of a line's bytes for unheld
   readers: seq is odd in between.  open always moves to a new odd value,
   even if the last open was never closed. */

static inline void
line_seq_open( fd_accdb_cache_line_t * line ) {
  FD_VOLATILE( line->seq ) = ( line->seq+1UL )|1UL;
  FD_COMPILER_MFENCE();  /* the odd seq before any byte we write */
}

static inline void
line_seq_close( fd_accdb_cache_line_t * line ) {
  FD_COMPILER_MFENCE();  /* the bytes before the even seq */
  FD_VOLATILE( line->seq ) = line->seq+1UL;
}

/* From this size on (its least x86_non_temporal_threshold, 0x4040, rounded
   down) glibc may copy with non-temporal stores. */

#define STREAM_SZ_MIN (16384UL)

/* line_grab takes a FREE line, OWNED by us, if nobody grabs it first. */

static inline int
line_grab( fd_accdb_cache_line_t * line ) {
  if( FD_UNLIKELY( FD_VOLATILE_CONST( line->state )!=FD_ACCDB_LINE_FREE ) ) return 0;
  if( FD_UNLIKELY( FD_ATOMIC_CAS( &line->state, FD_ACCDB_LINE_FREE, FD_ACCDB_LINE_OWNED )!=FD_ACCDB_LINE_FREE ) ) return 0;
  line->pin_cnt  = 0;
  line->pin_dead = 0;
  line->keep     = 0;
  line_seq_open( line );
  return 1;
}

/* line_publish makes a line we own SHARED, with one more CLOCK lap. */

static inline void
line_publish( fd_accdb_cache_line_t * line ) {
  FD_VOLATILE( line->hot ) = 1;
  FD_COMPILER_MFENCE();  /* its bytes and fields before the state */
  FD_VOLATILE( line->state ) = FD_ACCDB_LINE_SHARED;
}

/* line_publish_prefetch makes an off-thread prefetched line SHARED with
   two CLOCK laps of hotness so slot N churn does not evict an N+1..N+3
   prefetched account before it executes. */

static inline void
line_publish_prefetch( fd_accdb_cache_line_t * line ) {
  FD_VOLATILE( line->hot ) = 2;
  FD_COMPILER_MFENCE();  /* its bytes and fields before the state */
  FD_VOLATILE( line->state ) = FD_ACCDB_LINE_SHARED;
}

/* hazard_list_has returns whether join j holds line cidx.  The AVX-512
   path reads whole vectors (the list is padded). */

static inline int
hazard_list_has( fd_accdb_shmem_t const * shmem,
                 ulong                    j,
                 uint                     cidx ) {
  ulong        cnt = fd_ulong_min( FD_VOLATILE_CONST( shmem->cache_hazard[ j ].cnt ), FD_ACCDB_HAZARD_MAX );
  uint const * arr = shmem->cache_hazard[ j ].cidx;
  FD_COMPILER_MFENCE();  /* cnt before the entries */
#if FD_HAS_AVX512
  wwu_t want = wwu_bcast( cidx );
  for( ulong k=0UL; k<cnt; k+=16UL ) {
    uint hit = (uint)wwu_eq( wwu_ldu( arr+k ), want );
    if( FD_UNLIKELY( hit ) ) {
      /* a hit past cnt is padding: either way the scan ends */
      return !!( hit & (uint)fd_ulong_mask_lsb( (int)fd_ulong_min( cnt-k, 16UL ) ) );
    }
  }
#else
  for( ulong k=0UL; k<cnt; k++ ) if( FD_UNLIKELY( FD_VOLATILE_CONST( arr[ k ] )==cidx ) ) return 1;
#endif
  return 0;
}

/* hazard_scan sets held[k] if any join holds line cidx[k].  A batch is
   checked in one pass over every list, against a hash table. */

static void
hazard_scan( fd_accdb_t * accdb,
             uint const * cidx,
             uchar *      held,
             ulong        cnt ) {
  enum { tab_lg = 7, tab_sz = 1<<tab_lg };       /* 2*RECLAIM_MAX slots: load <= 1/2 */
  FD_STATIC_ASSERT( tab_sz==2UL*RECLAIM_MAX, reclaim_tab );
  ulong const mul = 0x9E3779B97F4A7C15UL;       /* Fibonacci hashing: top tab_lg bits of cidx*mul */

  fd_accdb_shmem_t * shmem = accdb->shmem;
  ulong joiner_cnt = fd_ulong_min( FD_VOLATILE_CONST( shmem->joiner_cnt ), FD_ACCDB_MAX_JOINERS );
  FD_HW_MFENCE();  /* StoreLoad: our claims before the entries (holders' Dekker) */
  fd_racesan_hook( "accdb_hazard:pre_scan" );

  /* One line: a linear scan of each list */
  if( cnt==1UL ) {
    held[ 0 ] = 0;
    for( ulong j=0UL; j<joiner_cnt && !held[ 0 ]; j++ ) held[ 0 ] = (uchar)hazard_list_has( shmem, j, cidx[ 0 ] );
    return;
  }

  /* Hash the batch */
  uint  tab[ tab_sz ];   /* cidx+1, 0 empty */
  uchar pos[ tab_sz ];
  memset( tab, 0, sizeof(tab) );
  for( ulong k=0UL; k<cnt; k++ ) {
    held[ k ] = 0;
    ulong h = ( (ulong)cidx[ k ]*mul )>>( 64-tab_lg );
    while( tab[ h ] ) h = ( h+1UL )&( (ulong)tab_sz-1UL );
    tab[ h ] = cidx[ k ]+1U;
    pos[ h ] = (uchar)k;
  }

  /* Look up every entry of every list */
  for( ulong j=0UL; j<joiner_cnt; j++ ) {
    ulong        n   = fd_ulong_min( FD_VOLATILE_CONST( shmem->cache_hazard[ j ].cnt ), FD_ACCDB_HAZARD_MAX );
    uint const * arr = shmem->cache_hazard[ j ].cidx;
    FD_COMPILER_MFENCE();  /* cnt before the entries */
    for( ulong e=0UL; e<n; e++ ) {
      uint c = FD_VOLATILE_CONST( arr[ e ] );
      if( c==FD_ACCDB_ACC_CIDX_INVAL ) continue;
      for( ulong h=( (ulong)c*mul )>>( 64-tab_lg ); tab[ h ]; h=( h+1UL )&( (ulong)tab_sz-1UL ) ) {
        if( FD_UNLIKELY( tab[ h ]==c+1U ) ) { held[ pos[ h ] ] = 1; break; }
      }
    }
  }
}

/* line_scan sets held[k] if any join holds line cidx[k] or WaveState
   pins it (pin_cnt > 0).  Whoever pins a line already holds it, so if
   hazard_scan missed the holder, pin_cnt is already visible. */

static inline void
line_scan( fd_accdb_t * accdb,
           uint const * cidx,
           uchar *      held,
           ulong        cnt ) {
  hazard_scan( accdb, cidx, held, cnt );
  FD_COMPILER_MFENCE();  /* hazard entries before pin_cnt */
  for( ulong k=0UL; k<cnt; k++ ) held[ k ] |= !!FD_VOLATILE_CONST( line_at( accdb, cidx[ k ] )->pin_cnt );
}

/* line_writeback writes back the lines with dirty[k] set, one pwritev2
   per partition-sized chunk, and publishes their offsets. */

static void
line_writeback( fd_accdb_t *             accdb,
                uint const *             cidx,
                fd_accdb_cache_line_t ** line,
                uchar const *            dirty,
                ulong                    cnt ) {
  fd_accdb_disk_meta_t hdr[ RECLAIM_MAX ];
  struct iovec         iov[ 2UL*RECLAIM_MAX ];
  ulong                rsz[ RECLAIM_MAX ];
  uint                 who[ RECLAIM_MAX ];
  ulong n  = 0UL;
  ulong sz = 0UL;
  for( ulong k=0UL; k<=cnt; k++ ) {
    /* Skip clean lines */
    ulong esz = 0UL;
    if( k<cnt ) {
      if( !dirty[ k ] ) continue;
      esz = rec_sz( FD_ACCDB_DATA_ES( FD_VOLATILE_CONST( accdb->acc_pool[ line[ k ]->acc_idx ].data ) ) );
    }

    /* Flush the chunk at the end, or when it would overflow a partition */
    if( n && ( k==cnt || sz+esz>accdb->shmem->partition_sz ) ) {
      ulong off = allocate_next_write( accdb, sz );
      write_iov( accdb, off, iov, 2UL*n, sz );
      FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->disk_used_bytes, sz );
      fd_racesan_hook( "accdb_writeback:post_write" );
      FD_COMPILER_MFENCE();  /* the records before their offsets */
      for( ulong x=0UL; x<n; x++ ) {
        off_publish( accdb, &accdb->acc_pool[ line[ who[ x ] ]->acc_idx ], cidx[ who[ x ] ], off, rsz[ x ] );
        off += rsz[ x ];
      }
      n = 0UL; sz = 0UL;
    }
    if( k==cnt ) break;

    /* Queue the record: header, then the line's bytes */
    fd_accdb_accmeta_t const * m = &accdb->acc_pool[ line[ k ]->acc_idx ];
    fd_memcpy( hdr[ n ].pubkey, m->key.pubkey, 32UL );
    hdr[ n ].size       = (uint)( esz-sizeof(fd_accdb_disk_meta_t) );
    hdr[ n ].generation = m->key.generation;
    fd_memcpy( hdr[ n ].owner, line[ k ]->owner, 32UL );
    iov[ 2UL*n     ] = (struct iovec){ .iov_base = &hdr[ n ],     .iov_len = sizeof(fd_accdb_disk_meta_t) };
    iov[ 2UL*n+1UL ] = (struct iovec){ .iov_base = line[ k ]+1UL, .iov_len = hdr[ n ].size };
    rsz[ n ] = esz;
    who[ n ] = (uint)k;
    n++;
    sz += esz;
  }
}

/* The list of retired lines of a class (see "Free lines").  A listed
   line is FREE, but CLOCK may take it like any other: whoever takes it
   from the list finds that out in line_grab.  When such a line retires
   again it is still listed, and is not put in twice.

   retired_put: the state is FREE before listed is looked at.
   retired_get: listed is cleared before the state is looked at.
   Both are full fences, so a line that is freed while it is taken from
   the list ends up in the list or with the taker. */

static void
retired_put( fd_accdb_t * accdb,
             uint         cidx ) {
  fd_accdb_cache_line_t * line = line_at( accdb, cidx );
  FD_COMPILER_MFENCE();  /* what we did to the line before it is free */
  FD_VOLATILE( line->state ) = FD_ACCDB_LINE_FREE;
  if( FD_UNLIKELY( FD_ATOMIC_XCHG( &line->listed, (uchar)1 ) ) ) return;

  ulong   c    = FD_ACCDB_ACC_CIDX_CLASS( cidx );
  ulong * head = &accdb->shmem->cache_retired[ c ].head;
  FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->cache_retired[ c ].put, 1UL );
  for(;;) {
    ulong h = FD_VOLATILE_CONST( *head );
    FD_VOLATILE( line->next ) = (uint)h;
    FD_COMPILER_MFENCE();  /* the link before the head */
    if( FD_LIKELY( FD_ATOMIC_CAS( head, h, ( ( ( h>>32 )+1UL )<<32 ) | (ulong)cidx )==h ) ) return;
    FD_SPIN_PAUSE();
  }
}

/* retired_free frees the line of a retired version.  One that a writer
   would like back is not offered to others, but CLOCK takes it if there
   is nothing better. */

static inline void
retired_free( fd_accdb_t * accdb,
              uint         cidx ) {
  fd_accdb_cache_line_t * line = line_at( accdb, cidx );
  if( FD_LIKELY( !line->keep ) ) { retired_put( accdb, cidx ); return; }
  FD_COMPILER_MFENCE();  /* what we did to the line before it is free */
  FD_VOLATILE( line->state ) = FD_ACCDB_LINE_FREE;
}

/* retired_get takes a line of class c out of its list, OWNED by us.
   Returns INVAL if the list is empty. */

static uint
retired_get( fd_accdb_t * accdb,
             ulong        c ) {
  ulong * head = &accdb->shmem->cache_retired[ c ].head;
  for(;;) {
    ulong h    = FD_VOLATILE_CONST( *head );
    uint  cidx = (uint)h;
    if( FD_LIKELY( cidx==FD_ACCDB_ACC_CIDX_INVAL ) ) return FD_ACCDB_ACC_CIDX_INVAL;
    fd_accdb_cache_line_t * line = line_at( accdb, cidx );
    FD_COMPILER_MFENCE();  /* the head before the link */
    uint next = FD_VOLATILE_CONST( line->next );  /* of no use if someone else took the line: then the CAS fails */
    fd_racesan_hook( "accdb_retired:pre_take" );
    if( FD_UNLIKELY( FD_ATOMIC_CAS( head, h, ( ( ( h>>32 )+1UL )<<32 ) | (ulong)next )!=h ) ) { FD_SPIN_PAUSE(); continue; }
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->cache_retired[ c ].got, 1UL );
    fd_racesan_hook( "accdb_retired:post_take" );
    FD_ATOMIC_XCHG( &line->listed, (uchar)0 );
    if( FD_LIKELY( line_grab( line ) ) ) return cidx;
  }
}

/* line_spare takes up to want lines of class c (OWNED by us, empty)
   that no account loses: retired ones, or else never used ones.
   Returns how many. */

static ulong
line_spare( fd_accdb_t * accdb,
            ulong        c,
            ulong        want,
            uint *       out ) {
  ulong taken = 0UL;
  while( taken<want ) {
    uint cidx = retired_get( accdb, c );
    if( cidx==FD_ACCDB_ACC_CIDX_INVAL ) break;
    out[ taken++ ] = cidx;
  }
  accdb->metrics->lines_reused_per_class[ c ] += taken;
  if( taken ) return taken;

  ulong   max_c = accdb->shmem->cache_class_max[ c ];
  ulong * init  = &accdb->shmem->cache_class_init[ c ].val;
  if( taken<want && __atomic_load_n( init, __ATOMIC_ACQUIRE )<max_c ) {
    fd_spinlock_acquire( &accdb->shmem->cache_class_init[ c ].lock );
    ulong cur = *init;
    ulong n   = cur<max_c ? fd_ulong_min( want-taken, max_c-cur ) : 0UL;
    for( ulong k=0UL; k<n; k++ ) {
      fd_accdb_cache_line_t * l = cache_line( accdb, c, cur+k );
      memset( l, 0, sizeof(fd_accdb_cache_line_t) );
      l->state = FD_ACCDB_LINE_OWNED;
      line_seq_open( l );
      out[ taken++ ] = FD_ACCDB_ACC_CIDX_PACK( (uint)c, (uint)( cur+k ) );
    }
    __atomic_store_n( init, cur+n, __ATOMIC_RELEASE );
    fd_spinlock_release( &accdb->shmem->cache_class_init[ c ].lock );
  }
  return taken;
}

/* line_reclaim is CLOCK, used by both the foreground and pre-eviction
   when line_spare has nothing.  It visits up to `visit` lines of class c
   and takes up to `want` (OWNED by us, empty) into out[].  Returns how
   many. */

static ulong
line_reclaim( fd_accdb_t * accdb,
              ulong        c,
              ulong        visit,
              ulong        want,
              uint *       out,
              int          pre ) {   /* the accdb tile: count as pre-evicted */
  fd_accdb_shmem_t *      shmem = accdb->shmem;
  ulong                   max_c = shmem->cache_class_max[ c ];
  ulong                   limit = fd_ulong_min( __atomic_load_n( &shmem->cache_class_init[ c ].val, __ATOMIC_ACQUIRE ), max_c );
  if( FD_UNLIKELY( !limit ) ) return 0UL;
  uint                    cidx [ RECLAIM_MAX ];
  fd_accdb_cache_line_t * line [ RECLAIM_MAX ];
  uchar                   flag [ RECLAIM_MAX ];
  ulong                   cnt   = 0UL;
  ulong                   taken = 0UL;
  want = fd_ulong_min( want, RECLAIM_MAX );

  /* Claim: FREE lines are taken as is, SHARED ones once their hint is spent */
  for( ulong v=0UL; v<visit && taken+cnt<want; v++ ) {
    ulong                   idx = FD_ATOMIC_FETCH_AND_ADD( &shmem->clock_hand[ c ].val, 1UL ) % limit;
    fd_accdb_cache_line_t * l   = cache_line( accdb, c, idx );
    uchar                   st  = FD_VOLATILE_CONST( l->state );
    if( st==FD_ACCDB_LINE_FREE ) {
      if( line_grab( l ) ) out[ taken++ ] = FD_ACCDB_ACC_CIDX_PACK( (uint)c, (uint)idx );
      continue;
    }
    if( st!=FD_ACCDB_LINE_SHARED ) continue;
    uchar h = FD_VOLATILE_CONST( l->hot );
    if( h ) { FD_VOLATILE( l->hot ) = (uchar)( h - 1U ); continue; }  /* second chance */
    if( FD_ATOMIC_CAS( &l->state, FD_ACCDB_LINE_SHARED, FD_ACCDB_LINE_EVICTING )!=FD_ACCDB_LINE_SHARED ) continue;
    fd_racesan_hook( "accdb_reclaim:post_claim" );
    cidx[ cnt ] = FD_ACCDB_ACC_CIDX_PACK( (uint)c, (uint)idx );
    line[ cnt ] = l;
    cnt++;
  }
  if( !cnt ) return taken;

  /* Scan: held lines go back, still bound */
  line_scan( accdb, cidx, flag, cnt );
  FD_COMPILER_MFENCE();  /* ended holds' uses before our reuse */
  ulong n = 0UL;
  for( ulong k=0UL; k<cnt; k++ ) {
    if( FD_UNLIKELY( flag[ k ] ) ) { line_publish( line[ k ] ); continue; }
    cidx[ n ] = cidx[ k ];
    line[ n ] = line[ k ];
    n++;
  }
  if( !n ) return taken;

  /* Write back dirty lines.  UPDATING: an in-place commit got there
     first, so give the line back.  Wave-owned lines (acc_idx==UINT_MAX)
     are never bound to an accmeta and never need writeback. */
  ulong dirty = 0UL;
  for( ulong k=0UL; k<n; k++ ) {
    uint acc_idx = line[ k ]->acc_idx;
    if( FD_UNLIKELY( acc_idx==UINT_MAX ) ) { flag[ k ] = 0; continue; }
    ulong off = fd_accdb_acc_offset( &accdb->acc_pool[ acc_idx ] );
    flag[ k ] = off==FD_ACCDB_OFF_DIRTY( cidx[ k ] );
    dirty += flag[ k ];
    if( FD_UNLIKELY( off==FD_ACCDB_OFF_UPDATING ) ) { line_publish( line[ k ] ); line[ k ] = NULL; }
  }
  if( dirty ) {
    line_writeback( accdb, cidx, line, flag, n );
    if( pre ) {
      accdb->metrics->accounts_preevicted                += dirty;
      accdb->metrics->accounts_preevicted_per_class[ c ] += dirty;
    } else {
      accdb->metrics->accounts_evicted                += dirty;
      accdb->metrics->accounts_evicted_per_class[ c ] += dirty;
    }
  }

  /* Unbind (an orphan has nothing to unbind) and take.  The word can
     change under us (the unlinked mark), so retry until it no longer
     names the line: a line is never reused while a word still binds it. */
  for( ulong k=0UL; k<n; k++ ) {
    if( FD_UNLIKELY( !line[ k ] ) ) continue;
    uint acc_idx = line[ k ]->acc_idx;
    if( FD_LIKELY( acc_idx!=UINT_MAX ) ) {
      fd_accdb_accmeta_t * m = &accdb->acc_pool[ acc_idx ];
      for(;;) {
        ulong d = FD_VOLATILE_CONST( m->data );
        if( !( FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) && FD_ACCDB_DATA_CIDX( d )==cidx[ k ] ) ) break;
        fd_racesan_hook( "accdb_reclaim:pre_unbind" );
        if( FD_LIKELY( FD_ATOMIC_CAS( &m->data, d, FD_ACCDB_DATA( FD_ACCDB_ACC_CIDX_INVAL, FD_ACCDB_DATA_ES( d ) & ~FD_ACCDB_SIZE_CACHE_VALID_BIT ) )==d ) ) break;
      }
    }
    line[ k ]->pin_dead = 0;
    line[ k ]->keep     = 0;
    line_seq_open( line[ k ] );
    FD_VOLATILE( line[ k ]->state ) = FD_ACCDB_LINE_OWNED;  /* a waiting holder reloads the word: unbound */
    out[ taken++ ] = cidx[ k ];
    accdb->metrics->lines_reclaimed_per_class[ c ]++;
  }
  return taken;
}

/* Free lines.  Anyone may take a FREE line, so the free lists are only
   hints: a join's stash of lines it freed itself, its ring per class,
   which pre-eviction fills, and the class's list of retired lines, which
   the accdb tile fills when it removes versions (lines_retire) and joins
   with what does not fit their stash.  A join with an empty ring sets
   the ring's hungry flag. */

static inline void
line_free( fd_accdb_t * accdb,
           uint         cidx ) {
  ulong c = FD_ACCDB_ACC_CIDX_CLASS( cidx );
  if( FD_UNLIKELY( accdb->stash_cnt[ c ]>=accdb->stash_max[ c ] ) ) { retired_put( accdb, cidx ); return; }  /* for everyone */
  FD_COMPILER_MFENCE();  /* our use of the line before it is free */
  FD_VOLATILE( line_at( accdb, cidx )->state ) = FD_ACCDB_LINE_FREE;
  accdb->stash[ c ][ accdb->stash_cnt[ c ]++ ] = cidx;
}

/* cache_free_ring wakes the accdb tile (rate-limited). */

static inline void
cache_free_ring( fd_accdb_t * accdb ) {
  if( FD_LIKELY( !accdb->sleep ) ) return;
  long now = fd_tickcount();
  if( FD_LIKELY( now-accdb->free_ring_ticks<FD_ACCDB_BG_RATE_TICKS ) ) return;
  accdb->free_ring_ticks = now;
  fd_sleep_ring( accdb->sleep, accdb->sleep_tile_id );
}

/* line_alloc_try takes a line of class c from the stash, the ring, the
   lines that nobody needs, or a CLOCK batch.  Returns INVAL if the batch
   found nothing. */

static uint
line_alloc_try( fd_accdb_t * accdb,
                ulong        c ) {
  accdb_sync_reset( accdb );
  /* Our own frees, newest first */
  while( accdb->stash_cnt[ c ] ) {
    uint cidx = accdb->stash[ c ][ --accdb->stash_cnt[ c ] ];
    if( FD_LIKELY( line_grab( line_at( accdb, cidx ) ) ) ) return cidx;
  }

  /* Hints from pre-eviction */
  fd_accdb_ring_t * r   = accdb->ring[ c ];
  uint              got = FD_ACCDB_ACC_CIDX_INVAL;
  for(;;) {
    uint * slot = &r->e[ r->c.cons%FD_ACCDB_RING_N ];
    uint   cidx = FD_VOLATILE_CONST( *slot );
    if( cidx==FD_ACCDB_ACC_CIDX_INVAL ) break;   /* empty */
    FD_VOLATILE( *slot ) = FD_ACCDB_ACC_CIDX_INVAL;
    FD_VOLATILE( r->c.cons ) = r->c.cons+1UL;  /* pre-eviction reads it to count our hints */
    if( FD_LIKELY( line_grab( line_at( accdb, cidx ) ) ) ) { got = cidx; break; }
  }
  if( FD_LIKELY( got!=FD_ACCDB_ACC_CIDX_INVAL ) ) return got;

  /* Lines that nobody needs, or our own CLOCK batch: keep one, stash the
     rest.  Having run out, ask pre-eviction for more, unless already
     asked.  In a large class only if there is nothing to spare: what goes
     into our ring is lost to the others. */
  uint  batch[ RECLAIM_MAX ];
  int   large = fd_accdb_cache_slot_sz[ c ]>=RECLAIM_LARGE_SZ;
  ulong want  = large ? 1UL : RECLAIM_FG;
  ulong n     = line_spare( accdb, c, want, batch );
  if( ( !large || !n ) && !FD_VOLATILE_CONST( r->p.hungry ) ) {
    FD_VOLATILE( r->p.hungry ) = 1UL;
    cache_free_ring( accdb );
  }
  if( !n ) n = line_reclaim( accdb, c, RECLAIM_MAX, want, batch, 0 );
  if( FD_UNLIKELY( !n ) ) return FD_ACCDB_ACC_CIDX_INVAL;
  for( ulong k=1UL; k<n; k++ ) line_free( accdb, batch[ k ] );
  return batch[ 0 ];
}

/* line_alloc takes a line of class c, retrying until one frees up (the
   caller's reservation guarantees one will). */

static uint
line_alloc( fd_accdb_t * accdb,
            ulong        c ) {
  for(;;) {
    uint cidx = line_alloc_try( accdb, c );
    if( FD_LIKELY( cidx!=FD_ACCDB_ACC_CIDX_INVAL ) ) return cidx;
    fd_racesan_hook( "accdb_alloc:retry" );
    FD_SPIN_PAUSE();
  }
}

/* The directory only holds hints.  Drop a hint on contention and
   never hold a bucket lock over an allocation or a line claim. */

static inline fd_accdb_resident_bucket_t *
resident_bucket( fd_accdb_t * accdb,
                 uint         acc ) {
  return &accdb->shmem->resident[ fd_uint_hash( acc ) % FD_ACCDB_RESIDENT_BUCKETS ];
}

/* resident_free remembers identical data on s and cidx.  Leave large
   twins out of the local LIFO and retired list.  CLOCK still takes
   them like any FREE line, even after a hint has been replaced. */

static void
resident_free( fd_accdb_t * accdb,
               uint         s,
               uint         cidx,
               uint         acc,
               ulong        data_len ) {
  if( FD_LIKELY( data_len<RESIDENT_SZ_MIN ) ) {
    line_free( accdb, s );
    return;
  }

  fd_accdb_resident_t pair = {
    .acc         = acc,
    .cidx        = cidx,
    .staging     = s,
    .line_seq    = line_at( accdb, cidx )->seq,
    .staging_seq = line_at( accdb, s )->seq,
    .data_len    = (uint)data_len
  };

  if( FD_UNLIKELY( data_len>=RESIDENT_SHARED ) ) {
    fd_accdb_resident_bucket_t * b = resident_bucket( accdb, acc );
    if( FD_LIKELY( fd_rwlock_trywrite( &b->lock ) ) ) {
      ulong slot = FD_ACCDB_RESIDENT_WAYS;
      for( ulong k=0UL; k<FD_ACCDB_RESIDENT_WAYS; k++ ) {
        if( b->entry[ k ].acc==acc ) { slot = k; break; }
        if( b->entry[ k ].acc==UINT_MAX ) slot = k;
      }
      if( slot==FD_ACCDB_RESIDENT_WAYS ) slot = b->next++ % FD_ACCDB_RESIDENT_WAYS;
      b->entry[ slot ] = pair;
      FD_COMPILER_MFENCE();
      FD_VOLATILE( line_at( accdb, s )->state ) = FD_ACCDB_LINE_FREE;
      fd_rwlock_unwrite( &b->lock );
      return;
    }
    line_free( accdb, s );
    return;
  }

  fd_accdb_resident_t * r = NULL;
  for( ulong k=0UL; k<RESIDENT_MAX; k++ ) {
    fd_accdb_resident_t * e = &accdb->resident[ k ];
    if( e->acc==UINT_MAX || e->cidx==cidx || e->staging==s ) { r = e; break; }
  }
  if( FD_UNLIKELY( !r ) ) r = &accdb->resident[ accdb->resident_next++ % RESIDENT_MAX ];
  *r = pair;

  line_free( accdb, s );
  uint * stash = accdb->stash[ FD_ACCDB_CACHE_CLASS_CNT-1UL ];
  ulong  cnt   = accdb->stash_cnt[ FD_ACCDB_CACHE_CLASS_CNT-1UL ];
  if( FD_LIKELY( cnt && stash[ cnt-1UL ]==s ) ) fd_swap( stash[ 0 ], stash[ cnt-1UL ] );
}

/* Take a private snapshot of the hint.  Another join can reuse the
   bucket as soon as we unlock. */

static inline int
resident_find( fd_accdb_t *          accdb,
               uint                  acc,
               ulong                 data_len,
               fd_accdb_resident_t * out ) {
  if( FD_UNLIKELY( data_len>=RESIDENT_SHARED ) ) {
    fd_accdb_resident_bucket_t * b = resident_bucket( accdb, acc );
    if( FD_UNLIKELY( !fd_rwlock_trywrite( &b->lock ) ) ) return 0;
    int found = 0;
    for( ulong k=0UL; k<FD_ACCDB_RESIDENT_WAYS; k++ ) {
      if( b->entry[ k ].acc!=acc ) continue;
      *out = b->entry[ k ];
      b->entry[ k ].acc = UINT_MAX;
      found = 1;
      break;
    }
    fd_rwlock_unwrite( &b->lock );
    if( found ) { fd_racesan_hook( "accdb_resident:pre_grab" ); }
    return found;
  }

  for( ulong k=0UL; k<RESIDENT_MAX; k++ ) {
    fd_accdb_resident_t * r = &accdb->resident[ k ];
    if( FD_LIKELY( r->acc!=acc ) ) continue;
    *out = *r;
    r->acc = UINT_MAX;
    return 1;
  }
  return 0;
}

static inline fd_accdb_lineage_t *
lineage_of( fd_accdb_t * accdb,
            ulong        key ) {
  return &accdb->shmem->lineage[ fd_ulong_hash( key ) % FD_ACCDB_LINEAGE_CNT ];
}

/* lineage_drop forgets version i>0 */

static void
lineage_drop( fd_accdb_lineage_t * e,
              ulong                i ) {
  if( i+1UL<(ulong)e->cnt ) {
    for( ulong w=0UL; w<4UL; w++ ) e->ver[ i+1UL ].dirty[ w ] |= e->ver[ i ].dirty[ w ];
    memmove( &e->ver[ i ], &e->ver[ i+1UL ], ( (ulong)e->cnt-i-1UL )*sizeof(e->ver[ 0 ]) );
  }
  e->cnt--;
}

/* lineage_note remembers that version (cidx,seq) of account key, of the
   largest class, was made from version (old_cidx,old_seq) by writing to
   the chunks dirty only.  shift is 0 if that is not known. */

static void
lineage_note( fd_accdb_t *  accdb,
              uchar const * pubkey,
              ulong         data_len,
              uint          shift,
              ulong const * dirty,
              uint          old_cidx,
              ulong         old_seq,
              uint          cidx,
              ulong         seq ) {
  ulong                key = FD_LOAD( ulong, pubkey );
  fd_accdb_lineage_t * e   = lineage_of( accdb, key );
  /* If it is taken, the entry does not get to know this version, and is
     of no use for it or a later one */
  if( FD_UNLIKELY( !fd_rwlock_trywrite( &e->lock ) ) ) return;
  if( FD_LIKELY( shift && e->cnt && e->key==key && e->data_len==(uint)data_len && e->shift==shift &&
                 e->ver[ 0 ].cidx==old_cidx && e->ver[ 0 ].seq==old_seq ) ) {
    if( cidx==old_cidx ) {
      /* Rewritten in place: the old version is gone */
      if( e->cnt>1U ) for( ulong w=0UL; w<4UL; w++ ) e->ver[ 1 ].dirty[ w ] |= dirty[ w ];
    } else {
      e->cnt = fd_uint_min( e->cnt+1U, (uint)FD_ACCDB_LINEAGE_DEPTH );
      memmove( &e->ver[ 1 ], &e->ver[ 0 ], ( (ulong)e->cnt-1UL )*sizeof(e->ver[ 0 ]) );
      memcpy( e->ver[ 1 ].dirty, dirty, sizeof(e->ver[ 1 ].dirty) );
    }
  } else {
    e->cnt      = 1U;
    e->key      = key;
    e->shift    = shift;
    e->data_len = (uint)data_len;
  }
  e->ver[ 0 ].cidx = cidx;
  e->ver[ 0 ].seq  = seq;
  line_at( accdb, cidx )->keep = 1;
  fd_rwlock_unwrite( &e->lock );
}

/* lineage_take takes the free line of the youngest older version that is
   left of the account whose present version is acc.  Returns 1 and sets
   r if there is one. */

static int
lineage_take( fd_accdb_t *          accdb,
              uint                  acc,
              ulong                 data_len,
              fd_accdb_resident_t * r ) {
  fd_accdb_accmeta_t const * m = &accdb->acc_pool[ acc ];
  ulong                      d = FD_VOLATILE_CONST( m->data );
  if( FD_UNLIKELY( !FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) ) ) return 0;
  uint                 cidx = FD_ACCDB_DATA_CIDX( d );
  ulong                seq  = FD_VOLATILE_CONST( line_at( accdb, cidx )->seq );
  ulong                key  = FD_LOAD( ulong, m->key.pubkey );
  fd_accdb_lineage_t * e    = lineage_of( accdb, key );
  if( FD_UNLIKELY( ( seq&1UL ) || !fd_rwlock_trywrite( &e->lock ) ) ) return 0;

  int found = 0;
  if( FD_LIKELY( e->cnt && e->shift && e->key==key && e->data_len==(uint)data_len && e->ver[ 0 ].cidx==cidx && e->ver[ 0 ].seq==seq ) ) {
    ulong dirty[ 4 ] = {0};
    for( ulong i=1UL; !found && i<(ulong)e->cnt; ) {
      uint                    s    = e->ver[ i ].cidx;
      ulong                   sseq = e->ver[ i ].seq;
      fd_accdb_cache_line_t * l    = line_at( accdb, s );
      for( ulong w=0UL; w<4UL; w++ ) dirty[ w ] |= e->ver[ i ].dirty[ w ];
      int same = FD_VOLATILE_CONST( l->seq )==sseq;
      if( same ) {
        fd_racesan_hook( "accdb_lineage:pre_grab" );
        if( !line_grab( l ) ) { i++; continue; } /* a fork still has it */
        found = l->seq==( ( sseq+1UL )|1UL );    /* our grab was the only change */
        if( FD_UNLIKELY( !found ) ) line_free( accdb, s );
      }
      if( found ) *r = (fd_accdb_resident_t){ .acc=acc, .cidx=cidx, .staging=s, .data_len=(uint)data_len, .line_seq=seq, .staging_seq=sseq,
                                              .shift=e->shift, .dirty={ dirty[ 0 ], dirty[ 1 ], dirty[ 2 ], dirty[ 3 ] } };
      lineage_drop( e, i );
    }
  }
  fd_rwlock_unwrite( &e->lock );
  return found;
}

/* A stale hint can still yield a usable staging line.  Only skip the
   copy if our grab was the sole change to its seq and, after acquiring
   the bound line, its identity, seq and length also match. */

static inline void
resident_take( fd_accdb_t *          accdb,
               uint                  acc,
               ulong                 data_len,
               fd_accdb_resident_t * r ) {
  if( data_len>=RESIDENT_SZ_MIN && resident_find( accdb, acc, data_len, r ) ) {
    fd_accdb_cache_line_t * l = line_at( accdb, r->staging );
    if( FD_LIKELY( line_grab( l ) ) ) {
      if( data_len<RESIDENT_SHARED ) {
        uint * stash = accdb->stash[ FD_ACCDB_CACHE_CLASS_CNT-1UL ];
        ulong  cnt   = accdb->stash_cnt[ FD_ACCDB_CACHE_CLASS_CNT-1UL ];
        for( ulong i=0UL; i<cnt; i++ ) {
          if( stash[ i ]!=r->staging ) continue;
          stash[ i ] = stash[ cnt-1UL ];
          accdb->stash_cnt[ FD_ACCDB_CACHE_CLASS_CNT-1UL ] = cnt-1UL;
          break;
        }
      }
      if( FD_UNLIKELY( l->seq!=( ( r->staging_seq+1UL )|1UL ) ) ) r->cidx = FD_ACCDB_ACC_CIDX_INVAL;
      return;
    }
  }
  if( FD_UNLIKELY( data_len && fd_accdb_cache_class( data_len )==FD_ACCDB_CACHE_CLASS_CNT-1UL && lineage_take( accdb, acc, data_len, r ) ) ) return;
  r->cidx    = FD_ACCDB_ACC_CIDX_INVAL;
  r->staging = FD_ACCDB_ACC_CIDX_INVAL;
}

/* Reservations.  Release keeps up to cred_max of a join's reserved
   lines as idle credits (all joins together hold at most half a class),
   and acquire spends those before the shared counter.  A failed
   reservation steals every join's idle credits back. */

static inline int
res_tracked( fd_accdb_t const * accdb,
             ulong              c ) {
  return accdb->res_limit[ c ]!=ULONG_MAX;
}

static inline int
res_take( fd_accdb_t * accdb,
          ulong        c,
          ulong        n ) {
  /* Try local credits */
  ulong * cred = &accdb->cred[ c ];
  for( ulong v=FD_VOLATILE_CONST( *cred ); v>=n; ) {
    ulong seen = FD_ATOMIC_CAS( cred, v, v-n );
    if( FD_LIKELY( seen==v ) ) return 1;
    v = seen;
  }

  /* Try shared credits */
  ulong * used = &accdb->shmem->cache_class_used[ c ].val;
  if( FD_LIKELY( FD_ATOMIC_ADD_AND_FETCH( used, n )<=accdb->res_limit[ c ] ) ) return 1;
  FD_ATOMIC_FETCH_AND_SUB( used, n );
  return 0;
}

static inline void
res_give( fd_accdb_t * accdb,
          ulong        c,
          ulong        n ) {
  if( FD_UNLIKELY( !n ) ) return;
  ulong * cred = &accdb->cred[ c ];
  ulong   max  = accdb->cred_max[ c ];
  if( FD_LIKELY( FD_ATOMIC_ADD_AND_FETCH( cred, n )<=max ) ) return;

  /* Over the cap: give the surplus back to the shared counter */
  for( ulong v=FD_VOLATILE_CONST( *cred ); v>max; ) {
    ulong seen = FD_ATOMIC_CAS( cred, v, max );
    if( FD_LIKELY( seen==v ) ) { FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->cache_class_used[ c ].val, v-max ); return; }
    v = seen;
  }
}

static void
res_steal( fd_accdb_t * accdb,
           ulong        c ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  ulong joiner_cnt = fd_ulong_min( FD_VOLATILE_CONST( shmem->joiner_cnt ), FD_ACCDB_MAX_JOINERS );
  for( ulong j=0UL; j<joiner_cnt; j++ ) {
    ulong * cred = &shmem->join_cred[ j ].val[ c ];
    if( FD_LIKELY( !FD_VOLATILE_CONST( *cred ) ) ) continue;
    ulong s = FD_ATOMIC_XCHG( cred, 0UL );
    if( s ) FD_ATOMIC_FETCH_AND_SUB( &shmem->cache_class_used[ c ].val, s );
  }
}

/* epoch_drained returns 1 if every joiner's published epoch exceeds
   tag, meaning all readers that were active at epoch=tag have since
   exited their critical sections. */

static int
epoch_drained( fd_accdb_t * accdb,
               ulong        tag ) {
  ulong joiner_cnt = FD_VOLATILE_CONST( accdb->shmem->joiner_cnt );
  for( ulong t=0UL; t<joiner_cnt; t++ ) {
    if( FD_VOLATILE_CONST( accdb->shmem->joiner_epochs[ t ].val )<=tag ) return 0;
  }
  for( ulong t=0UL; t<accdb->external_epoch_cnt; t++ ) {
    if( FD_VOLATILE_CONST( *accdb->external_epoch_slots[ t ] )<=tag ) return 0;
  }
  return 1;
}

/* lines_retire frees the lines of the cnt (at most RECLAIM_MAX) removed
   versions in acc, whose epoch has drained.  Nobody can find these
   versions any more, so nobody loads one or starts to hold its line.
   Two others can still have the line, as with any eviction:

     - A reader whose bracket is open.  Its entry was in its hazard list
       before its epoch ended, so the scan sees it.  Such a line goes
       back without its CLOCK hint, an orphan for CLOCK to find.
     - An evictor that claimed the line first.  It finishes on its own.

   A dirty line needs no writeback, the version is DEAD.  The word is
   unbound before the line is free: a line is never reused while a word
   still binds it. */

static void
lines_retire( fd_accdb_t * accdb,
              uint const * acc,
              ulong        cnt ) {
  uint                    cidx[ RECLAIM_MAX ];
  fd_accdb_cache_line_t * line[ RECLAIM_MAX ];
  fd_accdb_accmeta_t *    meta[ RECLAIM_MAX ];
  uchar                   held[ RECLAIM_MAX ];

  ulong bound = 0UL;
  for( ulong k=0UL; k<cnt; k++ ) {
    fd_accdb_accmeta_t * m = &accdb->acc_pool[ acc[ k ] ];
    ulong                d = FD_VOLATILE_CONST( m->data );
    if( !FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) ) continue;  /* evicted before */
    cidx[ bound ] = FD_ACCDB_DATA_CIDX( d );
    line[ bound ] = line_at( accdb, cidx[ bound ] );
    meta[ bound ] = m;
    __builtin_prefetch( line[ bound ], 1, 3 );
    bound++;
  }

  ulong n = 0UL;
  for( ulong k=0UL; k<bound; k++ ) {
    if( FD_UNLIKELY( FD_ATOMIC_CAS( &line[ k ]->state, FD_ACCDB_LINE_SHARED, FD_ACCDB_LINE_EVICTING )!=FD_ACCDB_LINE_SHARED ) ) {
      accdb->metrics->lines_retired_evicting++;
      continue;
    }
#if FD_TMPL_USE_HANDHOLDING
    FD_TEST( &accdb->acc_pool[ line[ k ]->acc_idx ]==meta[ k ] );
#endif
    cidx[ n ] = cidx[ k ];
    line[ n ] = line[ k ];
    meta[ n ] = meta[ k ];
    n++;
  }
  if( FD_UNLIKELY( !n ) ) return;
  fd_racesan_hook( "accdb_retire:post_claim" );

  line_scan( accdb, cidx, held, n );
  FD_COMPILER_MFENCE();  /* ended holds' uses before the reuse */
  for( ulong k=0UL; k<n; k++ ) {
    if( FD_UNLIKELY( held[ k ] ) ) {
      if( FD_VOLATILE_CONST( line[ k ]->pin_cnt ) ) {
        uint es = FD_ACCDB_DATA_ES( meta[ k ]->data );
        FD_VOLATILE( meta[ k ]->data ) = FD_ACCDB_DATA( FD_ACCDB_ACC_CIDX_INVAL, es & ~FD_ACCDB_SIZE_CACHE_VALID_BIT );
        FD_VOLATILE( line[ k ]->acc_idx ) = UINT_MAX;
        FD_VOLATILE( line[ k ]->pin_dead ) = 1;
        FD_HW_MFENCE(); /* Dekker vs ws_pin_sub: pin_dead before pin_cnt recheck */
      }
      FD_VOLATILE( line[ k ]->hot ) = 0;
      FD_COMPILER_MFENCE();  /* the hint before the state */
      FD_VOLATILE( line[ k ]->state ) = FD_ACCDB_LINE_SHARED;
      accdb->metrics->lines_retired_held++;
      continue;
    }
    uint es = FD_ACCDB_DATA_ES( meta[ k ]->data );
    FD_VOLATILE( meta[ k ]->data ) = FD_ACCDB_DATA( FD_ACCDB_ACC_CIDX_INVAL, es & ~FD_ACCDB_SIZE_CACHE_VALID_BIT );
    accdb->metrics->lines_retired_per_class[ FD_ACCDB_ACC_CIDX_CLASS( cidx[ k ] ) ]++;
    retired_free( accdb, cidx[ k ] );
  }
}

/* orphans_free frees the lines that this join's commits moved accounts
   away from, once the bracket has dropped its holds.  An evictor may
   have been faster and given the line to another account.  So the line
   is claimed, and is an orphan only if the account it names is not bound
   to it: nobody binds one to a claimed line.  Anything else goes back. */

static void
orphans_free( fd_accdb_t * accdb ) {
  accdb_sync_reset( accdb );
  uint  cidx[ RECLAIM_MAX ];
  uchar held[ RECLAIM_MAX ];
  ulong n = 0UL;
  for( ulong k=0UL; k<accdb->orphan_cnt; k++ ) {
    uint                    c = accdb->orphan[ k ];
    fd_accdb_cache_line_t * l = line_at( accdb, c );
    if( FD_UNLIKELY( FD_ATOMIC_CAS( &l->state, FD_ACCDB_LINE_SHARED, FD_ACCDB_LINE_EVICTING )!=FD_ACCDB_LINE_SHARED ) ) continue;
    uint acc_idx = l->acc_idx;
    if( FD_LIKELY( acc_idx!=UINT_MAX ) ) {
      ulong d = FD_VOLATILE_CONST( accdb->acc_pool[ acc_idx ].data );
      if( FD_UNLIKELY( FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) && FD_ACCDB_DATA_CIDX( d )==c ) ) { line_publish( l ); continue; }
    }
    cidx[ n++ ] = c;
  }
  accdb->orphan_cnt = 0UL;
  if( FD_UNLIKELY( !n ) ) return;
  fd_racesan_hook( "accdb_orphan:post_claim" );

  line_scan( accdb, cidx, held, n );
  FD_COMPILER_MFENCE();  /* ended holds' uses before the reuse */
  for( ulong k=0UL; k<n; k++ ) {
    if( FD_UNLIKELY( held[ k ] ) ) {
      fd_accdb_cache_line_t * l = line_at( accdb, cidx[ k ] );
      if( FD_VOLATILE_CONST( l->pin_cnt ) ) {
        FD_VOLATILE( l->acc_idx )  = UINT_MAX;
        FD_VOLATILE( l->pin_dead ) = 1;
        FD_HW_MFENCE();
      }
      FD_VOLATILE( l->hot ) = 0;
      FD_COMPILER_MFENCE();
      FD_VOLATILE( l->state ) = FD_ACCDB_LINE_SHARED;
      continue;
    }
    retired_free( accdb, cidx[ k ] );
    accdb->metrics->lines_orphaned++;
  }
}

/* drain_deferred_frees releases the accs, with their cache lines, and
   the fork slots retired by the last request pass, once its epoch has
   drained (checked by the caller).  Must run before the next batch is
   created. */

static void
drain_deferred_frees( fd_accdb_t * accdb ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  if( FD_UNLIKELY( shmem->deferred_fork_head.val!=USHORT_MAX ) ) {
    fork_pool_release_chain( accdb->fork_shmem_pool,
                             fork_pool_ele( accdb->fork_shmem_pool, shmem->deferred_fork_head.val ),
                             fork_pool_ele( accdb->fork_shmem_pool, shmem->deferred_fork_tail.val ) );
    shmem->deferred_fork_head = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
    shmem->deferred_fork_tail = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  }

  uint head_idx = shmem->deferred_acc_head;
  if( FD_LIKELY( head_idx==UINT_MAX ) ) return;

  /* All readers that could have been holding a captured pointer to any
     of these accs at unlink time have now exited their epoch sections.
     The stack is already linked through map.next, the acc_pool link, so
     it goes back to the pool as one chain, head to tail. */
  uint tail_idx = shmem->deferred_acc_tail;
  FD_TEST( (ulong)head_idx<acc_pool_ele_max( accdb->acc_pool_join ) );
  FD_TEST( (ulong)tail_idx<acc_pool_ele_max( accdb->acc_pool_join ) );

  uint  batch[ RECLAIM_MAX ];
  ulong cnt = 0UL;
  for( uint a=head_idx;; a=accdb->acc_pool[ a ].map.next ) {
    batch[ cnt++ ] = a;
    if( FD_UNLIKELY( cnt==RECLAIM_MAX || a==tail_idx ) ) { lines_retire( accdb, batch, cnt ); cnt = 0UL; }
    if( FD_UNLIKELY( a==tail_idx ) ) break;
  }

  head_idx = meta_give( accdb, head_idx, tail_idx );
  if( FD_LIKELY( head_idx!=UINT_MAX ) ) acc_pool_release_chain( accdb->acc_pool_join, &accdb->acc_pool[ head_idx ], &accdb->acc_pool[ tail_idx ] );
  shmem->deferred_acc_head = UINT_MAX;
  shmem->deferred_acc_tail = UINT_MAX;
}

/* deferred_acc_append pushes an acc that acc_unlink spliced out of its
   chain onto the deferred stack, for release once its epoch drains.
   T2 is the sole writer.

   The stack is linked through map.next.  A concurrent chain walker may
   still be standing on the acc and about to follow map.next, so the
   acc is marked unlinked first: walkers load map.next, then the size
   word, and restart from the chain head on seeing the mark
   (fd_accdb_acc_unlinked).  TSO keeps the two stores in order, so a
   walker that read the stack link also sees the mark.  A walker that
   read the old link (before the mark) follows the acc's chain successor,
   which is either still linked or itself marked.

   The mark is an atomic OR of the whole data word: every change to the
   word is a 64-bit store, CAS or RMW (see "Data word").  A racing
   evictor's or cold load's CAS then fails and retries with the mark.

   The stack links are acc_pool links (map.next is the pool's POOL_NEXT),
   so drain_deferred_frees releases the stack as is.  The first acc
   pushed onto an empty stack stays its bottom, so it is the tail. */
static inline void
deferred_acc_append( fd_accdb_t * accdb,
                     uint         acc_idx ) {
  fd_accdb_shmem_t *   shmem   = accdb->shmem;
  fd_accdb_accmeta_t * accmeta = &accdb->acc_pool[ acc_idx ];
  FD_ATOMIC_FETCH_AND_OR( &accmeta->data, FD_ACCDB_DATA( 0U, FD_ACCDB_SIZE_UNLINKED_BIT ) );
  fd_racesan_hook( "accdb_defer:post_mark" );
  FD_COMPILER_MFENCE();  /* the mark before the stack link */
  FD_VOLATILE( accmeta->map.next ) = shmem->deferred_acc_head;
  if( shmem->deferred_acc_head==UINT_MAX ) shmem->deferred_acc_tail = acc_idx;
  shmem->deferred_acc_head = acc_idx;
}

/* acc_unlink removes a version from its chain and sets its offset DEAD.
   Its line, if any, is freed with it (lines_retire).  Only the accdb
   tile removes, and inserts touch only the head: CAS the head, or else
   store into the predecessor. */

static inline void
acc_unlink( fd_accdb_t * accdb,
            uint         map_idx,
            uint         acc_idx ) {
  /* Splice it out of the chain */
  fd_accdb_accmeta_t * meta = &accdb->acc_pool[ acc_idx ];
  uint                 next = FD_VOLATILE_CONST( meta->map.next );
  uint *               head = &accdb->acc_map[ map_idx ];
  if( FD_UNLIKELY( FD_VOLATILE_CONST( *head )!=acc_idx || FD_ATOMIC_CAS( head, acc_idx, next )!=acc_idx ) ) {
    uint prev = FD_VOLATILE_CONST( *head );
    for( uint cur; (cur=FD_VOLATILE_CONST( accdb->acc_pool[ prev ].map.next ))!=acc_idx; ) prev = cur;
    FD_VOLATILE( accdb->acc_pool[ prev ].map.next ) = next;
  }
  fd_racesan_hook( "accdb_acc_unlink:post_splice" );

  /* Free its record */
  off_swap( accdb, meta, FD_ACCDB_OFF_DEAD, FD_ACCDB_DATA_ES( FD_VOLATILE_CONST( meta->data ) ) );
  FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->accounts_total, 1UL );
  accdb->metrics->accounts_deleted++;
}

/* fork_slot_defer chains a retired fork pool slot onto the deferred
   fork chain.  The slot is released only after concurrent readers that
   could still hold its fork ID (via root_fork_id or descends_set) have
   exited.  Stale descends_set bits naming the slot are cleared by
   fd_accdb_attach_child when the slot is reused. */

static inline void
fork_slot_defer( fd_accdb_t *       accdb,
                 fd_accdb_fork_id_t fork_id ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  if( shmem->deferred_fork_tail.val!=USHORT_MAX ) fork_pool_ele( accdb->fork_shmem_pool, shmem->deferred_fork_tail.val )->pool.next = fork_pool_private_cidx( (ulong)fork_id.val );
  else                                            shmem->deferred_fork_head = fork_id;
  shmem->deferred_fork_tail = fork_id;
}

/* chunk_list_release returns the chunk list at head to the pool.  The
   list links double as the pool's free list links.  If tail is NULL,
   walk the list to find its tail and count its chunks. */

static void
chunk_list_release( fd_accdb_t *       accdb,
                    uint               head,
                    fd_accdb_chunk_t * tail,
                    ulong              cnt ) {
  if( head==UINT_MAX ) return;
  fd_accdb_chunk_t * first = chunk_pool_ele( accdb->chunk_pool, (ulong)head );
  if( !tail ) {
    tail = first;
    cnt  = 1UL;
    for( ; tail->next!=UINT_MAX; cnt++ ) tail = chunk_pool_ele( accdb->chunk_pool, (ulong)tail->next );
  }
  chunk_pool_release_chain( accdb->chunk_pool, first, tail );
  FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->chunks_used, cnt );
}

static void
fork_list_append( fd_accdb_t *            accdb,
                  fd_accdb_fork_shmem_t * fork,
                  uint                    acc_idx ) {
  fd_accdb_chunk_t * fresh = NULL;
  for(;;) {
    uint head = FD_VOLATILE_CONST( fork->chunk_head );
    if( FD_LIKELY( head!=UINT_MAX ) ) {
      fd_accdb_chunk_t * chunk = chunk_pool_ele( accdb->chunk_pool, (ulong)head );
      uint slot = FD_ATOMIC_FETCH_AND_ADD( &chunk->cnt, 1U );
      if( FD_LIKELY( slot<FD_ACCDB_CHUNK_ACC_MAX ) ) {
        chunk->acc_idx[ FD_ACCDB_CHUNK_ACC_MAX-1UL-slot ] = acc_idx;
        if( FD_UNLIKELY( fresh ) ) chunk_pool_release( accdb->chunk_pool, fresh );
        return;
      }
      if( FD_VOLATILE_CONST( fork->chunk_head )!=head ) continue;
    }

    if( !fresh ) {
      fresh = chunk_pool_acquire( accdb->chunk_pool );
      if( FD_UNLIKELY( !fresh ) ) FD_LOG_ERR(( "accounts database fork list chunk pool exhausted" ));
      fresh->cnt = 1U;
      fresh->acc_idx[ FD_ACCDB_CHUNK_ACC_MAX-1UL ] = acc_idx;
    }
    fresh->next = head;
    uint fresh_idx = (uint)chunk_pool_idx( accdb->chunk_pool, fresh );
    if( FD_LIKELY( FD_ATOMIC_CAS( &fork->chunk_head, head, fresh_idx )==head ) ) {
      FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->chunks_used, 1UL );
      return;
    }
  }
}

/* chain_prewalk prefetches the hash chain walks of the cnt (at most
   CHAIN_PREWALK_W) accs in acc_idx in lock-step, over the span the
   caller will walk.  Read only.  Fills map_idxs[]. */

#define CHAIN_PREWALK_W (16UL)

static void
chain_prewalk( fd_accdb_t * accdb,
               uint const * acc_idx,
               ulong        cnt,
               int          purge,
               uint *       map_idxs ) {
  uint cur[ CHAIN_PREWALK_W ];

  for( ulong i=0UL; i<cnt; i++ ) __builtin_prefetch( &accdb->acc_pool[ acc_idx[ i ] ], 0, 3 );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_accdb_accmeta_t const * acc = &accdb->acc_pool[ acc_idx[ i ] ];
    map_idxs[ i ] = (uint)(fd_hash32( acc->key.pubkey, accdb->shmem->seed ) & (accdb->shmem->chain_cnt-1UL));
    if( purge ) __builtin_prefetch( &accdb->acc_map[ map_idxs[ i ] ], 1, 3 );
  }
  for( ulong i=0UL; i<cnt; i++ ) {  /* a purge walks from the head to its version; a root, from its version on */
    if( purge ) cur[ i ] = FD_VOLATILE_CONST( accdb->acc_map[ map_idxs[ i ] ] );
    else        cur[ i ] = FD_VOLATILE_CONST( accdb->acc_pool[ acc_idx[ i ] ].map.next );
  }

  for(;;) {
    ulong live = 0UL;
    for( ulong i=0UL; i<cnt; i++ ) {
      if( cur[ i ]==UINT_MAX || ( purge && cur[ i ]==acc_idx[ i ] ) ) continue;
      cur[ i ] = FD_VOLATILE_CONST( accdb->acc_pool[ cur[ i ] ].map.next );
      live++;
    }
    if( !live ) break;
  }
}

static void
purge_inner( fd_accdb_t *       accdb,
             fd_accdb_fork_id_t fork_id ) {
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];

  fd_accdb_fork_id_t child = fork->shmem->child_id;
  while( child.val!=USHORT_MAX ) {
    fd_accdb_fork_id_t next = accdb->fork_pool[ child.val ].shmem->sibling_id;
    purge_inner( accdb, child );
    child = next;
  }

  fd_accdb_chunk_t * tail      = NULL;
  ulong              list_cnt  = 0UL;
  uint               chunk_idx = fork->shmem->chunk_head;
  while( chunk_idx!=UINT_MAX ) {
    fd_accdb_chunk_t * chunk = chunk_pool_ele( accdb->chunk_pool, (ulong)chunk_idx );
    ulong        chunk_cnt;
    uint const * accs = fd_accdb_chunk_accs( chunk, &chunk_cnt );
    for( ulong off=0UL; off<chunk_cnt; off+=CHAIN_PREWALK_W ) {
      ulong cnt = fd_ulong_min( CHAIN_PREWALK_W, chunk_cnt-off );
      uint  map_idxs[ CHAIN_PREWALK_W ];
      chain_prewalk( accdb, accs+off, cnt, 1, map_idxs );
      for( ulong w=0UL; w<cnt; w++ ) {
        uint acc_idx     = accs[ off+w ];
        uint acc_map_idx = map_idxs[ w ];

        fd_racesan_hook( "accdb_purge:pre_unlink" );
        acc_unlink( accdb, acc_map_idx, acc_idx );
        deferred_acc_append( accdb, acc_idx );
      }
    }
    list_cnt++;
    tail      = chunk;
    chunk_idx = chunk->next;
  }
  chunk_list_release( accdb, fork->shmem->chunk_head, tail, list_cnt );
  fork->shmem->chunk_head = UINT_MAX;

  fork_slot_defer( accdb, fork_id );
}

/* root_level roots fork_id, the only child of the current root,
   on the accdb tile.  Siblings were detached by fd_accdb_advance_root
   and purged by background_requests. */

static void
root_level( fd_accdb_t *       accdb,
            fd_accdb_fork_id_t fork_id ) {
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  FD_TEST( fork->shmem->parent_id.val==accdb->shmem->root_fork_id.val );
  FD_TEST( fork->shmem->sibling_id.val==USHORT_MAX );

  fd_accdb_fork_t * parent_fork = &accdb->fork_pool[ fork->shmem->parent_id.val ];

  /* And for any accounts which were updated in the newly rooted slot,
     we will now never need to access any older version, so we can
     discard any slots earlier than the one we are rooting. */
  fd_accdb_chunk_t * tail      = NULL;
  ulong              list_cnt  = 0UL;
  uint               chunk_idx = fork->shmem->chunk_head;
  while( chunk_idx!=UINT_MAX ) {
    fd_accdb_chunk_t * chunk = chunk_pool_ele( accdb->chunk_pool, (ulong)chunk_idx );
    ulong        chunk_cnt;
    uint const * accs = fd_accdb_chunk_accs( chunk, &chunk_cnt );
    for( ulong off=0UL; off<chunk_cnt; off+=CHAIN_PREWALK_W ) {
      ulong cnt = fd_ulong_min( CHAIN_PREWALK_W, chunk_cnt-off );
      uint  map_idxs[ CHAIN_PREWALK_W ];
      chain_prewalk( accdb, accs+off, cnt, 0, map_idxs );
      for( ulong w=0UL; w<cnt; w++ ) {
        uint                       new_acc_idx = accs[ off+w ];
        fd_accdb_accmeta_t const * new_acc     = &accdb->acc_pool[ new_acc_idx ];
        uint acc_map_idx = map_idxs[ w ];

        delta_insert( accdb, new_acc->key.pubkey );

        /* Unlink every older version this fork could see: they are all
           behind new_acc (everything ahead of it was prepended by a
           non-ancestor fork). */
        FD_TEST( new_acc->key.generation==fork->shmem->generation && fd_accdb_acc_fork_id( new_acc )==fork_id.val );
#if FD_TMPL_USE_HANDHOLDING
        uint chk = FD_VOLATILE_CONST( accdb->acc_map[ acc_map_idx ] );
        while( chk!=UINT_MAX && chk!=new_acc_idx ) {
          fd_accdb_accmeta_t const * ahead = &accdb->acc_pool[ chk ];
          FD_TEST( !( (ahead->key.generation<=parent_fork->shmem->generation || descends_set_test( fork->descends, fd_accdb_acc_fork_id(ahead) ) ) && !memcmp( new_acc->key.pubkey, ahead->key.pubkey, 32UL ) ) );
          chk = FD_VOLATILE_CONST( ahead->map.next );
        }
        FD_TEST( chk==new_acc_idx );
#endif
        uint acc = FD_VOLATILE_CONST( new_acc->map.next );
        while( acc!=UINT_MAX ) {
          fd_accdb_accmeta_t const * cur_acc = &accdb->acc_pool[ acc ];
          uint next = FD_VOLATILE_CONST( cur_acc->map.next );
          if( FD_LIKELY( (cur_acc->key.generation<=parent_fork->shmem->generation || descends_set_test( fork->descends, fd_accdb_acc_fork_id(cur_acc) ) ) && !memcmp( new_acc->key.pubkey, cur_acc->key.pubkey, 32UL ) ) ) {
            fd_racesan_hook( "accdb_advance:pre_unlink" );
            acc_unlink( accdb, acc_map_idx, acc );
            deferred_acc_append( accdb, acc );
          }
          acc = next;
        }

        /* If the newly rooted version is a tombstone (lamports==0, e.g.
           account was closed), drop it from the index too: no fork can
           reach it anymore, and keeping it around just wastes a hash
           slot and the disk bytes it occupies. */
        if( FD_UNLIKELY( new_acc->lamports==0UL ) ) {
          acc_unlink( accdb, acc_map_idx, new_acc_idx );
          deferred_acc_append( accdb, new_acc_idx );
        }
      }
    }
    list_cnt++;
    tail      = chunk;
    chunk_idx = chunk->next;
  }
  chunk_list_release( accdb, fork->shmem->chunk_head, tail, list_cnt );
  chunk_list_release( accdb, parent_fork->shmem->chunk_head, NULL, 0UL );

  fork->shmem->chunk_head        = UINT_MAX;
  parent_fork->shmem->chunk_head = UINT_MAX;

  /* Retire the old root.  Its accounts stay visible through the
     generation <= root_generation fast path.  A reader that loaded the
     old root_fork_id may still read its slot, so the slot is released
     only after the epoch bump that ends the pass drains. */
  fork_slot_defer( accdb, fork->shmem->parent_id );

  fd_racesan_hook( "accdb_advance:pre_publish_root" );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( accdb->shmem->root_fork_id ) = fork_id;
  FD_COMPILER_MFENCE();
  fd_racesan_hook( "accdb_advance:post_publish_root" );
}

int
fd_accdb_requests_pending( fd_accdb_t const * accdb ) {
  fd_accdb_req_t  req  = { .u = FD_VOLATILE_CONST( accdb->shmem->req.u  ) };
  fd_accdb_done_t done = { .u = FD_VOLATILE_CONST( accdb->shmem->done.u ) };
  return done.root_gen!=req.root_gen || done.purge_seq!=req.purge_seq || done.retiring;
}

/* WaveState fork & dirty-list lifecycle helpers (fd_wavestate.h). */

static void
ws_flush( fd_accdb_t *       accdb,
          uint               r,
          fd_wavestate_cur_t cur );

static inline void
ws_pin_sub( fd_accdb_t * accdb,
            uint         cidx );

static void
ws_wait( fd_accdb_t * accdb ) {
  fd_wavestate_t * ws = accdb->ws;
  FD_HW_MFENCE();  /* StoreLoad: cur before what others go by */
  ulong cur        = FD_VOLATILE_CONST( ws->cur );
  ulong joiner_cnt = fd_ulong_min( FD_VOLATILE_CONST( accdb->shmem->joiner_cnt ), FD_WAVESTATE_JOIN_MAX );
  for( ulong j=0UL; j<joiner_cnt; j++ ) {
    ulong f;
    SPIN_UNTIL( ( f=FD_VOLATILE_CONST( ws->going[ j ].val ), !f || f==cur ), "wavestate:wait" );
  }
}

static ulong
ws_dirty_cnt_live( fd_accdb_t const * accdb ) {
  fd_wavestate_t const * ws         = accdb->ws;
  ulong                  dirty      = 0UL;
  ulong                  joiner_cnt = fd_ulong_min( FD_VOLATILE_CONST( accdb->shmem->joiner_cnt ), FD_WAVESTATE_JOIN_MAX );
  for( ulong j=0UL; j<joiner_cnt; j++ ) dirty += FD_VOLATILE_CONST( ws->going[ j ].dirtied ) - FD_VOLATILE_CONST( ws->going[ j ].stored );
  return dirty;
}

static void
ws_dirty_release_all( fd_accdb_t * accdb ) {
  fd_wavestate_t *       ws = accdb->ws;
  ulong                  n  = fd_ulong_min( FD_VOLATILE_CONST( ws->dirty_cnt ), FD_WAVESTATE_DIRTY_MAX );
  fd_wavestate_dirty_t * d  = fd_wavestate_dirty( ws );
  for( ulong k=0UL; k<n; k++ ) {
    if( !d[ k ].settled ) {
      d[ k ].settled = 1;
      if( d[ k ].base_line!=FD_WAVESTATE_REC_NOLINE ) {
        ws_pin_sub( accdb, d[ k ].base_line );
        if( FD_UNLIKELY( accdb->orphan_cnt==RECLAIM_MAX && !accdb->hazard_cnt ) ) orphans_free( accdb );
      }
    }
  }
  if( FD_UNLIKELY( accdb->orphan_cnt && !accdb->hazard_cnt ) ) orphans_free( accdb );
  FD_VOLATILE( ws->dirty_cnt      ) = 0UL;
  FD_VOLATILE( ws->dirty_overflow ) = 0U;
  FD_VOLATILE( ws->fine_cnt       ) = 0UL;
}

static inline ulong
ws_flush_if_dirty( fd_accdb_t *       accdb,
                   uint               r,
                   fd_wavestate_cur_t cur ) {
  fd_wavestate_rec_t const * rec = fd_wavestate_rec( accdb->ws, r );
  if( FD_LIKELY( !( FD_VOLATILE_CONST( rec->flags ) & FD_WAVESTATE_REC_DIRTY ) ) ) return 0UL;
  ws_flush( accdb, r, cur );
  if( FD_UNLIKELY( accdb->orphan_cnt==RECLAIM_MAX && !accdb->hazard_cnt ) ) orphans_free( accdb );
  if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->flags ) & FD_WAVESTATE_REC_DIRTY ) ) FD_LOG_CRIT(( "wavestate record %u dirty from step %u, not %u", r, rec->step, cur.step ));
  return 1UL;
}

static ulong
ws_flush_all( fd_accdb_t *       accdb,
              fd_wavestate_cur_t cur ) {
  fd_wavestate_t * ws    = accdb->ws;
  ulong            dirty = ws_dirty_cnt_live( accdb );
  if( FD_LIKELY( !dirty ) ) return 0UL;
  FD_COMPILER_MFENCE();
  ulong found = 0UL;
  ulong init  = fd_ulong_min( FD_VOLATILE_CONST( ws->rec_init ), ws->rec_max );

  /* When few records were written, visit just their IDs.  A settled
     baseline may still need writeback.  Skip records stored early and
     stop once we've accounted for every outstanding store.  Overflow
     (n==ULONG_MAX) and incomplete lists retain the full scan. */
  if( dirty<init/2UL ) {
    ulong n = fd_wavestate_dirty_cnt( ws );
    if( n<init/2UL ) {
      fd_wavestate_dirty_t const * list = fd_wavestate_dirty( ws );
      for( ulong i=0UL; i<n && found<dirty; i++ ) found += ws_flush_if_dirty( accdb, list[ i ].rec, cur );
    }
  }
  for( uint r=0U; r<(uint)init && found<dirty; r++ ) found += ws_flush_if_dirty( accdb, r, cur );

  if( FD_UNLIKELY( found!=dirty ) ) {
    for( uint r=0U; r<(uint)init; r++ ) {
      fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
      SPIN_UNTIL( !( FD_VOLATILE_CONST( rec->ver ) & FD_WAVESTATE_VER_LOCK ), "wavestate_flush_all:wait" );
    }
    FD_COMPILER_MFENCE();
    ulong left = ws_dirty_cnt_live( accdb );
    if( FD_UNLIKELY( left ) ) FD_LOG_CRIT(( "%lu wavestate records were dirty, %lu found, %lu missing", dirty, found, left ));
  }
  if( FD_UNLIKELY( accdb->orphan_cnt && !accdb->hazard_cnt ) ) orphans_free( accdb );
  return found;
}

static void
ws_leave( fd_accdb_t * accdb ) {
  fd_wavestate_t *   ws  = accdb->ws;
  fd_wavestate_fold_close( accdb, NULL );
  fd_wavestate_cur_t cur = fd_wavestate_cur( ws );
  fd_wavestate_cur_t old = cur;
  cur.era++;
  cur.step++;
  cur.fork = USHORT_MAX;
  int wrapped = !cur.era;
  if( FD_UNLIKELY( wrapped ) ) cur.era = 1U;
  FD_ATOMIC_XCHG( &ws->cur, cur.u );
  accdb->ws_metrics->era++;
  ws_wait( accdb );
  if( FD_UNLIKELY( wrapped ) ) {
    ulong init = fd_ulong_min( FD_VOLATILE_CONST( ws->rec_init ), ws->rec_max );
    for( uint r=0U; r<(uint)init; r++ ) fd_wavestate_rec( ws, r )->era = 0U;
  }
  if( FD_LIKELY( old.fork!=USHORT_MAX ) ) ws_flush_all( accdb, old );
  ws_dirty_release_all( accdb );
}

static void
ws_let_go( fd_accdb_t *       accdb,
           fd_accdb_fork_id_t fork_id,
           int                keep ) {
  fd_wavestate_t * ws   = accdb->ws;
  ushort           fork = fd_wavestate_cur( ws ).fork;
  if( FD_LIKELY( fork!=USHORT_MAX ) ) {
    int in = fork==fork_id.val || descends_set_test( accdb->fork_pool[ fork ].descends, fork_id.val );
    if( FD_UNLIKELY( in!=keep ) ) ws_leave( accdb );
  }
  ws_wait( accdb );
}

void
fd_accdb_advance_root( fd_accdb_t *       accdb,
                       fd_accdb_fork_id_t fork_id ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  FD_CHECK_CRIT( fd_accdb_snapshot_sync_state( &shmem->snapshot_sync )!=FD_ACCDB_SNAPSHOT_SYNC_RUNNING,
                 "fd_accdb_advance_root called during snapshot production" );

  /* The caller roots sequentially: fork_id is a child of the last
     requested root. */
  fd_accdb_req_t    req  = shmem->req;
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  fd_accdb_fork_id_t parent_id = fork->shmem->parent_id;
  FD_CHECK_CRIT( parent_id.val!=USHORT_MAX && accdb->fork_pool[ parent_id.val ].shmem->generation==req.root_gen, "advance_root target is not a child of the root" );
  if( FD_LIKELY( accdb->ws ) ) ws_let_go( accdb, fork_id, 1 );

  /* Detach the competing siblings for purging.  The parent is left with
     fork_id as its only child, which is how the accdb tile finds the
     next level to root.  The purges and the root are published in one
     request, and the accdb tile applies a request's purges first. */
  fd_accdb_fork_shmem_t * parent = accdb->fork_pool[ parent_id.val ].shmem;
  fd_accdb_fork_id_t child = parent->child_id;
  while( child.val!=USHORT_MAX ) {
    fd_accdb_fork_id_t next = accdb->fork_pool[ child.val ].shmem->sibling_id;
    if( child.val!=fork_id.val ) {
      accdb->fork_pool[ child.val ].shmem->parent_id  = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
      accdb->fork_pool[ child.val ].shmem->sibling_id = req.purge_fork;
      req.purge_fork = child;
      req.purge_seq++;
    }
    child = next;
  }
  fork->shmem->sibling_id = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  parent->child_id        = fork_id;

  req.root_gen = fork->shmem->generation;
  publish_req( accdb, req );
}

void
fd_accdb_purge( fd_accdb_t *       accdb,
                fd_accdb_fork_id_t fork_id ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;

  /* Live forks that do not descend from the requested root are the
     root and its ancestors, which are older.  A fork newer than the
     root has a parent (unless it was already purged). */
  fd_accdb_req_t          req  = shmem->req;
  fd_accdb_fork_shmem_t * fork = accdb->fork_pool[ fork_id.val ].shmem;
  FD_CHECK_CRIT( shmem->root_fork_id.val!=USHORT_MAX, "purge before the root fork exists" );
  FD_CHECK_CRIT( fork->generation>req.root_gen, "purge target is the root or its ancestor" );
  fd_accdb_fork_id_t parent_id = fork->parent_id;
  FD_CHECK_CRIT( parent_id.val!=USHORT_MAX, "purge target was already purged" );
  if( FD_LIKELY( accdb->ws ) ) ws_let_go( accdb, fork_id, 0 );

  fd_accdb_fork_shmem_t * parent = accdb->fork_pool[ parent_id.val ].shmem;
  fd_accdb_fork_id_t      next   = fork->sibling_id;
  if( parent->child_id.val==fork_id.val ) {
    parent->child_id = next;
  } else {
    fd_accdb_fork_shmem_t * prev = accdb->fork_pool[ parent->child_id.val ].shmem;
    while( prev->sibling_id.val!=fork_id.val ) prev = accdb->fork_pool[ prev->sibling_id.val ].shmem;
    prev->sibling_id = next;
  }

  fork->parent_id  = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  fork->sibling_id = req.purge_fork;
  req.purge_fork   = fork_id;
  req.purge_seq++;
  publish_req( accdb, req );
}

/* background_release releases the retired batch once every reader
   that could still reference it has exited.  Does not wait.  Returns
   1 if no batch is held afterwards. */

static int
background_release( fd_accdb_t * accdb ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  fd_accdb_done_t    done  = shmem->done;
  if( FD_LIKELY( !done.retiring ) ) return 1;
  if( FD_UNLIKELY( !epoch_drained( accdb, shmem->deferred_epoch ) ) ) return 0;
  drain_deferred_frees( accdb );
  fd_racesan_hook( "accdb_release:pre_done" );
  done.retiring = 0U;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( shmem->done.u ) = done.u;
  FD_COMPILER_MFENCE();
  return 1;
}

/* background_requests applies the root and purge requests published
   since the last pass, then retires everything they unlinked as one
   batch.  Returns 1 if it did any work.

   A request's purges are applied before its root, and fd_accdb_advance_root
   requests a level's sibling purges together with the level, so no
   losing sibling is visible through the generation fast path. */

static int
background_requests( fd_accdb_t * accdb ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;

  /* One batch is held at a time.  Until it is released, requests wait
     and the tile keeps doing other work. */
  if( FD_UNLIKELY( !background_release( accdb ) ) ) return 0;

  fd_accdb_req_t  req  = { .u = FD_VOLATILE_CONST( shmem->req.u ) };
  fd_accdb_done_t done = shmem->done;
  if( FD_LIKELY( done.root_gen==req.root_gen && done.purge_seq==req.purge_seq ) ) return 0;
  FD_COMPILER_MFENCE();

  /* The newest purge_cnt forks of the chain are the ones not yet
     applied.  Each still holds its slot, so the links are intact. */
  ulong              purge_cnt = (ushort)( req.purge_seq-done.purge_seq );
  fd_accdb_fork_id_t purge     = req.purge_fork;
  for( ulong i=0UL; i<purge_cnt; i++ ) {
    fd_accdb_fork_id_t next = accdb->fork_pool[ purge.val ].shmem->sibling_id;
    purge_inner( accdb, purge );
    purge = next;
  }
  done.purge_seq = req.purge_seq;

  for(;;) {
    fd_accdb_fork_shmem_t const * root = accdb->fork_pool[ shmem->root_fork_id.val ].shmem;
    done.root_gen = root->generation;
    if( done.root_gen==req.root_gen ) break;
    FD_TEST( done.root_gen<req.root_gen );
    root_level( accdb, root->child_id );
  }

  /* One grace period for everything unlinked or retired in this pass. */
  if( FD_LIKELY( shmem->deferred_acc_head!=UINT_MAX || shmem->deferred_fork_head.val!=USHORT_MAX ) ) {
    shmem->deferred_epoch = FD_ATOMIC_FETCH_AND_ADD( &shmem->epoch, 1UL );
    done.retiring         = 1U;
  }

  fd_racesan_hook( "accdb_requests:pre_done" );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( shmem->done.u ) = done.u;
  FD_COMPILER_MFENCE();
  return 1;
}

ulong
fd_accdb_snapshot_reserve_write( fd_accdb_t * accdb,
                                 ulong        sz,
                                 ulong        dead_tail_sz ) {
  FD_TEST( sz && sz<=accdb->shmem->partition_sz && dead_tail_sz<=sz );
  ulong off = allocate_next_write( accdb, sz );
  if( dead_tail_sz ) fd_accdb_shmem_bytes_freed( accdb->shmem, off+sz-dead_tail_sz, dead_tail_sz );
  return off;
}

/* Compaction write allocation.  Single-threaded: only the compaction
   tile calls these, so the compaction write heads do not need atomic
   fetch-and-add.  dest_layer is the target layer (1..N-1). */

static inline ulong
allocate_next_compaction_write( fd_accdb_t * accdb,
                                ulong        sz,
                                ulong        dest_layer ) {
  accdb_offset_t offset = accdb->shmem->whead[ dest_layer ];
  if( FD_UNLIKELY( !accdb->shmem->has_partition[ dest_layer ] ||
                    packed_partition_offset( &offset )+sz>accdb->shmem->partition_sz ) ) {
    change_partition( accdb, &offset, &accdb->shmem->whead[ dest_layer ], &accdb->shmem->has_partition[ dest_layer ], (uchar)dest_layer );
    offset = accdb->shmem->whead[ dest_layer ];
  }
  accdb->shmem->whead[ dest_layer ].val += sz;
  FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->disk_current_bytes, sz );
  ulong file_offset = packed_partition_file_offset( &offset, accdb->shmem->partition_sz );
  fd_accdb_partition_write_bump( accdb, packed_partition_idx( &offset ), sz, 1UL );
  return file_offset;
}

/* background_compact relocates batches of records from src_layer
   into the next colder tier (or the same tier for the deepest layer)
   and reclaims retired partitions.  Sets *charge_busy if work is done.

   src_layer must be in 0..FD_ACCDB_COMPACTION_LAYER_CNT-1. */

static void
background_compact( fd_accdb_t * accdb,
                    ulong        src_layer,
                    int *        charge_busy ) {
  FD_TEST( accdb->bounce );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE(); /* StoreLoad: epoch store must be globally visible
                     before any subsequent loads so the deferred
                     reclamation scan does not miss us. */

  /* Reclaim any deferred-free partitions whose epoch has been observed
     by all joiners (i.e. no epoch-publishing joiner could still be
     referencing data in them).  Scan writer slots [0, joiner_cnt)
     plus each external (read-only) joiner's private epoch fseq. */
  ulong min_epoch = ULONG_MAX;
  ulong joiner_cnt = FD_VOLATILE_CONST( accdb->shmem->joiner_cnt );
  for( ulong t=0UL; t<joiner_cnt; t++ ) {
    ulong e = FD_VOLATILE_CONST( accdb->shmem->joiner_epochs[ t ].val );
    if( FD_LIKELY( e<min_epoch ) ) min_epoch = e;
  }
  for( ulong t=0UL; t<accdb->external_epoch_cnt; t++ ) {
    ulong e = FD_VOLATILE_CONST( *accdb->external_epoch_slots[ t ] );
    if( FD_LIKELY( e<min_epoch ) ) min_epoch = e;
  }
  for(;;) {
    if( FD_LIKELY( deferred_free_dlist_is_empty( accdb->deferred_free_dlist, accdb->partition_pool ) ) ) break;
    fd_accdb_partition_t * p = deferred_free_dlist_ele_peek_head( accdb->deferred_free_dlist, accdb->partition_pool );
    if( FD_LIKELY( p->epoch_tag>=min_epoch ) ) break;

    fd_racesan_hook( "accdb_reclaim:pre_free_partition" );

    fd_spinlock_acquire( &accdb->shmem->partition_lock );
    deferred_free_dlist_ele_pop_head( accdb->deferred_free_dlist, accdb->partition_pool );
    FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->disk_current_bytes, accdb->shmem->partition_sz );
    FD_VOLATILE( p->write_offset ) = 0UL;
    partition_pool_ele_release( accdb->partition_pool, p );
    fd_spinlock_release( &accdb->shmem->partition_lock );
  }

  if( FD_LIKELY( compaction_dlist_is_empty( accdb->compaction_dlist[ src_layer ], accdb->partition_pool ) ) ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
    return;
  }
  fd_accdb_partition_t * compact = compaction_dlist_ele_peek_head( accdb->compaction_dlist[ src_layer ], accdb->partition_pool );
  if( FD_UNLIKELY( !compact ) ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
    return;
  }

  /* Wait until all epoch-publishing joiners that were active when this
     partition was enqueued for compaction have exited, ensuring any
     in-flight pwritev2 to this partition has completed before we start
     reading from it. */
  if( FD_UNLIKELY( compact->compaction_ready_epoch>=min_epoch ) ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
    return;
  }

  *charge_busy = 1;

  if( FD_UNLIKELY( !compact->compacting_now ) ) {
    compact->compaction_start_wallclock    = fd_log_wallclock();
    compact->compaction_accounts_relocated = 0UL;
    compact->compaction_bytes_relocated    = 0UL;
    compact->compaction_dead_records       = 0UL;
  }
  FD_VOLATILE( compact->queued )         = 0;
  FD_VOLATILE( compact->compacting_now ) = 1;

  ulong compact_base = partition_pool_idx( accdb->partition_pool, compact )*accdb->shmem->partition_sz;
  ulong dest_layer   = fd_ulong_min( src_layer+1UL, FD_ACCDB_COMPACTION_LAYER_CNT-1UL );

  ulong want  = fd_ulong_min( FD_ACCDB_BOUNCE_SZ, compact->write_offset-compact->compaction_offset );
  ulong carry = fd_ulong_if( accdb->carry_off==compact_base+compact->compaction_offset, fd_ulong_min( accdb->carry_sz, want ), 0UL );
  accdb->carry_sz = 0UL;
  ulong bytes_read = carry;
  while( bytes_read<want ) {
    long before = fd_log_wallclock();
    long result = pread( accdb->fd, accdb->bounce+bytes_read, want-bytes_read, (long)(compact_base+compact->compaction_offset+bytes_read) );
    if( FD_UNLIKELY( -1==result && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK ) ) ) continue;
    else if( FD_UNLIKELY( -1==result ) ) FD_LOG_ERR(( "pread() failed (%d-%s)", errno, fd_io_strerror( errno ) ));
    else if( FD_UNLIKELY( !result ) ) FD_LOG_ERR(( "accounts database is corrupt, data expected at offset %lu with size %lu exceeded file extents",
                                                   compact_base+compact->compaction_offset+bytes_read, want ));
    fd_histf_sample( accdb->metrics->disk_read_duration, (ulong)fd_long_max( fd_log_wallclock()-before, 0L ) );
    fd_accdb_partition_read_bump( accdb, compact_base+compact->compaction_offset+bytes_read, (ulong)result );
    bytes_read += (ulong)result;
  }

  ulong span = 0UL;
  for(;;) {
    if( FD_UNLIKELY( span+sizeof(fd_accdb_disk_meta_t)>bytes_read ) ) break;
    ulong record_sz = sizeof(fd_accdb_disk_meta_t) + (ulong)((fd_accdb_disk_meta_t const *)(accdb->bounce+span))->size;
    if( FD_UNLIKELY( span+record_sz>bytes_read ) ) break;
    span += record_sz;
  }
  if( FD_UNLIKELY( !span ) ) FD_LOG_ERR(( "accounts database is corrupt, record at offset %lu larger than %lu bytes",
                                          compact_base+compact->compaction_offset, FD_ACCDB_BOUNCE_SZ ));

  fd_accdb_accmeta_t * live_accmeta[ IOV_MAX ];
  ulong                live_packed [ IOV_MAX ];
  ulong                live_src    [ IOV_MAX ];
  ulong                live_sz     [ IOV_MAX ];
  ulong                live_dst    [ IOV_MAX ];
  struct iovec         iov         [ IOV_MAX ];

  ulong live_cnt = 0UL;
  ulong live_bytes = 0UL;
  for( ulong off=0UL; off<span; ) {
    fd_accdb_disk_meta_t const * meta = (fd_accdb_disk_meta_t const *)(accdb->bounce+off);

    fd_accdb_accmeta_t * accmeta = NULL;
    ulong source_packed = 0UL;
    uint * chain = &accdb->acc_map[ fd_hash32( meta->pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL) ];
    uint acc_idx = FD_VOLATILE_CONST( *chain );
    while( acc_idx!=UINT_MAX ) {
      fd_accdb_accmeta_t * candidate = &accdb->acc_pool[ acc_idx ];
      uint next_idx = FD_VOLATILE_CONST( candidate->map.next );
      ulong candidate_packed = FD_VOLATILE_CONST( candidate->offset_fork );
      if( FD_LIKELY( (candidate_packed & FD_ACCDB_OFF_MASK)==compact_base+compact->compaction_offset+off ) ) {
        accmeta       = candidate;
        source_packed = candidate_packed;
        break;
      }
      if( FD_UNLIKELY( fd_accdb_acc_unlinked( candidate ) ) ) { acc_idx = FD_VOLATILE_CONST( *chain ); continue; }
      acc_idx = next_idx;
    }

    ulong record_sz = sizeof(fd_accdb_disk_meta_t) + (ulong)meta->size;
    if( FD_UNLIKELY( !accmeta ) ) compact->compaction_dead_records++; /* index entry gone, extent is garbage */
    else {
      live_accmeta[ live_cnt ] = accmeta;
      live_packed [ live_cnt ] = source_packed;
      live_src    [ live_cnt ] = off;
      live_sz     [ live_cnt ] = record_sz;
      live_cnt++;
      live_bytes += record_sz;
    }
    off += record_sz;

    if( FD_UNLIKELY( live_cnt==IOV_MAX ) ) {
      span = off;
      break;
    }
  }

  if( FD_LIKELY( live_cnt ) ) {
    ulong dest_base = allocate_next_compaction_write( accdb, live_bytes, dest_layer );
    ulong dst = dest_base;
    for( ulong i=0UL; i<live_cnt; i++ ) { live_dst[ i ] = dst; dst += live_sz[ i ]; }

    for( ulong i=0UL; i<live_cnt; i++ ) iov[ i ] = (struct iovec){ .iov_base = accdb->bounce+live_src[ i ], .iov_len = live_sz[ i ] };
    ulong written = 0UL; ulong iov_idx = 0UL;
    while( written<live_bytes ) {
      long before = fd_log_wallclock();
      long result = pwritev2( accdb->fd, iov+iov_idx, (int)(live_cnt-iov_idx), (long)(dest_base+written), 0 );
      if( FD_UNLIKELY( -1==result && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK ) ) ) continue;
      else if( FD_UNLIKELY( -1==result ) ) FD_LOG_ERR(( "pwritev2() failed (%d-%s)", errno, fd_io_strerror( errno ) ));
      else if( FD_UNLIKELY( !result ) ) FD_LOG_ERR(( "accounts database is corrupt, pwritev2() returned 0 at offset %lu", dest_base+written ));
      fd_histf_sample( accdb->metrics->disk_write_duration, (ulong)fd_long_max( fd_log_wallclock()-before, 0L ) );
      written += (ulong)result;
      accdb->metrics->copy_ops++;
      ulong adv = (ulong)result;
      while( adv && iov_idx<live_cnt ) {
        if( adv>=iov[ iov_idx ].iov_len ) {
          adv -= iov[ iov_idx ].iov_len;
          iov_idx++;
        }
        else {
          iov[ iov_idx ].iov_base = (uchar *)iov[ iov_idx ].iov_base+adv;
          iov[ iov_idx ].iov_len -= adv;
          adv = 0UL;
        }
      }
    }

    accdb->shmem->shmetrics->accounts_relocated       += live_cnt;
    accdb->shmem->shmetrics->accounts_relocated_bytes += live_bytes;
    compact->compaction_accounts_relocated            += live_cnt;
    compact->compaction_bytes_relocated               += live_bytes;

    /* Data is written before the offsets are published, so a
       concurrent acquire never preadv2s an unwritten location. */
    FD_COMPILER_MFENCE();

    for( ulong i=0UL; i<live_cnt; i++ ) {
      /* CAS the offset from the exact source record we copied to the
         new destination.  If a concurrent release overwrote the offset
         (to DIRTY/UPDATING for a new commit, or DEAD for an unlink),
         or later published a newer on-disk location, the CAS fails and
         the relocated copy is dead on arrival: account it as freed so
         compaction reclaims it.  The full packed offset_fork is CASed
         so the fork_id is preserved. */
      ulong new_packed = ( live_packed[ i ] & ~FD_ACCDB_OFF_MASK ) | ( live_dst[ i ] & FD_ACCDB_OFF_MASK );
#if FD_HAS_RACESAN
      fd_memcpy( fd_accdb_dbg_reloc_pubkey, live_accmeta[ i ]->key.pubkey, 32UL );
      fd_accdb_dbg_reloc_dest = live_dst[ i ];
      fd_accdb_dbg_reloc_cnt++;
#endif
      fd_racesan_hook( "accdb_compact:pre_offset_cas" );
      if( FD_UNLIKELY( FD_ATOMIC_CAS( &live_accmeta[ i ]->offset_fork, live_packed[ i ], new_packed )!=live_packed[ i ] ) ) {
        fd_accdb_shmem_bytes_freed( accdb->shmem, live_dst[ i ], live_sz[ i ] );
      }
    }
  }

  fd_racesan_hook( "accdb_compact:post_relocate" );

  compact->compaction_offset += span;
#if FD_HAS_RACESAN
  fd_accdb_dbg_compact_scanned += span;
#endif

  if( FD_LIKELY( span<bytes_read ) ) {
    memmove( accdb->bounce, accdb->bounce+span, bytes_read-span );
    accdb->carry_off   = compact_base+compact->compaction_offset;
    accdb->carry_sz    = bytes_read-span;
    accdb->carry_layer = src_layer;
  }

  if( FD_UNLIKELY( compact->compaction_offset>=compact->write_offset ) ) {
    FD_LOG_INFO(( "compaction of partition %lu completed", partition_pool_idx( accdb->partition_pool, compact ) ));
    accdb->carry_sz = 0UL; /* nothing is carried past a finished partition */

    fd_event_accdb_compaction_completed_t ev = {
      .partition_idx      = partition_pool_idx( accdb->partition_pool, compact ),
      .src_layer          = (uchar)src_layer,
      .dest_layer         = (uchar)fd_ulong_min( src_layer+1UL, FD_ACCDB_COMPACTION_LAYER_CNT-1UL ),
      .bytes_scanned      = compact->write_offset,
      .bytes_freed        = compact->bytes_freed,
      .accounts_relocated = compact->compaction_accounts_relocated,
      .bytes_relocated    = compact->compaction_bytes_relocated,
      .dead_records       = compact->compaction_dead_records,
      .start_time         = (ulong)compact->compaction_start_wallclock,
      .end_time           = (ulong)fd_log_wallclock(),
    };
    fd_event_report_accdb_compaction_completed( &ev );

    /* Ensure the new acc->offset_fork stores above are visible to other
       cores before the source partition is moved to the deferred-free
       list.  On x86 (TSO) hardware store ordering already guarantees
       this, but the compiler fence prevents the compiler from sinking
       the offset store past the inlined pool/dlist mutations below. */
    FD_COMPILER_MFENCE();

    /* Bump the global epoch and tag this partition so the reclamation
       scan knows when all epoch-publishing joiners that could reference
       data in this partition have exited. */
    ulong tag = FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->epoch, 1UL );
    compact->epoch_tag = tag;

    /* partition_lock serializes these dlist/pool mutations with
       concurrent push_tail in fd_accdb_shmem_bytes_freed and
       partition_pool_ele_acquire in change_partition.  Neither fd_dlist
       nor fd_pool are thread-safe, so all mutations must be under the
       same lock. */
    fd_spinlock_acquire( &accdb->shmem->partition_lock );

    accdb->shmem->shmetrics->partitions_freed++;
    compaction_dlist_ele_pop_head( accdb->compaction_dlist[ src_layer ], accdb->partition_pool );
    FD_VOLATILE( compact->compacting_now ) = 0;
    FD_VOLATILE( compact->queued )         = 0;
    deferred_free_dlist_ele_push_tail( accdb->deferred_free_dlist, compact, accdb->partition_pool );

    accdb->shmem->shmetrics->compactions_completed++;
    if( FD_LIKELY( compaction_dlist_is_empty( accdb->compaction_dlist[ src_layer ], accdb->partition_pool ) ) ) {
      accdb->shmem->shmetrics->in_compaction = 0;
    } else {
      fd_accdb_partition_t * next = compaction_dlist_ele_peek_head( accdb->compaction_dlist[ src_layer ], accdb->partition_pool );
      FD_LOG_INFO(( "compaction of layer %lu partition %lu started", src_layer, partition_pool_idx( accdb->partition_pool, next ) ));
    }

    fd_spinlock_release( &accdb->shmem->partition_lock );
  }

  accdb->metrics->bytes_read += bytes_read-carry;
  accdb->metrics->bytes_written += live_bytes;

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
}

/* lookup_begin opens a bracket of look-ups for one acquire: what they
   find stays valid until the bracket ends. */

static inline void
lookup_begin( fd_accdb_t * accdb ) {
  if( FD_LIKELY( accdb->lookup_open ) ) return;
  FD_TEST( FD_VOLATILE_CONST( *accdb->my_epoch_slot )==ULONG_MAX );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE(); /* StoreLoad: our epoch before any load the reclaim scan protects */
  accdb->lookup_open = 1;
}

static inline void
lookup_end( fd_accdb_t * accdb ) {
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  accdb->lookup_open = 0;
}

/* version_visible returns whether fork_id sees version m */

static inline int
version_visible( fd_accdb_accmeta_t const * m,
                 fd_accdb_fork_t const *    fork,
                 fd_accdb_fork_id_t         fork_id,
                 uint                       root_generation ) {
  return m->key.generation<=root_generation ||
         fd_accdb_acc_fork_id( m )==fork_id.val ||
         descends_set_test( fork->descends, fd_accdb_acc_fork_id( m ) );
}

/* index_find sets acc[i] to the version of account i that fork_id sees
   (UINT_MAX: none) and map_idx[i] to its chain, for cnt accounts.  The
   caller's epoch is published. */

static inline void
index_find( fd_accdb_t *          accdb,
            fd_accdb_fork_id_t    fork_id,
            ulong                 cnt,
            uchar const * const * pubkeys,
            uint *                acc,
            uint *                map_idx ) {
  fd_accdb_fork_t * fork            = &accdb->fork_pool[ fork_id.val ];
  uint              root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();  /* the root before the chain */
  fd_racesan_hook( "accdb_acquire:post_root_gen" );

  /* The chain head and accmeta are both likely misses, so prefetch them
     for the whole batch: chain heads, then accmetas */
  for( ulong i=0UL; i<cnt; i++ ) {
    map_idx[ i ] = (uint)( fd_hash32( pubkeys[ i ], accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL) );
    __builtin_prefetch( &accdb->acc_map[ map_idx[ i ] ], 0, 3 );
  }
  for( ulong i=0UL; i<cnt; i++ ) {
    acc[ i ] = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
    if( FD_LIKELY( acc[ i ]!=UINT_MAX ) ) __builtin_prefetch( &accdb->acc_pool[ acc[ i ] ], 0, 3 );
  }

  /* Walk each chain to the version this fork sees */
  for( ulong i=0UL; i<cnt; i++ ) {
    uint a = acc[ i ];
    while( a!=UINT_MAX ) {
      fd_accdb_accmeta_t const * m = &accdb->acc_pool[ a ];
      uint next = FD_VOLATILE_CONST( m->map.next );
      fd_racesan_hook( "accdb_acquire:post_next" );
      if( FD_LIKELY( !memcmp( pubkeys[ i ], m->key.pubkey, 32UL ) &&
                     version_visible( m, fork, fork_id, root_generation ) ) ) break;
      /* Before following next: if the node was unlinked since we
         loaded it, next may be a deferred stack link, so restart */
      if( FD_UNLIKELY( fd_accdb_acc_unlinked( m ) ) ) {
        fd_racesan_hook( "accdb_acquire:restart" );
        a = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
        continue;
      }
      a = next;
    }
#if FD_TMPL_USE_HANDHOLDING
    if( FD_UNLIKELY( a!=UINT_MAX ) ) FD_TEST( accdb->acc_pool[ a ].key.generation<=FD_VOLATILE_CONST( accdb->shmem->generation ) );
#endif
    acc[ i ] = a;
  }
}

static uchar
ws_kind( ulong         lamports,
         uchar const * owner,
         uchar const * data,
         ulong         data_len ) {
  if( FD_UNLIKELY( !lamports ) ) return FD_WAVESTATE_KIND_NONE;
# define WS_OWNED_BY( id ) ( FD_LOAD( ulong, owner )==FD_LOAD( ulong, (id).uc ) && !memcmp( owner, (id).uc, 32UL ) )
  if( FD_UNLIKELY( WS_OWNED_BY( fd_solana_bpf_loader_upgradeable_program_id ) ) ) {
    uint state = data_len>=4UL ? FD_LOAD( uint, data ) : 0U;
    if( state==2U && data_len>=36UL ) return FD_WAVESTATE_KIND_PROGRAM;
    if( state==3U                   ) return FD_WAVESTATE_KIND_PROGRAMDATA;
    return FD_WAVESTATE_KIND_LOADER;
  }
  if( FD_UNLIKELY( WS_OWNED_BY( fd_solana_vote_program_id  ) ) ) return FD_WAVESTATE_KIND_VOTE;
  if( FD_UNLIKELY( WS_OWNED_BY( fd_solana_stake_program_id ) ) ) return FD_WAVESTATE_KIND_STAKE;
  if( FD_UNLIKELY( WS_OWNED_BY( fd_sysvar_owner_id         ) ) ) return FD_WAVESTATE_KIND_SYSVAR;
  if( FD_UNLIKELY( WS_OWNED_BY( fd_solana_native_loader_id ) ) ) return FD_WAVESTATE_KIND_NATIVE;
  if( FD_UNLIKELY( WS_OWNED_BY( fd_solana_bpf_loader_program_id            ) ||
                   WS_OWNED_BY( fd_solana_bpf_loader_deprecated_program_id ) ||
                   WS_OWNED_BY( fd_solana_bpf_loader_v4_program_id         ) ) ) return FD_WAVESTATE_KIND_LOADER;
# undef WS_OWNED_BY
  return FD_WAVESTATE_KIND_PLAIN;
}

#define ACQUIRE_MAX (2UL*FD_ACCDB_MAX_ACQUIRE_CNT) /* accounts and their programdata */

/* ws_enter joins WaveState for fork_id: returns 1 if fork_id is the
   active fork (cur.fork), 2 if fork_id is cur.fork's parent, else 0. */

static inline int
ws_enter( fd_accdb_t *       accdb,
          fd_accdb_fork_id_t fork_id ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws ) ) return 0;
  if( accdb->ws_open ) {
    if( accdb->ws_cur.fork==fork_id.val ) return accdb->ws_open==1 ? 1 : 0;
    if( accdb->ws_open==2 && accdb->ws_cur.fork!=USHORT_MAX &&
        accdb->fork_pool[ accdb->ws_cur.fork ].shmem->parent_id.val==fork_id.val ) return 2;
    return 0;
  }
  ulong * going = &ws->going[ accdb->join_idx ].val;
  for(;;) {
    fd_wavestate_cur_t cur = fd_wavestate_cur( ws );
    int mode = 0;
    if( FD_LIKELY( cur.fork!=USHORT_MAX ) ) {
      if( FD_LIKELY( cur.fork==fork_id.val ) ) mode = 1;
      else if( accdb->fork_pool[ cur.fork ].shmem->parent_id.val==fork_id.val ) mode = 2;
    }
    if( FD_UNLIKELY( !mode ) ) {
      FD_VOLATILE( *going ) = 0UL;
      return 0;
    }
    FD_ATOMIC_XCHG( going, cur.u );
    if( FD_LIKELY( fd_wavestate_cur( ws ).u==cur.u ) ) {
      accdb->ws_open = mode;
      accdb->ws_cur  = cur;
      return mode;
    }
  }
}

static inline void
ws_exit( fd_accdb_t * accdb ) {
  if( FD_LIKELY( !accdb->ws_open ) ) return;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( accdb->ws->going[ accdb->join_idx ].val ) = 0UL;
  accdb->ws_open = 0;
}

static inline void
ws_settle_key( fd_accdb_t *       accdb,
               fd_accdb_fork_id_t fork_id,
               uchar const *      key ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_LIKELY( !ws || fd_wavestate_cur( ws ).fork!=fork_id.val ) ) return;
  uint r = fd_wavestate_find( ws, key );
  if( r==FD_WAVESTATE_REC_NULL || !( FD_VOLATILE_CONST( fd_wavestate_rec( ws, r )->flags ) & FD_WAVESTATE_REC_DIRTY ) ) return;
  int open = accdb->ws_open;
  if( FD_LIKELY( ws_enter( accdb, fork_id )==1 ) ) ws_flush( accdb, r, accdb->ws_cur );
  if( !open ) ws_exit( accdb );
}

static inline uchar *
ws_data( fd_accdb_t *               accdb,
         fd_wavestate_rec_t const * rec ) {
  return rec->line==FD_WAVESTATE_REC_NOLINE ? NULL : (uchar *)( line_at( accdb, rec->line )+1UL );
}

static __attribute__((noinline,cold)) void
ws_verify_rec( fd_accdb_t * accdb,
               uint         r ) {
  fd_wavestate_rec_t const * rec = fd_wavestate_rec( accdb->ws, r );
  uchar *                    buf = accdb->ws_stage + FD_WAVESTATE_STAGE_CNT*FD_WAVESTATE_STAGE_STRIDE;
  int                        was = rec->flags & FD_WAVESTATE_REC_DIRTY;
  ulong                      lamports, data_len = 0UL;
  int                        executable = 0;
  uchar                      owner[ 32 ];
  fd_accdb_read_one_nocache( accdb, (fd_accdb_fork_id_t){ .val = accdb->ws_cur.fork }, rec->key, &lamports, &executable, owner, buf, &data_len );
  if( !lamports ) { memset( owner, 0, 32UL ); executable = 0; data_len = 0UL; }
  uchar const * data = ws_data( accdb, rec );
  if( FD_LIKELY( rec->lamports==lamports && rec->data_len==data_len && !!( rec->flags & FD_WAVESTATE_REC_EXECUTABLE )==!!executable && !memcmp( rec->owner, owner, 32UL ) &&
                 ( !data_len || ( data && !memcmp( data, buf, data_len ) ) ) &&
                 rec->kind==ws_kind( lamports, owner, buf, data_len ) ) ) return;
  ulong at = 0UL; while( data && at<fd_ulong_min( data_len, rec->data_len ) && data[ at ]==buf[ at ] ) at++;
  FD_BASE58_ENCODE_32_BYTES( rec->key, key );
  FD_LOG_ERR(( "wavestate account %s: rec %u (ver %lu, line %x, flags %d%s, kind %d) has %lu lamports, %u bytes; db has %lu lamports, %lu bytes, exec %d; data matches up to %lu",
               key, r, rec->ver, rec->line, rec->flags, was ? ", was dirty" : "", rec->kind, rec->lamports, rec->data_len, lamports, data_len, executable, at ));
}

/* ws_kept finds, or makes if may_make, the record of key and keeps it
   for the active block (fd_wavestate_keep). */

static inline uint
ws_kept( fd_accdb_t *  accdb,
         uchar const * key,
         int           may_make ) {
  fd_wavestate_t * ws = accdb->ws;
  for(;;) {
    uint r = fd_wavestate_find( ws, key );
    if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL && may_make ) ) r = fd_wavestate_make( ws, key, accdb->ws_metrics );
    if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL ) ) return r;
    if( FD_LIKELY( fd_wavestate_keep( ws, r, key ) ) ) return r;
    FD_SPIN_PAUSE();
  }
}

/* ws_found resolves an account on the active fork (cur.fork) at its
   turn.  r is the record that was interned for the transaction, or
   REC_NULL.  The caller holds the record and its line by nothing but the
   record staying in the table until the accounts are released. */

static inline int
ws_found( fd_accdb_t *       accdb,
          uchar const *      key,
          uint               r,
          fd_accdb_found_t * out ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL || memcmp( fd_wavestate_rec( ws, r )->key, key, 32UL ) ) ) {
    r = ws_kept( accdb, key, !accdb->lookup_open && !accdb->hazard_cnt );
  }
  if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL ) ) return 0;
  fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
  if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver ) & FD_WAVESTATE_VER_LOCK ) ) SPIN_UNTIL( !( FD_VOLATILE_CONST( rec->ver ) & FD_WAVESTATE_VER_LOCK ), "wavestate:turn" );
  FD_COMPILER_MFENCE();
  if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->era )!=accdb->ws_cur.era ) ) {
    if( accdb->lookup_open || accdb->hazard_cnt || !fd_wavestate_fill( accdb, r ) ) return 0;
    accdb->ws_metrics->turn_fill++;
  }
  if( FD_UNLIKELY( rec->data_len && rec->line==FD_WAVESTATE_REC_NOLINE ) ) return 0;
  if( FD_UNLIKELY( accdb->ws_verify && !accdb->lookup_open && !accdb->hazard_cnt ) ) ws_verify_rec( accdb, r );
  out->_acc     = UINT_MAX;
  out->_map_idx = UINT_MAX;
  out->_rec     = r;
  out->_rec_ver = FD_VOLATILE_CONST( rec->ver );
  out->lamports = rec->lamports;
  out->data_len = rec->data_len;
  if( FD_LIKELY( rec->data_len ) ) {
    uchar const * data = ws_data( accdb, rec );
    __builtin_prefetch( data,      0, 3 );
    __builtin_prefetch( data+64UL, 0, 3 );
  }
  return 1;
}

/* ws_found_parent resolves an account on cur.fork's parent while
   concurrent writes may occur on cur.fork: returns 1 only if the record
   is filled, untouched in cur.step, unlocked, and pinned (if non-empty).
   Captures out->_rec_ver so acquire_inner can hazard-hold + verify. */

static inline int
ws_found_parent( fd_accdb_t *       accdb,
                 uchar const *      key,
                 uint               r,
                 fd_accdb_found_t * out ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL || memcmp( fd_wavestate_rec( ws, r )->key, key, 32UL ) ) ) {
    r = fd_wavestate_find( ws, key );
    if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL && !accdb->lookup_open && !accdb->hazard_cnt ) ) {
      r = fd_wavestate_make( ws, key, accdb->ws_metrics );
    }
  }
  if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL ) ) return 0;
  fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
  ulong ver = FD_VOLATILE_CONST( rec->ver );
  if( FD_UNLIKELY( ver & FD_WAVESTATE_VER_LOCK ) ) return 0;
  FD_COMPILER_MFENCE();
  ushort era      = rec->era;
  uint   step     = rec->step;
  ulong  lamports = rec->lamports;
  uint   data_len = rec->data_len;
  uint   line     = rec->line;
  int    same_key = !memcmp( rec->key, key, 32UL );
  FD_COMPILER_MFENCE();
  if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver )!=ver || fd_wavestate_cur( ws ).u!=accdb->ws_cur.u || !same_key ) ) return 0;
  if( FD_UNLIKELY( era!=accdb->ws_cur.era || step==accdb->ws_cur.step ) ) return 0;
  if( FD_UNLIKELY( lamports && data_len && line==FD_WAVESTATE_REC_NOLINE ) ) return 0;
  out->_acc     = UINT_MAX;
  out->_map_idx = UINT_MAX;
  out->_rec     = r;
  out->_rec_ver = ver;
  out->lamports = lamports;
  out->data_len = lamports ? data_len : 0UL;
  if( FD_LIKELY( lamports && data_len ) ) {
    uchar const * data = (uchar const *)( line_at( accdb, line )+1UL );
    __builtin_prefetch( data,      0, 3 );
    __builtin_prefetch( data+64UL, 0, 3 );
  }
  return 1;
}

/* ws_out_version copies the version that a record holds. */

static inline void
ws_out_version( fd_wavestate_rec_t const * rec,
                fd_acc_t *                 out ) {
  out->_cidx      = rec->line;
  out->lamports   = rec->lamports;
  out->data_len   = out->lamports ? rec->data_len : 0UL;
  out->executable = !!( rec->flags & FD_WAVESTATE_REC_EXECUTABLE );
  fd_memcpy( out->owner, rec->owner, 32UL );
}

static inline void
ws_out( fd_accdb_t *       accdb,
        fd_acc_t *         out,
        fd_accdb_fork_id_t fork_id,
        uchar const *      key,
        uint               r,
        int                writable,
        int                lazy,
        uchar *            stage ) {
  fd_wavestate_rec_t const * rec = fd_wavestate_rec( accdb->ws, r );
  fd_memcpy( out->pubkey, key, 32UL );
  out->commit       = 0;
  out->same         = 0;
  out->pd_write     = 0;
  out->_lazy        = FD_ACCDB_LAZY_NONE;
  out->_dirty_shift = 0U;
  out->_writable    = writable;
  out->_overwrite   = 0;
  out->_fork_id     = fork_id.val;
  out->_acc         = UINT_MAX;
  out->_staging     = FD_ACCDB_ACC_CIDX_INVAL;
  out->_rec         = r;
  /* Of a parent fork, acquire_inner has put what it checked into out.
     The active fork may have written the record since. */
  if( FD_LIKELY( fork_id.val==accdb->ws_cur.fork ) ) ws_out_version( rec, out );
  fd_memcpy( out->prior_owner, out->owner, 32UL );
  out->prior_lamports   = out->lamports;
  out->prior_data_len   = out->data_len;
  out->prior_executable = out->executable;
  out->prior_data = out->data_len ? (uchar *)( line_at( accdb, out->_cidx )+1UL ) : out->lamports ? out->prior_owner : NULL; /* the last is only not NULL */
  if( FD_LIKELY( !writable ) ) {
    out->data = out->prior_data;
  } else if( FD_LIKELY( lazy && out->data_len ) ) {
    /* CoW-on-first-store for all non-empty writable accounts! */
    out->_own  = stage;
    out->_lazy = FD_ACCDB_LAZY_UNOWN;
    out->data  = out->prior_data;
  } else {
    if( FD_LIKELY( out->data_len ) ) {
      fd_memcpy( stage, out->prior_data, out->data_len );
      accdb->metrics->bytes_copied += out->data_len;
    }
    out->data = stage;
  }
  if( fork_id.val==accdb->ws_cur.fork ) accdb->ws_metrics->acquired++;
  else                                  accdb->ws_metrics->acquired_parent++;
}

/* found_fill describes version acc (UINT_MAX: none) of chain map_idx,
   and prefetches the header of its line: whoever looks an account up is
   about to acquire it. */

static inline void
found_fill( fd_accdb_t *       accdb,
            uint               acc,
            uint               map_idx,
            fd_accdb_found_t * out ) {
  out->_acc     = acc;
  out->_map_idx = map_idx;
  out->_rec     = FD_WAVESTATE_REC_NULL;
  out->_rec_ver = 0UL;
  out->lamports = 0UL;
  out->data_len = 0UL;
  if( FD_UNLIKELY( acc==UINT_MAX ) ) return;
  fd_accdb_accmeta_t const * m = &accdb->acc_pool[ acc ];
  out->lamports = FD_VOLATILE_CONST( m->lamports );
  ulong d = FD_VOLATILE_CONST( m->data );
  if( FD_LIKELY( out->lamports ) ) out->data_len = FD_ACCDB_SIZE_DATA( FD_ACCDB_DATA_ES( d ) );
  if( FD_LIKELY( FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) ) ) __builtin_prefetch( line_at( accdb, FD_ACCDB_DATA_CIDX( d ) ), 0, 3 );
}

static void
index_find_some( fd_accdb_t *          accdb,
                 fd_accdb_fork_id_t    fork_id,
                 ulong                 cnt,
                 uchar const * const * pubkeys,
                 uint const *          rec,
                 uint *                acc,
                 uint *                map_idx ) {
  uchar const * key[ ACQUIRE_MAX ];
  uint          at [ ACQUIRE_MAX ];
  uint          a  [ ACQUIRE_MAX ];
  uint          m  [ ACQUIRE_MAX ];
  ulong         n = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    if( FD_LIKELY( rec[ i ]!=FD_WAVESTATE_REC_NULL ) ) continue;
    ws_settle_key( accdb, fork_id, pubkeys[ i ] );
    key[ n ] = pubkeys[ i ];
    at [ n ] = (uint)i;
    n++;
  }
  if( FD_LIKELY( !n ) ) return;
  lookup_begin( accdb );
  index_find( accdb, fork_id, n, key, a, m );
  for( ulong k=0UL; k<n; k++ ) { acc[ at[ k ] ] = a[ k ]; map_idx[ at[ k ] ] = m[ k ]; }
  if( FD_UNLIKELY( accdb->ws_open==1 && accdb->ws_cur.fork==fork_id.val ) ) accdb->ws_metrics->acquired_db += n;
}

void
fd_accdb_find( fd_accdb_t *          accdb,
               fd_accdb_fork_id_t    fork_id,
               ulong                 cnt,
               uchar const * const * pubkeys,
               fd_accdb_found_t *    out ) {
  FD_TEST( accdb->acquire_state==FD_ACCDB_ACQUIRE_STATE_IDLE && !accdb->lookup_open && !accdb->find_open );
  FD_TEST( cnt<=FD_ACCDB_MAX_ACQUIRE_CNT );
  accdb->find_open = 1;
  uint acc    [ ACQUIRE_MAX ];
  uint map_idx[ ACQUIRE_MAX ];
  uint rec    [ ACQUIRE_MAX ];
  int  mode = ws_enter( accdb, fork_id );

  uint const * recs     = accdb->ws_expect ? accdb->ws_expect->rec : NULL;
  ulong        recs_cnt = accdb->ws_expect ? fd_ulong_min( cnt, accdb->ws_expect->cnt ) : 0UL;
  accdb->ws_expect = NULL;
  if( FD_LIKELY( mode ) ) for( ulong i=0UL; i<recs_cnt; i++ ) {
    if( FD_UNLIKELY( recs[ i ]==FD_WAVESTATE_REC_NULL ) ) continue;
    fd_wavestate_rec_t const * r = fd_wavestate_rec( accdb->ws, recs[ i ] );
    __builtin_prefetch( r,      0, 3 );
    __builtin_prefetch( r->key, 0, 3 );
  }
  int all_active = mode==1;
  for( ulong i=0UL; i<cnt; i++ ) {
    uint hint = i<recs_cnt ? recs[ i ] : FD_WAVESTATE_REC_NULL;
    int  hit  = mode==1 ? ws_found( accdb, pubkeys[ i ], hint, &out[ i ] ) :
                mode==2 ? ws_found_parent( accdb, pubkeys[ i ], hint, &out[ i ] ) : 0;
    rec[ i ] = hit ? out[ i ]._rec : FD_WAVESTATE_REC_NULL;
    all_active &= hit;
  }
  /* No misses to gather or fill.  Keep the find bracket open. */
  if( FD_LIKELY( all_active ) ) return;
  index_find_some( accdb, fork_id, cnt, pubkeys, rec, acc, map_idx );
  for( ulong i=0UL; i<cnt; i++ ) if( FD_UNLIKELY( rec[ i ]==FD_WAVESTATE_REC_NULL ) ) found_fill( accdb, acc[ i ], map_idx[ i ], &out[ i ] );
}

void
fd_accdb_find_end( fd_accdb_t * accdb ) {
  FD_TEST( accdb->find_open && accdb->acquire_state==FD_ACCDB_ACQUIRE_STATE_IDLE );
  if( accdb->lookup_open ) lookup_end( accdb );
  accdb->find_open = 0;
  ws_exit( accdb );
}

/* cold_load_inner reads version acc from the file into line cidx, which
   we own and have bound it to, and publishes the line. */

static void
cold_load_inner( fd_accdb_t * accdb,
                 uint         acc,
                 uint         cidx,
                 int          is_prefetch ) {
  fd_accdb_accmeta_t const * m = &accdb->acc_pool[ acc ];
  fd_accdb_cache_line_t *    l = line_at( accdb, cidx );
  ulong                      n = FD_ACCDB_SIZE_DATA( m->executable_size );
  if( FD_UNLIKELY( is_prefetch ) ) accdb->metrics->prefetched_cold++;
  else                             accdb->metrics->accounts_not_found_per_class[ fd_accdb_cache_class( n ) ]++;
  if( FD_LIKELY( m->lamports ) ) {   /* a tombstone has no payload */
    ulong off = fd_accdb_acc_offset( m );
#if FD_TMPL_USE_HANDHOLDING
    FD_TEST( FD_ACCDB_OFF_CLEAN( off ) );
#endif
    fd_racesan_hook( "accdb_acquire:pre_read" );
    read_full( accdb, off+offsetof( fd_accdb_disk_meta_t, owner ), l->owner, 32UL+n );
  }
  l->acc_idx = acc;
  line_seq_close( l );
  if( FD_UNLIKELY( is_prefetch ) ) line_publish_prefetch( l );
  else                             line_publish( l );
}

static inline void
cold_load( fd_accdb_t * accdb,
           uint         acc,
           uint         cidx ) {
  cold_load_inner( accdb, acc, cidx, 0 );
}

int
fd_accdb_peek( fd_accdb_t *             accdb,
               fd_accdb_found_t const * found,
               uchar const *            owner,
               ulong                    sz,
               uchar *                  out ) {
  FD_TEST( accdb->find_open && sz<=FD_ACCDB_PEEK_MAX );
  if( FD_LIKELY( !found->lamports || found->data_len<sz ) ) return 0;
  if( FD_LIKELY( found->_rec!=FD_WAVESTATE_REC_NULL ) ) {
    fd_wavestate_rec_t const * rec = fd_wavestate_rec( accdb->ws, found->_rec );
    if( FD_LIKELY( accdb->ws_open==1 ) ) {
      if( FD_LIKELY( memcmp( rec->owner, owner, 32UL ) ) ) return 0;
      fd_memcpy( out, ws_data( accdb, rec ), sz );
      return 1;
    }
    /* Parent-fork bracket: verify rec->ver matches found->_rec_ver and
       check l->seq around copy; if cur.fork modified rec meanwhile, fall
       back to reading parent_fork from db without error. */
    ulong ver = FD_VOLATILE_CONST( rec->ver );
    if( FD_LIKELY( ver==found->_rec_ver ) ) {
      uint  line = rec->line;
      uchar rec_owner[ 32UL ];
      fd_memcpy( rec_owner, rec->owner, 32UL );
      FD_COMPILER_MFENCE();
      if( FD_LIKELY( FD_VOLATILE_CONST( rec->ver )==ver && line!=FD_WAVESTATE_REC_NOLINE ) ) {
        if( FD_LIKELY( memcmp( rec_owner, owner, 32UL ) ) ) return 0;
        fd_accdb_cache_line_t const * l   = line_at( accdb, line );
        ulong                         seq = FD_VOLATILE_CONST( l->seq );
        if( FD_LIKELY( !(seq&1UL) ) ) {
          FD_COMPILER_MFENCE();
          fd_memcpy( out, (uchar const *)( l+1UL ), sz );
          FD_COMPILER_MFENCE();
          if( FD_LIKELY( FD_VOLATILE_CONST( l->seq )==seq && FD_VOLATILE_CONST( rec->ver )==ver ) ) return 1;
        }
      }
    }
    /* Concurrent write on cur.fork invalidated parent view in rec: read parent_fork via db. */
    fd_accdb_fork_id_t parent_id = accdb->fork_pool[ accdb->ws_cur.fork ].shmem->parent_id;
    uchar tmp_owner[ 32UL ], tmp_buf[ FD_ACCDB_PEEK_MAX ];
    ulong lam = 0UL, dlen = 0UL;
    int   exec = 0;
    uchar key[ 32UL ];
    fd_memcpy( key, rec->key, 32UL );
    /* Read via index_find + nocache? Use read_one_nocache only if data fits, else lookup. */
    lookup_begin( accdb );
    uint a, m_idx;
    uchar const * pk = key;
    index_find( accdb, parent_id, 1UL, &pk, &a, &m_idx );
    if( FD_UNLIKELY( a==UINT_MAX ) ) return 0;
    fd_accdb_found_t f2; found_fill( accdb, a, m_idx, &f2 );
    if( FD_UNLIKELY( !f2.lamports || f2.data_len<sz ) ) return 0;
    (void)tmp_owner; (void)tmp_buf; (void)lam; (void)dlen; (void)exec;
    found = &f2;
    /* Fall through to db peek path with f2._acc */
    fd_accdb_accmeta_t * m2 = &accdb->acc_pool[ found->_acc ];
    uchar is2[ 32UL ];
    for(;;) {
      ulong d = FD_VOLATILE_CONST( m2->data );
      FD_COMPILER_MFENCE();
      if( FD_LIKELY( FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) ) ) {
        fd_accdb_cache_line_t const * l = line_at( accdb, FD_ACCDB_DATA_CIDX( d ) );
        if( FD_LIKELY( fd_accdb_line_read_unheld( l, &m2->data, d, is2, NULL, 0UL ) ) ) {
          if( FD_LIKELY( memcmp( is2, owner, 32UL ) ) ) return 0;
          if( FD_LIKELY( fd_accdb_line_read_unheld( l, &m2->data, d, is2, out, sz ) ) ) return 1;
        }
      } else {
        uint L = line_alloc( accdb, fd_accdb_cache_class( found->data_len ) );
        if( FD_LIKELY( FD_ATOMIC_CAS( &m2->data, d, FD_ACCDB_DATA( L, FD_ACCDB_DATA_ES( d ) | FD_ACCDB_SIZE_CACHE_VALID_BIT ) )==d ) ) {
          accdb->metrics->peeked_cold++;
          cold_load( accdb, found->_acc, L );
        } else line_free( accdb, L );
      }
      FD_SPIN_PAUSE();
    }
  }

  fd_accdb_accmeta_t * m      = &accdb->acc_pool[ found->_acc ];
  uchar                is[ 32UL ];
  int                  waited = 0;
  for(;;) {
    ulong d = FD_VOLATILE_CONST( m->data );
    FD_COMPILER_MFENCE();  /* the word before the line, and before the offset */
    if( FD_LIKELY( FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) ) ) {
      fd_accdb_cache_line_t const * l = line_at( accdb, FD_ACCDB_DATA_CIDX( d ) );
      if( FD_LIKELY( fd_accdb_line_read_unheld( l, &m->data, d, is, NULL, 0UL ) ) ) {
        if( FD_LIKELY( memcmp( is, owner, 32UL ) ) ) return 0;
        if( FD_LIKELY( fd_accdb_line_read_unheld( l, &m->data, d, is, out, sz ) ) ) return 1;  /* the same version, so the same owner */
      }
      if( FD_VOLATILE_CONST( l->state )==FD_ACCDB_LINE_OWNED && !waited ) { accdb->metrics->accounts_waited++; waited = 1; }
    } else {
      /* Not in the cache: load it as an acquire would, for the acquire
         that follows, so that the file is read once.  The line is not
         reserved, as in a commit, but we hold nothing that anyone could
         wait for, so one frees up. */
      uint L = line_alloc( accdb, fd_accdb_cache_class( found->data_len ) );
      fd_racesan_hook( "accdb_peek:pre_publish" );
      if( FD_LIKELY( FD_ATOMIC_CAS( &m->data, d, FD_ACCDB_DATA( L, FD_ACCDB_DATA_ES( d ) | FD_ACCDB_SIZE_CACHE_VALID_BIT ) )==d ) ) {
        accdb->metrics->peeked_cold++;
        cold_load( accdb, found->_acc, L );
      } else {
        line_free( accdb, L );  /* someone else loads it */
      }
      continue;
    }
    fd_racesan_hook( "accdb_peek:retry" );
    FD_SPIN_PAUSE();
  }
}

int
fd_accdb_find_programdata( fd_accdb_t *       accdb,
                           fd_accdb_fork_id_t fork_id,
                           fd_accdb_fork_id_t parent_id,
                           uchar const *      pubkey,
                           fd_accdb_found_t * out_parent,
                           int *              out_pd_write,
                           ulong *            out_data_len,
                           ulong *            out_lamports ) {
  FD_TEST( accdb->find_open );

  /* If not written in this block, both forks see WaveState's record. */
  if( FD_LIKELY( accdb->ws_open && accdb->ws_cur.fork==fork_id.val ) ) {
    if( accdb->ws_open==1 ) {
      if( FD_LIKELY( ws_found( accdb, pubkey, FD_WAVESTATE_REC_NULL, out_parent ) && fd_wavestate_rec( accdb->ws, out_parent->_rec )->step!=accdb->ws_cur.step ) ) {
        *out_pd_write = 0;
        return 0;
      }
    } else if( accdb->ws_open==2 ) {
      if( FD_LIKELY( ws_found_parent( accdb, pubkey, FD_WAVESTATE_REC_NULL, out_parent ) ) ) {
        *out_pd_write = 0;
        return 0;
      }
    }
  }
  ws_settle_key( accdb, fork_id, pubkey );
  lookup_begin( accdb );

  uint root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();  /* the root before the chain */
  fd_accdb_fork_t const * fork    = &accdb->fork_pool[ fork_id.val   ];
  fd_accdb_fork_t const * parent  = &accdb->fork_pool[ parent_id.val ];
  uint                    map_idx = (uint)( fd_hash32( pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL) );

  /* A chain has the newest version first: this fork's own, if there is
     one, comes before the one that the parent sees. */
  uint own = UINT_MAX;
  uint a   = FD_VOLATILE_CONST( accdb->acc_map[ map_idx ] );
  while( a!=UINT_MAX ) {
    fd_accdb_accmeta_t const * m = &accdb->acc_pool[ a ];
    uint next = FD_VOLATILE_CONST( m->map.next );
    fd_racesan_hook( "accdb_find_pd:post_next" );
    if( FD_LIKELY( !memcmp( pubkey, m->key.pubkey, 32UL ) ) ) {
      if( FD_UNLIKELY( m->key.generation==fork->shmem->generation ) ) own = a;
      if( FD_LIKELY( version_visible( m, parent, parent_id, root_generation ) ) ) break;
    }
    if( FD_UNLIKELY( fd_accdb_acc_unlinked( m ) ) ) {
      a = FD_VOLATILE_CONST( accdb->acc_map[ map_idx ] );
      continue;
    }
    a = next;
  }
  found_fill( accdb, a, map_idx, out_parent );

  *out_pd_write = 0;
  if( FD_LIKELY( own==UINT_MAX ) ) return 0;
  fd_accdb_accmeta_t const * m  = &accdb->acc_pool[ own ];
  uint                       es = FD_VOLATILE_CONST( m->executable_size );
  *out_pd_write = !!FD_ACCDB_SIZE_PD_WRITE( es );
  *out_data_len = FD_ACCDB_SIZE_DATA( es );
  *out_lamports = FD_VOLATILE_CONST( m->lamports );
  return 1;
}

static void
acquire_inner( fd_accdb_t *             accdb,
               fd_accdb_fork_id_t       fork_id,
               ulong                    pubkeys_cnt,
               uchar const * const *    pubkeys,
               int const *              want_writable,
               fd_accdb_found_t const * found,
               int                      lazy,
               ulong                    accs_cnt,
               fd_acc_t *               out_accs,
               fd_acc_t *               out_execs ) {
  accdb->metrics->acquire_calls++;

  // PHASE 0.
  //   Resolve accounts from WaveState (both active cur.fork and
  //   parent-fork untouched records).  Parent-fork WaveState lines are
  //   hazard-held with one batched FD_HW_MFENCE() and version recheck.

  uint         rec     [ ACQUIRE_MAX ];
  ulong        rec_ver [ ACQUIRE_MAX ];
  uint         hz_slot [ ACQUIRE_MAX ]; /* fixed across all hold/verify rounds */
  int          writable[ ACQUIRE_MAX ];  /* only for accounts falling back to db */
  ulong        stage_cnt = 0UL;
  ulong        db_cnt    = 0UL;
  int          mode      = ( found && accdb->ws_open ) ? ( accdb->ws_cur.fork==fork_id.val ? 1 : 2 ) : ws_enter( accdb, fork_id );
  int          look      = !found;
  uint         acc     [ ACQUIRE_MAX ];
  uint         map_idx [ ACQUIRE_MAX ];
  uint         known   [ ACQUIRE_MAX ];
  uint *       hz        = accdb->shmem->cache_hazard[ accdb->join_idx ].cidx;
  ulong        hz_cnt    = accdb->hazard_cnt;

  for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
    fd_accdb_found_t f[1];
    if( found ) {
      rec    [ i ] = found[ i ]._rec;
      rec_ver[ i ] = found[ i ]._rec_ver;
      acc    [ i ] = found[ i ]._acc;
      map_idx[ i ] = found[ i ]._map_idx;
      known  [ i ] = 0U;
    } else {
      int hit = mode==1 ? ws_found( accdb, pubkeys[ i ], FD_WAVESTATE_REC_NULL, f ) :
                mode==2 ? ws_found_parent( accdb, pubkeys[ i ], FD_WAVESTATE_REC_NULL, f ) : 0;
      rec    [ i ] = hit ? f->_rec     : FD_WAVESTATE_REC_NULL;
      rec_ver[ i ] = hit ? f->_rec_ver : 0UL;
      acc    [ i ] = UINT_MAX;
      map_idx[ i ] = UINT_MAX;
      known  [ i ] = hit ? 0U : FD_WAVESTATE_REC_NULL;
    }
    if( mode==2 ) hz_slot[ i ] = UINT_MAX;
    writable[ i ] = want_writable[ i ];
    if( FD_LIKELY( rec[ i ]!=FD_WAVESTATE_REC_NULL ) ) {
      fd_wavestate_rec_t const * r = fd_wavestate_rec( accdb->ws, rec[ i ] );
      if( FD_UNLIKELY( writable[ i ] && ( !accdb->ws_stage || stage_cnt>=FD_WAVESTATE_STAGE_CNT || r->data_len>=FD_WAVESTATE_STORE_MAX ) ) ) {
        rec  [ i ] = FD_WAVESTATE_REC_NULL;
        known[ i ] = FD_WAVESTATE_REC_NULL;
        look       = 1;
      } else {
        if( mode==2 ) {
          fd_acc_t * out = i<accs_cnt ? &out_accs[ i ] : &out_execs[ i-accs_cnt ];
          ws_out_version( r, out );
          uint ln = out->_cidx;
          if( ln!=FD_WAVESTATE_REC_NOLINE ) {
            FD_TEST( hz_cnt<FD_ACCDB_HAZARD_MAX );
            hz_slot[ i ] = (uint)hz_cnt;
            hz[ hz_cnt++ ] = ln;
          }
        }
        stage_cnt    += (ulong)!!writable[ i ];
        writable[ i ] = 0;
      }
    }
    db_cnt += (ulong)( rec[ i ]==FD_WAVESTATE_REC_NULL );
  }

  /* Parent-fork WaveState records: publish hazard entries, fence once,
     and re-verify rec->ver so concurrent cur.fork writes cannot unpin
     and evict a line under us.  Any record that moved falls back to db.
     One without data has no line to hold, but what was copied from it
     has to be of one version too. */
  if( FD_UNLIKELY( mode==2 ) ) {
    FD_COMPILER_MFENCE();
    if( FD_LIKELY( hz_cnt>accdb->hazard_cnt ) ) {
      accdb->hazard_cnt = hz_cnt;
      FD_VOLATILE( accdb->shmem->cache_hazard[ accdb->join_idx ].cnt ) = accdb->hazard_cnt;
      FD_HW_MFENCE();
    }
    int cur_same = fd_wavestate_cur( accdb->ws ).u==accdb->ws_cur.u;
    for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
      if( rec[ i ]==FD_WAVESTATE_REC_NULL ) continue;
      fd_wavestate_rec_t const * r = fd_wavestate_rec( accdb->ws, rec[ i ] );
      if( FD_UNLIKELY( !cur_same || FD_VOLATILE_CONST( r->ver )!=rec_ver[ i ] ) ) {
        /* Reuse this slot for the fallback, starting without a hold. */
        if( hz_slot[ i ]!=UINT_MAX ) FD_VOLATILE( hz[ hz_slot[ i ] ] ) = FD_ACCDB_ACC_CIDX_INVAL;
        rec     [ i ] = FD_WAVESTATE_REC_NULL;
        known   [ i ] = FD_WAVESTATE_REC_NULL;
        writable[ i ] = want_writable[ i ];
        look          = 1;
        db_cnt++;
      }
    }
  }

  // PHASE 1.
  //   Find each remaining account's visible version, unless already found.

  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  fd_accdb_resident_t resident[ FD_ACCDB_MAX_ACQUIRE_CNT ]; /* only writers, never programdata */
  if( FD_LIKELY( !db_cnt ) ) goto out;

  if( look ) index_find_some( accdb, fork_id, pubkeys_cnt, pubkeys, known, acc, map_idx );
#if FD_TMPL_USE_HANDHOLDING
  for( ulong i=0UL; i<pubkeys_cnt; i++ ) if( acc[ i ]!=UINT_MAX ) FD_TEST( !memcmp( pubkeys[ i ], accdb->acc_pool[ acc[ i ] ].key.pubkey, 32UL ) );
#endif

  // PHASE 2.
  //   Reserve a line per found account and a staging line per writer,
  //   all at once: whoever waited for a second reservation while holding
  //   a first could wait for another that does the same.

  /* Only found database versions need new hazards.  WaveState hits
     already have their pins and any necessary parent-fork holds. */
  uint  todo[ ACQUIRE_MAX ];
  ulong todo_cnt = 0UL;
  ulong need[ FD_ACCDB_CACHE_CLASS_CNT ] = {0};
  for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
    if( rec[ i ]!=FD_WAVESTATE_REC_NULL ) continue;
    /* A read-only tombstone is not found (it is never loaded) */
    if( FD_UNLIKELY( acc[ i ]!=UINT_MAX && !writable[ i ] && !accdb->acc_pool[ acc[ i ] ].lamports ) ) acc[ i ] = UINT_MAX;
    ulong cls = 0UL;
    if( FD_LIKELY( acc[ i ]!=UINT_MAX ) ) {
      cls = fd_accdb_cache_class( FD_ACCDB_SIZE_DATA( accdb->acc_pool[ acc[ i ] ].executable_size ) );
      need[ cls ]++;
      if( mode!=2 || hz_slot[ i ]==UINT_MAX ) hz_slot[ i ] = (uint)hz_cnt++;
      todo[ todo_cnt++ ] = (uint)i;
    }
    if( FD_LIKELY( writable[ i ] ) ) {
      accdb->metrics->writable_accounts_acquired_per_class[ cls ]++;
      need[ FD_ACCDB_CACHE_CLASS_CNT-1UL ]++;
    } else accdb->metrics->accounts_acquired_per_class[ cls ]++;
  }
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) need[ c ] = fd_ulong_if( res_tracked( accdb, c ), need[ c ], 0UL );

  /* Take it all, stealing idle credits and retrying on failure */
  for(;;) {
    ulong failed = ULONG_MAX;
    for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
      if( FD_UNLIKELY( need[ c ] && !res_take( accdb, c, need[ c ] ) ) ) { failed = c; break; }
    }
    if( FD_LIKELY( failed==ULONG_MAX ) ) break;
    accdb->metrics->acquire_failed++;
    for( ulong c=0UL; c<failed; c++ ) res_give( accdb, c, need[ c ] );
    res_steal( accdb, failed );
    fd_racesan_hook( "accdb_acquire:reservation_retry" );
    FD_SPIN_PAUSE();
  }
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) accdb->res_held[ c ] = need[ c ];

  // PHASE 3.
  //   Writers take a staging line.  This may evict, so do it before
  //   holding anything.

  accdb_sync_reset( accdb );
  /* Resident lines first, before line_alloc hands them to another account */
  for( ulong i=0UL; i<accs_cnt; i++ ) {
    if( !writable[ i ] ) continue;
    ulong len = acc[ i ]==UINT_MAX ? 0UL : FD_ACCDB_SIZE_DATA( accdb->acc_pool[ acc[ i ] ].executable_size );
    resident_take( accdb, acc[ i ], len, &resident[ i ] );
  }
  for( ulong i=0UL; i<accs_cnt; i++ ) {
    if( FD_UNLIKELY( writable[ i ] && resident[ i ].staging==FD_ACCDB_ACC_CIDX_INVAL ) )
      resident[ i ].staging = line_alloc( accdb, FD_ACCDB_CACHE_CLASS_CNT-1UL );
  }

  // PHASE 4.
  //   Hold a line per found database account in rounds:
  //   point each entry at the account's line, fence once, then verify.
  //   Unbound accounts are bound to a line of ours for a cold load.

  /* Append empty entries without disturbing any holds already published. */
  if( hz_cnt>accdb->hazard_cnt ) {
    FD_TEST( hz_cnt<=FD_ACCDB_HAZARD_MAX );
    for( ulong h=accdb->hazard_cnt; h<hz_cnt; h++ ) hz[ h ] = FD_ACCDB_ACC_CIDX_INVAL;
    accdb->hazard_cnt = hz_cnt;
    FD_COMPILER_MFENCE();  /* the empty entries before cnt */
    FD_VOLATILE( accdb->shmem->cache_hazard[ accdb->join_idx ].cnt ) = hz_cnt;
  }

  /* Resolve entries until every found account is held */
  uint  cold[ ACQUIRE_MAX ];
  ulong cold_cnt = 0UL;
  while( todo_cnt ) {
    ulong left = 0UL;
    for( ulong t=0UL; t<todo_cnt; t++ ) {
      ulong                i = todo[ t ];
      fd_accdb_accmeta_t * m = &accdb->acc_pool[ acc[ i ] ];
      uint                 h = hz[ hz_slot[ i ] ];
      if( h!=FD_ACCDB_ACC_CIDX_INVAL ) {
        /* Wait out an evictor: it ends the line SHARED or unbound */
        fd_accdb_cache_line_t * l = line_at( accdb, h );
        SPIN_UNTIL( FD_VOLATILE_CONST( l->state )!=FD_ACCDB_LINE_EVICTING, "accdb_acquire:claim_wait" );
        FD_COMPILER_MFENCE();  /* the state before the word */
      }
      ulong                d = FD_VOLATILE_CONST( m->data );
      uint                 es = FD_ACCDB_DATA_ES( d );
      fd_racesan_hook( "accdb_acquire:pre_hold" );

      /* Bound: held if our fenced entry names its line, else retry */
      if( FD_ACCDB_SIZE_CACHE_VALID( es ) ) {
        if( h==FD_ACCDB_DATA_CIDX( d ) ) {   /* held: last round's entry, and the fence since */
          fd_accdb_cache_line_t * l = line_at( accdb, h );
          if( FD_UNLIKELY( !FD_VOLATILE_CONST( l->hot ) ) ) FD_VOLATILE( l->hot ) = 1;  /* hint only if clear: hot lines stay read-shared */
          fd_racesan_hook( "accdb_acquire:held" );
          continue;
        }
        FD_VOLATILE( hz[ hz_slot[ i ] ] ) = FD_ACCDB_DATA_CIDX( d ); /* changed: try verify new line after fence */
        __builtin_prefetch( line_at( accdb, FD_ACCDB_DATA_CIDX( d ) ), 0, 3 );
        todo[ left++ ] = (uint)i;
        continue;
      }

      /* Unbound: bind it to a line of ours, or retry if someone beat us */
      FD_VOLATILE( hz[ hz_slot[ i ] ] ) = FD_ACCDB_ACC_CIDX_INVAL;  /* no stale hold while we allocate */
      uint L = line_alloc( accdb, fd_accdb_cache_class( FD_ACCDB_SIZE_DATA( es ) ) );
      fd_racesan_hook( "accdb_acquire:pre_publish" );
      if( FD_LIKELY( FD_ATOMIC_CAS( &m->data, d, FD_ACCDB_DATA( L, es | FD_ACCDB_SIZE_CACHE_VALID_BIT ) )==d ) ) {
        hz[ hz_slot[ i ] ] = L;   /* OWNED until phase 5 publishes it: no claim can see it */
        cold[ cold_cnt++ ] = (uint)i;
        continue;
      }
      fd_racesan_hook( "accdb_acquire:lost_publish" );
      line_free( accdb, L );
      todo[ left++ ] = (uint)i;
    }
    todo_cnt = left;
    if( todo_cnt ) FD_HW_MFENCE();  /* StoreLoad: this round's entries before the checks (evictors' Dekker) */
  }

  // PHASE 5.
  //   Read cold accounts from disk.  When a transaction misses on
  //   multiple cold accounts, issue POSIX_FADV_WILLNEED across the
  //   whole batch first so the NVMe queues all reads in parallel.

  if( FD_UNLIKELY( cold_cnt>1UL ) ) {
    for( ulong k=0UL; k<cold_cnt; k++ ) {
      fd_accdb_accmeta_t const * m = &accdb->acc_pool[ acc[ cold[ k ] ] ];
      if( FD_LIKELY( m->lamports ) ) {
        ulong off = fd_accdb_acc_offset( m );
        ulong n   = FD_ACCDB_SIZE_DATA( m->executable_size );
        if( FD_LIKELY( FD_ACCDB_OFF_CLEAN( off ) ) ) {
          fadvise_willneed( accdb, off+offsetof( fd_accdb_disk_meta_t, owner ), 32UL+n );
        }
      }
    }
  }
  for( ulong k=0UL; k<cold_cnt; k++ ) {
    uint i = cold[ k ];
    cold_load( accdb, acc[ i ], hz[ hz_slot[ i ] ] );
  }

  // PHASE 6.
  //   Fill the outputs from each held line, or WaveState record.

out:
  stage_cnt = 0UL;
  for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
    /* Private fields */
    fd_acc_t * out = i<accs_cnt ? &out_accs[ i ] : &out_execs[ i-accs_cnt ];
    if( FD_LIKELY( rec[ i ]!=FD_WAVESTATE_REC_NULL ) ) {
      int w = want_writable[ i ];
      ws_out( accdb, out, fork_id, pubkeys[ i ], rec[ i ], w, lazy, w ? accdb->ws_stage + stage_cnt*FD_WAVESTATE_STAGE_STRIDE : NULL );
      stage_cnt += (ulong)!!w;
      continue;
    }
    out->_rec = FD_WAVESTATE_REC_NULL;
    fd_racesan_hook( "accdb_acquire:pre_out" );
    fd_memcpy( out->pubkey, pubkeys[ i ], 32UL );
    out->commit    = 0;
    out->same      = 0;
    out->pd_write  = 0;
    out->_lazy     = FD_ACCDB_LAZY_NONE;
    out->_dirty_shift = 0U;
    out->_writable = writable[ i ];
    out->_acc      = acc[ i ];
    out->_cidx     = FD_ACCDB_ACC_CIDX_INVAL;
    out->_staging  = writable[ i ] ? resident[ i ].staging : FD_ACCDB_ACC_CIDX_INVAL;
    out->_overwrite = 0;
    if( FD_UNLIKELY( writable[ i ] ) ) {
      out->_fork_id     = fork_id.val;
      out->_generation  = fork->shmem->generation;
      out->_acc_map_idx = map_idx[ i ];
    }

    /* Not found: empty */
    if( FD_UNLIKELY( acc[ i ]==UINT_MAX ) ) {
      out->data       = writable[ i ] ? (uchar *)( line_at( accdb, resident[ i ].staging )+1UL ) : NULL;
      out->data_len   = 0UL;
      out->lamports   = 0UL;
      out->executable = 0;
      memset( out->owner, 0, 32UL );
      out->prior_lamports   = 0UL;
      out->prior_data_len   = 0UL;
      out->prior_executable = 0;
      memset( out->prior_owner, 0, 32UL );
      out->prior_data = NULL;
      continue;
    }

    /* Wait for another join's cold load of our line */
    fd_accdb_accmeta_t const * m = &accdb->acc_pool[ acc[ i ] ];
    uint                       c = hz[ hz_slot[ i ] ];
    fd_accdb_cache_line_t *    l = line_at( accdb, c );
    if( FD_UNLIKELY( FD_VOLATILE_CONST( l->state )==FD_ACCDB_LINE_OWNED ) ) {
      accdb->metrics->accounts_waited++;
      SPIN_UNTIL( FD_VOLATILE_CONST( l->state )!=FD_ACCDB_LINE_OWNED, "accdb_acquire:load_wait" );
    }
    FD_COMPILER_MFENCE();  /* the state before the bytes */
#if FD_TMPL_USE_HANDHOLDING
    FD_TEST( l->acc_idx==acc[ i ] );
    FD_TEST( FD_ACCDB_ACC_CIDX_CLASS( c )==fd_accdb_cache_class( FD_ACCDB_SIZE_DATA( m->executable_size ) ) );
#endif

    /* Account fields.  Tombstone reset: agave's account loader returns
       AccountSharedData::default() (System owner, empty data, exec=0)
       for any account with lamports==0.
       https://github.com/anza-xyz/agave/blob/v2.3.1/svm/src/account_loader.rs#L199-L228 */
    uint es        = m->executable_size;
    int  tombstone = !m->lamports;
    out->_cidx      = c;
    out->_overwrite = writable[ i ] && fork->shmem->generation==m->key.generation;
    out->lamports   = m->lamports;
    out->data_len   = tombstone ? 0UL : FD_ACCDB_SIZE_DATA( es );
    out->executable = tombstone ? 0   : FD_ACCDB_SIZE_EXEC( es );
    if( FD_UNLIKELY( tombstone ) ) memset   ( out->owner, 0,        32UL );
    else                           fd_memcpy( out->owner, l->owner, 32UL );
    fd_memcpy( out->prior_owner, out->owner, 32UL );
    out->prior_lamports   = out->lamports;
    out->prior_data_len   = out->data_len;
    out->prior_executable = out->executable;
    out->prior_data       = (uchar *)( l+1UL );
    FD_TEST( out->data_len<=(10UL<<20) );

    /* Data: readers use the line, writers a copy in their staging line,
       which may have it already, or is filled on the first write */
    if( FD_LIKELY( !writable[ i ] ) ) {
      out->data = (uchar *)( l+1UL );
    } else {
      fd_accdb_resident_t const * r = &resident[ i ];
      out->data = (uchar *)( line_at( accdb, resident[ i ].staging )+1UL );
      if( FD_UNLIKELY( r->cidx==c && r->line_seq==FD_VOLATILE_CONST( l->seq ) && r->data_len==out->data_len ) ) {
        accdb->metrics->bytes_resident += out->data_len;
        if( r->shift ) for( ulong w=0UL; w<4UL; w++ ) for( ulong b=r->dirty[ w ]; b; b&=b-1UL ) {
          /* bring the older version up to date */
          ulong lo = ( 64UL*w+(ulong)fd_ulong_find_lsb( b ) )<<r->shift;
          ulong sz = fd_ulong_min( 1UL<<r->shift, out->data_len-lo );
          fd_memcpy( out->data+lo, (uchar const *)( l+1UL )+lo, sz );
          accdb->metrics->bytes_copied   += sz;
          accdb->metrics->bytes_resident -= sz;
        }
#if TRACK_CHECK
        FD_TEST( !memcmp( out->data, l+1UL, out->data_len ) );
#endif
      } else if( lazy && out->data_len>=LAZY_SZ_MIN ) {
        out->_own  = out->data;
        out->_lazy = FD_ACCDB_LAZY_UNOWN;
        out->data  = out->prior_data;
      } else if( FD_LIKELY( out->data_len ) ) {
        fd_memcpy( out->data, l+1UL, out->data_len );
        accdb->metrics->bytes_copied += out->data_len;
      }
      if( FD_UNLIKELY( lazy && out->data_len>=TRACK_SZ_MIN ) ) {
        uint shift = TRACK_SHIFT_MIN;
        while( ( out->data_len-1UL )>>shift>=256UL ) shift++;
        out->_dirty_shift = shift;
        memset( out->_dirty, 0, sizeof(out->_dirty) );
      }
    }
  }

  if( FD_UNLIKELY( accdb->lookup_open ) ) lookup_end( accdb );
  accdb->find_open = 0;
  /* Of the parent fork everything is copied by now, and its lines are in
     the hazard list.  fd_wavestate_follow need not wait for the run. */
  if( FD_UNLIKELY( accdb->ws_open==2 ) ) ws_exit( accdb );
}

void
fd_accdb_acquire( fd_accdb_t *          accdb,
                  fd_accdb_fork_id_t    fork_id,
                  ulong                 pubkeys_cnt,
                  uchar const * const * pubkeys,
                  int *                 writable,
                  fd_acc_t *            out_accs ) {
  FD_TEST( accdb->acquire_state==FD_ACCDB_ACQUIRE_STATE_IDLE && !accdb->lookup_open && !accdb->find_open );
  FD_TEST( pubkeys_cnt<=FD_ACCDB_MAX_TX_ACCOUNT_LOCKS );
  accdb->acquire_state = FD_ACCDB_ACQUIRE_STATE_OPEN;
  acquire_inner( accdb, fork_id, pubkeys_cnt, pubkeys, writable, NULL, 0, pubkeys_cnt, out_accs, NULL );
}

/* Only the active fork can use its records directly.  Check both
   spans before writing any output.  Even a single database row or
   unstaged writer needs the normal reservation and hold protocol. */
static inline int
ws_can_acquire_ab( fd_accdb_t const *       accdb,
                   fd_accdb_fork_id_t       fork_id,
                   ulong                    accs_cnt,
                   int const *              writable,
                   fd_accdb_found_t const * found,
                   ulong                    execs_cnt,
                   fd_accdb_found_t const * exec_found ) {
  if( FD_UNLIKELY( accdb->ws_open!=1 || accdb->ws_cur.fork!=fork_id.val ) ) return 0;
  for( ulong i=0UL; i<execs_cnt; i++ )
    if( FD_UNLIKELY( exec_found[i]._rec==FD_WAVESTATE_REC_NULL ) ) return 0;

  ulong stage_cnt = 0UL;
  for( ulong i=0UL; i<accs_cnt; i++ ) {
    uint r = found[i]._rec;
    if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL ) ) return 0;
    if( writable[i] ) {
      if( FD_UNLIKELY( !accdb->ws_stage || stage_cnt>=FD_WAVESTATE_STAGE_CNT ||
                       fd_wavestate_rec( accdb->ws, r )->data_len>=FD_WAVESTATE_STORE_MAX ) ) return 0;
      stage_cnt++;
    }
  }
  return 1;
}

void
fd_accdb_acquire_ab( fd_accdb_t *             accdb,
                     fd_accdb_fork_id_t       fork_id,
                     ulong                    accs_cnt,
                     uchar const * const *    pubkeys,
                     int const *              writable,
                     fd_accdb_found_t const * found,
                     fd_acc_t *               out_accs,
                     ulong                    execs_cnt,
                     uchar const * const *    exec_pubkeys,
                     fd_accdb_found_t const * exec_found,
                     fd_acc_t *               out_execs ) {
  FD_TEST( accdb->acquire_state==FD_ACCDB_ACQUIRE_STATE_IDLE && accdb->find_open );
  ulong max = accdb->shmem->bundle_enabled ? FD_ACCDB_MAX_ACQUIRE_CNT : FD_ACCDB_MAX_TX_ACCOUNT_LOCKS;
  FD_TEST( accs_cnt<=max && execs_cnt<=max );
  accdb->acquire_state = FD_ACCDB_ACQUIRE_STATE_OPEN;

  if( FD_LIKELY( ws_can_acquire_ab( accdb, fork_id, accs_cnt, writable, found, execs_cnt, exec_found ) ) ) {
    accdb->metrics->acquire_calls++;
    ulong stage_cnt = 0UL;
    for( ulong i=0UL; i<accs_cnt; i++ ) {
      int w = writable[i];
      uchar * stage = w ? accdb->ws_stage + stage_cnt*FD_WAVESTATE_STAGE_STRIDE : NULL;
      ws_out( accdb, out_accs+i, fork_id, pubkeys[i], found[i]._rec, w, 1, stage );
      stage_cnt += (ulong)!!w;
    }
    for( ulong i=0UL; i<execs_cnt; i++ )
      ws_out( accdb, out_execs+i, fork_id, exec_pubkeys[i], exec_found[i]._rec, 0, 1, NULL );

    /* A row found in the index can have been left out of the acquire.
       Retire its lookup but keep the active WaveState bracket and any
       pre-existing hazards until release, just as acquire_inner does. */
    if( FD_UNLIKELY( accdb->lookup_open ) ) lookup_end( accdb );
    accdb->find_open = 0;
    return;
  }

  uchar const *    all_pubkeys [ ACQUIRE_MAX ];
  int              all_writable[ ACQUIRE_MAX ];
  fd_accdb_found_t all_found   [ ACQUIRE_MAX ];
  for( ulong i=0UL; i<accs_cnt; i++ ) {
    all_pubkeys [ i ] = pubkeys [ i ];
    all_writable[ i ] = writable[ i ];
    all_found   [ i ] = found   [ i ];
  }
  for( ulong i=0UL; i<execs_cnt; i++ ) {
    all_pubkeys [ accs_cnt+i ] = exec_pubkeys[ i ];
    all_writable[ accs_cnt+i ] = 0;
    all_found   [ accs_cnt+i ] = exec_found[ i ];
  }
  acquire_inner( accdb, fork_id, accs_cnt+execs_cnt, all_pubkeys, all_writable, all_found, 1, accs_cnt, out_accs, out_execs );
}

/* commit_dst picks a commit's line: a line of class c, retried until
   CLOCK has swept the class twice (one lap spends the hints, the next
   tries every unheld line).  Commits are not reserved, so if every line
   is held it returns INVAL and the commit goes to disk (commit_disk).
   An account is only ever bound to a line of its own class, which is
   what acquire reserves. */

static inline uint
commit_dst( fd_accdb_t * accdb,
            ulong        c,
            uint         staging ) {
  if( c==FD_ACCDB_CACHE_CLASS_CNT-1UL && staging!=FD_ACCDB_ACC_CIDX_INVAL ) return staging;
  uint d = line_alloc_try( accdb, c );
  if( FD_LIKELY( d!=FD_ACCDB_ACC_CIDX_INVAL ) ) return d;

  /* Retry until the shared hand has gone two more laps */
  ulong * hand = &accdb->shmem->clock_hand[ c ].val;
  ulong   end  = FD_VOLATILE_CONST( *hand ) + 2UL*accdb->shmem->cache_class_max[ c ];
  while( (long)( FD_VOLATILE_CONST( *hand )-end )<0L ) {
    fd_racesan_hook( "accdb_commit:dst_retry" );
    FD_SPIN_PAUSE();
    d = line_alloc_try( accdb, c );
    if( FD_LIKELY( d!=FD_ACCDB_ACC_CIDX_INVAL ) ) return d;
  }
  return FD_ACCDB_ACC_CIDX_INVAL;
}

/* commit_disk writes a committed account straight from its staging
   line to a new disk record and returns the record's offset.  For when
   commit_dst finds no line: the account is then published unbound. */

static __attribute__((noinline,cold)) ulong
commit_disk( fd_accdb_t *  accdb,
             uchar const * key,
             uchar const * owner,
             void const *  data,
             ulong         data_len,
             uint          generation ) {
  fd_accdb_disk_meta_t hdr;
  fd_memcpy( hdr.pubkey, key, 32UL );
  hdr.size       = (uint)data_len;
  hdr.generation = generation;
  fd_memcpy( hdr.owner, owner, 32UL );
  struct iovec iov[ 2 ] = {
    { .iov_base = &hdr,         .iov_len = sizeof(fd_accdb_disk_meta_t) },
    { .iov_base = (void *)data, .iov_len = data_len                     },
  };
  ulong sz  = sizeof(fd_accdb_disk_meta_t)+data_len;
  ulong off = allocate_next_write( accdb, sz );
  write_iov( accdb, off, iov, 2UL, sz );
  FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->disk_used_bytes, sz );
  fd_racesan_hook( "accdb_commit:post_disk" );
  return off;
}

FD_TL ulong fd_accdb_own_cnt = 0UL;

void
fd_accdb_acc_own_private( fd_acc_t * acc ) {
  /* All of it, even if data_len was reduced since: a VM may still have
     the longer slice mapped */
  fd_memcpy( acc->_own, acc->data, acc->prior_data_len );
  acc->data  = acc->_own;
  acc->_lazy = FD_ACCDB_LAZY_OWN;
  fd_accdb_own_cnt++;
}

/* dirty_copy copies the chunks that may differ between the data and the
   prior data of a from src to dst.  One of these is the staging line of
   a, the other the line held for it, and after this they are equal. */

static void
dirty_copy( fd_accdb_t *     accdb,
            fd_acc_t const * a,
            uchar *          dst,
            uchar const *    src ) {
  for( ulong lo, hi=0UL; fd_accdb_acc_dirty_next( a, &lo, &hi ); ) {
    fd_memcpy( dst+lo, src+lo, hi-lo );
    accdb->metrics->bytes_copied += hi-lo;
  }
#if TRACK_CHECK
  if( FD_UNLIKELY( memcmp( dst, src, a->prior_data_len ) ) ) {
    ulong i = 0UL; while( dst[ i ]==src[ i ] ) i++;
    FD_BASE58_ENCODE_32_BYTES( a->pubkey, key );
    FD_LOG_CRIT(( "account %s: byte %lu of %lu was written without a mark", key, i, a->prior_data_len ));
  }
#endif
}

/* Names.  A name is the accmeta index of a version, whether it is of the
   fork that looks (own), and the number of commits that rewrote it in
   place.  On a fork that stays live, equal names mean equal contents:

     - An accmeta that the fork sees changes only by an in-place commit
       of its own fork.
     - It is not freed as long as the fork sees it, but for one case.  A
       version is unlinked when a newer one of an ancestor (or the fork)
       is rooted, which the fork then saw all the time, or when its fork
       is purged, or when it is a tombstone and is rooted itself.  After
       the last, the fork finds nothing, and may then get the same
       accmeta for a version of its own of the same account.  That is why
       own is in the name.  A version of its own is not freed before the
       fork is rooted or purged, so this happens at most once.
     - An account that is not in the index has a name that no version
       has.
     - An in-place commit marks the offset UPDATING, counts itself, then
       changes the version, then ends UPDATING.  So a reader that loads
       the count, finds the offset not UPDATING, copies, and finds the
       count the same has copied the contents that go with it: if any
       byte came from a commit, that commit had counted itself before the
       second load, so before the first, and so had ended before the
       offset was loaded.  (A commit straight to disk ends UPDATING before
       the data word changes, and therefore counts itself again after.)
     - Counters are never set back, and 2^31 commits do not happen while
       somebody holds a name.

   In which line a version is cached, and whether, plays no part.  Nor
   does it whether WaveState has a record of it (ws_name_of).

   Each accmeta slot has its own 1:1 overwrite counter so concurrent
   in-place commits on unrelated accounts never collide regardless of
   pool size.  A version of an older fork is never rewritten and is
   named without a counter; a zero-lamport tombstone of an older fork
   has FD_ACCDB_NAME_NONE so background unlinking after rooting never
   causes a spurious name change. */

#define NAME_OWN (1U<<31)

static inline uint *
overwrites_of( fd_accdb_t * accdb,
               uint         acc_idx ) {
  return &accdb->overwrites[ acc_idx ];
}

static inline ulong
name_of( fd_accdb_t *               accdb,
         fd_accdb_fork_t const *    fork,
         uint                       acc_idx,
         int *                      own ) {
  fd_accdb_accmeta_t const * m = &accdb->acc_pool[ acc_idx ];
  *own = m->key.generation==fork->shmem->generation;
  if( FD_UNLIKELY( !*own && !FD_VOLATILE_CONST( m->lamports ) ) ) return FD_ACCDB_NAME_NONE;
  return ( (ulong)acc_idx<<32 ) | (ulong)( *own ? FD_VOLATILE_CONST( *overwrites_of( accdb, acc_idx ) ) | NAME_OWN : 0U );
}

/* ws_name_of names version ver of record r, of which lamports and own
   (the record's step is the block's) were read with it.  Only versions
   that the active fork committed have a name of WaveState's.  Any other
   has the one that fd_accdb_names finds in the index: a fill, a sweep or
   another era changes nothing about the account, so nothing about its
   name.  An own version stays in its record until the block ends
   (ws_sweep), and an older one has the same name in every block. */

static inline ulong
ws_name_of( fd_wavestate_t * ws,
            uint             r,
            ulong            ver,
            ulong            lamports,
            int              own ) {
  if( FD_UNLIKELY( !own && !lamports ) ) return FD_ACCDB_NAME_NONE;
  fd_wavestate_origin_t const * o   = fd_wavestate_origin( ws, r );
  uint                          cnt = FD_VOLATILE_CONST( o->own_cnt );
  if( FD_LIKELY( own && !cnt ) ) return fd_wavestate_name_of( r, ver );
  return ( (ulong)FD_VOLATILE_CONST( o->acc )<<32 ) | (ulong)( own ? cnt : 0U );
}

/* ws_unlocked returns 1 once rec is not locked, or 0 if it is and has
   nothing for era cur.era yet: then somebody fills it, which can take a
   read of the file, and the index has the account.  It may not have what
   a record of this era has, so such a record is waited for.  Its lock is
   held for a commit, a flush or a stamp. */

static inline int
ws_unlocked( fd_wavestate_rec_t const * rec,
             fd_wavestate_cur_t         cur ) {
  if( FD_LIKELY( !( FD_VOLATILE_CONST( rec->ver ) & FD_WAVESTATE_VER_LOCK ) ) ) return 1;
  if( FD_LIKELY( FD_VOLATILE_CONST( rec->era )!=cur.era ) ) return 0;
  SPIN_UNTIL( !( FD_VOLATILE_CONST( rec->ver ) & FD_WAVESTATE_VER_LOCK ), "wavestate:name_wait" );
  return 1;
}

/* orphan_note remembers a line that a commit moved its account away
   from, for orphans_free.  Past RECLAIM_MAX, CLOCK finds them. */

static inline void
orphan_note( fd_accdb_t * accdb,
             uint         cidx ) {
  if( FD_UNLIKELY( accdb->orphan_cnt==RECLAIM_MAX && !accdb->hazard_cnt ) ) orphans_free( accdb );
  if( FD_LIKELY( accdb->orphan_cnt<RECLAIM_MAX ) ) accdb->orphan[ accdb->orphan_cnt++ ] = cidx;
}

/* WaveState cache-line pinning, record locking, deferred writeback, and
   block-delta baseline tracking. */

static int
ws_pin_add( fd_accdb_t * accdb,
            uint         cidx ) {
  fd_accdb_cache_line_t * l = line_at( accdb, cidx );
  for(;;) {
    uchar cur = FD_VOLATILE_CONST( l->pin_cnt );
    if( FD_UNLIKELY( cur==255 ) ) return 0;
    if( cur>0 ) {
      if( FD_LIKELY( FD_ATOMIC_CAS( &l->pin_cnt, cur, (uchar)( cur+1 ) )==cur ) ) return 1;
      continue;
    }
    ulong c   = FD_ACCDB_ACC_CIDX_CLASS( cidx );
    ulong max = accdb->ws_pin_max[ c ];
    if( FD_UNLIKELY( !max ) ) return 0;
    if( FD_UNLIKELY( FD_ATOMIC_FETCH_AND_ADD( &accdb->ws->pin[ c ].val, 1UL )>=max ) ) {
      FD_ATOMIC_FETCH_AND_SUB( &accdb->ws->pin[ c ].val, 1UL );
      return 0;
    }
    if( FD_LIKELY( FD_ATOMIC_CAS( &l->pin_cnt, 0, 1 )==0 ) ) {
      if( FD_UNLIKELY( FD_VOLATILE_CONST( l->pin_dead ) ) ) {
        ws_pin_sub( accdb, cidx );
        return 0;
      }
      return 1;
    }
    FD_ATOMIC_FETCH_AND_SUB( &accdb->ws->pin[ c ].val, 1UL );
  }
}

static inline void
ws_pin_sub( fd_accdb_t * accdb,
            uint         cidx ) {
  if( FD_UNLIKELY( cidx==FD_WAVESTATE_REC_NOLINE ) ) return;
  fd_accdb_cache_line_t * l    = line_at( accdb, cidx );
  uchar                   prev = FD_ATOMIC_FETCH_AND_SUB( &l->pin_cnt, 1 );
  FD_TEST( prev>0 );
  if( prev==1 ) {
    /* The locked class decrement is also the StoreLoad fence between
       pin_cnt reaching zero and the pin_dead / acc_idx recheck. */
    FD_ATOMIC_FETCH_AND_SUB( &accdb->ws->pin[ FD_ACCDB_ACC_CIDX_CLASS( cidx ) ].val, 1UL );
    if( FD_UNLIKELY( FD_VOLATILE_CONST( l->pin_dead ) || l->acc_idx==UINT_MAX ) ) {
      orphan_note( accdb, cidx );
    }
  }
}

static inline void
ws_pin_replace( fd_accdb_t *         accdb,
                fd_wavestate_rec_t * rec,
                uint                 new_line ) {
  uint old = rec->line;
  rec->line = new_line;
  if( old!=new_line ) ws_pin_sub( accdb, old );
}

static inline ulong
ws_lock( fd_wavestate_rec_t * rec ) {
  for(;;) {
    ulong v = FD_VOLATILE_CONST( rec->ver );
    if( FD_UNLIKELY( v & FD_WAVESTATE_VER_LOCK ) ) { FD_SPIN_PAUSE(); continue; }
    if( FD_LIKELY( FD_ATOMIC_CAS( &rec->ver, v, v | FD_WAVESTATE_VER_LOCK )==v ) ) {
      return v | FD_WAVESTATE_VER_LOCK;
    }
  }
}

static inline void
ws_unlock( fd_wavestate_rec_t * rec,
           ulong                v ) {
  FD_COMPILER_MFENCE();
  FD_VOLATILE( rec->ver ) = ( v & ~(FD_WAVESTATE_VER_LOCK | FD_WAVESTATE_VER_REDO) ) + FD_WAVESTATE_VER_ONE;
}

static inline void
ws_unlock_keep_ver( fd_wavestate_rec_t * rec,
                    ulong                v ) {
  FD_COMPILER_MFENCE();
  FD_VOLATILE( rec->ver ) = v & ~(FD_WAVESTATE_VER_LOCK | FD_WAVESTATE_VER_REDO);
}

/* ws_dirty_record captures a record's pre-block state into ws->dirty[]
   on its first write in block step cur.step.  Caller holds rec->ver LOCK. */

static void
ws_dirty_record( fd_accdb_t *         accdb,
                 uint                 r,
                 fd_wavestate_rec_t * rec,
                 fd_wavestate_cur_t   cur ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_LIKELY( rec->dirty_step==cur.step ) ) return;
  if( FD_UNLIKELY( rec->era!=cur.era ) ) {
    FD_VOLATILE( ws->dirty_overflow ) = 1U;
    return;
  }
  if( FD_UNLIKELY( FD_VOLATILE_CONST( ws->dirty_overflow ) ) ) return;
  ulong idx = FD_ATOMIC_FETCH_AND_ADD( &ws->dirty_cnt, 1UL );
  if( FD_UNLIKELY( idx>=FD_WAVESTATE_DIRTY_MAX ) ) {
    FD_VOLATILE( ws->dirty_overflow ) = 1U;
    return;
  }
  fd_wavestate_dirty_t * d = &fd_wavestate_dirty( ws )[ idx ];
  d->rec             = r;
  d->base_lamports   = rec->lamports;
  d->base_data_len   = rec->lamports ? rec->data_len : 0U;
  d->base_executable = rec->lamports ? (uchar)!!( rec->flags & FD_WAVESTATE_REC_EXECUTABLE ) : 0;
  d->settled         = 0;
  d->folded          = 0;
  d->fold_cnt        = 0;
  d->seen_ver        = 0U;
  if( rec->lamports ) fd_memcpy( d->base_owner, rec->owner, 32UL );
  else                memset   ( d->base_owner, 0,          32UL );
  if( d->base_data_len && rec->line!=FD_WAVESTATE_REC_NOLINE && ws_pin_add( accdb, rec->line ) ) {
    d->base_line = rec->line;
  } else {
    d->base_line = FD_WAVESTATE_REC_NOLINE;
  }
  fd_wavestate_fine_idx( ws )[ idx ] = FD_WAVESTATE_FINE_NONE;
  rec->dirty_step = cur.step;
  rec->dirty_idx  = (uint)idx;
}

static void
ws_dirty_record_from_acc( fd_accdb_t *         accdb,
                          uint                 r,
                          fd_wavestate_rec_t * rec,
                          fd_wavestate_cur_t   cur,
                          fd_acc_t const *     a ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_LIKELY( rec->dirty_step==cur.step ) ) return;
  if( FD_UNLIKELY( FD_VOLATILE_CONST( ws->dirty_overflow ) ) ) return;
  ulong idx = FD_ATOMIC_FETCH_AND_ADD( &ws->dirty_cnt, 1UL );
  if( FD_UNLIKELY( idx>=FD_WAVESTATE_DIRTY_MAX ) ) {
    FD_VOLATILE( ws->dirty_overflow ) = 1U;
    return;
  }
  fd_wavestate_dirty_t * d = &fd_wavestate_dirty( ws )[ idx ];
  d->rec             = r;
  d->base_lamports   = a->prior_lamports;
  d->base_data_len   = a->prior_lamports ? (uint)a->prior_data_len : 0U;
  d->base_executable = a->prior_lamports ? (uchar)!!a->prior_executable : 0;
  d->settled         = 0;
  d->folded          = 0;
  d->fold_cnt        = 0;
  d->seen_ver        = 0U;
  if( a->prior_lamports ) fd_memcpy( d->base_owner, a->prior_owner, 32UL );
  else                    memset   ( d->base_owner, 0,              32UL );
  if( d->base_data_len && d->base_data_len<=FD_WAVESTATE_STORE_MAX &&
      a->_cidx!=FD_ACCDB_ACC_CIDX_INVAL && ws_pin_add( accdb, a->_cidx ) ) {
    d->base_line = a->_cidx;
  } else {
    d->base_line = FD_WAVESTATE_REC_NOLINE;
  }
  fd_wavestate_fine_idx( ws )[ idx ] = FD_WAVESTATE_FINE_NONE;
  rec->dirty_step = cur.step;
  rec->dirty_idx  = (uint)idx;
}

/* ws_fine_update records/accumulates 256-bit fine dirty chunks and the
   parent fork's (line, seq) version stamp for large (>= TRACK_SZ_MIN)
   accounts committed on cur.step.  Caller holds rec->ver LOCK. */

static inline void
ws_fine_update( fd_accdb_t *     accdb,
                uint             dirty_idx,
                fd_acc_t const * a,
                int              first_write ) {
  fd_wavestate_t * ws    = accdb->ws;
  ushort *         fidxs = fd_wavestate_fine_idx( ws );
  if( first_write ) {
    if( FD_LIKELY( !a->prior_lamports || a->prior_data_len<TRACK_SZ_MIN ) ) return;
    ulong fi = FD_ATOMIC_FETCH_AND_ADD( &ws->fine_cnt, 1UL );
    if( FD_UNLIKELY( fi>=FD_WAVESTATE_FINE_MAX ) ) return;
    fd_wavestate_fine_t * f = &fd_wavestate_fine( ws )[ fi ];
    uint  pre_line = FD_ACCDB_ACC_VERSION_LINE_NULL;
    ulong pre_seq  = 0UL;
    if( FD_LIKELY( !a->_overwrite && fd_accdb_prior_version( accdb, a, &pre_line, &pre_seq ) ) ) {
      f->pre_line = pre_line;
      f->pre_seq  = pre_seq;
    } else {
      f->pre_line = FD_ACCDB_ACC_VERSION_LINE_NULL;
      f->pre_seq  = 0UL;
    }
    /* If the block wrote it before this record saw it, its marks are not
       all that has changed */
    if( FD_LIKELY( a->lamports && a->data_len==a->prior_data_len && !a->_overwrite ) ) {
      if( a->_lazy==FD_ACCDB_LAZY_UNOWN ) {
        uint shift = TRACK_SHIFT_MIN;
        while( ( a->data_len-1UL )>>shift>=256UL ) shift++;
        f->dirty_shift = shift;
        memset( f->dirty, 0, sizeof(f->dirty) );
      } else if( a->_dirty_shift ) {
        f->dirty_shift = a->_dirty_shift;
        fd_memcpy( f->dirty, a->_dirty, sizeof(f->dirty) );
      } else {
        f->dirty_shift = 0U;
      }
    } else {
      f->dirty_shift = 0U;
    }
    fidxs[ dirty_idx ] = (ushort)fi;
    return;
  }
  ushort fi = fidxs[ dirty_idx ];
  if( FD_LIKELY( fi==FD_WAVESTATE_FINE_NONE ) ) return;
  fd_wavestate_fine_t * f = &fd_wavestate_fine( ws )[ fi ];
  if( FD_UNLIKELY( !f->dirty_shift ) ) return;
  if( FD_LIKELY( a->lamports && a->data_len==a->prior_data_len ) ) {
    if( a->_lazy==FD_ACCDB_LAZY_UNOWN ) return;
    if( FD_LIKELY( a->_dirty_shift==f->dirty_shift ) ) {
      for( ulong k=0UL; k<4UL; k++ ) f->dirty[ k ] |= a->_dirty[ k ];
      return;
    }
  }
  f->dirty_shift = 0U;
}

static ulong
ws_dirty_chunks_of( fd_accdb_t *               accdb,
                    fd_acc_t const *           a,
                    fd_wavestate_rec_t const * rec,
                    int                        same_bytes ) {
  if( same_bytes || !a->lamports || !a->data_len || a->data==a->prior_data ) return 0UL;
  if( a->data_len!=a->prior_data_len ) return ~0UL;
  if( a->_dirty_shift ) {
    uint  shift = fd_wavestate_chunk_shift( a->data_len );
    ulong mask  = 0UL;
    for( ulong lo, hi=0UL; fd_accdb_acc_dirty_next( a, &lo, &hi ); ) {
      mask |= fd_wavestate_chunk_range_mask( lo, hi-lo, shift );
    }
    return mask;
  }
  uchar const * prev = NULL;
  if( a->prior_data ) {
    prev = a->prior_data;
  } else if( rec && rec->data_len==a->data_len && rec->line!=FD_WAVESTATE_REC_NOLINE ) {
    prev = (uchar const *)( line_at( accdb, rec->line )+1UL );
  }
  if( FD_UNLIKELY( !prev ) ) return ~0UL;
  return fd_wavestate_diff_chunks( a->data, prev, a->data_len );
}

/* After this many versions a base from which something was written is
   given up for a new one. */
#define WS_BASE_VERSIONS (1024UL)

/* ws_stamp_commit updates the lock-free account base (base_ver /
   base_dirty) and carries any guard stamps of record r over the commit
   of a, which writes the chunks commit_dirty.  Called under rec->ver
   LOCK, before rec takes a's owner, flags and length.  Returns the
   REC_STAMPED | REC_BASE_DIRTY flag bits to store in rec->flags.
   On pure-lamport commits (same_head && !commit_dirty) when neither
   REC_STAMPED nor REC_BASE_DIRTY is set, ws->stamp[r] is not even
   touched (zero extra cache-line reads/writes for fee payers & tips). */

static inline uchar
ws_stamp_commit( fd_wavestate_t *           ws,
                 uint                       r,
                 fd_wavestate_rec_t const * rec,
                 ulong                      v,
                 int                        same_era,
                 fd_acc_t const *           a,
                 ulong                      commit_dirty ) {
  uchar const zero[ 32 ] = {0};
  uchar const * owner      = a->lamports ? a->owner : zero;
  ulong         data_len   = a->lamports ? a->data_len : 0UL;
  int           executable = a->lamports && a->executable;
  uchar const * had_owner  = rec->lamports ? rec->owner : zero;
  ulong         had_len    = rec->lamports ? (ulong)rec->data_len : 0UL;
  int           had_exec   = rec->lamports && !!( rec->flags & FD_WAVESTATE_REC_EXECUTABLE );
  int           same_head  = same_era && ( !!rec->lamports )==( !!a->lamports ) &&
                             had_len==data_len && had_exec==executable && !memcmp( had_owner, owner, 32UL );
  if( FD_LIKELY( same_head && !commit_dirty &&
                 !( rec->flags & ( FD_WAVESTATE_REC_STAMPED | FD_WAVESTATE_REC_BASE_DIRTY ) ) ) ) {
    return 0;
  }
  fd_wavestate_stamp_t * st    = fd_wavestate_stamp( ws, r );
  ulong                  new_v = ( v & ~(FD_WAVESTATE_VER_LOCK | FD_WAVESTATE_VER_REDO) ) + FD_WAVESTATE_VER_ONE;
  uchar                  out_flags = 0;
  if( FD_UNLIKELY( !same_head || !st->base_ver ||
                   ( st->base_dirty && new_v - st->base_ver >= WS_BASE_VERSIONS * FD_WAVESTATE_VER_ONE ) ) ) {
    st->base_ver   = new_v;
    st->base_dirty = 0UL;
  } else {
    ulong bd = st->base_dirty | commit_dirty;
    st->base_dirty = bd;
    if( bd ) out_flags |= FD_WAVESTATE_REC_BASE_DIRTY;
  }
  if( FD_LIKELY( !( rec->flags & FD_WAVESTATE_REC_STAMPED ) ) ) return out_flags;
  if( FD_UNLIKELY( !same_head ) ) return out_flags;
  for( ulong w=0UL; w<FD_WAVESTATE_STAMP_WAYS; w++ ) {
    st->way[ w ].same_ver     = 0U;
    st->way[ w ].dirty_since |= commit_dirty;
  }
  return (uchar)( out_flags | FD_WAVESTATE_REC_STAMPED );
}

/* ws_hold coordinates a direct fd_accdb commit (a->_rec==REC_NULL) with
   WaveState on the active fork.  Interns key if needed and acquires
   rec->ver LOCK (setting VER_REDO if a concurrent fill holds LOCK and
   waiting for it to yield) so every commit on cur.fork is captured in
   ws->dirty[].  Returns 1 if rec is locked, 0 if not on active fork. */

static int
ws_hold( fd_accdb_t *  accdb,
         uint          fork_val,
         uchar const * key,
         uint *        out_rec,
         ulong *       out_ver ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_LIKELY( !ws ) ) return 0;
  if( FD_UNLIKELY( accdb->ws_open!=1 || accdb->ws_cur.fork!=fork_val ) ) return 0;
  uint r = ws_kept( accdb, key, 1 );
  if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL ) ) {
    FD_VOLATILE( ws->dirty_overflow ) = 1U;
    return 0;
  }
  fd_wavestate_rec_t * rec = fd_wavestate_rec( ws, r );
  for(;;) {
    ulong v = FD_VOLATILE_CONST( rec->ver );
    if( FD_UNLIKELY( v & FD_WAVESTATE_VER_LOCK ) ) {
      if( !( v & FD_WAVESTATE_VER_REDO ) ) {
        if( FD_ATOMIC_CAS( &rec->ver, v, v | FD_WAVESTATE_VER_REDO )==v ) accdb->ws_metrics->commit_redo++;
      }
      FD_SPIN_PAUSE();
      continue;
    }
    if( FD_LIKELY( FD_ATOMIC_CAS( &rec->ver, v, v | FD_WAVESTATE_VER_LOCK )==v ) ) {
      *out_rec = r;
      *out_ver = v | FD_WAVESTATE_VER_LOCK;
      return 1;
    }
  }
}

/* Capture the baseline and everything derived from the two payloads
   under the record lock.  The baseline may pin the old line, ruling
   out an in-place overwrite.  Neither payload is needed by ws_commit. */

typedef struct {
  ulong dirty;
  uint  pd;
  uchar kind;
} ws_commit_info_t;

static inline ws_commit_info_t
ws_commit_prepare( fd_accdb_t *     accdb,
                   uint             r,
                   fd_acc_t const * a ) {
  fd_wavestate_t *     ws  = accdb->ws;
  fd_wavestate_rec_t * rec = fd_wavestate_rec( ws, r );
  fd_wavestate_cur_t   cur = accdb->ws_cur;
  /* Settlement consumed the transaction delta.  Footer writers hash
     their own changes in band.  Do not repopulate the list or use
     dirty_idx left over from the settled part of this same step. */
  if( FD_LIKELY( !FD_VOLATILE_CONST( ws->write_through ) ) ) {
    int first_write = ( rec->dirty_step!=cur.step );
    if( FD_LIKELY( rec->era==cur.era ) ) ws_dirty_record( accdb, r, rec, cur );
    else                                 ws_dirty_record_from_acc( accdb, r, rec, cur, a );
    if( FD_LIKELY( rec->dirty_step==cur.step ) ) ws_fine_update( accdb, rec->dirty_idx, a, first_write );
  }

  ws_commit_info_t info;
  info.dirty = ws_dirty_chunks_of( accdb, a, rec, 0 );
  info.kind  = ws_kind( a->lamports, a->owner, a->data, a->data_len );
  info.pd    = info.kind==FD_WAVESTATE_KIND_PROGRAM
             ? fd_wavestate_make( ws, a->data+4UL, accdb->ws_metrics )
             : FD_WAVESTATE_REC_NULL;
  return info;
}

static void
ws_commit( fd_accdb_t *     accdb,
           uint             r,
           ulong            v,
           fd_acc_t const * a,
           uint             acc_idx,   /* the version in fd_accdb */
           uint             line,
           ws_commit_info_t info ) {
  fd_wavestate_t *     ws  = accdb->ws;
  fd_wavestate_rec_t * rec = fd_wavestate_rec( ws, r );
  fd_wavestate_cur_t   cur = accdb->ws_cur;
  int was_dirty = ( rec->era==cur.era ) && !!( rec->flags & FD_WAVESTATE_REC_DIRTY );
  uchar pd_bit  = ( rec->era==cur.era && rec->step==cur.step ? ( rec->flags & FD_WAVESTATE_REC_PD_WRITE ) : 0 )
                | ( a->pd_write ? FD_WAVESTATE_REC_PD_WRITE : 0 );
  int   was_same_step = ( rec->era==cur.era && rec->step==cur.step );
  int   was_unseen    = !was_same_step && a->_overwrite;  /* the block wrote it before, and nobody kept the chunks */
  ulong commit_dirty  = info.dirty;
  uchar stamped = ws_stamp_commit( ws, r, rec, v, rec->era==cur.era, a, commit_dirty );
  rec->lamports = a->lamports;
  rec->data_len = a->lamports ? (uint)a->data_len : 0U;
  if( a->lamports ) fd_memcpy( rec->owner, a->owner, 32UL );
  else              memset   ( rec->owner, 0,        32UL );
  rec->flags    = ( a->lamports && a->executable ? FD_WAVESTATE_REC_EXECUTABLE : 0 ) | pd_bit | stamped;
  rec->step     = cur.step;
  rec->era      = cur.era;
  rec->kind     = info.kind;
  rec->pd       = info.pd;
  rec->last_dirty_chunks = commit_dirty;
  rec->dirty_chunks      = was_unseen ? ~0UL : was_same_step ? ( rec->dirty_chunks | commit_dirty ) : commit_dirty;
  *fd_wavestate_origin( ws, r ) = (fd_wavestate_origin_t){ .acc = acc_idx, .own_cnt = 0U };
  uint new_line = FD_WAVESTATE_REC_NOLINE;
  if( a->lamports && a->data_len && a->data_len<=FD_WAVESTATE_STORE_MAX &&
      line!=FD_ACCDB_ACC_CIDX_INVAL && ws_pin_add( accdb, line ) ) {
    new_line = line;
  }
  ws_pin_replace( accdb, rec, new_line );
  if( FD_UNLIKELY( was_dirty ) ) ws->going[ accdb->join_idx ].stored++;
  accdb->ws_metrics->commit_kept++;
  ws_unlock( rec, v );
}

/* db_put writes one account version into fd_accdb's index for fork_id,
   either overwriting fork_id's existing accmeta or prepending a new
   one.  If src_line is a WaveState-owned SHARED line (acc_idx==UINT_MAX)
   matching the class and owner, it is adopted zero-copy.  fresh is 1
   if fork_id is known to have no version of its own.  Returns the index
   of the accmeta. */

static uint
db_put( fd_accdb_t *       accdb,
        fd_accdb_fork_id_t fork_id,
        uchar const *      key,
        ulong              lamports,
        int                executable,
        int                pd_write,
        uchar const *      owner,
        ulong              data_len,
        uint               src_line,
        uchar const *      src_data,
        int                fresh ) {
  int publish_epoch = FD_VOLATILE_CONST( *accdb->my_epoch_slot )==ULONG_MAX;
  if( publish_epoch ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
    FD_HW_MFENCE();
  }

  if( FD_UNLIKELY( !lamports ) ) data_len = 0UL;
  ulong c = fd_accdb_cache_class( data_len );
  uint es = FD_ACCDB_SIZE_PACK( (uint)data_len, lamports ? executable : 0 )
          | FD_ACCDB_SIZE_CACHE_VALID_BIT
          | ( pd_write ? FD_ACCDB_SIZE_PD_WRITE_BIT : 0U );

  /* Find whether fork_id already owns an accmeta for key */
  fd_accdb_fork_t * fork            = &accdb->fork_pool[ fork_id.val ];
  uint              root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();
  uint map_idx = (uint)( fd_hash32( key, accdb->shmem->seed ) & ( accdb->shmem->chain_cnt-1UL ) );
#if !TRACK_CHECK
  int  walk    = !fresh;
#else
  int  walk    = 1;
#endif
  uint acc_idx = walk ? FD_VOLATILE_CONST( accdb->acc_map[ map_idx ] ) : UINT_MAX;
  while( acc_idx!=UINT_MAX ) {
    fd_accdb_accmeta_t const * m    = &accdb->acc_pool[ acc_idx ];
    uint                       next = FD_VOLATILE_CONST( m->map.next );
    if( FD_LIKELY( !memcmp( key, m->key.pubkey, 32UL ) &&
                   version_visible( m, fork, fork_id, root_generation ) ) ) break;
    if( FD_UNLIKELY( fd_accdb_acc_unlinked( m ) ) ) {
      acc_idx = FD_VOLATILE_CONST( accdb->acc_map[ map_idx ] );
      continue;
    }
    acc_idx = next;
  }

  int adopt = 0;
  if( lamports && data_len && src_line!=FD_WAVESTATE_REC_NOLINE &&
      FD_ACCDB_ACC_CIDX_CLASS( src_line )==c ) {
    fd_accdb_cache_line_t * Ls = line_at( accdb, src_line );
    if( FD_LIKELY( Ls->acc_idx==UINT_MAX && !memcmp( Ls->owner, owner, 32UL ) ) ) adopt = 1;
  }

  int overwrite = acc_idx!=UINT_MAX && accdb->acc_pool[ acc_idx ].key.generation==fork->shmem->generation;
#if TRACK_CHECK
  FD_TEST( !( fresh && overwrite ) );
#endif
  if( FD_LIKELY( overwrite ) ) {
    fd_accdb_accmeta_t * m   = &accdb->acc_pool[ acc_idx ];
    ulong                od  = FD_VOLATILE_CONST( m->data );
    uint                 old = FD_ACCDB_DATA_ES( od );
    uint                 og  = FD_ACCDB_SIZE_CACHE_VALID( old ) ? FD_ACCDB_DATA_CIDX( od ) : FD_ACCDB_ACC_CIDX_INVAL;
    es |= old & FD_ACCDB_SIZE_PD_WRITE_BIT;
    off_swap( accdb, m, FD_ACCDB_OFF_UPDATING, old );
    FD_ATOMIC_FETCH_AND_ADD( overwrites_of( accdb, acc_idx ), 1U );
    m->lamports = lamports;
    accdb->metrics->accounts_committed_overwrite_per_class[ c ]++;

    uint D;
    if( adopt ) {
      D = src_line;
      fd_accdb_cache_line_t * Ld = line_at( accdb, D );
      FD_VOLATILE( Ld->pin_dead ) = 0;
      FD_VOLATILE( Ld->acc_idx  ) = acc_idx;
    } else {
      D = commit_dst( accdb, c, FD_ACCDB_ACC_CIDX_INVAL );
      if( FD_UNLIKELY( D==FD_ACCDB_ACC_CIDX_INVAL ) ) {
        uchar zero_owner[ 32 ] = {0};
        ulong off = commit_disk( accdb, key, lamports ? owner : zero_owner, src_data, data_len, m->key.generation );
        FD_COMPILER_MFENCE();
        fd_accdb_acc_xchg_offset( m, off );
        FD_COMPILER_MFENCE();
        FD_VOLATILE( m->data ) = FD_ACCDB_DATA( FD_ACCDB_ACC_CIDX_INVAL, es & ~FD_ACCDB_SIZE_CACHE_VALID_BIT );
        FD_ATOMIC_FETCH_AND_ADD( overwrites_of( accdb, acc_idx ), 1U );
        if( og!=FD_ACCDB_ACC_CIDX_INVAL ) orphan_note( accdb, og );
        goto done;
      }
      fd_accdb_cache_line_t * Ld = line_at( accdb, D );
      if( lamports ) fd_memcpy( Ld->owner, owner, 32UL );
      else           memset   ( Ld->owner, 0,     32UL );
      if( data_len ) {
        fd_memcpy( Ld+1UL, src_data, data_len );
        accdb->metrics->bytes_copied += data_len;
        accdb->ws_metrics->store_copied++;
      }
      Ld->acc_idx = acc_idx;
      line_seq_close( Ld );
    }

    FD_COMPILER_MFENCE();
    FD_VOLATILE( m->data ) = FD_ACCDB_DATA( D, es );
    FD_COMPILER_MFENCE();
    fd_accdb_acc_xchg_offset( m, FD_ACCDB_OFF_DIRTY( D ) );
    if( !adopt ) line_publish( line_at( accdb, D ) );
    if( og!=FD_ACCDB_ACC_CIDX_INVAL && og!=D ) orphan_note( accdb, og );
  } else {
    accdb->metrics->accounts_committed_new_per_class[ c ]++;
    uint                    D   = FD_ACCDB_ACC_CIDX_INVAL;
    ulong                   off = 0UL;
    fd_accdb_cache_line_t * Ld  = NULL;
    if( adopt ) {
      D   = src_line;
      off = FD_ACCDB_OFF_DIRTY( D );
      Ld  = line_at( accdb, D );
    } else {
      D = commit_dst( accdb, c, FD_ACCDB_ACC_CIDX_INVAL );
      if( FD_UNLIKELY( D==FD_ACCDB_ACC_CIDX_INVAL ) ) {
        uchar zero_owner[ 32 ] = {0};
        off = commit_disk( accdb, key, lamports ? owner : zero_owner, src_data, data_len, fork->shmem->generation );
        es &= ~FD_ACCDB_SIZE_CACHE_VALID_BIT;
      } else {
        off = FD_ACCDB_OFF_DIRTY( D );
        Ld  = line_at( accdb, D );
        if( lamports ) fd_memcpy( Ld->owner, owner, 32UL );
        else           memset   ( Ld->owner, 0,     32UL );
        if( data_len ) {
          fd_memcpy( Ld+1UL, src_data, data_len );
          accdb->metrics->bytes_copied += data_len;
          accdb->ws_metrics->store_copied++;
        }
      }
    }

    fd_accdb_accmeta_t * m = meta_acquire( accdb );
    if( FD_UNLIKELY( !m ) ) FD_LOG_ERR(( "accounts database ran out of space, increase [accounts.max_accounts], current value is %lu", acc_pool_ele_max( accdb->acc_pool_join ) ));
    uint new_idx = (uint)acc_pool_idx( accdb->acc_pool_join, m );
    fd_memcpy( m->key.pubkey, key, 32UL );
    m->key.generation = fork->shmem->generation;
    m->lamports       = lamports;
    m->offset_fork    = fd_accdb_acc_pack_offset_fork( off, fork_id.val );
    FD_VOLATILE( m->data ) = FD_ACCDB_DATA( D, es );
    if( FD_LIKELY( Ld ) ) {
      if( adopt ) {
        FD_VOLATILE( Ld->pin_dead ) = 0;
        FD_VOLATILE( Ld->acc_idx  ) = new_idx;
      } else {
        Ld->acc_idx = new_idx;
        line_seq_close( Ld );
        line_publish( Ld );
      }
    }

    for(;;) {
      uint head = FD_VOLATILE_CONST( accdb->acc_map[ map_idx ] );
      m->map.next = head;
      FD_COMPILER_MFENCE();
      if( FD_LIKELY( FD_ATOMIC_CAS( &accdb->acc_map[ map_idx ], head, new_idx )==head ) ) break;
    }
    fork_list_append( accdb, fork->shmem, new_idx );
    acc_idx = new_idx;
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->accounts_total, 1UL );
  }

done:
  if( publish_epoch ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  }
  return acc_idx;
}

/* ws_flush_locked is ws_flush for a caller that holds rec->ver LOCK, and
   keeps it. */

static void
ws_flush_locked( fd_accdb_t *       accdb,
                 uint               r,
                 fd_wavestate_cur_t cur ) {
  fd_wavestate_t *     ws  = accdb->ws;
  fd_wavestate_rec_t * rec = fd_wavestate_rec( ws, r );
  if( FD_UNLIKELY( !( rec->flags & FD_WAVESTATE_REC_DIRTY ) || rec->step!=cur.step ) ) return;
  uchar const * data = ( rec->lamports && rec->data_len && rec->line!=FD_WAVESTATE_REC_NOLINE )
                     ? (uchar const *)( line_at( accdb, rec->line )+1UL ) : NULL;
  uint acc_idx = db_put( accdb, (fd_accdb_fork_id_t){ .val = cur.fork }, rec->key, rec->lamports,
                         !!( rec->flags & FD_WAVESTATE_REC_EXECUTABLE ),
                         !!( rec->flags & FD_WAVESTATE_REC_PD_WRITE ),
                         rec->owner, rec->data_len, rec->line, data, 0 );
  FD_VOLATILE( fd_wavestate_origin( ws, r )->acc ) = acc_idx;
  rec->flags &= (uchar)~FD_WAVESTATE_REC_DIRTY;
  ws->going[ accdb->join_idx ].stored++;
  accdb->ws_metrics->store++;
}

static void
ws_flush( fd_accdb_t *       accdb,
          uint               r,
          fd_wavestate_cur_t cur ) {
  fd_wavestate_rec_t * rec = fd_wavestate_rec( accdb->ws, r );
  if( FD_LIKELY( !( FD_VOLATILE_CONST( rec->flags ) & FD_WAVESTATE_REC_DIRTY ) ) ) return;
  ulong v = ws_lock( rec );
  ws_flush_locked( accdb, r, cur );
  ws_unlock_keep_ver( rec, v );
}

static void
ws_write( fd_accdb_t * accdb,
          fd_acc_t *   a ) {
  fd_wavestate_t *     ws  = accdb->ws;
  fd_wavestate_cur_t   cur = accdb->ws_cur;
  uint                 r   = a->_rec;
  fd_wavestate_rec_t * rec = fd_wavestate_rec( ws, r );

  if( FD_UNLIKELY( !a->lamports ) ) {
    a->data_len   = 0UL;
    a->executable = 0;
    memset( a->owner, 0, 32UL );
  }

  ulong v = ws_lock( rec );
  if( FD_UNLIKELY( rec->era!=cur.era || memcmp( rec->key, a->pubkey, 32UL ) ) ) FD_LOG_CRIT(( "wavestate record %u was taken from under a commit", r ));
  /* As in ws_commit_prepare, a post-settlement write needs no
     baseline.  Oversize writes before settlement still need one. */
  int settled = FD_VOLATILE_CONST( ws->write_through );
  if( FD_LIKELY( !settled ) ) {
    ws_dirty_record( accdb, r, rec, cur );
    if( FD_LIKELY( rec->dirty_step==cur.step ) ) {
      ushort fi = fd_wavestate_fine_idx( ws )[ rec->dirty_idx ];
      if( FD_UNLIKELY( fi!=FD_WAVESTATE_FINE_NONE ) ) fd_wavestate_fine( ws )[ fi ].dirty_shift = 0U;
    }
  }

  int   was_dirty = !!( rec->flags & FD_WAVESTATE_REC_DIRTY );
  uchar pd_bit    = ( rec->step==cur.step ? ( rec->flags & FD_WAVESTATE_REC_PD_WRITE ) : 0 )
                  | ( a->pd_write ? FD_WAVESTATE_REC_PD_WRITE : 0 );
  uchar new_kind  = ws_kind( a->lamports, a->owner, a->data, a->data_len );
  uint  new_pd    = new_kind==FD_WAVESTATE_KIND_PROGRAM
                  ? fd_wavestate_make( ws, a->data+4UL, accdb->ws_metrics )
                  : FD_WAVESTATE_REC_NULL;

  int write_through = settled || a->data_len>FD_WAVESTATE_STORE_MAX;
  int same_bytes    = a->lamports && a->data_len &&
                      a->_lazy==FD_ACCDB_LAZY_UNOWN &&
                      a->data_len==a->prior_data_len &&
                      rec->line!=FD_WAVESTATE_REC_NOLINE &&
                      !memcmp( line_at( accdb, rec->line )->owner, a->owner, 32UL );

  uint new_line = FD_WAVESTATE_REC_NOLINE;
  if( a->lamports && a->data_len && a->data_len<=FD_WAVESTATE_STORE_MAX ) {
    if( same_bytes ) {
      new_line = rec->line;
    } else {
      ulong c    = fd_accdb_cache_class( a->data_len );
      uint  L    = a->_staging;
      int   full = L!=FD_ACCDB_ACC_CIDX_INVAL && FD_ACCDB_ACC_CIDX_CLASS( L )==c && a->data==(uchar *)( line_at( accdb, L )+1UL );
      if( FD_LIKELY( full ) ) a->_staging = FD_ACCDB_ACC_CIDX_INVAL; /* has the data already */
      else                    L           = line_alloc_try( accdb, c );
      if( FD_LIKELY( L!=FD_ACCDB_ACC_CIDX_INVAL ) ) {
        /* Reserve the pin while the line is still private.  If the
           class is full, only db_put needs to copy the payload. */
        if( FD_LIKELY( ws_pin_add( accdb, L ) ) ) {
          fd_accdb_cache_line_t * l = line_at( accdb, L );
          fd_memcpy( l->owner, a->owner, 32UL );
          if( FD_LIKELY( !full ) ) fd_memcpy( l+1UL, a->data, a->data_len );
          l->acc_idx = UINT_MAX;
          line_seq_close( l );
          line_publish( l );
          new_line = L;
        } else if( FD_UNLIKELY( full ) ) {
          a->_staging = L; /* db_put reads it */
        } else {
          line_free( accdb, L );
        }
      }
    }
  }

  int   was_same_step = ( rec->step==cur.step );
  ulong commit_dirty  = ws_dirty_chunks_of( accdb, a, rec, same_bytes );
  uchar stamped = ws_stamp_commit( ws, r, rec, v, 1, a, commit_dirty );

  /* Fall back to immediate db_put when write-through is enabled,
     data_len exceeds FD_WAVESTATE_STORE_MAX, or pinning failed. */
  if( FD_UNLIKELY( write_through || ( a->lamports && a->data_len && new_line==FD_WAVESTATE_REC_NOLINE ) ) ) {
    uint acc_idx = db_put( accdb, (fd_accdb_fork_id_t){ .val = cur.fork }, a->pubkey, a->lamports,
                           a->executable, !!( pd_bit ), a->owner, a->data_len, new_line, a->data, !was_same_step );
    *fd_wavestate_origin( ws, r ) = (fd_wavestate_origin_t){ .acc = acc_idx, .own_cnt = 0U };
    rec->lamports = a->lamports;
    rec->data_len = (uint)a->data_len;
    if( a->lamports ) fd_memcpy( rec->owner, a->owner, 32UL );
    else              memset   ( rec->owner, 0,        32UL );
    rec->flags    = ( a->executable ? FD_WAVESTATE_REC_EXECUTABLE : 0 ) | pd_bit | stamped;
    rec->step     = cur.step;
    rec->kind     = new_kind;
    rec->pd       = new_pd;
    rec->last_dirty_chunks = commit_dirty;
    rec->dirty_chunks      = was_same_step ? ( rec->dirty_chunks | commit_dirty ) : commit_dirty;
    ws_pin_replace( accdb, rec, new_line );
    if( FD_UNLIKELY( was_dirty ) ) ws->going[ accdb->join_idx ].stored++;
    accdb->ws_metrics->commit_db++;
    accdb->ws_put_name = fd_wavestate_name_of( r, v+FD_WAVESTATE_VER_ONE );
    accdb->ws_put_line = new_line;
    ws_unlock( rec, v );
    return;
  }

  /* Origins of adjacent records share a line.  Only a fill from
     this fork can have left an index name to retire. */
  fd_wavestate_origin_t * origin = fd_wavestate_origin( ws, r );
  if( FD_UNLIKELY( FD_VOLATILE_CONST( origin->own_cnt ) ) ) FD_VOLATILE( origin->own_cnt ) = 0U;
  rec->lamports = a->lamports;
  rec->data_len = (uint)a->data_len;
  if( a->lamports ) fd_memcpy( rec->owner, a->owner, 32UL );
  else              memset   ( rec->owner, 0,        32UL );
  rec->flags    = ( a->executable ? FD_WAVESTATE_REC_EXECUTABLE : 0 ) | FD_WAVESTATE_REC_DIRTY | pd_bit | stamped;
  rec->step     = cur.step;
  rec->kind     = new_kind;
  rec->pd       = new_pd;
  rec->last_dirty_chunks = commit_dirty;
  rec->dirty_chunks      = was_same_step ? ( rec->dirty_chunks | commit_dirty ) : commit_dirty;
  ws_pin_replace( accdb, rec, new_line );
  if( !was_dirty ) ws->going[ accdb->join_idx ].dirtied++;
  accdb->ws_metrics->commit++;
  accdb->ws_put_name = fd_wavestate_name_of( r, v+FD_WAVESTATE_VER_ONE );
  accdb->ws_put_line = new_line;
  ws_unlock( rec, v );
}

static fd_accdb_write_observer_t write_observer;

void
fd_accdb_observe_writes( fd_accdb_write_observer_t fn ) {
  __atomic_store_n( &write_observer, fn, __ATOMIC_RELEASE );
}

/* release_inner commits or discards one group of acquired accounts. */

static void
release_inner( fd_accdb_t * accdb,
               ulong        accs_cnt,
               fd_acc_t *   accs ) {
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE(); /* StoreLoad: our epoch before we touch accmetas */
  accdb->ws_put_name = 0UL;

  for( ulong i=0UL; i<accs_cnt; i++ ) {
    fd_acc_t * a = &accs[ i ];
#if FD_TMPL_USE_HANDHOLDING
    if( FD_UNLIKELY( a->commit ) ) FD_TEST( a->_writable );
#endif
    /* Discard: free the staging line */
    if( FD_LIKELY( !a->_writable ) ) continue;
    fd_accdb_write_observer_t observe = __atomic_load_n( &write_observer, __ATOMIC_ACQUIRE );
    if( FD_UNLIKELY( observe && a->commit ) ) observe( a );
    if( FD_UNLIKELY( a->_lazy==FD_ACCDB_LAZY_OWN ) ) accdb->metrics->bytes_copied += a->prior_data_len;
    if( FD_LIKELY( a->_rec!=FD_WAVESTATE_REC_NULL ) ) {
      if( FD_UNLIKELY( a->commit ) ) {
        if( FD_LIKELY( accdb->ws_open==1 && accdb->ws_cur.fork==a->_fork_id ) ) {
          ws_write( accdb, a );
        } else {
          db_put( accdb, (fd_accdb_fork_id_t){ .val = a->_fork_id }, a->pubkey, a->lamports,
                  a->executable, a->pd_write, a->owner, a->data_len, FD_WAVESTATE_REC_NOLINE, a->data, 0 );
        }
      }
      if( FD_UNLIKELY( a->_staging!=FD_ACCDB_ACC_CIDX_INVAL ) ) {
        line_free( accdb, a->_staging );
        a->_staging = FD_ACCDB_ACC_CIDX_INVAL;
      }
      continue;
    }
    uint s = a->_staging;
    if( FD_LIKELY( !a->commit ) ) {
      if( FD_UNLIKELY( a->same && a->_lazy!=FD_ACCDB_LAZY_UNOWN && a->_cidx!=FD_ACCDB_ACC_CIDX_INVAL ) ) {
#if TRACK_CHECK
        FD_TEST( !memcmp( line_at( accdb, s )+1UL, line_at( accdb, a->_cidx )+1UL, a->data_len ) );
#endif
        resident_free( accdb, s, a->_cidx, a->_acc, a->data_len );
      } else if( FD_UNLIKELY( a->_dirty_shift && a->_lazy!=FD_ACCDB_LAZY_UNOWN ) ) {
        /* Undo what the transaction wrote, for the next writer */
        dirty_copy( accdb, a, (uchar *)( line_at( accdb, s )+1UL ), (uchar const *)( line_at( accdb, a->_cidx )+1UL ) );
        resident_free( accdb, s, a->_cidx, a->_acc, a->prior_data_len );
      } else {
        line_free( accdb, s );
      }
      continue;
    }

    /* A zero-lamport account is stored without data */
    if( FD_UNLIKELY( !a->lamports ) ) a->data_len = 0UL;

    uint  ws_r = FD_WAVESTATE_REC_NULL;
    ulong ws_v = 0UL;
    int   ws_h = ws_hold( accdb, a->_fork_id, a->pubkey, &ws_r, &ws_v );
    ws_commit_info_t info = {0};
    if( ws_h==1 ) info = ws_commit_prepare( accdb, ws_r, a );

    /* The data to commit: in the staging line, or, if only other fields
       changed, still in the line we hold.  The largest class takes over
       the staging line, so it has to be there, unless we may get to
       write only the chunks that changed. */
    ulong c     = fd_accdb_cache_class( a->data_len );
    /* For lineage_note.  Marks are lost in fd_accdb_acc_own. */
    int   big     = c==FD_ACCDB_CACHE_CLASS_CNT-1UL;
    uint  l_shift = 0U;
    ulong l_dirty[ 4 ];
    ulong l_seq   = 0UL;
    if( FD_UNLIKELY( big && a->_dirty_shift && a->prior_data && a->_cidx!=FD_ACCDB_ACC_CIDX_INVAL && a->data_len==a->prior_data_len ) ) {
      l_shift = a->_dirty_shift;
      l_seq   = line_at( accdb, a->_cidx )->seq;
      memcpy( l_dirty, a->_dirty, sizeof(l_dirty) );
    }
    int   parts = a->_overwrite && a->_dirty_shift && a->data_len<=a->prior_data_len;
    if( FD_UNLIKELY( c==FD_ACCDB_CACHE_CLASS_CNT-1UL && !parts ) ) fd_accdb_acc_own( a );
    int           unown = a->_lazy==FD_ACCDB_LAZY_UNOWN;
    uchar const * src   = (uchar const *)( line_at( accdb, unown ? a->_cidx : s )+1UL );
    uint  es = FD_ACCDB_SIZE_PACK( (uint)a->data_len, a->executable )
             | FD_ACCDB_SIZE_CACHE_VALID_BIT
             | ( a->pd_write ? FD_ACCDB_SIZE_PD_WRITE_BIT : 0U );
    fd_racesan_hook( "accdb_commit:pre" );

    if( FD_LIKELY( a->_overwrite ) ) {
      /* Overwrite our fork's version.  Retire its record first (UPDATING
         is our side of the in-place Dekker). */
      fd_accdb_accmeta_t * m   = &accdb->acc_pool[ a->_acc ];
      uint                 old = FD_ACCDB_DATA_ES( m->data );
      es |= old & FD_ACCDB_SIZE_PD_WRITE_BIT;  /* sticky within the slot */
      off_swap( accdb, m, FD_ACCDB_OFF_UPDATING, old );
      fd_racesan_hook( "accdb_commit:pre_rename" );
      FD_ATOMIC_FETCH_AND_ADD( overwrites_of( accdb, a->_acc ), 1U );  /* after UPDATING, before anything changes */
      fd_racesan_hook( "accdb_commit:post_rename" );
      m->lamports = a->lamports;
      accdb->metrics->accounts_committed_overwrite_per_class[ c ]++;

      /* Rewrite the line in place if no evictor has it, it is not pinned
         by WaveState, and no concurrent fill is racing on it; else move. */
      uint                    og = a->_cidx;
      fd_accdb_cache_line_t * L  = line_at( accdb, og );
      uint                    D;
      if( ( c!=FD_ACCDB_CACHE_CLASS_CNT-1UL || parts ) && FD_ACCDB_ACC_CIDX_CLASS( og )==c &&
          FD_VOLATILE_CONST( L->state )==FD_ACCDB_LINE_SHARED &&
          !FD_VOLATILE_CONST( L->pin_cnt ) && ws_h>=0 ) {
        D = og;
        line_seq_open( L );
        /* x86 may show non-temporal stores before the odd seq, which is an
           ordinary one, and nothing but seq tells unheld readers of this
           overwrite.  memcpy fences behind them itself. */
        if( FD_UNLIKELY( a->data_len>=STREAM_SZ_MIN ) ) FD_HW_MFENCE();
        fd_memcpy( L->owner, a->owner, 32UL );
        if( FD_UNLIKELY( parts ) ) {
          if( FD_LIKELY( !unown ) ) dirty_copy( accdb, a, (uchar *)( L+1UL ), src );
        } else if( FD_LIKELY( !unown ) ) {
          fd_memcpy( L+1UL, src, a->data_len );
          accdb->metrics->bytes_copied += a->data_len;
        }
        line_seq_close( L );
        if( FD_LIKELY( !unown ) ) resident_free( accdb, s, og, a->_acc, a->data_len );
        else                      line_free( accdb, s );
      } else {
        D = commit_dst( accdb, c, s );
        if( FD_UNLIKELY( D==s && unown ) ) { fd_accdb_acc_own( a ); unown = 0; }
        if( FD_UNLIKELY( D==FD_ACCDB_ACC_CIDX_INVAL ) ) {
          /* No line: commit to disk, then unbind (og is now an orphan) */
          fd_accdb_acc_own( a );
          ulong off = commit_disk( accdb, a->pubkey, a->owner, line_at( accdb, s )+1UL, a->data_len, m->key.generation );
          line_free( accdb, s );
          FD_COMPILER_MFENCE();  /* the record before its offset */
          fd_accdb_acc_xchg_offset( m, off );
          FD_COMPILER_MFENCE();  /* a real offset before unbound: a cold load reads the record */
          fd_racesan_hook( "accdb_commit:pre_unbind" );
          FD_VOLATILE( m->data ) = FD_ACCDB_DATA( FD_ACCDB_ACC_CIDX_INVAL, es & ~FD_ACCDB_SIZE_CACHE_VALID_BIT );
          FD_ATOMIC_FETCH_AND_ADD( overwrites_of( accdb, a->_acc ), 1U );  /* the word named og for a while after UPDATING */
          orphan_note( accdb, og );
          if( ws_h==1 ) ws_commit( accdb, ws_r, ws_v, a, a->_acc, FD_ACCDB_ACC_CIDX_INVAL, info );
          continue;
        }
        fd_accdb_cache_line_t * Ld = line_at( accdb, D );
        fd_memcpy( Ld->owner, a->owner, 32UL );
        if( D!=s ) {
          fd_memcpy( Ld+1UL, src, a->data_len );
          accdb->metrics->bytes_copied += a->data_len;
        }
        Ld->acc_idx = a->_acc;
        line_seq_close( Ld );
        if(      D!=s && !unown ) resident_free( accdb, s, D, a->_acc, a->data_len );
        else if( D!=s           ) line_free( accdb, s );
      }

      /* Point the word at D, then mark it dirty */
      FD_COMPILER_MFENCE();  /* D's bytes before the word: readers that see it read them */
      FD_VOLATILE( m->data ) = FD_ACCDB_DATA( D, es );   /* og, if moved, is now an orphan */
      fd_racesan_hook( "accdb_commit:pre_dirty" );
      FD_COMPILER_MFENCE();  /* the word before DIRTY (DIRTY(D) => the word names D) */
      fd_accdb_acc_xchg_offset( m, FD_ACCDB_OFF_DIRTY( D ) );
      if( D!=og ) {
        line_publish( line_at( accdb, D ) );
        orphan_note( accdb, og );
      }
      if( FD_UNLIKELY( big ) ) lineage_note( accdb, a->pubkey, a->data_len, l_shift, l_dirty, og, l_seq, D, line_at( accdb, D )->seq );
      if( ws_h==1 ) ws_commit( accdb, ws_r, ws_v, a, a->_acc, D, info );
      continue;
    }

    /* New version: fill its line, or write it to disk if there is none */
    accdb->metrics->accounts_committed_new_per_class[ c ]++;
    uint                    D   = commit_dst( accdb, c, s );
    ulong                   off = FD_ACCDB_OFF_DIRTY( D );
    fd_accdb_cache_line_t * Ld  = NULL;
    if( FD_UNLIKELY( D==FD_ACCDB_ACC_CIDX_INVAL ) ) {
      fd_accdb_acc_own( a );
      off = commit_disk( accdb, a->pubkey, a->owner, line_at( accdb, s )+1UL, a->data_len, a->_generation );
      line_free( accdb, s );
      es &= ~FD_ACCDB_SIZE_CACHE_VALID_BIT;
    } else {
      Ld = line_at( accdb, D );
      fd_memcpy( Ld->owner, a->owner, 32UL );
      if( D!=s ) {
        fd_memcpy( Ld+1UL, src, a->data_len );
        accdb->metrics->bytes_copied += a->data_len;
      }
    }

    /* Fill a new accmeta (unreachable until the head CAS) */
    fd_accdb_accmeta_t * m = meta_acquire( accdb );
    if( FD_UNLIKELY( !m ) ) FD_LOG_ERR(( "accounts database ran out of space, increase [accounts.max_accounts], current value is %lu", acc_pool_ele_max( accdb->acc_pool_join ) ));
    uint acc_idx = (uint)acc_pool_idx( accdb->acc_pool_join, m );
    fd_memcpy( m->key.pubkey, a->pubkey, 32UL );
    m->key.generation = a->_generation;
    m->lamports       = a->lamports;
    m->offset_fork    = fd_accdb_acc_pack_offset_fork( off, a->_fork_id );
    FD_VOLATILE( m->data ) = FD_ACCDB_DATA( D, es );  /* an orphan's evictor may still read the recycled word */
    if( FD_LIKELY( Ld ) ) {
      Ld->acc_idx = acc_idx;
      line_seq_close( Ld );
      if( FD_UNLIKELY( big ) ) lineage_note( accdb, a->pubkey, a->data_len, l_shift, l_dirty, a->_cidx, l_seq, D, Ld->seq );
      if(      D!=s && !unown ) resident_free( accdb, s, D, acc_idx, a->data_len );
      else if( D!=s           ) line_free( accdb, s );
      line_publish( Ld );
    }

    /* Prepend it to its chain and append to the fork's list */
    for(;;) {
      uint head = FD_VOLATILE_CONST( accdb->acc_map[ a->_acc_map_idx ] );
      m->map.next = head;
      FD_COMPILER_MFENCE();  /* the accmeta's fields before the head */
      fd_racesan_hook( "accdb_release:pre_chain_cas" );
      if( FD_LIKELY( FD_ATOMIC_CAS( &accdb->acc_map[ a->_acc_map_idx ], head, acc_idx )==head ) ) break;
    }

    fork_list_append( accdb, accdb->fork_pool[ a->_fork_id ].shmem, acc_idx );
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->accounts_total, 1UL );
    if( ws_h==1 ) ws_commit( accdb, ws_r, ws_v, a, acc_idx, D, info );
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
}

/* release_end drops every hold and reservation of the bracket. */

static void
release_end( fd_accdb_t * accdb ) {
  fd_racesan_hook( "accdb_release:pre_drop" );
  fd_wavestate_unstage( accdb ); /* drop the whole bracket's hazards before freeing orphans */
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    res_give( accdb, c, accdb->res_held[ c ] );
    accdb->res_held [ c ] = 0UL;
  }
  accdb->acquire_state = FD_ACCDB_ACQUIRE_STATE_IDLE;
  accdb->lookup_open   = 0;
}

void
fd_accdb_release( fd_accdb_t * accdb,
                  ulong        accs_cnt,
                  fd_acc_t *   accs ) {
  FD_TEST( accdb->acquire_state==FD_ACCDB_ACQUIRE_STATE_OPEN );
  release_inner( accdb, accs_cnt, accs );
  release_end( accdb );
}

ulong
fd_accdb_largest_class_acct_max( fd_accdb_t const * accdb ) {
  return accdb->largest_class_acct_max;
}

void
fd_accdb_release_ab( fd_accdb_t * accdb,
                     ulong        accs_cnt,
                     fd_acc_t *   accs,
                     ulong        execs_cnt,
                     fd_acc_t *   execs ) {
  FD_TEST( accdb->acquire_state==FD_ACCDB_ACQUIRE_STATE_OPEN );
  release_inner( accdb, accs_cnt, accs );
  (void)execs_cnt; (void)execs;  /* only read: nothing to commit, and release_end drops the holds */
  release_end( accdb );
}

int
fd_accdb_prior_version( fd_accdb_t *     accdb,
                        fd_acc_t const * acc,
                        uint *           line,
                        ulong *          line_seq ) {
  if( FD_UNLIKELY( !acc->prior_data || acc->_cidx==FD_ACCDB_ACC_CIDX_INVAL ) ) return 0;
  fd_accdb_cache_line_t const * l = line_at( accdb, acc->_cidx );
  if( FD_UNLIKELY( acc->prior_data!=(uchar const *)( l+1UL ) ) ) return 0; /* a copy of the caller's */
  ulong seq = FD_VOLATILE_CONST( l->seq );
  if( FD_UNLIKELY( seq&1UL ) ) return 0;
  *line     = acc->_cidx;
  *line_seq = seq + ( FD_VOLATILE_CONST( accdb->shmem->cache_reset_cnt )<<44 );
  return 1;
}

FD_STATIC_ASSERT( FD_ACCDB_ACC_CIDX_INVAL==FD_ACCDB_ACC_VERSION_LINE_NULL, acc_version );

int
fd_accdb_acc_version( fd_accdb_t *     accdb,
                      fd_acc_t const * acc,
                      uint *           line,
                      ulong *          line_seq ) {
  if( FD_UNLIKELY( acc->_writable || acc->_cidx==FD_ACCDB_ACC_CIDX_INVAL ) ) return 0;
  ulong seq = FD_VOLATILE_CONST( line_at( accdb, acc->_cidx )->seq );
  if( FD_UNLIKELY( seq&1UL ) ) return 0;
  *line     = acc->_cidx;
  *line_seq = seq + ( FD_VOLATILE_CONST( accdb->shmem->cache_reset_cnt )<<44 );
  return 1;
}

fd_acc_t
fd_accdb_read_one( fd_accdb_t *       accdb,
                   fd_accdb_fork_id_t fork_id,
                   uchar const *      pubkey ) {
  fd_acc_t acc;
  fd_accdb_acquire( accdb, fork_id, 1UL, &pubkey, (int[]){0}, &acc );
  return acc;
}

void
fd_accdb_unread_one( fd_accdb_t * accdb,
                     fd_acc_t *   acc ) {
  fd_accdb_release( accdb, 1UL, acc );
}

int
fd_wavestate_try_write( fd_accdb_t *       accdb,
                        fd_accdb_fork_id_t fork_id,
                        uchar const *      key,
                        uchar *            buf,
                        ulong              len,
                        fd_acc_t *         out,
                        ulong *            name ) {
  FD_TEST( accdb->acquire_state==FD_ACCDB_ACQUIRE_STATE_IDLE && !accdb->lookup_open && !accdb->find_open );
  if( FD_UNLIKELY( !len || len>=FD_WAVESTATE_STORE_MAX || accdb->ws_verify || accdb->ws_open ) ) return 0;
  fd_accdb_found_t f[ 1 ];
  if( FD_UNLIKELY( ws_enter( accdb, fork_id )!=1 ) ) { ws_exit( accdb ); return 0; }
  uint r = *name ? fd_wavestate_name_rec( *name ) : FD_WAVESTATE_REC_NULL;
  if( FD_UNLIKELY( r!=FD_WAVESTATE_REC_NULL && ( r>=accdb->ws->rec_max || !fd_wavestate_keep( accdb->ws, r, key ) ) ) ) r = FD_WAVESTATE_REC_NULL;
  if( FD_UNLIKELY( !ws_found( accdb, key, r, f ) ||
                   !f->lamports || f->data_len!=len ) ) {
    ws_exit( accdb );
    return 0;
  }
  accdb->acquire_state = FD_ACCDB_ACQUIRE_STATE_OPEN;
  accdb->metrics->acquire_calls++;
  ws_out( accdb, out, fork_id, key, f->_rec, 1, 1, buf );
  out->data  = buf;
  out->_lazy = FD_ACCDB_LAZY_NONE;
  *name = fd_wavestate_name_of( f->_rec, f->_rec_ver );
  return 1;
}

ulong
fd_wavestate_put_name( fd_accdb_t const * accdb ) {
  return accdb->ws_put_name;
}

/* past_pieces returns acc->_dirty as 64 byte pieces */

static inline ulong
past_pieces( fd_acc_t const * acc ) {
  ulong m = 0UL;
  for( ulong lo, hi=0UL; fd_accdb_acc_dirty_next( acc, &lo, &hi ); ) m |= ( ~0UL>>( 63UL-( ( hi-1UL )>>6 ) ) ) & ( ~0UL<<( lo>>6 ) );
  return m;
}

static inline void
past_copy( uchar *       dst,
           uchar const * src,
           ulong         sz,
           ulong         pieces ) {
  for( ; pieces; pieces&=pieces-1UL ) {
    ulong lo = 64UL*(ulong)fd_ulong_find_lsb( pieces );
    fd_memcpy( dst+lo, src+lo, fd_ulong_min( 64UL, sz-lo ) );
  }
}

void
fd_wavestate_past_open( fd_accdb_t *          accdb,
                        fd_wavestate_past_t * past,
                        fd_acc_t *            acc,
                        uchar const *         image ) {
  if( FD_UNLIKELY( past->cnt<2UL || acc->_cidx!=past->cidx[ 0 ] || line_at( accdb, acc->_cidx )->seq!=past->seq[ 0 ] ) ) return;
  ulong pieces = 0UL;
  for( ulong i=1UL; i<past->cnt; i++ ) {
    pieces |= past->dirty[ i ];
    ulong                   seq = past->seq[ i ];
    fd_accdb_cache_line_t * l   = line_at( accdb, past->cidx[ i ] );
    if( FD_VOLATILE_CONST( l->seq )!=seq || !line_grab( l ) ) continue;
    if( FD_UNLIKELY( l->seq!=( ( seq+1UL )|1UL ) ) ) { line_free( accdb, past->cidx[ i ] ); continue; }
    past_copy( (uchar *)( l+1UL ), image, acc->prior_data_len, pieces );
    acc->_staging = past->cidx[ i ];
    return;
  }
}

void
fd_wavestate_past_fill( fd_accdb_t * accdb,
                        fd_acc_t *   acc ) {
  if( FD_UNLIKELY( acc->_rec==FD_WAVESTATE_REC_NULL || acc->_staging==FD_ACCDB_ACC_CIDX_INVAL ) ) return;
  uchar * data = (uchar *)( line_at( accdb, acc->_staging )+1UL );
  past_copy( data, acc->data, acc->data_len, past_pieces( acc ) );
#if TRACK_CHECK
  FD_TEST( !memcmp( data, acc->data, acc->data_len ) );
#endif
  acc->data = data;
}

void
fd_wavestate_past_note( fd_accdb_t *          accdb,
                        fd_wavestate_past_t * past,
                        fd_acc_t const *      acc ) {
  if( FD_UNLIKELY( !accdb->ws_put_name || accdb->ws_put_line==FD_WAVESTATE_REC_NOLINE || acc->data_len>FD_WAVESTATE_PAST_SZ ) ) { past->cnt = 0UL; return; }
  uint  cidx = accdb->ws_put_line;
  ulong seq  = line_at( accdb, cidx )->seq;
  int   next = past->cnt && acc->_dirty_shift && acc->data_len==acc->prior_data_len && past->cidx[ 0 ]==acc->_cidx &&
               line_at( accdb, acc->_cidx )->seq==past->seq[ 0 ];
  if( FD_UNLIKELY( !next ) ) past->cnt = 0UL;
  else {
    for( ulong i=FD_WAVESTATE_PAST_MAX-1UL; i; i-- ) {
      past->seq  [ i ] = past->seq  [ i-1UL ];
      past->dirty[ i ] = past->dirty[ i-1UL ];
      past->cidx [ i ] = past->cidx [ i-1UL ];
    }
    past->dirty[ 1 ] = past_pieces( acc );
  }
  past->cnt     = fd_ulong_min( past->cnt+1UL, FD_WAVESTATE_PAST_MAX );
  past->cidx[ 0 ] = cidx;
  past->seq [ 0 ] = seq;
  line_at( accdb, cidx )->keep = 1;
}

fd_acc_t
fd_accdb_write_one( fd_accdb_t *       accdb,
                    fd_accdb_fork_id_t fork_id,
                    uchar const *      pubkey ) {
  fd_acc_t acc;
  fd_accdb_acquire( accdb, fork_id, 1UL, &pubkey, (int[]){1}, &acc );
  return acc;
}

void
fd_accdb_unwrite_one( fd_accdb_t * accdb,
                      fd_acc_t *   acc ) {
  fd_accdb_release( accdb, 1UL, acc );
}

int
fd_accdb_read_one_nocache( fd_accdb_t *       accdb,
                           fd_accdb_fork_id_t fork_id,
                           uchar const *      pubkey,
                           ulong *            out_lamports,
                           int *              out_executable,
                           uchar *            out_owner,
                           uchar *            out_data,
                           ulong *            out_data_len ) {
  ws_settle_key( accdb, fork_id, pubkey );
  /* The epoch keeps the accmeta and its record alive */
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE();

  /* Find the visible version, as acquire does. */
  uint root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();  /* the root before the chain */
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  ulong hash = fd_hash32( pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL);
  uint acc_idx = FD_VOLATILE_CONST( accdb->acc_map[ hash ] );
  fd_accdb_accmeta_t const * accmeta = NULL;
  while( acc_idx!=UINT_MAX ) {
    fd_accdb_accmeta_t const * candidate = &accdb->acc_pool[ acc_idx ];
    uint next_idx = FD_VOLATILE_CONST( candidate->map.next );
    if( FD_LIKELY( !memcmp( pubkey, candidate->key.pubkey, 32UL ) &&
                   ( candidate->key.generation<=root_generation ||
                     fd_accdb_acc_fork_id( candidate )==fork_id.val ||
                     descends_set_test( fork->descends, fd_accdb_acc_fork_id( candidate ) ) ) ) ) {
      accmeta = candidate;
      break;
    }
    if( FD_UNLIKELY( fd_accdb_acc_unlinked( candidate ) ) ) { acc_idx = FD_VOLATILE_CONST( accdb->acc_map[ hash ] ); continue; }
    acc_idx = next_idx;
  }

  int result = FD_ACCDB_READ_ONE_NOCACHE_MISS;
  *out_lamports = 0UL;
  if( FD_UNLIKELY( !accmeta ) ) {
    accdb->metrics->accounts_acquired_per_class[ 0 ]++;
    goto done;
  }

  accdb->metrics->accounts_acquired_per_class[ fd_accdb_cache_class( FD_ACCDB_SIZE_DATA( FD_VOLATILE_CONST( accmeta->executable_size ) ) ) ]++;

  /* Copy from the line without holding it, else read the disk.  A
     dirty version has no record yet, so retry until it is clean.  The
     fields are stable while another fork can see the version, but an
     overwrite on its own fork changes them, so each try reloads them:
     the lengths are those of the word the copy is checked against. */
  ulong lamports;
  uint  es;
  ulong data_len;
  for(;;) {
    lamports = FD_VOLATILE_CONST( accmeta->lamports );
    if( FD_UNLIKELY( !lamports ) ) goto done;
    ulong d = FD_VOLATILE_CONST( accmeta->data );
    es       = FD_ACCDB_DATA_ES( d );
    data_len = FD_ACCDB_SIZE_DATA( es );
    ulong read_len = out_data ? data_len : 0UL;
    FD_COMPILER_MFENCE();  /* the word before the line */
    if( FD_LIKELY( FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) &&
                   fd_accdb_line_read_unheld( line_at( accdb, FD_ACCDB_DATA_CIDX( d ) ), &accmeta->data, d, out_owner, out_data, read_len ) ) ) {
      result = FD_ACCDB_READ_ONE_NOCACHE_CACHE;
      accdb->metrics->bytes_copied += read_len;
      break;
    }
    ulong off = fd_accdb_acc_offset( accmeta );
    if( FD_UNLIKELY( off==FD_ACCDB_OFF_DEAD ) ) goto done;   /* unlinked under us */
    if( FD_UNLIKELY( !FD_ACCDB_OFF_CLEAN( off ) ) ) {
      fd_racesan_hook( "accdb_nocache:dirty_wait" );
      FD_SPIN_PAUSE();
      continue;
    }
    /* A commit retires the offset before it changes the word, so with
       the word unchanged, the clean offset is the record d sizes */
    if( FD_UNLIKELY( FD_VOLATILE_CONST( accmeta->data )!=d ) ) continue;
    accdb->metrics->accounts_not_found_per_class[ fd_accdb_cache_class( data_len ) ]++;
    fd_racesan_hook( "accdb_nocache:pre_preadv2" );
    ulong start = off+offsetof( fd_accdb_disk_meta_t, owner );
    read_full( accdb, start, out_owner, 32UL );
    if( read_len ) read_full( accdb, start+32UL, out_data, read_len );
    result = FD_ACCDB_READ_ONE_NOCACHE_DISK;
    break;
  }
  *out_lamports   = lamports;
  *out_executable = FD_ACCDB_SIZE_EXEC( es );
  *out_data_len   = data_len;

done:
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  return result;
}

#define READ_NAMED_TRIES (4096UL)

int
fd_accdb_read_named( fd_accdb_t *       accdb,
                     fd_accdb_fork_id_t fork_id,
                     uchar const *      pubkey,
                     ulong              data_max,
                     ulong *            out_name,
                     ulong *            out_lamports,
                     int *              out_executable,
                     uchar *            out_owner,
                     uchar *            out_data,
                     ulong *            out_data_len ) {
  /* Zero-flush WaveState fast path: read immutable pinned cache line
     directly on the active fork (ws_mode==1) without settling REC_DIRTY
     records back to fd_accdb.  Non-active forks (including parent forks)
     fall through to fd_accdb so fork-specific own-version bits remain
     exact even across linear step advances. */
  if( FD_LIKELY( accdb->ws ) ) {
    int ws_was_open = accdb->ws_open;
    int ws_mode     = ws_enter( accdb, fork_id );
    if( FD_LIKELY( ws_mode==1 ) ) {
      fd_wavestate_t *   ws  = accdb->ws;
      fd_wavestate_cur_t cur = accdb->ws_cur;
      uint               r   = fd_wavestate_find( ws, pubkey );
      if( FD_LIKELY( r!=FD_WAVESTATE_REC_NULL ) ) {
        fd_wavestate_rec_t const * rec    = fd_wavestate_rec( ws, r );
        int                        use_db = 0;  /* the index has the account as it is */
        for( ulong t=0UL; t<READ_NAMED_TRIES; t++ ) {
          if( FD_UNLIKELY( !ws_unlocked( rec, cur ) ) ) { use_db = 1; break; }
          ulong v = FD_VOLATILE_CONST( rec->ver );
          if( FD_UNLIKELY( v & FD_WAVESTATE_VER_LOCK ) ) continue;
          FD_COMPILER_MFENCE();
          ushort era      = rec->era;
          uint   step     = rec->step;
          ulong  lamports = rec->lamports;
          ulong  data_len = lamports ? (ulong)rec->data_len : 0UL;
          uchar  flags    = rec->flags;
          uint   line     = rec->line;
          int    same_key = !memcmp( rec->key, pubkey, 32UL );  /* else swept since the lookup, and given to another */
          uchar  owner[ 32 ];
          if( lamports ) fd_memcpy( owner, rec->owner, 32UL );
          else           memset   ( owner, 0,          32UL );
          FD_COMPILER_MFENCE();
          if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver )!=v ) ) continue;
          if( FD_UNLIKELY( era!=cur.era || !same_key ) ) { use_db = 1; break; }
          if( FD_UNLIKELY( lamports && data_len && line==FD_WAVESTATE_REC_NOLINE ) ) { use_db = 1; break; }
          if( FD_UNLIKELY( lamports && data_len>data_max ) ) {
            *out_name       = FD_ACCDB_NAME_NONE;
            *out_lamports   = 0UL;
            *out_executable = 0;
            *out_data_len   = 0UL;
            memset( out_owner, 0, 32UL );
            if( !ws_was_open ) ws_exit( accdb );
            return 0;
          }
          if( lamports && data_len ) {
            uchar line_owner[ 32 ];
            if( FD_UNLIKELY( !fd_accdb_line_read_unheld( line_at( accdb, line ), &rec->ver, v, line_owner, out_data, data_len ) ) ) continue;
            accdb->metrics->bytes_copied += data_len;
          }
          if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver )!=v ) ) continue;
          ulong name = ws_name_of( ws, r, v, lamports, step==cur.step );
          FD_COMPILER_MFENCE();
          if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver )!=v ) ) continue;
          *out_name       = name;
          *out_lamports   = lamports;
          *out_executable = lamports ? !!( flags & FD_WAVESTATE_REC_EXECUTABLE ) : 0;
          *out_data_len   = data_len;
          fd_memcpy( out_owner, owner, 32UL );
          if( !ws_was_open ) ws_exit( accdb );
          return 1;
        }
        if( FD_UNLIKELY( !use_db ) ) {  /* a commit kept getting in the way, and the index may lack it */
          if( !ws_was_open ) ws_exit( accdb );
          return 0;
        }
      }
    }
    if( ws_mode && !ws_was_open ) ws_exit( accdb );
  }

  /* The epoch keeps the accmeta and its record alive */
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE();

  /* Find the visible version, as acquire does. */
  uint root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();  /* the root before the chain */
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  uint              head = (uint)( fd_hash32( pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL) );
  uint              a    = FD_VOLATILE_CONST( accdb->acc_map[ head ] );
  while( a!=UINT_MAX ) {
    fd_accdb_accmeta_t const * m    = &accdb->acc_pool[ a ];
    uint                       next = FD_VOLATILE_CONST( m->map.next );
    if( FD_LIKELY( !memcmp( pubkey, m->key.pubkey, 32UL ) &&
                   ( m->key.generation<=root_generation ||
                     fd_accdb_acc_fork_id( m )==fork_id.val ||
                     descends_set_test( fork->descends, fd_accdb_acc_fork_id( m ) ) ) ) ) break;
    if( FD_UNLIKELY( fd_accdb_acc_unlinked( m ) ) ) { a = FD_VOLATILE_CONST( accdb->acc_map[ head ] ); continue; }
    a = next;
  }

  *out_name       = FD_ACCDB_NAME_NONE;
  *out_lamports   = 0UL;
  *out_executable = 0;
  *out_data_len   = 0UL;
  memset( out_owner, 0, 32UL );

  int ok = a==UINT_MAX;
  fd_accdb_accmeta_t const * m = ok ? NULL : &accdb->acc_pool[ a ];
  for( ulong t=0UL; !ok && t<READ_NAMED_TRIES; t++ ) {
    if( FD_UNLIKELY( t ) ) { fd_racesan_hook( "accdb_named:retry" ); FD_SPIN_PAUSE(); }
    int   own;
    ulong name = name_of( accdb, fork, a, &own );
    fd_racesan_hook( "accdb_named:post_name" );
    FD_COMPILER_MFENCE();  /* the count before the offset */
    ulong off = fd_accdb_acc_offset( m );
    if( FD_UNLIKELY( off==FD_ACCDB_OFF_UPDATING ) ) continue;
    FD_COMPILER_MFENCE();  /* the offset before the contents */
    ulong lamports = FD_VOLATILE_CONST( m->lamports );
    ulong d        = FD_VOLATILE_CONST( m->data );
    uint  es       = FD_ACCDB_DATA_ES( d );
    ulong data_len = lamports ? FD_ACCDB_SIZE_DATA( es ) : 0UL;
    fd_racesan_hook( "accdb_named:post_meta" );
    if( FD_LIKELY( lamports ) ) {
      if( FD_UNLIKELY( data_len>data_max ) ) break;
      FD_COMPILER_MFENCE();  /* the word before the line */
      if( FD_LIKELY( FD_ACCDB_SIZE_CACHE_VALID( es ) ) ) {
        if( FD_UNLIKELY( !fd_accdb_line_read_unheld( line_at( accdb, FD_ACCDB_DATA_CIDX( d ) ), &m->data, d, out_owner, out_data, data_len ) ) ) continue;
        accdb->metrics->bytes_copied += data_len;
      } else {
        /* An unbound version has a record.  With the word unchanged
           after the offset was loaded, it is the one that d sizes. */
        off = fd_accdb_acc_offset( m );
        if( FD_UNLIKELY( !FD_ACCDB_OFF_CLEAN( off ) || FD_VOLATILE_CONST( m->data )!=d ) ) continue;
        accdb->metrics->accounts_not_found_per_class[ fd_accdb_cache_class( data_len ) ]++;
        ulong start = off+offsetof( fd_accdb_disk_meta_t, owner );
        read_full( accdb, start, out_owner, 32UL );
        if( data_len ) read_full( accdb, start+32UL, out_data, data_len );
      }
    } else {
      memset( out_owner, 0, 32UL );  /* a failed try may have left something */
    }
    fd_racesan_hook( "accdb_named:pre_recheck" );
    FD_COMPILER_MFENCE();  /* the contents before the count */
    if( FD_UNLIKELY( name_of( accdb, fork, a, &own )!=name ) ) continue;
    *out_name       = name;
    *out_lamports   = lamports;
    *out_executable = lamports ? FD_ACCDB_SIZE_EXEC( es ) : 0;
    *out_data_len   = data_len;
    ok = 1;
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  return ok;
}

int
fd_wavestate_read_words( fd_accdb_t *       accdb,
                         fd_accdb_fork_id_t fork_id,
                         ulong              expected_name,
                         ulong              data_len,
                         uint const *       offs,
                         ulong *            out_vals,
                         ulong              word_cnt ) {
  if( FD_UNLIKELY( !accdb->ws || !word_cnt || !fd_wavestate_is_name( expected_name ) ) ) return 0;
  fd_wavestate_t * ws = accdb->ws;
  uint             r  = fd_wavestate_name_rec( expected_name );
  if( FD_UNLIKELY( r>=ws->rec_max ) ) return 0;
  int ws_was_open = accdb->ws_open;
  int ws_mode     = ws_enter( accdb, fork_id );
  int ok          = 0;
  if( FD_LIKELY( ws_mode==1 ) ) {
    fd_wavestate_cur_t         cur = accdb->ws_cur;
    fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
    for( ulong t=0UL; t<READ_NAMED_TRIES; t++ ) {
      ulong v = FD_VOLATILE_CONST( rec->ver );
      if( FD_UNLIKELY( v & FD_WAVESTATE_VER_LOCK ) ) {
        if( FD_UNLIKELY( t ) ) FD_SPIN_PAUSE();
        continue;
      }
      if( FD_UNLIKELY( fd_wavestate_name_of( r, v )!=expected_name ) ) break;
      FD_COMPILER_MFENCE();
      ushort era  = rec->era;
      ulong  lam  = rec->lamports;
      uint   rlen = rec->data_len;
      uint   line = rec->line;
      FD_COMPILER_MFENCE();
      if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver )!=v ) ) continue;
      if( FD_UNLIKELY( era!=cur.era || !lam || (ulong)rlen!=data_len || line==FD_WAVESTATE_REC_NOLINE ) ) break;
      fd_accdb_cache_line_t const * l = line_at( accdb, line );
      ulong s = FD_VOLATILE_CONST( l->seq );
      if( FD_UNLIKELY( s & 1UL ) ) continue;
      FD_COMPILER_MFENCE();
      uchar const * ldata = (uchar const *)( l+1UL );
      int           inb   = 1;
      for( ulong k=0UL; k<word_cnt; k++ ) {
        ulong off = (ulong)offs[ k ];
        if( FD_UNLIKELY( off>data_len || data_len-off<8UL ) ) { inb = 0; break; }
        out_vals[ k ] = FD_LOAD( ulong, ldata+off );
      }
      FD_COMPILER_MFENCE();
      if( FD_UNLIKELY( !inb ) ) break;
      if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver )!=v ) ) continue;
      FD_COMPILER_MFENCE();
      if( FD_UNLIKELY( FD_VOLATILE_CONST( l->seq )!=s ) ) continue;
      ok = 1;
      break;
    }
  }
  if( ws_mode && !ws_was_open ) ws_exit( accdb );
  return ok;
}

int
fd_accdb_read_meta_tier( fd_accdb_t *       accdb,
                         fd_accdb_fork_id_t fork_id,
                         uchar const *      pubkey,
                         ulong              seen_name,
                         ulong *            out_name,
                         ulong *            out_lamports,
                         int *              out_executable,
                         uchar *            out_owner,
                         ulong *            out_data_len,
                         ulong *            out_dirty_chunks_since ) {
  if( FD_LIKELY( accdb->ws ) ) {
    int ws_was_open = accdb->ws_open;
    int ws_mode     = ws_enter( accdb, fork_id );
    if( FD_LIKELY( ws_mode==1 ) ) {
      fd_wavestate_t *   ws  = accdb->ws;
      fd_wavestate_cur_t cur = accdb->ws_cur;
      uint               r   = fd_wavestate_find( ws, pubkey );
      if( FD_LIKELY( r!=FD_WAVESTATE_REC_NULL ) ) {
        fd_wavestate_rec_t const * rec    = fd_wavestate_rec( ws, r );
        int                        use_db = 0;  /* the index has the account as it is */
        for( ulong t=0UL; t<READ_NAMED_TRIES; t++ ) {
          if( FD_UNLIKELY( !ws_unlocked( rec, cur ) ) ) { use_db = 1; break; }
          ulong v = FD_VOLATILE_CONST( rec->ver );
          if( FD_UNLIKELY( v & FD_WAVESTATE_VER_LOCK ) ) continue;
          FD_COMPILER_MFENCE();
          ushort era        = rec->era;
          uint   step       = rec->step;
          ulong  lamports   = rec->lamports;
          ulong  data_len   = lamports ? (ulong)rec->data_len : 0UL;
          uchar  flags      = rec->flags;
          uint   line       = rec->line;
          ulong  d_all      = rec->dirty_chunks;
          ulong  d_last     = rec->last_dirty_chunks;
          uchar  owner[ 32 ];
          if( lamports ) fd_memcpy( owner, rec->owner, 32UL );
          else           memset   ( owner, 0,          32UL );
          int    own        = ( step==cur.step );
          ulong  cur_name   = ws_name_of( ws, r, v, lamports, own );
          uint   acc_idx    = FD_VOLATILE_CONST( fd_wavestate_origin( ws, r )->acc );
          int    same_key   = !memcmp( rec->key, pubkey, 32UL );
          FD_COMPILER_MFENCE();
          if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver )!=v ) ) continue;
          if( FD_UNLIKELY( era!=cur.era || !same_key ) ) { use_db = 1; break; }
          if( FD_UNLIKELY( own && lamports && data_len && line==FD_WAVESTATE_REC_NOLINE ) ) {
            /* The record is without the data, and fd_accdb_names goes by the index */
            int o;
            cur_name = name_of( accdb, &accdb->fork_pool[ cur.fork ], acc_idx, &o );
            FD_COMPILER_MFENCE();
            if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver )!=v ) ) continue;
          }
          ulong d_since;
          if( !own ) {
            d_since = ( cur_name==seen_name ) ? 0UL : ~0UL;
          } else if( v>=FD_WAVESTATE_VER_ONE && seen_name==fd_wavestate_name_of( r, v - FD_WAVESTATE_VER_ONE ) ) {
            d_since = d_last;
          } else {
            d_since = d_all;
          }
          *out_name               = cur_name;
          *out_lamports           = lamports;
          *out_executable         = lamports ? !!( flags & FD_WAVESTATE_REC_EXECUTABLE ) : 0;
          *out_data_len           = data_len;
          *out_dirty_chunks_since = d_since;
          fd_memcpy( out_owner, owner, 32UL );
          if( !ws_was_open ) ws_exit( accdb );
          return 1;
        }
        if( FD_UNLIKELY( !use_db ) ) {  /* a commit kept getting in the way, and the index may lack it */
          if( !ws_was_open ) ws_exit( accdb );
          return 0;
        }
      }
    }
    if( ws_mode && !ws_was_open ) ws_exit( accdb );
  }

  /* Fallback to fd_accdb: metadata only (0 data bytes copied),
     dirty_chunks_since = ~0UL (Tier 1 unread-data still applies). */
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE();

  uint root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  uint              head = (uint)( fd_hash32( pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL) );
  uint              a    = FD_VOLATILE_CONST( accdb->acc_map[ head ] );
  while( a!=UINT_MAX ) {
    fd_accdb_accmeta_t const * m    = &accdb->acc_pool[ a ];
    uint                       next = FD_VOLATILE_CONST( m->map.next );
    if( FD_LIKELY( !memcmp( pubkey, m->key.pubkey, 32UL ) &&
                   ( m->key.generation<=root_generation ||
                     fd_accdb_acc_fork_id( m )==fork_id.val ||
                     descends_set_test( fork->descends, fd_accdb_acc_fork_id( m ) ) ) ) ) break;
    if( FD_UNLIKELY( fd_accdb_acc_unlinked( m ) ) ) { a = FD_VOLATILE_CONST( accdb->acc_map[ head ] ); continue; }
    a = next;
  }

  *out_name               = FD_ACCDB_NAME_NONE;
  *out_lamports           = 0UL;
  *out_executable         = 0;
  *out_data_len           = 0UL;
  *out_dirty_chunks_since = ~0UL;
  memset( out_owner, 0, 32UL );

  int ok = a==UINT_MAX;
  fd_accdb_accmeta_t const * m = ok ? NULL : &accdb->acc_pool[ a ];
  for( ulong t=0UL; !ok && t<READ_NAMED_TRIES; t++ ) {
    if( FD_UNLIKELY( t ) ) FD_SPIN_PAUSE();
    int   own;
    ulong name = name_of( accdb, fork, a, &own );
    FD_COMPILER_MFENCE();
    ulong off = fd_accdb_acc_offset( m );
    if( FD_UNLIKELY( off==FD_ACCDB_OFF_UPDATING ) ) continue;
    FD_COMPILER_MFENCE();
    ulong lamports = FD_VOLATILE_CONST( m->lamports );
    ulong d        = FD_VOLATILE_CONST( m->data );
    uint  es       = FD_ACCDB_DATA_ES( d );
    ulong data_len = lamports ? FD_ACCDB_SIZE_DATA( es ) : 0UL;
    if( FD_LIKELY( lamports ) ) {
      FD_COMPILER_MFENCE();
      if( FD_LIKELY( FD_ACCDB_SIZE_CACHE_VALID( es ) ) ) {
        if( FD_UNLIKELY( !fd_accdb_line_read_unheld( line_at( accdb, FD_ACCDB_DATA_CIDX( d ) ), &m->data, d, out_owner, NULL, 0UL ) ) ) continue;
      } else {
        off = fd_accdb_acc_offset( m );
        if( FD_UNLIKELY( !FD_ACCDB_OFF_CLEAN( off ) || FD_VOLATILE_CONST( m->data )!=d ) ) continue;
        ulong start = off+offsetof( fd_accdb_disk_meta_t, owner );
        read_full( accdb, start, out_owner, 32UL );
      }
    } else {
      memset( out_owner, 0, 32UL );
    }
    FD_COMPILER_MFENCE();
    if( FD_UNLIKELY( name_of( accdb, fork, a, &own )!=name ) ) continue;
    *out_name       = name;
    *out_lamports   = lamports;
    *out_executable = lamports ? FD_ACCDB_SIZE_EXEC( es ) : 0;
    *out_data_len   = data_len;
    ok = 1;
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  return ok;
}

int
fd_accdb_read_one_meta( fd_accdb_t *       accdb,
                        fd_accdb_fork_id_t fork_id,
                        uchar const *      pubkey,
                        uchar *            out_owner,
                        ulong *            out_data_len ) {
  ulong lamports;
  int   executable;
  return fd_accdb_read_one_nocache( accdb, fork_id, pubkey, &lamports, &executable,
                                   out_owner, NULL, out_data_len );
}

int
fd_accdb_exists( fd_accdb_t *       accdb,
                 fd_accdb_fork_id_t fork_id,
                 uchar const *      pubkey ) {
  ws_settle_key( accdb, fork_id, pubkey );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE();

  uint root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();  /* the root before the chain */
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  ulong hash = fd_hash32( pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL);
  uint acc = FD_VOLATILE_CONST( accdb->acc_map[ hash ] );
  while( acc!=UINT_MAX ) {
    fd_accdb_accmeta_t const * candidate_acc = &accdb->acc_pool[ acc ];
    uint next_acc = FD_VOLATILE_CONST( candidate_acc->map.next );

    if( FD_UNLIKELY( (candidate_acc->key.generation>root_generation && fd_accdb_acc_fork_id(candidate_acc)!=fork_id.val && !descends_set_test( fork->descends, fd_accdb_acc_fork_id(candidate_acc) )) ) || memcmp( pubkey, candidate_acc->key.pubkey, 32UL ) ) {
      if( FD_UNLIKELY( fd_accdb_acc_unlinked( candidate_acc ) ) ) { acc = FD_VOLATILE_CONST( accdb->acc_map[ hash ] ); continue; }
      acc = next_acc;
      continue;
    }

    break;
  }

  int result;
  if( FD_UNLIKELY( acc==UINT_MAX ) ) result = 0;
  else                               result = !!FD_VOLATILE_CONST( accdb->acc_pool[ acc ].lamports );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  return result;
}

int
fd_accdb_probe_pd_this_fork( fd_accdb_t *       accdb,
                             fd_accdb_fork_id_t fork_id,
                             uchar const *      pubkey,
                             int *              out_pd_write,
                             ulong *            out_data_len,
                             ulong *            out_lamports ) {
  ws_settle_key( accdb, fork_id, pubkey );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE();

  uint root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();  /* the root before the chain */
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  ulong hash = fd_hash32( pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL);
  uint acc = FD_VOLATILE_CONST( accdb->acc_map[ hash ] );
  while( acc!=UINT_MAX ) {
    fd_accdb_accmeta_t const * candidate_acc = &accdb->acc_pool[ acc ];
    uint next_acc = FD_VOLATILE_CONST( candidate_acc->map.next );

    if( FD_UNLIKELY( (candidate_acc->key.generation>root_generation && fd_accdb_acc_fork_id(candidate_acc)!=fork_id.val && !descends_set_test( fork->descends, fd_accdb_acc_fork_id(candidate_acc) )) ) || memcmp( pubkey, candidate_acc->key.pubkey, 32UL ) ) {
      if( FD_UNLIKELY( fd_accdb_acc_unlinked( candidate_acc ) ) ) { acc = FD_VOLATILE_CONST( accdb->acc_map[ hash ] ); continue; }
      acc = next_acc;
      continue;
    }

    break;
  }

  int   pd        = 0;
  int   gen_match = 0;
  ulong len       = 0UL;
  ulong lamports  = 0UL;
  if( FD_LIKELY( acc!=UINT_MAX ) ) {
    fd_accdb_accmeta_t const * m = &accdb->acc_pool[ acc ];
    uint es   = FD_VOLATILE_CONST( m->executable_size );
    gen_match = ( m->key.generation==fork->shmem->generation );
    pd        = gen_match && FD_ACCDB_SIZE_PD_WRITE( es );
    len       = FD_ACCDB_SIZE_DATA( es );
    lamports  = FD_VOLATILE_CONST( m->lamports );
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;

  *out_pd_write = pd;
  if( gen_match ) {
    *out_data_len = len;
    *out_lamports = lamports;
  }
  return gen_match;
}

ulong
fd_accdb_lamports( fd_accdb_t *       accdb,
                   fd_accdb_fork_id_t fork_id,
                   uchar const *      pubkey ) {
  ws_settle_key( accdb, fork_id, pubkey );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE();

  uint root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();  /* the root before the chain */
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  ulong hash = fd_hash32( pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL);
  uint acc = FD_VOLATILE_CONST( accdb->acc_map[ hash ] );
  while( acc!=UINT_MAX ) {
    fd_accdb_accmeta_t const * candidate_acc = &accdb->acc_pool[ acc ];
    uint next_acc = FD_VOLATILE_CONST( candidate_acc->map.next );

    if( FD_UNLIKELY( (candidate_acc->key.generation>root_generation && fd_accdb_acc_fork_id(candidate_acc)!=fork_id.val && !descends_set_test( fork->descends, fd_accdb_acc_fork_id(candidate_acc) )) ) || memcmp( pubkey, candidate_acc->key.pubkey, 32UL ) ) {
      if( FD_UNLIKELY( fd_accdb_acc_unlinked( candidate_acc ) ) ) { acc = FD_VOLATILE_CONST( accdb->acc_map[ hash ] ); continue; }
      acc = next_acc;
      continue;
    }

    break;
  }

  ulong result;
  if( FD_UNLIKELY( acc==UINT_MAX ) ) result = 0UL;
  else                               result = FD_VOLATILE_CONST( accdb->acc_pool[ acc ].lamports );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  return result;
}

ulong
fd_accdb_data_len( fd_accdb_t *       accdb,
                   fd_accdb_fork_id_t fork_id,
                   uchar const *      pubkey ) {
  ws_settle_key( accdb, fork_id, pubkey );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE();

  uint root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();  /* the root before the chain */
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  ulong hash = fd_hash32( pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL);
  uint acc = FD_VOLATILE_CONST( accdb->acc_map[ hash ] );
  while( acc!=UINT_MAX ) {
    fd_accdb_accmeta_t const * candidate_acc = &accdb->acc_pool[ acc ];
    uint next_acc = FD_VOLATILE_CONST( candidate_acc->map.next );

    if( FD_UNLIKELY( (candidate_acc->key.generation>root_generation && fd_accdb_acc_fork_id(candidate_acc)!=fork_id.val && !descends_set_test( fork->descends, fd_accdb_acc_fork_id(candidate_acc) )) ) || memcmp( pubkey, candidate_acc->key.pubkey, 32UL ) ) {
      if( FD_UNLIKELY( fd_accdb_acc_unlinked( candidate_acc ) ) ) { acc = FD_VOLATILE_CONST( accdb->acc_map[ hash ] ); continue; }
      acc = next_acc;
      continue;
    }

    break;
  }

  ulong result;
  if( FD_UNLIKELY( acc==UINT_MAX || !FD_VOLATILE_CONST( accdb->acc_pool[ acc ].lamports ) ) ) result = 0UL;
  else result = FD_ACCDB_SIZE_DATA( FD_VOLATILE_CONST( accdb->acc_pool[ acc ].executable_size ) );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  return result;
}

/* batch_meta looks cnt accounts up in the index.  Fills out_lamports,
   out_data_len and out_name (with the names, and out_own) if not NULL.  Prefetches the cache line header and
   up to prefetch_sz bytes of data of those that are in the cache. */

static inline int
prefetch_enqueue( fd_accdb_t * accdb,
                  uint         acc_idx ) {
  fd_accdb_prefetch_q_t * pq   = &accdb->shmem->prefetch_q;
  ulong                   b    = (ulong)acc_idx & ( FD_ACCDB_PREFETCH_DEDUP_N-1UL );
  ulong                   word = b>>6;
  ulong                   bit  = 1UL<<( b&63UL );
  if( FD_UNLIKELY( FD_VOLATILE_CONST( pq->dedup[ word ] ) & bit ) ) return 0;
  ulong prod = FD_VOLATILE_CONST( pq->p.prod );
  ulong cons = FD_VOLATILE_CONST( pq->c.cons );
  if( FD_UNLIKELY( prod - cons >= FD_ACCDB_PREFETCH_RING_N ) ) return 0;
  if( FD_UNLIKELY( FD_ATOMIC_FETCH_AND_OR( &pq->dedup[ word ], bit ) & bit ) ) return 0;
  for(;;) {
    prod = FD_VOLATILE_CONST( pq->p.prod );
    cons = FD_VOLATILE_CONST( pq->c.cons );
    if( FD_UNLIKELY( prod - cons >= FD_ACCDB_PREFETCH_RING_N ) ) {
      FD_ATOMIC_FETCH_AND_AND( &pq->dedup[ word ], ~bit );
      return 0;
    }
    if( FD_LIKELY( FD_ATOMIC_CAS( &pq->p.prod, prod, prod+1UL )==prod ) ) break;
  }
  FD_COMPILER_MFENCE();
  FD_VOLATILE( pq->ring[ prod & FD_ACCDB_PREFETCH_RING_MASK ] ) = acc_idx;
  return 1;
}

static void
batch_meta( fd_accdb_t *        accdb,
            fd_accdb_fork_id_t  fork_id,
            ulong               cnt,
            fd_pubkey_t const * pubkeys,
            ulong *             out_lamports,
            uint *              out_data_len,
            ulong *             out_name,
            uchar *             out_own,
            ulong               prefetch_sz ) {
  if( FD_UNLIKELY( !cnt ) ) return;

  int ws_was_open = accdb->ws_open;
  int ws_mode     = accdb->ws ? ws_enter( accdb, fork_id ) : 0;

  int               epoch_open      = 0;
  uint              root_generation = 0U;
  fd_accdb_fork_t * fork            = &accdb->fork_pool[ fork_id.val ];
  ulong             seed            = accdb->shmem->seed;
  ulong             mask            = accdb->shmem->chain_cnt-1UL;

  uint  map_idx[ FD_ACCDB_MAX_ACQUIRE_CNT ];
  uint  acc    [ FD_ACCDB_MAX_ACQUIRE_CNT ];
  uchar ws_hit [ FD_ACCDB_MAX_ACQUIRE_CNT ];

  for( ulong off=0UL; off<cnt; off+=FD_ACCDB_MAX_ACQUIRE_CNT ) {
    ulong n       = fd_ulong_min( cnt-off, FD_ACCDB_MAX_ACQUIRE_CNT );
    ulong db_need = 0UL;

    if( FD_LIKELY( ws_mode==1 ) ) {
      fd_wavestate_t *   ws  = accdb->ws;
      fd_wavestate_cur_t cur = accdb->ws_cur;
      for( ulong i=0UL; i<n; i++ ) {
        ws_hit[ i ] = 0;
        uint r = fd_wavestate_find( ws, pubkeys[ off+i ].uc );
        if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL ) ) { db_need++; continue; }
        fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
        while( FD_LIKELY( ws_unlocked( rec, cur ) ) ) {
          ulong v = FD_VOLATILE_CONST( rec->ver );
          if( FD_UNLIKELY( v & FD_WAVESTATE_VER_LOCK ) ) continue;
          FD_COMPILER_MFENCE();
          ushort era      = rec->era;
          uint   step     = rec->step;
          ulong  lamports = rec->lamports;
          uint   data_len = lamports ? rec->data_len : 0U;
          uint   line     = rec->line;
          int    own      = ( step==cur.step );
          ulong  name     = out_name ? ws_name_of( ws, r, v, lamports, own ) : 0UL;
          int    same_key = !memcmp( rec->key, pubkeys[ off+i ].uc, 32UL );
          FD_COMPILER_MFENCE();
          if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver )!=v ) ) continue;
          if( FD_LIKELY( era==cur.era && same_key &&
                         ( !lamports || !data_len || line!=FD_WAVESTATE_REC_NOLINE ) ) ) {
            if( out_lamports ) out_lamports[ off+i ] = lamports;
            if( out_data_len ) out_data_len[ off+i ] = data_len;
            if( out_name     ) { out_name[ off+i ] = name; out_own[ off+i ] = (uchar)own; }
            if( prefetch_sz && lamports && data_len && line!=FD_WAVESTATE_REC_NOLINE ) {
              uchar const * l  = (uchar const *)line_at( accdb, line );
              ulong         sz = sizeof(fd_accdb_cache_line_t)+fd_ulong_min( (ulong)data_len, prefetch_sz );
              for( ulong b=0UL; b<sz; b+=64UL ) __builtin_prefetch( l+b, 0, 3 );
            }
            ws_hit[ i ] = 1;
          }
          break;
        }
        if( FD_UNLIKELY( !ws_hit[ i ] ) ) db_need++;
      }
    } else {
      memset( ws_hit, 0, n );
      db_need = n;
    }

    if( FD_LIKELY( !db_need ) ) continue;

    /* The WaveState bracket suffices for hits.  Publish once, before
       the first access to the index, and keep it across later batches. */
    if( !epoch_open ) {
      FD_COMPILER_MFENCE();
      FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
      FD_HW_MFENCE();
      root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
      epoch_open = 1;
    }

    for( ulong i=0UL; i<n; i++ ) {
      if( ws_hit[ i ] ) continue;
      map_idx[ i ] = (uint)( fd_hash32( pubkeys[ off+i ].uc, seed ) & mask );
      __builtin_prefetch( &accdb->acc_map[ map_idx[ i ] ], 0, 3 );
    }
    for( ulong i=0UL; i<n; i++ ) {
      if( ws_hit[ i ] ) continue;
      acc[ i ] = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
      if( FD_LIKELY( acc[ i ]!=UINT_MAX ) ) __builtin_prefetch( &accdb->acc_pool[ acc[ i ] ], 0, 3 );
    }
    for( ulong i=0UL; i<n; i++ ) {
      if( ws_hit[ i ] ) continue;
      uchar const * pk = pubkeys[ off+i ].uc;
      uint          a  = acc[ i ];
      while( a!=UINT_MAX ) {
        fd_accdb_accmeta_t const * m    = &accdb->acc_pool[ a ];
        uint                       next = FD_VOLATILE_CONST( m->map.next );
        if( FD_LIKELY( !memcmp( pk, m->key.pubkey, 32UL ) &&
                       ( m->key.generation<=root_generation ||
                         fd_accdb_acc_fork_id( m )==fork_id.val ||
                         descends_set_test( fork->descends, fd_accdb_acc_fork_id( m ) ) ) ) ) break;
        if( FD_UNLIKELY( fd_accdb_acc_unlinked( m ) ) ) {
          a = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
          continue;
        }
        a = next;
      }
      ulong lamports = 0UL;
      uint  data_len = 0U;
      ulong name     = FD_ACCDB_NAME_NONE;
      int   own      = 0;
      if( FD_LIKELY( a!=UINT_MAX ) ) {
        fd_accdb_accmeta_t const * m = &accdb->acc_pool[ a ];
        if( out_name ) name = name_of( accdb, fork, a, &own );
        lamports = FD_VOLATILE_CONST( m->lamports );
        if( FD_LIKELY( lamports ) ) data_len = FD_ACCDB_SIZE_DATA( FD_VOLATILE_CONST( m->executable_size ) );
        if( prefetch_sz ) {
          /* The line can be given to another account at any time.  It is
             only prefetched, never read, so that does not matter. */
          ulong d  = FD_VOLATILE_CONST( m->data );
          uint  es = FD_ACCDB_DATA_ES( d );
          if( FD_LIKELY( FD_ACCDB_SIZE_CACHE_VALID( es ) ) ) {
            uchar const * l  = (uchar const *)line_at( accdb, FD_ACCDB_DATA_CIDX( d ) );
            ulong         sz = sizeof(fd_accdb_cache_line_t)+fd_ulong_min( (ulong)data_len, prefetch_sz );
            for( ulong b=0UL; b<sz; b+=64UL ) __builtin_prefetch( l+b, 0, 3 );
          } else if( FD_LIKELY( !FD_ACCDB_SIZE_UNLINKED( es ) && lamports &&
                                m->key.generation<=root_generation &&
                                FD_ACCDB_OFF_CLEAN( fd_accdb_acc_offset( m ) ) ) ) {
            if( prefetch_enqueue( accdb, a ) ) cache_free_ring( accdb );
          }
        }
      }
      if( out_lamports ) out_lamports[ off+i ] = lamports;
      if( out_data_len ) out_data_len[ off+i ] = data_len;
      if( out_name     ) { out_name[ off+i ] = name; out_own[ off+i ] = (uchar)own; }
    }
  }

  if( epoch_open ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  }
  if( ws_mode && !ws_was_open ) ws_exit( accdb );
}

void
fd_accdb_read_batch_meta( fd_accdb_t *        accdb,
                          fd_accdb_fork_id_t  fork_id,
                          ulong               cnt,
                          fd_pubkey_t const * pubkeys,
                          ulong *             out_lamports,
                          uint *              out_data_len ) {
  batch_meta( accdb, fork_id, cnt, pubkeys, out_lamports, out_data_len, NULL, NULL, 0UL );
}

void
fd_accdb_names( fd_accdb_t *        accdb,
                fd_accdb_fork_id_t  fork_id,
                ulong               cnt,
                fd_pubkey_t const * pubkeys,
                ulong *             out_name,
                uchar *             out_own ) {
  batch_meta( accdb, fork_id, cnt, pubkeys, NULL, NULL, out_name, out_own, 0UL );
}

void
fd_accdb_prefetch( fd_accdb_t *        accdb,
                   fd_accdb_fork_id_t  fork_id,
                   ulong               cnt,
                   fd_pubkey_t const * pubkeys ) {
  batch_meta( accdb, fork_id, cnt, pubkeys, NULL, NULL, NULL, NULL, 1024UL );
}

ulong
fd_accdb_prefetch_cold( fd_accdb_t *        accdb,
                        fd_accdb_fork_id_t  fork_id,
                        ulong               cnt,
                        fd_pubkey_t const * pubkeys ) {
  if( FD_UNLIKELY( !accdb || !cnt || !pubkeys ) ) return 0UL;
  if( FD_UNLIKELY( FD_VOLATILE_CONST( accdb->shmem->snapshot_loading ) ) ) return 0UL;

  /* Publish epoch so accmetas stay live while we walk map chains */
  int publish_epoch = FD_VOLATILE_CONST( *accdb->my_epoch_slot )==ULONG_MAX;
  if( FD_LIKELY( publish_epoch ) ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
    FD_HW_MFENCE();
  }

  uint              root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();
  fd_accdb_fork_t * fork            = fork_id.val<accdb->shmem->max_live_slots ? &accdb->fork_pool[ fork_id.val ] : NULL;
  ulong             seed            = accdb->shmem->seed;
  ulong             mask            = accdb->shmem->chain_cnt-1UL;
  ulong             enqueued        = 0UL;

  uint map_idx[ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
  uint acc    [ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];

  for( ulong off=0UL; off<cnt; off+=FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ) {
    ulong n = fd_ulong_min( cnt-off, FD_ACCDB_MAX_TX_ACCOUNT_LOCKS );
    for( ulong i=0UL; i<n; i++ ) {
      map_idx[ i ] = (uint)( fd_hash32( pubkeys[ off+i ].uc, seed ) & mask );
      __builtin_prefetch( &accdb->acc_map[ map_idx[ i ] ], 0, 3 );
    }
    for( ulong i=0UL; i<n; i++ ) {
      acc[ i ] = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
      if( FD_LIKELY( acc[ i ]!=UINT_MAX ) ) __builtin_prefetch( &accdb->acc_pool[ acc[ i ] ], 0, 3 );
    }
    for( ulong i=0UL; i<n; i++ ) {
      uchar const * pk = pubkeys[ off+i ].uc;
      uint          a  = acc[ i ];
      while( a!=UINT_MAX ) {
        fd_accdb_accmeta_t const * m    = &accdb->acc_pool[ a ];
        uint                       next = FD_VOLATILE_CONST( m->map.next );
        if( FD_LIKELY( !memcmp( pk, m->key.pubkey, 32UL ) &&
                       ( m->key.generation<=root_generation ||
                         ( fork && ( fd_accdb_acc_fork_id( m )==fork_id.val ||
                                     descends_set_test( fork->descends, fd_accdb_acc_fork_id( m ) ) ) ) ) ) ) break;
        if( FD_UNLIKELY( fd_accdb_acc_unlinked( m ) ) ) {
          a = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
          continue;
        }
        a = next;
      }
      if( FD_UNLIKELY( a==UINT_MAX ) ) continue;
      fd_accdb_accmeta_t const * m = &accdb->acc_pool[ a ];
      if( FD_UNLIKELY( m->key.generation>root_generation ) ) continue;
      ulong d  = FD_VOLATILE_CONST( m->data );
      uint  es = FD_ACCDB_DATA_ES( d );
      if( FD_LIKELY( FD_ACCDB_SIZE_CACHE_VALID( es ) || FD_ACCDB_SIZE_UNLINKED( es ) ) ) continue;
      if( FD_UNLIKELY( !FD_VOLATILE_CONST( m->lamports ) ) ) continue;
      if( FD_UNLIKELY( !FD_ACCDB_OFF_CLEAN( fd_accdb_acc_offset( m ) ) ) ) continue;
      enqueued += (ulong)prefetch_enqueue( accdb, a );
    }
  }

  if( FD_LIKELY( publish_epoch ) ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  }
  if( FD_UNLIKELY( enqueued ) ) cache_free_ring( accdb );
  return enqueued;
}

/* prefetch_line_alloc allocates a cache line for off-thread prefetch
   without starving reservation-tracked classes or setting hungry flags. */

static uint
prefetch_line_alloc( fd_accdb_t * accdb,
                     ulong        c ) {
  accdb_sync_reset( accdb );
  fd_accdb_shmem_t * shmem = accdb->shmem;
  ulong used = FD_VOLATILE_CONST( shmem->cache_class_used[ c ].val );
  if( FD_UNLIKELY( used!=ULONG_MAX &&
                   used+shmem->cache_free_low_water[ c ]>=shmem->cache_class_max[ c ] ) ) {
    return FD_ACCDB_ACC_CIDX_INVAL;
  }
  while( accdb->stash_cnt[ c ] ) {
    uint cidx = accdb->stash[ c ][ --accdb->stash_cnt[ c ] ];
    if( FD_LIKELY( line_grab( line_at( accdb, cidx ) ) ) ) return cidx;
  }
  uint  batch[ RECLAIM_MAX ];
  ulong want = fd_accdb_cache_slot_sz[ c ]<RECLAIM_LARGE_SZ ? RECLAIM_FG : 1UL;
  ulong n    = line_spare( accdb, c, want, batch );
  if( !n ) n = line_reclaim( accdb, c, RECLAIM_MAX, want, batch, 1 );
  if( FD_UNLIKELY( !n ) ) return FD_ACCDB_ACC_CIDX_INVAL;
  for( ulong k=1UL; k<n; k++ ) line_free( accdb, batch[ k ] );
  return batch[ 0 ];
}

#define PREFETCH_BATCH_MAX (32UL)

/* background_prefetch drains up to PREFETCH_BATCH_MAX cold rooted
   accounts from shmem->prefetch_q on the accdb tile, issues parallel
   POSIX_FADV_WILLNEED across the batch, binds cache lines via CAS, and
   loads them off-thread with l->hot = 2 so coming-block lines survive
   two CLOCK sweeps. */

static void
background_prefetch( fd_accdb_t * accdb,
                     int *        charge_busy ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  if( FD_UNLIKELY( accdb->fd<0 || FD_VOLATILE_CONST( shmem->snapshot_loading ) ) ) return;

  fd_accdb_prefetch_q_t * pq   = &shmem->prefetch_q;
  ulong                   cons = pq->c.cons;
  ulong                   prod = FD_VOLATILE_CONST( pq->p.prod );
  if( FD_LIKELY( cons==prod ) ) return;

  uint  popped[ PREFETCH_BATCH_MAX ];
  ulong pop_cnt = 0UL;
  while( pop_cnt<PREFETCH_BATCH_MAX && cons<prod ) {
    uint idx = FD_VOLATILE_CONST( pq->ring[ cons & FD_ACCDB_PREFETCH_RING_MASK ] );
    if( FD_UNLIKELY( idx==UINT_MAX ) ) break; /* producer mid-publish */
    FD_VOLATILE( pq->ring[ cons & FD_ACCDB_PREFETCH_RING_MASK ] ) = UINT_MAX;
    cons++;
    ulong b = (ulong)idx & ( FD_ACCDB_PREFETCH_DEDUP_N-1UL );
    FD_ATOMIC_FETCH_AND_AND( &pq->dedup[ b>>6 ], ~( 1UL<<( b&63UL ) ) );
    popped[ pop_cnt++ ] = idx;
  }
  FD_COMPILER_MFENCE();
  FD_VOLATILE( pq->c.cons ) = cons;
  if( FD_UNLIKELY( !pop_cnt ) ) return;

  *charge_busy = 1;

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( shmem->epoch );
  FD_HW_MFENCE();

  ushort root_val = FD_VOLATILE_CONST( shmem->root_fork_id.val );
  if( FD_UNLIKELY( root_val==USHORT_MAX ) ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
    return;
  }
  uint root_generation = accdb->fork_pool[ root_val ].shmem->generation;
  FD_COMPILER_MFENCE();

  /* Pass 1: filter rooted cold accounts and submit parallel WILLNEED hints */
  uint  todo[ PREFETCH_BATCH_MAX ];
  ulong todo_cnt = 0UL;
  for( ulong i=0UL; i<pop_cnt; i++ ) {
    uint idx = popped[ i ];
    if( FD_UNLIKELY( idx>=shmem->max_accounts ) ) continue;
    fd_accdb_accmeta_t const * m = &accdb->acc_pool[ idx ];
    if( FD_UNLIKELY( m->key.generation>root_generation ) ) continue;
    ulong d  = FD_VOLATILE_CONST( m->data );
    uint  es = FD_ACCDB_DATA_ES( d );
    if( FD_UNLIKELY( FD_ACCDB_SIZE_UNLINKED( es ) || FD_ACCDB_SIZE_CACHE_VALID( es ) ) ) continue;
    if( FD_UNLIKELY( !FD_VOLATILE_CONST( m->lamports ) ) ) continue;
    ulong off = fd_accdb_acc_offset( m );
    if( FD_UNLIKELY( !FD_ACCDB_OFF_CLEAN( off ) ) ) continue;
    ulong n = FD_ACCDB_SIZE_DATA( es );
    ulong c = fd_accdb_cache_class( n );
    ulong used = FD_VOLATILE_CONST( shmem->cache_class_used[ c ].val );
    if( FD_UNLIKELY( used!=ULONG_MAX &&
                     used+shmem->cache_free_low_water[ c ]>=shmem->cache_class_max[ c ] ) ) continue;
    fadvise_willneed( accdb, off+offsetof( fd_accdb_disk_meta_t, owner ), 32UL+n );
    todo[ todo_cnt++ ] = idx;
  }

  /* Pass 2: bind each cold account via CAS and load into hot=2 cache line */
  for( ulong i=0UL; i<todo_cnt; i++ ) {
    uint                 idx = todo[ i ];
    fd_accdb_accmeta_t * m   = &accdb->acc_pool[ idx ];
    if( FD_UNLIKELY( m->key.generation>root_generation ) ) continue;
    ulong d  = FD_VOLATILE_CONST( m->data );
    uint  es = FD_ACCDB_DATA_ES( d );
    if( FD_UNLIKELY( FD_ACCDB_SIZE_UNLINKED( es ) || FD_ACCDB_SIZE_CACHE_VALID( es ) ) ) continue;
    if( FD_UNLIKELY( !FD_VOLATILE_CONST( m->lamports ) ) ) continue;
    if( FD_UNLIKELY( !FD_ACCDB_OFF_CLEAN( fd_accdb_acc_offset( m ) ) ) ) continue;
    ulong c = fd_accdb_cache_class( FD_ACCDB_SIZE_DATA( es ) );
    uint  L = prefetch_line_alloc( accdb, c );
    if( FD_UNLIKELY( L==FD_ACCDB_ACC_CIDX_INVAL ) ) continue;
    fd_racesan_hook( "accdb_prefetch:pre_publish" );
    if( FD_LIKELY( FD_ATOMIC_CAS( &m->data, d, FD_ACCDB_DATA( L, es | FD_ACCDB_SIZE_CACHE_VALID_BIT ) )==d ) ) {
      cold_load_inner( accdb, idx, L, 1 );
    } else {
      line_free( accdb, L );
    }
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
}

/* background_preevict (the accdb tile) refills a class's free lines up
   to its target, as hints in the joins' rings.  It runs when the class
   drops below low water or a join ran out, and visits at most
   PREEVICT_TICK_BUDGET lines and reads about PREEVICT_SCAN_BUDGET
   hazard entries per class per call.  force (tests) sweeps
   every class eight times. */

#define PREEVICT_TICK_BUDGET (1024UL)

/* PREEVICT_SCAN_BUDGET bounds the hazard entries one pass reads per
   class: each CLOCK batch scans every join's list, so long lists (big
   bundles) get fewer batches per pass. */
#define PREEVICT_SCAN_BUDGET (4096UL)

static void
background_preevict( fd_accdb_t * accdb,
                     int *        charge_busy,
                     int          force ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  if( FD_LIKELY( !force ) ) {
    long now = fd_tickcount();
    if( FD_LIKELY( now-accdb->preevict_ticks<accdb->preevict_interval ) ) {
      *charge_busy |= accdb->preevict_pending;
      return;
    }
    accdb->preevict_ticks   = now;
    accdb->preevict_pending = 0;
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( shmem->epoch );
  FD_HW_MFENCE(); /* StoreLoad: victims' accmetas are read until their records publish, and pairs with fd_accdb_reset */

  if( FD_UNLIKELY( !force && FD_VOLATILE_CONST( shmem->root_fork_id.val )==USHORT_MAX ) ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
    return;
  }

  ulong joiner_cnt = fd_ulong_min( FD_VOLATILE_CONST( shmem->joiner_cnt ), FD_ACCDB_MAX_JOINERS );

  /* Batches per class this pass: a scan costs about every list's length */
  ulong hz_len = joiner_cnt;
  for( ulong j=0UL; j<joiner_cnt; j++ ) hz_len += fd_ulong_min( FD_VOLATILE_CONST( shmem->cache_hazard[ j ].cnt ), FD_ACCDB_HAZARD_MAX );
  ulong scan_max = fd_ulong_max( 1UL, PREEVICT_SCAN_BUDGET/hz_len );

  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    ulong max_c = shmem->cache_class_max[ c ];

    /* Tests: free everything */
    if( FD_UNLIKELY( force ) ) {
      for( ulong budget=8UL*max_c; budget; ) {
        uint  got[ RECLAIM_MAX ];
        ulong visit = fd_ulong_min( budget, 2UL*RECLAIM_MAX );
        ulong n     = line_reclaim( accdb, c, visit, RECLAIM_MAX, got, 1 );
        budget -= visit;
        for( ulong k=0UL; k<n; k++ ) line_free( accdb, got[ k ] );
      }
      continue;
    }

    /* Count free lines and demand */
    ulong have  [ FD_ACCDB_MAX_JOINERS ];   /* untaken hints (never less than this) */
    uchar active[ FD_ACCDB_MAX_JOINERS ];   /* the join allocates in class c */
    ulong free_c = max_c - fd_ulong_min( __atomic_load_n( &shmem->cache_class_init[ c ].val, __ATOMIC_ACQUIRE ), max_c );
    ulong hungry = 0UL;
    for( ulong j=0UL; j<joiner_cnt; j++ ) {
      fd_accdb_ring_t * r = &shmem->cache_ring[ j ][ c ];
      have  [ j ] = fd_ulong_min( r->p.prod - FD_VOLATILE_CONST( r->c.cons ), FD_ACCDB_RING_N );
      active[ j ] = (uchar)( FD_VOLATILE_CONST( r->c.cons ) || FD_VOLATILE_CONST( r->p.hungry ) );
      free_c += have[ j ];
      hungry += !!FD_VOLATILE_CONST( r->p.hungry );
    }

    /* Decide how many to free, capped by the rings' room */
    if( FD_LIKELY( free_c>=shmem->cache_free_low_water[ c ] && !hungry ) ) continue;
    *charge_busy = 1;
    ulong want   = fd_ulong_sat_sub( shmem->cache_free_target[ c ], free_c ) +
                   hungry*( fd_accdb_cache_slot_sz[ c ]<RECLAIM_LARGE_SZ ? RECLAIM_MAX : HUNGRY_LARGE );
    ulong room   = 0UL;   /* a line freed past the rings' room would be invisible to the next count */
    for( ulong j=0UL; j<joiner_cnt; j++ ) room += active[ j ] ? FD_ACCDB_RING_N-have[ j ] : 0UL;
    want = fd_ulong_min( want, room );

    /* Reclaim in batches, handing each line to the neediest ring */
    ulong budget    = PREEVICT_TICK_BUDGET;
    ulong scans     = scan_max;
    ulong batch     = fd_accdb_cache_slot_sz[ c ]<RECLAIM_LARGE_SZ ? RECLAIM_MAX : 1UL;
    int   taken_any = 0;
    while( want && budget && scans-- ) {
      uint  got[ RECLAIM_MAX ];
      ulong n = line_spare( accdb, c, fd_ulong_min( want, batch ), got );
      if( !n ) {
        ulong visit = fd_ulong_min( budget, 2UL*RECLAIM_MAX );
        n       = line_reclaim( accdb, c, visit, fd_ulong_min( want, batch ), got, 1 );
        budget -= visit;
      }
      want -= n;
      taken_any |= !!n;
      for( ulong k=0UL; k<n; k++ ) {
        ulong best = ULONG_MAX;
        for( ulong j=0UL; j<joiner_cnt; j++ ) {
          if( active[ j ] && have[ j ]<FD_ACCDB_RING_N && ( best==ULONG_MAX || have[ j ]<have[ best ] ) ) best = j;
        }
        fd_accdb_cache_line_t * l = line_at( accdb, got[ k ] );
        FD_COMPILER_MFENCE();  /* the take before the line is free */
        FD_VOLATILE( l->state ) = FD_ACCDB_LINE_FREE;
        if( FD_UNLIKELY( best==ULONG_MAX ) ) continue;  /* unhinted: CLOCK takes it */
        fd_accdb_ring_t * r = &shmem->cache_ring[ best ][ c ];
        fd_racesan_hook( "accdb_preevict:pre_push" );
        FD_COMPILER_MFENCE();  /* free before its slot */
        FD_VOLATILE( r->e[ r->p.prod%FD_ACCDB_RING_N ] ) = got[ k ];
        r->p.prod++;
        have[ best ]++;
      }
    }

    /* Answer the hungry joins that got lines.  Stay busy if the budget
       ran out, or one is still hungry. */
    if( FD_UNLIKELY( want && taken_any ) ) accdb->preevict_pending = 1;
    for( ulong j=0UL; j<joiner_cnt; j++ ) {
      fd_accdb_ring_t * r = &shmem->cache_ring[ j ][ c ];
      if( FD_LIKELY( !FD_VOLATILE_CONST( r->p.hungry ) ) ) continue;
      if( have[ j ] ) FD_VOLATILE( r->p.hungry ) = 0UL;
      else            accdb->preevict_pending = 1;
    }
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
}

int
fd_accdb_snapshot_write_batch( fd_accdb_t *        accdb,
                               fd_accdb_fork_id_t  fork_id,
                               ulong               cnt,
                               uchar const * const pubkeys[],
                               ulong  const        slots[],
                               ulong  const        lamports[],
                               ulong  const        data_lens[],
                               int    const        executables[],
                               ulong  const        file_offsets[],
                               ulong *             accounts_ignored,
                               ulong *             accounts_replaced,
                               ulong *             accounts_loaded,
                               ulong *             out_replaced_lamports,
                               ulong *             out_ignored_lamports,
                               uchar *             results ) {
#define CHAIN_LOCKED (UINT_MAX-1U)

  FD_TEST( cnt>0UL && cnt<=FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX );

  int incremental = fork_id.val!=USHORT_MAX;

  fd_accdb_fork_t * fork     = NULL;
  uint              fork_gen = 0U;
  if( FD_UNLIKELY( incremental ) ) {
    fork     = &accdb->fork_pool[ fork_id.val ];
    fork_gen = fork->shmem->generation;
  }

  ulong seed      = accdb->shmem->seed;
  ulong chain_msk = accdb->shmem->chain_cnt - 1UL;
  if( FD_UNLIKELY( !incremental && accdb->shmem->root_fork_id.val==USHORT_MAX ) ) {
    FD_LOG_ERR(( "snapshot_write_batch called without a root fork attached" ));
  }
  uint  gen       = incremental ? 0U : accdb->fork_pool[ accdb->shmem->root_fork_id.val ].shmem->generation;

  ulong ignored           = 0UL;
  ulong replaced          = 0UL;
  ulong loaded            = 0UL;
  ulong cross_replaced    = 0UL; /* cross-fork overrides (subset of replaced) */
  ulong replaced_lamports = 0UL;
  ulong ignored_lamports  = 0UL;
  int   result            = 0;

  /* Snapshot slots are stored in the 32-bit cache_idx scratch field
     during loading.  Reject anything that would truncate. */
  for( ulong i=0UL; i<cnt; i++ ) {
    if( FD_UNLIKELY( slots[ i ]>UINT_MAX ) ) FD_LOG_ERR(( "snapshot slot %lu exceeds 2^32-1, accdb format must be widened", slots[ i ] ));
  }

  /* Phase 1: compute hashes and prefetch chain heads. */

  ulong hashes[ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  for( ulong i=0UL; i<cnt; i++ ) {
    hashes[ i ] = fd_hash32( pubkeys[ i ], seed ) & chain_msk;
    __builtin_prefetch( &accdb->acc_map[ hashes[ i ] ], 1, 1 );
  }

  /* Phase 1b: reject same-slot duplicate pubkeys. */

  for( ulong i=1UL; i<cnt; i++ ) {
    for( ulong j=0UL; j<i; j++ ) {
      if( FD_UNLIKELY( hashes[ j ]==hashes[ i ] && slots[ j ]==slots[ i ] &&
                       !memcmp( pubkeys[ j ], pubkeys[ i ], 32UL ) ) ) {
        FD_LOG_WARNING(( "corrupt snapshot: duplicate pubkey within a single batch (entries %lu and %lu, slots %lu and %lu)", j, i, slots[ j ], slots[ i ] ));
        return -1;
      }
    }
  }

  fd_accdb_accmeta_t * acquired[ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  if( FD_UNLIKELY( !acc_pool_acquire_batch( accdb->acc_pool_join, cnt, acquired ) ) ) {
    FD_LOG_ERR(( "accounts database ran out of space during snapshot loading, increase [accounts.max_accounts], current value is %lu", acc_pool_ele_max( accdb->acc_pool_join ) ));
  }

  /* Phase 1c: prefetch acquired accmetas for write (RFO) and
     speculatively prefetch the first chain node of non-empty buckets
     before Phase 2 serializes on per-chain CAS locks.  Valid pool
     indices are < max_accounts < UINT_MAX, so both empty (UINT_MAX)
     and locked (CHAIN_LOCKED) buckets fail h<CHAIN_LOCKED. */
  for( ulong i=0UL; i<cnt; i++ ) {
    __builtin_prefetch( acquired[ i ], 1, 1 );
    uint h = FD_VOLATILE_CONST( accdb->acc_map[ hashes[ i ] ] );
    if( h<CHAIN_LOCKED ) {
      __builtin_prefetch( &accdb->acc_pool[ h ], 0, 1 );
    }
  }

  /* Phase 2: walk and commit under the account chain lock. */

  ulong used_bytes_added   = 0UL;
  ulong used_bytes_removed = 0UL;
  ulong acquired_used      = 0UL;

  for( ulong i=0UL; i<cnt; i++ ) {
    FD_TEST( lamports[ i ] || !data_lens[ i ] );
    ulong entry_sz = sizeof(fd_accdb_disk_meta_t)+data_lens[ i ];
    int   skip     = 0;

    uint chain_head;
    for(;;) {
      chain_head = FD_VOLATILE_CONST( accdb->acc_map[ hashes[ i ] ] );
      if( FD_UNLIKELY( chain_head==CHAIN_LOCKED ) ) {
        FD_SPIN_PAUSE();
        continue;
      }
      if( FD_LIKELY( FD_ATOMIC_CAS( &accdb->acc_map[ hashes[ i ] ], chain_head, CHAIN_LOCKED )==chain_head ) ) {
        break;
      }
      FD_SPIN_PAUSE();
    }

    fd_accdb_accmeta_t * existing       = NULL;
    fd_accdb_accmeta_t * cross_existing = NULL; /* cross-fork dup (incremental only) */
    uint next_acc = chain_head;
    while( next_acc!=UINT_MAX ) {
      fd_accdb_accmeta_t * candidate = &accdb->acc_pool[ next_acc ];
      uint                 cand_next = FD_VOLATILE_CONST( candidate->map.next );

      if( FD_LIKELY( cand_next!=UINT_MAX ) ) {
        __builtin_prefetch( &accdb->acc_pool[ cand_next ], 0, 1 );
      }

      if( FD_UNLIKELY( !memcmp( pubkeys[ i ], candidate->key.pubkey, 32UL ) ) ) {
        if( FD_LIKELY( (ulong)candidate->cache_idx>slots[ i ] ) ) {
          skip = 1;
        } else if( FD_UNLIKELY( (ulong)candidate->cache_idx==slots[ i ] ) ) {
          FD_LOG_WARNING(( "corrupt snapshot: duplicate account at slot %lu", slots[ i ] ));
          FD_COMPILER_MFENCE();
          FD_VOLATILE( accdb->acc_map[ hashes[ i ] ] ) = chain_head;
          result = -1;
          goto fini;
        } else if( FD_UNLIKELY( incremental ) && candidate->key.generation!=fork_gen ) {
          cross_existing = candidate;
        } else {
          existing = candidate;
        }
        break;
      }
      if( FD_UNLIKELY( fd_accdb_acc_unlinked( candidate ) ) ) { next_acc = chain_head; continue; }
      next_acc = cand_next;
    }

    if( FD_UNLIKELY( skip ) ) {
      results[ i ] = FD_ACCDB_SNAPSHOT_WRITE_IGNORED;
      FD_COMPILER_MFENCE();
      FD_VOLATILE( accdb->acc_map[ hashes[ i ] ] ) = chain_head;
      fd_accdb_shmem_bytes_freed( accdb->shmem, file_offsets[ i ], entry_sz );
      ignored_lamports  += lamports[ i ];
      ignored++;
      continue;
    }

    fd_accdb_accmeta_t * accmeta;
    uint new_head = chain_head;

    fd_accdb_accmeta_t const * prev = existing ? existing : cross_existing;
    if( !prev || !prev->lamports ) results[ i ] = FD_ACCDB_SNAPSHOT_WRITE_LOADED;
    else if( cross_existing )      results[ i ] = FD_ACCDB_SNAPSHOT_WRITE_REPLACED_CROSS;
    else                           results[ i ] = FD_ACCDB_SNAPSHOT_WRITE_REPLACED;

    if( FD_UNLIKELY( existing ) ) {
      accmeta = existing;
      ulong old_sz = sizeof(fd_accdb_disk_meta_t) + FD_ACCDB_SIZE_DATA( accmeta->executable_size );
      fd_accdb_shmem_bytes_freed( accdb->shmem, fd_accdb_acc_offset( accmeta ), old_sz );
      used_bytes_removed += old_sz;
      replaced_lamports += accmeta->lamports;
      replaced++;
    } else {
      accmeta = acquired[ acquired_used++ ];

      uint acc_idx = (uint)acc_pool_idx( accdb->acc_pool_join, accmeta );

      fd_memcpy( accmeta->key.pubkey, pubkeys[ i ], 32UL );
      accmeta->key.generation = incremental ? fork_gen : gen;
      accmeta->map.next = chain_head;
      new_head = acc_idx;

      if( FD_UNLIKELY( incremental ) ) {
        fork_list_append( accdb, fork->shmem, acc_idx );
      }

      if( FD_UNLIKELY( cross_existing ) ) {
        replaced_lamports += cross_existing->lamports;
        replaced++;
        cross_replaced++;
      } else {
        loaded++;
      }
    }

    accmeta->cache_idx       = (uint)slots[ i ];
    accmeta->lamports        = lamports[ i ];
    accmeta->executable_size = FD_ACCDB_SIZE_PACK( (uint)data_lens[ i ], executables[ i ] );
    ulong file_off           = file_offsets[ i ];
    accmeta->offset_fork     = incremental ? fd_accdb_acc_pack_offset_fork( file_off, fork_id.val ) : file_off;

    FD_COMPILER_MFENCE();
    FD_VOLATILE( accdb->acc_map[ hashes[ i ] ] ) = new_head;

    used_bytes_added += entry_sz;
  }

fini:
  for( ulong i=acquired_used; i<cnt; i++ ) {
    acc_pool_release( accdb->acc_pool_join, acquired[ i ] );
  }

  accdb->write_stats.disk_used_added      += used_bytes_added;
  accdb->write_stats.disk_used_removed    += used_bytes_removed;
  accdb->write_stats.accounts_total_added += loaded + cross_replaced;

  *accounts_ignored      = ignored;
  *accounts_replaced     = replaced;
  *accounts_loaded       = loaded;
  *out_replaced_lamports = replaced_lamports;
  *out_ignored_lamports  = ignored_lamports;

  return result;

#undef CHAIN_LOCKED
}

static void
delta_reset( fd_accdb_t * accdb ) {
  if( !accdb->shmem->delta.head ) return; /* clean */
  uint * chains    = accdb->delta.chains;
  ulong  chain_cnt = accdb->shmem->delta.chain_cnt;
  for( ulong i=0UL; i<chain_cnt; i++ ) chains[ i ] = UINT_MAX;
  accdb->shmem->delta.head = 0UL;
}

static int
delta_is_valid( fd_accdb_shmem_t const * accdb ) {
  return accdb->delta.head < accdb->delta.ele_max;
}

void
fd_accdb_background( fd_accdb_t * accdb,
                     int *        charge_busy ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;

  ulong * snap_sync_p = &shmem->snapshot_sync;
  ulong   snap_sync   = fd_accdb_snapshot_sync_state( snap_sync_p );

  /* The batch a pass retires is usually free to release right away
     (no reader mid-epoch).  A held batch keeps the tile busy, so it
     does not park with it.  A call that applies requests does nothing
     else, as before: single-threaded joins without a compaction buffer
     call it once after a purge. */
  int requests = background_requests( accdb );
  if( FD_UNLIKELY( !background_release( accdb ) ) ) *charge_busy = 1;
  if( FD_UNLIKELY( requests ) ) {
    *charge_busy = 1;
    return;
  }

  if( FD_UNLIKELY( snap_sync!=FD_ACCDB_SNAPSHOT_SYNC_IDLE ) ) {
    switch( snap_sync ) {
    case FD_ACCDB_SNAPSHOT_SYNC_RUNNING:
      /* while producing a snapshot, don't do compaction work */
      background_preevict( accdb, charge_busy, 0 );
      background_prefetch( accdb, charge_busy );
      return;
    case FD_ACCDB_SNAPSHOT_SYNC_DONE:
      fd_accdb_snapshot_sync_advance( snap_sync_p, FD_ACCDB_SNAPSHOT_SYNC_IDLE );
      break;
    case FD_ACCDB_SNAPSHOT_SYNC_START_FULL:
      FD_CHECK_CRIT( !FD_VOLATILE_CONST( shmem->snapshot_loading ),
                     "snapshot production requested during snapshot load" );
      delta_reset( accdb );
      fd_accdb_snapshot_sync_advance( snap_sync_p, FD_ACCDB_SNAPSHOT_SYNC_RUNNING );
      *charge_busy = 1;
      return;
    case FD_ACCDB_SNAPSHOT_SYNC_START_INCR:
      FD_CHECK_CRIT( !FD_VOLATILE_CONST( shmem->snapshot_loading ),
                     "snapshot production requested during snapshot load" );
      if( delta_is_valid( accdb->shmem ) ) {
        fd_accdb_snapshot_sync_advance( snap_sync_p, FD_ACCDB_SNAPSHOT_SYNC_RUNNING );
      } else {
        /* cannot produce incrementals because delta ran out of space,
           therefore don't know which accounts changed */
        fd_accdb_snapshot_sync_advance( snap_sync_p, FD_ACCDB_SNAPSHOT_SYNC_FAIL );
      }
      *charge_busy = 1;
      return;
    case FD_ACCDB_SNAPSHOT_SYNC_FAIL:
      /* wait for client to acknowledge */
      break;
    default:
      FD_LOG_CRIT(( "corrupt snapshot_sync state %lu", snap_sync ));
    }
  }

  background_preevict( accdb, charge_busy, 0 );
  background_prefetch( accdb, charge_busy );

  /* Keep one partition allocated ahead so a write head rotating into a
     new partition never waits on fallocate. */
  if( FD_UNLIKELY( FD_VOLATILE_CONST( shmem->partition_max )>=FD_VOLATILE_CONST( shmem->partition_fallocated ) &&
                   FD_VOLATILE_CONST( shmem->partition_fallocated )!=accdb->prealloc_failed_at ) ) {
    fd_spinlock_acquire( &shmem->grow_lock );
    ulong fallocated = shmem->partition_fallocated;
    int   grow       = fallocated<shmem->partition_cnt && FD_VOLATILE_CONST( shmem->partition_max )>=fallocated;
    int   err        = grow ? grow_locked( accdb, fallocated, 0, ULONG_MAX, 1 ) : 0;
    fd_spinlock_release( &shmem->grow_lock );
    if( FD_UNLIKELY( err ) ) {
      FD_LOG_WARNING(( "fallocate() failed (%d-%s) preallocating the accounts database beyond %lu GiB. "
                       "The validator will exit soon when the disk fills.",
                       err, fd_io_strerror( err ), fallocated*shmem->partition_sz/(1UL<<30UL) ));
      accdb->prealloc_failed_at = fallocated;
    } else if( FD_LIKELY( grow ) ) {
      *charge_busy = 1;
      return;
    }
  }

  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
    if( FD_UNLIKELY( accdb->carry_sz && k!=accdb->carry_layer ) ) continue; /* would overwrite the carried tail */
    background_compact( accdb, k, charge_busy );
  }
}

fd_accdb_shmem_metrics_t const *
fd_accdb_shmetrics( fd_accdb_t * accdb ) {
  return accdb->shmem->shmetrics;
}

fd_accdb_metrics_t const *
fd_accdb_metrics( fd_accdb_t * accdb ) {
  return accdb->metrics;
}

void
fd_accdb_cache_class_occupancy( fd_accdb_t * accdb,
                                ulong *      used,
                                ulong *      max,
                                ulong *      reserved ) {
  accdb_sync_reset( accdb );
  fd_accdb_shmem_t * shmem      = accdb->shmem;
  ulong              joiner_cnt = fd_ulong_min( FD_VOLATILE_CONST( shmem->joiner_cnt ), FD_ACCDB_MAX_JOINERS );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    /* Approximate, O(joins): lines ever taken, less the retired ones and
       the free hints in every join's ring and in our stash (FREE lines in
       other joins' stashes still count as used) */
    ulong cap  = shmem->cache_class_max[ c ];
    ulong live = fd_ulong_min( __atomic_load_n( &shmem->cache_class_init[ c ].val, __ATOMIC_ACQUIRE ), cap );
    live = fd_ulong_sat_sub( live, accdb->stash_cnt[ c ] );
    ulong got = FD_VOLATILE_CONST( shmem->cache_retired[ c ].got );
    FD_COMPILER_MFENCE();  /* got before put, which is never less */
    live = fd_ulong_sat_sub( live, FD_VOLATILE_CONST( shmem->cache_retired[ c ].put )-got );
    for( ulong j=0UL; j<joiner_cnt; j++ ) {
      fd_accdb_ring_t const * r = &shmem->cache_ring[ j ][ c ];
      live = fd_ulong_sat_sub( live, fd_ulong_min( FD_VOLATILE_CONST( r->p.prod )-FD_VOLATILE_CONST( r->c.cons ), FD_ACCDB_RING_N ) );
    }
    max [ c ] = cap;
    used[ c ] = live;
    ulong res = FD_VOLATILE_CONST( shmem->cache_class_used[ c ].val );
    if( res!=ULONG_MAX ) { /* in-flight reservations only, not idle credits */
      ulong idle = 0UL;
      for( ulong j=0UL; j<joiner_cnt; j++ ) idle += FD_VOLATILE_CONST( shmem->join_cred[ j ].val[ c ] );
      res = res>idle ? res-idle : 0UL;
    }
    reserved[ c ] = res;
  }
}

void
fd_accdb_cache_census( fd_accdb_t *        accdb,
                       fd_accdb_census_t * out ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  memset( out, 0, sizeof(*out) );

  /* The epoch keeps the accmetas from being reused while we look */
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( shmem->epoch );
  FD_HW_MFENCE();

  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    ulong max_c = shmem->cache_class_max[ c ];
    ulong cnt   = fd_ulong_min( __atomic_load_n( &shmem->cache_class_init[ c ].val, __ATOMIC_ACQUIRE ), max_c );
    out->free[ c ] = max_c-cnt;
    for( ulong i=0UL; i<cnt; i++ ) {
      if( FD_LIKELY( i+16UL<cnt ) ) __builtin_prefetch( cache_line( accdb, c, i+16UL ), 0, 3 );
      if( FD_LIKELY( i+ 8UL<cnt ) ) {
        uint ai = cache_line( accdb, c, i+8UL )->acc_idx;
        if( FD_LIKELY( ai!=UINT_MAX ) ) __builtin_prefetch( &accdb->acc_pool[ ai ], 0, 3 );
      }
      fd_accdb_cache_line_t const * l  = cache_line( accdb, c, i );
      uchar                         st = FD_VOLATILE_CONST( l->state );
      if( st==FD_ACCDB_LINE_FREE   ) { out->free[ c ]++; continue; }
      if( st!=FD_ACCDB_LINE_SHARED ) continue;
      uint  acc_idx = l->acc_idx;
      int   live;
      if( FD_UNLIKELY( acc_idx==UINT_MAX ) ) {
        live = !!FD_VOLATILE_CONST( l->pin_cnt );
      } else {
        ulong d  = FD_VOLATILE_CONST( accdb->acc_pool[ acc_idx ].data );
        uint  es = FD_ACCDB_DATA_ES( d );
        live = FD_ACCDB_SIZE_CACHE_VALID( es ) && !FD_ACCDB_SIZE_UNLINKED( es ) &&
               FD_ACCDB_DATA_CIDX( d )==FD_ACCDB_ACC_CIDX_PACK( c, i );
      }
      if( live ) out->live[ c ]++;
      else       out->dead[ c ]++;
    }
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
}

void
fd_accdb_set_preevict_interval( fd_accdb_t * accdb,
                                long         ticks ) {
  accdb->preevict_interval = ticks;
}

void
fd_accdb_cache_class_thresholds( fd_accdb_t * accdb,
                                 ulong *      free_target,
                                 ulong *      free_low_water ) {
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    free_target   [ c ] = accdb->shmem->cache_free_target   [ c ];
    free_low_water[ c ] = accdb->shmem->cache_free_low_water[ c ];
  }
}

#if FD_HAS_RACESAN

/* Force pre-eviction (ignore the rings' hunger and the budget) so a
   deterministic single-threaded test can exercise the writeback path
   without manufacturing real cache pressure.  Sweeps several times:
   CLOCK needs two visits to evict a recently-touched line (spend the
   hint, then evict). */
void
fd_accdb_debug_force_preevict( fd_accdb_t * accdb ) {
  for( ulong iter=0UL; iter<8UL; iter++ ) {
    int charge_busy = 0;
    background_preevict( accdb, &charge_busy, 1 );
  }
}

/* fd_accdb_debug_find_line finds the line the visible version of
   pubkey (the newest generation holding it) is bound to.  Returns 1
   and fills out_class/out_idx if it is cached. */

int
fd_accdb_debug_find_line( fd_accdb_t *  accdb,
                          uchar const * pubkey,
                          ulong *       out_class,
                          ulong *       out_idx ) {
  int  found    = 0;
  uint best_gen = 0U;
  ulong hash = fd_hash32( pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL);
  for( uint a=FD_VOLATILE_CONST( accdb->acc_map[ hash ] ); a!=UINT_MAX; a=FD_VOLATILE_CONST( accdb->acc_pool[ a ].map.next ) ) {
    fd_accdb_accmeta_t const * m = &accdb->acc_pool[ a ];
    ulong d = FD_VOLATILE_CONST( m->data );
    if( memcmp( m->key.pubkey, pubkey, 32UL ) || !FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) ) continue;
    if( found && m->key.generation<best_gen ) continue;
    best_gen   = m->key.generation;
    *out_class = FD_ACCDB_ACC_CIDX_CLASS( FD_ACCDB_DATA_CIDX( d ) );
    *out_idx   = FD_ACCDB_ACC_CIDX_IDX  ( FD_ACCDB_DATA_CIDX( d ) );
    found      = 1;
  }
  return found;
}

/* Address of one cache line.  struct fd_accdb_private is local to this
   translation unit, so a test cannot reach accdb->cache[] itself. */

void *
fd_accdb_debug_line_addr( fd_accdb_t * accdb,
                          ulong        size_class,
                          ulong        line_idx ) {
  return cache_line( accdb, size_class, line_idx );
}

fd_accdb_accmeta_t *
fd_accdb_debug_accmeta( fd_accdb_t * accdb,
                        uint         acc_idx ) {
  FD_TEST( (ulong)acc_idx<acc_pool_ele_max( accdb->acc_pool_join ) );
  return &accdb->acc_pool[ acc_idx ];
}

/* fd_accdb_debug_evict_line evicts one line now, as CLOCK does without
   the second chance: claim it, scan, write it back if dirty, unbind.
   Returns 1 if the line was evicted (it is FREE again), 0 if it was
   not SHARED or is held. */

int
fd_accdb_debug_evict_line( fd_accdb_t * accdb,
                           ulong        size_class,
                           ulong        line_idx ) {
  ulong max_c = accdb->shmem->cache_class_max[ size_class ];
  ulong limit = fd_ulong_min( __atomic_load_n( &accdb->shmem->cache_class_init[ size_class ].val, __ATOMIC_ACQUIRE ), max_c );
  if( FD_UNLIKELY( line_idx>=limit ) ) return 0;
  fd_accdb_cache_line_t * line = cache_line( accdb, size_class, line_idx );
  if( FD_VOLATILE_CONST( line->state )!=FD_ACCDB_LINE_SHARED ) return 0;
  FD_VOLATILE( line->hot ) = 0;
  ulong hand  = FD_VOLATILE_CONST( accdb->shmem->clock_hand[ size_class ].val );
  FD_VOLATILE( accdb->shmem->clock_hand[ size_class ].val ) = hand + ( line_idx+limit-hand%limit )%limit;  /* aim the hand */
  uint got;
  if( !line_reclaim( accdb, size_class, 1UL, 1UL, &got, 0 ) ) return 0;
  line_free( accdb, got );
  return 1;
}

#endif

/* =====================================================================
   WaveState public API (fd_wavestate.h)
   ===================================================================== */

void
fd_wavestate_attach( fd_accdb_t *     accdb,
                     fd_wavestate_t * ws ) {
  FD_TEST( accdb->join_idx<FD_WAVESTATE_JOIN_MAX );
  accdb->ws = ws;
  if( !ws ) {
    memset( accdb->ws_pin_max, 0, sizeof(accdb->ws_pin_max) );
    return;
  }
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    /* Allow pinning up to half of each small/medium class (0 for the
       largest 10 MiB class, which commits directly to fd_accdb). */
    if( fd_accdb_cache_slot_sz[ c ]-sizeof(fd_accdb_cache_line_t)>FD_WAVESTATE_STORE_MAX ) {
      accdb->ws_pin_max[ c ] = 0UL;
    } else {
      ulong max_c    = accdb->shmem->cache_class_max[ c ];
      ulong reserved = fd_accdb_cache_class_min_reserved( accdb->shmem->acquire_acct_max, c )*accdb->shmem->joiner_cnt_max;
      ulong spare    = max_c>reserved ? max_c-reserved : 0UL;
      accdb->ws_pin_max[ c ] = fd_ulong_min( max_c/2UL, spare );
    }
  }
}

fd_wavestate_t *
fd_wavestate_attached( fd_accdb_t * accdb ) {
  return accdb->ws;
}

fd_wavestate_metrics_t *
fd_wavestate_metrics( fd_accdb_t * accdb ) {
  return accdb->ws_metrics;
}

void
fd_wavestate_follow( fd_accdb_t *       accdb,
                     fd_accdb_fork_id_t fork_id,
                     fd_accdb_fork_id_t parent_id ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws ) ) return;
  fd_wavestate_fold_close( accdb, NULL );

  fd_wavestate_cur_t old = fd_wavestate_cur( ws );
  if( FD_LIKELY( fork_id.val!=USHORT_MAX &&
                 old.fork!=USHORT_MAX &&
                 old.fork==parent_id.val &&
                 old.step+1U!=0U ) ) {
    /* Linear chain advance: flush any remaining dirty records of old,
       release baseline pins, advance step while keeping era so all
       filled hot records stay warm across blocks. */
    if( FD_UNLIKELY( ws_dirty_cnt_live( accdb ) ) ) ws_flush_all( accdb, old );
    ws_dirty_release_all( accdb );
    FD_VOLATILE( ws->write_through ) = 0;
    fd_wavestate_cur_t cur = old;
    cur.step++;
    cur.fork = fork_id.val;
    FD_ATOMIC_XCHG( &ws->cur, cur.u );
    ws_wait( accdb );
    return;
  }

  /* Fork switch, first block, step wrap, or detach (USHORT_MAX). */
  ws_leave( accdb );
  if( FD_LIKELY( fork_id.val!=USHORT_MAX ) ) {
    FD_VOLATILE( ws->write_through ) = 0;
    fd_wavestate_cur_t cur = fd_wavestate_cur( ws );
    cur.fork = fork_id.val;
    FD_ATOMIC_XCHG( &ws->cur, cur.u );
    ws_wait( accdb );
  }
}

/* ws_look reads key from fd_accdb's index for fork_id and pins a cache
   line (if 0 < data_len <= FD_WAVESTATE_STORE_MAX).  Caller must have
   accdb->hazard_cnt==0 (or uses slot hazard_cnt temporarily). */

static int
ws_look( fd_accdb_t *       accdb,
         fd_accdb_fork_id_t fork_id,
         uchar const *      key,
         ulong *            out_lamports,
         uint *             out_data_len,
         uchar *            out_owner,
         uchar *            out_flags,
         uchar *            out_kind,
         uint *             out_pd,
         uint *             out_line,
         int *              out_own_fork,
         uint *             out_acc,
         uint *             out_own_cnt ) {
  int publish_epoch = FD_VOLATILE_CONST( *accdb->my_epoch_slot )==ULONG_MAX;
  if( publish_epoch ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
    FD_HW_MFENCE();
  }

  fd_accdb_fork_t * fork            = &accdb->fork_pool[ fork_id.val ];
  uint              root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();
  ulong hash    = fd_hash32( key, accdb->shmem->seed ) & ( accdb->shmem->chain_cnt-1UL );
  uint  acc_idx = FD_VOLATILE_CONST( accdb->acc_map[ hash ] );
  while( acc_idx!=UINT_MAX ) {
    fd_accdb_accmeta_t const * m    = &accdb->acc_pool[ acc_idx ];
    uint                       next = FD_VOLATILE_CONST( m->map.next );
    if( FD_LIKELY( !memcmp( key, m->key.pubkey, 32UL ) &&
                   version_visible( m, fork, fork_id, root_generation ) ) ) break;
    if( FD_UNLIKELY( fd_accdb_acc_unlinked( m ) ) ) {
      acc_idx = FD_VOLATILE_CONST( accdb->acc_map[ hash ] );
      continue;
    }
    acc_idx = next;
  }

  *out_lamports = 0UL;
  *out_data_len = 0U;
  *out_flags    = 0;
  *out_kind     = FD_WAVESTATE_KIND_NONE;
  *out_pd       = FD_WAVESTATE_REC_NULL;
  *out_line     = FD_WAVESTATE_REC_NOLINE;
  *out_own_fork = 0;
  *out_acc      = acc_idx;
  *out_own_cnt  = 0U;
  memset( out_owner, 0, 32UL );

  if( FD_UNLIKELY( acc_idx==UINT_MAX ) ) {
    if( publish_epoch ) { FD_COMPILER_MFENCE(); FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX; }
    return 1;
  }

  fd_accdb_accmeta_t * m = &accdb->acc_pool[ acc_idx ];
  ulong name = name_of( accdb, fork, acc_idx, out_own_fork );
  if( FD_UNLIKELY( *out_own_fork ) ) *out_own_cnt = (uint)name;
  FD_COMPILER_MFENCE();  /* the count before the contents */

  uint * hz      = accdb->shmem->cache_hazard[ accdb->join_idx ].cidx;
  ulong  hz_slot = accdb->hazard_cnt;
  FD_TEST( hz_slot<FD_ACCDB_HAZARD_MAX );

  int ok = 0;
  for( ulong tries=0UL; tries<64UL; tries++ ) {
    ulong lamports = FD_VOLATILE_CONST( m->lamports );
    if( FD_UNLIKELY( !lamports ) ) {
      uint es = FD_ACCDB_DATA_ES( FD_VOLATILE_CONST( m->data ) );
      *out_flags = ( *out_own_fork && FD_ACCDB_SIZE_PD_WRITE( es ) ) ? FD_WAVESTATE_REC_PD_WRITE : 0;
      ok = 1;
      break;
    }
    ulong d        = FD_VOLATILE_CONST( m->data );
    uint  es       = FD_ACCDB_DATA_ES( d );
    ulong data_len = FD_ACCDB_SIZE_DATA( es );
    uchar flags    = (uchar)( ( FD_ACCDB_SIZE_EXEC( es ) ? FD_WAVESTATE_REC_EXECUTABLE : 0 )
                            | ( *out_own_fork && FD_ACCDB_SIZE_PD_WRITE( es ) ? FD_WAVESTATE_REC_PD_WRITE : 0 ) );

    if( FD_UNLIKELY( !data_len || data_len>FD_WAVESTATE_STORE_MAX ) ) {
      uchar head[ 36 ];
      ulong head_len = fd_ulong_min( data_len, sizeof(head) );
      if( FD_ACCDB_SIZE_CACHE_VALID( es ) ) {
        if( !fd_accdb_line_read_unheld( line_at( accdb, FD_ACCDB_DATA_CIDX( d ) ), &m->data, d, out_owner, head, head_len ) ) {
          FD_SPIN_PAUSE();
          continue;
        }
      } else {
        ulong off = fd_accdb_acc_offset( m );
        if( off==FD_ACCDB_OFF_DEAD ) { ok = 1; break; }
        if( !FD_ACCDB_OFF_CLEAN( off ) || FD_VOLATILE_CONST( m->data )!=d ) { FD_SPIN_PAUSE(); continue; }
        ulong start = off + offsetof( fd_accdb_disk_meta_t, owner );
        read_full( accdb, start, out_owner, 32UL );
        if( head_len ) read_full( accdb, start+32UL, head, head_len );
        accdb->ws_metrics->fill_read++;
      }
      if( FD_UNLIKELY( FD_VOLATILE_CONST( m->lamports )!=lamports || FD_VOLATILE_CONST( m->data )!=d ) ) continue;
      *out_lamports = lamports;
      *out_data_len = (uint)data_len;
      *out_flags    = flags;
      *out_kind     = ws_kind( lamports, out_owner, head, head_len );
      if( *out_kind==FD_WAVESTATE_KIND_PROGRAM ) *out_pd = fd_wavestate_make( accdb->ws, head+4UL, accdb->ws_metrics );
      if( data_len ) accdb->ws_metrics->filled_nodata++;
      ok = 1;
      break;
    }

    /* 0 < data_len <= FD_WAVESTATE_STORE_MAX: pin cached line or cold-load */
    uint cidx = FD_ACCDB_ACC_CIDX_INVAL;
    if( FD_LIKELY( FD_ACCDB_SIZE_CACHE_VALID( es ) ) ) {
      cidx = FD_ACCDB_DATA_CIDX( d );
      hz[ hz_slot ] = cidx;
      FD_COMPILER_MFENCE();
      FD_VOLATILE( accdb->shmem->cache_hazard[ accdb->join_idx ].cnt ) = hz_slot+1UL;
      FD_HW_MFENCE();
      fd_accdb_cache_line_t * l = line_at( accdb, cidx );
      SPIN_UNTIL( FD_VOLATILE_CONST( l->state )!=FD_ACCDB_LINE_EVICTING, "wavestate_fill:evict_wait" );
      if( FD_UNLIKELY( FD_VOLATILE_CONST( m->data )!=d || FD_VOLATILE_CONST( m->lamports )!=lamports ) ) {
        FD_VOLATILE( accdb->shmem->cache_hazard[ accdb->join_idx ].cnt ) = hz_slot;
        continue;
      }
      SPIN_UNTIL( FD_VOLATILE_CONST( l->state )!=FD_ACCDB_LINE_OWNED, "wavestate_fill:load_wait" );
      FD_COMPILER_MFENCE();
      int pinned = ws_pin_add( accdb, cidx );
      fd_memcpy( out_owner, l->owner, 32UL );
      uchar const * ldata = (uchar const *)( l+1UL );
      *out_kind = ws_kind( lamports, out_owner, ldata, data_len );
      if( *out_kind==FD_WAVESTATE_KIND_PROGRAM ) *out_pd = fd_wavestate_make( accdb->ws, ldata+4UL, accdb->ws_metrics );
      FD_COMPILER_MFENCE();
      FD_VOLATILE( accdb->shmem->cache_hazard[ accdb->join_idx ].cnt ) = hz_slot;
      *out_lamports = lamports;
      *out_data_len = (uint)data_len;
      *out_flags    = flags;
      *out_line     = pinned ? cidx : FD_WAVESTATE_REC_NOLINE;
      if( !pinned ) accdb->ws_metrics->filled_nodata++;
      ok = 1;
      break;
    }

    /* Unbound on disk: allocate a line, bind via CAS, cold_load, pin */
    ulong off = fd_accdb_acc_offset( m );
    if( FD_UNLIKELY( off==FD_ACCDB_OFF_DEAD ) ) { ok = 1; break; }
    if( FD_UNLIKELY( !FD_ACCDB_OFF_CLEAN( off ) ) ) { FD_SPIN_PAUSE(); continue; }
    ulong c = fd_accdb_cache_class( data_len );
    uint  L = line_alloc_try( accdb, c );
    if( FD_UNLIKELY( L==FD_ACCDB_ACC_CIDX_INVAL ) ) {
      /* Cache temporarily full: fill metadata only (no line) */
      uchar head[ 36 ];
      ulong head_len = fd_ulong_min( data_len, sizeof(head) );
      if( FD_VOLATILE_CONST( m->data )!=d ) continue;
      ulong start = off + offsetof( fd_accdb_disk_meta_t, owner );
      read_full( accdb, start, out_owner, 32UL );
      if( head_len ) read_full( accdb, start+32UL, head, head_len );
      if( FD_UNLIKELY( FD_VOLATILE_CONST( m->lamports )!=lamports || FD_VOLATILE_CONST( m->data )!=d ) ) continue;
      *out_lamports = lamports;
      *out_data_len = (uint)data_len;
      *out_flags    = flags;
      *out_kind     = ws_kind( lamports, out_owner, head, head_len );
      if( *out_kind==FD_WAVESTATE_KIND_PROGRAM ) *out_pd = fd_wavestate_make( accdb->ws, head+4UL, accdb->ws_metrics );
      accdb->ws_metrics->fill_read++;
      accdb->ws_metrics->filled_nodata++;
      ok = 1;
      break;
    }
    hz[ hz_slot ] = L;
    FD_COMPILER_MFENCE();
    FD_VOLATILE( accdb->shmem->cache_hazard[ accdb->join_idx ].cnt ) = hz_slot+1UL;
    if( FD_LIKELY( FD_ATOMIC_CAS( &m->data, d, FD_ACCDB_DATA( L, es | FD_ACCDB_SIZE_CACHE_VALID_BIT ) )==d ) ) {
      cold_load( accdb, acc_idx, L );
      accdb->ws_metrics->fill_read++;
      fd_accdb_cache_line_t * l = line_at( accdb, L );
      int pinned = ws_pin_add( accdb, L );
      fd_memcpy( out_owner, l->owner, 32UL );
      uchar const * ldata = (uchar const *)( l+1UL );
      *out_kind = ws_kind( lamports, out_owner, ldata, data_len );
      if( *out_kind==FD_WAVESTATE_KIND_PROGRAM ) *out_pd = fd_wavestate_make( accdb->ws, ldata+4UL, accdb->ws_metrics );
      FD_COMPILER_MFENCE();
      FD_VOLATILE( accdb->shmem->cache_hazard[ accdb->join_idx ].cnt ) = hz_slot;
      *out_lamports = lamports;
      *out_data_len = (uint)data_len;
      *out_flags    = flags;
      *out_line     = pinned ? L : FD_WAVESTATE_REC_NOLINE;
      if( !pinned ) accdb->ws_metrics->filled_nodata++;
      ok = 1;
      break;
    }
    FD_VOLATILE( accdb->shmem->cache_hazard[ accdb->join_idx ].cnt ) = hz_slot;
    line_free( accdb, L );
  }

  FD_COMPILER_MFENCE();  /* the contents before the count */
  int own;
  if( FD_UNLIKELY( *out_own_fork && (uint)name_of( accdb, fork, acc_idx, &own )!=*out_own_cnt ) ) ok = 0;

  if( publish_epoch ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  }
  return ok;
}

int
fd_wavestate_fill( fd_accdb_t * accdb,
                   uint         r ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws || r>=ws->rec_max ) ) return 0;

  int ws_was_open = accdb->ws_open;
  fd_wavestate_cur_t cur = fd_wavestate_cur( ws );
  if( FD_UNLIKELY( cur.fork==USHORT_MAX ) ) return 0;
  if( !ws_was_open ) {
    if( FD_UNLIKELY( ws_enter( accdb, (fd_accdb_fork_id_t){ .val = cur.fork } )!=1 ) ) return 0;
    cur = accdb->ws_cur;
  } else if( accdb->ws_open!=1 ) {
    return 0;
  } else {
    cur = accdb->ws_cur;
  }

  fd_wavestate_rec_t * rec = fd_wavestate_rec( ws, r );
  int filled = 0;
  for( ulong attempt=0UL; attempt<4UL; attempt++ ) {
    ulong v = FD_VOLATILE_CONST( rec->ver );
    if( FD_UNLIKELY( v & FD_WAVESTATE_VER_LOCK ) ) break;
    if( FD_LIKELY( FD_VOLATILE_CONST( rec->era )==cur.era ) ) break;
    if( FD_UNLIKELY( FD_ATOMIC_CAS( &rec->ver, v, v | FD_WAVESTATE_VER_LOCK )!=v ) ) continue;
    v |= FD_WAVESTATE_VER_LOCK;
    /* A record that was swept since r was looked up is not filled: whoever
       gets it next would take what is in it for its own account's. */
    if( FD_UNLIKELY( rec->era==cur.era || FD_VOLATILE_CONST( fd_wavestate_use( ws )[ r ] )==FD_WAVESTATE_USE_GONE ) ) {
      ws_unlock_keep_ver( rec, v );
      break;
    }

    ulong lamports = 0UL;
    uint  data_len = 0U;
    uchar owner[ 32 ];
    uchar flags    = 0;
    uchar kind     = FD_WAVESTATE_KIND_NONE;
    uint  pd       = FD_WAVESTATE_REC_NULL;
    uint  line     = FD_WAVESTATE_REC_NOLINE;
    int   own_fork = 0;
    fd_wavestate_origin_t origin;

    int ok = ws_look( accdb, (fd_accdb_fork_id_t){ .val = cur.fork }, rec->key,
                      &lamports, &data_len, owner, &flags, &kind, &pd, &line, &own_fork, &origin.acc, &origin.own_cnt );
    int redo = !ok || ( FD_VOLATILE_CONST( rec->ver ) & FD_WAVESTATE_VER_REDO ) ||
               fd_wavestate_cur( ws ).u!=cur.u;
    if( FD_UNLIKELY( redo ) ) {
      if( line!=FD_WAVESTATE_REC_NOLINE ) ws_pin_sub( accdb, line );
      ws_unlock_keep_ver( rec, v );
      accdb->ws_metrics->fill_redone++;
      if( fd_wavestate_cur( ws ).u!=cur.u ) break;
      if( attempt==3UL ) accdb->ws_metrics->fill_given_up++;
      continue;
    }

    rec->lamports     = lamports;
    rec->data_len     = data_len;
    fd_memcpy( rec->owner, owner, 32UL );
    rec->flags        = flags;
    rec->step         = own_fork ? cur.step : ( cur.step-1U );
    rec->era          = cur.era;
    rec->kind         = kind;
    rec->pd           = pd;
    rec->dirty_chunks      = own_fork ? ~0UL : 0UL;  /* the block wrote it before, and nobody kept the chunks */
    rec->last_dirty_chunks = 0UL;
    *fd_wavestate_origin( ws, r ) = origin;
    fd_wavestate_stamp_t * st = fd_wavestate_stamp( ws, r );
    st->base_ver   = ( v & ~(FD_WAVESTATE_VER_LOCK | FD_WAVESTATE_VER_REDO) ) + FD_WAVESTATE_VER_ONE;
    st->base_dirty = 0UL;
    ws_pin_replace( accdb, rec, line );
    ws_unlock( rec, v );
    accdb->ws_metrics->filled++;
    filled = 1;
    break;
  }

  if( !ws_was_open ) ws_exit( accdb );
  if( FD_UNLIKELY( accdb->orphan_cnt && !accdb->hazard_cnt ) ) orphans_free( accdb );
  return filled;
}

static int
ws_sweep( fd_accdb_t * accdb ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_LIKELY( !FD_VOLATILE_CONST( ws->sweep_armed ) ) ) return 0;
  ulong init = fd_ulong_min( FD_VOLATILE_CONST( ws->rec_init ), ws->rec_max );
  if( FD_LIKELY( init<ws->rec_max/2UL || FD_VOLATILE_CONST( ws->free_cnt )>ws->rec_max/8UL ) ) return 0;
  if( FD_ATOMIC_CAS( &ws->sweeping, 0U, 1U )!=0U ) return 0;

  int                dropped = 0;
  uint *             use     = fd_wavestate_use( ws );
  uint               horizon = FD_VOLATILE_CONST( ws->horizon );
  fd_wavestate_cur_t cur     = fd_wavestate_cur( ws );
  ulong              at      = ws->sweep_at;
  ulong              budget  = fd_ulong_min( 256UL, init );
  for( ulong k=0UL; k<budget; k++ ) {
    if( at>=init ) at = 0UL;
    uint r = (uint)at++;
    uint u = FD_VOLATILE_CONST( use[ r ] );
    if( u==FD_WAVESTATE_USE_GONE || (int)( u-horizon )>=0 ) continue;
    fd_wavestate_rec_t * rec = fd_wavestate_rec( ws, r );
    ulong v = FD_VOLATILE_CONST( rec->ver );
    if( v & FD_WAVESTATE_VER_LOCK ) continue;
    if( FD_ATOMIC_CAS( &rec->ver, v, v | FD_WAVESTATE_VER_LOCK )!=v ) continue;
    v |= FD_WAVESTATE_VER_LOCK;
    if( rec->era==cur.era && cur.fork!=USHORT_MAX && ( ( rec->flags & FD_WAVESTATE_REC_DIRTY ) || rec->step==cur.step ) ) {
      ws_unlock_keep_ver( rec, v );
      continue;
    }
    if( FD_ATOMIC_CAS( &use[ r ], u, FD_WAVESTATE_USE_GONE )!=u ) {
      ws_unlock_keep_ver( rec, v );
      continue;
    }
    ws_pin_replace( accdb, rec, FD_WAVESTATE_REC_NOLINE );
    rec->era = 0U;
    fd_wavestate_unlink( ws, r, v );
    accdb->ws_metrics->dropped++;
    dropped = 1;
  }
  ws->sweep_at = at;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( ws->sweeping ) = 0U;
  if( FD_UNLIKELY( accdb->orphan_cnt && !accdb->hazard_cnt ) ) orphans_free( accdb );
  return dropped;
}

int
fd_wavestate_work( fd_accdb_t * accdb ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws || fd_wavestate_cur( ws ).fork==USHORT_MAX ) ) return 0;
  uint r = fd_wavestate_asked( ws );
  if( FD_LIKELY( r!=FD_WAVESTATE_REC_NULL ) ) {
    return fd_wavestate_fill( accdb, r );
  }
  return ws_sweep( accdb );
}

int
fd_wavestate_read( fd_accdb_t *         accdb,
                   uint                 r,
                   fd_wavestate_rec_t * out,
                   uchar const **       out_data ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws || r>=ws->rec_max ) ) return 0;
  fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
  fd_wavestate_cur_t         cur = fd_wavestate_cur( ws );
  for( ulong tries=0UL; tries<64UL; tries++ ) {
    ulong v = FD_VOLATILE_CONST( rec->ver );
    if( FD_UNLIKELY( v & FD_WAVESTATE_VER_LOCK ) ) { FD_SPIN_PAUSE(); continue; }
    FD_COMPILER_MFENCE();
    *out = *rec;
    FD_COMPILER_MFENCE();
    if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver )!=v ) ) continue;
    if( FD_UNLIKELY( out->era!=cur.era ) ) return 0;
    if( out_data ) {
      *out_data = ( out->lamports && out->data_len && out->line!=FD_WAVESTATE_REC_NOLINE )
                ? (uchar const *)( line_at( accdb, out->line )+1UL ) : NULL;
    }
    return 1;
  }
  return 0;
}

int
fd_wavestate_export_pin( fd_accdb_t * accdb, fd_accdb_fork_id_t fork_id,
                         uchar const * key, uint * id, fd_wavestate_rec_t * snap ) {
  fd_wavestate_t * ws = accdb->ws;
  if( !ws ) return 0;
  fd_wavestate_cur_t cur = fd_wavestate_cur( ws );
  if( cur.fork!=fork_id.val ) return 0;
  uint r = fd_wavestate_find( ws, key );
  if( r==FD_WAVESTATE_REC_NULL ) return 0;
  if( !fd_wavestate_read( accdb, r, snap, NULL ) || snap->era!=cur.era ||
      memcmp( snap->key, key, 32UL ) || fd_wavestate_cur( ws ).u!=cur.u ) return 0;
  *id = r;
  if( !snap->data_len ) { snap->line = FD_WAVESTATE_REC_NOLINE; return 1; }
  if( snap->line==FD_WAVESTATE_REC_NOLINE ) return -1;

  /* Only retain an existing pin. A line that went away and came
     back in the meantime may be another account's. Validate the
     record again after acquiring the pin, before using any data.
     The exporter never takes the record lock or pins a free line. */
  fd_accdb_cache_line_t * l = line_at( accdb, snap->line );
  uchar n = FD_VOLATILE_CONST( l->pin_cnt );
  while( n && n<UCHAR_MAX ) {
    uchar prev = FD_ATOMIC_CAS( &l->pin_cnt, n, (uchar)(n+1) );
    if( prev!=n ) { n = prev; continue; }
    fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
    if( FD_VOLATILE_CONST( rec->ver )==snap->ver && fd_wavestate_cur( ws ).u==cur.u ) return 1;
    ws_pin_sub( accdb, snap->line );
    snap->line = FD_WAVESTATE_REC_NOLINE;
    return 0;
  }
  snap->line = FD_WAVESTATE_REC_NOLINE;
  return -1;
}

void
fd_wavestate_export_unpin( fd_accdb_t * accdb, uint line ) {
  ws_pin_sub( accdb, line );
}

/* ws_way_hit asks one way of a stamp about schema at version v.  A
   stamper replaces a way without a new version, so rec->ver does not
   tell that it was at work.  It takes the way's schema away first and
   writes the new one last: if schema is there before and after the other
   words were read, these are its own.  (They may be of a stamp made in
   between, which was made at v.) */

static inline int
ws_way_hit( fd_wavestate_stamp_t const * st,
            ulong                        way,
            ulong                        schema,
            ulong                        v ) {
  ulong stamped = (ulong)FD_VOLATILE_CONST( st->way[ way ].schema );
  FD_COMPILER_MFENCE();
  uint  same_v  = FD_VOLATILE_CONST( st->way[ way ].same_ver );
  ulong chunks  = FD_VOLATILE_CONST( st->way[ way ].guard_chunks );
  ulong dirty   = FD_VOLATILE_CONST( st->way[ way ].dirty_since );
  FD_COMPILER_MFENCE();
  if( FD_UNLIKELY( (ulong)FD_VOLATILE_CONST( st->way[ way ].schema )!=stamped ) ) return 0;
  ulong stamped_ver = same_v ? v : ( v ^ 1UL );
  /* Owner, flags and length were compared by every commit since the
     stamp: one that changed them ended it. */
  return trjitt_early_guard_memo_ok( stamped, schema, stamped_ver, v, chunks, dirty, 1U );
}

/* ws_stamp_find looks for a stamp of schema that counts at version v of
   record r.  Caller has read v without LOCK, and checks afterwards that
   it is still there. */

static inline int
ws_stamp_find( fd_wavestate_t *           ws,
               uint                       r,
               fd_wavestate_rec_t const * rec,
               ulong                      schema,
               ulong                      v ) {
  if( !( FD_VOLATILE_CONST( rec->flags ) & FD_WAVESTATE_REC_STAMPED ) ) return 0;
  FD_COMPILER_MFENCE();
  fd_wavestate_stamp_t const * st = fd_wavestate_stamp( ws, r );
  for( ulong w=0UL; w<FD_WAVESTATE_STAMP_WAYS; w++ ) if( ws_way_hit( st, w, schema, v ) ) return 1;
  return 0;
}

/* ws_stamp_put stamps record r, on whose version v the guards of schema
   hold.  Returns 0 if somebody else is at the record or it has moved on. */

static int
ws_stamp_put( fd_wavestate_t *     ws,
              uint                 r,
              fd_wavestate_rec_t * rec,
              ulong                schema,
              ulong                v,
              ulong                guard_chunks ) {
  if( FD_UNLIKELY( FD_ATOMIC_CAS( &rec->ver, v, v | FD_WAVESTATE_VER_LOCK )!=v ) ) return 0;
  fd_wavestate_stamp_t * st = fd_wavestate_stamp( ws, r );
  if( !( rec->flags & FD_WAVESTATE_REC_STAMPED ) ) memset( st->way, 0, sizeof(st->way) );
  ulong at = schema & ( FD_WAVESTATE_STAMP_WAYS-1UL );
  for( ulong w=0UL; w<FD_WAVESTATE_STAMP_WAYS; w++ ) if( !st->way[ w ].schema               ) at = w;
  for( ulong w=0UL; w<FD_WAVESTATE_STAMP_WAYS; w++ ) if( (ulong)st->way[ w ].schema==schema ) at = w;
  FD_VOLATILE( st->way[ at ].schema ) = 0U;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( st->way[ at ].same_ver     ) = 1U;
  FD_VOLATILE( st->way[ at ].guard_chunks ) = guard_chunks;
  FD_VOLATILE( st->way[ at ].dirty_since  ) = 0UL;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( st->way[ at ].schema ) = (uint)schema;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( rec->flags ) = (uchar)( rec->flags | FD_WAVESTATE_REC_STAMPED );
  ws_unlock_keep_ver( rec, v );
  return 1;
}

int
fd_wavestate_guards_hold( fd_accdb_t *     accdb,
                          fd_acc_t const * acc,
                          ulong            name,
                          ulong            schema,
                          int *            opt_hit ) {
  if( opt_hit ) *opt_hit = 0;
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws ) ) return 0;
  uint                 r    = acc->_rec;
  fd_wavestate_rec_t * rec  = NULL;
  ulong                v    = 0UL;
  int                  live = 0; /* v is the version of rec that acc was read from */
  if( FD_LIKELY( r!=FD_WAVESTATE_REC_NULL ) ) {
    rec = fd_wavestate_rec( ws, r );
    v   = FD_VOLATILE_CONST( rec->ver );
    fd_wavestate_cur_t cur = fd_wavestate_cur( ws );
    FD_COMPILER_MFENCE();
    if( FD_LIKELY( !( v & FD_WAVESTATE_VER_LOCK ) && ws_name_of( ws, r, v, rec->lamports, rec->step==cur.step )==name ) ) {
      live    = rec->era==cur.era;
      int hit = ws_stamp_find( ws, r, rec, schema, v );
      FD_COMPILER_MFENCE();
      if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver )!=v ) ) live = 0;
      if( FD_LIKELY( live && hit ) ) {
        accdb->ws_metrics->guard_hit++;
        if( opt_hit ) *opt_hit = 1;
        return 1;
      }
    }
  }

  fd_wavestate_schema_t const * s = fd_wavestate_schema_query( ws, schema );
  if( FD_UNLIKELY( !s ) ) return 0;
  accdb->ws_metrics->guard_eval++;
  if( !fd_wavestate_schema_eval( s, acc->owner, acc->executable, acc->data, acc->data_len ) ) return 0;
  if( FD_LIKELY( live ) ) accdb->ws_metrics->guard_stamped += (ulong)ws_stamp_put( ws, r, rec, schema, v, fd_wavestate_schema_chunks( s, acc->data_len ) );
  return 1;
}

int
fd_wavestate_acc_base( fd_accdb_t *     accdb,
                       fd_acc_t const * acc,
                       ulong *          out_base,
                       ulong *          out_dirty ) {
  fd_wavestate_t * ws = accdb->ws;
  uint             r  = acc->_rec;
  if( FD_UNLIKELY( !ws || r==FD_WAVESTATE_REC_NULL || !acc->lamports ) ) return 0;
  fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
  ulong v = FD_VOLATILE_CONST( rec->ver );
  if( FD_UNLIKELY( v & FD_WAVESTATE_VER_LOCK ) ) return 0;
  FD_COMPILER_MFENCE();
  /* A version's line is never written to nor used again while it is held,
     so the line and what is not in it tell whether acc is this version. */
  int same = rec->era==fd_wavestate_cur( ws ).era && rec->lamports==acc->lamports && (ulong)rec->data_len==acc->data_len &&
             !!( rec->flags & FD_WAVESTATE_REC_EXECUTABLE )==!!acc->executable && !memcmp( rec->owner, acc->owner, 32UL ) &&
             ( !acc->data_len || ( rec->line!=FD_WAVESTATE_REC_NOLINE && acc->data==(uchar const *)( line_at( accdb, rec->line )+1UL ) ) );
  fd_wavestate_stamp_t const * st         = fd_wavestate_stamp( ws, r );
  ulong                        base_ver   = FD_VOLATILE_CONST( st->base_ver   );
  ulong                        base_dirty = FD_VOLATILE_CONST( st->base_dirty );
  FD_COMPILER_MFENCE();
  if( FD_UNLIKELY( !same || !base_ver || FD_VOLATILE_CONST( rec->ver )!=v ) ) return 0;
  *out_base  = fd_wavestate_name_of( r, base_ver );
  *out_dirty = base_dirty;
  return 1;
}

int
fd_wavestate_check( fd_accdb_t *     accdb,
                    uint             r,
                    fd_acc_t const * acc ) {
  fd_wavestate_rec_t snap;
  uchar const *      data = NULL;
  if( !fd_wavestate_read( accdb, r, &snap, &data ) ) return 0;
  if( snap.lamports!=acc->lamports ) return 0;
  if( !snap.lamports ) return 1;
  if( (ulong)snap.data_len!=acc->data_len ) return 0;
  if( !!( snap.flags & FD_WAVESTATE_REC_EXECUTABLE )!=!!acc->executable ) return 0;
  if( memcmp( snap.owner, acc->owner, 32UL ) ) return 0;
  if( snap.data_len && data && memcmp( data, acc->data, snap.data_len ) ) return 0;
  return 1;
}

void
fd_wavestate_set_stage( fd_accdb_t * accdb,
                        void *       stage,
                        int          verify ) {
  accdb->ws_stage  = (uchar *)stage;
  accdb->ws_verify = verify;
}

void
fd_wavestate_expect( fd_accdb_t *               accdb,
                     fd_wavestate_txn_t const * txn ) {
  accdb->ws_expect = txn;
}

ulong
fd_wavestate_stage_batch( fd_accdb_t *               accdb,
                          fd_accdb_fork_id_t         fork_id,
                          ulong                      cnt,
                          fd_pubkey_t const *        keys,
                          fd_wavestate_txn_t const * hint,
                          ulong *                    out_names,
                          uchar *                    out_own,
                          fd_acc_t *                 out_accs,
                          uchar *                    own_base,
                          ulong                      own_stride ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws || !cnt ) ) return 0UL;
  FD_TEST( cnt<=64UL && !accdb->hazard_cnt && !accdb->ws_open );

  int mode = ws_enter( accdb, fork_id );
  if( FD_UNLIKELY( !mode ) ) return 0UL;

  fd_wavestate_cur_t cur = accdb->ws_cur;
  uint *             hz  = accdb->shmem->cache_hazard[ accdb->join_idx ].cidx;
  ulong              hz_cnt = 0UL;

  uint  cand_r   [ 64 ];
  ulong cand_v   [ 64 ];
  ulong cand_lamp[ 64 ];
  uint  cand_dlen[ 64 ];
  uchar cand_own [ 64 ];
  ulong cand_name[ 64 ];
  uchar cand_flag[ 64 ];
  uint  cand_line[ 64 ];
  uchar cand_ownr[ 64 ][ 32 ];

  for( ulong i=0UL; i<cnt; i++ ) {
    cand_r[ i ] = FD_WAVESTATE_REC_NULL;
    uint r = FD_WAVESTATE_REC_NULL;
    if( hint && i<hint->cnt && hint->rec[ i ]!=FD_WAVESTATE_REC_NULL ) {
      uint hr = hint->rec[ i ];
      if( FD_LIKELY( !memcmp( fd_wavestate_rec( ws, hr )->key, keys[ i ].uc, 32UL ) ) ) r = hr;
    }
    if( r==FD_WAVESTATE_REC_NULL ) r = fd_wavestate_find( ws, keys[ i ].uc );
    if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL ) ) continue;

    fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
    ulong v = FD_VOLATILE_CONST( rec->ver );
    if( FD_UNLIKELY( v & FD_WAVESTATE_VER_LOCK ) ) continue;
    FD_COMPILER_MFENCE();
    ushort era      = rec->era;
    uint   step     = rec->step;
    ulong  lamports = rec->lamports;
    uint   data_len = lamports ? rec->data_len : 0U;
    uchar  flags    = rec->flags;
    uint   line     = rec->line;
    int    own      = ( step==cur.step );
    ulong  name     = ws_name_of( ws, r, v, lamports, own );
    uint   acc_idx  = FD_VOLATILE_CONST( fd_wavestate_origin( ws, r )->acc );
    int    same_key = !memcmp( rec->key, keys[ i ].uc, 32UL );
    if( lamports ) fd_memcpy( cand_ownr[ i ], rec->owner, 32UL );
    FD_COMPILER_MFENCE();
    if( FD_UNLIKELY( FD_VOLATILE_CONST( rec->ver )!=v ) ) continue;
    if( FD_UNLIKELY( era!=cur.era || !same_key ) ) continue;
    if( FD_UNLIKELY( mode==2 ) ) {
      /* The version may be one that the parent committed: its name there
         has a count.  A tombstone can be gone from the index. */
      if( FD_UNLIKELY( step==cur.step || !lamports ) ) continue;
      name = name_of( accdb, &accdb->fork_pool[ fork_id.val ], acc_idx, &own );
    }
    if( FD_UNLIKELY( lamports && data_len && line==FD_WAVESTATE_REC_NOLINE ) ) continue;

    cand_r   [ i ] = r;
    cand_v   [ i ] = v;
    cand_lamp[ i ] = lamports;
    cand_dlen[ i ] = data_len;
    cand_own [ i ] = (uchar)own;
    cand_name[ i ] = name;
    cand_flag[ i ] = flags;
    cand_line[ i ] = ( lamports && data_len ) ? line : FD_WAVESTATE_REC_NOLINE;
    if( cand_line[ i ]!=FD_WAVESTATE_REC_NOLINE ) {
      hz[ hz_cnt++ ] = cand_line[ i ];
    }
  }

  /* One batched fence protects every zero-copy data pointer against
     concurrent ws_write unpin + orphan reclamation for the whole run. */
  if( FD_LIKELY( hz_cnt ) ) {
    accdb->hazard_cnt = hz_cnt;
    FD_COMPILER_MFENCE();
    FD_VOLATILE( accdb->shmem->cache_hazard[ accdb->join_idx ].cnt ) = hz_cnt;
    FD_HW_MFENCE();
  }

  int   cur_same    = fd_wavestate_cur( ws ).u==cur.u;
  ulong staged_mask = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    uint r = cand_r[ i ];
    if( r==FD_WAVESTATE_REC_NULL ) continue;
    fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
    if( FD_UNLIKELY( !cur_same || FD_VOLATILE_CONST( rec->ver )!=cand_v[ i ] ) ) continue;

    staged_mask |= ( 1UL<<i );
    ulong lamports = cand_lamp[ i ];
    ulong data_len = (ulong)cand_dlen[ i ];
    if( out_names ) out_names[ i ] = cand_name[ i ];
    if( out_own   ) out_own  [ i ] = cand_own [ i ];

    fd_acc_t * a = &out_accs[ i ];
    fd_memcpy( a->pubkey, keys[ i ].uc, 32UL );
    a->lamports         = lamports;
    a->prior_lamports   = lamports;
    a->data_len         = data_len;
    a->prior_data_len   = data_len;
    a->executable       = lamports ? !!( cand_flag[ i ] & FD_WAVESTATE_REC_EXECUTABLE ) : 0;
    a->prior_executable = a->executable;
    if( lamports ) fd_memcpy( a->owner, cand_ownr[ i ], 32UL );
    else           memset   ( a->owner, 0,              32UL );
    fd_memcpy( a->prior_owner, a->owner, 32UL );

    uchar * ldata = cand_line[ i ]!=FD_WAVESTATE_REC_NOLINE
                  ? (uchar *)( line_at( accdb, cand_line[ i ] )+1UL ) : NULL;
    a->prior_data  = ldata ? ldata : lamports ? a->prior_owner : NULL;
    a->_own        = own_base ? ( own_base + i*own_stride ) : NULL;
    if( ldata && a->_own ) {
      a->data  = ldata;
      a->_lazy = FD_ACCDB_LAZY_UNOWN;
      accdb->ws_metrics->staged_zero_copy++;
    } else if( ldata ) {
      a->data  = ldata;
      a->_lazy = FD_ACCDB_LAZY_NONE;
    } else {
      a->data  = a->_own;
      a->_lazy = FD_ACCDB_LAZY_NONE;
    }
    a->_cidx        = cand_line[ i ]!=FD_WAVESTATE_REC_NOLINE ? cand_line[ i ] : FD_ACCDB_ACC_CIDX_INVAL;
    a->_rec         = r;
    a->_staging     = FD_ACCDB_ACC_CIDX_INVAL;
    a->_acc         = UINT_MAX;
    a->_fork_id     = fork_id.val;
    a->_generation  = 0U;
    a->_acc_map_idx = 0U;
    a->_writable    = 0;
    a->_overwrite   = 0;
    a->_dirty_shift = 0U;
    a->commit       = 0;
    a->same         = 0;
    a->pd_write     = 0;
  }

  if( FD_UNLIKELY( !staged_mask ) ) fd_wavestate_unstage( accdb );
  return staged_mask;
}

void
fd_wavestate_unstage( fd_accdb_t * accdb ) {
  if( accdb->hazard_cnt ) {
    FD_COMPILER_MFENCE();  /* our uses of the held lines before the drop */
    FD_VOLATILE( accdb->shmem->cache_hazard[ accdb->join_idx ].cnt ) = 0UL;
    accdb->hazard_cnt = 0UL;
  }
  ws_exit( accdb );
  if( FD_UNLIKELY( accdb->orphan_cnt ) ) orphans_free( accdb );
}

void
fd_wavestate_store( fd_accdb_t *           accdb,
                    fd_accdb_fork_id_t     fork_id,
                    fd_acct_addr_t const * keys,
                    ulong                  cnt ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws || !cnt ) ) return;
  int ws_was_open = accdb->ws_open;
  if( FD_UNLIKELY( ws_enter( accdb, fork_id )!=1 ) ) return;
  fd_wavestate_cur_t cur = accdb->ws_cur;
  for( ulong i=0UL; i<cnt; i++ ) {
    uint r = fd_wavestate_find( ws, keys[ i ].b );
    if( r==FD_WAVESTATE_REC_NULL ) continue;
    if( FD_VOLATILE_CONST( fd_wavestate_rec( ws, r )->flags ) & FD_WAVESTATE_REC_DIRTY ) {
      ws_flush( accdb, r, cur );
      if( FD_UNLIKELY( accdb->orphan_cnt==RECLAIM_MAX && !accdb->hazard_cnt ) ) orphans_free( accdb );
    }
  }
  if( !ws_was_open ) ws_exit( accdb );
  if( FD_UNLIKELY( accdb->orphan_cnt && !accdb->hazard_cnt ) ) orphans_free( accdb );
}

void
fd_wavestate_settle( fd_accdb_t *       accdb,
                     fd_accdb_fork_id_t fork_id ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws ) ) return;
  fd_wavestate_cur_t cur = fd_wavestate_cur( ws );
  if( FD_UNLIKELY( cur.fork!=fork_id.val ) ) return;
  fd_wavestate_fold_close( accdb, NULL );
  FD_VOLATILE( ws->write_through ) = 1;
  ulong flushed = ws_flush_all( accdb, cur );
  accdb->ws_metrics->store_late += flushed;
  ws_dirty_release_all( accdb );
}

void
fd_wavestate_settle_released( fd_accdb_t *       accdb,
                              fd_accdb_fork_id_t fork_id ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws ) ) return;
  fd_wavestate_cur_t cur = fd_wavestate_cur( ws );
  if( FD_UNLIKELY( cur.fork!=fork_id.val ) ) return;
  fd_wavestate_fold_close( accdb, NULL );
  FD_VOLATILE( ws->write_through ) = 1;
  accdb->ws_metrics->store_late += ws_flush_all( accdb, cur );
# if FD_TMPL_USE_HANDHOLDING
  ulong n = fd_ulong_min( FD_VOLATILE_CONST( ws->dirty_cnt ), FD_WAVESTATE_DIRTY_MAX );
  for( ulong k=0UL; k<n; k++ ) FD_TEST( fd_wavestate_dirty( ws )[ k ].settled );
# endif
  FD_VOLATILE( ws->dirty_cnt      ) = 0UL;
  FD_VOLATILE( ws->dirty_overflow ) = 0U;
  FD_VOLATILE( ws->fine_cnt       ) = 0UL;
}

void
fd_wavestate_settle_delta( fd_accdb_t *        accdb,
                           fd_accdb_fork_id_t  fork_id,
                           fd_accdb_fork_id_t  parent_id,
                           fd_lthash_value_t * delta ) {
  fd_wavestate_settle( accdb, fork_id );

  fd_lthash_adder_t        adder[ 2 ];
  fd_lthash_value_t        sum  [ 2 ];
  for( ulong j=0UL; j<2UL; j++ ) {
    FD_TEST( fd_lthash_adder_new( &adder[ j ] ) );
    fd_lthash_zero( &sum[ j ] );
  }

  /* An account is in the list once, however often it was written */
  uint head = FD_VOLATILE_CONST( accdb->fork_pool[ fork_id.val ].shmem->chunk_head );
  while( head!=UINT_MAX ) {
    fd_accdb_chunk_t const * chunk = chunk_pool_ele( accdb->chunk_pool, (ulong)head );
    ulong                    cnt;
    uint const *             acc   = fd_accdb_chunk_accs( chunk, &cnt );
    for( ulong i=0UL; i<cnt; i++ ) {
      /* The chunk already names the final version.  Settlement has
         flushed it and there are no writers.  Copy small resident
         versions with the same binding and sequence checks as a
         nocache read.  This also lets us compare both versions while
         holding just the parent's line, even on a one-account join. */
      fd_accdb_accmeta_t const * m   = &accdb->acc_pool[ acc[ i ] ];
      uchar const *              key = m->key.pubkey;
      uchar data[ 1024 ];
      uchar owner[ 32 ];
      lookup_begin( accdb );
      ulong lamports = m->lamports;
      ulong d        = FD_VOLATILE_CONST( m->data );
      uint  es       = FD_ACCDB_DATA_ES( d );
      ulong len      = FD_ACCDB_SIZE_DATA( es );
      int   exec     = FD_ACCDB_SIZE_EXEC( es );
      FD_COMPILER_MFENCE();
      int copied = lamports && !accdb->ws_verify && len<=sizeof(data) && FD_ACCDB_SIZE_CACHE_VALID( es ) &&
                   fd_accdb_line_read_unheld( line_at( accdb, FD_ACCDB_DATA_CIDX( d ) ), &m->data, d, owner, data, len );

      lookup_end( accdb );
      if( copied ) accdb->metrics->bytes_copied += len;

      fd_acc_t pre = fd_accdb_read_one( accdb, parent_id, key );
      int same = copied && pre.lamports==lamports && pre.data_len==len && !!pre.executable==exec &&
                 !memcmp( pre.owner, owner, 32UL ) && ( !len || !memcmp( pre.data, data, len ) );
      if( !same && pre.lamports ) fd_lthash_adder_push_solana_account( &adder[ 0 ], &sum[ 0 ], key, pre.data, pre.data_len, pre.lamports, (uchar)!!pre.executable, pre.owner );
      fd_accdb_unread_one( accdb, &pre );
      if( same || ( !lamports && !accdb->ws_verify ) ) continue;
      if( FD_LIKELY( copied ) ) {
        fd_lthash_adder_push_solana_account( &adder[ 1 ], &sum[ 1 ], key, data, len, lamports, (uchar)!!exec, owner );
      } else {
        fd_acc_t post = fd_accdb_read_one( accdb, fork_id, key );
        if( FD_LIKELY( post.lamports ) ) fd_lthash_adder_push_solana_account( &adder[ 1 ], &sum[ 1 ], key, post.data, post.data_len, post.lamports, (uchar)!!post.executable, post.owner );
        fd_accdb_unread_one( accdb, &post );
      }
    }
    head = chunk->next;
  }

  for( ulong j=0UL; j<2UL; j++ ) {
    fd_lthash_adder_flush( &adder[ j ], &sum[ j ] );
    fd_lthash_adder_delete( &adder[ j ] );
  }
  *delta = sum[ 1 ];
  fd_lthash_sub( delta, &sum[ 0 ] );
}

int
fd_wavestate_dirty_entry_is_unchanged( fd_accdb_t *                 accdb,
                                       fd_wavestate_dirty_t const * d ) {
  fd_wavestate_t *           ws  = accdb->ws;
  fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, d->rec );
  ulong cur_lamports = rec->lamports;
  if( cur_lamports!=d->base_lamports ) return 0;
  if( !cur_lamports ) return 1;
  if( rec->data_len!=d->base_data_len ) return 0;
  if( !!( rec->flags & FD_WAVESTATE_REC_EXECUTABLE )!=!!d->base_executable ) return 0;
  if( memcmp( rec->owner, d->base_owner, 32UL ) ) return 0;
  if( !cur_lamports || !d->base_data_len ) return 1;
  if( rec->line==d->base_line && rec->line!=FD_WAVESTATE_REC_NOLINE ) return 1;
  if( rec->line==FD_WAVESTATE_REC_NOLINE || d->base_line==FD_WAVESTATE_REC_NOLINE ) return 0;
  return !memcmp( line_at( accdb, rec->line )+1UL, line_at( accdb, d->base_line )+1UL, d->base_data_len );
}

void
fd_wavestate_dirty_entry_release( fd_accdb_t *           accdb,
                                  fd_wavestate_dirty_t * d ) {
  if( !d->settled ) {
    d->settled = 1;
    if( d->base_line!=FD_WAVESTATE_REC_NOLINE ) {
      ws_pin_sub( accdb, d->base_line );
    }
  }
}

void
fd_wavestate_dirty_entry_flush( fd_accdb_t *                 accdb,
                                fd_accdb_fork_id_t           fork_id,
                                fd_wavestate_dirty_t const * d ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws ) ) return;
  fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, d->rec );
  if( FD_LIKELY( !( FD_VOLATILE_CONST( rec->flags ) & FD_WAVESTATE_REC_DIRTY ) ) ) return;
  int ws_was_open = accdb->ws_open;
  if( FD_LIKELY( ws_enter( accdb, fork_id )==1 ) ) {
    ws_flush( accdb, d->rec, accdb->ws_cur );
  }
  if( !ws_was_open ) ws_exit( accdb );
  if( FD_UNLIKELY( accdb->orphan_cnt==RECLAIM_MAX && !accdb->hazard_cnt ) ) orphans_free( accdb );
}

void
fd_wavestate_dirty_prefetch( fd_accdb_t * accdb,
                             ulong        lo,
                             ulong        hi ) {
  fd_wavestate_t *             ws = accdb->ws;
  fd_wavestate_dirty_t const * dl = fd_wavestate_dirty( ws );
  uint                         map_idx[ FD_WAVESTATE_BATCH_MAX ];
  FD_TEST( lo<=hi && hi-lo<=FD_WAVESTATE_BATCH_MAX );

  /* Each pass reads what the one before has asked for */
  for( ulong k=lo; k<hi; k++ ) {
    fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, dl[ k ].rec );
    __builtin_prefetch( rec,      1 );
    __builtin_prefetch( rec->key, 0 );
    if( dl[ k ].base_line!=FD_WAVESTATE_REC_NOLINE ) {
      fd_accdb_cache_line_t const * l = line_at( accdb, dl[ k ].base_line );
      __builtin_prefetch( l,     1 );
      __builtin_prefetch( l+1UL, 0 );
    }
  }
  for( ulong k=lo; k<hi; k++ ) {
    fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, dl[ k ].rec );
    uint i = (uint)( fd_hash32( rec->key, accdb->shmem->seed ) & ( accdb->shmem->chain_cnt-1UL ) );
    map_idx[ k-lo ] = i;
    __builtin_prefetch( &accdb->acc_map[ i ],                1 );
    __builtin_prefetch( fd_wavestate_origin( ws, dl[ k ].rec ), 1 );
    if( rec->line!=FD_WAVESTATE_REC_NOLINE ) {
      fd_accdb_cache_line_t const * l = line_at( accdb, rec->line );
      __builtin_prefetch( l,     1 );
      __builtin_prefetch( l+1UL, 0 );
    }
  }
  for( ulong i=0UL; i<hi-lo; i++ ) {
    uint head = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
    if( FD_LIKELY( head!=UINT_MAX ) ) __builtin_prefetch( &accdb->acc_pool[ head ], 0 );
  }
}

void
fd_wavestate_dirty_store( fd_accdb_t *       accdb,
                          fd_accdb_fork_id_t fork_id,
                          ulong const *      idx,
                          ulong              cnt ) {
  fd_wavestate_t *       ws = accdb->ws;
  fd_wavestate_dirty_t * dl = fd_wavestate_dirty( ws );
  int ws_was_open = accdb->ws_open;
  int entered     = ws_enter( accdb, fork_id )==1;
  int epoch_open  = accdb->lookup_open || FD_VOLATILE_CONST( *accdb->my_epoch_slot )!=ULONG_MAX;
  if( !epoch_open ) lookup_begin( accdb );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_wavestate_dirty_t * d = &dl[ idx[ i ] ];
    if( FD_LIKELY( entered ) ) ws_flush( accdb, d->rec, accdb->ws_cur );
    fd_wavestate_dirty_entry_release( accdb, d );
    if( FD_UNLIKELY( accdb->orphan_cnt==RECLAIM_MAX && !accdb->hazard_cnt ) ) orphans_free( accdb );
  }
  if( !epoch_open ) lookup_end( accdb );
  if( !ws_was_open ) ws_exit( accdb );
  if( FD_UNLIKELY( accdb->orphan_cnt && !accdb->hazard_cnt ) ) orphans_free( accdb );
}

/* Entries looked at in one call of fd_wavestate_fold_take, and the most
   data that it hands out (a tile hashes about 4 bytes per ns) */
#define FOLD_LOOK_MAX (64UL)
#define FOLD_DATA_MAX (32768UL)

void
fd_wavestate_fold_open( fd_accdb_t *       accdb,
                        fd_accdb_fork_id_t fork_id ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws ) ) return;
  fd_wavestate_cur_t cur = fd_wavestate_cur( ws );
  if( FD_UNLIKELY( cur.fork!=fork_id.val ) ) return;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( ws->fold_cur ) = cur.u;
}

/* fold_roll moves the baseline of entry k one step (see
   fd_wavestate_fold_take) if that is still of the given sign, and
   describes the state to hash in out.  Returns 0 if there is nothing to
   do or somebody else has the record. */

static int
fold_roll( fd_accdb_t *          accdb,
           ulong                 k,
           int                   sign,
           fd_wavestate_cur_t    cur,
           ulong                 data_max,
           fd_wavestate_fold_t * out ) {
  fd_wavestate_t *       ws = accdb->ws;
  fd_wavestate_dirty_t * d  = &fd_wavestate_dirty( ws )[ k ];
  uint                   r  = FD_VOLATILE_CONST( d->rec );
  if( FD_UNLIKELY( r>=ws->rec_max ) ) return 0;
  fd_wavestate_rec_t * rec = fd_wavestate_rec( ws, r );
  ulong v = FD_VOLATILE_CONST( rec->ver );
  if( FD_UNLIKELY( v & FD_WAVESTATE_VER_LOCK ) ) return 0;
  if( FD_UNLIKELY( FD_ATOMIC_CAS( &rec->ver, v, v | FD_WAVESTATE_VER_LOCK )!=v ) ) return 0;
  v |= FD_WAVESTATE_VER_LOCK;

  /* An entry belongs to its record from the moment that the record
     points back at it.  Before that somebody may be filling it in. */
  int ok = 0;
  if( FD_UNLIKELY( rec->era!=cur.era || rec->dirty_step!=cur.step || rec->dirty_idx!=(uint)k || d->rec!=r || d->settled ) ) goto done;

  if( sign<0 ) {
    if( FD_UNLIKELY( !d->base_lamports || d->base_data_len>data_max ) ) goto done;
    if( FD_UNLIKELY( d->base_data_len && d->base_line==FD_WAVESTATE_REC_NOLINE ) ) goto done;
    if( FD_UNLIKELY( fd_wavestate_dirty_entry_is_unchanged( accdb, d ) ) ) goto done;
    out->lamports   = d->base_lamports;
    out->data_len   = d->base_data_len;
    out->executable = d->base_executable;
    out->line       = d->base_line; /* and its pin */
    fd_memcpy( out->owner, d->base_owner, 32UL );
    if( FD_UNLIKELY( d->folded ) ) accdb->ws_metrics->fold_undone++;
    d->base_lamports   = 0UL;
    d->base_data_len   = 0U;
    d->base_executable = 0;
    d->base_line       = FD_WAVESTATE_REC_NOLINE;
    memset( d->base_owner, 0, 32UL );
  } else {
    if( FD_UNLIKELY( d->base_lamports || !rec->lamports || rec->data_len>data_max ) ) goto done;
    uint line = FD_WAVESTATE_REC_NOLINE;
    if( FD_LIKELY( rec->data_len ) ) {
      line = rec->line;
      if( FD_UNLIKELY( line==FD_WAVESTATE_REC_NOLINE ) ) goto done;
      if( FD_UNLIKELY( !ws_pin_add( accdb, line ) ) ) goto done;                                    /* the entry's */
      if( FD_UNLIKELY( !ws_pin_add( accdb, line ) ) ) { ws_pin_sub( accdb, line ); goto done; } /* the caller's */
    }
    d->base_lamports   = rec->lamports;
    d->base_data_len   = rec->data_len;
    d->base_executable = (uchar)!!( rec->flags & FD_WAVESTATE_REC_EXECUTABLE );
    d->base_line       = line;
    fd_memcpy( d->base_owner, rec->owner, 32UL );
    d->fold_cnt        = (uchar)fd_uint_min( d->fold_cnt+1U, 255U );
    out->lamports   = d->base_lamports;
    out->data_len   = d->base_data_len;
    out->executable = d->base_executable;
    out->line       = line;
    fd_memcpy( out->owner, d->base_owner, 32UL );

    /* Nobody has written the record for a while, so store it now too:
       with the hash gone, that is most of the work at the block end. */
    ws_flush_locked( accdb, r, cur );
  }
  d->folded = 1;
  out->key  = rec->key;
  out->data = out->data_len ? (uchar const *)( line_at( accdb, out->line )+1UL ) : NULL;
  ok = 1;

done:
  ws_unlock_keep_ver( rec, v );
  return ok;
}

ulong
fd_wavestate_fold_take( fd_accdb_t *        accdb,
                        long                now,
                        long                quiet,
                        fd_wavestate_fold_t out[ static FD_WAVESTATE_FOLD_MAX ],
                        int *               out_sign ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws ) ) return 0UL;
  fd_wavestate_cur_t cur = { .u = FD_VOLATILE_CONST( ws->fold_cur ) };
  if( FD_LIKELY( !cur.u ) ) return 0UL;
  ulong dirty_cnt = fd_ulong_min( FD_VOLATILE_CONST( ws->dirty_cnt ), FD_WAVESTATE_DIRTY_MAX );
  if( FD_UNLIKELY( !dirty_cnt ) ) return 0UL;

  ulong * folding = &ws->going[ accdb->join_idx ].folding;
  FD_VOLATILE( *folding ) = 1UL;
  FD_HW_MFENCE(); /* StoreLoad: folding before we see that it is still open */
  if( FD_UNLIKELY( FD_VOLATILE_CONST( ws->fold_cur )!=cur.u ) ) {
    FD_VOLATILE( *folding ) = 0UL;
    return 0UL;
  }

  /* Look without locks, and collect what each sign could take */
  fd_wavestate_dirty_t * dl     = fd_wavestate_dirty( ws );
  ulong                  look   = fd_ulong_min( dirty_cnt, FOLD_LOOK_MAX );
  ulong                  at     = FD_ATOMIC_FETCH_AND_ADD( &ws->fold_at, look );
  uint                   tick   = (uint)( (ulong)now>>10 );
  uint                   sub[ FOLD_LOOK_MAX ]; ulong sub_cnt = 0UL;
  uint                   add[ FOLD_LOOK_MAX ]; ulong add_cnt = 0UL;
  for( ulong i=0UL; i<look; i++ ) {
    ulong                  k = ( at+i )%dirty_cnt;
    fd_wavestate_dirty_t * d = &dl[ k ];
    uint                   r = FD_VOLATILE_CONST( d->rec );
    if( FD_UNLIKELY( r>=ws->rec_max ) ) continue;
    fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
    ulong ver = FD_VOLATILE_CONST( rec->ver );
    if( FD_UNLIKELY( ver & FD_WAVESTATE_VER_LOCK ) ) continue;
    ulong base_lamports = FD_VOLATILE_CONST( d->base_lamports );
    if( base_lamports ) {
      uint base_line = FD_VOLATILE_CONST( d->base_line );
      if( FD_UNLIKELY( base_line==FD_WAVESTATE_REC_NOLINE && FD_VOLATILE_CONST( d->base_data_len ) ) ) continue; /* large */
      if( FD_LIKELY( base_lamports==FD_VOLATILE_CONST( rec->lamports ) && base_line==FD_VOLATILE_CONST( rec->line ) ) ) continue;
      sub[ sub_cnt++ ] = (uint)k;
      continue;
    }
    if( FD_UNLIKELY( !FD_VOLATILE_CONST( rec->lamports ) ) ) continue;
    uint low = (uint)( ver>>2 ) | 1U<<31;
    if( FD_VOLATILE_CONST( d->seen_ver )!=low ) {
      FD_VOLATILE( d->seen_tick ) = tick;
      FD_VOLATILE( d->seen_ver  ) = low;
      continue;
    }
    ulong wait = ( (ulong)quiet>>10 )<<fd_uint_min( FD_VOLATILE_CONST( d->fold_cnt ), 16U );
    if( FD_LIKELY( (ulong)( tick-FD_VOLATILE_CONST( d->seen_tick ) )<wait ) ) continue;
    add[ add_cnt++ ] = (uint)k;
  }

  ulong cnt  = 0UL;
  ulong left = FOLD_DATA_MAX;
  int   sign = 0;
  for( ulong pass=0UL; pass<2UL && !cnt; pass++ ) {
    uint const * todo     = pass ? add     : sub;
    ulong        todo_cnt = pass ? add_cnt : sub_cnt;
    sign = pass ? 1 : -1;
    for( ulong i=0UL; i<todo_cnt && cnt<FD_WAVESTATE_FOLD_MAX; i++ ) {
      if( FD_UNLIKELY( !fold_roll( accdb, todo[ i ], sign, cur, left, &out[ cnt ] ) ) ) continue;
      left -= out[ cnt++ ].data_len;
    }
  }
  if( FD_UNLIKELY( !cnt ) ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *folding ) = 0UL;
    return 0UL;
  }
  if( sign<0 ) accdb->ws_metrics->fold_sub += cnt;
  else         accdb->ws_metrics->fold_add += cnt;
  *out_sign = sign;
  return cnt;
}

void
fd_wavestate_fold_put( fd_accdb_t *                accdb,
                       fd_wavestate_fold_t const * fold,
                       ulong                       cnt,
                       int                         sign,
                       fd_lthash_value_t const *   sum ) {
  fd_wavestate_t *          ws  = accdb->ws;
  fd_wavestate_fold_sum_t * own = &fd_wavestate_fold_sum( ws )[ accdb->join_idx ];

  /* The fork cannot change before folding is 0 again */
  ulong cur = FD_VOLATILE_CONST( ws->cur );
  if( FD_UNLIKELY( own->cur!=cur ) ) {
    fd_lthash_zero( &own->sum );
    own->cur = cur;
  }
  if( sign<0 ) fd_lthash_sub( &own->sum, sum );
  else         fd_lthash_add( &own->sum, sum );
  for( ulong i=0UL; i<cnt; i++ ) ws_pin_sub( accdb, fold[ i ].line );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( ws->going[ accdb->join_idx ].folding ) = 0UL;
  if( FD_UNLIKELY( accdb->orphan_cnt && !accdb->hazard_cnt ) ) orphans_free( accdb );
}

int
fd_wavestate_fold_close( fd_accdb_t *        accdb,
                         fd_lthash_value_t * delta ) {
  fd_wavestate_t * ws = accdb->ws;
  if( FD_UNLIKELY( !ws ) ) return 0;
  ulong cur = FD_VOLATILE_CONST( ws->fold_cur );
  if( FD_LIKELY( !cur ) ) return 0; /* nobody is folding */
  FD_VOLATILE( ws->fold_cur ) = 0UL;
  FD_HW_MFENCE(); /* StoreLoad: closed before we look who is folding */
  fd_wavestate_fold_sum_t * all        = fd_wavestate_fold_sum( ws );
  ulong                     joiner_cnt = fd_ulong_min( FD_VOLATILE_CONST( accdb->shmem->joiner_cnt ), FD_WAVESTATE_JOIN_MAX );
  int                       any        = 0;
  if( delta ) fd_lthash_zero( delta );
  for( ulong j=0UL; j<joiner_cnt; j++ ) {
    SPIN_UNTIL( !FD_VOLATILE_CONST( ws->going[ j ].folding ), "wavestate_fold:wait" );
    FD_COMPILER_MFENCE();
    if( FD_LIKELY( !delta || all[ j ].cur!=cur ) ) continue;
    fd_lthash_add( delta, &all[ j ].sum );
    any = 1;
  }
  return any;
}

uchar const *
fd_wavestate_line_data( fd_accdb_t * accdb,
                        uint         cidx ) {
  if( cidx==FD_WAVESTATE_REC_NOLINE ) return NULL;
  return (uchar const *)( line_at( accdb, cidx )+1UL );
}

int
fd_wavestate_line_version( fd_accdb_t * accdb,
                           uint         cidx,
                           ulong *      out_seq ) {
  if( FD_UNLIKELY( cidx==FD_WAVESTATE_REC_NOLINE ) ) return 0;
  ulong seq = FD_VOLATILE_CONST( line_at( accdb, cidx )->seq );
  if( FD_UNLIKELY( seq & 1UL ) ) return 0;
  *out_seq = seq + ( FD_VOLATILE_CONST( accdb->shmem->cache_reset_cnt )<<44 );
  return 1;
}
