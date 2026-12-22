#define _POSIX_C_SOURCE 200809L
#include "fd_exec_gpu.h"
#include "fd_bank.h"
#include "fd_hashes.h"
#include "fd_system_ids.h"
#include "../accdb/fd_accdb.h"
#include "../../ballet/txn/fd_txn.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../../ballet/ed25519/fd_ed25519.h"

#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* -----------------------------------------------------------------------
   Singleton Configuration & Multi-Fork Isolated Bank LtHash Journals
   ----------------------------------------------------------------------- */

#define FD_EXEC_GPU_MAX_CONCURRENT_BANKS (16U)
#define FD_EXEC_GPU_INIT_BUCKETS         (65536UL)  /* Auto-grows (rehashes) if > 49k unique dirty accts on one fork */
#define FD_EXEC_GPU_INIT_ENTRIES         (16384UL)
#define FD_EXEC_GPU_INIT_ARENA_CAP       (32UL << 20)
#define FD_EXEC_GPU_SIGCACHE_BUCKETS     (131072UL)

/* Fewest modified accounts in a slot for which the slot-end LtHash fold is
   sent to the GPU.  See fd_exec_gpu_set_lthash_gpu_min_accts. */
#define FD_EXEC_GPU_LTHASH_GPU_MIN_ACCTS_DEFAULT (ULONG_MAX)

/* One verified-signature cache entry: domain tag + SHA-256 digest. */
typedef struct {
  uchar kind;
  uchar dig[32];
} fd_gpu_sig_ent_t;

/* A completed lookahead batch waiting to be claimed by its block. */
typedef struct {
  int                valid;
  uchar              digest[32];
  int                all_valid;
  ulong              tx_sigs;
  ulong              pre_sigs;
  ulong              invalid_sigs;
  ulong              gpu_ns;
  fd_gpu_sig_ent_t * ents;
  ulong              ent_cnt;
  ulong              ent_cap;
} fd_gpu_la_done_t;

typedef struct {
  uchar pubkey[32];
  uchar prev_owner[32];
  ulong prev_lamports;
  ulong prev_data_off;
  ulong prev_data_len;
  uchar prev_executable;
} fd_gpu_pre_entry_t;

/* Per-fork isolated telescoping LtHash journal so up to 16 competing
   unfinalized forks replay concurrently without cross-fork interference. */
typedef struct {
  int                  active;
  int                  allocated;
  fd_bank_t *          bank;
  ulong                slot;
  ulong                bank_seq;
  uchar                saved_mode;
  int                  finalizing; /* detached from the active mask, entries still being folded */
  uint                 gen;

  pthread_mutex_t      arena_mu;
  ulong                bucket_cnt; /* power of 2 */
  uint *               bucket_gen;
  uint *               bucket_idx;

  fd_gpu_pre_entry_t * entries;
  ulong                entry_cnt;
  ulong                entry_cap;

  uchar *              prev_arena;
  ulong                prev_arena_used;
  ulong                prev_arena_cap;

  /* Pre-states that could not be copied into prev_arena (allocation
     failure) are hashed on the CPU at record time and summed here; their
     entries are kept with an empty pre-state so the final state is still
     folded in. */
  ulong                oom_pre_cnt;
  fd_lthash_value_t    oom_pre_sum;
} fd_gpu_bank_journal_t;

typedef struct {
  pthread_once_t        once;
  int                   enabled;
  fd_gpu_coproc_t *     coproc;

  /* Subsystem 1: 16-slot concurrent fork journal table */
  pthread_mutex_t       lt_mu;
  pthread_mutex_t       lt_bar_mu;      /* owner of the co-processor's account staging buffers */
  ulong                 lthash_gpu_min_accts;
  uint                  lt_active_mask; /* atomic bitmask of active journals [0..15] */
  fd_gpu_bank_journal_t journals[ FD_EXEC_GPU_MAX_CONCURRENT_BANKS ];

  /* Subsystem 2: Block-Entry + Async Lookahead Batch Ed25519 Cache */
  pthread_mutex_t       sig_mu;         /* serialises publishers */
  uint                  sig_gen;        /* current generation; 0 = nothing published */
  int                   sig_batch_known;
  uchar                 sig_batch_digest[32];
  int                   sig_batch_all_valid;
  uint *                sig_cache_gen;  /* [FD_EXEC_GPU_SIGCACHE_BUCKETS] */
  fd_gpu_sig_ent_t *    sig_cache_key;  /* [FD_EXEC_GPU_SIGCACHE_BUCKETS] */
  fd_gpu_sig_ent_t *    sync_ents;      /* scratch of the synchronous verifier (under sig_mu) */
  ulong                 sync_ent_cap;

  /* Async Next-Slot Lookahead Worker */
  pthread_t             la_thread;
  int                   la_thread_started;
  pthread_mutex_t       la_mu;
  pthread_cond_t        la_cv;
  pthread_cond_t        la_done_cv;
  int                   la_pending;     /* a submitted batch is waiting for the worker */
  int                   la_busy;        /* the worker is verifying la_txns_copy */
  uchar                 la_digest[32];  /* batch digest of the pending / in-flight batch */
  fd_gpu_sig_ent_t *    la_ents;        /* in-flight result scratch */
  ulong                 la_ent_cap;
  uchar *               la_tx_digs;     /* [32 * la_txns_cap] */
  fd_gpu_la_done_t      la_done[2];     /* the two most recently completed batches */
  uint                  la_done_next;

  fd_txn_p_t *          la_txns_copy;
  ulong                 la_txns_cnt;
  ulong                 la_txns_cap;

  fd_exec_gpu_stats_t   stats;
} fd_exec_gpu_state_t;

static fd_exec_gpu_state_t g_exec_gpu = {
  .once       = PTHREAD_ONCE_INIT,
  .lt_mu      = PTHREAD_MUTEX_INITIALIZER,
  .lt_bar_mu  = PTHREAD_MUTEX_INITIALIZER,
  .lthash_gpu_min_accts = FD_EXEC_GPU_LTHASH_GPU_MIN_ACCTS_DEFAULT,
  .sig_mu     = PTHREAD_MUTEX_INITIALIZER,
  .la_mu      = PTHREAD_MUTEX_INITIALIZER,
  .la_cv      = PTHREAD_COND_INITIALIZER,
  .la_done_cv = PTHREAD_COND_INITIALIZER,
};

static inline ulong
now_ns_mono( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return (ulong)ts.tv_sec * 1000000000UL + (ulong)ts.tv_nsec;
}

static inline ulong
pubkey_hash64( uchar const pk[32] ) {
  ulong a, b, c, d;
  memcpy( &a, pk +  0, 8UL );
  memcpy( &b, pk +  8, 8UL );
  memcpy( &c, pk + 16, 8UL );
  memcpy( &d, pk + 24, 8UL );
  ulong h = a ^ (b * 0x9e3779b97f4a7c15UL) ^ (c * 0xbf58476d1ce4e5b9UL) ^ (d * 0x94d049bb133111ebUL);
  h ^= h >> 30;
  h *= 0xbf58476d1ce4e5b9UL;
  h ^= h >> 27;
  return h;
}

/* -----------------------------------------------------------------------
   Verified-signature cache keys

   A cache hit lets the executor skip CPU signature verification, so a key
   must identify the exact bytes that were verified.  Keys are SHA-256
   digests with a domain tag:

     FD_EXEC_GPU_SIG_KIND_TXN         SHA-256( payload ): every outer
                                      signature of the transaction verified
     FD_EXEC_GPU_SIG_KIND_PRECOMPILE  SHA-256( txn digest || instr data ):
                                      every tuple of that Ed25519 precompile
                                      instruction verified

   A whole batch is identified by SHA-256 over its transaction digests in
   order.
   ----------------------------------------------------------------------- */

#define FD_EXEC_GPU_SIG_KIND_TXN        ((uchar)1)
#define FD_EXEC_GPU_SIG_KIND_PRECOMPILE ((uchar)2)

static inline void
sig_txn_digest( fd_txn_p_t const * txn_p,
                uchar              out[ static 32 ] ) {
  fd_sha256_hash( txn_p->payload, txn_p->payload_sz, out );
}

static inline void
sig_precompile_digest( uchar const   txn_digest[ static 32 ],
                       uchar const * instr_data,
                       ulong         instr_data_sz,
                       uchar         out[ static 32 ] ) {
  fd_sha256_t sha[1];
  fd_sha256_init( sha );
  fd_sha256_append( sha, txn_digest, 32UL );
  fd_sha256_append( sha, instr_data, instr_data_sz );
  fd_sha256_fini( sha, out );
}

/* Fills tx_digs[ 32*i ] for every transaction and the batch digest. */
static void
sig_batch_digest( fd_txn_p_t const * txns,
                  ulong              txn_cnt,
                  uchar *            tx_digs,
                  uchar              out[ static 32 ] ) {
  for( ulong i = 0UL; i < txn_cnt; i++ ) sig_txn_digest( &txns[i], tx_digs + 32UL * i );
  fd_sha256_t sha[1];
  fd_sha256_init( sha );
  fd_sha256_append( sha, &txn_cnt, sizeof(ulong) );
  fd_sha256_append( sha, tx_digs, 32UL * txn_cnt );
  fd_sha256_fini( sha, out );
}


/* Precompile layout constants matching fd_precompiles.c */
#define ED25519_SIG_OFFSETS_SZ    (14UL)
#define ED25519_SIG_OFFSETS_START ( 2UL)
#define ED25519_DATA_START        (ED25519_SIG_OFFSETS_SZ + ED25519_SIG_OFFSETS_START)

typedef struct __attribute__((packed)) {
  ushort sig_offset;
  ushort sig_instr_idx;
  ushort pubkey_offset;
  ushort pubkey_instr_idx;
  ushort msg_offset;
  ushort msg_data_sz;
  ushort msg_instr_idx;
} fd_gpu_ed25519_sig_offs_t;

static inline int
resolve_precompile_slice( fd_txn_p_t const * txn_p,
                          uchar const *      cur_data,
                          ulong              cur_data_sz,
                          ushort             instr_idx,
                          ushort             offset,
                          ushort             sz,
                          uchar const **     out_ptr ) {
  uchar const * base = NULL;
  ulong         bsz  = 0UL;
  if( instr_idx == USHORT_MAX ) {
    base = cur_data;
    bsz  = cur_data_sz;
  } else {
    fd_txn_t const * txn = TXN( txn_p );
    if( FD_UNLIKELY( instr_idx >= txn->instr_cnt ) ) return -1;
    fd_txn_instr_t const * ins = &txn->instr[ instr_idx ];
    base = txn_p->payload + ins->data_off;
    bsz  = ins->data_sz;
  }
  if( FD_UNLIKELY( (ulong)offset + (ulong)sz > bsz ) ) return -1;
  *out_ptr = base + offset;
  return 0;
}

/* Verifies every outer signature and every well-formed top-level Ed25519
   precompile tuple of txns[0..txn_cnt) in one GPU batch (CPU on a Vulkan
   error).  tx_digs holds the transactions' digests.  Appends one cache
   entry per fully valid transaction and per fully valid precompile
   instruction to *inout_ents. */
static int
run_ed25519_block_batch( fd_gpu_coproc_t *    gpu,
                         fd_txn_p_t const *   txns,
                         ulong                txn_cnt,
                         uchar const *        tx_digs,
                         int *                out_all_valid,
                         ulong *              out_tx_sigs,
                         ulong *              out_pre_sigs,
                         ulong *              out_invalid_sigs,
                         ulong *              out_gpu_ns,
                         fd_gpu_sig_ent_t **  inout_ents,
                         ulong *              inout_ent_cap,
                         ulong *              out_ent_cnt ) {
  *out_all_valid    = 1;
  *out_tx_sigs      = 0UL;
  *out_pre_sigs     = 0UL;
  *out_invalid_sigs = 0UL;
  *out_gpu_ns       = 0UL;
  *out_ent_cnt      = 0UL;

  if( !txn_cnt ) return 0;

  ulong max_sigs  = 0UL;
  ulong max_bytes = 0UL;
  ulong max_pre   = 0UL;
  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    fd_txn_p_t const * tp  = &txns[i];
    fd_txn_t const *   txn = TXN( tp );
    max_sigs  += (ulong)txn->signature_cnt;
    max_bytes += (ulong)tp->payload_sz + 8UL;

    fd_acct_addr_t const * accts = fd_txn_get_acct_addrs( txn, tp->payload );
    for( ushort ix = 0U; ix < txn->instr_cnt; ix++ ) {
      fd_txn_instr_t const * ins = &txn->instr[ix];
      if( ins->program_id >= txn->acct_addr_cnt ) continue;
      if( FD_UNLIKELY( !memcmp( accts[ ins->program_id ].b, fd_solana_ed25519_sig_verify_program_id.key, 32UL ) ) ) {
        max_pre++;
        if( ins->data_sz >= ED25519_DATA_START ) max_sigs += (ulong)tp->payload[ ins->data_off ];
      }
    }
  }

  if( !max_sigs ) return 0;

  typedef struct { ulong txn_idx; ulong data_off; ulong data_sz; uint sig_start; uint sig_cnt; } pre_rec_t;

  fd_gpu_ed25519_item_t * items        = (fd_gpu_ed25519_item_t *)malloc( max_sigs * sizeof(fd_gpu_ed25519_item_t) );
  uchar *                 arena        = (uchar *)malloc( max_bytes ? max_bytes : 64UL );
  uchar *                 flags        = (uchar *)malloc( max_sigs );
  uint *                  tx_sig_start = (uint *)malloc( txn_cnt * sizeof(uint) );
  uchar *                 tx_sig_cnt   = (uchar *)malloc( txn_cnt );
  pre_rec_t *             pre_recs     = (pre_rec_t *)malloc( (max_pre ? max_pre : 1UL) * sizeof(pre_rec_t) );
  ulong                   pre_cnt      = 0UL;

  ulong const need_ents = txn_cnt + max_pre;
  if( need_ents > *inout_ent_cap ) {
    ulong ncap = need_ents < 4096UL ? 4096UL : (need_ents * 2UL);
    fd_gpu_sig_ent_t * ne = (fd_gpu_sig_ent_t *)realloc( *inout_ents, ncap * sizeof(fd_gpu_sig_ent_t) );
    if( ne ) {
      *inout_ents    = ne;
      *inout_ent_cap = ncap;
    }
  }

  if( !items || !arena || !flags || !tx_sig_start || !tx_sig_cnt || !pre_recs || need_ents > *inout_ent_cap ) {
    free( items ); free( arena ); free( flags );
    free( tx_sig_start ); free( tx_sig_cnt ); free( pre_recs );
    return -1;
  }

  ulong item_cnt  = 0UL;
  ulong arena_off = 0UL;
  ulong tx_sigs   = 0UL;
  ulong pre_sigs  = 0UL;

  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    fd_txn_p_t const * tp  = &txns[i];
    fd_txn_t const *   txn = TXN( tp );

    uint const pay_off = (uint)arena_off;
    memcpy( arena + arena_off, tp->payload, tp->payload_sz );
    arena_off += (ulong)tp->payload_sz;

    tx_sig_start[i] = (uint)item_cnt;
    tx_sig_cnt[i]   = txn->signature_cnt;

    uint const msg_off = pay_off + (uint)txn->message_off;
    uint const msg_sz  = (uint)fd_txn_msg_sz( txn, tp->payload_sz );
    for( uchar s = 0U; s < txn->signature_cnt; s++ ) {
      fd_gpu_ed25519_item_t * it = &items[ item_cnt++ ];
      memcpy( it->sig,    tp->payload + txn->signature_off + 64UL * (ulong)s, 64UL );
      memcpy( it->pubkey, tp->payload + txn->acct_addr_off + 32UL * (ulong)s, 32UL );
      it->msg_off = msg_off;
      it->msg_len = msg_sz;
      tx_sigs++;
    }

    fd_acct_addr_t const * accts = fd_txn_get_acct_addrs( txn, tp->payload );
    for( ushort ix = 0U; ix < txn->instr_cnt; ix++ ) {
      fd_txn_instr_t const * ins = &txn->instr[ix];
      if( ins->program_id >= txn->acct_addr_cnt ) continue;
      if( FD_LIKELY( memcmp( accts[ ins->program_id ].b, fd_solana_ed25519_sig_verify_program_id.key, 32UL ) != 0 ) ) continue;

      uchar const * idata = tp->payload + ins->data_off;
      ulong         isz   = ins->data_sz;
      if( isz < ED25519_DATA_START ) continue;
      ulong sc = idata[0];
      if( !sc || isz < sc * ED25519_SIG_OFFSETS_SZ + ED25519_SIG_OFFSETS_START ) continue;

      uint const p_start = (uint)item_cnt;
      int bounds_ok = 1;
      for( ulong k = 0UL; k < sc; k++ ) {
        fd_gpu_ed25519_sig_offs_t so;
        memcpy( &so, idata + ED25519_SIG_OFFSETS_START + k * ED25519_SIG_OFFSETS_SZ, sizeof(so) );
        uchar const * sig_p = NULL;
        uchar const * pk_p  = NULL;
        uchar const * msg_p = NULL;
        if( resolve_precompile_slice( tp, idata, isz, so.sig_instr_idx,    so.sig_offset,    64U,            &sig_p ) != 0 ||
            resolve_precompile_slice( tp, idata, isz, so.pubkey_instr_idx, so.pubkey_offset, 32U,            &pk_p  ) != 0 ||
            resolve_precompile_slice( tp, idata, isz, so.msg_instr_idx,    so.msg_offset,    so.msg_data_sz, &msg_p ) != 0 ) {
          bounds_ok = 0;
          break;
        }
        fd_gpu_ed25519_item_t * it = &items[ item_cnt++ ];
        memcpy( it->sig,    sig_p, 64UL );
        memcpy( it->pubkey, pk_p,  32UL );
        it->msg_off = pay_off + (uint)(msg_p - tp->payload);
        it->msg_len = (uint)so.msg_data_sz;
      }
      if( !bounds_ok ) {
        item_cnt = p_start;
        continue;
      }
      pre_sigs += sc;
      pre_recs[ pre_cnt++ ] = (pre_rec_t){ .txn_idx = i, .data_off = ins->data_off, .data_sz = isz, .sig_start = p_start, .sig_cnt = (uint)sc };
    }
  }

  ulong max_gpu_items = 0UL, max_gpu_arena = 0UL;
  (void)fd_gpu_coproc_ed25519_items_map( gpu, &max_gpu_items );
  (void)fd_gpu_coproc_msg_arena_map( gpu, &max_gpu_arena );
  if( !max_gpu_items ) max_gpu_items = 65536UL;

  ulong const t0_ns = now_ns_mono();
  int rc = 0;
  if( arena_off > max_gpu_arena ) {
    rc = FD_GPU_COPROC_ERR_OVERFLOW;
  } else {
    ulong cur = 0UL;
    while( cur < item_cnt ) {
      ulong step = item_cnt - cur;
      if( step > max_gpu_items ) step = max_gpu_items;
      rc = fd_gpu_ed25519_verify_batch_ex( gpu, items + cur, arena, arena_off, step, flags + cur );
      if( rc != 0 ) break;
      cur += step;
    }
  }
  *out_gpu_ns = now_ns_mono() - t0_ns;

  if( FD_UNLIKELY( rc != 0 ) ) {
    /* The GPU could not run the batch: verify everything on the CPU. */
    FD_LOG_WARNING(( "fd_exec_gpu: Ed25519 batch returned %d; verifying %lu signatures on the CPU", rc, item_cnt ));
    fd_sha512_t _sha[1];
    fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );
    for( ulong k = 0UL; k < item_cnt; k++ ) {
      flags[k] = (uchar)(fd_ed25519_verify( arena + items[k].msg_off,
                                            items[k].msg_len,
                                            items[k].sig,
                                            items[k].pubkey,
                                            sha ) == FD_ED25519_SUCCESS);
    }
    rc = 0;
  }

  fd_gpu_sig_ent_t * ents    = *inout_ents;
  ulong              ecnt    = 0UL;
  ulong              inv_cnt = 0UL;
  int                all_ok  = 1;

  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    uint st  = tx_sig_start[i];
    uint cnt = tx_sig_cnt[i];
    int  ok  = 1;
    for( uint s = 0U; s < cnt; s++ ) {
      if( FD_UNLIKELY( !flags[ st + s ] ) ) {
        ok = 0;
        inv_cnt++;
      }
    }
    if( ok ) {
      ents[ ecnt ].kind = FD_EXEC_GPU_SIG_KIND_TXN;
      memcpy( ents[ ecnt ].dig, tx_digs + 32UL * i, 32UL );
      ecnt++;
    } else {
      all_ok = 0;
    }
  }

  for( ulong p = 0UL; p < pre_cnt; p++ ) {
    uint st  = pre_recs[p].sig_start;
    uint cnt = pre_recs[p].sig_cnt;
    int  ok  = 1;
    for( uint s = 0U; s < cnt; s++ ) {
      if( FD_UNLIKELY( !flags[ st + s ] ) ) {
        ok = 0;
        inv_cnt++;
      }
    }
    if( ok ) {
      ulong const ti = pre_recs[p].txn_idx;
      ents[ ecnt ].kind = FD_EXEC_GPU_SIG_KIND_PRECOMPILE;
      sig_precompile_digest( tx_digs + 32UL * ti, txns[ti].payload + pre_recs[p].data_off, pre_recs[p].data_sz, ents[ ecnt ].dig );
      ecnt++;
    }
  }

  *out_all_valid    = all_ok;
  *out_tx_sigs      = tx_sigs;
  *out_pre_sigs     = pre_sigs;
  *out_invalid_sigs = inv_cnt;
  *out_ent_cnt      = ecnt;

  free( items ); free( arena ); free( flags );
  free( tx_sig_start ); free( tx_sig_cnt ); free( pre_recs );
  return rc;
}

static void *
lookahead_worker_main( void * arg ) {
  (void)arg;
  for(;;) {
    pthread_mutex_lock( &g_exec_gpu.la_mu );
    while( !g_exec_gpu.la_pending ) {
      pthread_cond_wait( &g_exec_gpu.la_cv, &g_exec_gpu.la_mu );
    }
    g_exec_gpu.la_pending = 0;
    g_exec_gpu.la_busy    = 1;
    ulong const cnt = g_exec_gpu.la_txns_cnt;
    pthread_mutex_unlock( &g_exec_gpu.la_mu );

    /* la_txns_copy, la_tx_digs, la_digest and la_ents are only replaced by
       a submitter that first waits for la_busy to clear. */
    int   all_valid = 1;
    ulong tx_sigs = 0UL, pre_sigs = 0UL, inv_sigs = 0UL, gpu_ns = 0UL, ecnt = 0UL;
    int rc = run_ed25519_block_batch( g_exec_gpu.coproc,
                                      g_exec_gpu.la_txns_copy,
                                      cnt,
                                      g_exec_gpu.la_tx_digs,
                                      &all_valid,
                                      &tx_sigs,
                                      &pre_sigs,
                                      &inv_sigs,
                                      &gpu_ns,
                                      &g_exec_gpu.la_ents,
                                      &g_exec_gpu.la_ent_cap,
                                      &ecnt );

    pthread_mutex_lock( &g_exec_gpu.la_mu );
    if( rc == 0 ) {
      /* Park the result in the completed ring; the result buffer swaps
         with the ring entry's so neither is reallocated per block. */
      fd_gpu_la_done_t * d = &g_exec_gpu.la_done[ g_exec_gpu.la_done_next++ & 1U ];
      fd_gpu_sig_ent_t * spare_ents = d->ents;
      ulong              spare_cap  = d->ent_cap;
      d->ents         = g_exec_gpu.la_ents;
      d->ent_cap      = g_exec_gpu.la_ent_cap;
      d->ent_cnt      = ecnt;
      d->all_valid    = all_valid;
      d->tx_sigs      = tx_sigs;
      d->pre_sigs     = pre_sigs;
      d->invalid_sigs = inv_sigs;
      d->gpu_ns       = gpu_ns;
      memcpy( d->digest, g_exec_gpu.la_digest, 32UL );
      d->valid        = 1;
      g_exec_gpu.la_ents    = spare_ents;
      g_exec_gpu.la_ent_cap = spare_cap;
    }
    g_exec_gpu.la_busy = 0;
    pthread_cond_broadcast( &g_exec_gpu.la_done_cv );
    pthread_mutex_unlock( &g_exec_gpu.la_mu );
  }
  return NULL;
}

static void
fd_exec_gpu_init_once( void ) {
  char const * env = getenv( "EMBERDANCER_GPU" );
  if( !env || !env[0] || !strcmp( env, "0" ) ||
      !strcasecmp( env, "off" ) || !strcasecmp( env, "false" ) ) {
    g_exec_gpu.enabled = 0;
    return;
  }

  fd_gpu_coproc_cfg_t cfg = {
    .max_acct_items    = 65536UL,
    .max_acct_arena_sz = (192UL << 20),
    .max_ed25519_items = 65536UL,
    .max_msg_arena_sz  = (64UL  << 20),
    .force_staging     = 0,
    .lthash_spv_path   = NULL,
    .ed25519_spv_path  = NULL
  };
  g_exec_gpu.coproc = fd_gpu_coproc_init( &cfg );
  if( !g_exec_gpu.coproc ) {
    FD_LOG_WARNING(( "fd_exec_gpu: Vulkan Wave32 GPU unavailable; running on CPU path" ));
    g_exec_gpu.enabled = 0;
    return;
  }

  g_exec_gpu.sig_cache_gen = (uint *)calloc( FD_EXEC_GPU_SIGCACHE_BUCKETS, sizeof(uint) );
  g_exec_gpu.sig_cache_key = (fd_gpu_sig_ent_t *)calloc( FD_EXEC_GPU_SIGCACHE_BUCKETS, sizeof(fd_gpu_sig_ent_t) );
  if( !g_exec_gpu.sig_cache_gen || !g_exec_gpu.sig_cache_key ) {
    free( g_exec_gpu.sig_cache_gen );
    free( g_exec_gpu.sig_cache_key );
    fd_gpu_coproc_destroy( g_exec_gpu.coproc );
    g_exec_gpu.coproc  = NULL;
    g_exec_gpu.enabled = 0;
    return;
  }

  for( uint i = 0U; i < FD_EXEC_GPU_MAX_CONCURRENT_BANKS; i++ ) {
    pthread_mutex_init( &g_exec_gpu.journals[i].arena_mu, NULL );
  }

  char const * env_min = getenv( "EMBERDANCER_GPU_LTHASH_MIN_ACCTS" );
  if( env_min && env_min[0] ) {
    char * end = NULL;
    unsigned long long v = strtoull( env_min, &end, 10 );
    if( end != env_min && *end == '\0' ) g_exec_gpu.lthash_gpu_min_accts = (ulong)v;
  }

  g_exec_gpu.sig_gen = 0U;
  g_exec_gpu.enabled = 1;
}

int
fd_exec_gpu_is_enabled( void ) {
  pthread_once( &g_exec_gpu.once, fd_exec_gpu_init_once );
  return g_exec_gpu.enabled;
}

void
fd_exec_gpu_set_enabled( int enabled ) {
  if( enabled ) {
    setenv( "EMBERDANCER_GPU", "1", 1 );
    pthread_once( &g_exec_gpu.once, fd_exec_gpu_init_once );
    if( g_exec_gpu.coproc ) g_exec_gpu.enabled = 1;
  } else {
    g_exec_gpu.enabled = 0;
  }
}

fd_gpu_coproc_t *
fd_exec_gpu_coproc( void ) {
  pthread_once( &g_exec_gpu.once, fd_exec_gpu_init_once );
  return g_exec_gpu.coproc;
}

/* -----------------------------------------------------------------------
   Subsystem 1: Multi-Fork Isolated Telescoping GPU Account LtHash
   ----------------------------------------------------------------------- */

static int
ensure_journal_allocated( fd_gpu_bank_journal_t * j ) {
  if( j->allocated ) return 0;
  j->bucket_cnt = FD_EXEC_GPU_INIT_BUCKETS;
  j->bucket_gen = (uint *)calloc( j->bucket_cnt, sizeof(uint) );
  j->bucket_idx = (uint *)calloc( j->bucket_cnt, sizeof(uint) );
  j->entry_cap  = FD_EXEC_GPU_INIT_ENTRIES;
  j->entries    = (fd_gpu_pre_entry_t *)malloc( j->entry_cap * sizeof(fd_gpu_pre_entry_t) );
  j->prev_arena_cap = FD_EXEC_GPU_INIT_ARENA_CAP;
  j->prev_arena     = (uchar *)malloc( j->prev_arena_cap );
  if( !j->bucket_gen || !j->bucket_idx || !j->entries || !j->prev_arena ) {
    free( j->bucket_gen ); j->bucket_gen = NULL;
    free( j->bucket_idx ); j->bucket_idx = NULL;
    free( j->entries    ); j->entries    = NULL;
    free( j->prev_arena ); j->prev_arena = NULL;
    return -1;
  }
  j->gen       = 1U;
  j->allocated = 1;
  return 0;
}

static int
rehash_journal_locked( fd_gpu_bank_journal_t * j ) {
  ulong new_cnt = j->bucket_cnt * 2UL;
  uint * ng = (uint *)calloc( new_cnt, sizeof(uint) );
  uint * ni = (uint *)calloc( new_cnt, sizeof(uint) );
  if( !ng || !ni ) {
    free( ng );
    free( ni );
    return -1;
  }
  uint const  gen  = 1U;
  ulong const mask = new_cnt - 1UL;
  for( ulong idx = 0UL; idx < j->entry_cnt; idx++ ) {
    ulong b = pubkey_hash64( j->entries[idx].pubkey ) & mask;
    while( ng[b] == gen ) b = (b + 1UL) & mask;
    ni[b] = (uint)idx;
    ng[b] = gen;
  }
  free( j->bucket_gen );
  free( j->bucket_idx );
  j->bucket_gen = ng;
  j->bucket_idx = ni;
  j->bucket_cnt = new_cnt;
  j->gen        = gen;
  return 0;
}

static inline fd_gpu_bank_journal_t *
find_active_journal( fd_bank_t const * bank ) {
  uint mask = __atomic_load_n( &g_exec_gpu.lt_active_mask, __ATOMIC_ACQUIRE );
  if( FD_LIKELY( !mask || !bank ) ) return NULL;
  while( mask ) {
    uint idx = (uint)__builtin_ctz( mask );
    mask &= (mask - 1U);
    fd_gpu_bank_journal_t * j = &g_exec_gpu.journals[idx];
    if( j->active && j->bank == bank && j->slot == bank->f.slot && j->bank_seq == bank->bank_seq ) {
      return j;
    }
  }
  return NULL;
}

void
fd_exec_gpu_lthash_slot_begin( fd_bank_t * bank ) {
  if( FD_UNLIKELY( !bank || bank->f.slot == 0UL ) ) return;
  if( !fd_exec_gpu_is_enabled() ) return;

  pthread_mutex_lock( &g_exec_gpu.lt_mu );
  /* 1. Idempotent check if already active for (bank, slot, bank_seq) */
  for( uint i = 0U; i < FD_EXEC_GPU_MAX_CONCURRENT_BANKS; i++ ) {
    fd_gpu_bank_journal_t * j = &g_exec_gpu.journals[i];
    if( j->active && j->bank == bank && j->slot == bank->f.slot && j->bank_seq == bank->bank_seq ) {
      pthread_mutex_unlock( &g_exec_gpu.lt_mu );
      return;
    }
  }

  /* Never interfere with explicit multi-tile OOB_RECORD tests when lthash_rec is set */
  if( bank->lthash_mode != FD_BANK_LTHASH_MODE_INBAND || bank->lthash_rec != NULL ) {
    pthread_mutex_unlock( &g_exec_gpu.lt_mu );
    return;
  }

  /* 2. Reclaim any stale journal previously attached to the same bank pointer
        (e.g. an abandoned/reset fork), else pick any free slot [0..15]. */
  int pick = -1;
  for( uint i = 0U; i < FD_EXEC_GPU_MAX_CONCURRENT_BANKS; i++ ) {
    if( g_exec_gpu.journals[i].active && g_exec_gpu.journals[i].bank == bank ) {
      g_exec_gpu.journals[i].active = 0;
      __atomic_and_fetch( &g_exec_gpu.lt_active_mask, ~(1U << i), __ATOMIC_RELEASE );
      pick = (int)i;
      break;
    }
  }
  if( pick < 0 ) {
    for( uint i = 0U; i < FD_EXEC_GPU_MAX_CONCURRENT_BANKS; i++ ) {
      if( !g_exec_gpu.journals[i].active && !g_exec_gpu.journals[i].finalizing ) { pick = (int)i; break; }
    }
  }
  if( FD_UNLIKELY( pick < 0 ) ) {
    /* All 16 concurrent fork journals occupied: gracefully leave bank in CPU INBAND mode! */
    FD_LOG_WARNING(( "fd_exec_gpu_lthash_slot_begin: all %u fork journals busy at slot %lu; keeping CPU INBAND LtHash",
                     FD_EXEC_GPU_MAX_CONCURRENT_BANKS, bank->f.slot ));
    pthread_mutex_unlock( &g_exec_gpu.lt_mu );
    return;
  }

  fd_gpu_bank_journal_t * j = &g_exec_gpu.journals[pick];
  if( FD_UNLIKELY( ensure_journal_allocated( j ) != 0 ) ) {
    FD_LOG_WARNING(( "fd_exec_gpu_lthash_slot_begin: journal alloc failed at slot %lu; keeping CPU INBAND LtHash",
                     bank->f.slot ));
    pthread_mutex_unlock( &g_exec_gpu.lt_mu );
    return;
  }

  j->gen++;
  if( FD_UNLIKELY( j->gen == 0U ) ) {
    memset( j->bucket_gen, 0, j->bucket_cnt * sizeof(uint) );
    j->gen = 1U;
  }

  j->entry_cnt       = 0UL;
  j->prev_arena_used = 0UL;
  j->oom_pre_cnt     = 0UL;
  fd_lthash_zero( &j->oom_pre_sum );
  j->saved_mode      = bank->lthash_mode;
  j->bank            = bank;
  j->slot            = bank->f.slot;
  j->bank_seq        = bank->bank_seq;
  j->active          = 1;
  bank->lthash_mode  = FD_BANK_LTHASH_MODE_OOB_SKIP;

  __atomic_or_fetch( &g_exec_gpu.lt_active_mask, (1U << (uint)pick), __ATOMIC_RELEASE );
  pthread_mutex_unlock( &g_exec_gpu.lt_mu );
}

int
fd_exec_gpu_lthash_active( fd_bank_t const * bank ) {
  return find_active_journal( bank ) != NULL;
}

void
fd_exec_gpu_lthash_record_pre( fd_bank_t *   bank,
                               uchar const   pubkey[ static 32 ],
                               uchar const   prev_owner[ static 32 ],
                               ulong         prev_lamports,
                               int           prev_executable,
                               uchar const * prev_data,
                               ulong         prev_data_len ) {
  fd_gpu_bank_journal_t * j = find_active_journal( bank );
  if( FD_UNLIKELY( !j ) ) return;

  __atomic_fetch_add( &g_exec_gpu.stats.lthash_write_touches, 1UL, __ATOMIC_RELAXED );

  pthread_mutex_lock( &j->arena_mu );
  if( FD_UNLIKELY( !j->active || j->bank != bank ) ) {
    /* Finalized between the lookup and the lock.  No write may race the
       slot-end fold, so there is nothing to record. */
    pthread_mutex_unlock( &j->arena_mu );
    return;
  }
  uint const  gen  = j->gen;
  ulong const mask = j->bucket_cnt - 1UL;
  ulong       b    = pubkey_hash64( pubkey ) & mask;

  for( ulong step = 0UL; step < j->bucket_cnt; step++ ) {
    if( j->bucket_gen[b] == gen ) {
      uint idx = j->bucket_idx[b];
      if( FD_LIKELY( !memcmp( j->entries[idx].pubkey, pubkey, 32UL ) ) ) {
        pthread_mutex_unlock( &j->arena_mu );
        return; /* Telescoped on this fork! */
      }
      b = (b + 1UL) & mask;
      continue;
    }

    /* Grow hash table before load factor exceeds 0.75 */
    if( FD_UNLIKELY( (j->entry_cnt + 1UL) * 4UL >= j->bucket_cnt * 3UL ) ) {
      if( rehash_journal_locked( j ) == 0 ) {
        /* Recompute bucket position in resized table */
        ulong const nmask = j->bucket_cnt - 1UL;
        b = pubkey_hash64( pubkey ) & nmask;
        while( j->bucket_gen[b] == j->gen ) b = (b + 1UL) & nmask;
      }
    }

    if( FD_UNLIKELY( j->entry_cnt >= j->entry_cap ) ) {
      ulong ncap = j->entry_cap * 2UL;
      fd_gpu_pre_entry_t * ne = (fd_gpu_pre_entry_t *)realloc( j->entries, ncap * sizeof(fd_gpu_pre_entry_t) );
      if( FD_UNLIKELY( !ne ) ) {
        /* Without an entry the account's final state would never be folded
           in and the bank hash would be silently wrong.  Host memory
           exhaustion is not a condition the fold can be completed under. */
        FD_LOG_CRIT(( "fd_exec_gpu_lthash_record_pre: out of memory growing the slot %lu LtHash journal to %lu entries",
                      bank->f.slot, ncap ));
      }
      j->entries   = ne;
      j->entry_cap = ncap;
    }

    ulong copy_len = (prev_lamports != 0UL && prev_data != NULL) ? prev_data_len : 0UL;
    ulong data_off = 0UL;
    int   pre_hashed_cpu = 0;
    if( copy_len > 0UL ) {
      ulong aligned_used = (j->prev_arena_used + 7UL) & ~7UL;
      if( FD_UNLIKELY( aligned_used + copy_len > j->prev_arena_cap ) ) {
        ulong ncap = j->prev_arena_cap * 2UL;
        while( ncap < aligned_used + copy_len ) ncap *= 2UL;
        uchar * na = (uchar *)realloc( j->prev_arena, ncap );
        if( !na ) {
          FD_LOG_WARNING(( "fd_exec_gpu_lthash_record_pre: OOM growing prev_arena (%lu B) at slot %lu; pre-hashing prev_0 on CPU",
                           ncap, bank->f.slot ));
          fd_lthash_value_t hpre[1];
          fd_hashes_account_lthash_simple( pubkey, prev_owner, prev_lamports, prev_executable, prev_data, prev_data_len, hpre );
          fd_lthash_add( &j->oom_pre_sum, hpre );
          j->oom_pre_cnt++;
          pre_hashed_cpu = 1;
          copy_len       = 0UL;
        } else {
          j->prev_arena     = na;
          j->prev_arena_cap = ncap;
        }
      }
      if( !pre_hashed_cpu ) {
        data_off = aligned_used;
        memcpy( j->prev_arena + data_off, prev_data, copy_len );
        j->prev_arena_used = data_off + copy_len;
      }
    }

    uint const eidx = (uint)j->entry_cnt++;
    fd_gpu_pre_entry_t * e = &j->entries[eidx];
    memcpy( e->pubkey, pubkey, 32UL );
    if( prev_lamports != 0UL && !pre_hashed_cpu ) {
      memcpy( e->prev_owner, prev_owner, 32UL );
      e->prev_lamports   = prev_lamports;
      e->prev_data_off   = data_off;
      e->prev_data_len   = copy_len;
      e->prev_executable = (uchar)(!!prev_executable);
    } else {
      memset( e->prev_owner, 0, 32UL );
      e->prev_lamports   = 0UL;
      e->prev_data_off   = 0UL;
      e->prev_data_len   = 0UL;
      e->prev_executable = 0U;
    }

    j->bucket_idx[b] = eidx;
    j->bucket_gen[b] = j->gen;
    pthread_mutex_unlock( &j->arena_mu );
    return;
  }

  /* Every bucket is occupied: the index could not be grown either. */
  FD_LOG_CRIT(( "fd_exec_gpu_lthash_record_pre: slot %lu LtHash journal index is full (%lu buckets) and could not grow",
                bank->f.slot, j->bucket_cnt ));
}

/* CPU reference for one chunk of staged deltas (used when a GPU dispatch fails). */
static void
cpu_fallback_lthash_chunk( fd_gpu_acct_delta_t const * items,
                           uchar const *               arena,
                           ulong                       n_items,
                           fd_lthash_value_t *         inout_delta ) {
  for( ulong k = 0UL; k < n_items; k++ ) {
    fd_gpu_acct_delta_t const * d = &items[k];
    if( (d->flags & FD_GPU_ACCT_DELTA_POST) && d->post_lamports != 0UL ) {
      fd_lthash_value_t hp[1];
      fd_hashes_account_lthash_simple( d->pubkey, d->post_owner, d->post_lamports,
                                       (int)d->post_executable, arena + d->post_data_off,
                                       (ulong)d->post_data_len, hp );
      fd_lthash_add( inout_delta, hp );
    }
    if( (d->flags & FD_GPU_ACCT_DELTA_PREV) && d->prev_lamports != 0UL ) {
      fd_lthash_value_t hq[1];
      fd_hashes_account_lthash_simple( d->pubkey, d->prev_owner, d->prev_lamports,
                                       (int)d->prev_executable, arena + d->prev_data_off,
                                       (ulong)d->prev_data_len, hq );
      fd_lthash_sub( inout_delta, hq );
    }
  }
}

/* 1 iff the account's final state equals its recorded pre-slot state. */
static inline int
journal_entry_cancelled( fd_gpu_bank_journal_t const * j,
                         fd_gpu_pre_entry_t const *    pre,
                         fd_acc_t const *              post ) {
  ulong const post_lamports = post->lamports;
  if( !post_lamports ) return !pre->prev_lamports;
  return post_lamports           == pre->prev_lamports   &&
         post->data_len          == pre->prev_data_len   &&
         (uchar)!!post->executable == pre->prev_executable &&
         !memcmp( post->owner, pre->prev_owner, 32UL )   &&
         ( !post->data_len || !memcmp( post->data, j->prev_arena + pre->prev_data_off, post->data_len ) );
}

void
fd_exec_gpu_set_lthash_gpu_min_accts( ulong min_accts ) {
  __atomic_store_n( &g_exec_gpu.lthash_gpu_min_accts, min_accts, __ATOMIC_RELAXED );
}

ulong
fd_exec_gpu_get_lthash_gpu_min_accts( void ) {
  return __atomic_load_n( &g_exec_gpu.lthash_gpu_min_accts, __ATOMIC_RELAXED );
}

int
fd_exec_gpu_lthash_slot_finalize( fd_bank_t *  bank,
                                  fd_accdb_t * accdb ) {
  if( FD_LIKELY( !__atomic_load_n( &g_exec_gpu.lt_active_mask, __ATOMIC_ACQUIRE ) || !bank ) ) return 0;

  pthread_mutex_lock( &g_exec_gpu.lt_mu );
  fd_gpu_bank_journal_t * j = NULL;
  uint j_idx = 0U;
  for( uint i = 0U; i < FD_EXEC_GPU_MAX_CONCURRENT_BANKS; i++ ) {
    fd_gpu_bank_journal_t * cand = &g_exec_gpu.journals[i];
    if( cand->active && cand->bank == bank && cand->slot == bank->f.slot && cand->bank_seq == bank->bank_seq ) {
      j     = cand;
      j_idx = i;
      break;
    }
  }
  if( !j ) {
    pthread_mutex_unlock( &g_exec_gpu.lt_mu );
    return 0;
  }

  /* Detach the journal from the active mask.  It stays reserved (finalizing)
     until the fold below is done, so a slot_begin on another bank cannot
     reuse and reset it while its entries are still being read. */
  pthread_mutex_lock( &j->arena_mu );
  j->active     = 0;
  j->finalizing = 1;
  __atomic_and_fetch( &g_exec_gpu.lt_active_mask, ~(1U << j_idx), __ATOMIC_RELEASE );
  bank->lthash_mode = j->saved_mode;

  ulong const unique_cnt = j->entry_cnt;
  __atomic_fetch_add( &g_exec_gpu.stats.lthash_slots,        1UL,        __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_exec_gpu.stats.lthash_unique_accts, unique_cnt, __ATOMIC_RELAXED );
  pthread_mutex_unlock( &g_exec_gpu.lt_mu );

  if( unique_cnt == 0UL ) {
    j->finalizing = 0;
    pthread_mutex_unlock( &j->arena_mu );
    return 0;
  }

  ulong const t_fin0 = now_ns_mono();

  fd_lthash_value_t slot_delta[1];
  fd_lthash_zero( slot_delta );
  fd_lthash_sub( slot_delta, &j->oom_pre_sum );

  ulong cancelled  = 0UL;
  ulong gpu_items  = 0UL;
  ulong cpu_items  = 0UL;
  ulong gpu_ns_acc = 0UL;

  /* The GPU only pays for itself on large batches: a dispatch has a fixed
     submit-and-wait cost and every byte is copied into device-visible
     memory first.  Below the threshold the fold is hashed on the CPU. */
  fd_gpu_coproc_t * gpu = g_exec_gpu.coproc;
  ulong max_items = 0UL, max_arena = 0UL;
  fd_gpu_acct_delta_t * bar_items = NULL;
  uchar *               bar_arena = NULL;
  int use_gpu = gpu && unique_cnt >= fd_exec_gpu_get_lthash_gpu_min_accts();
  if( use_gpu ) {
    /* The staging buffers are one device-wide resource: one fork at a time. */
    pthread_mutex_lock( &g_exec_gpu.lt_bar_mu );
    bar_items = fd_gpu_coproc_acct_items_map( gpu, &max_items );
    bar_arena = fd_gpu_coproc_acct_arena_map( gpu, &max_arena );
    if( FD_UNLIKELY( !bar_items || !bar_arena || !max_items || max_arena < (16UL << 20) ) ) {
      FD_LOG_WARNING(( "fd_exec_gpu_lthash_slot_finalize: GPU staging buffers unavailable at slot %lu; finalizing on CPU",
                       bank->f.slot ));
      pthread_mutex_unlock( &g_exec_gpu.lt_bar_mu );
      use_gpu = 0;
    }
  }

  ulong chunk_items = 0UL;
  ulong arena_used  = 0UL;

  for( ulong i = 0UL; i < unique_cnt; i++ ) {
    fd_gpu_pre_entry_t const * pre = &j->entries[i];

    fd_acc_t post_acc = fd_accdb_read_one( accdb, bank->accdb_fork_id, pre->pubkey );
    ulong const   post_lamports   = post_acc.lamports;
    ulong const   post_data_len   = post_lamports ? post_acc.data_len : 0UL;
    uchar const * post_data       = post_lamports ? post_acc.data     : NULL;
    uchar const * post_owner      = post_lamports ? post_acc.owner    : pre->prev_owner;
    uchar const   post_executable = post_lamports ? (uchar)(!!post_acc.executable) : (uchar)0;

    /* Telescoping cancellation: A -> ... -> A contributes nothing.  (An
       entry whose pre-state went to oom_pre_sum is stored as non-existent,
       so it only cancels if the account ends the slot non-existent.) */
    if( journal_entry_cancelled( j, pre, &post_acc ) ) {
      fd_accdb_unread_one( accdb, &post_acc );
      cancelled++;
      continue;
    }

    ulong const need_prev = pre->prev_lamports ? pre->prev_data_len : 0UL;
    ulong const need_post = post_data_len;
    ulong const need_tot  = ((need_prev + 3UL) & ~3UL) + ((need_post + 3UL) & ~3UL) + 16UL;

    if( !use_gpu || FD_UNLIKELY( need_tot > max_arena ) ) {
      /* CPU: both hashes of the pair through the interleaved BLAKE3 path. */
      fd_lthash_value_t h_prev[1], h_post[1];
      uchar const *       pk [2] = { pre->pubkey,                          pre->pubkey           };
      uchar const *       ow [2] = { pre->prev_owner,                      post_owner            };
      ulong               la [2] = { pre->prev_lamports,                   post_lamports         };
      int                 ex [2] = { (int)pre->prev_executable,            (int)post_executable  };
      uchar const *       da [2] = { j->prev_arena + pre->prev_data_off,   post_data             };
      ulong               dl [2] = { need_prev,                            need_post             };
      fd_lthash_value_t * out[2] = { h_prev,                               h_post                };
      fd_hashes_account_lthash_xn( 2UL, pk, ow, la, ex, da, dl, out );
      fd_accdb_unread_one( accdb, &post_acc );
      fd_lthash_add( slot_delta, h_post );
      fd_lthash_sub( slot_delta, h_prev );
      cpu_items++;
      continue;
    }

    if( chunk_items > 0UL &&
        (chunk_items >= max_items || ((arena_used + 3UL) & ~3UL) + need_tot > max_arena) ) {
      fd_gpu_coproc_bind_acct_arena( gpu, bar_arena, arena_used );
      ulong t0 = now_ns_mono();
      int rc = fd_gpu_lthash_accumulate_deltas( gpu, bar_items, chunk_items, slot_delta );
      gpu_ns_acc += now_ns_mono() - t0;
      if( FD_UNLIKELY( rc != FD_GPU_COPROC_SUCCESS ) ) {
        FD_LOG_WARNING(( "fd_exec_gpu_lthash_slot_finalize: GPU dispatch returned %d at slot %lu; hashing the chunk on CPU",
                         rc, bank->f.slot ));
        cpu_fallback_lthash_chunk( bar_items, bar_arena, chunk_items, slot_delta );
        cpu_items += chunk_items;
      } else {
        gpu_items += chunk_items;
      }
      chunk_items = 0UL;
      arena_used  = 0UL;
    }

    fd_gpu_acct_delta_t * d = &bar_items[ chunk_items++ ];
    memset( d, 0, sizeof(*d) );
    memcpy( d->pubkey, pre->pubkey, 32UL );

    uint flags = 0U;
    if( post_lamports != 0UL ) {
      flags |= FD_GPU_ACCT_DELTA_POST;
      memcpy( d->post_owner, post_owner, 32UL );
      d->post_lamports   = post_lamports;
      d->post_executable = post_executable;
      d->post_data_len   = (uint)post_data_len;
      arena_used         = (arena_used + 3UL) & ~3UL;
      d->post_data_off   = (uint)arena_used;
      if( post_data_len > 0UL ) {
        memcpy( bar_arena + arena_used, post_data, post_data_len );
        arena_used += post_data_len;
      }
    }
    if( pre->prev_lamports != 0UL ) {
      flags |= FD_GPU_ACCT_DELTA_PREV;
      memcpy( d->prev_owner, pre->prev_owner, 32UL );
      d->prev_lamports   = pre->prev_lamports;
      d->prev_executable = pre->prev_executable;
      d->prev_data_len   = (uint)pre->prev_data_len;
      arena_used         = (arena_used + 3UL) & ~3UL;
      d->prev_data_off   = (uint)arena_used;
      if( pre->prev_data_len > 0UL ) {
        memcpy( bar_arena + arena_used, j->prev_arena + pre->prev_data_off, pre->prev_data_len );
        arena_used += pre->prev_data_len;
      }
    }
    d->flags = flags;
    fd_accdb_unread_one( accdb, &post_acc );
  }

  if( chunk_items > 0UL ) {
    fd_gpu_coproc_bind_acct_arena( gpu, bar_arena, arena_used );
    ulong t0 = now_ns_mono();
    int rc = fd_gpu_lthash_accumulate_deltas( gpu, bar_items, chunk_items, slot_delta );
    gpu_ns_acc += now_ns_mono() - t0;
    if( FD_UNLIKELY( rc != FD_GPU_COPROC_SUCCESS ) ) {
      FD_LOG_WARNING(( "fd_exec_gpu_lthash_slot_finalize: GPU dispatch returned %d at slot %lu; hashing the chunk on CPU",
                       rc, bank->f.slot ));
      cpu_fallback_lthash_chunk( bar_items, bar_arena, chunk_items, slot_delta );
      cpu_items += chunk_items;
    } else {
      gpu_items += chunk_items;
    }
  }
  if( use_gpu ) pthread_mutex_unlock( &g_exec_gpu.lt_bar_mu );

  if( gpu_items || cpu_items || j->oom_pre_cnt ) {
    fd_lthash_value_t * bank_lt = fd_bank_lthash_locking_modify( bank );
    fd_lthash_add( bank_lt, slot_delta );
    fd_bank_lthash_end_locking_modify( bank );
  }

  __atomic_fetch_add( &g_exec_gpu.stats.lthash_cancelled_accts, cancelled,                 __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_exec_gpu.stats.lthash_gpu_items,       gpu_items,                 __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_exec_gpu.stats.lthash_cpu_items,       cpu_items,                 __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_exec_gpu.stats.lthash_gpu_ns,          gpu_ns_acc,                __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_exec_gpu.stats.lthash_finalize_ns,     now_ns_mono() - t_fin0,    __ATOMIC_RELAXED );

  j->finalizing = 0;
  pthread_mutex_unlock( &j->arena_mu );
  return 0;
}

/* -----------------------------------------------------------------------
   Subsystem 2: Block-Entry + Pipelined Lookahead Batch Ed25519 Verifier
   ----------------------------------------------------------------------- */

/* Publishes a batch's verified entries as the current cache generation.
   Caller holds sig_mu.  Readers run lock-free: a slot is invalidated
   before its key is rewritten and stamped with the generation afterwards,
   and sigcache_contains re-reads the stamp after comparing the key. */
static void
sigcache_publish_locked( fd_gpu_sig_ent_t const * ents,
                         ulong                    cnt,
                         uchar const              batch_digest[ static 32 ],
                         int                      all_valid ) {
  uint gen = __atomic_load_n( &g_exec_gpu.sig_gen, __ATOMIC_RELAXED ) + 1U;
  if( FD_UNLIKELY( gen == 0U ) ) {
    for( ulong b = 0UL; b < FD_EXEC_GPU_SIGCACHE_BUCKETS; b++ ) __atomic_store_n( &g_exec_gpu.sig_cache_gen[b], 0U, __ATOMIC_RELEASE );
    gen = 1U;
  }
  ulong const mask = FD_EXEC_GPU_SIGCACHE_BUCKETS - 1UL;

  for( ulong i = 0UL; i < cnt; i++ ) {
    ulong h;
    memcpy( &h, ents[i].dig, 8UL );
    ulong b = h & mask;
    for( ulong step = 0UL; step < 64UL; step++ ) {
      uint const bgen = __atomic_load_n( &g_exec_gpu.sig_cache_gen[b], __ATOMIC_RELAXED );
      if( bgen != gen ) {
        __atomic_store_n( &g_exec_gpu.sig_cache_gen[b], 0U, __ATOMIC_RELEASE );
        g_exec_gpu.sig_cache_key[b] = ents[i];
        __atomic_store_n( &g_exec_gpu.sig_cache_gen[b], gen, __ATOMIC_RELEASE );
        break;
      }
      if( g_exec_gpu.sig_cache_key[b].kind == ents[i].kind && !memcmp( g_exec_gpu.sig_cache_key[b].dig, ents[i].dig, 32UL ) ) break;
      b = (b + 1UL) & mask;
    }
  }
  memcpy( g_exec_gpu.sig_batch_digest, batch_digest, 32UL );
  g_exec_gpu.sig_batch_all_valid = all_valid;
  g_exec_gpu.sig_batch_known     = 1;
  __atomic_store_n( &g_exec_gpu.sig_gen, gen, __ATOMIC_RELEASE );
}

static inline int
sigcache_contains( uchar       kind,
                   uchar const dig[ static 32 ] ) {
  uint const gen = __atomic_load_n( &g_exec_gpu.sig_gen, __ATOMIC_ACQUIRE );
  if( !gen ) return 0;
  ulong const mask = FD_EXEC_GPU_SIGCACHE_BUCKETS - 1UL;
  ulong h;
  memcpy( &h, dig, 8UL );
  ulong b = h & mask;
  for( ulong step = 0UL; step < 64UL; step++ ) {
    if( __atomic_load_n( &g_exec_gpu.sig_cache_gen[b], __ATOMIC_ACQUIRE ) != gen ) return 0;
    fd_gpu_sig_ent_t const k = g_exec_gpu.sig_cache_key[b];
    if( k.kind == kind && !memcmp( k.dig, dig, 32UL ) ) {
      return __atomic_load_n( &g_exec_gpu.sig_cache_gen[b], __ATOMIC_ACQUIRE ) == gen;
    }
    b = (b + 1UL) & mask;
  }
  return 0;
}

int
fd_exec_gpu_verify_block_txns( fd_txn_p_t const * txns,
                               ulong              txn_cnt,
                               int *              out_all_valid ) {
  if( out_all_valid ) *out_all_valid = 1;
  if( !txn_cnt || !txns ) return 0;
  if( !fd_exec_gpu_is_enabled() ) return -1;

  uchar * tx_digs = (uchar *)malloc( 32UL * txn_cnt );
  if( FD_UNLIKELY( !tx_digs ) ) return -1;
  uchar batch_dig[32];
  sig_batch_digest( txns, txn_cnt, tx_digs, batch_dig );

  /* 1. The same batch was the last one verified. */
  pthread_mutex_lock( &g_exec_gpu.sig_mu );
  if( g_exec_gpu.sig_batch_known && !memcmp( g_exec_gpu.sig_batch_digest, batch_dig, 32UL ) ) {
    if( out_all_valid ) *out_all_valid = g_exec_gpu.sig_batch_all_valid;
    pthread_mutex_unlock( &g_exec_gpu.sig_mu );
    free( tx_digs );
    return 0;
  }
  pthread_mutex_unlock( &g_exec_gpu.sig_mu );

  /* 2. The lookahead worker has finished, or is working on, exactly this batch. */
  pthread_mutex_lock( &g_exec_gpu.la_mu );
  while( (g_exec_gpu.la_pending || g_exec_gpu.la_busy) && !memcmp( g_exec_gpu.la_digest, batch_dig, 32UL ) ) {
    pthread_cond_wait( &g_exec_gpu.la_done_cv, &g_exec_gpu.la_mu );
  }
  for( uint k = 0U; k < 2U; k++ ) {
    fd_gpu_la_done_t * d = &g_exec_gpu.la_done[k];
    if( !d->valid || memcmp( d->digest, batch_dig, 32UL ) ) continue;
    int const all_ok = d->all_valid;
    pthread_mutex_lock( &g_exec_gpu.sig_mu );
    sigcache_publish_locked( d->ents, d->ent_cnt, batch_dig, all_ok );
    g_exec_gpu.stats.sigverify_blocks++;
    g_exec_gpu.stats.sigverify_lookahead_hits++;
    g_exec_gpu.stats.sigverify_tx_sigs         += d->tx_sigs;
    g_exec_gpu.stats.sigverify_precompile_sigs += d->pre_sigs;
    g_exec_gpu.stats.sigverify_invalid_sigs    += d->invalid_sigs;
    g_exec_gpu.stats.sigverify_gpu_ns          += d->gpu_ns;
    pthread_mutex_unlock( &g_exec_gpu.sig_mu );
    d->valid = 0;
    pthread_mutex_unlock( &g_exec_gpu.la_mu );
    if( out_all_valid ) *out_all_valid = all_ok;
    free( tx_digs );
    return 0;
  }
  pthread_mutex_unlock( &g_exec_gpu.la_mu );

  /* 3. Verify now. */
  pthread_mutex_lock( &g_exec_gpu.sig_mu );
  int   all_ok = 1;
  ulong tx_sigs = 0UL, pre_sigs = 0UL, inv_sigs = 0UL, gpu_ns = 0UL, ecnt = 0UL;
  int rc = run_ed25519_block_batch( g_exec_gpu.coproc, txns, txn_cnt, tx_digs,
                                    &all_ok, &tx_sigs, &pre_sigs, &inv_sigs, &gpu_ns,
                                    &g_exec_gpu.sync_ents, &g_exec_gpu.sync_ent_cap, &ecnt );
  if( rc == 0 ) {
    sigcache_publish_locked( g_exec_gpu.sync_ents, ecnt, batch_dig, all_ok );
    g_exec_gpu.stats.sigverify_blocks++;
    g_exec_gpu.stats.sigverify_tx_sigs         += tx_sigs;
    g_exec_gpu.stats.sigverify_precompile_sigs += pre_sigs;
    g_exec_gpu.stats.sigverify_invalid_sigs    += inv_sigs;
    g_exec_gpu.stats.sigverify_gpu_ns          += gpu_ns;
    if( out_all_valid ) *out_all_valid = all_ok;
  }
  pthread_mutex_unlock( &g_exec_gpu.sig_mu );
  free( tx_digs );
  return rc;
}

void
fd_exec_gpu_prefetch_next_slot_sigs( fd_txn_p_t const * next_txns,
                                     ulong              next_txn_cnt ) {
  if( !next_txns || !next_txn_cnt ) return;
  if( !fd_exec_gpu_is_enabled() ) return;

  pthread_mutex_lock( &g_exec_gpu.la_mu );
  if( !g_exec_gpu.la_thread_started ) {
    if( pthread_create( &g_exec_gpu.la_thread, NULL, lookahead_worker_main, NULL ) == 0 ) {
      pthread_detach( g_exec_gpu.la_thread );
      g_exec_gpu.la_thread_started = 1;
    } else {
      pthread_mutex_unlock( &g_exec_gpu.la_mu );
      return;
    }
  }

  while( g_exec_gpu.la_busy ) {
    pthread_cond_wait( &g_exec_gpu.la_done_cv, &g_exec_gpu.la_mu );
  }

  if( next_txn_cnt > g_exec_gpu.la_txns_cap ) {
    ulong ncap = next_txn_cnt < 2048UL ? 2048UL : (next_txn_cnt * 2UL);
    fd_txn_p_t * nt = (fd_txn_p_t *)realloc( g_exec_gpu.la_txns_copy, ncap * sizeof(fd_txn_p_t) );
    uchar *      nd = (uchar *)realloc( g_exec_gpu.la_tx_digs, ncap * 32UL );
    if( nt ) g_exec_gpu.la_txns_copy = nt;
    if( nd ) g_exec_gpu.la_tx_digs   = nd;
    if( !nt || !nd ) {
      pthread_mutex_unlock( &g_exec_gpu.la_mu );
      return;
    }
    g_exec_gpu.la_txns_cap = ncap;
  }
  memcpy( g_exec_gpu.la_txns_copy, next_txns, next_txn_cnt * sizeof(fd_txn_p_t) );
  g_exec_gpu.la_txns_cnt = next_txn_cnt;
  sig_batch_digest( g_exec_gpu.la_txns_copy, next_txn_cnt, g_exec_gpu.la_tx_digs, g_exec_gpu.la_digest );
  g_exec_gpu.la_pending = 1;
  pthread_cond_signal( &g_exec_gpu.la_cv );
  pthread_mutex_unlock( &g_exec_gpu.la_mu );
}

int
fd_exec_gpu_txn_sig_is_verified( fd_txn_p_t const * txn_p ) {
  if( FD_LIKELY( !g_exec_gpu.enabled || !txn_p ) ) return 0;
  if( !__atomic_load_n( &g_exec_gpu.sig_gen, __ATOMIC_ACQUIRE ) ) return 0;
  uchar dig[32];
  sig_txn_digest( txn_p, dig );
  return sigcache_contains( FD_EXEC_GPU_SIG_KIND_TXN, dig );
}

int
fd_exec_gpu_precompile_ed25519_is_verified( fd_txn_p_t const * txn_p,
                                            uchar const *      instr_data,
                                            ulong              instr_data_sz ) {
  if( FD_LIKELY( !g_exec_gpu.enabled || !txn_p || !instr_data ) ) return 0;
  if( !__atomic_load_n( &g_exec_gpu.sig_gen, __ATOMIC_ACQUIRE ) ) return 0;
  uchar tx_dig[32], dig[32];
  sig_txn_digest( txn_p, tx_dig );
  sig_precompile_digest( tx_dig, instr_data, instr_data_sz, dig );
  return sigcache_contains( FD_EXEC_GPU_SIG_KIND_PRECOMPILE, dig );
}

void
fd_exec_gpu_get_stats( fd_exec_gpu_stats_t * out_stats ) {
  if( out_stats ) *out_stats = g_exec_gpu.stats;
}

void
fd_exec_gpu_reset_stats( void ) {
  memset( &g_exec_gpu.stats, 0, sizeof(g_exec_gpu.stats) );
}
