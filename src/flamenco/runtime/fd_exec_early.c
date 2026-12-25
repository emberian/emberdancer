/* SPDX-License-Identifier: AGPL-3.0-or-later */
#define _GNU_SOURCE
#include "fd_exec_early.h"
#include "fd_exec_conveyor.h"
#include "fd_executor.h"
#include "fd_exec_payer.h"
#include "fd_system_ids.h"
#include "../progcache/fd_progcache_user.h"
#include "program/fd_bpf_loader_program.h"
#include "sysvar/fd_sysvar_cache.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../tango/tempo/fd_tempo.h"

#include <sys/mman.h>

#define EARLY_MAGIC (0xF17EDA2CE7EA7110UL)

/* Transactions of one block, packed */
#define TXN_MEM_SZ  (6UL<<20)

/* Results of one tile: how many, and memory for all of them.  One result
   takes at most a quarter of it. */
#define RES_MAX     (256UL)
#define RES_MEM_SZ  (32UL<<20)

/* Accounts that a run copies, all together */
#define COPY_SZ     (16UL<<20)

/* How long a tile waits for its next transaction before it runs ahead */
#define QUIET_NS    (20000UL)

/* Address space for one account that a run writes.  Programs may grow an
   account up to 10 MiB. */
#define OWN_SZ      (12UL<<20)

#define ACCT_MAX    (FD_EXEC_SPEC_BIND_MAX)
FD_STATIC_ASSERT( MAX_TX_ACCOUNT_LOCKS<=ACCT_MAX, bind );

/* Smaller accounts are given to a run with a copy to write to.  Larger
   ones are copied on the first write, as fd_accdb_acquire_ab does it. */
#define LAZY_SZ_MIN (1024UL)

/* As in fd_accdb.c: from this size on, writers say which chunks they
   write */
#define TRACK_SZ_MIN    (32768UL)
#define TRACK_SHIFT_MIN (12U)

/* A transaction's state, in the low bits of ent.state.  With RUN, the
   tile running it is at tile<<3; with DONE, where the result is:
   ( id<<8 | tile )<<3.
   NONE -> RUN -> DONE -> RUN ... by execution tiles that are ahead,
   NONE -> SKIP when already ready or dispatched, and from any state to
   TURN by the tile that has the transaction's turn. */
#define ENT_NONE (0UL) /* nobody has run it */
#define ENT_RUN  (1UL) /* somebody is */
#define ENT_DONE (2UL) /* there is a result */
#define ENT_BAD  (3UL) /* not to be run (again) */
#define ENT_TURN (4UL) /* its turn has come */
#define ENT_SKIP (5UL) /* already ready or dispatched; never run early */
#define ENT_ST( w )             ( (w)&7UL )
#define ENT_RUN_AT( tile )      ( ( (tile)<<3 ) | ENT_RUN )
#define ENT_DONE_AT( tile, id ) ( ( ( (id)<<8 ) | (tile) )<<3 | ENT_DONE )
#define ENT_TILE( w )           ( ( (w)>>3 )&255UL )
#define ENT_ID( w )             ( (w)>>11 )

/* Who read an account: TAG_CNT sets of transactions, chosen by the
   account's address.  Transaction i is bit i%TAG_SPAN, so only that many
   from the first one whose turn has not come can be told apart, and no
   others are run. */
#define TAG_CNT  (4096UL)
#define TAG_SPAN (512UL)
#define TAG_WORD (TAG_SPAN/64UL)
FD_STATIC_ASSERT( FD_EXEC_EARLY_WINDOW<=TAG_SPAN, tag );

/* Results that one poll looks at */
#define LOOK_MAX (4UL)

struct early_ent {
  ulong state;
  uint  off;    /* where the packed transaction is in the block's memory */
  uint  tries;  /* runs that ended without a result */
};
typedef struct early_ent early_ent_t;

struct __attribute__((aligned(128))) early_block {
  ulong bank_idx;  /* ULONG_MAX if free */
  uint  txn_cnt;   /* transactions that can be looked at */
  uint  mem_used;
  uint  low __attribute__((aligned(128))); /* every transaction before had its turn.  A hint, may be too low. */
  uint  turns;     /* transactions that had their turn and are committed */
  ulong       suspect[ TAG_WORD ] __attribute__((aligned(128))); /* a set as in tag: something they read was changed */
  early_ent_t ent[ FD_EXEC_EARLY_TXN_MAX ] __attribute__((aligned(128)));
  ulong       tag[ TAG_CNT ][ TAG_WORD ] __attribute__((aligned(128)));
  uchar       mem[ TXN_MEM_SZ ];
};
typedef struct early_block early_block_t;

/* A packed transaction: this, the payload, the parsed transaction */
struct early_txn {
  ushort payload_sz;
  ushort desc_sz;
  uchar  meta[ offsetof(fd_txn_p_t, _)-offsetof(fd_txn_p_t, payload_sz) ];
};
typedef struct early_txn early_txn_t;

/* Who may use the memory of result i, in the low bits of res.state, with
   the result's id above.  Ids of a tile only grow, and result id is at
   index id%RES_MAX.  KEPT -> TAKEN by the tile with the turn, TAKEN ->
   FREE when it is done with it, KEPT -> FREE by the tile that owns it. */
#define RES_FREE  (0UL)
#define RES_KEPT  (1UL)
#define RES_TAKEN (2UL)

struct early_res {
  ulong state;
  ulong off;
};
typedef struct early_res early_res_t;

struct __attribute__((aligned(128))) early_out {
  __typeof__(((fd_txn_out_t *)0)->err)     err;
  __typeof__(((fd_txn_out_t *)0)->details) details;
  ulong bank_seq;
  uint  index_in_slot;
  uint  acct_cnt;
  uint  pd_cnt;    /* programdata accounts behind the named ones in key and name */
  uint  store_cnt;
  ulong nonce_idx;
  ulong nonce_rollback_data_len;
  ulong fee_payer_rollback_lamports;
  ulong payer_start;  /* the fee payer's balance before the fee, and the ones that would have done */
  ulong payer_least;
  ulong payer_most;
  uchar payer_owner[ 32UL ];
  int   payer_executable;
  uint  key_off;   /* offsets from this struct */
  uint  name_off;
  uint  store_off;
  uint  nonce_off;
  uchar is_writable [ ACCT_MAX ];
  uchar stake_update[ ACCT_MAX ];
  uchar vote_update [ ACCT_MAX ];
};
typedef struct early_out early_out_t;

/* An account to store.  Of one that the transaction failed on (fee payer
   and nonce) only idx is used. */
#define STORE_DATA_SAME (0) /* the data did not change, but for data_len */
#define STORE_DATA_ALL  (1) /* data_len bytes at data_off */
#define STORE_DATA_RUNS (2) /* run_cnt times a { uint lo, sz } and the bytes, aligned 8 */
struct early_store {
  ushort idx;
  uchar  executable;
  uchar  how;
  uint   run_cnt;
  uint   data_off;
  ulong  data_len;
  ulong  lamports;
  uchar  owner[ 32UL ];
};
typedef struct early_store early_store_t;

struct __attribute__((aligned(4096))) early_tile_shm {
  ulong       on __attribute__((aligned(128))); /* what the tile found in open and works on, or 0 */
  uint        stop __attribute__((aligned(128))); /* set to end a run, see fd_exec_early_stop.  The tile clears it before each. */
  early_res_t res[ RES_MAX ] __attribute__((aligned(128)));
  uchar       mem[ RES_MEM_SZ ] __attribute__((aligned(4096)));
};
typedef struct early_tile_shm early_tile_shm_t;

struct __attribute__((aligned(FD_EXEC_EARLY_ALIGN))) fd_exec_early_private {
  ulong magic;
  ulong tile_cnt;
  int   mode;

  /* The block being executed: bank_seq<<8 | its index in block + 1, or 0.
     A tile stores what it found here in its on, and goes on only if it
     finds the same again after a fence.  Who closes the block clears
     open, and waits after a fence until no tile has it in on. */
  ulong open __attribute__((aligned(128)));

  ulong idle    __attribute__((aligned(128))); /* see fd_exec_early_idle */
  ulong running __attribute__((aligned(128))); /* see fd_exec_early_running */
  ulong running_max; /* tiles that may be in a run at a time */
  ulong quiet_ns;    /* see QUIET_NS */

  early_block_t block[ FD_EXEC_EARLY_BLOCK_MAX ];

  /* early_tile_shm_t [ tile_cnt ] */
};

struct __attribute__((aligned(128))) fd_exec_early_tile_private {
  fd_exec_early_t *  early;
  early_tile_shm_t * shm;
  ulong              tile_idx;

  /* Results [ tail, head ) are KEPT or TAKEN, or FREE and not collected.
     Their memory is [ mem_tail, mem_head ) modulo RES_MEM_SZ. */
  ulong res_head;
  ulong res_tail;
  ulong mem_head;
  ulong mem_tail;

  /* The next transaction of a chain is on its way soon after the last one
     is done, and must not find the tile in an early run. */
  long quiet_until;
  long quiet_ticks;
  ulong last_open;

  early_block_t * turn_block;  /* of the transaction whose turn it is, NULL if not known */

  fd_txn_in_t         txn_in;
  fd_txn_p_t          txn;
  fd_exec_spec_bind_t bind;
  fd_exec_payer_t     payer;
  fd_acc_t            staged[ ACCT_MAX ];
  uchar *             copy;  /* COPY_SZ */
  uchar *             own;   /* ACCT_MAX times OWN_SZ */

  /* What a run read: the accounts it names, then programdata */
  fd_pubkey_t         key [ 2UL*ACCT_MAX ];
  ulong               name[ 2UL*ACCT_MAX ];
  uchar               is_own[ 2UL*ACCT_MAX ];
  uint                turns; /* early_block.turns before that */

  /* The part of another tile's result that says what it read */
  uchar look[ sizeof(early_out_t)+2UL*ACCT_MAX*( sizeof(fd_pubkey_t)+sizeof(ulong) )+8UL ] __attribute__((aligned(128)));

  fd_exec_early_metrics_t metrics;
};

static inline early_tile_shm_t *
tile_shm( fd_exec_early_t * early,
          ulong             tile_idx ) {
  return (early_tile_shm_t *)( early+1 )+tile_idx;
}

FD_FN_CONST ulong
fd_exec_early_footprint( ulong tile_cnt ) {
  if( FD_UNLIKELY( !tile_cnt || tile_cnt>FD_EXEC_EARLY_TILE_MAX ) ) return 0UL;
  return sizeof(fd_exec_early_t)+tile_cnt*sizeof(early_tile_shm_t);
}

void *
fd_exec_early_new( void * mem,
                   ulong  tile_cnt,
                   int    mode ) {
  if( FD_UNLIKELY( !mem || !fd_ulong_is_aligned( (ulong)mem, FD_EXEC_EARLY_ALIGN ) || !fd_exec_early_footprint( tile_cnt ) ) ) return NULL;
  fd_exec_early_t * early = mem;
  early->tile_cnt = tile_cnt;
  early->mode     = mode;
  early->open     = 0UL;
  early->idle     = tile_cnt==64UL ? ULONG_MAX : ( 1UL<<tile_cnt )-1UL;
  early->running  = 0UL;
  early->running_max = tile_cnt>1UL ? tile_cnt-1UL : 1UL;
  early->quiet_ns = QUIET_NS;
  for( ulong i=0UL; i<FD_EXEC_EARLY_BLOCK_MAX; i++ ) {
    early->block[ i ].bank_idx = ULONG_MAX;
    early->block[ i ].txn_cnt  = 0U;
    early->block[ i ].turns    = 0U;
  }
  for( ulong i=0UL; i<tile_cnt; i++ ) {
    early_tile_shm_t * t = tile_shm( early, i );
    t->on   = 0UL;
    t->stop = 0U;
    memset( t->res, 0, sizeof(t->res) );
  }
  FD_VOLATILE( early->magic ) = EARLY_MAGIC;
  return early;
}

fd_exec_early_t *
fd_exec_early_join( void * mem ) {
  fd_exec_early_t * early = mem;
  if( FD_UNLIKELY( !early || early->magic!=EARLY_MAGIC ) ) return NULL;
  return early;
}

ulong const *
fd_exec_early_running( fd_exec_early_t const * early ) {
  return &early->running;
}

ulong *
fd_exec_early_idle( fd_exec_early_t * early ) {
  return &early->idle;
}

void
fd_exec_early_stop( fd_exec_early_t * early,
                    ulong             tile_idx ) {
  if( FD_LIKELY( !( FD_VOLATILE_CONST( early->running )>>tile_idx & 1UL ) ) ) return;
  FD_VOLATILE( tile_shm( early, tile_idx )->stop ) = 1U;
}

/* ============================================================================
 * Replay tile
 * ============================================================================ */

static early_block_t *
block_query( fd_exec_early_t * early,
             ulong             bank_idx ) {
  for( ulong i=0UL; i<FD_EXEC_EARLY_BLOCK_MAX; i++ ) if( FD_VOLATILE_CONST( early->block[ i ].bank_idx )==bank_idx ) return &early->block[ i ];
  return NULL;
}

static early_block_t *
block_new( fd_exec_early_t * early,
           ulong             bank_idx ) {
  early_block_t * b = block_query( early, ULONG_MAX );
  if( FD_UNLIKELY( !b ) ) return NULL;
  b->txn_cnt  = 0U;
  b->mem_used = 0U;
  b->low      = 0U;
  b->turns    = 0U;
  memset( b->suspect, 0, sizeof(b->suspect) );
  memset( b->tag,     0, sizeof(b->tag)     );
  FD_VOLATILE( b->bank_idx ) = bank_idx;
  return b;
}

void
fd_exec_early_publish( fd_exec_early_t *  early,
                       ulong              bank_idx,
                       ulong              index_in_slot,
                       fd_txn_p_t const * txn,
                       int                able ) {
  early_block_t * b = block_query( early, bank_idx );
  if( FD_UNLIKELY( !b ) ) {
    if( FD_UNLIKELY( index_in_slot ) ) return; /* there was no room when it began */
    b = block_new( early, bank_idx );
    if( FD_UNLIKELY( !b ) ) return;
  }
  if( FD_UNLIKELY( index_in_slot!=b->txn_cnt || index_in_slot>=FD_EXEC_EARLY_TXN_MAX ) ) return;

  fd_txn_t const * desc    = TXN( txn );
  ulong            desc_sz = fd_txn_footprint( desc->instr_cnt, desc->addr_table_lookup_cnt );
  ulong            desc_at = fd_ulong_align_up( sizeof(early_txn_t)+txn->payload_sz, alignof(fd_txn_t) );
  ulong            sz      = fd_ulong_align_up( desc_at+desc_sz, 64UL );
  if( FD_UNLIKELY( b->mem_used+sz>TXN_MEM_SZ ) ) return;

  early_txn_t * p = (early_txn_t *)( b->mem+b->mem_used );
  p->payload_sz = txn->payload_sz;
  p->desc_sz    = (ushort)desc_sz;
  memcpy( p->meta, &txn->payload_sz, sizeof(p->meta) );
  memcpy( p+1, txn->payload, txn->payload_sz );
  memcpy( (uchar *)p+desc_at, desc, desc_sz );

  early_ent_t * e = &b->ent[ index_in_slot ];
  e->state = !able ? ENT_BAD : able<0 ? ENT_SKIP : ENT_NONE;
  e->off   = b->mem_used;
  e->tries = 0U;
  b->mem_used += (uint)sz;
  FD_COMPILER_MFENCE();  /* the transaction before its count */
  FD_VOLATILE( b->txn_cnt ) = (uint)index_in_slot+1U;
}

void
fd_exec_early_dispatched( fd_exec_early_t * early,
                          ulong             bank_idx,
                          ulong             index_in_slot ) {
  if( FD_UNLIKELY( index_in_slot>=FD_EXEC_EARLY_TXN_MAX ) ) return;
  early_block_t * b = block_query( early, bank_idx );
  if( FD_UNLIKELY( !b || index_in_slot>=FD_VOLATILE_CONST( b->txn_cnt ) ) ) return;
  early_ent_t * e = &b->ent[ index_in_slot ];
  if( FD_VOLATILE_CONST( e->state )==ENT_NONE ) FD_ATOMIC_CAS( &e->state, ENT_NONE, ENT_SKIP );
}

void
fd_exec_early_open( fd_exec_early_t * early,
                    ulong             bank_idx,
                    ulong             bank_seq ) {
  FD_TEST( !early->open );
  early_block_t * b = block_query( early, bank_idx );
  if( FD_UNLIKELY( !b ) ) {
    /* No transaction has been parsed yet, or there was no room when the
       first one was.  Then the next one will not be the first and is
       refused. */
    b = block_new( early, bank_idx );
    if( FD_UNLIKELY( !b ) ) return;
  }
  FD_COMPILER_MFENCE();  /* the bank before open */
  FD_VOLATILE( early->open ) = ( bank_seq<<8 ) | ( (ulong)( b-early->block )+1UL );
}

ulong
fd_exec_early_close( fd_exec_early_t * early,
                     ulong             bank_idx ) {
  early_block_t * b = block_query( early, bank_idx );
  if( FD_UNLIKELY( !b ) ) return 0UL;
  ulong ticks = 0UL;
  if( FD_LIKELY( early->open && ( early->open&255UL )==(ulong)( b-early->block )+1UL ) ) {
    ulong open = early->open;
    FD_VOLATILE( early->open ) = 0UL;
    FD_HW_MFENCE();  /* StoreLoad: closed before we look who is on it */
    long t0 = fd_tickcount();
    for( ulong i=0UL; i<early->tile_cnt; i++ ) {
      early_tile_shm_t * t = tile_shm( early, i );
      if( FD_UNLIKELY( FD_VOLATILE_CONST( t->on )==open ) ) FD_VOLATILE( t->stop ) = 1U;
    }
    for( ulong i=0UL; i<early->tile_cnt; i++ ) {
      early_tile_shm_t const * t = tile_shm( early, i );
      while( FD_VOLATILE_CONST( t->on )==open ) FD_SPIN_PAUSE();
    }
    FD_COMPILER_MFENCE();
    ticks = (ulong)( fd_tickcount()-t0 );
  }
  FD_VOLATILE( b->bank_idx ) = ULONG_MAX;
  return ticks;
}

/* ============================================================================
 * Execution tile: running ahead
 * ============================================================================ */

fd_exec_early_tile_t *
fd_exec_early_tile_new( fd_exec_early_t * early,
                        ulong             tile_idx ) {
  if( FD_UNLIKELY( !early || tile_idx>=early->tile_cnt ) ) return NULL;
  /* Native code takes 47-bit addresses.  Pages are only backed once
     touched. */
  ulong  head_sz = fd_ulong_align_up( sizeof(fd_exec_early_tile_t), 4096UL );
  ulong  sz      = head_sz+COPY_SZ+ACCT_MAX*OWN_SZ;
  void * p       = mmap( (void *)( 0x0000280000000000UL+tile_idx*0x0000000100000000UL ), sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
  if( FD_UNLIKELY( p==MAP_FAILED ) ) return NULL;
  if( FD_UNLIKELY( (ulong)p+sz>(1UL<<47) ) ) { munmap( p, sz ); return NULL; }
  fd_exec_early_tile_t * tile = p; /* all zero */
  tile->early    = early;
  tile->shm      = tile_shm( early, tile_idx );
  tile->tile_idx = tile_idx;
  tile->copy     = (uchar *)p+head_sz;
  tile->own      = tile->copy+COPY_SZ;
  tile->quiet_ticks = (long)( (double)early->quiet_ns*fd_tempo_tick_per_ns( NULL ) );
  return tile;
}

fd_exec_early_metrics_t const *
fd_exec_early_metrics( fd_exec_early_tile_t const * tile ) {
  return &tile->metrics;
}

/* res_reserve returns memory for a result of sz bytes, after it has
   given up older ones as needed, or NULL. */
static early_out_t *
res_reserve( fd_exec_early_tile_t * tile,
             ulong                  sz ) {
  sz = fd_ulong_align_up( sz, 128UL );
  if( FD_UNLIKELY( sz>RES_MEM_SZ/4UL ) ) return NULL;
  /* In one piece */
  ulong at = tile->mem_head%RES_MEM_SZ;
  if( at+sz>RES_MEM_SZ ) { tile->mem_head += RES_MEM_SZ-at; at = 0UL; }
  while( tile->res_head-tile->res_tail>=RES_MAX || tile->mem_head+sz-tile->mem_tail>RES_MEM_SZ ) {
    if( FD_UNLIKELY( tile->res_tail==tile->res_head ) ) { tile->mem_tail = tile->mem_head; break; }
    early_res_t * r    = &tile->shm->res[ tile->res_tail%RES_MAX ];
    ulong         kept = ( tile->res_tail<<2 ) | RES_KEPT;
    ulong         was  = FD_VOLATILE_CONST( r->state );
    if( was==kept ) was = FD_ATOMIC_CAS( &r->state, kept, ( tile->res_tail<<2 ) | RES_FREE );
    if( FD_UNLIKELY( ( was&3UL )==RES_TAKEN ) ) return NULL; /* it is being read */
    tile->res_tail++;
    tile->mem_tail = tile->res_tail<tile->res_head ? tile->shm->res[ tile->res_tail%RES_MAX ].off : tile->mem_head;
  }
  FD_COMPILER_MFENCE();
  return (early_out_t *)( tile->shm->mem+at );
}

/* acct_stage gives the run account i as it is on the bank's fork, in
   copies.  Returns the bytes copied, or ULONG_MAX if it cannot be had. */
static ulong
acct_stage( fd_exec_early_tile_t * tile,
            fd_accdb_t *           accdb,
            fd_accdb_fork_id_t     fork_id,
            ulong                  i,
            ulong                  used ) {
  uint       s   = tile->bind.cnt;
  fd_acc_t * acc = &tile->staged[ s ];
  uchar *    was = tile->copy+used;
  uchar *    own = tile->own+(ulong)s*OWN_SZ;

  memset( acc, 0, sizeof(fd_acc_t) );
  if( FD_UNLIKELY( !fd_accdb_read_named( accdb, fork_id, tile->key[ i ].uc, COPY_SZ-used, &tile->name[ i ], &acc->lamports, &acc->executable, acc->owner, was, &acc->data_len ) ) ) return ULONG_MAX;
  memcpy( acc->pubkey,      tile->key[ i ].uc, 32UL );
  memcpy( acc->prior_owner, acc->owner,        32UL );
  acc->prior_lamports   = acc->lamports;
  acc->prior_executable = acc->executable;
  acc->prior_data_len   = acc->data_len;
  acc->prior_data       = acc->lamports ? was : NULL;
  acc->_writable        = 1;
  acc->_acc             = UINT_MAX;
  acc->_cidx            = UINT_MAX;
  acc->_staging         = UINT_MAX;
  acc->_own             = own;
  if( acc->data_len>=LAZY_SZ_MIN ) {
    acc->data  = was;
    acc->_lazy = FD_ACCDB_LAZY_UNOWN;
    if( acc->data_len>=TRACK_SZ_MIN ) {
      acc->_dirty_shift = TRACK_SHIFT_MIN;
      while( ( acc->data_len-1UL )>>acc->_dirty_shift>=256UL ) acc->_dirty_shift++;
    }
  } else {
    memcpy( own, was, acc->data_len );
    acc->data  = own;
    acc->_lazy = FD_ACCDB_LAZY_NONE;
  }

  fd_exec_spec_acct_t * b = &tile->bind.acct[ s ];
  b->key         = tile->key[ i ];
  b->staged      = acc;
  b->idx_in_txn  = -1;
  b->lamports_lo = acc->lamports;
  tile->bind.cnt = s+1U;
  return acc->data_len;
}

/* programdata_names appends the programdata accounts of the programs that
   the transaction names to key and name, as setup found them.  Returns
   how many, or ULONG_MAX if one has a version of the block's own fork:
   there is no telling which version the run saw.  If there is none now,
   there was none during the run. */
static ulong
programdata_names( fd_exec_early_tile_t * tile,
                   fd_accdb_t *           accdb,
                   fd_accdb_fork_id_t     fork_id,
                   fd_txn_out_t const *   txn_out ) {
  ulong         cnt = 0UL;
  fd_pubkey_t * key = tile->key+txn_out->accounts.cnt;
  for( ulong i=0UL; i<txn_out->accounts.cnt; i++ ) {
    fd_acc_t const * acc = txn_out->accounts.account[ i ];
    if( FD_LIKELY( !acc || !acc->prior_data || memcmp( acc->prior_owner, fd_solana_bpf_loader_upgradeable_program_id.key, 32UL ) ) ) continue;
    fd_bpf_state_t state[ 1 ];
    if( FD_UNLIKELY( fd_bpf_loader_program_get_state2( acc->prior_data, acc->prior_data_len, state )!=FD_EXECUTOR_INSTR_SUCCESS ||
                     state->discriminant!=FD_BPF_STATE_PROGRAM ) ) continue;
    key[ cnt++ ] = state->inner.program.programdata_address;
  }
  if( !cnt ) return 0UL;
  fd_accdb_names( accdb, fork_id, cnt, key, tile->name+txn_out->accounts.cnt, tile->is_own+txn_out->accounts.cnt );
  for( ulong i=0UL; i<cnt; i++ ) if( FD_UNLIKELY( tile->is_own[ txn_out->accounts.cnt+i ] ) ) return ULONG_MAX;
  return cnt;
}

/* data_how decides how the data of a changed account is kept, and sets sz
   to the bytes that takes. */
static int
data_how( fd_acc_t const * acc,
          uint *           run_cnt,
          ulong *          sz ) {
  *run_cnt = 0U;
  *sz      = 0UL;
  if( FD_UNLIKELY( !acc->lamports || !acc->data_len ) ) return STORE_DATA_ALL;
  if( acc->data==acc->prior_data ) return STORE_DATA_SAME;
  if( acc->_dirty_shift && acc->data_len<=acc->prior_data_len ) {
    for( ulong lo, hi=0UL; fd_accdb_acc_dirty_next( acc, &lo, &hi ); ) { ++*run_cnt; *sz += 8UL+fd_ulong_align_up( hi-lo, 8UL ); }
    return STORE_DATA_RUNS;
  }
  *sz = acc->data_len;
  return STORE_DATA_ALL;
}

/* result_keep puts what the run left into a result.  Returns its id, or
   ULONG_MAX and a reason.  The accounts are still held. */
static ulong
result_keep( fd_exec_early_tile_t * tile,
             fd_bank_t const *      bank,
             ulong                  index_in_slot,
             fd_txn_out_t *         out,
             ulong                  pd_cnt,
             int *                  why ) {
  ulong const cnt = out->accounts.cnt;

  /* Which accounts to store, and how much there is to keep */
  ushort idx [ ACCT_MAX ];
  uchar  how [ ACCT_MAX ];
  uint   runs[ ACCT_MAX ];
  ulong  store_cnt = 0UL;
  ulong  sz        = fd_ulong_align_up( sizeof(early_out_t), 8UL );
  ulong  key_off   = sz; sz += ( cnt+pd_cnt )*sizeof(fd_pubkey_t);
  ulong  name_off  = sz; sz += ( cnt+pd_cnt )*sizeof(ulong);
  ulong  nonce_off = sz; sz += fd_ulong_align_up( out->accounts.nonce_rollback_data_len, 8UL );
  ulong  data_sz   = 0UL;
  if( FD_LIKELY( !out->err.txn_err ) ) {
    for( ulong i=0UL; i<cnt; i++ ) {
      if( !out->accounts.is_writable[ i ] || !out->accounts.touched[ i ] ) continue;
      fd_acc_t * acc = out->accounts.account[ i ];
      if( FD_UNLIKELY( acc->pd_write ) ) { *why = FD_EXEC_EARLY_RUN_LOADER; return ULONG_MAX; }
      if( FD_UNLIKELY( !acc->lamports ) ) { /* as fd_runtime_commit_txn */
        acc->data_len   = 0UL;
        acc->executable = 0;
        memset( acc->owner, 0, 32UL );
      }
      if( !fd_runtime_account_changed( acc ) && !out->accounts.stake_update[ i ] && !out->accounts.vote_update[ i ] ) continue;
      ulong bytes;
      idx[ store_cnt ] = (ushort)i;
      how[ store_cnt ] = (uchar)data_how( acc, &runs[ store_cnt ], &bytes );
      store_cnt++;
      data_sz += fd_ulong_align_up( bytes, 8UL );
    }
  } else if( !out->err.is_noop ) {
    ulong nonce_idx = out->accounts.nonce_idx_in_txn;
    idx[ store_cnt++ ] = (ushort)FD_FEE_PAYER_TXN_IDX;
    if( FD_UNLIKELY( nonce_idx!=ULONG_MAX && nonce_idx!=FD_FEE_PAYER_TXN_IDX ) ) idx[ store_cnt++ ] = (ushort)nonce_idx;
  }
  ulong store_off = sz; sz += store_cnt*sizeof(early_store_t);
  ulong data_off  = sz; sz += data_sz;

  ulong         id = tile->res_head;
  early_out_t * r  = res_reserve( tile, sz );
  if( FD_UNLIKELY( !r ) ) { *why = FD_EXEC_EARLY_RUN_FULL; return ULONG_MAX; }

  r->err     = out->err;
  r->details = out->details;
  r->bank_seq                    = bank->bank_seq;
  r->index_in_slot               = (uint)index_in_slot;
  r->acct_cnt                    = (uint)cnt;
  r->pd_cnt                      = (uint)pd_cnt;
  r->store_cnt                   = (uint)store_cnt;
  r->nonce_idx                   = out->accounts.nonce_idx_in_txn;
  r->nonce_rollback_data_len     = out->accounts.nonce_rollback_data_len;
  r->fee_payer_rollback_lamports = out->accounts.fee_payer_rollback_lamports;
  fd_acc_t const * payer = out->accounts.account[ FD_FEE_PAYER_TXN_IDX ];
  int              plain = payer && !payer->prior_data_len; /* one with data is a nonce account, and has to stay as it was */
  r->payer_start                 = plain ? tile->payer.start : 0UL;
  r->payer_least                 = plain ? tile->payer.least : 1UL;
  r->payer_most                  = plain ? tile->payer.most  : 0UL;
  r->payer_executable            = plain && payer->prior_executable;
  memset( r->payer_owner, 0, 32UL );
  if( FD_LIKELY( plain ) ) memcpy( r->payer_owner, payer->prior_owner, 32UL );
  r->key_off                     = (uint)key_off;
  r->name_off                    = (uint)name_off;
  r->store_off                   = (uint)store_off;
  r->nonce_off                   = (uint)nonce_off;
  memcpy( r->is_writable,  out->accounts.is_writable,  cnt );
  memcpy( r->stake_update, out->accounts.stake_update, cnt );
  memcpy( r->vote_update,  out->accounts.vote_update,  cnt );
  uchar * base = (uchar *)r;
  memcpy( base+key_off,   tile->key,                         ( cnt+pd_cnt )*sizeof(fd_pubkey_t) );
  memcpy( base+name_off,  tile->name,                        ( cnt+pd_cnt )*sizeof(ulong)       );
  memcpy( base+nonce_off, out->accounts.nonce_rollback_data, r->nonce_rollback_data_len         );

  early_store_t * st = (early_store_t *)( base+store_off );
  for( ulong k=0UL; k<store_cnt; k++ ) {
    st[ k ].idx = idx[ k ];
    if( FD_UNLIKELY( out->err.txn_err ) ) continue;
    fd_acc_t const * acc = out->accounts.account[ idx[ k ] ];
    st[ k ].executable = (uchar)!!acc->executable;
    st[ k ].how        = how [ k ];
    st[ k ].run_cnt    = runs[ k ];
    st[ k ].data_off   = (uint)data_off;
    st[ k ].data_len   = acc->data_len;
    st[ k ].lamports   = acc->lamports;
    memcpy( st[ k ].owner, acc->owner, 32UL );
    if( how[ k ]==STORE_DATA_ALL ) {
      memcpy( base+data_off, acc->data, acc->data_len );
      data_off += fd_ulong_align_up( acc->data_len, 8UL );
    } else if( how[ k ]==STORE_DATA_RUNS ) {
      for( ulong lo, hi=0UL; fd_accdb_acc_dirty_next( acc, &lo, &hi ); ) {
        FD_STORE( uint, base+data_off,     (uint)lo      );
        FD_STORE( uint, base+data_off+4UL, (uint)(hi-lo) );
        memcpy( base+data_off+8UL, acc->data+lo, hi-lo );
        data_off += 8UL+fd_ulong_align_up( hi-lo, 8UL );
      }
    }
  }
  FD_TEST( data_off==sz );
  tile->metrics.kept_bytes += data_sz;

  early_res_t * res = &tile->shm->res[ id%RES_MAX ];
  res->off = tile->mem_head;
  tile->mem_head += fd_ulong_align_up( sz, 128UL );
  tile->res_head  = id+1UL;
  FD_COMPILER_MFENCE();  /* the result before its state */
  FD_VOLATILE( res->state ) = ( id<<2 ) | RES_KEPT;
  return id;
}

/* early_run_once executes the transaction on what is there now.  Returns
   the id of its result, or ULONG_MAX and why there is none: RUN_CNT if
   it has to be run again with show_payer (see fd_exec_payer.h).  Leaves
   nothing acquired. */
static ulong
early_run_once( fd_exec_early_tile_t * tile,
                fd_runtime_t *         rt,
                fd_bank_t *            bank,
                fd_txn_in_t const *    in,
                fd_txn_out_t *         out,
                int                    show_payer,
                int *                  why ) {
  fd_txn_t const *   txn     = TXN( in->txn );
  fd_accdb_fork_id_t fork_id = bank->accdb_fork_id;
  fd_runtime_sysvar_cache_refresh( rt, bank );

  /* All accounts it names, as fd_executor_setup_accounts_for_txn has them */
  ulong cnt = txn->acct_addr_cnt;
  *why = FD_EXEC_EARLY_RUN_LOOKUP;
  if( FD_UNLIKELY( cnt+txn->addr_table_adtl_cnt>MAX_TX_ACCOUNT_LOCKS ) ) return ULONG_MAX;
  memcpy( tile->key, in->txn->payload+txn->acct_addr_off, cnt*sizeof(fd_pubkey_t) );
  fd_txn_in_t in2 = *in;
  if( txn->addr_table_adtl_cnt ) {
    fd_slot_hashes_t slot_hashes[ 1 ];
    if( FD_UNLIKELY( !fd_sysvar_cache_slot_hashes_view( rt->sysvar_cache, slot_hashes ) ||
                     fd_runtime_load_txn_address_lookup_tables( txn, in->txn->payload, rt->accdb, bank->parent_accdb_fork_id, bank->f.slot, slot_hashes,
                                                                fd_type_pun( tile->key+cnt ) )!=FD_RUNTIME_EXECUTE_SUCCESS ) ) return ULONG_MAX;
    in2.resolved_alt = tile->key+cnt;
    cnt += txn->addr_table_adtl_cnt;
  }
  *why = FD_EXEC_EARLY_RUN_LOADER;
  for( ulong i=0UL; i<cnt; i++ ) {
    if( FD_UNLIKELY( fd_pubkey_eq( &tile->key[ i ], &fd_solana_bpf_loader_upgradeable_program_id ) ||
                     fd_pubkey_eq( &tile->key[ i ], &fd_solana_bpf_loader_v4_program_id ) ) ) return ULONG_MAX;
  }

  /* Copy the versions of the block's own fork.  The others are acquired
     from the parent's by setup. */
  *why = FD_EXEC_EARLY_RUN_COPY;
  fd_accdb_names( rt->accdb, fork_id, cnt, tile->key, tile->name, tile->is_own );
  tile->bind.cnt              = 0U;
  tile->bind.bound_cnt        = 0U;
  tile->bind.vm_only          = 0;
  tile->bind.instr_token_kind = FD_EXEC_TOKEN_KIND_NONE;
  tile->bind.use_fork         = 1;
  tile->bind.fork_id          = bank->parent_accdb_fork_id;
  tile->bind.stop             = &tile->shm->stop;
  tile->bind.stopped          = 0;
  ulong used = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    if( FD_UNLIKELY( FD_VOLATILE_CONST( tile->shm->stop ) ) ) { *why = FD_EXEC_EARLY_RUN_STOPPED; return ULONG_MAX; }
    if( !tile->is_own[ i ] ) continue;
    ulong sz = acct_stage( tile, rt->accdb, fork_id, i, used );
    if( FD_UNLIKELY( sz==ULONG_MAX ) ) return ULONG_MAX;
    used += fd_ulong_align_up( sz, 64UL );
  }
  if( FD_UNLIKELY( FD_VOLATILE_CONST( tile->shm->stop ) ) ) { *why = FD_EXEC_EARLY_RUN_STOPPED; return ULONG_MAX; }
  tile->metrics.copied_bytes += used;

  __typeof__(rt->metrics) metrics = rt->metrics; /* these count transactions */
  out->err.is_committable = 1;
  fd_exec_spec_tls_bind = &tile->bind;
  fd_exec_payer_begin( &tile->payer, show_payer );
  fd_runtime_prepare_and_execute_txn( rt, bank, &in2, out );
  fd_exec_payer_end();
  fd_exec_spec_tls_bind = NULL;
  rt->metrics = metrics;

  ulong id = ULONG_MAX;
  *why = FD_EXEC_EARLY_RUN_UNCOMMITTABLE;
  if( FD_UNLIKELY( tile->bind.stopped ) ) {
    *why = FD_EXEC_EARLY_RUN_STOPPED;
  } else if( FD_UNLIKELY( tile->payer.fault ) ) {
    *why = FD_EXEC_EARLY_RUN_CNT;
  } else if( FD_LIKELY( out->accounts.is_setup && out->err.is_committable ) ) {
    ulong pd_cnt = programdata_names( tile, rt->accdb, fork_id, out );
    if( FD_LIKELY( pd_cnt!=ULONG_MAX ) ) id = result_keep( tile, bank, in->index_in_slot, out, pd_cnt, why );
    else                                 *why = FD_EXEC_EARLY_RUN_LOADER;
  }

  if( FD_LIKELY( out->accounts.is_setup ) ) {
    fd_accdb_release_ab( rt->accdb, rt->accounts.account_cnt, rt->accounts.account, rt->accounts.executable_cnt, rt->accounts.executable );
  }
  rt->accounts.account_cnt    = 0UL;
  rt->accounts.executable_cnt = 0UL;
  out->accounts.is_setup      = 0;
  return id;
}

/* early_run is early_run_once, twice if need be. */
static ulong
early_run( fd_exec_early_tile_t * tile,
           fd_runtime_t *         rt,
           fd_bank_t *            bank,
           fd_txn_in_t const *    in,
           fd_txn_out_t *         out,
           int *                  why ) {
  ulong id = early_run_once( tile, rt, bank, in, out, 0, why );
  if( FD_UNLIKELY( *why==FD_EXEC_EARLY_RUN_CNT ) ) {
    tile->metrics.payer_again++;
    id = early_run_once( tile, rt, bank, in, out, 1, why );
    FD_TEST( *why!=FD_EXEC_EARLY_RUN_CNT );
  }
  if( FD_LIKELY( id!=ULONG_MAX ) ) {
    int seen = tile->payer.seen;
    tile->metrics.payer[ !seen                             ? FD_EXEC_EARLY_PAYER_UNSEEN  :
                         seen & FD_EXEC_PAYER_SEEN_PROGRAM ? FD_EXEC_EARLY_PAYER_PROGRAM : /* made again for that, whoever else looked */
                         fd_uint_find_lsb( (uint)seen )+1 ]++;
  }
  return id;
}

static void
txn_unpack( fd_exec_early_tile_t * tile,
            early_block_t const *  b,
            ulong                  index_in_slot ) {
  early_txn_t const * p = (early_txn_t const *)( b->mem+b->ent[ index_in_slot ].off );
  ulong desc_at = fd_ulong_align_up( sizeof(early_txn_t)+p->payload_sz, alignof(fd_txn_t) );
  memcpy( tile->txn.payload,     p+1,                     p->payload_sz   );
  memcpy( &tile->txn.payload_sz, p->meta,                 sizeof(p->meta) );
  memcpy( TXN( &tile->txn ),     (uchar const *)p+desc_at, p->desc_sz     );
  tile->txn_in.txn           = &tile->txn;
  tile->txn_in.index_in_slot = index_in_slot;
}

/* result_holds returns FD_EXEC_EARLY_TURN_TAKEN if all of the result's
   accounts have their names, _TAKEN_MOVED if only the fee payer has
   another one and the balance it has now would have done as well, and
   _STALE_PAYER or _STALE otherwise.  payer_now is that balance if it
   moved, and else the one the run began with. */
static int
result_holds( fd_accdb_t *        accdb,
              fd_accdb_fork_id_t  fork_id,
              early_out_t const * r,
              ulong *             payer_now ) {
  ulong               cnt  = (ulong)r->acct_cnt+(ulong)r->pd_cnt;
  ulong const *       name = fd_type_pun_const( (uchar const *)r+r->name_off );
  fd_pubkey_t const * key  = (fd_pubkey_t const *)( (uchar const *)r+r->key_off );
  ulong now[ 2UL*ACCT_MAX ];
  uchar own[ 2UL*ACCT_MAX ];
  *payer_now = r->payer_start;
  fd_accdb_names( accdb, fork_id, cnt, key, now, own );
  ulong changed = trjitt_early_changed( name, now, cnt );
  if( FD_LIKELY( changed==ULONG_MAX ) ) return FD_EXEC_EARLY_TURN_TAKEN;
  if( FD_LIKELY( changed            ) ) return FD_EXEC_EARLY_TURN_STALE;
  if( FD_UNLIKELY( r->payer_least>r->payer_most ) ) return FD_EXEC_EARLY_TURN_STALE_PAYER;

  /* What an account without data is in full */
  ulong got, lamports, data_len;
  int   executable;
  uchar owner[ 32UL ], data[ 1 ];
  if( FD_UNLIKELY( !fd_accdb_read_named( accdb, fork_id, key[ FD_FEE_PAYER_TXN_IDX ].uc, 0UL, &got, &lamports, &executable, owner, data, &data_len ) ) ) return FD_EXEC_EARLY_TURN_STALE_PAYER;
  uchar same = (uchar)( !data_len && !!executable==!!r->payer_executable && !memcmp( owner, r->payer_owner, 32UL ) );
  if( FD_UNLIKELY( !trjitt_early_payer( same, r->payer_least, r->payer_most, lamports ) ) ) return FD_EXEC_EARLY_TURN_STALE_PAYER;
  *payer_now = lamports;
  return FD_EXEC_EARLY_TURN_TAKEN_MOVED;
}

static inline int
turn_takes( int turn ) {
  return turn==FD_EXEC_EARLY_TURN_TAKEN || turn==FD_EXEC_EARLY_TURN_TAKEN_MOVED;
}

static inline ulong *
tag_of( early_block_t *     b,
        fd_pubkey_t const * key ) {
  return b->tag[ ( ( key->ul[ 0 ]^key->ul[ 1 ]^key->ul[ 2 ]^key->ul[ 3 ] )*0x9E3779B97F4A7C15UL )>>52 ];
}
FD_STATIC_ASSERT( TAG_CNT==1UL<<12, tag );

/* set_insert does nothing if i is there already, so that a set many
   insert the same into is not fought over */
static inline void
set_insert( ulong * set,
            ulong   i ) {
  ulong * w   = &set[ ( i%TAG_SPAN )/64UL ];
  ulong   bit = 1UL<<( i%64UL );
  if( !( FD_VOLATILE_CONST( *w )&bit ) ) FD_ATOMIC_FETCH_AND_OR( w, bit );
}

/* tags_enter enters transaction idx under the accounts it read.  turns
   is block.turns from before the look at their names.  A commit counts
   the turn first and then looks at the tags, so it finds this one or is
   found here. */
static void
tags_enter( early_block_t *     b,
            ulong               idx,
            fd_pubkey_t const * key,
            ulong               cnt,
            uint                turns ) {
  for( ulong i=0UL; i<cnt; i++ ) set_insert( tag_of( b, &key[ i ] ), idx );
  FD_HW_MFENCE();  /* StoreLoad */
  if( FD_UNLIKELY( FD_VOLATILE_CONST( b->turns )!=turns ) ) set_insert( b->suspect, idx );
}

/* find_suspect looks at some of the results that read something that was
   changed since, whoever made them, the nearest to their turn first.  If
   one does not hold it claims its transaction for another run, and
   returns its index in the block, else ULONG_MAX.  looked is set if any
   was looked at. */
static ulong
find_suspect( fd_exec_early_tile_t * tile,
              fd_runtime_t *         rt,
              fd_bank_t *            bank,
              early_block_t *        b,
              int *                  looked ) {
  ulong low  = FD_VOLATILE_CONST( b->low );
  ulong left = LOOK_MAX;
  *looked = 0;
  for( ulong at=low; at<low+TAG_SPAN; ) {
    ulong * w    = &b->suspect[ ( at%TAG_SPAN )/64UL ];
    ulong   bits = FD_VOLATILE_CONST( *w )>>( at%64UL );
    if( FD_LIKELY( !bits ) ) { at = ( at|63UL )+1UL; continue; }
    at += (ulong)fd_ulong_find_lsb( bits );
    if( FD_UNLIKELY( at>=low+TAG_SPAN ) ) break;
    ulong idx = at++;
    ulong bit = 1UL<<( idx%64UL );
    if( FD_UNLIKELY( !( FD_ATOMIC_FETCH_AND_AND( w, ~bit )&bit ) ) ) continue; /* another tile has it */
    if( FD_UNLIKELY( idx>=FD_VOLATILE_CONST( b->txn_cnt ) ) ) continue;
    early_ent_t * e    = &b->ent[ idx ];
    ulong         word = FD_VOLATILE_CONST( e->state );
    if( FD_UNLIKELY( ENT_ST( word )!=ENT_DONE ) ) continue;

    /* Copy what it read.  Its turn may come meanwhile, and must find the
       result, so it is not taken for this.  If it was given up while we
       copied, nothing of the copy is used. */
    early_tile_shm_t *  shm   = tile_shm( tile->early, ENT_TILE( word ) );
    ulong               id    = ENT_ID( word );
    early_res_t *       res   = &shm->res[ id%RES_MAX ];
    ulong               kept  = ( id<<2 )|RES_KEPT;
    early_out_t *       r     = (early_out_t *)tile->look;
    uint                turns = FD_VOLATILE_CONST( b->turns );
    FD_COMPILER_MFENCE();  /* turns before the names, and the state before the result */
    if( FD_UNLIKELY( FD_VOLATILE_CONST( res->state )!=kept ) ) continue;
    FD_COMPILER_MFENCE();
    early_out_t const * from  = (early_out_t const *)( shm->mem+FD_VOLATILE_CONST( res->off )%RES_MEM_SZ );
    ulong               sz    = FD_VOLATILE_CONST( from->nonce_off ); /* the keys and names are before that */
    if( FD_UNLIKELY( sz<sizeof(early_out_t) || sz>sizeof(tile->look) ) ) continue;
    memcpy( r, from, sz );
    FD_COMPILER_MFENCE();
    if( FD_UNLIKELY( FD_VOLATILE_CONST( res->state )!=kept || r->bank_seq!=bank->bank_seq || r->index_in_slot!=(uint)idx ) ) continue;

    *looked = 1;
    tile->metrics.looked++;
    ulong payer_now;
    if( FD_LIKELY( turn_takes( result_holds( rt->accdb, bank->accdb_fork_id, r, &payer_now ) ) ) ) {
      tags_enter( b, idx, (fd_pubkey_t const *)( tile->look+r->key_off ), (ulong)r->acct_cnt+(ulong)r->pd_cnt, turns ); /* the commit took it out */
      if( FD_UNLIKELY( !--left ) ) break;
      continue;
    }
    if( FD_UNLIKELY( FD_ATOMIC_CAS( &e->state, word, ENT_RUN_AT( tile->tile_idx ) )!=word ) ) continue; /* its turn has come */
    FD_ATOMIC_CAS( &res->state, kept, ( id<<2 )|RES_FREE );
    return idx;
  }
  return ULONG_MAX;
}

/* Terminal states that hold no early result and have no bits in tag or
   suspect, so b->low may advance past them. */
static inline int
ent_settled( ulong st ) {
  return st==ENT_TURN || st==ENT_BAD || st==ENT_SKIP;
}

/* find_new claims the first eligible transaction nobody has run yet */
static ulong
find_new( ulong           tile_idx,
          early_block_t * b ) {
  ulong cnt = FD_VOLATILE_CONST( b->txn_cnt );
  ulong low = FD_VOLATILE_CONST( b->low );
  FD_COMPILER_MFENCE();  /* the count before the transactions */
  ulong first = low;
  while( first<cnt && ent_settled( ENT_ST( FD_VOLATILE_CONST( b->ent[ first ].state ) ) ) ) first++;
  if( first!=low ) FD_VOLATILE( b->low ) = (uint)first;
  ulong left = FD_EXEC_EARLY_WINDOW;
  ulong run  = ENT_RUN_AT( tile_idx );
  cnt = fd_ulong_min( cnt, first+TAG_SPAN );
  for( ulong i=first; i<cnt && left; i++ ) {
    ulong st = ENT_ST( FD_VOLATILE_CONST( b->ent[ i ].state ) );
    if( st==ENT_NONE ) {
      if( FD_LIKELY( FD_ATOMIC_CAS( &b->ent[ i ].state, ENT_NONE, run )==ENT_NONE ) ) return i;
      st = ENT_ST( FD_VOLATILE_CONST( b->ent[ i ].state ) );
    }
    /* Already-completed ENT_DONE results must not blind the window */
    left -= (ulong)( st==ENT_NONE || st==ENT_RUN );
  }
  return ULONG_MAX;
}

int
fd_exec_early_poll( fd_exec_early_tile_t * tile,
                    fd_runtime_t *         rt,
                    fd_banks_t *           banks,
                    fd_txn_out_t *         txn_out ) {
  fd_exec_early_t * early = tile->early;
  ulong             open  = FD_VOLATILE_CONST( early->open );
  if( FD_UNLIKELY( tile->last_open && tile->last_open!=open ) ) {
    tile->last_open = 0UL;
    if( rt->progcache ) fd_progcache_unhold( rt->progcache );
  }
  if( FD_LIKELY( !open || early->mode==FD_EXEC_EARLY_SELF ) ) return 0;
  if( FD_LIKELY( fd_tickcount()<tile->quiet_until ) ) return 0;

  /* Reserve our slot in early->running (and clear stop before publishing
     running) ahead of find_suspect/find_new, always leaving at least one
     idle tile outside early->running so ready critical-path tasks land
     immediately on an unencumbered tile without aborting an early run. */
  ulong bit = 1UL<<tile->tile_idx;
  FD_VOLATILE( tile->shm->stop ) = 0U;
  for(;;) {
    ulong idle = FD_VOLATILE_CONST( early->idle );
    if( FD_UNLIKELY( !( idle & bit ) ) ) return 0;
    ulong idle_cnt = (ulong)fd_ulong_popcnt( idle );
    ulong cap      = fd_ulong_min( early->running_max, early->tile_cnt==1UL ? 1UL : ( idle_cnt>1UL ? idle_cnt-1UL : 0UL ) );
    ulong cur      = FD_VOLATILE_CONST( early->running );
    if( FD_LIKELY( (ulong)fd_ulong_popcnt( cur )>=cap ) ) return 0;
    if( FD_LIKELY( FD_ATOMIC_CAS( &early->running, cur, cur|bit )==cur ) ) break;
    FD_SPIN_PAUSE();
  }
  if( FD_UNLIKELY( !( FD_VOLATILE_CONST( early->idle ) & bit ) ) ) {
    FD_ATOMIC_FETCH_AND_AND( &early->running, ~bit );
    return 0;
  }
  early_block_t * b = &early->block[ ( open&255UL )-1UL ];

  FD_VOLATILE( tile->shm->on ) = open;
  FD_HW_MFENCE();  /* StoreLoad: we are on it before we look whether it is still open */
  if( FD_UNLIKELY( FD_VOLATILE_CONST( early->open )!=open ) ) {
    FD_ATOMIC_FETCH_AND_AND( &early->running, ~bit );
    FD_VOLATILE( tile->shm->on ) = 0UL;
    return 0;
  }

  int busy = 0;
  fd_bank_t * bank = fd_banks_bank_query( banks, b->bank_idx );
  if( FD_LIKELY( bank && bank->bank_seq==open>>8 && bank->lthash_mode!=FD_BANK_LTHASH_MODE_INBAND && bank->parent_accdb_fork_id.val!=USHORT_MAX &&
                 !rt->log.capture_ctx && !rt->log.dump_proto_ctx && !rt->log.enable_log_collector && !fd_bank_report_runtime_diffs( bank ) ) ) {
    long  t0     = fd_tickcount();
    int   looked = 0;
    ulong idx    = find_suspect( tile, rt, bank, b, &looked );
    int   again  = idx!=ULONG_MAX;
    if( !again && !FD_VOLATILE_CONST( tile->shm->stop ) ) idx = find_new( tile->tile_idx, b );
    busy = looked || idx!=ULONG_MAX;
    long  t1     = fd_tickcount();
    tile->metrics.check_ticks += (ulong)( t1-t0 );
    if( idx!=ULONG_MAX ) {
      tile->last_open = open;
      ulong run_word  = ENT_RUN_AT( tile->tile_idx );
      early_ent_t * e = &b->ent[ idx ];
      int   why;
      ulong id = ULONG_MAX;
      if( FD_UNLIKELY( FD_VOLATILE_CONST( tile->shm->stop ) ) ) {
        why = FD_EXEC_EARLY_RUN_STOPPED;
      } else {
        tile->metrics.again += (ulong)again;
        txn_unpack( tile, b, idx );
        tile->turns = FD_VOLATILE_CONST( b->turns );
        FD_COMPILER_MFENCE();  /* turns before the names */
        id = early_run( tile, rt, bank, &tile->txn_in, txn_out, &why );
      }
      ulong next;
      if( FD_LIKELY( id!=ULONG_MAX ) ) {
        why  = FD_EXEC_EARLY_RUN_KEPT;
        next = ENT_DONE_AT( tile->tile_idx, id );
      } else {
        /* What can change is tried a few times */
        int hopeless = why==FD_EXEC_EARLY_RUN_LOADER || why==FD_EXEC_EARLY_RUN_LOOKUP || ( why!=FD_EXEC_EARLY_RUN_STOPPED && ++e->tries>=4U );
        next = hopeless ? ENT_BAD : ENT_NONE;
      }
      if( FD_UNLIKELY( FD_ATOMIC_CAS( &e->state, run_word, next )!=run_word ) ) {
        if( id!=ULONG_MAX ) {
          FD_VOLATILE( tile->shm->res[ id%RES_MAX ].state ) = ( id<<2 )|RES_FREE; /* nobody was told */
          why = FD_EXEC_EARLY_RUN_LATE;
        }
      } else if( FD_LIKELY( id!=ULONG_MAX ) ) {
        early_out_t const * r = (early_out_t const *)( tile->shm->mem+tile->shm->res[ id%RES_MAX ].off%RES_MEM_SZ ); /* only this tile gives it up */
        tags_enter( b, idx, (fd_pubkey_t const *)( (uchar const *)r+r->key_off ), (ulong)r->acct_cnt+(ulong)r->pd_cnt, tile->turns );
      }
      tile->metrics.run[ why ]++;
      tile->metrics.run_ticks += (ulong)( fd_tickcount()-t1 );
    }
  }

  FD_ATOMIC_FETCH_AND_AND( &early->running, ~bit );
  FD_COMPILER_MFENCE();  /* all we did before we are off it */
  FD_VOLATILE( tile->shm->on ) = 0UL;
  return busy;
}

/* ============================================================================
 * Execution tile: the turn
 * ============================================================================ */

/* result_apply leaves in rt and out what the execution would have left
   there, with the accounts to store acquired.  payer_now is from
   result_holds. */
static void
result_apply( fd_runtime_t *      rt,
              fd_bank_t *         bank,
              early_out_t const * r,
              ulong               payer_now,
              fd_txn_out_t *      out,
              long                start ) {
  uchar const * base = (uchar const *)r;
  ulong         cnt  = r->acct_cnt;
  fd_runtime_sysvar_cache_refresh( rt, bank ); /* stake updates look at it */

  out->err     = r->err;
  out->details = r->details;
  out->details.load_start_ticks   = start;
  out->details.commit_start_ticks = LONG_MAX;
  out->accounts.is_setup               = 1;
  out->accounts.is_bundle              = 0;
  out->accounts.cnt                    = cnt;
  out->accounts.executable_cnt         = 0UL;
  out->accounts.executable_skipped_cnt = 0;
  memcpy( out->accounts.keys, base+r->key_off, cnt*sizeof(fd_pubkey_t) );
  memset( out->accounts.is_writable, 0, sizeof(out->accounts.is_writable) );
  memcpy( out->accounts.is_writable, r->is_writable, cnt );
  memset( out->accounts.account_acquired, 0, sizeof(out->accounts.account_acquired) );
  memset( out->accounts.account,          0, cnt*sizeof(fd_acc_t *) );
  memset( out->accounts.stake_update, 0, 5UL*MAX_TX_ACCOUNT_LOCKS ); /* and those after it, see fd_runtime_new_txn_out */
  memcpy( out->accounts.stake_update, r->stake_update, cnt );
  memcpy( out->accounts.vote_update,  r->vote_update,  cnt );
  out->accounts.nonce_idx_in_txn            = r->nonce_idx;
  out->accounts.nonce_rollback_data_len     = r->nonce_rollback_data_len;
  out->accounts.fee_payer_rollback_lamports = trjitt_early_balance( r->payer_start, r->fee_payer_rollback_lamports, payer_now );
  memcpy( out->accounts.nonce_rollback_data, base+r->nonce_off, r->nonce_rollback_data_len );

  early_store_t const * st       = (early_store_t const *)( base+r->store_off );
  fd_acc_t *            acquired = rt->accounts.account;
  uchar const *         key[ ACCT_MAX ];
  int                   wr [ ACCT_MAX ];
  for( ulong k=0UL; k<r->store_cnt; k++ ) { key[ k ] = out->accounts.keys[ st[ k ].idx ].uc; wr[ k ] = 1; }
  fd_accdb_found_t found[ ACCT_MAX ];
  fd_accdb_find      ( rt->accdb, bank->accdb_fork_id, r->store_cnt, key, found );
  fd_accdb_acquire_ab( rt->accdb, bank->accdb_fork_id, r->store_cnt, key, wr, found, acquired, 0UL, NULL, NULL, NULL );
  rt->accounts.account_cnt    = r->store_cnt;
  rt->accounts.executable_cnt = 0UL;
  for( ulong k=0UL; k<r->store_cnt; k++ ) {
    ulong      i   = st[ k ].idx;
    fd_acc_t * acc = &acquired[ k ];
    out->accounts.account         [ i ] = acc;
    out->accounts.account_acquired[ i ] = 1;
    out->accounts.touched         [ i ] = 1;
    if( FD_UNLIKELY( r->err.txn_err ) ) continue; /* the commit rolls them back */
    acc->lamports   = i==FD_FEE_PAYER_TXN_IDX ? trjitt_early_balance( r->payer_start, st[ k ].lamports, payer_now ) : st[ k ].lamports;
    acc->executable = st[ k ].executable;
    memcpy( acc->owner, st[ k ].owner, 32UL );
    uchar const * data = base+st[ k ].data_off;
    if( st[ k ].how==STORE_DATA_RUNS ) {
      for( uint q=0U; q<st[ k ].run_cnt; q++ ) {
        ulong lo = FD_LOAD( uint, data     );
        ulong sz = FD_LOAD( uint, data+4UL );
        fd_accdb_acc_own_range( acc, lo, sz );
        memcpy( acc->data+lo, data+8UL, sz );
        data += 8UL+fd_ulong_align_up( sz, 8UL );
      }
    } else if( st[ k ].how==STORE_DATA_ALL && st[ k ].data_len ) {
      fd_accdb_acc_own( acc );
      memcpy( acc->data, data, st[ k ].data_len );
    }
    acc->data_len = st[ k ].data_len;
  }
  rt->metrics.cu_cum += out->details.compute_budget.compute_unit_limit-out->details.compute_budget.compute_meter;
  out->details.check_start_ticks = out->details.exec_start_ticks = fd_tickcount();
}

/* result_differs says what differs between a result and what the runtime
   just made of the same transaction, or returns NULL. */
static char const *
result_differs( early_out_t const * r,
                ulong               payer_now,
                fd_txn_out_t *      out ) {
  uchar const * base = (uchar const *)r;
  ulong         cnt  = r->acct_cnt;
  if( !out->err.is_committable ) return "it cannot be committed";
  if( out->err.txn_err!=r->err.txn_err || out->err.is_fees_only!=r->err.is_fees_only || out->err.is_noop!=r->err.is_noop ) return "the error";
  if( out->err.txn_err==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR &&
      ( out->err.exec_err!=r->err.exec_err || out->err.exec_err_kind!=r->err.exec_err_kind || out->err.exec_err_idx!=r->err.exec_err_idx || out->err.custom_err!=r->err.custom_err ) ) return "the instruction error";
  if( out->details.compute_budget.compute_meter!=r->details.compute_budget.compute_meter ||
      out->details.compute_budget.compute_unit_limit!=r->details.compute_budget.compute_unit_limit ) return "the compute units";
  if( out->details.execution_fee!=r->details.execution_fee || out->details.priority_fee!=r->details.priority_fee ) return "the fee";
  if( out->details.tips!=r->details.tips ) return "the tips";
  if( out->details.signature_count!=r->details.signature_count ) return "the signature count";
  if( out->details.loaded_accounts_data_size!=r->details.loaded_accounts_data_size ) return "the size of the loaded accounts";
  if( memcmp( &out->details.txn_cost, &r->details.txn_cost, sizeof(out->details.txn_cost) ) ) return "the cost";
  if( memcmp( &out->details.blake_txn_msg_hash, &r->details.blake_txn_msg_hash, 32UL ) || memcmp( &out->details.blockhash, &r->details.blockhash, 32UL ) ) return "the message hash";
  if( out->accounts.cnt!=cnt || memcmp( out->accounts.keys, base+r->key_off, cnt*sizeof(fd_pubkey_t) ) ) return "the accounts";
  if( memcmp( out->accounts.is_writable, r->is_writable, cnt ) ) return "what is writable";
  if( out->accounts.nonce_idx_in_txn!=r->nonce_idx ) return "the nonce account";
  if( out->err.txn_err ) {
    if( out->err.is_noop ) return NULL;
    if( out->accounts.fee_payer_rollback_lamports!=trjitt_early_balance( r->payer_start, r->fee_payer_rollback_lamports, payer_now ) ) return "the balance of the fee payer";
    if( r->nonce_idx!=ULONG_MAX && ( out->accounts.nonce_rollback_data_len!=r->nonce_rollback_data_len ||
                                     memcmp( out->accounts.nonce_rollback_data, base+r->nonce_off, r->nonce_rollback_data_len ) ) ) return "the nonce";
    return NULL;
  }

  early_store_t const * st = (early_store_t const *)( base+r->store_off );
  ulong k = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    if( !out->accounts.is_writable[ i ] || !out->accounts.touched[ i ] ) continue;
    fd_acc_t * acc = out->accounts.account[ i ];
    if( FD_UNLIKELY( acc->pd_write ) ) return "a programdata write";
    if( FD_UNLIKELY( !acc->lamports ) ) { /* as fd_runtime_commit_txn */
      acc->data_len   = 0UL;
      acc->executable = 0;
      memset( acc->owner, 0, 32UL );
    }
    int su = out->accounts.stake_update[ i ], vu = out->accounts.vote_update[ i ];
    if( !fd_runtime_account_changed( acc ) && !su && !vu ) continue;
    if( FD_UNLIKELY( k==r->store_cnt || st[ k ].idx!=i ) ) return "which accounts change";
    early_store_t const * s = &st[ k++ ];
    if( !!su!=!!r->stake_update[ i ] || !!vu!=!!r->vote_update[ i ] ) return "the stake and vote updates";
    if( ( i==FD_FEE_PAYER_TXN_IDX ? trjitt_early_balance( r->payer_start, s->lamports, payer_now ) : s->lamports )!=acc->lamports ) return "a balance";
    if( s->data_len!=acc->data_len || s->executable!=!!acc->executable || memcmp( s->owner, acc->owner, 32UL ) ) return "an owner, a size or a flag";
    uchar const * data = base+s->data_off;
    ulong         at   = 0UL; /* everything before is equal */
    int           eq   = 1;
    if( s->how==STORE_DATA_ALL ) eq = !memcmp( data, acc->data, s->data_len );
    else {
      for( uint q=0U; q<s->run_cnt && eq; q++ ) {
        ulong lo  = FD_LOAD( uint, data     );
        ulong sz  = FD_LOAD( uint, data+4UL );
        ulong end = fd_ulong_min( lo+sz, acc->data_len );
        if( lo>=acc->data_len ) break;
        eq   = !memcmp( acc->data+at, acc->prior_data+at, lo-at ) && !memcmp( acc->data+lo, data+8UL, end-lo );
        at   = end;
        data += 8UL+fd_ulong_align_up( sz, 8UL );
      }
      eq = eq && !memcmp( acc->data+at, acc->prior_data+at, acc->data_len-at );
    }
    if( FD_UNLIKELY( !eq ) ) return "the data of an account";
  }
  return k==r->store_cnt ? NULL : "which accounts change";
}

int
fd_exec_early_execute( fd_exec_early_tile_t * tile,
                       fd_runtime_t *         rt,
                       fd_bank_t *            bank,
                       fd_txn_in_t const *    txn_in,
                       fd_txn_out_t *         txn_out ) {
  fd_exec_early_t * early = tile->early;
  long              start = fd_tickcount();
  ulong             idx   = txn_in->index_in_slot;
  int               turn  = FD_EXEC_EARLY_TURN_NONE;
  ulong             word  = ENT_NONE;
  tile->turn_block = NULL;

  if( FD_UNLIKELY( early->mode==FD_EXEC_EARLY_SELF ) ) {
    int able = bank->lthash_mode!=FD_BANK_LTHASH_MODE_INBAND && bank->parent_accdb_fork_id.val!=USHORT_MAX &&
               !rt->log.capture_ctx && !rt->log.dump_proto_ctx && !rt->log.enable_log_collector && !fd_bank_report_runtime_diffs( bank );
    if( FD_LIKELY( able ) ) {
      int   why;
      ulong id = early_run( tile, rt, bank, txn_in, txn_out, &why );
      if( FD_LIKELY( id!=ULONG_MAX ) ) { word = ENT_DONE_AT( tile->tile_idx, id ); why = FD_EXEC_EARLY_RUN_KEPT; }
      else                             word = ENT_BAD;
      tile->metrics.run[ why ]++;
      tile->metrics.run_ticks += (ulong)( fd_tickcount()-start );
    }
  } else {
    ulong open = FD_VOLATILE_CONST( early->open );
    if( FD_LIKELY( open && open>>8==bank->bank_seq && idx<FD_EXEC_EARLY_TXN_MAX ) ) {
      /* The block stays open: its last transaction is not done */
      early_block_t * b = &early->block[ ( open&255UL )-1UL ];
      tile->turn_block = b;
      if( FD_LIKELY( idx<FD_VOLATILE_CONST( b->txn_cnt ) ) ) word = FD_ATOMIC_XCHG( &b->ent[ idx ].state, ENT_TURN );
    }
  }

  early_res_t *       res       = NULL;
  early_out_t const * r         = NULL;
  ulong               taken     = 0UL;
  ulong               payer_now = 0UL;
  switch( ENT_ST( word ) ) {
  case ENT_RUN:
    fd_exec_early_stop( early, ENT_TILE( word ) );
    turn = FD_EXEC_EARLY_TURN_RUNNING;
    break;
  case ENT_BAD: turn = FD_EXEC_EARLY_TURN_REFUSED; break;
  case ENT_DONE: {
    early_tile_shm_t * at = tile_shm( early, ENT_TILE( word ) );
    ulong              id = ENT_ID( word );
    res   = &at->res[ id%RES_MAX ];
    taken = ( id<<2 )|RES_TAKEN;
    turn  = FD_EXEC_EARLY_TURN_REFUSED; /* given up for another result */
    if( FD_UNLIKELY( FD_ATOMIC_CAS( &res->state, ( id<<2 )|RES_KEPT, taken )!=( ( id<<2 )|RES_KEPT ) ) ) break;
    r = (early_out_t const *)( at->mem+res->off%RES_MEM_SZ );
    break;
  }
  default: break;
  }

  /* If a dead block was closed under us, its place may have a new one's
     transactions */
  if( FD_LIKELY( r && r->bank_seq==bank->bank_seq && r->index_in_slot==(uint)idx ) ) {
    turn = result_holds( rt->accdb, bank->accdb_fork_id, r, &payer_now );
    /* The same message may have come before in the block */
    if( FD_LIKELY( turn_takes( turn ) && rt->status_cache && r->nonce_idx==ULONG_MAX ) ) {
      if( FD_UNLIKELY( fd_txncache_query( rt->status_cache, bank->txncache_fork_id, r->details.blockhash.uc, r->details.blake_txn_msg_hash.uc ) ) ) {
        tile->metrics.stale_dup++;
        turn = FD_EXEC_EARLY_TURN_STALE;
      }
    }
  }
  tile->metrics.turn[ turn ]++;

  int took = turn_takes( turn ) && early->mode!=FD_EXEC_EARLY_VERIFY;
  if( FD_LIKELY( took ) ) result_apply( rt, bank, r, payer_now, txn_out, start );
  else                    fd_runtime_prepare_and_execute_txn( rt, bank, txn_in, txn_out );

  if( FD_UNLIKELY( turn_takes( turn ) && early->mode==FD_EXEC_EARLY_VERIFY ) ) {
    char const * differs = result_differs( r, payer_now, txn_out );
    if( FD_UNLIKELY( differs ) ) {
      FD_BASE58_ENCODE_64_BYTES( txn_in->txn->payload+TXN( txn_in->txn )->signature_off, sig );
      FD_LOG_ERR(( "slot %lu transaction %lu (%s): an early run and the one at its turn differ in %s", bank->f.slot, idx, sig, differs ));
    }
  }

  if( FD_LIKELY( r ) ) {
    FD_COMPILER_MFENCE();  /* our reads before its memory is given back */
    FD_VOLATILE( res->state ) = taken-RES_TAKEN+RES_FREE;
  }
  return took;
}

void
fd_exec_early_committed( fd_exec_early_tile_t * tile,
                         fd_runtime_t const *   rt ) {
  early_block_t * b = tile->turn_block;
  if( FD_LIKELY( b ) ) {
    FD_ATOMIC_FETCH_AND_ADD( &b->turns, 1U ); /* a fence: the commit, the count, the tags */
    for( ulong i=0UL; i<rt->accounts.account_cnt; i++ ) {
      fd_acc_t const * acc = &rt->accounts.account[ i ];
      if( FD_LIKELY( !acc->commit ) ) continue;
      fd_pubkey_t key; memcpy( key.uc, acc->pubkey, 32UL );
      ulong * tag = tag_of( b, &key );
      for( ulong w=0UL; w<TAG_WORD; w++ ) {
        if( FD_LIKELY( !FD_VOLATILE_CONST( tag[ w ] ) ) ) continue;
        FD_ATOMIC_FETCH_AND_OR( &b->suspect[ w ], FD_ATOMIC_XCHG( &tag[ w ], 0UL ) );
      }
    }
  }
  tile->turn_block  = NULL;
  tile->quiet_until = fd_tickcount()+tile->quiet_ticks;
}
