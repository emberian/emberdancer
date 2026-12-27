#define _GNU_SOURCE
#include "sysvar/fd_sysvar_cache.h"
#include "fd_exec_opt_vault.h"
#include "../accdb/fd_accdb_private.h"
#include "fd_zk_execwit.h"
#include "fd_zk_sidecar.h"
#include "fd_bank.h"
#include "fd_runtime.h"
#include "fd_system_ids.h"
#include "../accdb/fd_wavestate.h"
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

/* A sequence per cell lets different processes reserve and publish
   independently. One ordered consumer owns file assembly. No process
   address crosses the ring. Only unpinnable data uses the page pool. */
/* Internal only, removed when ordering speculative results. */
#define PRIVATE_IMAGE (1U<<31)
#define BATCH_IMAGE   (1U<<30)
#define DEPTH     (1024UL)
#define PAGE_CNT  (32768UL)
#define SHARE_CNT (65536UL)
#define PAGE_SZ   (16384UL)
#define ACCT_MAX  (2UL*MAX_TX_ACCOUNT_LOCKS+FD_TXN_ADDR_TABLE_LOOKUP_MAX)
#define MAGIC     (0xf17eda2ce7ec0101UL)
#define BEGIN     (1)
#define PRE       (2)
#define TX        (3)
#define POST      (4)
#define END       (5)
#define ABORT     (6)
#define ACCEPT    (7)
#define DISCARD   (8)

typedef fd_zk_execwit_msg_t msg_t;
typedef fd_zk_execwit_acct_t row_t;
typedef fd_zk_execwit_state_t state_t;
typedef fd_zk_execwit_tx_t txn_t;
typedef fd_zk_execwit_hdr_t hdr_t;

typedef struct {
  state_t state;
  uint line;
  uint page;
  uint off;
} view_t;

typedef struct {
  row_t row;
  view_t pre;
  view_t post;
  int write;
  int shared;
} account_t;

struct __attribute__((aligned(128))) fd_zk_execwit_msg {
  ulong seq;
  ulong ticket;
  ulong group;
  ushort alt_cnt;
  ushort alt_off[FD_TXN_ADDR_TABLE_LOOKUP_MAX];
  ulong id;
  ulong slot;
  ulong parent;
  ulong count;
  ulong sigs;
  ulong ticks;
  ulong wait_ticks;
  int   kind;
  uint  pins;
  int   step;
  int   bad;
  uint  first;
  uint  last;
  uint  used;
  uint  pages;
  txn_t tx;
  union {
    struct {
      uchar hash[32];
      uchar poh[32];
      uchar lt[2048];
    };
    struct {
      uchar wire[FD_TPU_MTU];
      fd_zk_execwit_cpi_t cpi[FD_MAX_INSTRUCTION_TRACE_LENGTH];
      account_t acct[ACCT_MAX];
    };
  };
};

typedef struct {
  ulong id;
  ulong slot;
  ulong parent;
  int   phase;
} fork_t;

/* A hit is a promise by a producer with a lower ticket to supply
   this immutable parent image. The consumer checks the complete key.
   Contention, collision or reordering just produces another copy. */
typedef struct {
  ulong seq;
  ulong id;
  ulong ver;
  uint  rec;
  uchar key[32];
} shared_t;

struct __attribute__((aligned(128))) fd_zk_execwit {
  ulong magic;
  int cpi;
  int running;
  ulong ids;
  ulong dropped;
  ulong errors;
  ulong tx_cnt;
  ulong ticks;
  ulong wait_ticks;
  ulong pinned;
  ulong released;
  ulong written;
  ulong head __attribute__((aligned(128)));
  ulong tail __attribute__((aligned(128)));
  ulong done __attribute__((aligned(128)));
  ulong free __attribute__((aligned(128)));
  ulong held_pages;
  shared_t parent[SHARE_CNT];
  uint next[PAGE_CNT];
  fork_t fork[65536];
  msg_t ring[DEPTH];
  uchar data[PAGE_CNT][PAGE_SZ];
};

fd_zk_execwit_t * fd_zk_execwit;
int fd_zk_execwit_cpi_enabled;
static fd_accdb_t * writer_db;
static char directory[1024];

ulong
fd_zk_execwit_footprint( void ) {
  return sizeof(fd_zk_execwit_t);
}

void *
fd_zk_execwit_new( void * mem ) {
  fd_zk_execwit_t * q = mem;
  memset( q, 0, offsetof(fd_zk_execwit_t,ring) );
  for( ulong i=0UL; i<DEPTH; i++ ) q->ring[i].seq = i;
  for( uint i=0U; i<PAGE_CNT; i++ ) q->next[i] = i+1U;
  q->next[PAGE_CNT-1UL] = UINT_MAX;
  char const * cpi = getenv( "EMBERDANCER_ZK_EXECWIT_CPI" );
  q->cpi = cpi && !strcmp( cpi, "1" );
  q->magic = MAGIC;
  return mem;
}

static msg_t *
reserve( fork_t const * f, int kind ) {
  fd_zk_execwit_t * q = fd_zk_execwit;
  if( !f->id ) return NULL;
  long wait = 0L;
  if( FD_UNLIKELY( __atomic_load_n( &q->held_pages, __ATOMIC_RELAXED )>PAGE_CNT/2UL ) ) {
    wait = fd_tickcount();
    while( __atomic_load_n( &q->held_pages, __ATOMIC_RELAXED )>PAGE_CNT/2UL &&
           __atomic_load_n( &q->running, __ATOMIC_ACQUIRE ) ) FD_SPIN_PAUSE();
  }
  ulong pos = __atomic_load_n( &q->head, __ATOMIC_RELAXED );
  for(;;) {
    msg_t * m = &q->ring[ pos % DEPTH ];
    ulong seq = __atomic_load_n( &m->seq, __ATOMIC_ACQUIRE );
    if( FD_UNLIKELY( seq<pos ) ) {
      if( !wait ) wait = fd_tickcount();
      if( FD_UNLIKELY( !__atomic_load_n( &q->running, __ATOMIC_ACQUIRE ) ) ) {
        FD_ATOMIC_FETCH_AND_ADD( &q->dropped, 1UL );
        return NULL;
      }
      FD_SPIN_PAUSE();
    } else if( seq==pos && __atomic_compare_exchange_n( &q->head, &pos, pos+1UL, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED ) ) {
      m->ticket = pos;
      m->group = 0UL;
      m->alt_cnt = 0U;
      m->kind = kind;
      m->slot = f->slot;
      m->parent = f->parent;
      m->id = f->id;
      m->first = m->last = UINT_MAX;
      m->used = PAGE_SZ;
      m->pages = 0U;
      m->bad = 0;
      m->ticks = 0UL;
      m->wait_ticks = wait ? (ulong)(fd_tickcount()-wait) : 0UL;
      m->pins = 0U;
      m->step = 0;
      m->tx = (txn_t){0};
      return m;
    }
    pos = __atomic_load_n( &q->head, __ATOMIC_RELAXED );
  }
}

static void publish_image( msg_t * m, row_t const * r );

static void
publish( msg_t * m ) {
  long start = fd_tickcount();
  /* References are backward tickets. Publish definitions only once
     every byte is retained, even when a later allocation failed. */
  if( !m->bad ) for( ulong i=0UL; i<m->tx.acct_cnt; i++ )
    if( m->acct[i].shared>0 ) publish_image( m, &m->acct[i].row );
  m->ticks += (ulong)(fd_tickcount()-start);
  __atomic_store_n( &m->seq, m->ticket+1UL, __ATOMIC_RELEASE );
}

/* ABA-tagged free stack. Never wait for pages while holding a cell:
   the consumer may be waiting for that very cell. */
static uint
page_take( fd_zk_execwit_t * q ) {
  ulong old = __atomic_load_n( &q->free, __ATOMIC_ACQUIRE );
  for(;;) {
    uint p = (uint)old;
    if( p==UINT_MAX ) return p;
    uint n = __atomic_load_n( &q->next[p], __ATOMIC_RELAXED );
    ulong next = ((old+0x100000000UL)&~0xffffffffUL) | n;
    if( __atomic_compare_exchange_n( &q->free, &old, next, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ) ) return p;
  }
}

static void
pages_return( fd_zk_execwit_t * q, msg_t * m ) {
  if( m->first==UINT_MAX ) return;
  FD_ATOMIC_FETCH_AND_SUB( &q->held_pages, (ulong)m->pages );
  ulong old = __atomic_load_n( &q->free, __ATOMIC_RELAXED );
  for(;;) {
    __atomic_store_n( &q->next[m->last], (uint)old, __ATOMIC_RELAXED );
    ulong next = ((old+0x100000000UL)&~0xffffffffUL) | m->first;
    if( __atomic_compare_exchange_n( &q->free, &old, next, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED ) ) return;
  }
}

static void
copy_view( msg_t * m, view_t * v, ulong lam, uchar const * owner, int exec, uchar const * data, ulong len ) {
  fd_zk_execwit_t * q = fd_zk_execwit;
  v->line = UINT_MAX;
  v->state = (state_t){ .lamports=lam };
  if( !lam || m->bad ) return;
  memcpy( v->state.owner, owner, 32UL );
  v->state.executable = (uint)!!exec;
  v->state.data_len = (uint)len;
  if( FD_UNLIKELY( len && !data ) ) { m->bad = 1; return; }
  int first = 1;
  while( len ) {
    if( m->used==PAGE_SZ ) {
      uint page = page_take( q );
      if( page==UINT_MAX ) { m->bad = 2; return; }
      m->pages++;
      FD_ATOMIC_FETCH_AND_ADD( &q->held_pages, 1UL );
      if( m->last==UINT_MAX ) m->first = page;
      else q->next[m->last] = page;
      m->last = page;
      m->used = 0U;
    }
    if( first ) { v->page = m->last; v->off = m->used; first = 0; }
    ulong n = fd_ulong_min( PAGE_SZ-m->used, len );
    memcpy( q->data[m->last]+m->used, data, n );
    m->used += (uint)n;
    data += n;
    len -= n;
  }
}

static void
copy_account( msg_t * m, view_t * v, fd_acc_t const * a, int prior ) {
  if( prior ) copy_view( m, v, a->prior_lamports, a->prior_owner, a->prior_executable, a->prior_data, a->prior_data_len );
  else        copy_view( m, v, a->lamports, a->owner, a->executable, a->data, a->data_len );
}

static account_t *
account_add( msg_t * m, uchar const * key, uint flags ) {
  FD_TEST( m->tx.acct_cnt<ACCT_MAX );
  account_t * a = &m->acct[m->tx.acct_cnt++];
  a->row = (row_t){ .flags=flags, .rec_id=UINT_MAX };
  memcpy( a->row.key, key, 32UL );
  a->pre.line = a->post.line = UINT_MAX;
  a->write = 0;
  a->shared = 0;
  return a;
}

static void
system_write( fd_acc_t const * acc ) {
  fork_t const * f = &fd_zk_execwit->fork[acc->_fork_id];
  int phase = __atomic_load_n( &f->phase, __ATOMIC_ACQUIRE );
  if( phase!=PRE && phase!=POST ) return;
  msg_t * m = reserve( f, phase );
  if( !m ) return;
  account_t * a = account_add( m, acc->pubkey, FD_ZK_EXECWIT_SYSTEM|FD_ZK_EXECWIT_WRITABLE );
  copy_account( m, &a->pre, acc, 1 );
  copy_account( m, &a->post, acc, 0 );
  a->write = 1;
  publish( m );
}

void
fd_zk_execwit_attach( void * mem ) {
  fd_zk_execwit_t * q = mem;
  FD_TEST( q && q->magic==MAGIC );
  __atomic_store_n( &fd_zk_execwit, q, __ATOMIC_RELEASE );
  __atomic_store_n( &fd_zk_execwit_cpi_enabled, q->cpi, __ATOMIC_RELEASE );
  fd_accdb_observe_writes( system_write );
}

void
fd_zk_execwit_begin( fd_bank_t * b ) {
  if( !fd_zk_execwit || b->is_leader || !b->f.slot ) return;
  fork_t * f = &fd_zk_execwit->fork[b->accdb_fork_id.val];
  if( f->id ) fd_zk_execwit_abort( b );
  f->id = FD_ATOMIC_FETCH_AND_ADD( &fd_zk_execwit->ids, 1UL )+1UL;
  f->slot = b->f.slot;
  f->parent = b->f.parent_slot;
  msg_t * m = reserve( f, BEGIN );
  if( !m ) return;
  memcpy( m->lt, b->f.lthash.bytes, 2048UL );
  memcpy( m->hash, b->f.prev_bank_hash.uc, 32UL );
  publish( m );
  __atomic_store_n( &f->phase, PRE, __ATOMIC_RELEASE );
}

void
fd_zk_execwit_phase( fd_bank_t * b, int footer ) {
  if( !fd_zk_execwit || b->is_leader ) return;
  fork_t * f = &fd_zk_execwit->fork[b->accdb_fork_id.val];
  if( f->id ) __atomic_store_n( &f->phase, footer ? POST : TX, __ATOMIC_RELEASE );
}

static void
close_block( fd_bank_t * b, int kind ) {
  if( !fd_zk_execwit || b->is_leader ) return;
  fork_t * f = &fd_zk_execwit->fork[b->accdb_fork_id.val];
  __atomic_store_n( &f->phase, 0, __ATOMIC_RELEASE );
  msg_t * m = reserve( f, kind );
  if( m ) {
    m->count = b->f.txn_count;
    m->sigs = b->f.signature_count;
    memcpy( m->lt, b->f.lthash.bytes, 2048UL );
    memcpy( m->hash, b->f.bank_hash.uc, 32UL );
    memcpy( m->poh, b->f.poh.uc, 32UL );
    publish( m );
  }
  f->id = 0UL;
}

void
fd_zk_execwit_incomplete( fd_bank_t * b ) {
  FD_ATOMIC_FETCH_AND_ADD( &fd_zk_execwit->dropped, 1UL );
  close_block( b, ABORT );
}

void fd_zk_execwit_end( fd_bank_t * b )   { close_block( b, END ); }
void fd_zk_execwit_abort( fd_bank_t * b ) { close_block( b, ABORT ); }

static FD_TL struct {
  fd_txn_out_t * out;
  ulong cnt;
  fd_zk_execwit_cpi_t call[FD_MAX_INSTRUCTION_TRACE_LENGTH];
} calls;

void
fd_zk_execwit_cpi_reset( fd_txn_out_t * out ) {
  calls.out = out;
  calls.cnt = 0UL;
}

void
fd_zk_execwit_cpi( fd_txn_out_t * out, ulong caller, uchar const * callee, ulong r0, ulong before, ulong after ) {
  if( calls.out!=out || calls.cnt>=FD_MAX_INSTRUCTION_TRACE_LENGTH ) return;
  fd_zk_execwit_cpi_t * c = &calls.call[calls.cnt++];
  c->caller_inv_idx = caller;
  memcpy( c->callee, callee, 32UL );
  c->r0 = r0;
  c->cu_before = before;
  c->cu_after = after;
}

ulong
fd_zk_execwit_cpi_save( fd_txn_out_t const * out, void * dst ) {
  ulong sz = calls.out==out ? calls.cnt*sizeof(*calls.call) : 0UL;
  if( dst && sz ) memcpy( dst, calls.call, sz );
  return sz;
}

void
fd_zk_execwit_cpi_restore( fd_txn_out_t * out, void const * src, ulong sz ) {
  FD_TEST( sz<=sizeof(calls.call) && !(sz%sizeof(*calls.call)) );
  calls.out = out;
  calls.cnt = sz/sizeof(*calls.call);
  if( sz ) memcpy( calls.call, src, sz );
}

/* A reference can point only backwards within this block. The
   defining message already owns either a line pin or its copy.
   A table collision or an earlier ticket arriving late just causes
   another copy. Version zero with no record denotes a parent image. */
static int
shared_image( msg_t * m, account_t * a ) {
  row_t const * r = &a->row;
  ulong h = fd_hash( m->id, r->key, 32UL ) & (SHARE_CNT-1UL);
  shared_t * dep = &fd_zk_execwit->parent[h];
  ulong seq = __atomic_load_n( &dep->seq, __ATOMIC_ACQUIRE );
  if( seq && seq<=m->ticket && dep->id==m->id && dep->ver==r->ver_before &&
      dep->rec==r->rec_id && !memcmp( dep->key, r->key, 32UL ) ) {
    FD_COMPILER_MFENCE();
    if( seq==__atomic_load_n( &dep->seq, __ATOMIC_ACQUIRE ) ) {
      a->shared = -1;
      return 1;
    }
  }
  a->shared = 1;
  return 0;
}

static void
publish_image( msg_t * m, row_t const * r ) {
  ulong h = fd_hash( m->id, r->key, 32UL ) & (SHARE_CNT-1UL);
  shared_t * dep = &fd_zk_execwit->parent[h];
  ulong seq = __atomic_load_n( &dep->seq, __ATOMIC_RELAXED );
  if( seq!=ULONG_MAX && __atomic_compare_exchange_n( &dep->seq, &seq, ULONG_MAX, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
    dep->id = m->id;
    dep->ver = r->ver_before;
    dep->rec = r->rec_id;
    memcpy( dep->key, r->key, 32UL );
    __atomic_store_n( &dep->seq, m->ticket+1UL, __ATOMIC_RELEASE );
  }
}

static int
pin( msg_t * m, fd_accdb_t * db, fd_bank_t * b, account_t * a, int post ) {
  fd_wavestate_rec_t rec;
  uint id;
  int retained = fd_wavestate_export_pin( db, b->accdb_fork_id, a->row.key, &id, &rec );
  if( !retained ) return 0;
  a->row.rec_id = id;
  if( post ) a->row.ver_after = rec.ver;
  else       a->row.ver_before = rec.ver;
  if( retained<0 ) {
    if( !post && rec.data_len>FD_WAVESTATE_STORE_MAX && !(rec.flags&FD_WAVESTATE_REC_EXECUTABLE) )
      (void)shared_image( m, a );
    return 0;
  }
  view_t * v = post ? &a->post : &a->pre;
  v->state = (state_t){ .lamports=rec.lamports };
  if( rec.lamports ) {
    v->state.data_len = rec.data_len;
    v->state.executable = !!(rec.flags & FD_WAVESTATE_REC_EXECUTABLE);
    memcpy( v->state.owner, rec.owner, 32UL );
  }
  v->line = rec.line;
  if( rec.line!=UINT_MAX ) m->pins++;
  return 1;
}

static void
read_view( msg_t * m, fd_accdb_t * db, fd_accdb_fork_id_t fork_id, account_t * a, view_t * v ) {
  fd_acc_t ro = fd_accdb_read_one( db, fork_id, a->row.key );
  copy_account( m, v, &ro, 0 );
  fd_accdb_unread_one( db, &ro );
}

void
fd_zk_execwit_sysvars( fd_bank_t * b, fd_accdb_t * db ) {
  if( !fd_zk_execwit || b->is_leader ) return;
  msg_t * m = reserve( &fd_zk_execwit->fork[b->accdb_fork_id.val], PRE );
  if( !m ) return;
  static fd_pubkey_t const * const keys[FD_SYSVAR_CACHE_ENTRY_CNT] = {
    &fd_sysvar_clock_id, &fd_sysvar_epoch_rewards_id, &fd_sysvar_epoch_schedule_id,
    &fd_sysvar_last_restart_slot_id, &fd_sysvar_recent_block_hashes_id,
    &fd_sysvar_rent_id, &fd_sysvar_slot_hashes_id, &fd_sysvar_stake_history_id
  };
  for( ulong i=0UL; i<FD_SYSVAR_CACHE_ENTRY_CNT; i++ ) {
    account_t * a = account_add( m, keys[i]->uc, FD_ZK_EXECWIT_SYSVAR );
    if( !pin( m, db, b, a, 0 ) && a->shared>=0 ) read_view( m, db, b->accdb_fork_id, a, &a->pre );
    a->row.ver_after = a->row.ver_before;
  }
  publish( m );
}

static void
read_bytes( view_t const * v, fd_accdb_t * db, uchar * dst, ulong len ) {
  if( !len ) return;
  if( v->line!=UINT_MAX ) {
    memcpy( dst, fd_wavestate_line_data( db, v->line ), len );
    return;
  }
  uint p = v->page;
  uint off = v->off;
  while( len ) {
    ulong n = fd_ulong_min( len, PAGE_SZ-off );
    memcpy( dst, fd_zk_execwit->data[p]+off, n );
    dst += n;
    len -= n;
    if( len ) p = fd_zk_execwit->next[p];
    off = 0U;
  }
}

static void
init_tx( msg_t * m, fd_bank_t const * b, fd_txn_p_t const * p, ulong idx, ulong cnt,
         int status, ulong fee, ulong cu ) {
  m->tx.tx_idx = idx;
  m->tx.resolved = (ushort)cnt;
  m->tx.status = status;
  m->tx.fee_lamports = fee;
  m->tx.cu_consumed = cu;
  m->tx.features = 7U
                | ((uint)!!FD_FEATURE_ACTIVE_BANK( b, pass_input_metadata_in_vm_r3_r5 )<<3)
                | ((uint)!!FD_FEATURE_ACTIVE_BANK( b, direct_account_pointers_in_program_input )<<5);
  m->tx.wire_len = p->payload_sz;
  memcpy( m->wire, p->payload, p->payload_sz );
  fd_txn_t const * t = TXN( p );
  if( cnt!=(ulong)t->acct_addr_cnt+t->addr_table_adtl_cnt ) m->bad = 3;
}

void
fd_zk_execwit_step_cpi( msg_t * m, fd_txn_out_t * out ) {
  if( calls.out!=out ) return;
  memcpy( m->cpi, calls.call, calls.cnt*sizeof(*m->cpi) );
  m->tx.cpi_cnt = (ushort)calls.cnt;
  calls.out = NULL;
}

msg_t *
fd_zk_execwit_pre( fd_runtime_t * rt, fd_bank_t * b, fd_txn_in_t const * in, fd_txn_out_t * out ) {
  long start = fd_tickcount();
  if( !in || !in->txn || !out->err.is_committable || b->is_leader ) return NULL;
  msg_t * m = reserve( &fd_zk_execwit->fork[b->accdb_fork_id.val], TX );
  if( !m ) return NULL;
  init_tx( m, b, in->txn, in->index_in_slot, out->accounts.cnt, out->err.txn_err,
           out->details.execution_fee+out->details.priority_fee,
           out->details.compute_budget.compute_unit_limit-out->details.compute_budget.compute_meter );
  if( fd_zk_execwit_cpi_enabled ) fd_zk_execwit_step_cpi( m, out );
  for( ulong i=0UL; i<out->accounts.cnt; i++ ) {
    uint flags = (i<TXN(in->txn)->signature_cnt ? FD_ZK_EXECWIT_SIGNER : 0U)
               | (out->accounts.is_writable[i] ? FD_ZK_EXECWIT_WRITABLE : 0U);
    account_t * a = account_add( m, out->accounts.keys[i].uc, flags );
    fd_acc_t const * staged = out->accounts.account[i];
    if( !out->accounts.account_acquired[i] && staged && staged->_writable ) {
      /* Accepted overrides are private snapshots. Their certified
         increments and disjoint stores become serial in finish(). */
      a->row.flags |= PRIVATE_IMAGE;
      copy_account( m, &a->pre, staged, 1 );
      if( !out->err.txn_err && (out->accounts.touched[i] || !i) ) {
        copy_account( m, &a->post, staged, 0 );
        a->write = 2;
      } else if( !i && out->err.txn_err && !out->err.is_noop ) {
        copy_account( m, &a->post, staged, 1 );
        a->post.state.lamports = out->accounts.fee_payer_rollback_lamports;
        a->write = 2;
      }
      continue;
    }
    fd_acc_t const * acc = out->accounts.account_acquired[i] ? out->accounts.account[i] : NULL;
    a->write = acc && acc->_writable && acc->commit;
    if( !pin( m, rt->accdb, b, a, 0 ) ) {
      /* Large accounts can have a WaveState record without a
         line. Use the held bytes before release can overwrite the
         database line or return a staging buffer to the cache. */
      if( acc ) {
        if( a->shared>=0 ) copy_account( m, &a->pre, acc, 1 );
        if( a->write ) {
          copy_account( m, &a->post, acc, 0 );
          a->write = 3; /* post bytes staged, update version after release */
        }
      } else if( a->shared>=0 ) a->write = -1; /* an accepted early run retained only the stores */
    }
  }
  fd_txn_t const * t = TXN( in->txn );
  for( ulong i=0UL; i<t->addr_table_lookup_cnt; i++ )
    account_add( m, m->wire+fd_txn_get_address_tables_const( t )[i].addr_off, FD_ZK_EXECWIT_ALT );
  m->ticks = (ulong)(fd_tickcount()-start);
  return m;
}

static void
dependency( msg_t * m, fd_accdb_t * db, fd_bank_t * b, account_t * a ) {
  fd_accdb_fork_id_t parent = b->parent_accdb_fork_id;
  if( parent.val==USHORT_MAX || parent.val==b->accdb_fork_id.val )
    read_view( m, db, b->accdb_fork_id, a, &a->pre );
  else if( !shared_image( m, a ) )
    read_view( m, db, parent, a, &a->pre );
}

void
fd_zk_execwit_post( msg_t * m, fd_accdb_t * db, fd_bank_t * b ) {
  long start = fd_tickcount();
  for( ulong i=0UL; i<m->alt_cnt; i++ )
    account_add( m, m->wire+m->alt_off[i], FD_ZK_EXECWIT_ALT );
  for( ulong i=0UL; i<m->tx.resolved; i++ ) {
    account_t * a = &m->acct[i];
    if( a->write<0 ) {
      a->write = 0;
      read_view( m, db, b->accdb_fork_id, a, &a->pre );
    } else if( a->write==1 || a->write==3 ) {
      if( !pin( m, db, b, a, 1 ) && a->write==1 )
        read_view( m, db, b->accdb_fork_id, a, &a->post );
    }
    if( a->write<=0 ) a->row.ver_after = a->row.ver_before;
    if( a->shared<0 ) continue;
    state_t const * s = &a->pre.state;
    if( !m->bad && s->data_len>=36U && !memcmp( s->owner, fd_solana_bpf_loader_upgradeable_program_id.uc, 32UL ) ) {
      uchar data[36];
      read_bytes( &a->pre, db, data, 36UL );
      if( FD_LOAD( uint, data )==2U ) account_add( m, data+4, FD_ZK_EXECWIT_PD );
    }
  }
  for( ulong i=m->tx.resolved; i<m->tx.acct_cnt; i++ ) dependency( m, db, b, &m->acct[i] );
  if( m->step ) m->ticks = (ulong)fd_tickcount()-m->ticks;
  else m->ticks += (ulong)(fd_tickcount()-start);
  publish( m );
}

static FD_TL ulong ledger_idx[128];
static FD_TL ulong group_id;

void
fd_zk_execwit_index( ulong pos, ulong idx ) {
  FD_TEST( pos<128UL );
  ledger_idx[pos] = idx;
}

void
fd_zk_execwit_group_begin( void ) {
  group_id = 0UL;
}

msg_t *
fd_zk_execwit_step( fd_bank_t * b, fd_txn_p_t const * p, ulong pos, int tile,
                    ulong cnt, int status, ulong fee, ulong cu ) {
  long start = fd_tickcount();
  msg_t * m = reserve( &fd_zk_execwit->fork[b->accdb_fork_id.val], TX );
  if( !m ) return NULL;
  m->ticks = (ulong)start;
  m->step = 1;
  if( tile>=0 ) {
    if( !group_id ) group_id = m->ticket+1UL;
    m->group = group_id;
  }
  init_tx( m, b, p, tile>0 ? ledger_idx[pos] : pos, cnt, status, fee, cu );
  m->count = TXN(p)->signature_cnt;
  m->alt_cnt = TXN(p)->addr_table_lookup_cnt;
  for( ulong i=0UL; i<m->alt_cnt; i++ ) m->alt_off[i] = fd_txn_get_address_tables_const( TXN(p) )[i].addr_off;
  return m;
}

void
fd_zk_execwit_step_account( msg_t * m, fd_accdb_t * db, fd_bank_t * b,
                            uchar const * key, int writable, int dirty, ulong lamports,
                            uchar const * owner, int executable, uchar const * data, ulong len ) {
  uint flags = m->tx.acct_cnt<m->count ? FD_ZK_EXECWIT_SIGNER : 0U;
  if( !m->group ) flags |= BATCH_IMAGE;
  account_t * a = account_add( m, key, flags | (writable ? FD_ZK_EXECWIT_WRITABLE : 0U) );
  if( !pin( m, db, b, a, 0 ) && a->shared>=0 ) {
    if( dirty && writable ) read_view( m, db, b->accdb_fork_id, a, &a->pre );
    else a->write = -1;
  }
  if( dirty && writable ) {
    a->write = 2;
    copy_view( m, &a->post, lamports, owner, executable, data, len );
  }
}

void
fd_zk_execwit_group_end( fd_bank_t * b, int commit ) {
  if( !group_id ) return;
  msg_t * m = reserve( &fd_zk_execwit->fork[b->accdb_fork_id.val], commit ? ACCEPT : DISCARD );
  if( m ) { m->group = group_id; publish( m ); }
  group_id = 0UL;
}

/* All allocation and file I/O lives on the exporter. Store offsets,
   never pointers into the growing file. */
typedef struct {
  uchar * data;
  ulong   sz;
  ulong   cap;
} buf_t;

static ulong
append( buf_t * b, void const * src, ulong n ) {
  ulong off = b->sz;
  b->sz += n;
  if( b->sz>b->cap ) {
    b->cap = fd_ulong_pow2_up( fd_ulong_max( b->sz, 4096UL ) );
    b->data = realloc( b->data, b->cap );
    FD_TEST( b->data );
  }
  if( n && src ) memcpy( b->data+off, src, n );
  return off;
}

static ulong
put( buf_t * b, void const * src, ulong n ) {
  ulong off = append( b, src, n );
  ulong zero = 0UL;
  append( b, &zero, (-n)&7UL );
  return off;
}

typedef struct group {
  struct group * next;
  int bad;
  ulong id;
  buf_t tx;
} group_t;

typedef struct block {
  struct block * next;
  group_t * groups;
  ulong id;
  int bad;
  buf_t file, tx, pre, post, deps;
  fd_zk_ring_item_t item;
  ulong cache[8192];
} block_t;

static int
same_data( view_t const * v, uchar const * data, ulong n ) {
  if( !n ) return 1;
  if( v->line!=UINT_MAX ) return !memcmp( data, fd_wavestate_line_data( writer_db, v->line ), n );
  uint page = v->page;
  uint off = v->off;
  while( n ) {
    ulong len = fd_ulong_min( n, PAGE_SZ-off );
    if( memcmp( data, fd_zk_execwit->data[page]+off, len ) ) return 0;
    data += len;
    n -= len;
    if( n ) page = fd_zk_execwit->next[page];
    off = 0U;
  }
  return 1;
}

static ulong
save_state( block_t * b, view_t const * v, uchar const * key ) {
  buf_t * file = &b->file;
  ulong fresh = 0UL;
  ulong * last = key ? &b->cache[fd_uint_load_4( key ) & 8191U] : &fresh;
  ulong n = v->state.data_len;
  if( *last && !memcmp( file->data+*last, &v->state, sizeof(state_t) ) &&
      same_data( v, file->data+*last+sizeof(state_t), n ) ) return *last;
  ulong off = put( file, &v->state, sizeof(state_t) );
  ulong data = put( file, NULL, n );
  read_bytes( v, writer_db, file->data+data, n );
  *last = off;
  return off;
}

static void
save_msg( block_t * b, msg_t * m ) {
  if( b->bad ) return;
  group_t * g = NULL;
  if( m->group ) {
    g = b->groups;
    while( g && g->id!=m->group ) g = g->next;
    if( !g ) {
      g = calloc( 1UL, sizeof(group_t) );
      FD_TEST( g );
      g->id = m->group;
      g->next = b->groups;
      b->groups = g;
    }
  }
  int * bad = g ? &g->bad : &b->bad;
  if( m->bad ) { *bad = m->bad; return; }
  row_t rows[ACCT_MAX];
  for( ulong i=0UL; i<m->tx.acct_cnt; i++ ) {
    account_t * a = &m->acct[i];
    row_t * r = &rows[i];
    *r = a->row;
    if( a->shared ) {
      row_t * dep = (row_t *)b->deps.data;
      for( ulong j=b->deps.sz/sizeof(row_t); j; j-- ) {
        row_t const * d = &dep[j-1UL];
        if( d->rec_id==r->rec_id && d->ver_before==r->ver_before && !memcmp( d->key, r->key, 32UL ) ) {
          r->before = d->before;
          break;
        }
      }
      if( !r->before && a->shared<0 ) { *bad = 4; return; }
    }
    if( !r->before ) {
      r->before = save_state( b, &a->pre, r->key );
      if( a->shared ) append( &b->deps, r, sizeof(row_t) );
    }
    r->after = a->write>0 ? save_state( b, &a->post, (r->flags&PRIVATE_IMAGE) ? NULL : r->key ) : r->before;
  }
  ulong n = m->tx.acct_cnt*sizeof(row_t);
  if( m->kind==TX ) {
    txn_t t = m->tx;
    t.wire_off = put( &b->file, m->wire, t.wire_len );
    t.acct_off = put( &b->file, rows, n );
    t.cpi_off  = put( &b->file, m->cpi, t.cpi_cnt*sizeof(*m->cpi) );
    if( !g ) append( &b->tx, &t, sizeof(t) );
    else {
      /* The cache still holds the input to the whole chain. The last
         private image of this key is this step's actual preimage. */
      txn_t * prev = (txn_t *)g->tx.data;
      row_t * cur = (row_t *)(b->file.data+t.acct_off);
      for( ulong i=0UL; i<t.resolved; i++ ) {
        for( ulong j=g->tx.sz/sizeof(txn_t); j; j-- ) {
          row_t * old = (row_t *)(b->file.data+prev[j-1UL].acct_off);
          ulong k=0UL;
          while( k<prev[j-1UL].resolved && memcmp( old[k].key, cur[i].key, 32UL ) ) k++;
          if( k==prev[j-1UL].resolved ) continue;
          cur[i].before = old[k].after;
          cur[i].ver_before = old[k].ver_after;
          if( m->acct[i].write<=0 ) {
            cur[i].after = cur[i].before;
            cur[i].ver_after = cur[i].ver_before;
          }
          break;
        }
      }
      append( &g->tx, &t, sizeof(t) );
    }
  } else append( m->kind==PRE ? &b->pre : &b->post, rows, n );
}

static int
tx_cmp( void const * a, void const * b ) {
  ulong x = ((txn_t const *)a)->tx_idx;
  ulong y = ((txn_t const *)b)->tx_idx;
  return (x>y)-(x<y);
}

static int
equal_state( uchar const * file, ulong a, ulong b ) {
  if( a==b ) return 1;
  state_t const * s = (state_t const *)(file+a);
  return !memcmp( file+a, file+b, sizeof(*s) ) && !memcmp( file+a+sizeof(*s), file+b+sizeof(*s), s->data_len );
}

/* The accepted credit/vault algorithms allow only balance and token
   counter deltas. The conveyor allows disjoint writes to a slab.
   Use a dedicated post-image here so rebasing cannot mutate an alias. */
static int
rebase( uchar * file, row_t * r, ulong current ) {
  if( r->before==r->after ) {
    r->before = r->after = current;
    return 1;
  }
  state_t const * base = (state_t const *)(file+r->before);
  state_t const * now  = (state_t const *)(file+current);
  state_t * post = (state_t *)(file+r->after);
  if( base->data_len!=now->data_len || base->data_len!=post->data_len ||
      base->executable!=now->executable || memcmp( base->owner, now->owner, 32UL ) ) return 0;
  uchar const * x = (uchar const *)(base+1);
  uchar const * y = (uchar const *)(now+1);
  uchar * z = (uchar *)(post+1);
  post->lamports += now->lamports-base->lamports;
  ulong fee_off = 0UL;
  uint kind = fd_opt_vault_classify_account( base->owner, base->lamports, (int)base->executable, x, base->data_len, &fee_off );
  for( ulong j=0UL; j<base->data_len; ) {
    if( kind==FD_OPT_VAULT_KIND_TOKEN && (j==FD_OPT_VAULT_SPL_AMT_OFF || (fee_off && j==fee_off)) ) {
      FD_STORE( ulong, z+j, FD_LOAD( ulong, z+j )+FD_LOAD( ulong, y+j )-FD_LOAD( ulong, x+j ) );
      j += 8UL;
    } else {
      if( z[j]==x[j] ) z[j] = y[j];
      else if( x[j]!=y[j] ) return 0;
      j++;
    }
  }
  r->before = current;
  return 1;
}

/* Fold the actual transitions, with no inferred residual for sysvars
   or rewards. Reject a gap before testing the telescoped LtHash. */
static int
chain( uchar * file, row_t * map, ulong mask, row_t * rows, ulong cnt ) {
  for( ulong i=0UL; i<cnt; i++ ) {
    row_t * r = &rows[i];
    if( r->flags & (FD_ZK_EXECWIT_PD|FD_ZK_EXECWIT_ALT) ) continue;
    ulong j = fd_hash( 0UL, r->key, 32UL ) & mask;
    while( map[j].before && memcmp( r->key, map[j].key, 32UL ) ) j = (j+1UL)&mask;
    if( r->flags&BATCH_IMAGE ) {
      r->flags &= ~BATCH_IMAGE;
      if( map[j].before ) {
        r->before = map[j].after;
        r->ver_before = map[j].ver_after;
        if( !(r->flags&FD_ZK_EXECWIT_WRITABLE) ) {
          r->after = r->before;
          r->ver_after = r->ver_before;
        }
      }
    }
    if( r->flags&PRIVATE_IMAGE ) {
      r->flags &= ~PRIVATE_IMAGE;
      if( map[j].before && !equal_state( file, map[j].after, r->before ) &&
          !rebase( file, r, map[j].after ) ) return 0;
    }
    if( map[j].before ) {
      if( !equal_state( file, map[j].after, r->before ) ) {
        state_t const * x = (state_t const *)(file+map[j].after);
        state_t const * y = (state_t const *)(file+r->before);
        ulong byte = 0UL;
        uchar const * xd = (uchar const *)(x+1);
        uchar const * yd = (uchar const *)(y+1);
        while( byte<fd_ulong_min( x->data_len, y->data_len ) && xd[byte]==yd[byte] ) byte++;
        FD_LOG_WARNING(( "execwit: first differing byte %lu, data hashes %016lx %016lx",
                         byte, fd_hash( 0UL, xd, x->data_len ), fd_hash( 0UL, yd, y->data_len ) ));
        FD_LOG_WARNING(( "execwit: account %016lx changed between rows, flags %x to %x, balance %lu to %lu, size %u to %u, version %lu to %lu",
                         FD_LOAD( ulong, r->key ), map[j].flags, r->flags, x->lamports, y->lamports,
                         x->data_len, y->data_len, map[j].ver_after, r->ver_before ));
        return 0;
      }
      if( map[j].rec_id==r->rec_id && map[j].ver_after && r->ver_before &&
          map[j].ver_after!=r->ver_before ) {
        FD_LOG_WARNING(( "execwit: account %016lx record %u version %lu to %lu",
                         FD_LOAD( ulong, r->key ), r->rec_id, map[j].ver_after, r->ver_before ));
        return 0;
      }
      map[j].flags = r->flags;
      map[j].after = r->after;
      map[j].rec_id = r->rec_id;
      map[j].ver_after = r->ver_after;
    } else map[j] = *r;
  }
  return 1;
}

static int
finish( block_t * b ) {
  fd_zk_ring_item_t * it = &b->item;
  ulong cnt = b->tx.sz/sizeof(txn_t);
  if( b->bad || b->groups || cnt!=it->txn_count ) return 0;
  txn_t * tx = (txn_t *)b->tx.data;
  if( cnt>1UL ) qsort( tx, cnt, sizeof(txn_t), tx_cmp );
  hdr_t hdr = {
    .slot=it->slot, .parent_slot=it->parent_slot, .tx_cnt=cnt, .flags=(ulong)fd_zk_execwit->cpi,
    .pre_cnt=b->pre.sz/sizeof(row_t), .post_cnt=b->post.sz/sizeof(row_t)
  };
  memcpy( hdr.magic, "EXECWIT1", 8UL );
  hdr.tx_off   = put( &b->file, tx, b->tx.sz );
  hdr.pre_off  = put( &b->file, b->pre.data, b->pre.sz );
  hdr.post_off = put( &b->file, b->post.data, b->post.sz );
  hdr.file_sz  = b->file.sz+8UL;
  uchar * file = b->file.data;
  memcpy( file, &hdr, sizeof(hdr) );
  ulong n = hdr.pre_cnt+hdr.post_cnt;
  for( ulong i=0UL; i<cnt; i++ ) {
    if( tx[i].tx_idx!=i || !tx[i].wire_len ) return 0;
    n += tx[i].acct_cnt;
  }
  ulong cap = fd_ulong_pow2_up( 2UL*n+1UL );
  row_t * map = calloc( cap, sizeof(row_t) );
  FD_TEST( map );
  buf_t wire = {0};
  append( &wire, "SVMWIRE1", 8UL );
  int ok = chain( file, map, cap-1UL, (row_t *)b->pre.data, hdr.pre_cnt );
  for( ulong i=0UL; ok && i<cnt; i++ ) {
    txn_t * t = &tx[i];
    append( &wire, &t->wire_len, 2UL );
    append( &wire, file+t->wire_off, t->wire_len );
    ok = chain( file, map, cap-1UL, (row_t *)(file+t->acct_off), t->acct_cnt );
    if( !ok ) FD_LOG_WARNING(( "execwit: slot %lu tx %lu status %d", it->slot, i, t->status ));
  }
  ok = ok && chain( file, map, cap-1UL, (row_t *)b->post.data, hdr.post_cnt );
  buf_t changes = {0};
  for( ulong j=0UL; ok && j<cap; j++ ) {
    row_t * r = &map[j];
    if( !r->before || equal_state( file, r->before, r->after ) ) continue;
    state_t * x = (state_t *)(file+r->before);
    state_t * y = (state_t *)(file+r->after);
    fd_zk_change_rec_t c = {
      .prev_present=!!x->lamports, .prev_lamports=x->lamports, .prev_executable=(uchar)x->executable,
      .post_present=!!y->lamports, .post_lamports=y->lamports, .post_executable=(uchar)y->executable,
      .prev_data_len=x->data_len, .prev_data_off=r->before+sizeof(*x),
      .post_data_len=y->data_len, .post_data_off=r->after+sizeof(*y)
    };
    memcpy( c.pubkey, r->key, 32UL );
    memcpy( c.prev_owner, x->owner, 32UL );
    memcpy( c.post_owner, y->owner, 32UL );
    append( &changes, &c, sizeof(c) );
  }
  free( map );
  ulong checksum = fd_hash( 0UL, file, b->file.sz );
  append( &b->file, &checksum, 8UL );
  file = b->file.data;
  it->changes = (fd_zk_change_rec_t *)changes.data;
  it->change_cnt = changes.sz/sizeof(fd_zk_change_rec_t);
  it->data_arena = file;
  it->wire_buf = wire.data;
  it->wire_used = wire.sz;
  it->txn_count = cnt;
  ok = ok && fd_zk_sidecar_export( it, directory, file, hdr.file_sz );
  free( wire.data );
  free( changes.data );
  return ok;
}

/* Keep pin retirement independent of disk latency. The bounded FIFO
   transfers ownership of already serialized blocks to the file writer. */
#define FILE_DEPTH (3UL)
static block_t * ready[FILE_DEPTH];
static ulong queued;
static ulong completed;

static void
free_block( block_t * b ) {
  while( b->groups ) {
    group_t * g = b->groups;
    b->groups = g->next;
    free( g->tx.data );
    free( g );
  }
  free( b->tx.data );
  free( b->file.data );
  free( b->pre.data );
  free( b->post.data );
  free( b->deps.data );
  free( b );
}

static void
enqueue_block( block_t * b, msg_t const * m ) {
  fd_zk_ring_item_t * it = &b->item;
  it->txn_count = m->count;
  it->signature_count = m->sigs;
  memcpy( it->last_blockhash, m->poh, 32UL );
  memcpy( it->bank_hash, m->hash, 32UL );
  memcpy( it->child_lthash, m->lt, 2048UL );
  ulong pos = __atomic_load_n( &queued, __ATOMIC_RELAXED );
  while( pos-__atomic_load_n( &completed, __ATOMIC_ACQUIRE )>=FILE_DEPTH )
    nanosleep( &(struct timespec){ .tv_nsec=50000L }, NULL );
  ready[pos%FILE_DEPTH] = b;
  __atomic_store_n( &queued, pos+1UL, __ATOMIC_RELEASE );
}

static void *
write_files( void * arg ) {
  fd_zk_execwit_t * q = arg;
  for( ulong pos=0UL;; pos++ ) {
    while( __atomic_load_n( &queued, __ATOMIC_ACQUIRE )==pos )
      nanosleep( &(struct timespec){ .tv_nsec=50000L }, NULL );
    block_t * b = ready[pos%FILE_DEPTH];
    if( finish( b ) ) q->written++;
    else {
      FD_LOG_WARNING(( "execwit: rejected slot %lu (%lu of %lu transactions, incomplete %d)",
                       b->item.slot, b->tx.sz/sizeof(txn_t), b->item.txn_count, b->bad ));
      FD_ATOMIC_FETCH_AND_ADD( &q->errors, 1UL );
    }
    free_block( b );
    __atomic_store_n( &completed, pos+1UL, __ATOMIC_RELEASE );
  }
  return NULL;
}

static void
consume( fd_zk_execwit_t * q, block_t ** list, msg_t * m ) {
  block_t ** link = list;
  while( *link && (*link)->id!=m->id ) link = &(*link)->next;
  block_t * b = *link;
  if( m->kind==BEGIN ) {
    FD_TEST( !b );
    *link = b = calloc( 1UL, sizeof(block_t) );
    FD_TEST( b );
    b->id = m->id;
    b->item.slot = m->slot;
    b->item.parent_slot = m->parent;
    memcpy( b->item.parent_lthash, m->lt, 2048UL );
    memcpy( b->item.parent_bank_hash, m->hash, 32UL );
    put( &b->file, NULL, sizeof(hdr_t) );
  } else if( !b ) {
    FD_ATOMIC_FETCH_AND_ADD( &q->errors, 1UL );
  } else if( m->kind==ACCEPT || m->kind==DISCARD ) {
    group_t ** group = &b->groups;
    while( *group && (*group)->id!=m->group ) group = &(*group)->next;
    if( *group ) {
      group_t * g = *group;
      *group = g->next;
      if( m->kind==ACCEPT ) {
        if( g->bad ) b->bad = g->bad;
        else append( &b->tx, g->tx.data, g->tx.sz );
      }
      free( g->tx.data );
      free( g );
    }
  } else if( m->kind==END || m->kind==ABORT ) {
    *link = b->next;
    if( m->kind==END ) { q->tx_cnt += m->count; enqueue_block( b, m ); }
    else free_block( b );
  } else {
    save_msg( b, m );
    if( m->kind==TX ) {
      q->ticks += m->ticks;
      q->wait_ticks += m->wait_ticks;
    }
  }
  q->pinned += m->pins;
  for( ulong i=0UL; i<m->tx.acct_cnt; i++ ) {
    account_t * a = &m->acct[i];
    if( a->pre.line!=UINT_MAX ) { fd_wavestate_export_unpin( writer_db, a->pre.line ); q->released++; }
    if( a->post.line!=UINT_MAX ) { fd_wavestate_export_unpin( writer_db, a->post.line ); q->released++; }
  }
  pages_return( q, m );
}

static void *
exporter( void * arg ) {
  fd_zk_execwit_t * q = arg;
  block_t * list = NULL;
  for(;;) {
    ulong pos = __atomic_load_n( &q->tail, __ATOMIC_RELAXED );
    msg_t * m = &q->ring[pos%DEPTH];
    if( __atomic_load_n( &m->seq, __ATOMIC_ACQUIRE )!=pos+1UL ) {
      nanosleep( &(struct timespec){ .tv_nsec=10000L }, NULL );
      continue;
    }
    if( !__atomic_compare_exchange_n( &q->tail, &pos, pos+1UL, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED ) ) continue;
    consume( q, &list, m );
    __atomic_store_n( &m->seq, pos+DEPTH, __ATOMIC_RELEASE );
    __atomic_store_n( &q->done, pos+1UL, __ATOMIC_RELEASE );
  }
  return NULL;
}

void
fd_zk_execwit_start( void * mem, fd_accdb_t * db ) {
  fd_zk_execwit_t * q = mem;
  char const * dir = getenv( "EMBERDANCER_ZK_EXECWIT_DIR" );
  FD_TEST( dir && *dir && strlen( dir )<sizeof(directory) );
  memcpy( directory, dir, strlen(dir)+1UL );
  FD_TEST( !mkdir( directory, 0755 ) || errno==EEXIST );
  writer_db = db;
  fd_zk_execwit_attach( mem );
  pthread_t thread;
  FD_TEST( !pthread_create( &thread, NULL, write_files, q ) );
  FD_TEST( !pthread_detach( thread ) );
  FD_TEST( !pthread_create( &thread, NULL, exporter, q ) );
  FD_TEST( !pthread_detach( thread ) );
  __atomic_store_n( &q->running, 1, __ATOMIC_RELEASE );
}

void
fd_zk_execwit_local( void ) {
  char const * dir = getenv( "EMBERDANCER_ZK_EXECWIT_DIR" );
  if( !dir || !*dir || fd_zk_execwit ) return;
  void * mem = aligned_alloc( 128UL, fd_zk_execwit_footprint() );
  FD_TEST( mem );
  fd_zk_execwit_start( fd_zk_execwit_new( mem ), NULL );
}

int
fd_zk_execwit_flush( void ) {
  fd_zk_execwit_t * q = fd_zk_execwit;
  if( !q ) return 1;
  ulong head = __atomic_load_n( &q->head, __ATOMIC_ACQUIRE );
  while( __atomic_load_n( &q->done, __ATOMIC_ACQUIRE )<head )
    nanosleep( &(struct timespec){ .tv_nsec=100000L }, NULL );
  ulong count = __atomic_load_n( &queued, __ATOMIC_ACQUIRE );
  while( __atomic_load_n( &completed, __ATOMIC_ACQUIRE )<count )
    nanosleep( &(struct timespec){ .tv_nsec=100000L }, NULL );
  FD_LOG_NOTICE(( "execwit: %lu slots %lu tx %lu dropped %lu errors %lu pins %lu released %lu ticks",
                  q->written, q->tx_cnt, q->dropped, q->errors, q->pinned, q->released, q->ticks ));
  return !q->dropped && !q->errors && q->pinned==q->released;
}

void
fd_zk_execwit_start_db( void * mem, fd_accdb_shmem_t * shmem, fd_wavestate_t * ws, int fd ) {
  ulong sz = fd_accdb_footprint( shmem->max_live_slots, 0 );
  void * local = aligned_alloc( fd_accdb_align(), fd_ulong_align_up( sz, fd_accdb_align() ) );
  FD_TEST( local && ws );
  fd_accdb_t * db = fd_accdb_join( fd_accdb_new( local, shmem, fd, 0UL, NULL, NULL, 0UL, 0 ) );
  FD_TEST( db );
  fd_wavestate_attach( db, ws );
  fd_zk_execwit_start( mem, db );
}

ulong
fd_zk_execwit_written( void ) {
  return fd_zk_execwit->written;
}

double
fd_zk_execwit_ticks_per_tx( int include_wait ) {
  fd_zk_execwit_t const * q = fd_zk_execwit;
  ulong ticks = include_wait ? q->ticks : q->ticks-q->wait_ticks;
  return (double)ticks/(double)fd_ulong_max( 1UL, q->tx_cnt );
}
