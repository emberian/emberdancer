#include "fd_exec_par_dag.h"
#include "fd_exec_conveyor.h"
#include "fd_zk_sidecar.h"
#include "../../ballet/siphash13/fd_siphash13.h"

#include <sched.h>
#include <stdlib.h>

#define CHUNK     FD_EXEC_PAR_DAG_CHUNK
#define SHARD_MAX FD_EXEC_PAR_DAG_SHARD_MAX
#define CHUNK_REF_MAX (CHUNK*FD_TXN_ACCT_ADDR_MAX)

/* A transaction's reference to an account.  tag is the reference's index
   in the transaction shifted left by two, with bit 0 set if the account
   is written and bit 1 if it is only credited (see fd_exec_credit.h). */
struct par_dag_ref {
  ulong hash;
  uint  txn_idx;
  uint  tag;
};
typedef struct par_dag_ref par_dag_ref_t;

struct par_dag_edge {
  uint pred;
  uint succ;
};
typedef struct par_dag_edge par_dag_edge_t;

/* An account's state as a shard is walked.  reader_head lists the
   transactions that read it since last_writer, newest first. */
struct par_dag_acct {
  ulong hash;
  uint  gen;
  uint  last_writer;
  uint  reader_head;
  uint  ro_listed;
  uint  credited;    /* some transaction so far credits it */
  uint  list_credit; /* reader_head lists transactions that credit it instead */
};
typedef struct par_dag_acct par_dag_acct_t;

struct par_dag_reader {
  uint txn_idx;
  uint next;
};
typedef struct par_dag_reader par_dag_reader_t;

struct par_dag_ro_acct {
  ulong                hash;
  fd_exec_par_dag_ro_t ref;
};
typedef struct par_dag_ro_acct par_dag_ro_acct_t;

struct __attribute__((aligned(128))) par_dag_shard {
  par_dag_acct_t *    map;     /* indexed [0,map_cap) */
  ulong               map_cap; /* power of two, 0 until first use */
  uint                gen;
  ulong               ref_cap;
  par_dag_reader_t *  reader;  /* indexed [0,ref_cap) */
  par_dag_edge_t *    edge;    /* indexed [0,2*ref_cap), sorted by succ */
  par_dag_ro_acct_t * ro;      /* indexed [0,ref_cap) */
  ulong               ro_cnt;
  uint *              edge_off; /* indexed [0,chunk_cap], where each chunk's edges start */
};
typedef struct par_dag_shard par_dag_shard_t;

struct __attribute__((aligned(128))) par_dag_thr {
  ulong           ref_cnt;
  ulong           dup_cnt;
  uint *          stamp;     /* indexed [0,txn_cap) */
  uint            stamp_base;
  par_dag_ref_t * tmp;       /* indexed [0,CHUNK_REF_MAX) */
};
typedef struct par_dag_thr par_dag_thr_t;

/* Progress of one phase.  Units are claimed from next, and the thread
   that finishes the last one moves the build along. */
struct __attribute__((aligned(128))) par_dag_phase {
  ulong next;
  ulong done __attribute__((aligned(128)));
  ulong unit_cnt;
};
typedef struct par_dag_phase par_dag_phase_t;

#define PHASE_RESOLVE (0U)
#define PHASE_SHARD   (1U)
#define PHASE_MERGE   (2U)
#define PHASE_DONE    (3U)

struct fd_exec_par_dag {
  fd_siphash13_t               sip[1]; /* primed with the secret key */
  ulong                        thr_cnt;
  ulong                        shard_cnt;
  int                          shard_shift;

  fd_exec_wave_txn_t *         txns;
  ulong                        txn_cnt;
  ulong                        chunk_cnt;
  int                          dup_is_barrier;
  fd_exec_par_dag_resolve_fn_t resolve;
  void *                       resolve_ctx;

  ulong                        txn_cap;
  ulong                        chunk_cap;
  par_dag_ref_t *              ref;        /* chunk c's references start at c*CHUNK_REF_MAX, grouped by shard */
  uint *                       ref_off;    /* chunk c's shard s is [ ref_off[ c*(SHARD_MAX+1)+s ], ref_off[ ...+1 ] ) of them */
  uint *                       pred_off;   /* indexed [0,txn_cap) */
  uint *                       in_degree;
  uint *                       level;
  uint *                       level_width;
  uint *                       succ_head;
  uint *                       barrier;    /* last barrier before each transaction, UINT_MAX if none */
  int                          has_barrier;
  uint *                       chunk_pred; /* indexed [0,chunk_cap], where each chunk's predecessors start */

  ulong                        pred_cap;
  uint *                       pred;       /* indexed [0,pred_cap), each transaction's predecessors */
  ulong                        edge_cap;
  uint *                       edge_to;
  uint *                       edge_next;

  fd_exec_par_dag_view_t       view;

  par_dag_shard_t              shard[ SHARD_MAX ];
  par_dag_thr_t                thr  [ FD_EXEC_PAR_DAG_THR_MAX ];

  par_dag_phase_t              phase[ PHASE_DONE ];
  uint                         cur __attribute__((aligned(128)));
  int                          oom;
};

/* resize replaces *p with an uninitialized array of cnt elements. */

static int
resize( void * p,
        ulong  cnt,
        ulong  elem_sz ) {
  void ** pp = (void **)p;
  free( *pp );
  *pp = malloc( cnt*elem_sz );
  return !!*pp;
}

fd_exec_par_dag_t *
fd_exec_par_dag_new( ulong thr_cnt,
                     ulong shard_cnt ) {
  if( FD_UNLIKELY( !thr_cnt || thr_cnt>FD_EXEC_PAR_DAG_THR_MAX ) ) return NULL;
  if( !shard_cnt ) shard_cnt = thr_cnt==1UL ? 1UL : fd_ulong_min( fd_ulong_pow2_up( 2UL*thr_cnt ), SHARD_MAX );
  if( FD_UNLIKELY( !fd_ulong_is_pow2( shard_cnt ) || shard_cnt>SHARD_MAX ) ) return NULL;

  void * mem = NULL;
  if( FD_UNLIKELY( posix_memalign( &mem, alignof(fd_exec_par_dag_t), sizeof(fd_exec_par_dag_t) ) ) ) return NULL;
  fd_exec_par_dag_t * dag = memset( mem, 0, sizeof(fd_exec_par_dag_t) );
  dag->thr_cnt     = thr_cnt;
  dag->shard_cnt   = shard_cnt;
  dag->shard_shift = 64-fd_ulong_find_msb( shard_cnt );
  dag->cur         = PHASE_DONE;

  ulong key[ 2 ];
  if( FD_UNLIKELY( !fd_rng_secure( key, sizeof(key) ) ) ) { free( dag ); return NULL; }
  fd_siphash13_init( dag->sip, key[ 0 ], key[ 1 ] );

  for( ulong i=0UL; i<thr_cnt; i++ ) {
    if( FD_UNLIKELY( !resize( &dag->thr[ i ].tmp, CHUNK_REF_MAX, sizeof(par_dag_ref_t) ) ) ) {
      fd_exec_par_dag_delete( dag );
      return NULL;
    }
  }
  return dag;
}

void
fd_exec_par_dag_delete( fd_exec_par_dag_t * dag ) {
  if( FD_UNLIKELY( !dag ) ) return;
  for( ulong i=0UL; i<SHARD_MAX; i++ ) {
    par_dag_shard_t * s = &dag->shard[ i ];
    free( s->map ); free( s->reader ); free( s->edge ); free( s->ro ); free( s->edge_off );
  }
  for( ulong i=0UL; i<FD_EXEC_PAR_DAG_THR_MAX; i++ ) { free( dag->thr[ i ].stamp ); free( dag->thr[ i ].tmp ); }
  free( dag->ref );       free( dag->ref_off );     free( dag->pred_off );  free( dag->in_degree );
  free( dag->level );     free( dag->level_width ); free( dag->succ_head ); free( dag->barrier );
  free( dag->chunk_pred ); free( dag->pred );       free( dag->edge_to );   free( dag->edge_next );
  free( dag );
}

int
fd_exec_par_dag_begin( fd_exec_par_dag_t *          dag,
                       fd_exec_wave_txn_t *         txns,
                       ulong                        txn_cnt,
                       int                          dup_is_barrier,
                       fd_exec_par_dag_resolve_fn_t resolve,
                       void *                       resolve_ctx ) {
  if( FD_UNLIKELY( txn_cnt>dag->txn_cap ) ) {
    ulong cap    = fd_ulong_max( fd_ulong_pow2_up( txn_cnt ), 4096UL );
    ulong chunks = cap/CHUNK;
    int   ok     = cap<=(1UL<<24);
    dag->txn_cap = 0UL;
    ok = ok && resize( &dag->ref,         chunks*CHUNK_REF_MAX,        sizeof(par_dag_ref_t) );
    ok = ok && resize( &dag->ref_off,     chunks*(SHARD_MAX+1UL),      sizeof(uint)          );
    ok = ok && resize( &dag->chunk_pred,  chunks+1UL,                  sizeof(uint)          );
    ok = ok && resize( &dag->pred_off,    cap,                         sizeof(uint)          );
    ok = ok && resize( &dag->in_degree,   cap,                         sizeof(uint)          );
    ok = ok && resize( &dag->level,       cap,                         sizeof(uint)          );
    ok = ok && resize( &dag->level_width, cap,                         sizeof(uint)          );
    ok = ok && resize( &dag->succ_head,   cap,                         sizeof(uint)          );
    ok = ok && resize( &dag->barrier,     cap,                         sizeof(uint)          );
    for( ulong i=0UL; ok && i<dag->shard_cnt; i++ ) ok = resize( &dag->shard[ i ].edge_off, chunks+1UL, sizeof(uint) );
    for( ulong i=0UL; ok && i<dag->thr_cnt;   i++ ) {
      ok = resize( &dag->thr[ i ].stamp, cap, sizeof(uint) );
      dag->thr[ i ].stamp_base = UINT_MAX; /* cleared before first use */
    }
    if( FD_UNLIKELY( !ok ) ) return 0;
    dag->txn_cap   = cap;
    dag->chunk_cap = chunks;
  }

  dag->txns           = txns;
  dag->txn_cnt        = txn_cnt;
  dag->chunk_cnt      = (txn_cnt+CHUNK-1UL)/CHUNK;
  dag->dup_is_barrier = dup_is_barrier;
  dag->resolve        = resolve;
  dag->resolve_ctx    = resolve_ctx;
  dag->has_barrier    = 0;
  dag->oom            = 0;
  memset( &dag->view, 0, sizeof(dag->view) );
  for( ulong i=0UL; i<dag->thr_cnt; i++ ) { dag->thr[ i ].ref_cnt = 0UL; dag->thr[ i ].dup_cnt = 0UL; }
  for( ulong i=0UL; i<SHARD_MAX; i++ ) dag->shard[ i ].ro_cnt = 0UL;

  dag->phase[ PHASE_RESOLVE ] = (par_dag_phase_t){ .unit_cnt = dag->chunk_cnt };
  dag->phase[ PHASE_SHARD   ] = (par_dag_phase_t){ .unit_cnt = dag->shard_cnt };
  dag->phase[ PHASE_MERGE   ] = (par_dag_phase_t){ .unit_cnt = dag->chunk_cnt };
  __atomic_store_n( &dag->cur, txn_cnt ? PHASE_RESOLVE : PHASE_DONE, __ATOMIC_RELEASE );
  return 1;
}

/* Phase 1 ************************************************************/

static void
resolve_chunk( fd_exec_par_dag_t * dag,
               ulong               thr_idx,
               ulong               chunk_idx ) {
  par_dag_thr_t * thr  = &dag->thr[ thr_idx ];
  par_dag_ref_t * tmp  = thr->tmp;
  ulong           cnt  = 0UL;
  ulong           t0   = chunk_idx*CHUNK;
  ulong           t1   = fd_ulong_min( t0+CHUNK, dag->txn_cnt );

  uint shard_ref[ SHARD_MAX ] = {0};

  for( ulong t=t0; t<t1; t++ ) {
    fd_exec_wave_txn_t * txn = &dag->txns[ t ];
    dag->resolve( dag->resolve_ctx, thr_idx, t, txn );
    if( FD_UNLIKELY( txn->is_barrier ) ) {
      __atomic_store_n( &dag->has_barrier, 1, __ATOMIC_RELAXED );
      continue;
    }

    /* seen is a Bloom filter over the transaction's accounts.  A
       possible repeat is looked for among the references already made. */
    ulong seen[ 16 ] = {0};
    ulong first      = cnt;
    int   dup        = 0;
    for( ulong j=0UL; j<txn->acct_cnt; j++ ) {
      ulong hash = fd_siphash13_fini_x32( dag->sip, txn->keys[ j ].uc );
      uint  wr   = (uint)( !j || txn->is_writable[ j ] );
      for( ulong c=0UL; c<txn->credit_cnt; c++ ) if( txn->credit[ c ].acct_idx==j ) wr = 2U;
      ulong bit  = hash & 1023UL;
      if( FD_UNLIKELY( (seen[ bit>>6 ]>>(bit&63UL))&1UL ) ) {
        ulong k = first;
        while( k<cnt && tmp[ k ].hash!=hash ) k++;
        if( FD_UNLIKELY( k<cnt ) ) {
          tmp[ k ].tag |= wr;
          dup = 1;
          continue;
        }
      }
      seen[ bit>>6 ] |= 1UL<<(bit&63UL);
      tmp[ cnt++ ] = (par_dag_ref_t){ .hash = hash, .txn_idx = (uint)t, .tag = ((uint)j<<2)|wr };
    }
    if( FD_UNLIKELY( dup ) ) {
      thr->dup_cnt++;
      if( dag->dup_is_barrier ) {
        txn->is_barrier = 1U;
        cnt = first;
        __atomic_store_n( &dag->has_barrier, 1, __ATOMIC_RELAXED );
      }
    }
  }
  thr->ref_cnt += cnt;

  /* Group the references by shard, keeping block order in each. */
  int const shift = dag->shard_shift;
# define SHARD_OF( hash ) ( shift==64 ? 0UL : (hash)>>shift )
  for( ulong i=0UL; i<cnt; i++ ) shard_ref[ SHARD_OF( tmp[ i ].hash ) ]++;
  par_dag_ref_t * ref = dag->ref     + chunk_idx*CHUNK_REF_MAX;
  uint *          off = dag->ref_off + chunk_idx*(SHARD_MAX+1UL);
  uint            pos[ SHARD_MAX ];
  uint            sum = 0U;
  for( ulong s=0UL; s<dag->shard_cnt; s++ ) {
    off[ s ] = pos[ s ] = sum;
    sum += shard_ref[ s ];
  }
  off[ dag->shard_cnt ] = sum;
  for( ulong i=0UL; i<cnt; i++ ) ref[ pos[ SHARD_OF( tmp[ i ].hash ) ]++ ] = tmp[ i ];
# undef SHARD_OF
}

/* resolve_fini notes, for each transaction, the last barrier before it.
   All that came before that barrier also precede the transaction through
   the barrier, so phase 2 starts afresh there. */

static void
resolve_fini( fd_exec_par_dag_t * dag ) {
  if( FD_LIKELY( !dag->has_barrier ) ) return;
  uint last = UINT_MAX;
  for( ulong t=0UL; t<dag->txn_cnt; t++ ) {
    dag->barrier[ t ] = last;
    if( FD_UNLIKELY( dag->txns[ t ].is_barrier ) ) last = (uint)t;
  }
}

/* Phase 2 ************************************************************/

static int
shard_reserve( par_dag_shard_t * s,
               ulong             ref_cnt ) {
  if( FD_UNLIKELY( ref_cnt>s->ref_cap ) ) {
    ulong cap = fd_ulong_max( fd_ulong_pow2_up( ref_cnt ), 1024UL );
    s->ref_cap = 0UL;
    if( FD_UNLIKELY( !resize( &s->reader, cap,     sizeof(par_dag_reader_t)  ) ||
                     !resize( &s->edge,   2UL*cap, sizeof(par_dag_edge_t)    ) ||
                     !resize( &s->ro,     cap,     sizeof(par_dag_ro_acct_t) ) ) ) return 0;
    s->ref_cap = cap;
  }

  /* At most half full, so a probe always ends at an empty bucket. */
  ulong need = fd_ulong_pow2_up( fd_ulong_max( 2UL*ref_cnt, 1024UL ) );
  if( FD_UNLIKELY( need>s->map_cap ) ) {
    free( s->map );
    s->map     = calloc( need, sizeof(par_dag_acct_t) );
    s->map_cap = s->map ? need : 0UL;
    s->gen     = 0U;
    if( FD_UNLIKELY( !s->map ) ) return 0;
  }
  if( FD_UNLIKELY( !++s->gen ) ) {
    memset( s->map, 0, s->map_cap*sizeof(par_dag_acct_t) );
    s->gen = 1U;
  }
  return 1;
}

static int
walk_shard( fd_exec_par_dag_t * dag,
            ulong               shard_idx ) {
  par_dag_shard_t * s = &dag->shard[ shard_idx ];

  ulong ref_cnt = 0UL;
  for( ulong c=0UL; c<dag->chunk_cnt; c++ ) {
    uint const * off = dag->ref_off + c*(SHARD_MAX+1UL) + shard_idx;
    ref_cnt += off[ 1 ]-off[ 0 ];
  }
  if( FD_UNLIKELY( !shard_reserve( s, ref_cnt ) ) ) return 0;

  /* Every reference adds at most one edge from the last writer and one
     from the reader it leaves behind, so edge has room for all. */
  par_dag_acct_t *   map         = s->map;
  ulong const        mask        = fd_ulong_pow2_up( fd_ulong_max( 2UL*ref_cnt, 1024UL ) )-1UL;
  uint const         gen         = s->gen;
  par_dag_reader_t * reader      = s->reader;
  par_dag_edge_t *   edge        = s->edge;
  par_dag_ro_acct_t * ro         = s->ro;
  uint const *       barrier     = dag->has_barrier ? dag->barrier : NULL;
  uint               reader_cnt  = 0U;
  uint               edge_cnt    = 0U;
  ulong              ro_cnt      = 0UL;

  for( ulong c=0UL; c<dag->chunk_cnt; c++ ) {
    s->edge_off[ c ] = edge_cnt;
    uint const *          off = dag->ref_off + c*(SHARD_MAX+1UL) + shard_idx;
    par_dag_ref_t const * r   = dag->ref + c*CHUNK_REF_MAX + off[ 0 ];
    par_dag_ref_t const * end = dag->ref + c*CHUNK_REF_MAX + off[ 1 ];
    for( ; r<end; r++ ) {
      uint t = r->txn_idx;
      ulong idx = r->hash & mask;
      while( map[ idx ].gen==gen && map[ idx ].hash!=r->hash ) idx = (idx+1UL) & mask;
      par_dag_acct_t * a = &map[ idx ];
      if( a->gen!=gen ) *a = (par_dag_acct_t){ .hash = r->hash, .gen = gen, .last_writer = UINT_MAX, .reader_head = UINT_MAX };

      /* Transactions before the last barrier need no edge to this one. */
      uint min = 0U;
      if( FD_UNLIKELY( barrier && barrier[ t ]!=UINT_MAX ) ) min = barrier[ t ];
      uint writer = a->last_writer;
      if( FD_UNLIKELY( writer!=UINT_MAX && writer<min ) ) writer = UINT_MAX;

      /* Credits (tag bit 1) do not conflict with each other and do with
         everything else, just as reads do.  The list since the last
         writer holds one or the other: whoever is of the other kind
         takes the writer's part. */
      uint credit = r->tag & 2U;
      if( FD_UNLIKELY( credit ) ) a->credited = 1U;
      else if( FD_UNLIKELY( a->credited ) ) __atomic_store_n( &dag->txns[ t ].credit_sync, 1U, __ATOMIC_RELAXED );

      if( ( r->tag & 1U ) || ( a->reader_head!=UINT_MAX && a->list_credit!=credit ) ) {
        if( a->reader_head!=UINT_MAX ) {
          for( uint n=a->reader_head; n!=UINT_MAX && reader[ n ].txn_idx>=min; n=reader[ n ].next ) {
            edge[ edge_cnt++ ] = (par_dag_edge_t){ .pred = reader[ n ].txn_idx, .succ = t };
          }
          a->reader_head = UINT_MAX;
        } else if( writer!=UINT_MAX ) {
          edge[ edge_cnt++ ] = (par_dag_edge_t){ .pred = writer, .succ = t };
        }
        a->last_writer = t;
      } else {
        if( writer!=UINT_MAX ) edge[ edge_cnt++ ] = (par_dag_edge_t){ .pred = writer, .succ = t };
        reader[ reader_cnt ] = (par_dag_reader_t){ .txn_idx = t, .next = a->reader_head };
        a->reader_head = reader_cnt++;
        a->list_credit = credit;
        if( !a->ro_listed && !credit ) {
          a->ro_listed   = 1U;
          ro[ ro_cnt++ ] = (par_dag_ro_acct_t){ .hash = r->hash, .ref = { .txn_idx = t, .key_idx = r->tag>>2 } };
        }
      }
    }
  }
  s->edge_off[ dag->chunk_cnt ] = edge_cnt;
  s->ro_cnt                     = ro_cnt;
  return 1;
}

/* shard_fini gives each chunk room for the predecessors of its
   transactions. */

static void
shard_fini( fd_exec_par_dag_t * dag ) {
  ulong sum = 0UL;
  for( ulong c=0UL; c<dag->chunk_cnt; c++ ) {
    dag->chunk_pred[ c ] = (uint)sum;
    for( ulong s=0UL; s<dag->shard_cnt; s++ ) sum += dag->shard[ s ].edge_off[ c+1UL ]-dag->shard[ s ].edge_off[ c ];
  }
  if( FD_UNLIKELY( sum>dag->pred_cap ) ) {
    ulong cap = fd_ulong_pow2_up( fd_ulong_max( sum, 65536UL ) );
    int   ok  = cap<UINT_MAX && resize( &dag->pred, cap, sizeof(uint) );
    dag->pred_cap = ok ? cap : 0UL;
    if( FD_UNLIKELY( !ok ) ) dag->oom = 1;
  }
}

/* Phase 3 ************************************************************/

static void
merge_chunk( fd_exec_par_dag_t * dag,
             ulong               thr_idx,
             ulong               chunk_idx ) {
  par_dag_thr_t * thr = &dag->thr[ thr_idx ];
  ulong           t0  = chunk_idx*CHUNK;
  ulong           t1  = fd_ulong_min( t0+CHUNK, dag->txn_cnt );

  par_dag_edge_t const * cur[ SHARD_MAX ];
  par_dag_edge_t const * end[ SHARD_MAX ];
  ulong                  live = 0UL;
  for( ulong s=0UL; s<dag->shard_cnt; s++ ) {
    par_dag_shard_t const * sh = &dag->shard[ s ];
    if( sh->edge_off[ chunk_idx ]==sh->edge_off[ chunk_idx+1UL ] ) continue;
    cur[ live ] = sh->edge + sh->edge_off[ chunk_idx     ];
    end[ live ] = sh->edge + sh->edge_off[ chunk_idx+1UL ];
    live++;
  }

  /* stamp[ p ]==stamp_base+(t-t0) once p is known to precede t. */
  if( FD_UNLIKELY( thr->stamp_base>=UINT_MAX-2U*(uint)CHUNK ) ) {
    memset( thr->stamp, 0, dag->txn_cap*sizeof(uint) );
    thr->stamp_base = 1U;
  }
  uint * stamp = thr->stamp;
  uint   mark  = thr->stamp_base;
  uint * pred  = dag->pred;
  uint   n     = dag->chunk_pred[ chunk_idx ];
  for( ulong t=t0; t<t1; t++, mark++ ) {
    dag->pred_off[ t ] = n;
    for( ulong s=0UL; s<live; s++ ) {
      par_dag_edge_t const * e = cur[ s ];
      for( ; e<end[ s ] && e->succ==(uint)t; e++ ) {
        if( stamp[ e->pred ]==mark ) continue;
        stamp[ e->pred ] = mark;
        pred[ n++ ]      = e->pred;
      }
      cur[ s ] = e;
    }
    dag->in_degree[ t ] = n-dag->pred_off[ t ];
  }
  thr->stamp_base = mark;
}

static int
merge_fini( fd_exec_par_dag_t * dag ) {
  ulong txn_cnt = dag->txn_cnt;

  /* Each transaction gets at most one edge from the barrier before it
     and gives at most one to the barrier after it. */
  ulong need = 2UL*txn_cnt;
  for( ulong t=0UL; t<txn_cnt; t++ ) need += dag->in_degree[ t ];
  if( FD_UNLIKELY( need>dag->edge_cap ) ) {
    ulong cap = fd_ulong_pow2_up( fd_ulong_max( need, 65536UL ) );
    dag->edge_cap = 0UL;
    if( FD_UNLIKELY( cap>=UINT_MAX || !resize( &dag->edge_to, cap, sizeof(uint) ) || !resize( &dag->edge_next, cap, sizeof(uint) ) ) ) return 0;
    dag->edge_cap = cap;
  }

  uint * succ_head = dag->succ_head;
  uint * level     = dag->level;
  uint * edge_to   = dag->edge_to;
  uint * edge_next = dag->edge_next;
  uint * width     = dag->level_width;
  uint   edge_cnt  = 0U;
  ulong  level_cnt = 0UL;
  uint   barrier   = UINT_MAX;
# define LINK( p ) do {                          \
    uint _p = (p);                               \
    edge_to  [ edge_cnt ] = (uint)t;             \
    edge_next[ edge_cnt ] = succ_head[ _p ];     \
    succ_head[ _p ]       = edge_cnt++;          \
    lvl = fd_uint_max( lvl, level[ _p ]+1U );    \
  } while(0)
  for( ulong t=0UL; t<txn_cnt; t++ ) {
    uint         lvl  = 0U;
    uint         deg  = dag->in_degree[ t ];
    uint const * pred = dag->pred + dag->pred_off[ t ];
    succ_head[ t ] = UINT_MAX;
    for( uint i=0U; i<deg; i++ ) LINK( pred[ i ] );
    if( FD_UNLIKELY( dag->has_barrier ) ) {
      uint const before = edge_cnt;
      if( dag->txns[ t ].is_barrier ) {
        /* All since the last barrier precede this one through those of
           them that have no successor yet. */
        for( uint q=barrier==UINT_MAX ? 0U : barrier; q<(uint)t; q++ ) if( succ_head[ q ]==UINT_MAX ) LINK( q );
        barrier = (uint)t;
      } else if( !deg && barrier!=UINT_MAX ) {
        LINK( barrier );
      }
      dag->in_degree[ t ] = deg+(edge_cnt-before);
    }
    level[ t ] = lvl;
    while( level_cnt<=lvl ) width[ level_cnt++ ] = 0U;
    width[ lvl ]++;
  }
# undef LINK

  fd_exec_par_dag_view_t * view = &dag->view;
  *view = (fd_exec_par_dag_view_t){
    .txn_cnt   = txn_cnt,
    .edge_cnt  = edge_cnt,
    .level_cnt = level_cnt,
    .in_degree = dag->in_degree,
    .level     = level,
    .succ_head = succ_head,
    .edge_to   = edge_to,
    .edge_next = edge_next,
  };
  for( ulong i=0UL; i<level_cnt;    i++ ) view->level_width = fd_ulong_max( view->level_width, width[ i ] );
  for( ulong i=0UL; i<dag->thr_cnt; i++ ) { view->ref_cnt += dag->thr[ i ].ref_cnt; view->dup_cnt += dag->thr[ i ].dup_cnt; }
  return 1;
}

void
fd_exec_par_dag_work( fd_exec_par_dag_t * dag,
                      ulong               thr_idx ) {
  ulong spin = 0UL;
  for(;;) {
    uint cur = __atomic_load_n( &dag->cur, __ATOMIC_ACQUIRE );
    if( cur==PHASE_DONE ) return;
    par_dag_phase_t * ph = &dag->phase[ cur ];

    ulong unit = ph->unit_cnt;
    if( __atomic_load_n( &ph->next, __ATOMIC_RELAXED )<ph->unit_cnt ) unit = __atomic_fetch_add( &ph->next, 1UL, __ATOMIC_RELAXED );
    if( unit>=ph->unit_cnt ) {
      /* The rest of the phase is in other hands.  They may have lost
         their CPU, so do not spin for long. */
      if( ++spin<2048UL ) FD_SPIN_PAUSE();
      else                sched_yield();
      continue;
    }
    spin = 0UL;

    int oom = __atomic_load_n( &dag->oom, __ATOMIC_RELAXED );
    if( FD_LIKELY( !oom ) ) {
      switch( cur ) {
      case PHASE_RESOLVE: resolve_chunk( dag, thr_idx, unit ); break;
      case PHASE_SHARD:   if( FD_UNLIKELY( !walk_shard( dag, unit ) ) ) __atomic_store_n( &dag->oom, 1, __ATOMIC_RELAXED ); break;
      case PHASE_MERGE:   merge_chunk( dag, thr_idx, unit ); break;
      }
    }

    if( __atomic_add_fetch( &ph->done, 1UL, __ATOMIC_ACQ_REL )<ph->unit_cnt ) continue;

    /* This thread finished the phase and has the build to itself. */
    if( FD_LIKELY( !dag->oom ) ) {
      switch( cur ) {
      case PHASE_RESOLVE: resolve_fini( dag ); break;
      case PHASE_SHARD:   shard_fini( dag ); break;
      case PHASE_MERGE:   if( FD_UNLIKELY( !merge_fini( dag ) ) ) dag->oom = 1; break;
      }
    }
    __atomic_store_n( &dag->cur, cur+1U, __ATOMIC_RELEASE );
  }
}

fd_exec_par_dag_view_t *
fd_exec_par_dag_result( fd_exec_par_dag_t *      dag,
                        fd_exec_par_dag_view_t * view ) {
  FD_TEST( __atomic_load_n( &dag->cur, __ATOMIC_ACQUIRE )==PHASE_DONE );
  if( FD_UNLIKELY( dag->oom ) ) return NULL;
  *view = dag->view;
  return view;
}

/* Callees reached only through CPI ***********************************/

/* Accounts looked at in recent blocks.  A hint only: an account that is
   forgotten is looked at again, and a program that is missed loads when
   it is invoked. */
#define CPI_SCAN_CAP       (1UL<<16)
#define CPI_SCAN_FILL_MAX  (CPI_SCAN_CAP/2UL)
#define CPI_SCAN_BLOCK_MAX (64UL)

struct cpi_scan_ele {
  ulong hash;
  uint  gen;
};
typedef struct cpi_scan_ele cpi_scan_ele_t;

struct fd_exec_cpi_scan {
  uint           gen;
  ulong          cnt;
  ulong          block_cnt;
  cpi_scan_ele_t ele[ CPI_SCAN_CAP ];
};

fd_exec_cpi_scan_t *
fd_exec_cpi_scan_new( void ) {
  fd_exec_cpi_scan_t * scan = calloc( 1UL, sizeof(fd_exec_cpi_scan_t) );
  if( FD_LIKELY( scan ) ) scan->gen = 1U;
  return scan;
}

void
fd_exec_cpi_scan_delete( fd_exec_cpi_scan_t * scan ) {
  free( scan );
}

/* cpi_scan_insert returns 1 if hash is new, 0 if it is known or there is
   no room for it. */

static int
cpi_scan_insert( fd_exec_cpi_scan_t * scan,
                 ulong                hash ) {
  ulong idx = hash & (CPI_SCAN_CAP-1UL);
  for( ;; idx=(idx+1UL) & (CPI_SCAN_CAP-1UL) ) {
    cpi_scan_ele_t * e = &scan->ele[ idx ];
    if( e->gen!=scan->gen ) {
      if( FD_UNLIKELY( scan->cnt>=CPI_SCAN_FILL_MAX ) ) return 0;
      *e = (cpi_scan_ele_t){ .hash = hash, .gen = scan->gen };
      scan->cnt++;
      return 1;
    }
    if( e->hash==hash ) return 0;
  }
}

ulong
fd_exec_scan_cpi_callees( fd_exec_cpi_scan_t *      scan,
                          fd_exec_par_dag_t const * dag,
                          fd_txn_p_t const *        txns,
                          fd_exec_par_dag_ro_t *    out,
                          ulong                     out_max ) {
  if( FD_UNLIKELY( ++scan->block_cnt>=CPI_SCAN_BLOCK_MAX || scan->cnt>=CPI_SCAN_FILL_MAX ) ) {
    if( FD_UNLIKELY( !++scan->gen ) ) {
      memset( scan->ele, 0, sizeof(scan->ele) );
      scan->gen = 1U;
    }
    scan->cnt       = 0UL;
    scan->block_cnt = 0UL;
  }

  for( ulong t=0UL; t<dag->txn_cnt; t++ ) {
    fd_exec_wave_txn_t const * txn = &dag->txns[ t ];
    fd_txn_t const *           d   = TXN( &txns[ t ] );
    if( FD_UNLIKELY( txn->is_barrier ) ) continue;
    for( ulong i=0UL; i<d->instr_cnt; i++ ) {
      ulong p = d->instr[ i ].program_id;
      if( FD_LIKELY( p<txn->acct_cnt ) ) cpi_scan_insert( scan, fd_siphash13_fini_x32( dag->sip, txn->keys[ p ].uc ) );
    }
  }

  ulong cnt = 0UL;
  for( ulong s=0UL; s<dag->shard_cnt; s++ ) {
    par_dag_shard_t const * sh = &dag->shard[ s ];
    for( ulong i=0UL; i<sh->ro_cnt && cnt<out_max; i++ ) {
      if( cpi_scan_insert( scan, sh->ro[ i ].hash ) ) out[ cnt++ ] = sh->ro[ i ].ref;
    }
  }
  return cnt;
}

/* End of block *******************************************************/

/* More slices than workers, so that one slow worker does not leave the
   others waiting for its share. */
#define FINALIZE_SLICE_PER_THR (4UL)

struct __attribute__((aligned(128))) finalize_thr {
  fd_lthash_value_t delta;
  ulong             leader_credits;
};
typedef struct finalize_thr finalize_thr_t;

struct finalize_job {
  fd_exec_wave_pool_t *          pool;
  fd_bank_t *                    bank;
  fd_accdb_t *                   main_accdb;
  fd_footer_cache_t *            cache;
  ushort                         shred_version;
  ulong                          cert_cnt;
  fd_block_footer_cert_t const * cert  [ FD_ALPENGLOW_FOOTER_CERT_MAX ];
  uint                           tag   [ FD_ALPENGLOW_FOOTER_CERT_MAX ];
  ulong                          quorum[ FD_ALPENGLOW_FOOTER_CERT_MAX ];
  int                            has_hm[ FD_ALPENGLOW_FOOTER_CERT_MAX ];
  fd_bls_hash_t                  hm    [ FD_ALPENGLOW_FOOTER_CERT_MAX ]; /* H(m) of each cert the cache did not have */
  fd_alpenglow_rewards_plan_t    plan;
  ulong                          slice_cnt;
  ulong                          cert_next  __attribute__((aligned(128)));
  ulong                          slice_next __attribute__((aligned(128)));
  int                            err;
  finalize_thr_t                 thr[ FD_EXEC_PAR_DAG_THR_MAX ];
};
typedef struct finalize_job finalize_job_t;

/* finalize_verify checks one certificate.  Several run at once, so the
   cache is only read here and the caller adds what it lacked. */

static int
finalize_verify( finalize_job_t * job,
                 ulong            i ) {
  fd_bls_hash_t const * hm = NULL;
  if( job->cache && job->shred_version ) {
    uchar payload[ FD_ALPENGLOW_CERT_PAYLOAD_MAX ];
    ulong payload_sz = fd_alpenglow_cert_payload( job->cert[ i ], job->tag[ i ], job->shred_version, payload );
    hm = fd_footer_cache_hash_query( job->cache, payload, payload_sz );
    job->has_hm[ i ] = !hm;
  }
  return fd_alpenglow_cert_verify( job->bank, job->cert[ i ], job->tag[ i ], job->quorum[ i ], job->shred_version, NULL, hm, &job->hm[ i ] );
}

static void
finalize_work( void * arg,
               uint   thr_idx ) {
  finalize_job_t * job   = (finalize_job_t *)arg;
  finalize_thr_t * thr   = &job->thr[ thr_idx ];
  fd_accdb_t *     accdb = thr_idx ? fd_exec_wave_pool_worker_runtime( job->pool, thr_idx )->accdb : job->main_accdb;

  for(;;) {
    ulong i = __atomic_fetch_add( &job->cert_next, 1UL, __ATOMIC_RELAXED );
    if( i>=job->cert_cnt ) break;
    if( FD_UNLIKELY( finalize_verify( job, i ) ) ) __atomic_store_n( &job->err, 1, __ATOMIC_RELAXED );
  }
  for(;;) {
    ulong i = __atomic_fetch_add( &job->slice_next, 1UL, __ATOMIC_RELAXED );
    if( i>=job->slice_cnt || FD_UNLIKELY( __atomic_load_n( &job->err, __ATOMIC_RELAXED ) ) ) break;
    if( FD_UNLIKELY( fd_alpenglow_rewards_apply_slice( job->bank, accdb, NULL, job->cache, &job->plan, i, job->slice_cnt, &thr->delta, &thr->leader_credits ) ) ) {
      __atomic_store_n( &job->err, 1, __ATOMIC_RELAXED );
    }
  }
}

int
fd_exec_finalize_telescoped( fd_exec_wave_pool_t *     pool,
                             fd_bank_t *               bank,
                             fd_accdb_t *              accdb,
                             fd_capture_ctx_t *        capture_ctx,
                             fd_block_footer_t const * footer,
                             ushort                    shred_version,
                             fd_footer_cache_t *       cache ) {
  if( FD_UNLIKELY( !footer || capture_ctx || bank->is_leader || fd_bank_report_runtime_diffs( bank ) || fd_zk_sidecar_active( bank ) ) ) {
    return fd_runtime_block_execute_finalize( bank, accdb, capture_ctx, footer, shred_version, cache );
  }

  ulong thr_cnt = fd_exec_wave_pool_worker_cnt( pool );
  FD_TEST( thr_cnt<=FD_EXEC_PAR_DAG_THR_MAX );

  static FD_TL finalize_job_t job[1];
  job->pool          = pool;
  job->bank          = bank;
  job->main_accdb    = accdb;
  job->cache         = cache;
  job->shred_version = shred_version;
  job->cert_cnt      = fd_alpenglow_footer_certs( footer, job->cert, job->tag, job->quorum );
  job->cert_next     = 0UL;
  job->slice_next    = 0UL;
  job->err           = 0;
  memset( job->has_hm, 0, sizeof(job->has_hm) );
  for( ulong i=0UL; i<thr_cnt; i++ ) {
    fd_lthash_zero( &job->thr[ i ].delta );
    job->thr[ i ].leader_credits = 0UL;
  }

  if( FD_UNLIKELY( fd_runtime_block_footer_begin( bank, accdb, footer, &job->plan ) ) ) return -1;
  int has_votes  = job->plan.has_reward || job->plan.has_final;
  job->slice_cnt = !has_votes ? 0UL : thr_cnt==1UL ? 1UL : FINALIZE_SLICE_PER_THR*thr_cnt;

  /* The sysvars are not vote accounts, so the caller can write them
     while the slices are out. */
  if( FD_LIKELY( thr_cnt>1UL ) ) fd_exec_wave_pool_wake_spec( pool, finalize_work, job );
  fd_runtime_freeze_sysvars( bank, accdb, NULL );
  finalize_work( job, 0U );
  if( FD_LIKELY( thr_cnt>1UL ) ) fd_exec_wave_pool_join_spec( pool );
  if( FD_UNLIKELY( job->err ) ) return -1;

  for( ulong i=0UL; i<job->cert_cnt; i++ ) {
    if( !job->has_hm[ i ] ) continue;
    uchar payload[ FD_ALPENGLOW_CERT_PAYLOAD_MAX ];
    ulong payload_sz = fd_alpenglow_cert_payload( job->cert[ i ], job->tag[ i ], shred_version, payload );
    fd_footer_cache_hash_insert( cache, payload, payload_sz, &job->hm[ i ] );
  }

  ulong               leader_credits = 0UL;
  fd_lthash_value_t * lthash         = fd_bank_lthash_locking_modify( bank );
  for( ulong i=0UL; i<thr_cnt; i++ ) {
    fd_lthash_add( lthash, &job->thr[ i ].delta );
    leader_credits = fd_ulong_sat_add( leader_credits, job->thr[ i ].leader_credits );
  }
  fd_bank_lthash_end_locking_modify( bank );

  fd_runtime_block_footer_end( bank, accdb, cache, &job->plan, leader_credits );
  return 0;
}
