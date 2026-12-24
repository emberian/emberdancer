#include "fd_exec_census.h"
#include "fd_executor.h"
#include "fd_system_ids.h"
#include "../vm/fd_vm.h"

#include <stdlib.h>

#define LINE_SZ (64UL)

/* What happened to one account in one transaction */
#define CHG_LAMPORTS (1U)
#define CHG_META     (2U) /* size, owner or executable flag */
#define CHG_DATA     (4U)
#define USE_NATIVE   (8U) /* a builtin program had it: reads are not recorded, assume all */

/* A token account's length without extensions, and where its amount is */
#define TOKEN_LEN (165UL)
#define TOKEN_AMT (64UL)

struct acct_rec {
  fd_pubkey_t key;
  fd_pubkey_t owner;
  uint        flags;
  int         amount_only; /* of the data, no more than the token amount changed */
  long        d_lamports;
  long        d_amount;    /* change of the word where a token account has its amount */
};

/* Lists of (account index in transaction)<<32 | line */
struct list {
  ulong * v;
  ulong   cnt;
  ulong   max;
};

struct txn_rec {
  struct acct_rec * acct;
  ulong             acct_cnt;
  struct list       rd;
  struct list       wr;
  struct list       word; /* (account index)<<32 | WORD_* | 8-byte word, if a record is written */
  int               failed;
};

/* What a transaction did to a word of account data */
#define WORD_READ    (1UL<<28) /* read it before writing all of it     */
#define WORD_WRITTEN (2UL<<28) /* wrote all of it                      */
#define WORD_PART    (4UL<<28) /* wrote a part of it                   */
#define WORD_CHANGED (8UL<<28) /* left another value than it had found */
#define WORD_MASK    ((1UL<<28)-1UL)

struct fd_exec_census {
  int              level;
  ulong            txn_cnt;
  ulong            txn_max;
  struct txn_rec * txn;

  FILE *                out;
  ulong                 worker_cnt;
  fd_exec_workload_t ** worker;       /* indexed [0,worker_cnt) */
  double                ticks_per_ms;
  fd_pubkey_t *         key;          /* table of keys written so far, open addressing */
  uint *                key_id;       /* 0 = empty, else 1+id */
  ulong                 key_cnt;
  ulong                 key_max;
};

/* The transaction running on this thread */
static FD_TL struct txn_rec *     t_rec;
static FD_TL fd_txn_out_t const * t_out;
static FD_TL ulong                t_mru;
static FD_TL int                  t_words;    /* record words too */
static FD_TL ulong *              t_seen;     /* set of rd entries, open addressing, 0 = empty */
static FD_TL ulong                t_seen_max;
static FD_TL ulong                t_seen_cnt;

static void
list_push( struct list * l,
           ulong         v ) {
  if( FD_UNLIKELY( l->cnt==l->max ) ) {
    l->max = l->max ? 2UL*l->max : 64UL;
    l->v   = realloc( l->v, l->max*sizeof(ulong) );
    if( FD_UNLIKELY( !l->v ) ) FD_LOG_ERR(( "out of memory" ));
  }
  l->v[ l->cnt++ ] = v;
}

static int
seen_test( ulong v ) {
  v++;
  if( FD_UNLIKELY( !t_seen_max ) ) return 0;
  ulong h = fd_ulong_hash( v ) & ( t_seen_max-1UL );
  while( t_seen[ h ] ) {
    if( t_seen[ h ]==v ) return 1;
    h = ( h+1UL ) & ( t_seen_max-1UL );
  }
  return 0;
}

static int
seen_insert( ulong v ) {
  v++; /* never 0 */
  if( FD_UNLIKELY( 2UL*( t_seen_cnt+1UL )>t_seen_max ) ) {
    ulong   nmax = t_seen_max ? 2UL*t_seen_max : 4096UL;
    ulong * n    = calloc( nmax, sizeof(ulong) );
    if( FD_UNLIKELY( !n ) ) FD_LOG_ERR(( "out of memory" ));
    for( ulong i=0UL; i<t_seen_max; i++ ) if( t_seen[ i ] ) {
      ulong h = fd_ulong_hash( t_seen[ i ] ) & ( nmax-1UL );
      while( n[ h ] ) h = ( h+1UL ) & ( nmax-1UL );
      n[ h ] = t_seen[ i ];
    }
    free( t_seen );
    t_seen     = n;
    t_seen_max = nmax;
  }
  ulong h = fd_ulong_hash( v ) & ( t_seen_max-1UL );
  while( t_seen[ h ] ) {
    if( t_seen[ h ]==v ) return 0;
    h = ( h+1UL ) & ( t_seen_max-1UL );
  }
  t_seen[ h ] = v;
  t_seen_cnt++;
  return 1;
}

/* Called for every access of a program to its input region */
static void
access_hook( ulong haddr,
             ulong sz,
             uchar is_write ) {
  if( !sz || ( is_write && !t_words ) ) return;
  fd_txn_out_t const * out = t_out;
  ulong                cnt = out->accounts.cnt;
  for( ulong k=0UL; k<cnt; k++ ) {
    ulong            i = ( t_mru+k )%cnt;
    fd_acc_t const * a = out->accounts.account[ i ];
    if( !a || !a->data ) continue;
    ulong off = haddr-(ulong)a->data;
    if( off>=a->data_len+MAX_PERMITTED_DATA_INCREASE ) continue;
    t_mru = i;
    if( t_words ) {
      for( ulong w=off/8UL; w<=( off+sz-1UL )/8UL; w++ ) {
        ulong all = ( i<<32 ) | WORD_WRITTEN | w;
        ulong v   = !is_write                          ? ( ( i<<32 ) | WORD_READ | w ) :
                    ( off<=8UL*w && off+sz>=8UL*w+8UL ) ? all : ( ( i<<32 ) | WORD_PART | w );
        if( !is_write && seen_test( all ) ) continue;
        if( seen_insert( v ) ) list_push( &t_rec->word, v );
      }
    }
    if( is_write ) return;
    for( ulong l=off/LINE_SZ; l<=( off+sz-1UL )/LINE_SZ; l++ ) {
      ulong v = ( i<<32 ) | l;
      if( seen_insert( v ) ) list_push( &t_rec->rd, v );
    }
    return;
  }
  /* else the serialized account metadata, not account data */
}

fd_exec_census_t *
fd_exec_census_new( int          level,
                    char const * path,
                    ulong        worker_cnt ) {
  fd_exec_census_t * c = calloc( 1UL, sizeof(fd_exec_census_t) );
  if( FD_UNLIKELY( !c ) ) FD_LOG_ERR(( "out of memory" ));
  c->level = level;
  if( path ) {
    c->out        = fopen( path, "wb" );
    c->worker_cnt = worker_cnt;
    c->worker     = calloc( worker_cnt, sizeof(fd_exec_workload_t *) );
    if( FD_UNLIKELY( !c->out || !c->worker ) ) FD_LOG_ERR(( "unable to write to %s", path ));
    for( ulong i=0UL; i<worker_cnt; i++ ) c->worker[ i ] = fd_exec_workload_new();
  }
  return c;
}

void
fd_exec_census_delete( fd_exec_census_t * c ) {
  if( c->out ) {
    char * text    = NULL;
    size_t text_sz = 0UL;
    FILE * mem     = open_memstream( &text, &text_sz );
    if( FD_UNLIKELY( !mem ) ) FD_LOG_ERR(( "out of memory" ));
    fd_exec_workload_write( c->worker, c->worker_cnt, fd_double_if( c->ticks_per_ms>0., c->ticks_per_ms, 1000. )/1000., mem );
    fclose( mem );
    uint hdr[ 2 ] = { 4U, (uint)text_sz };
    if( FD_UNLIKELY( 1UL!=fwrite( hdr, sizeof(hdr), 1UL, c->out ) || text_sz!=fwrite( text, 1UL, text_sz, c->out ) || fclose( c->out ) ) ) FD_LOG_WARNING(( "writing the workload census failed" ));
    free( text );
    for( ulong i=0UL; i<c->worker_cnt; i++ ) fd_exec_workload_delete( c->worker[ i ] );
    free( c->worker );
    free( c->key );
    free( c->key_id );
  }
  for( ulong i=0UL; i<c->txn_max; i++ ) {
    free( c->txn[ i ].acct );
    free( c->txn[ i ].rd.v );
    free( c->txn[ i ].wr.v );
    free( c->txn[ i ].word.v );
  }
  free( c->txn );
  free( c );
}

void
fd_exec_census_begin_block( fd_exec_census_t * c,
                            ulong              txn_cnt ) {
  if( txn_cnt>c->txn_max ) {
    c->txn = realloc( c->txn, txn_cnt*sizeof(struct txn_rec) );
    if( FD_UNLIKELY( !c->txn ) ) FD_LOG_ERR(( "out of memory" ));
    memset( c->txn+c->txn_max, 0, ( txn_cnt-c->txn_max )*sizeof(struct txn_rec) );
    c->txn_max = txn_cnt;
  }
  c->txn_cnt = txn_cnt;
}

void
fd_exec_census_txn_begin( fd_exec_census_t *   c,
                          ulong                worker_idx,
                          ulong                idx,
                          fd_txn_out_t const * out ) {
  struct txn_rec * r = &c->txn[ idx ];
  r->rd.cnt = 0UL;
  r->wr.cnt = 0UL;
  r->word.cnt = 0UL;
  if( c->out ) fd_exec_workload_tls = c->worker[ worker_idx ];
  if( c->level<2 ) return;
  t_words = !!c->out;
  t_rec = r;
  t_out = out;
  t_mru = 0UL;
  if( t_seen_cnt ) memset( t_seen, 0, t_seen_max*sizeof(ulong) );
  t_seen_cnt = 0UL;
  fd_vm_mvcc_tls_access_hook = access_hook;
}

void
fd_exec_census_txn_end( fd_exec_census_t *   c,
                        ulong                idx,
                        fd_runtime_t const * runtime,
                        fd_txn_out_t const * out ) {
  if( c->level>=2 ) fd_vm_mvcc_tls_access_hook = NULL;
  fd_exec_workload_tls = NULL;

  struct txn_rec * r = &c->txn[ idx ];
  ulong cnt = out->accounts.cnt;
  if( cnt>r->acct_cnt || !r->acct ) {
    free( r->acct );
    r->acct = malloc( fd_ulong_max( cnt, 1UL )*sizeof(struct acct_rec) );
    if( FD_UNLIKELY( !r->acct ) ) FD_LOG_ERR(( "out of memory" ));
  }
  r->acct_cnt = cnt;
  r->failed   = !!out->err.txn_err;
  for( ulong i=0UL; i<cnt; i++ ) {
    struct acct_rec * ar = &r->acct[ i ];
    ar->key   = out->accounts.keys[ i ];
    ar->flags = 0U;
    ar->amount_only = 0;
    ar->d_lamports  = 0L;
    ar->d_amount    = 0L;
    fd_acc_t const * a = out->accounts.account[ i ];
    if( FD_LIKELY( a ) ) memcpy( ar->owner.uc, a->owner, 32UL );
    else                 memset( ar->owner.uc, 0,        32UL );
    /* A failed transaction leaves only its fee and nonce behind */
    int committed = !r->failed ? ( out->accounts.is_writable[ i ] && out->accounts.touched[ i ] )
                               : ( i==FD_FEE_PAYER_TXN_IDX || i==out->accounts.nonce_idx_in_txn );
    if( out->err.is_noop ) committed = 0;
    if( !committed || !out->accounts.account_acquired[ i ] || !a ) continue;
    if( r->failed ) {
      ar->flags |= CHG_LAMPORTS;
      if( i==out->accounts.nonce_idx_in_txn ) { ar->flags |= CHG_META; }
      continue;
    }
    ulong prior_len = a->prior_data ? a->prior_data_len : 0UL;
    ulong prior_lam = a->prior_data ? a->prior_lamports : 0UL;
    if( a->lamports!=prior_lam ) ar->flags |= CHG_LAMPORTS;
    ar->d_lamports = (long)( a->lamports-prior_lam );
    if( a->data_len!=prior_len || !a->prior_data || memcmp( a->owner, a->prior_owner, 32UL ) || !!a->executable!=!!a->prior_executable ) {
      if( a->lamports || prior_lam ) ar->flags |= CHG_META;
      continue; /* everyone who names the account depends on it: no need for lines */
    }
    if( prior_len>=TOKEN_LEN ) {
      ar->d_amount    = (long)( FD_LOAD( ulong, a->data+TOKEN_AMT )-FD_LOAD( ulong, a->prior_data+TOKEN_AMT ) );
      ar->amount_only = !memcmp( a->data, a->prior_data, TOKEN_AMT ) &&
                        !memcmp( a->data+TOKEN_AMT+8UL, a->prior_data+TOKEN_AMT+8UL, prior_len-TOKEN_AMT-8UL );
    }
    for( ulong off=0UL; off<prior_len; off+=LINE_SZ ) {
      if( memcmp( a->data+off, a->prior_data+off, fd_ulong_min( LINE_SZ, prior_len-off ) ) ) {
        ar->flags |= CHG_DATA;
        if( c->level<2 ) break;
        list_push( &r->wr, ( i<<32 ) | ( off/LINE_SZ ) );
        if( c->out ) for( ulong w=off; w+8UL<=fd_ulong_min( off+LINE_SZ, prior_len ); w+=8UL ) {
          if( FD_LOAD( ulong, a->data+w )!=FD_LOAD( ulong, a->prior_data+w ) ) list_push( &r->word, ( i<<32 ) | WORD_CHANGED | ( w/8UL ) );
        }
      }
    }
  }

  /* Accounts a builtin program was given */
  ulong trace_len = fd_ulong_min( runtime->instr.trace_length, FD_MAX_INSTRUCTION_TRACE_LENGTH );
  for( ulong t=0UL; t<trace_len; t++ ) {
    fd_instr_info_t const * ins = &runtime->instr.trace[ t ];
    if( ins->program_id>=cnt ) continue;
    fd_acc_t const * prog = out->accounts.account[ ins->program_id ];
    if( !prog || memcmp( prog->owner, fd_solana_native_loader_id.uc, 32UL ) ) continue;
    for( ushort k=0; k<ins->acct_cnt; k++ ) {
      ushort i = ins->accounts[ k ].index_in_transaction;
      if( i<cnt ) r->acct[ i ].flags |= USE_NATIVE;
    }
  }
}

/* Evaluation *********************************************************/

/* Maps an account, or a line of one, to the time the last change to it
   was committed, for each of the variants. */
#define V_ACCT (0)
#define V_LINE (1)
#define V_DATA (2)

struct fin_ele {
  ulong key;   /* 0 = empty */
  ulong fin[ 3 ];
};

struct fin_map {
  struct fin_ele * ele;
  ulong            cnt;
  ulong            max;
};

static struct fin_ele *
fin_query( struct fin_map * m,
           ulong            key,
           int              insert ) {
  if( insert && FD_UNLIKELY( 2UL*( m->cnt+1UL )>m->max ) ) {
    struct fin_map n = { .max = m->max ? 2UL*m->max : 65536UL };
    n.ele = calloc( n.max, sizeof(struct fin_ele) );
    if( FD_UNLIKELY( !n.ele ) ) FD_LOG_ERR(( "out of memory" ));
    for( ulong i=0UL; i<m->max; i++ ) if( m->ele[ i ].key ) *fin_query( &n, m->ele[ i ].key, 1 ) = m->ele[ i ];
    free( m->ele );
    *m = n;
  }
  if( FD_UNLIKELY( !m->max ) ) return NULL;
  ulong h = key & ( m->max-1UL );
  while( m->ele[ h ].key ) {
    if( m->ele[ h ].key==key ) return &m->ele[ h ];
    h = ( h+1UL ) & ( m->max-1UL );
  }
  if( !insert ) return NULL;
  m->ele[ h ].key = key;
  m->cnt++;
  return &m->ele[ h ];
}

/* Parts of an account besides its data lines */
#define PART_ANY      (~0UL)    /* anything at all   */
#define PART_LAMPORTS (~0UL-1UL)
#define PART_META     (~0UL-2UL)

static inline ulong
part_key( fd_pubkey_t const * key,
          ulong               part ) {
  return fd_ulong_hash( fd_ulong_hash( FD_LOAD( ulong, key->uc )^FD_LOAD( ulong, key->uc+8 ) )+FD_LOAD( ulong, key->uc+16 )+part*0x9e3779b97f4a7c15UL ) | 1UL;
}

static inline void
raise_to( struct fin_map * m, fd_pubkey_t const * key, ulong part, int v, ulong * start ) {
  struct fin_ele const * e = fin_query( m, part_key( key, part ), 0 );
  if( e ) *start = fd_ulong_max( *start, e->fin[ v ] );
}

static inline void
set_fin( struct fin_map * m, fd_pubkey_t const * key, ulong part, ulong const * fin ) {
  struct fin_ele * e = fin_query( m, part_key( key, part ), 1 );
  for( int v=0; v<3; v++ ) e->fin[ v ] = fd_ulong_max( e->fin[ v ], fin[ v ] );
}

static int
cmp_ulong( void const * a, void const * b ) {
  ulong x = *(ulong const *)a, y = *(ulong const *)b;
  return ( x>y )-( x<y );
}

/* Classifies the critical edge p -> s */
static void
classify( struct txn_rec const *    p,
          struct txn_rec const *    s,
          fd_exec_census_result_t * out ) {
  int any = 0, lam = 0, real = 0;
  for( ulong i=0UL; i<p->acct_cnt; i++ ) {
    uint chg = p->acct[ i ].flags & ( CHG_LAMPORTS|CHG_META|CHG_DATA );
    if( !chg ) continue;
    for( ulong j=0UL; j<s->acct_cnt; j++ ) {
      if( !fd_pubkey_eq( &p->acct[ i ].key, &s->acct[ j ].key ) ) continue;
      any = 1;
      if( chg & CHG_LAMPORTS ) lam = 1;
      if( chg & CHG_META     ) real = 1;
      if( chg & CHG_DATA     ) {
        if( s->acct[ j ].flags & USE_NATIVE ) real = 1;
        for( ulong w=0UL; w<p->wr.cnt && !real; w++ ) {
          if( ( p->wr.v[ w ]>>32 )!=i ) continue;
          ulong want = ( j<<32 ) | ( p->wr.v[ w ] & 0xffffffffUL );
          if( bsearch( &want, s->rd.v, s->rd.cnt, sizeof(ulong), cmp_ulong ) ) real = 1;
        }
      }
      break;
    }
  }
  out->edge_cnt++;
  if(      !any  ) { out->edge_none++; out->edge_none_failed += (ulong)p->failed; }
  else if( real  ) out->edge_real++;
  else if( lam   ) out->edge_lamports++;
  else             out->edge_disjoint++;
}

void
fd_exec_census_end_block( fd_exec_census_t *        c,
                          ulong const *             ticks,
                          uint const *              succ_head,
                          uint const *              edge_next,
                          uint const *              edge_to,
                          fd_exec_census_result_t * out ) {
  memset( out, 0, sizeof(fd_exec_census_result_t) );
  ulong   n     = c->txn_cnt;
  ulong * start = calloc( n+1UL, sizeof(ulong) );
  uint  * pred  = malloc( ( n+1UL )*sizeof(uint) );
  if( FD_UNLIKELY( !start || !pred ) ) FD_LOG_ERR(( "out of memory" ));

  /* As scheduled */
  ulong last = 0UL;
  for( ulong i=0UL; i<n; i++ ) pred[ i ] = UINT_MAX;
  for( ulong i=0UL; i<n; i++ ) {
    ulong fin = start[ i ]+ticks[ i ];
    out->serial += ticks[ i ];
    if( fin>out->crit ) { out->crit = fin; last = i; }
    for( uint e=succ_head[ i ]; e!=UINT_MAX; e=edge_next[ e ] ) {
      uint s = edge_to[ e ];
      if( fin>start[ s ] ) { start[ s ] = fin; pred[ s ] = (uint)i; }
    }
  }
  for( ulong i=0UL; i<n; i++ ) if( c->txn[ i ].rd.cnt ) qsort( c->txn[ i ].rd.v, c->txn[ i ].rd.cnt, sizeof(ulong), cmp_ulong );
  if( n ) for( ulong s=last; pred[ s ]!=UINT_MAX; s=pred[ s ] ) classify( &c->txn[ pred[ s ] ], &c->txn[ s ], out );

  /* With true dependences only, in block order */
  struct fin_map m[1] = {{0}};
  ulong crit[ 3 ] = {0};
  for( ulong i=0UL; i<n; i++ ) {
    struct txn_rec const * r = &c->txn[ i ];
    ulong st[ 3 ] = {0};
    for( ulong a=0UL; a<r->acct_cnt; a++ ) {
      fd_pubkey_t const * k = &r->acct[ a ].key;
      raise_to( m, k, PART_ANY,      V_ACCT, &st[ V_ACCT ] );
      raise_to( m, k, PART_META,     V_LINE, &st[ V_LINE ] );
      raise_to( m, k, PART_META,     V_DATA, &st[ V_DATA ] );
      raise_to( m, k, PART_LAMPORTS, V_LINE, &st[ V_LINE ] );
      if( r->acct[ a ].flags & USE_NATIVE ) {
        raise_to( m, k, PART_ANY-3UL, V_LINE, &st[ V_LINE ] ); /* any data line */
        raise_to( m, k, PART_ANY-3UL, V_DATA, &st[ V_DATA ] );
      }
    }
    for( ulong w=0UL; w<r->rd.cnt; w++ ) {
      fd_pubkey_t const * k = &r->acct[ r->rd.v[ w ]>>32 ].key;
      raise_to( m, k, r->rd.v[ w ] & 0xffffffffUL, V_LINE, &st[ V_LINE ] );
      raise_to( m, k, r->rd.v[ w ] & 0xffffffffUL, V_DATA, &st[ V_DATA ] );
    }
    ulong fin[ 3 ];
    for( int v=0; v<3; v++ ) { fin[ v ] = st[ v ]+ticks[ i ]; crit[ v ] = fd_ulong_max( crit[ v ], fin[ v ] ); }
    for( ulong a=0UL; a<r->acct_cnt; a++ ) {
      fd_pubkey_t const * k = &r->acct[ a ].key;
      uint f = r->acct[ a ].flags;
      if( f & ( CHG_LAMPORTS|CHG_META|CHG_DATA ) ) set_fin( m, k, PART_ANY, fin );
      if( f & CHG_LAMPORTS ) set_fin( m, k, PART_LAMPORTS, fin );
      if( f & CHG_META     ) set_fin( m, k, PART_META, fin );
      if( f & CHG_DATA     ) set_fin( m, k, PART_ANY-3UL, fin );
    }
    for( ulong w=0UL; w<r->wr.cnt; w++ ) set_fin( m, &r->acct[ r->wr.v[ w ]>>32 ].key, r->wr.v[ w ] & 0xffffffffUL, fin );
  }
  out->crit_acct = crit[ V_ACCT ];
  if( c->level>=2 ) {
    out->crit_line = crit[ V_LINE ];
    out->crit_data = crit[ V_DATA ];
  }
  free( m->ele );
  free( pred );
  free( start );
}

/* Record *************************************************************/

static void
put( fd_exec_census_t * c, uint type, void const * p, ulong sz ) {
  uint hdr[ 2 ] = { type, (uint)sz };
  if( FD_UNLIKELY( 1UL!=fwrite( hdr, sizeof(hdr), 1UL, c->out ) || ( sz && 1UL!=fwrite( p, sz, 1UL, c->out ) ) ) ) FD_LOG_ERR(( "writing the workload census failed" ));
}

/* Number of a key, which is written out the first time */
static uint
key_id( fd_exec_census_t * c, fd_pubkey_t const * key ) {
  if( FD_UNLIKELY( 2UL*( c->key_cnt+1UL )>c->key_max ) ) {
    ulong         max = c->key_max ? 2UL*c->key_max : 65536UL;
    fd_pubkey_t * k   = malloc( max*sizeof(fd_pubkey_t) );
    uint *        id  = calloc( max, sizeof(uint) );
    if( FD_UNLIKELY( !k || !id ) ) FD_LOG_ERR(( "out of memory" ));
    for( ulong i=0UL; i<c->key_max; i++ ) if( c->key_id[ i ] ) {
      ulong h = part_key( &c->key[ i ], 0UL )>>1 & ( max-1UL );
      while( id[ h ] ) h = ( h+1UL ) & ( max-1UL );
      k [ h ] = c->key   [ i ];
      id[ h ] = c->key_id[ i ];
    }
    free( c->key ); free( c->key_id );
    c->key = k; c->key_id = id; c->key_max = max;
  }
  ulong h = part_key( key, 0UL )>>1 & ( c->key_max-1UL );
  while( c->key_id[ h ] ) {
    if( fd_pubkey_eq( &c->key[ h ], key ) ) return c->key_id[ h ]-1U;
    h = ( h+1UL ) & ( c->key_max-1UL );
  }
  c->key   [ h ] = *key;
  c->key_id[ h ] = (uint)++c->key_cnt;
  put( c, 1U, key, 32UL );
  return (uint)c->key_cnt-1U;
}

void
fd_exec_census_write_block( fd_exec_census_t *                c,
                            ulong                             slot,
                            double                            ticks_per_ms,
                            fd_txn_p_t const *                txn_ptrs,
                            fd_exec_wave_txn_t const *        txns,
                            fd_exec_wave_tx_summary_t const * sums,
                            ulong const *                     ticks,
                            uint const *                      succ_head,
                            uint const *                      edge_next,
                            uint const *                      edge_to ) {
  if( !c->out ) return;
  c->ticks_per_ms = ticks_per_ms;
  ulong n = c->txn_cnt;

  ulong block[ 3 ] = { slot, n, (ulong)( ticks_per_ms*1000. ) };
  put( c, 2U, block, sizeof(block) );

  struct list buf[1] = {{0}};
# define PUSH( hi, lo ) list_push( buf, ( (ulong)(hi)<<32 ) | (ulong)(uint)(lo) )
  for( ulong i=0UL; i<n; i++ ) {
    fd_exec_wave_txn_t const * m = &txns[ i ];
    struct txn_rec const *     r = &c->txn[ i ];
    fd_txn_t const *           t = TXN( &txn_ptrs[ i ] );
    buf->cnt = 0UL;
    ulong words = 0UL;
    for( ulong w=0UL; w<r->word.cnt; w++ ) words += ( r->word.v[ w ]>>32 )<m->acct_cnt;
    PUSH( m->acct_cnt, t->instr_cnt );
    PUSH( ( sums[ i ].res ? 1U : 0U ) | ( m->is_barrier ? 2U : 0U ), words );
    list_push( buf, sums[ i ].cu_used );
    list_push( buf, ticks[ i ] );
    for( ulong a=0UL; a<m->acct_cnt; a++ ) {
      /* the executor stops short of the accounts of a transaction that does not load */
      struct acct_rec const * ar = a<r->acct_cnt && fd_pubkey_eq( &r->acct[ a ].key, &m->keys[ a ] ) ? &r->acct[ a ] : NULL;
      uint key   = key_id( c, &m->keys[ a ] );
      uint owner = ar ? key_id( c, &ar->owner ) : UINT_MAX;
      PUSH( key,   owner );
      PUSH( ( ar ? ar->flags : 0U ) | ( m->is_writable[ a ] ? 16U : 0U ), 0U );
    }
    for( ulong k=0UL; k<t->instr_cnt; k++ ) list_push( buf, t->instr[ k ].program_id );
    for( ulong w=0UL; w<r->word.cnt; w++ ) if( ( r->word.v[ w ]>>32 )<m->acct_cnt ) list_push( buf, r->word.v[ w ] );
    put( c, 3U, buf->v, buf->cnt*sizeof(ulong) );

    /* How the balances moved, and which accounts each instruction names */
    buf->cnt = 0UL;
    for( ulong a=0UL; a<m->acct_cnt; a++ ) {
      struct acct_rec const * ar = a<r->acct_cnt && fd_pubkey_eq( &r->acct[ a ].key, &m->keys[ a ] ) ? &r->acct[ a ] : NULL;
      list_push( buf, ar ? (ulong)ar->d_lamports : 0UL );
      list_push( buf, ar ? (ulong)ar->d_amount   : 0UL );
      list_push( buf, ar ? (ulong)ar->amount_only : 0UL );
    }
    for( ulong k=0UL; k<t->instr_cnt; k++ ) {
      fd_txn_instr_t const * ix   = &t->instr[ k ];
      uchar const *          data = txn_ptrs[ i ].payload+ix->data_off;
      uchar const *          acct = txn_ptrs[ i ].payload+ix->acct_off;
      ulong disc = 0UL;
      memcpy( &disc, data, fd_ulong_min( ix->data_sz, 8UL ) );
      PUSH( ix->acct_cnt, ix->data_sz );
      list_push( buf, disc );
      for( ulong j=0UL; j<ix->acct_cnt; j+=8UL ) {
        ulong eight = 0UL;
        memcpy( &eight, acct+j, fd_ulong_min( ix->acct_cnt-j, 8UL ) );
        list_push( buf, eight );
      }
    }
    put( c, 6U, buf->v, buf->cnt*sizeof(ulong) );
  }
# undef PUSH

  /* The longest chains, by time and by number of transactions */
  ulong * start = malloc( ( n+1UL )*sizeof(ulong) );
  uint  * pred  = malloc( ( n+1UL )*sizeof(uint)  );
  if( FD_UNLIKELY( !start || !pred ) ) FD_LOG_ERR(( "out of memory" ));
  for( ulong kind=0UL; kind<2UL; kind++ ) {
    ulong best = 0UL, last = 0UL;
    for( ulong i=0UL; i<n; i++ ) { start[ i ] = 0UL; pred[ i ] = UINT_MAX; }
    for( ulong i=0UL; i<n; i++ ) {
      ulong fin = start[ i ]+( kind ? 1UL : ticks[ i ] );
      if( fin>best ) { best = fin; last = i; }
      for( uint e=succ_head[ i ]; e!=UINT_MAX; e=edge_next[ e ] ) {
        uint s = edge_to[ e ];
        if( fin>start[ s ] ) { start[ s ] = fin; pred[ s ] = (uint)i; }
      }
    }
    buf->cnt = 0UL;
    list_push( buf, kind );
    if( n ) for( ulong s=last; s!=UINT_MAX; s=pred[ s ] ) list_push( buf, s ); /* last one first */
    put( c, 5U, buf->v, buf->cnt*sizeof(ulong) );
  }
  free( pred );
  free( start );
  free( buf->v );
}
