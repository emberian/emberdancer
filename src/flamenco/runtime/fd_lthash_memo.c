#include "fd_lthash_memo.h"

#define FD_LTHASH_MEMO_MAGIC (0xfd17a5e3e3000000UL) /* fd lthash memo ver 0 */

#define WAY_CNT (4UL)

struct __attribute__((aligned(64))) ent {
  ulong             lock;       /* odd while the entry is written */
  ulong             stamp;      /* order of insertion */
  ulong             line_seq;
  uint              line;       /* FD_ACCDB_ACC_VERSION_LINE_NULL if empty */
  int               executable;
  ulong             lamports;
  ulong             data_len;
  uchar             pubkey[ 32 ];
  uchar             owner [ 32 ];
  fd_lthash_value_t hash;
};
typedef struct ent ent_t;

struct __attribute__((aligned(FD_LTHASH_MEMO_ALIGN))) fd_lthash_memo {
  ulong magic;
  ulong ent_cnt;
  ulong stamp __attribute__((aligned(64)));
  ent_t ent[] __attribute__((aligned(64)));
};

ulong
fd_lthash_memo_align( void ) {
  return FD_LTHASH_MEMO_ALIGN;
}

ulong
fd_lthash_memo_footprint( ulong ent_cnt ) {
  if( FD_UNLIKELY( ent_cnt<WAY_CNT || !fd_ulong_is_pow2( ent_cnt ) || ent_cnt>(1UL<<32) ) ) return 0UL;
  return fd_ulong_align_up( sizeof(fd_lthash_memo_t)+ent_cnt*sizeof(ent_t), FD_LTHASH_MEMO_ALIGN );
}

void *
fd_lthash_memo_new( void * shmem,
                    ulong  ent_cnt ) {
  if( FD_UNLIKELY( !shmem ) ) { FD_LOG_WARNING(( "NULL shmem" )); return NULL; }
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, FD_LTHASH_MEMO_ALIGN ) ) ) { FD_LOG_WARNING(( "misaligned shmem" )); return NULL; }
  if( FD_UNLIKELY( !fd_lthash_memo_footprint( ent_cnt ) ) ) { FD_LOG_WARNING(( "bad ent_cnt" )); return NULL; }

  fd_lthash_memo_t * memo = shmem;
  memo->ent_cnt = ent_cnt;
  memo->stamp   = 0UL;
  for( ulong i=0UL; i<ent_cnt; i++ ) {
    memo->ent[ i ].lock  = 0UL;
    memo->ent[ i ].stamp = 0UL;
    memo->ent[ i ].line  = FD_ACCDB_ACC_VERSION_LINE_NULL;
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( memo->magic ) = FD_LTHASH_MEMO_MAGIC;
  FD_COMPILER_MFENCE();
  return shmem;
}

fd_lthash_memo_t *
fd_lthash_memo_join( void * shmemo ) {
  if( FD_UNLIKELY( !shmemo ) ) { FD_LOG_WARNING(( "NULL shmemo" )); return NULL; }
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmemo, FD_LTHASH_MEMO_ALIGN ) ) ) { FD_LOG_WARNING(( "misaligned shmemo" )); return NULL; }
  fd_lthash_memo_t * memo = shmemo;
  if( FD_UNLIKELY( memo->magic!=FD_LTHASH_MEMO_MAGIC ) ) { FD_LOG_WARNING(( "bad magic" )); return NULL; }
  return memo;
}

static inline ulong
set_off( fd_lthash_memo_t const * memo,
         uchar const              pubkey[ static 32 ] ) {
  return ( fd_ulong_hash( FD_LOAD( ulong, pubkey )^FD_LOAD( ulong, pubkey+8UL ) ) & ( memo->ent_cnt/WAY_CNT-1UL ) )*WAY_CNT;
}

int
fd_lthash_memo_query( fd_lthash_memo_t const * memo,
                      fd_accdb_t *             accdb,
                      fd_acc_t const *         acc,
                      fd_lthash_value_t *      out ) {
  uint  line;
  ulong line_seq;
  if( FD_UNLIKELY( !fd_accdb_acc_version( accdb, acc, &line, &line_seq ) ) ) return 0;

  ent_t const * set = memo->ent+set_off( memo, acc->pubkey );
  for( ulong i=0UL; i<WAY_CNT; i++ ) {
    ent_t const * e    = set+i;
    ulong         lock = FD_VOLATILE_CONST( e->lock );
    FD_COMPILER_MFENCE(); /* the lock before the entry */
    if( FD_LIKELY( ( lock&1UL )                    ||
                   e->line      !=line             ||
                   e->line_seq  !=line_seq         ||
                   e->lamports  !=acc->lamports    ||
                   e->data_len  !=acc->data_len    ||
                   e->executable!=!!acc->executable||
                   memcmp( e->pubkey, acc->pubkey, 32UL ) ||
                   memcmp( e->owner,  acc->owner,  32UL ) ) ) continue;
    fd_memcpy( out, &e->hash, sizeof(fd_lthash_value_t) );
    FD_COMPILER_MFENCE(); /* the entry before the lock again */
    return FD_VOLATILE_CONST( e->lock )==lock;
  }
  return 0;
}

void
fd_lthash_memo_insert( fd_lthash_memo_t *        memo,
                       fd_accdb_t *              accdb,
                       fd_acc_t const *          acc,
                       fd_lthash_value_t const * hash ) {
  uint  line;
  ulong line_seq;
  if( FD_UNLIKELY( !fd_accdb_acc_version( accdb, acc, &line, &line_seq ) ) ) return;

  /* Racy reads: they only decide which entry is lost.  The oldest one,
     but of the account itself if two versions of it are there. */
  ent_t * set     = memo->ent+set_off( memo, acc->pubkey );
  ent_t * oldest  = set;
  ent_t * own     = NULL;
  ulong   own_cnt = 0UL;
  for( ulong i=0UL; i<WAY_CNT; i++ ) {
    ulong stamp = FD_VOLATILE_CONST( set[ i ].stamp );
    if( stamp<FD_VOLATILE_CONST( oldest->stamp ) ) oldest = set+i;
    if( !stamp || memcmp( set[ i ].pubkey, acc->pubkey, 32UL ) ) continue;
    if( !own || stamp<FD_VOLATILE_CONST( own->stamp ) ) own = set+i;
    own_cnt++;
  }
  ent_t * e = own_cnt>=2UL ? own : oldest;

  ulong lock = FD_VOLATILE_CONST( e->lock );
  if( FD_UNLIKELY( ( lock&1UL ) || FD_ATOMIC_CAS( &e->lock, lock, lock+1UL )!=lock ) ) return; /* another join is writing it */
  FD_COMPILER_MFENCE(); /* odd before the entry */
  e->stamp      = 1UL+FD_ATOMIC_FETCH_AND_ADD( &memo->stamp, 1UL );
  e->line       = line;
  e->line_seq   = line_seq;
  e->lamports   = acc->lamports;
  e->data_len   = acc->data_len;
  e->executable = !!acc->executable;
  fd_memcpy( e->pubkey, acc->pubkey, 32UL );
  fd_memcpy( e->owner,  acc->owner,  32UL );
  fd_memcpy( &e->hash, hash, sizeof(fd_lthash_value_t) );
  FD_COMPILER_MFENCE(); /* the entry before even */
  FD_VOLATILE( e->lock ) = lock+2UL;
}
