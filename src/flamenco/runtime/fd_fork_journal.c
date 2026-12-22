#define _GNU_SOURCE
#include "fd_fork_journal.h"

#include <errno.h>
#include <sys/mman.h>

#define FORK_JOURNAL_MAGIC (0xf17eda2ce70f0a11UL)

#define STATE_FREE    (0U)
#define STATE_OPENING (1U)
#define STATE_ACTIVE  (2U)
#define STATE_CLAIMED (3U)

/* Memory use a released journal in anonymous memory may keep */
#define KEEP_ARENA_SZ (64UL<<20)

/* An index slot is gen<<32 | entry index.  It is empty if gen is not the
   journal's. */

static inline ulong *
journal_idx( fd_fork_journal_region_t * region,
             fd_fork_journal_t const *  j ) {
  return (ulong *)( (ulong)region + j->idx_off );
}

static ulong
journal_layout( ulong   entry_max,
                ulong   arena_sz,
                ulong * out_idx_cnt,
                ulong * out_entry_rel,
                ulong * out_arena_rel ) {
  *out_idx_cnt   = fd_ulong_pow2_up( 2UL*entry_max );
  *out_entry_rel = fd_ulong_align_up( *out_idx_cnt*sizeof(ulong), FD_FORK_JOURNAL_ALIGN );
  *out_arena_rel = *out_entry_rel + fd_ulong_align_up( entry_max*sizeof(fd_fork_journal_entry_t), FD_FORK_JOURNAL_ALIGN );
  return *out_arena_rel + fd_ulong_align_up( arena_sz, FD_FORK_JOURNAL_ALIGN );
}

FD_FN_CONST ulong
fd_fork_journal_footprint( ulong journal_cnt,
                           ulong entry_max,
                           ulong arena_sz ) {
  if( FD_UNLIKELY( !journal_cnt || journal_cnt>FD_FORK_JOURNAL_MAX || !entry_max || entry_max>(1UL<<30) || arena_sz>(1UL<<40) ) ) return 0UL;
  ulong a, b, c;
  return fd_ulong_align_up( sizeof(fd_fork_journal_region_t), FD_FORK_JOURNAL_ALIGN ) +
         journal_cnt*journal_layout( entry_max, arena_sz, &a, &b, &c );
}

void *
fd_fork_journal_new( void * mem,
                     ulong  journal_cnt,
                     ulong  entry_max,
                     ulong  arena_sz ) {
  ulong footprint = fd_fork_journal_footprint( journal_cnt, entry_max, arena_sz );
  if( FD_UNLIKELY( !mem || !fd_ulong_is_aligned( (ulong)mem, FD_FORK_JOURNAL_ALIGN ) || !footprint ) ) {
    FD_LOG_WARNING(( "invalid memory or parameters" ));
    return NULL;
  }

  fd_fork_journal_region_t * region = mem;
  int reused = region->magic==FORK_JOURNAL_MAGIC;
  fd_memset( region, 0, sizeof(*region) );
  ulong idx_cnt, entry_rel, arena_rel;
  ulong journal_sz = journal_layout( entry_max, arena_sz, &idx_cnt, &entry_rel, &arena_rel );
  region->footprint   = footprint;
  region->journal_cnt = journal_cnt;
  region->entry_max   = entry_max;
  region->arena_sz    = arena_sz;
  region->idx_cnt     = idx_cnt;
  for( ulong i=0UL; i<journal_cnt; i++ ) {
    fd_fork_journal_t * j = region->journal+i;
    j->idx_off   = fd_ulong_align_up( sizeof(fd_fork_journal_region_t), FD_FORK_JOURNAL_ALIGN ) + i*journal_sz;
    j->entry_off = j->idx_off+entry_rel;
    j->arena_off = j->idx_off+arena_rel;
    if( reused ) {
      fd_memset( journal_idx( region, j ), 0, idx_cnt*sizeof(ulong) );
      fd_memset( fd_fork_journal_entries( region, j ), 0, entry_max*sizeof(fd_fork_journal_entry_t) );
    }
  }
  FD_COMPILER_MFENCE();
  region->magic = FORK_JOURNAL_MAGIC;
  FD_COMPILER_MFENCE();
  return mem;
}

fd_fork_journal_region_t *
fd_fork_journal_join( void * mem ) {
  fd_fork_journal_region_t * region = mem;
  if( FD_UNLIKELY( !region || region->magic!=FORK_JOURNAL_MAGIC ) ) {
    FD_LOG_WARNING(( "not a fork journal region" ));
    return NULL;
  }
  return region;
}

fd_fork_journal_region_t *
fd_fork_journal_new_anon( ulong journal_cnt,
                          ulong entry_max,
                          ulong arena_sz ) {
  ulong footprint = fd_fork_journal_footprint( journal_cnt, entry_max, arena_sz );
  if( FD_UNLIKELY( !footprint ) ) return NULL;
  void * mem = mmap( NULL, footprint, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
  if( FD_UNLIKELY( mem==MAP_FAILED ) ) {
    FD_LOG_WARNING(( "mmap of %lu bytes failed (%i-%s)", footprint, errno, fd_io_strerror( errno ) ));
    return NULL;
  }
  fd_fork_journal_region_t * region = fd_fork_journal_join( fd_fork_journal_new( mem, journal_cnt, entry_max, arena_sz ) );
  region->lazy = 1;
  return region;
}

void
fd_fork_journal_delete_anon( fd_fork_journal_region_t * region ) {
  if( FD_LIKELY( region ) ) munmap( region, region->footprint );
}

fd_fork_journal_t *
fd_fork_journal_open( fd_fork_journal_region_t *    region,
                      fd_fork_journal_key_t const * key ) {
  for( ulong i=0UL; i<region->journal_cnt; i++ ) {
    fd_fork_journal_t * j = region->journal+i;
    if( __atomic_load_n( &j->state, __ATOMIC_ACQUIRE )!=STATE_ACTIVE ) continue;
    if( j->key.site[0]!=key->site[0] || j->key.site[1]!=key->site[1] ) continue;
    if( FD_ATOMIC_CAS( &j->state, STATE_ACTIVE, STATE_CLAIMED )!=STATE_ACTIVE ) continue;
    __atomic_fetch_and( &region->active, ~(1U<<i), __ATOMIC_RELEASE );
    fd_fork_journal_release( region, j );
  }

  for( ulong i=0UL; i<region->journal_cnt; i++ ) {
    fd_fork_journal_t * j = region->journal+i;
    if( FD_ATOMIC_CAS( &j->state, STATE_FREE, STATE_OPENING )!=STATE_FREE ) continue;
    j->gen++;
    if( FD_UNLIKELY( !j->gen ) ) {
      /* Slots of 2^32 blocks ago would come back to life */
      fd_memset( journal_idx( region, j ), 0, region->idx_cnt*sizeof(ulong) );
      fd_memset( fd_fork_journal_entries( region, j ), 0, region->entry_max*sizeof(fd_fork_journal_entry_t) );
      j->gen = 1U;
    }
    j->key        = *key;
    j->incomplete = 0UL;
    j->entry_cnt  = 0UL;
    j->arena_used = 0UL;
    for( ulong t=0UL; t<16UL; t++ ) j->touch[ t ].cnt = 0UL;
    return j;
  }
  return NULL;
}

void
fd_fork_journal_activate( fd_fork_journal_region_t * region,
                          fd_fork_journal_t *        j ) {
  __atomic_store_n( &j->state, STATE_ACTIVE, __ATOMIC_RELEASE );
  __atomic_fetch_or( &region->active, 1U<<(j-region->journal), __ATOMIC_RELEASE );
}

int
fd_fork_journal_record( fd_fork_journal_region_t * region,
                        fd_fork_journal_t *        j,
                        uchar const                pubkey[ static 32 ],
                        uchar const                owner[ static 32 ],
                        ulong                      lamports,
                        int                        executable,
                        uchar const *              data,
                        ulong                      data_len ) {
  ulong * const                   idx   = journal_idx( region, j );
  fd_fork_journal_entry_t * const entry = fd_fork_journal_entries( region, j );
  ulong const                     mask  = region->idx_cnt-1UL;
  uint  const                     gen   = j->gen;

  ulong hash = fd_ulong_hash( FD_LOAD( ulong, pubkey    ) ^
                              fd_ulong_hash( FD_LOAD( ulong, pubkey+ 8 ) ^
                                             fd_ulong_hash( FD_LOAD( ulong, pubkey+16 ) ^ FD_LOAD( ulong, pubkey+24 ) ) ) );
  __atomic_fetch_add( &j->touch[ hash>>60 ].cnt, 1UL, __ATOMIC_RELAXED );

  fd_fork_journal_entry_t * e     = NULL; /* reserved for this call */
  ulong                     e_idx = 0UL;
  int                       rc    = FD_FORK_JOURNAL_NEW;

  /* The index has at least twice as many slots as there are entries, so
     an empty slot is always found. */
  for( ulong s=hash&mask;; s=(s+1UL)&mask ) {
    ulong slot = __atomic_load_n( idx+s, __ATOMIC_ACQUIRE );
    if( (uint)(slot>>32)!=gen ) {
      if( !e ) {
        e_idx = __atomic_fetch_add( &j->entry_cnt, 1UL, __ATOMIC_RELAXED );
        if( FD_UNLIKELY( e_idx>=region->entry_max ) ) {
          __atomic_store_n( &j->incomplete, 1UL, __ATOMIC_RELAXED );
          return FD_FORK_JOURNAL_FULL;
        }
        e = entry+e_idx;
        fd_memcpy( e->pubkey, pubkey, 32UL );
        fd_memset( e->owner,  0,      32UL );
        e->lamports   = 0UL;
        e->data_off   = 0UL;
        e->data_len   = 0UL;
        e->executable = 0;
        e->no_data    = 0;
        e->dropped    = 0;
        if( lamports ) {
          ulong off = 0UL;
          if( !data ) data_len = 0UL;
          if( data_len ) {
            ulong sz = fd_ulong_align_up( data_len, 64UL );
            off = __atomic_fetch_add( &j->arena_used, sz, __ATOMIC_RELAXED );
            if( FD_UNLIKELY( off>region->arena_sz || sz>region->arena_sz-off ) ) rc = FD_FORK_JOURNAL_NO_DATA;
          }
          if( FD_LIKELY( rc==FD_FORK_JOURNAL_NEW ) ) {
            fd_memcpy( e->owner, owner, 32UL );
            e->lamports   = lamports;
            e->data_off   = off;
            e->data_len   = data_len;
            e->executable = !!executable;
            if( data_len ) fd_memcpy( fd_fork_journal_arena( region, j )+off, data, data_len );
          } else {
            e->no_data = 1;
          }
        }
        __atomic_store_n( &e->stamp, gen, __ATOMIC_RELEASE );
      }
      ulong mine = ((ulong)gen<<32) | e_idx;
      if( FD_LIKELY( __atomic_compare_exchange_n( idx+s, &slot, mine, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ) ) ) return rc;
      /* Another recorder took the slot.  slot is its entry now. */
    }
    if( FD_LIKELY( !memcmp( entry[ (uint)slot ].pubkey, pubkey, 32UL ) ) ) {
      if( FD_UNLIKELY( e ) ) e->dropped = 1;
      return FD_FORK_JOURNAL_SEEN;
    }
  }
}

fd_fork_journal_t *
fd_fork_journal_claim( fd_fork_journal_region_t *    region,
                       fd_fork_journal_key_t const * key,
                       ulong *                       out_entry_cnt ) {
  fd_fork_journal_t * j = fd_fork_journal_query( region, key );
  if( FD_LIKELY( !j ) ) return NULL;
  if( FD_UNLIKELY( FD_ATOMIC_CAS( &j->state, STATE_ACTIVE, STATE_CLAIMED )!=STATE_ACTIVE ) ) return NULL;
  __atomic_fetch_and( &region->active, ~(1U<<(j-region->journal)), __ATOMIC_ACQ_REL );

  ulong cnt = fd_ulong_min( __atomic_load_n( &j->entry_cnt, __ATOMIC_ACQUIRE ), region->entry_max );
  fd_fork_journal_entry_t const * entry = fd_fork_journal_entries( region, j );
  for( ulong i=0UL; i<cnt; i++ ) {
    if( FD_UNLIKELY( __atomic_load_n( &entry[ i ].stamp, __ATOMIC_ACQUIRE )!=j->gen ) )
      FD_LOG_CRIT(( "slot %lu: account %lu of %lu was never recorded completely", key->slot, i, cnt ));
  }
  *out_entry_cnt = cnt;
  return j;
}

void
fd_fork_journal_release( fd_fork_journal_region_t * region,
                         fd_fork_journal_t *        j ) {
#ifdef MADV_REMOVE
  ulong used = fd_ulong_min( j->arena_used, region->arena_sz );
  if( FD_UNLIKELY( region->lazy && used>KEEP_ARENA_SZ ) ) {
    (void)madvise( fd_fork_journal_arena( region, j )+KEEP_ARENA_SZ, fd_ulong_align_up( used-KEEP_ARENA_SZ, FD_FORK_JOURNAL_ALIGN ), MADV_REMOVE );
  }
#endif
  __atomic_store_n( &j->state, STATE_FREE, __ATOMIC_RELEASE );
}
