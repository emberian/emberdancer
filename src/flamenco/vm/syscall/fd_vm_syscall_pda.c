#include "fd_vm_syscall.h"
#include "../../runtime/fd_emberdancer_cfg.h"

#include "../../../ballet/ed25519/fd_curve25519.h"

#include <stdlib.h>

/* PDA memo cache.

   Whether sha256( seeds .. [bump] .. program_id .. marker ) is off the
   curve, and so which address and bump seed the two syscalls below
   produce, depends on the seed bytes and the program id alone.  Programs
   derive the same few addresses over and over (an associated token
   account is searched for on every swap that names one), so each thread
   remembers recent derivations in a direct-mapped table.  Behind these
   tables is a larger one that is shared: what one worker derived, the
   others need not.  It belongs to the process, or if one was attached
   (fd_vm_pda_shared_attach) lies in shared memory, where the execution
   tiles of a validator, each a process of its own, all find it.

   An entry holds its whole key: a lookup hits only on byte equality of
   the seed count, every seed length, every seed byte and the program
   id, so a hit is the value the derivation would have produced.  What a
   hit skips is the hashing and the curve checks, nothing else: input
   translation happens before the lookup, and compute units, output
   translation and return codes are handled by the callers below exactly
   as on a miss.

   A thread's own table is thread-local: lookups take no locks and no
   atomics.  An entry of the shared table is guarded by a sequence
   number, odd while a writer is in it: a reader takes nothing from an
   entry whose number was odd or changed while it read, and a writer who
   finds another one there gives up.  Nobody ever waits, not even for a
   process that died inside an entry, nothing is allocated after startup
   and no system call is made. */

#define FD_VM_PDA_CACHE_LG_ENT_CNT     (11)
#define FD_VM_PDA_CACHE_ENT_CNT        (1UL<<FD_VM_PDA_CACHE_LG_ENT_CNT)
#define FD_VM_PDA_CACHE_SEEDS_MAX      (8UL)
#define FD_VM_PDA_CACHE_SEED_BYTES_MAX (128UL)

/* The shared table: sets of two entries */
#define FD_VM_PDA_SHARED_LG_SET_CNT    (14)
#define FD_VM_PDA_SHARED_SET_CNT       (1UL<<FD_VM_PDA_SHARED_LG_SET_CNT)
#define FD_VM_PDA_SHARED_WAY_CNT       (2UL)

#define FD_VM_PDA_CACHE_EMPTY       ((uchar)0)
#define FD_VM_PDA_CACHE_FIND        ((uchar)1) /* try_find_program_address found out_pubkey with bump */
#define FD_VM_PDA_CACHE_CREATE      ((uchar)2) /* create_program_address yields out_pubkey */
#define FD_VM_PDA_CACHE_CREATE_ONCV ((uchar)3) /* create_program_address fails: the hash is a curve point */

struct fd_vm_pda_cache_ent {
  uchar valid;                                        /* FD_VM_PDA_CACHE_* */
  uchar seeds_cnt;
  uchar bump;
  uchar seed_bytes;                                   /* sum of seed_lens */
  uchar seed_lens [ FD_VM_PDA_CACHE_SEEDS_MAX ];      /* zero beyond seeds_cnt */
  uchar program_id[ 32 ];
  uchar flat_seeds[ FD_VM_PDA_CACHE_SEED_BYTES_MAX+8UL ]; /* the seeds, concatenated, then room to pad to a word */
  uchar out_pubkey[ 32 ];
};
typedef struct fd_vm_pda_cache_ent fd_vm_pda_cache_ent_t;

struct __attribute__((aligned(64))) fd_vm_pda_shared_ent {
  ulong                 seq; /* odd while being written */
  fd_vm_pda_cache_ent_t ent;
};
typedef struct fd_vm_pda_shared_ent fd_vm_pda_shared_ent_t;

#define FD_VM_PDA_SHARED_MAGIC (0xf17eda2ce7bda501UL)

/* tag has the hash of what each entry holds, kept apart so that a miss,
   the only outcome for a wallet seen for the first time, reads one cache
   line and not the entries.  Only a hint: the entry holds the key.
   There are no pointers in here, every process may map it elsewhere. */
struct __attribute__((aligned(FD_VM_PDA_SHARED_ALIGN))) fd_vm_pda_shared {
  ulong                  magic;
  ulong                  tag[ FD_VM_PDA_SHARED_SET_CNT ][ FD_VM_PDA_SHARED_WAY_CNT ] __attribute__((aligned(64)));
  fd_vm_pda_shared_ent_t ent[ FD_VM_PDA_SHARED_SET_CNT ][ FD_VM_PDA_SHARED_WAY_CNT ];
};
typedef struct fd_vm_pda_shared fd_vm_pda_shared_t;

static fd_vm_pda_shared_t   g_pda_shared_own;
static fd_vm_pda_shared_t * g_pda_shared = &g_pda_shared_own;

FD_FN_CONST ulong fd_vm_pda_shared_align    ( void ) { return FD_VM_PDA_SHARED_ALIGN;     }
FD_FN_CONST ulong fd_vm_pda_shared_footprint( void ) { return sizeof(fd_vm_pda_shared_t); }

void *
fd_vm_pda_shared_new( void * mem ) {
  if( FD_UNLIKELY( !mem || !fd_ulong_is_aligned( (ulong)mem, FD_VM_PDA_SHARED_ALIGN ) ) ) {
    FD_LOG_WARNING(( "invalid mem" ));
    return NULL;
  }
  fd_vm_pda_shared_t * shared = mem;
  memset( shared, 0, sizeof(fd_vm_pda_shared_t) );
  __atomic_store_n( &shared->magic, FD_VM_PDA_SHARED_MAGIC, __ATOMIC_RELEASE );
  return mem;
}

int
fd_vm_pda_shared_attach( void * mem ) {
  fd_vm_pda_shared_t * shared = mem ? mem : &g_pda_shared_own;
  if( FD_UNLIKELY( mem && ( !fd_ulong_is_aligned( (ulong)mem, FD_VM_PDA_SHARED_ALIGN ) ||
                            __atomic_load_n( &shared->magic, __ATOMIC_ACQUIRE )!=FD_VM_PDA_SHARED_MAGIC ) ) ) {
    FD_LOG_WARNING(( "not a table of derived addresses" ));
    return -1;
  }
  FD_VOLATILE( g_pda_shared ) = shared;
  return 0;
}

/* One counter slot per thread that has used the cache.  A slot is
   written by its thread only and never handed back, so the totals can
   be summed at any time from any thread. */

#define FD_VM_PDA_CACHE_STAT_SLOT_CNT (1024UL)

struct __attribute__((aligned(64))) fd_vm_pda_cache_stat {
  ulong hit_cnt;
  ulong miss_cnt;
  ulong skip_cnt; /* hash-and-curve-check derivations the hits did not have to do */
  ulong shared_cnt; /* hits the thread owes to the shared table */
};
typedef struct fd_vm_pda_cache_stat fd_vm_pda_cache_stat_t;

static fd_vm_pda_cache_stat_t g_pda_cache_stat[ FD_VM_PDA_CACHE_STAT_SLOT_CNT ];
static ulong                  g_pda_cache_stat_next = 0UL;
static int                    g_pda_cache_enabled   = -1; /* -1: EMBERDANCER_PDA_CACHE (default 1) */
static int                    g_pda_cache_verify    = -1; /* -1: EMBERDANCER_VERIFY_PDA_CACHE (default 0) */

static FD_TL fd_vm_pda_cache_ent_t    t_pda_cache[ FD_VM_PDA_CACHE_ENT_CNT ];
static FD_TL fd_vm_pda_cache_stat_t * t_pda_cache_stat = NULL;
static FD_TL fd_vm_pda_cache_stat_t   t_pda_cache_stat_overflow[1];

void
fd_vm_pda_cache_set_enabled( int enabled ) {
  FD_VOLATILE( g_pda_cache_enabled ) = enabled ? 1 : 0;
}

void
fd_vm_pda_cache_set_verify( int verify ) {
  FD_VOLATILE( g_pda_cache_verify ) = verify ? 1 : 0;
}

void
fd_vm_pda_cache_stats( ulong * out_hit_cnt,
                       ulong * out_miss_cnt,
                       ulong * out_skip_cnt,
                       ulong * out_shared_cnt ) {
  ulong shared = 0UL;
  ulong hit  = 0UL;
  ulong miss = 0UL;
  ulong skip = 0UL;
  ulong used = fd_ulong_min( FD_VOLATILE_CONST( g_pda_cache_stat_next ), FD_VM_PDA_CACHE_STAT_SLOT_CNT );
  for( ulong i=0UL; i<used; i++ ) {
    hit  += FD_VOLATILE_CONST( g_pda_cache_stat[ i ].hit_cnt  );
    miss += FD_VOLATILE_CONST( g_pda_cache_stat[ i ].miss_cnt );
    skip += FD_VOLATILE_CONST( g_pda_cache_stat[ i ].skip_cnt );
    shared += FD_VOLATILE_CONST( g_pda_cache_stat[ i ].shared_cnt );
  }
  *out_hit_cnt  = hit;
  *out_miss_cnt = miss;
  if( out_skip_cnt   ) *out_skip_cnt   = skip;
  if( out_shared_cnt ) *out_shared_cnt = shared;
}

static inline int
fd_vm_pda_cache_enabled( void ) {
  int enabled = g_pda_cache_enabled;
  if( FD_UNLIKELY( enabled<0 ) ) {
    enabled = fd_ed_env_bool( "EMBERDANCER_PDA_CACHE", 1 );
    FD_VOLATILE( g_pda_cache_enabled ) = enabled;
  }
  return enabled;
}

/* With EMBERDANCER_VERIFY=1 or EMBERDANCER_VERIFY_PDA_CACHE=1 every hit
   is also derived afresh, and a difference is fatal. */

static inline int
fd_vm_pda_cache_verify( void ) {
  int verify = g_pda_cache_verify;
  if( FD_UNLIKELY( verify<0 ) ) {
    verify = fd_ed_env_verify( "EMBERDANCER_VERIFY_PDA_CACHE" );
    FD_VOLATILE( g_pda_cache_verify ) = verify;
  }
  return verify;
}

static inline fd_vm_pda_cache_stat_t *
fd_vm_pda_cache_stat( void ) {
  fd_vm_pda_cache_stat_t * stat = t_pda_cache_stat;
  if( FD_UNLIKELY( !stat ) ) {
    ulong slot = FD_ATOMIC_FETCH_AND_ADD( &g_pda_cache_stat_next, 1UL ); /* once per thread */
    stat = slot<FD_VM_PDA_CACHE_STAT_SLOT_CNT ? &g_pda_cache_stat[ slot ] : t_pda_cache_stat_overflow;
    t_pda_cache_stat = stat;
  }
  return stat;
}

void
fd_vm_pda_cache_thread_stats( ulong * out_own_cnt,
                              ulong * out_shared_cnt,
                              ulong * out_miss_cnt ) {
  fd_vm_pda_cache_stat_t const * stat = fd_vm_pda_cache_stat();
  *out_own_cnt    = stat->hit_cnt-stat->shared_cnt;
  *out_shared_cnt = stat->shared_cnt;
  *out_miss_cnt   = stat->miss_cnt;
}

/* fd_vm_pda_cache_key fills key with the derivation inputs, sets *hash to
   a hash of them and returns the slot they map to in the thread's own
   table, or NULL if this derivation is not cached
   (cache off, more than 8 seeds or more than 128 seed bytes).  seed_szs
   are at most FD_VM_PDA_SEED_MEM_MAX each (checked at translation). */

static inline fd_vm_pda_cache_ent_t *
fd_vm_pda_cache_key( fd_vm_pda_cache_ent_t * key,
                     fd_pubkey_t const *     program_id,
                     void const * *          seed_haddrs,
                     ulong const *           seed_szs,
                     ulong                   seeds_cnt,
                     ulong *                 hash ) {
  if( FD_UNLIKELY( seeds_cnt>FD_VM_PDA_CACHE_SEEDS_MAX || !fd_vm_pda_cache_enabled() ) ) return NULL;

  ulong seed_bytes = 0UL;
  memset( key->seed_lens, 0, sizeof(key->seed_lens) );
  for( ulong i=0UL; i<seeds_cnt; i++ ) {
    ulong seed_sz = seed_szs[ i ];
    if( FD_UNLIKELY( seed_sz>FD_VM_PDA_SEED_MEM_MAX || seed_bytes+seed_sz>FD_VM_PDA_CACHE_SEED_BYTES_MAX ) ) return NULL;
    key->seed_lens[ i ] = (uchar)seed_sz;
    if(      FD_LIKELY( seed_sz==32UL ) ) memcpy( key->flat_seeds + seed_bytes, seed_haddrs[ i ], 32UL );
    else if( FD_LIKELY( seed_sz       ) ) memcpy( key->flat_seeds + seed_bytes, seed_haddrs[ i ], seed_sz );
    seed_bytes += seed_sz;
  }
  key->seeds_cnt  = (uchar)seeds_cnt;
  key->seed_bytes = (uchar)seed_bytes;
  memcpy( key->program_id, program_id, 32UL );

  /* The hash only picks a slot.  Seeds made to collide cost a miss. */
  FD_STORE( ulong, key->flat_seeds + seed_bytes, 0UL );
  ulong h = seeds_cnt;
# define MIX( w ) h = fd_ulong_rotate_left( h ^ (w), 29 ) * 0x9e3779b97f4a7c15UL
  MIX( FD_LOAD( ulong, key->seed_lens       ) );
  MIX( FD_LOAD( ulong, key->program_id      ) );
  MIX( FD_LOAD( ulong, key->program_id+16UL ) );
  for( ulong off=0UL; off<seed_bytes; off+=8UL ) MIX( FD_LOAD( ulong, key->flat_seeds+off ) );
# undef MIX
  *hash = h;
  return &t_pda_cache[ h >> (64-FD_VM_PDA_CACHE_LG_ENT_CNT) ];
}

/* fd_vm_pda_cache_match returns 1 iff ent holds a result of the given
   class (find or create) for exactly the inputs in key. */

static inline int
fd_vm_pda_cache_match( fd_vm_pda_cache_ent_t const * ent,
                       fd_vm_pda_cache_ent_t const * key,
                       int                           is_find ) {
  return ( is_find ? ent->valid==FD_VM_PDA_CACHE_FIND
                   : ( ent->valid==FD_VM_PDA_CACHE_CREATE || ent->valid==FD_VM_PDA_CACHE_CREATE_ONCV ) ) &&
         ent->seeds_cnt ==key->seeds_cnt  &&
         ent->seed_bytes==key->seed_bytes &&
         !memcmp( ent->seed_lens, key->seed_lens, sizeof(key->seed_lens) + sizeof(key->program_id) ) &&
         !memcmp( ent->flat_seeds, key->flat_seeds, (ulong)key->seed_bytes );
}

static inline void
fd_vm_pda_cache_store( fd_vm_pda_cache_ent_t *       ent,
                       fd_vm_pda_cache_ent_t const * key,
                       uchar                         valid,
                       uchar                         bump,
                       fd_pubkey_t const *           out_pubkey ) {
  ent->valid      = valid;
  ent->seeds_cnt  = key->seeds_cnt;
  ent->bump       = bump;
  ent->seed_bytes = key->seed_bytes;
  memcpy( ent->seed_lens, key->seed_lens, sizeof(key->seed_lens) + sizeof(key->program_id) );
  memcpy( ent->flat_seeds, key->flat_seeds, (ulong)key->seed_bytes );
  if( out_pubkey ) memcpy( ent->out_pubkey, out_pubkey, 32UL );
}

/* The shared table takes its set from bits of the hash that the threads'
   own tables do not use, or entries that collide there would here too.
   0 marks a tag as empty. */

static inline ulong
fd_vm_pda_shared_set( ulong hash ) {
  return ( hash>>16 ) & ( FD_VM_PDA_SHARED_SET_CNT-1UL );
}

/* fd_vm_pda_shared_query copies the shared result for key to ent, the
   thread's own slot for it, and returns 1, or returns 0 if there is
   none. */

static int
fd_vm_pda_shared_query( fd_vm_pda_cache_ent_t *       ent,
                        fd_vm_pda_cache_ent_t const * key,
                        ulong                         hash,
                        int                           is_find ) {
  fd_vm_pda_shared_t const * table = g_pda_shared;
  ulong                      set   = fd_vm_pda_shared_set( hash );
  for( ulong way=0UL; way<FD_VM_PDA_SHARED_WAY_CNT; way++ ) {
    if( FD_LIKELY( FD_VOLATILE_CONST( table->tag[ set ][ way ] )!=( hash|1UL ) ) ) continue;
    fd_vm_pda_shared_ent_t const * shared = &table->ent[ set ][ way ];
    ulong seq = __atomic_load_n( &shared->seq, __ATOMIC_ACQUIRE );
    if( FD_UNLIKELY( seq & 1UL ) ) continue;
    fd_vm_pda_cache_ent_t copy = shared->ent;
    __atomic_thread_fence( __ATOMIC_ACQUIRE );
    if( FD_UNLIKELY( __atomic_load_n( &shared->seq, __ATOMIC_RELAXED )!=seq ) ) continue;
    if( FD_UNLIKELY( !fd_vm_pda_cache_match( &copy, key, is_find ) ) ) continue;
    *ent = copy;
    fd_vm_pda_cache_stat()->shared_cnt++;
    return 1;
  }
  return 0;
}

static void
fd_vm_pda_shared_insert( fd_vm_pda_cache_ent_t const * ent,
                         ulong                         hash ) {
  static FD_TL ulong turn = 0UL;
  fd_vm_pda_shared_t * table = g_pda_shared;
  ulong set = fd_vm_pda_shared_set( hash );
  ulong way = 0UL;
  while( way<FD_VM_PDA_SHARED_WAY_CNT && FD_VOLATILE_CONST( table->tag[ set ][ way ] ) ) way++;
  if( way==FD_VM_PDA_SHARED_WAY_CNT ) way = turn++ % FD_VM_PDA_SHARED_WAY_CNT;

  fd_vm_pda_shared_ent_t * shared = &table->ent[ set ][ way ];
  ulong seq = __atomic_load_n( &shared->seq, __ATOMIC_RELAXED );
  if( FD_UNLIKELY( ( seq & 1UL ) || !__atomic_compare_exchange_n( &shared->seq, &seq, seq+1UL, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED ) ) ) return;
  __atomic_thread_fence( __ATOMIC_RELEASE );
  shared->ent = *ent;
  __atomic_store_n( &shared->seq, seq+2UL, __ATOMIC_RELEASE );
  FD_VOLATILE( table->tag[ set ][ way ] ) = hash|1UL;
}

/* fd_vm_pda_cache_find returns 1 if ent, the thread's own slot for key,
   holds the result for it, brought in from the shared table if need
   be. */

static inline int
fd_vm_pda_cache_find( fd_vm_pda_cache_ent_t *       ent,
                      fd_vm_pda_cache_ent_t const * key,
                      ulong                         hash,
                      int                           is_find ) {
  return FD_LIKELY( fd_vm_pda_cache_match( ent, key, is_find ) ) || fd_vm_pda_shared_query( ent, key, hash, is_find );
}

/* A bump seed search hashes the same message over and over with one byte
   changed.  fd_vm_pda_search_init hashes up to the last full block
   before that byte and lays out the padded rest once for each of two
   bump seeds; fd_vm_pda_search_hash2 finishes both.  The second hash
   comes nearly free with the first, and is needed half of the time. */

struct fd_vm_pda_search {
  uint  mid[ 8 ] __attribute__((aligned(16)));
  uchar tail[ 2 ][ 128 ];
  ulong bump_off;
  ulong block_cnt;
};
typedef struct fd_vm_pda_search fd_vm_pda_search_t;

static void
fd_vm_pda_search_init( fd_vm_pda_search_t * search,
                       fd_sha256_t *        sha,
                       fd_pubkey_t const *  program_id,
                       void const * *       seed_haddrs,
                       ulong const *        seed_szs,
                       ulong                seeds_cnt ) {
  fd_sha256_init( sha );
  for( ulong i=0UL; i<seeds_cnt; i++ ) if( seed_szs[ i ] ) fd_sha256_append( sha, seed_haddrs[ i ], seed_szs[ i ] );

  ulong   used = sha->buf_used; /* in [0,64) */
  ulong   end  = used+1UL+32UL+21UL;
  ulong   cnt  = ( end+1UL+8UL+63UL )/64UL;
  uchar * t    = search->tail[ 0 ];
  memcpy( search->mid, sha->state, 32UL );
  memset( t, 0, 128UL );
  memcpy( t, sha->buf, used );
  memcpy( t+used+ 1UL, program_id, 32UL );
  memcpy( t+used+33UL, "ProgramDerivedAddress", 21UL );
  t[ end ] = 0x80U;
  FD_STORE( ulong, t+64UL*cnt-8UL, fd_ulong_bswap( sha->bit_cnt+8UL*( 1UL+32UL+21UL ) ) );
  memcpy( search->tail[ 1 ], t, 128UL );
  search->bump_off  = used;
  search->block_cnt = cnt;
}

static inline void
fd_vm_pda_search_hash2( fd_vm_pda_search_t * search,
                        uchar                bump,
                        fd_pubkey_t          out[ 2 ] ) { /* for bump and bump-1 */
  uint state[ 2 ][ 8 ] __attribute__((aligned(16)));
  memcpy( state[ 0 ], search->mid, 32UL );
  memcpy( state[ 1 ], search->mid, 32UL );
  search->tail[ 0 ][ search->bump_off ] = bump;
  search->tail[ 1 ][ search->bump_off ] = (uchar)( bump-1U );
  fd_sha256_core2( state[ 0 ], state[ 1 ], search->tail[ 0 ], search->tail[ 1 ], search->block_cnt );
  for( ulong i=0UL; i<2UL; i++ ) for( ulong j=0UL; j<8UL; j++ ) out[ i ].ui[ j ] = fd_uint_bswap( state[ i ][ j ] );
}

/* fd_compute_pda derives a PDA given:
   - the vm
   - the program id, which should be provided through either program_id or program_id_vaddr
      - This allows the user to pass in a program ID in either host address space or virtual address space.
      - If both are passed in, the host address space pubkey will be used.
   - the program_id pubkey in virtual address space. if the host address space pubkey is not given then the virtual address will be translated.
   - the seeds array vaddr
   - the seeds array count
   - an optional bump seed
   - out, the address in host address space where the PDA will be written to

If the derived PDA was not a valid ed25519 point, then this function will return FD_VM_SYSCALL_ERR_INVALID_PDA.

The derivation can also fail because of an out-of-bounds memory access, or an invalid seed list.
 */
int
fd_vm_derive_pda( fd_vm_t *           vm,
                  fd_pubkey_t const * program_id,
                  void const * *      seed_haddrs,
                  ulong *             seed_szs,
                  ulong               seeds_cnt,
                  uchar *             bump_seed,
                  fd_pubkey_t *       out ) {

  if( FD_UNLIKELY( seeds_cnt>FD_VM_PDA_SEEDS_MAX ) ) {
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_BAD_SEEDS );
    return FD_VM_SYSCALL_ERR_BAD_SEEDS;
  }

  /* This check does NOT halt execution within `fd_vm_syscall_sol_try_find_program_address`. This means
     that if the user provides 16 seeds (excluding the bump) in the `try_find_program_address` syscall,
     this same check below will be hit 255 times and deduct that many CUs. Very strange...
     https://github.com/anza-xyz/solana-sdk/blob/address%40v2.9.0/address/src/syscalls.rs#L414-L416 */
  if( FD_UNLIKELY( seeds_cnt+( !!bump_seed )>FD_VM_PDA_SEEDS_MAX ) ) {
    return FD_VM_SYSCALL_ERR_INVALID_PDA;
  }

  for( ulong i=0UL; i<seeds_cnt; i++ ) {
    /* This is an unconditional check in Agave:
       https://github.com/anza-xyz/solana-sdk/blob/address%40v2.9.0/address/src/syscalls.rs#L417-L419
     */
    if( FD_UNLIKELY( seed_szs[ i ]>FD_VM_PDA_SEED_MEM_MAX ) ) {
      FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_BAD_SEEDS );
      return FD_VM_SYSCALL_ERR_BAD_SEEDS;
    }
  }

  fd_sha256_init( vm->sha );
  for( ulong i=0UL; i<seeds_cnt; i++ ) {
    ulong seed_sz = seed_szs[ i ];

    /* If the seed length is 0, then we don't need to append anything. solana_bpf_loader_program::syscalls::translate_slice
       returns an empty array in host space when given an empty array, which means this seed will have no affect on the PDA.
       https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L800 */
    if( FD_UNLIKELY( !seed_sz ) ) {
      continue;
    }
    void const * seed_haddr = seed_haddrs[ i ];
    fd_sha256_append( vm->sha, seed_haddr, seed_sz );
  }

  /* https://github.com/anza-xyz/solana-sdk/blob/address%40v2.9.0/address/src/syscalls.rs#L427-L432 */
  if( bump_seed ) {
    fd_sha256_append( vm->sha, bump_seed, 1UL );
  }

  if( FD_LIKELY( program_id )) {
    fd_sha256_append( vm->sha, program_id, FD_PUBKEY_FOOTPRINT );
  } else {
    FD_LOG_ERR(( "No program id passed in" ));
  }

  fd_sha256_append( vm->sha, "ProgramDerivedAddress", 21UL ); /* TODO: use marker constant */

  fd_sha256_fini( vm->sha, out );

  /* A PDA is valid if it is not a valid ed25519 curve point.
     In most cases the user will have derived the PDA off-chain, or the PDA is a known signer. */
  if( FD_UNLIKELY( fd_ed25519_point_validate( out->key ) ) ) {
    return FD_VM_SYSCALL_ERR_INVALID_PDA;
  }

  return FD_VM_SUCCESS;
}

/* A derivation this thread has done before is answered from the memo
   cache.  Outputs and return code are those of fd_vm_derive_pda.  Seeds
   it rejects are never cached, so it still reports them. */

int
fd_vm_derive_pda_memo( fd_vm_t *           vm,
                       fd_pubkey_t const * program_id,
                       void const * *      seed_haddrs,
                       ulong *             seed_szs,
                       ulong               seeds_cnt,
                       fd_pubkey_t *       out ) {
  ulong                   hash = 0UL;
  fd_vm_pda_cache_ent_t   key[1];
  fd_vm_pda_cache_ent_t * ent = fd_vm_pda_cache_key( key, program_id, seed_haddrs, seed_szs, seeds_cnt, &hash );

  if( FD_LIKELY( ent && fd_vm_pda_cache_find( ent, key, hash, 0 ) ) ) {
    fd_vm_pda_cache_stat_t * stat = fd_vm_pda_cache_stat();
    stat->hit_cnt++;
    stat->skip_cnt++;
    int err = ent->valid==FD_VM_PDA_CACHE_CREATE ? FD_VM_SUCCESS : FD_VM_SYSCALL_ERR_INVALID_PDA;
    if( FD_LIKELY( !err ) ) memcpy( out->uc, ent->out_pubkey, FD_PUBKEY_FOOTPRINT );
    if( FD_UNLIKELY( fd_vm_pda_cache_verify() ) ) {
      fd_pubkey_t fresh[1];
      int fresh_err = fd_vm_derive_pda( vm, program_id, seed_haddrs, seed_szs, seeds_cnt, NULL, fresh );
      if( FD_UNLIKELY( fresh_err!=err || ( !err && !fd_pubkey_eq( fresh, out ) ) ) ) FD_LOG_ERR(( "pda cache: a cached create differs from the derivation" ));
    }
    return err;
  }

  int err = fd_vm_derive_pda( vm, program_id, seed_haddrs, seed_szs, seeds_cnt, NULL, out );
  if( ent ) {
    fd_vm_pda_cache_stat()->miss_cnt++;
    if( FD_LIKELY( err==FD_VM_SUCCESS || err==FD_VM_SYSCALL_ERR_INVALID_PDA ) ) {
      if( FD_LIKELY( !err ) ) fd_vm_pda_cache_store( ent, key, FD_VM_PDA_CACHE_CREATE,      0, out  );
      else                    fd_vm_pda_cache_store( ent, key, FD_VM_PDA_CACHE_CREATE_ONCV, 0, NULL );
      fd_vm_pda_shared_insert( ent, hash );
    }
  }
  return err;
}

/* fd_vm_translate_and_check_program_address_inputs is responsible for doing
   the preflight checks and translation of the seeds and program id.
   https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L782 */

int
fd_vm_translate_and_check_program_address_inputs( fd_vm_t *             vm,
                                                  ulong                 seeds_vaddr,
                                                  ulong                 seeds_cnt,
                                                  ulong                 program_id_vaddr,
                                                  void const * *        out_seed_haddrs,
                                                  ulong *               out_seed_szs,
                                                  fd_pubkey_t const * * out_program_id,
                                                  uchar                 is_syscall ) {

  fd_vm_vec_t const * untranslated_seeds = FD_VM_MEM_SLICE_HADDR_LD( vm, seeds_vaddr, FD_VM_ALIGN_RUST_SLICE_U8_REF,
                                                                     fd_ulong_sat_mul( seeds_cnt, FD_VM_VEC_SIZE ) );

  /* This is a preflight check that is performed in Agave before deriving PDAs but after checking the seeds vaddr.
     When called to help CPI signer translation, this logs an
     instruction error:
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L761-L763
     However, when called from a syscall, this logs a syscall error:
     https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L791-L793 */
  if( FD_UNLIKELY( seeds_cnt>FD_VM_PDA_SEEDS_MAX ) ) {
    if( is_syscall ) {
      FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_BAD_SEEDS );
      return FD_VM_SYSCALL_ERR_BAD_SEEDS;
    } else {
      FD_VM_ERR_FOR_LOG_INSTR( vm, FD_EXECUTOR_INSTR_ERR_MAX_SEED_LENGTH_EXCEEDED );
      return FD_EXECUTOR_INSTR_ERR_MAX_SEED_LENGTH_EXCEEDED;
    }
  }
  for( ulong i=0UL; i<seeds_cnt; i++ ) {
    ulong seed_sz = untranslated_seeds[i].len;
    /* Another preflight check
       https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L797-L799
       When this function is called from syscalls, we would like to
       abort when exceeding SEED_MEM_MAX.
       However, when we reuse this function from CPI for signer
       translation, this check doesn't exist.  Sigh.
       Instead, the check is delayed until deriving PDA.
       https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L770-L771
     */
    if( FD_UNLIKELY( seed_sz>FD_VM_PDA_SEED_MEM_MAX && is_syscall ) ) {
      FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_BAD_SEEDS );
      return FD_VM_SYSCALL_ERR_BAD_SEEDS;
    }
    void const * seed_haddr = FD_VM_MEM_SLICE_HADDR_LD( vm, untranslated_seeds[i].addr, FD_VM_ALIGN_RUST_U8, seed_sz );
    out_seed_haddrs[ i ] = seed_haddr;
    out_seed_szs   [ i ] = seed_sz;
  }

  /* We only want to do this check if the user requires it. */
  if( out_program_id ) {
    *out_program_id = FD_VM_MEM_HADDR_LD( vm, program_id_vaddr, FD_VM_ALIGN_RUST_PUBKEY, FD_PUBKEY_FOOTPRINT );
  }
  return FD_VM_SUCCESS;
}

/* fd_vm_syscall_sol_create_program_address is the entrypoint for the sol_create_program_address syscall:
https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L808

The main semantic difference between Firedancer's implementation and Solana's is that Solana
translates all the seed pointers before doing any computation, while Firedancer translates
the seed pointers on-demand. This is to avoid an extra memory allocation.

This syscall creates a valid program derived address without searching for a bump seed.
It does this by hashing all the seeds, the program id, and the PDA marker, and then
checking if the resulting hash is a valid ed25519 curve point.

There is roughly a 50% chance of this syscall failing, due to the hash not being
a valid curve point, for any given collection of seeds.

Parameters:
- _vm: a pointer to the VM
- seed_vaddr: the address of the first element of an iovec-like scatter of a seed byte array in VM address space
- seed_cnt: the number of scatter elements
- program_id_vaddr: the address of the program id pubkey in VM address space
- out_vaddr: the address of the memory location where the resulting derived PDA will be written to, in VM address space, if the syscall is successful
- r5: unused
*/
int
fd_vm_syscall_sol_create_program_address( /**/            void *  _vm,
                                          /**/            ulong   seeds_vaddr,
                                          /**/            ulong   seeds_cnt,
                                          /**/            ulong   program_id_vaddr,
                                          /**/            ulong   out_vaddr,
                                          FD_PARAM_UNUSED ulong   r5 )  {
  fd_vm_t * vm = (fd_vm_t *)_vm;


  FD_VM_CU_UPDATE( vm, FD_VM_CREATE_PROGRAM_ADDRESS_UNITS );

  void const *        seed_haddrs[ FD_VM_PDA_SEEDS_MAX ];
  ulong               seed_szs   [ FD_VM_PDA_SEEDS_MAX ];
  fd_pubkey_t const * program_id;

  int err = fd_vm_translate_and_check_program_address_inputs( vm,
                                                              seeds_vaddr,
                                                              seeds_cnt,
                                                              program_id_vaddr,
                                                              seed_haddrs,
                                                              seed_szs,
                                                              &program_id,
                                                              1U );
  if( FD_UNLIKELY( err ) ) {
    return err;
  }

  fd_pubkey_t derived[1];
  err = fd_vm_derive_pda_memo( vm, program_id, seed_haddrs, seed_szs, seeds_cnt, derived );

  /* Agave does their translation before the calculation, so if the translation fails we should fail
     the syscall.

     https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L826-L832 */
  if ( FD_UNLIKELY( err != FD_VM_SUCCESS ) ) {

    /* Place 1 in r0 and successfully exit if we failed to derive a PDA
      https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L835 */
    if ( FD_LIKELY( err == FD_VM_SYSCALL_ERR_INVALID_PDA ) ) {
      vm->reg[0] = 1UL;
      return FD_VM_SUCCESS;
    }

    return err;
  }

  uchar * address = FD_VM_HADDR_QUERY_U8_SLICE( vm, out_vaddr, FD_PUBKEY_FOOTPRINT );
  memcpy( address, derived->uc, FD_PUBKEY_FOOTPRINT );

  /* Success */
  vm->reg[0] = 0UL;
  return FD_VM_SUCCESS;
}

/* fd_vm_syscall_sol_try_find_program_address is the entrypoint for the sol_try_find_program_address syscall:
https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L851

This syscall creates a valid program derived address, searching for a hash
that is not a valid ed25519 curve point by iterating through 255 possible
bump seeds.

It does this by hashing all the seeds, the program id, and the PDA marker, and then
checking if the resulting hash is a valid ed25519 curve point.
 */
int
fd_vm_syscall_sol_try_find_program_address( void *  _vm,
                                            ulong   seeds_vaddr,
                                            ulong   seeds_cnt,
                                            ulong   program_id_vaddr,
                                            ulong   out_vaddr,
                                            ulong   out_bump_seed_vaddr ) {
  fd_vm_t * vm = (fd_vm_t *)_vm;

  /* Costs the same as a create_program_address call.. weird but that is the protocol. */
  FD_VM_CU_UPDATE( vm, FD_VM_CREATE_PROGRAM_ADDRESS_UNITS );

  /* Similar to create_program_address but appends a 1 byte nonce that
     decrements from 255 down to 1 until a valid PDA is found. */

  uchar bump_seed[1];

  /* First we need to do the preflight checks */
  void const *        seed_haddrs[ FD_VM_PDA_SEEDS_MAX ];
  ulong               seed_szs   [ FD_VM_PDA_SEEDS_MAX ];
  fd_pubkey_t const * program_id;

  int err = fd_vm_translate_and_check_program_address_inputs( vm,
                                                              seeds_vaddr,
                                                              seeds_cnt,
                                                              program_id_vaddr,
                                                              seed_haddrs,
                                                              seed_szs,
                                                              &program_id,
                                                              1U );
  if( FD_UNLIKELY( err ) ) {
    return err;
  }

  fd_pubkey_t derived[1];
  int         found = 0;

  /* A search this thread has done before is answered from the memo
     cache.  The uncached loop below charges one derivation for every
     bump seed it rejects before the one it accepts, 255-bump of them.
     A hit charges the same, provided the budget covers it; if not, the
     loop runs and exhausts the budget at the iteration it always
     would. */
  ulong                   cache_hash = 0UL;
  fd_vm_pda_cache_ent_t   cache_key[1];
  fd_vm_pda_cache_ent_t * cache_ent = fd_vm_pda_cache_key( cache_key, program_id, seed_haddrs, seed_szs, seeds_cnt, &cache_hash );
  if( cache_ent ) {
    if( fd_vm_pda_cache_find( cache_ent, cache_key, cache_hash, 1 ) ) {
      ulong reject_cost = (255UL - (ulong)cache_ent->bump) * FD_VM_CREATE_PROGRAM_ADDRESS_UNITS;
      if( FD_LIKELY( vm->cu>=reject_cost ) ) {
        vm->cu      -= reject_cost;
        bump_seed[0] = cache_ent->bump;
        memcpy( derived->uc, cache_ent->out_pubkey, FD_PUBKEY_FOOTPRINT );
        found = 1;
        if( FD_UNLIKELY( fd_vm_pda_cache_verify() ) ) {
          fd_pubkey_t fresh[1];
          for( uint b=255U; b>=(uint)bump_seed[0]; b-- ) {
            uchar b8       = (uchar)b;
            int   fresh_err = fd_vm_derive_pda( vm, program_id, seed_haddrs, seed_szs, seeds_cnt, &b8, fresh );
            int   want      = b==(uint)bump_seed[0] ? FD_VM_SUCCESS : FD_VM_SYSCALL_ERR_INVALID_PDA;
            if( FD_UNLIKELY( fresh_err!=want || ( !want && !fd_pubkey_eq( fresh, derived ) ) ) ) FD_LOG_ERR(( "pda cache: a cached find differs from the search" ));
          }
        }
      }
    }
    fd_vm_pda_cache_stat_t * stat = fd_vm_pda_cache_stat();
    if( found ) { stat->hit_cnt++; stat->skip_cnt += 256UL - (ulong)bump_seed[0]; }
    else        stat->miss_cnt++;
  }

  if( !found ) {
    /* With 16 seeds there is no room for a bump seed, and every
       derivation of the search fails (see fd_vm_derive_pda). */
    int                can_derive = seeds_cnt<FD_VM_PDA_SEEDS_MAX;
    fd_vm_pda_search_t search[1];
    fd_pubkey_t        pair[2];
    if( FD_LIKELY( can_derive ) ) fd_vm_pda_search_init( search, vm->sha, program_id, seed_haddrs, seed_szs, seeds_cnt );

    for( ulong i=0UL; i<255UL; i++ ) {
      bump_seed[0] = (uchar)(255UL - i);

      /* Stop looking if we have found a valid PDA */
      if( FD_LIKELY( can_derive ) ) {
        if( !( i & 1UL ) ) fd_vm_pda_search_hash2( search, bump_seed[0], pair );
        if( FD_LIKELY( !fd_ed25519_point_validate( pair[ i & 1UL ].key ) ) ) {
          *derived = pair[ i & 1UL ];
          found    = 1;
          break;
        }
      }

      FD_VM_CU_UPDATE( vm, FD_VM_CREATE_PROGRAM_ADDRESS_UNITS );
    }
    if( found && cache_ent ) {
      fd_vm_pda_cache_store( cache_ent, cache_key, FD_VM_PDA_CACHE_FIND, bump_seed[0], derived );
      fd_vm_pda_shared_insert( cache_ent, cache_hash );
    }
  }

  if( FD_UNLIKELY( !found ) ) {
    vm->reg[0] = 1UL;
    return FD_VM_SUCCESS;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L883-L887 */
  fd_vm_haddr_query_t bump_seed_ref_query = {
    .vaddr    = out_bump_seed_vaddr,
    .align    = FD_VM_ALIGN_RUST_U8,
    .sz       = 1UL,
    .is_slice = 0,
  };

  fd_vm_haddr_query_t address_query = {
    .vaddr    = out_vaddr,
    .align    = FD_VM_ALIGN_RUST_U8,
    .sz       = FD_PUBKEY_FOOTPRINT,
    .is_slice = 1,
  };

  fd_vm_haddr_query_t * queries[] = { &bump_seed_ref_query, &address_query };
  FD_VM_TRANSLATE_MUT( vm, queries );

  memcpy( address_query.haddr, derived->uc, sizeof(fd_pubkey_t) );
  memcpy( bump_seed_ref_query.haddr, bump_seed, sizeof(uchar) );

  vm->reg[0] = 0UL;
  return FD_VM_SUCCESS;
}
