#ifndef HEADER_fd_src_ballet_ed25519_fd_ed25519_lane_cache_h
#define HEADER_fd_src_ballet_ed25519_fd_ed25519_lane_cache_h

/* fd_ed25519_lane_cache makes the eight-lane verification faster for
   public keys that sign again and again.  On mainnet nine out of ten
   transaction signatures are by a key that signed another one within
   the last seconds.

   For such a key it keeps the small multiples of -A, [2^64](-A),
   [2^128](-A) and [2^192](-A).  With those and the same for B, [k](-A)
   + [S]B takes 60 doublings instead of 252, and A needs neither to be
   decoded nor to be tabulated.

   A key enters after two signatures by it have verified, so it decodes
   and is not of small order.  Tables are made for eight keys at a time,
   which takes as long as for one.  They are paid for by signatures that
   were verified, so that an endless stream of new keys costs little.

   One cache serves any number of threads or tiles, each through a join
   of its own.  An entry has a version that is odd while somebody writes
   it.  Whoever used an entry looks at its version again before trusting
   what came out.

   Used by fd_ed25519_verifier.  Only for the AVX-512 implementation,
   but the functions that make a cache are always there. */

#include "fd_ed25519.h"

#define FD_ED25519_LANE_CACHE_ALIGN (128UL)

#define FD_ED25519_LANE_CACHE_ENT_CNT_DEFAULT (2048UL)

#define FD_ED25519_LANE_CACHE_WAIT_MAX (8UL)

struct fd_ed25519_lane_cache;
typedef struct fd_ed25519_lane_cache fd_ed25519_lane_cache_t;

struct fd_ed25519_lane_key;
typedef struct fd_ed25519_lane_key fd_ed25519_lane_key_t;

/* A key found, good while *ver is what it was then */
struct fd_ed25519_lane_ref {
  fd_ed25519_lane_key_t const * key;
  ulong const *                 ver;
  ulong                         ver_seen;
};
typedef struct fd_ed25519_lane_ref fd_ed25519_lane_ref_t;

struct fd_ed25519_lane_join {
  fd_ed25519_lane_cache_t * cache; /* NULL if there is none */
  ulong                     credit;
  ulong                     wait_cnt;
  ulong                     wait_sig_cnt;
  uchar                     wait[ FD_ED25519_LANE_CACHE_WAIT_MAX ][ 32 ]; /* keys to make tables for */
};
typedef struct fd_ed25519_lane_join fd_ed25519_lane_join_t;

FD_PROTOTYPES_BEGIN

/* ent_cnt is the number of keys, a power of 2 in [4,2^20].  footprint
   returns 0 if it is not.  A key takes 5.7 KiB. */

FD_FN_CONST ulong
fd_ed25519_lane_cache_footprint( ulong ent_cnt );

/* fd_ed25519_lane_cache_new formats mem, which is aligned to
   FD_ED25519_LANE_CACHE_ALIGN.  seed randomizes the placement.  Computes
   the tables of B (some 100 us).  Returns mem. */

void *
fd_ed25519_lane_cache_new( void * mem,
                           ulong  ent_cnt,
                           ulong  seed );

fd_ed25519_lane_join_t *
fd_ed25519_lane_cache_join( fd_ed25519_lane_join_t * join,
                            void *                   shcache );

#if defined(FD_ED25519_CRC_IMPL_AVX512)

/* fd_ed25519_lane_cache_query looks for the tables of public_key.
   Returns 1 and sets ref, or returns 0. */

int
fd_ed25519_lane_cache_query( fd_ed25519_lane_join_t * join,
                             uchar const              public_key[ 32 ],
                             fd_ed25519_lane_ref_t *  ref );

/* fd_ed25519_lane_cache_offer tells that a signature by public_key,
   which is not in the cache, was verified. */

void
fd_ed25519_lane_cache_offer( fd_ed25519_lane_join_t * join,
                             uchar const              public_key[ 32 ] );

/* fd_ed25519_lane_cache_verify is fd_ed25519_verify for cnt in [1,8]
   signatures by keys that are in the cache.  ref[j] is what query set
   for public_keys[j].  Returns 1, or 0 if a key was replaced meanwhile.
   Then results mean nothing. */

int
fd_ed25519_lane_cache_verify( fd_ed25519_lane_join_t *      join,
                              uchar const * const           msgs[],
                              ulong const                   msg_szs[],
                              uchar const * const           sigs[],
                              uchar const * const           public_keys[],
                              fd_ed25519_lane_ref_t const   ref[],
                              fd_sha512_t *                 shas[],
                              int                           results[],
                              ulong                         cnt );

#endif

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_ed25519_fd_ed25519_lane_cache_h */
