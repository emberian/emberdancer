/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_payer_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_payer_h

/* fd_exec_payer finds out what a transaction asks about the balance of
   its fee payer.

   One payer often sends many transactions in a row, and each of them
   lowers its balance by a fee.  A result that was computed before the
   transaction's turn (fd_exec_early) would hardly ever stand if that
   mattered.  It rarely does: the runtime asks whether there is enough,
   and what is left goes up or down with what there was.  So while such a
   run is watched, everything that looks at the balance says what it
   asks:

     fd_exec_payer_ask   is there at least x?  Every answer leaves a range
                         of balances that would have been answered alike
                         (trjitt_early_least, trjitt_early_most).
     fd_exec_payer_see   something saw the number.  Only this balance
                         will do.

   fd_borrowed_account_get_lamports sees.  Code that only asks has to say
   so (fd_borrowed_account_has_lamports).  A comparison that every balance
   answers alike, like two sums that both have it in them, says nothing.
   Lines of a program's log may have a balance in them, so logs must not
   be collected.

   A program finds the balance in its input.  Native code that touches
   these 8 bytes cannot be told from other code, so they are left out of
   its region table (fd_vm_trjitt.c).  If it does touch them the balance
   counts as seen from then on, it is put into the table, and the program
   goes on (fault_mask tells).  With a compiler library that cannot take
   up a load again the program ends with an access violation instead, and
   fault is set: nothing of the run is to be used, and the transaction has
   to be run again with show set, where the balance counts as seen from
   the start.  System calls see it through
   fd_vm_mvcc_tls_access_hook, but for the lamports that a call to another
   program copies from and to the account.  A program that is interpreted
   counts as one that sees it.

   A u64 inside the data of an account can have such a range as well, at
   any byte offset: the supply of a mint (36), the amount of a token
   account (64), fees withheld, any counter.  Who knows what it asks of
   such a word says so with fd_exec_payer_data_ask, changes it with
   fd_exec_payer_data_store, and says with fd_exec_payer_data_read_rest
   that it read the rest of the account.  Any other read of those bytes
   leaves only the value that was read, and so does a program that could
   write to the account: what it stores need not depend on what was
   there. */

#include "trjitt_early.h"
#include "../accdb/fd_accdb.h"
#include "../accdb/fd_wavestate.h"

/* Who saw the balance */
#define FD_EXEC_PAYER_SEEN_RUNTIME (1) /* the runtime or a native program */
#define FD_EXEC_PAYER_SEEN_SYSCALL (2)
#define FD_EXEC_PAYER_SEEN_INTERP  (4) /* a program that was interpreted */
#define FD_EXEC_PAYER_SEEN_PROGRAM (8) /* native code, in the run before */

#define FD_EXEC_PAYER_VM_MAX    (16UL) /* programs that call each other */
#define FD_EXEC_PAYER_EXTRA_MAX (7UL)  /* additional plain zero-data accounts watched per txn */
#define FD_EXEC_PAYER_ROOM_MAX  (1UL + FD_EXEC_PAYER_EXTRA_MAX)
#define FD_EXEC_PAYER_TRACK_MAX     (MAX_TX_ACCOUNT_LOCKS)
#define FD_EXEC_PAYER_TRACK_MAP_CNT (256UL)
FD_STATIC_ASSERT( FD_EXEC_PAYER_TRACK_MAX < UCHAR_MAX, payer_track_idx );
FD_STATIC_ASSERT( FD_EXEC_PAYER_TRACK_MAX*2UL <= FD_EXEC_PAYER_TRACK_MAP_CNT, payer_track_cap );

/* Words of account data that are watched per transaction, and how long
   an account may be to have any: the rest of its data is kept with the
   result and compared at the turn. */
#define FD_EXEC_PAYER_DATA_ROOM_MAX  (16UL)
FD_STATIC_ASSERT( FD_EXEC_PAYER_DATA_ROOM_MAX <= 16UL, payer_room_bits );
#define FD_EXEC_PAYER_DATA_ACCT_MAX  (4096UL)
#define FD_EXEC_PAYER_LAZY_STEP_MAX  (8U)

/* The VM shows a program an account chunk by chunk, as it loads and
   stores, if chunks have at least 1<<FD_EXEC_PAYER_VM_SHIFT_MIN bytes:
   they have to be longer than the 7 bytes that a load may reach past the
   chunk it starts in.  These are accounts of more than 512 bytes.  Of
   smaller ones a prefix is opened for loads, and all of it at the first
   store.  A program that asks for more than FD_EXEC_PAYER_CHUNK_STEP_MAX
   times gets to see the rest at once. */
#define FD_EXEC_PAYER_VM_SHIFT_MIN   (4U)
#define FD_EXEC_PAYER_CHUNK_STEP_MAX (4U)

struct fd_vm;
typedef struct fd_vm fd_vm_t;

struct fd_exec_read_track {
  fd_acc_t const * acc;
  ulong            read_chunks;        /* 64-bit chunk mask of account.data bytes read */
  ulong            open_chunks;        /* those of them that native code may load from without asking.  A syscall
                                          that reads a part of a chunk does not open it: nobody would know what
                                          else of it is loaded (see read_lo and the data rooms) */
  ulong            data_len;           /* initial data_len when registered */
  uchar            chunk_shift;        /* fd_wavestate_chunk_shift(data_len) */
  uchar            data_read_touched;  /* 1 iff any byte of account.data was read */
  uchar            lazy_opened;        /* 1 once scalar load trap opened region[1] */
  uchar            read_rest;          /* 1 once fd_exec_payer_data_read_rest was called */
  uchar            read_except;        /* 1 once fd_exec_payer_data_read_except marked complement chunks */
  uchar            lazy_steps;         /* times that LAZY_READ opened more so far */
  ushort           lazy_open_len;      /* prefix [0, lazy_open_len) open when !lazy_opened */
  ulong            read_lo;            /* reads that name no word are in [read_lo,read_hi) */
  ulong            read_hi;
};
typedef struct fd_exec_read_track fd_exec_read_track_t;

struct fd_exec_payer_data_room {
  uchar track; /* index of the account in the transaction */
  uchar seen;  /* only start will do */
  uchar pad_[ 2 ];
  uint  off;   /* of the word in the account's data */
  ulong start; /* what the word was before the transaction */
  ulong least;
  ulong most;
  ulong left;  /* what fd_exec_payer_data_store left there */
};
typedef struct fd_exec_payer_data_room fd_exec_payer_data_room_t;

struct fd_exec_payer_room {
  fd_acc_t const * acc;
  ushort           txn_idx;
  uchar            pad_[ 2 ];
  int              seen;
  ulong            start;
  ulong            least;
  ulong            most;
};
typedef struct fd_exec_payer_room fd_exec_payer_room_t;

struct fd_exec_payer {
  fd_acc_t const * acc;   /* NULL until its balance is known (slot 0: fee payer) */
  int              show;
  int              fault; /* out: run it again with show_mask updated */
  int              seen;  /* out: FD_EXEC_PAYER_SEEN_*, for counting (slot 0) */
  uint             show_mask;  /* bit 0 = payer, bit (1+e) = extra[e] */
  uint             fault_mask; /* out: bitmask of slots that native code touched while they were hidden */
  uchar            ws_chunks_ok; /* 1 iff WaveState exact chunk tracking backs this run */
  uchar            track_alias;  /* duplicate pointers use the first matching track */
  uchar            lazy_min_shift; /* 0 = all (default), k in [1..63] = writable >= (1<<k), >=64 = none */
  uchar            pad_ws_[ 5 ];
  ulong            start; /* out: the balance before the fee */
  ulong            least; /* out: the result stands for balances from least to most */
  ulong            most;

  /* Accounts, by index in the transaction, whose balance nobody will change
     before the turn, as far as is known.  There is nothing to gain from
     watching what is asked about them.  To be set after begin. */
  ulong                still[ (MAX_TX_ACCOUNT_LOCKS+63UL)/64UL ];

  ulong                extra_cnt;
  fd_exec_payer_room_t extra[ FD_EXEC_PAYER_EXTRA_MAX ];

  /* Per-transaction account.data read tracking (Tier-1 unread severing
     + Tier-3 64-bit read_chunks).  Indexed by txn account index. */
  ulong                 track_cnt;
  fd_exec_read_track_t  track[ FD_EXEC_PAYER_TRACK_MAX ];
  uchar                 track_map[ FD_EXEC_PAYER_TRACK_MAP_CNT ]; /* first index + 1, zero if empty */
  ushort                room_bits[ FD_EXEC_PAYER_TRACK_MAX ];    /* bit e names data_room[e] */

  ulong                     data_room_cnt;
  fd_exec_payer_data_room_t data_room[ FD_EXEC_PAYER_DATA_ROOM_MAX ];

  /* Where the programs that are running have watched balances and
     region[1] account.data regions */
  ulong            vm_cnt;
  struct {
    fd_vm_t const * vm;
    uint  cnt;
    uint  slot  [ FD_EXEC_PAYER_ROOM_MAX ];
    uint  region[ FD_EXEC_PAYER_ROOM_MAX ];
    ulong haddr [ FD_EXEC_PAYER_ROOM_MAX ];
    ulong vaddr [ FD_EXEC_PAYER_ROOM_MAX ];
    uint  data_cnt;
    uint  data_region[ FD_EXEC_PAYER_TRACK_MAX ];
    uchar data_track [ FD_EXEC_PAYER_TRACK_MAX ];
  } vm[ FD_EXEC_PAYER_VM_MAX ];
};
typedef struct fd_exec_payer fd_exec_payer_t;

FD_PROTOTYPES_BEGIN

/* The run that is watched on this thread, or NULL */
extern FD_TL fd_exec_payer_t * fd_exec_payer_tls;

/* fd_exec_payer_begin watches the next transaction on this thread, until
   fd_exec_payer_end.  The room is in payer then.  It is for all of the
   transaction, also if it failed and only the fee is taken.  If the
   transaction got no further than to be loaded, there is no room: least
   is above most. */

void
fd_exec_payer_begin( fd_exec_payer_t * payer,
                     int               show );

void
fd_exec_payer_begin_mask( fd_exec_payer_t * payer,
                          uint              show_mask );

void
fd_exec_payer_end( void );

/* fd_exec_payer_of returns the run that is watched if acc is its fee
   payer, or NULL. */

static inline fd_exec_payer_t *
fd_exec_payer_of( fd_acc_t const * acc ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  return FD_LIKELY( !p || p->acc!=acc ) ? NULL : p;
}

static inline void
fd_exec_payer_saw( fd_exec_payer_t * p,
                   int               who ) {
  p->least = p->most = p->start;
  p->seen |= who;
}

static inline void
fd_exec_payer_saw_slot( fd_exec_payer_t * p,
                        uint              slot,
                        int               who ) {
  if( FD_LIKELY( !slot ) ) {
    fd_exec_payer_saw( p, who );
  } else {
    ulong e = (ulong)( slot-1U );
    if( FD_LIKELY( e<p->extra_cnt ) ) {
      p->extra[ e ].least = p->extra[ e ].most = p->extra[ e ].start;
      p->extra[ e ].seen |= who;
    }
  }
}

/* fd_exec_payer_ask is to be called when it matters whether acc, which
   has now lamports, has at least x. */

static inline void
fd_exec_payer_ask( fd_acc_t const * acc,
                   ulong            now,
                   ulong            x ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_LIKELY( !p ) ) return;
  if( p->acc==acc ) {
    p->least = trjitt_early_least( p->least, p->start, now, x );
    p->most  = trjitt_early_most ( p->most,  p->start, now, x );
    return;
  }
  for( ulong e=0UL; e<p->extra_cnt; e++ ) {
    if( p->extra[ e ].acc==acc ) {
      p->extra[ e ].least = trjitt_early_least( p->extra[ e ].least, p->extra[ e ].start, now, x );
      p->extra[ e ].most  = trjitt_early_most ( p->extra[ e ].most,  p->extra[ e ].start, now, x );
      return;
    }
  }
}

static inline void
fd_exec_payer_see( fd_acc_t const * acc ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_LIKELY( !p ) ) return;
  if( p->acc==acc ) {
    fd_exec_payer_saw( p, FD_EXEC_PAYER_SEEN_RUNTIME );
    return;
  }
  for( ulong e=0UL; e<p->extra_cnt; e++ ) {
    if( p->extra[ e ].acc==acc ) {
      fd_exec_payer_saw_slot( p, (uint)( e+1UL ), FD_EXEC_PAYER_SEEN_RUNTIME );
      return;
    }
  }
}

/* fd_exec_payer_watch is called with the fee payer before anything is
   asked about its balance. */

static inline void
fd_exec_payer_watch( fd_acc_t const * acc ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_LIKELY( !p ) ) return;
  p->acc   = acc;
  p->start = acc->lamports;
  p->least = 0UL;
  p->most  = ULONG_MAX;
  if( p->show_mask & 1U ) fd_exec_payer_saw( p, FD_EXEC_PAYER_SEEN_PROGRAM );
  if( p->still[ 0 ] & 1UL ) p->least = p->most = p->start;
}

/* fd_exec_payer_watch_extra registers an additional plain zero-data
   account (txn_idx > 0) for generalized Tier-2 [least, most] tracking. */

static inline void
fd_exec_payer_watch_extra( fd_acc_t const * acc,
                           ushort           txn_idx ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_LIKELY( !p || !acc || acc==p->acc || p->extra_cnt>=FD_EXEC_PAYER_EXTRA_MAX ) ) return;
  if( ( p->still[ txn_idx/64UL ]>>( txn_idx%64UL ) ) & 1UL ) return; /* its balance is compared as it is */
  for( ulong e=0UL; e<p->extra_cnt; e++ ) if( FD_UNLIKELY( p->extra[ e ].acc==acc ) ) return;
  ulong e = p->extra_cnt++;
  p->extra[ e ].acc     = acc;
  p->extra[ e ].txn_idx = txn_idx;
  p->extra[ e ].seen    = 0;
  p->extra[ e ].start   = acc->lamports;
  p->extra[ e ].least   = 0UL;
  p->extra[ e ].most    = ULONG_MAX;
  if( ( p->show_mask>>( e+1UL ) ) & 1U ) {
    fd_exec_payer_saw_slot( p, (uint)( e+1UL ), FD_EXEC_PAYER_SEEN_PROGRAM );
  }
}

/* Per-account data read tracking helpers */

/* First matching or empty slot.  There are no deletions and at most
   half the slots are occupied. */
static inline ulong
fd_exec_payer_track_slot( fd_exec_payer_t const * p,
                          fd_acc_t const *        acc ) {
  ulong mask = FD_EXEC_PAYER_TRACK_MAP_CNT-1UL;
  ulong slot = fd_ulong_hash( (ulong)acc>>3 ) & mask;
  while( p->track_map[ slot ] && p->track[ p->track_map[ slot ]-1UL ].acc!=acc ) slot = ( slot+1UL ) & mask;
  return slot;
}

/* track_map is initialized only for non-empty transactions. */
static inline ulong
fd_exec_payer_track_idx( fd_exec_payer_t const * p,
                         fd_acc_t const *        acc ) {
  if( FD_UNLIKELY( !p || !acc || !p->track_cnt ) ) return ULONG_MAX;
  return (ulong)p->track_map[ fd_exec_payer_track_slot( p, acc ) ]-1UL;
}

/* For an instruction account, the transaction index normally identifies
   the track directly.  Preserve first-match semantics for aliased inputs. */
static inline ulong
fd_exec_payer_track_idx_hint( fd_exec_payer_t const * p,
                              fd_acc_t const *        acc,
                              ulong                   ti ) {
  if( FD_LIKELY( p && acc && ti<p->track_cnt && !p->track_alias && p->track[ ti ].acc==acc ) ) return ti;
  return fd_exec_payer_track_idx( p, acc );
}

static inline void
fd_exec_payer_track_init( fd_exec_payer_t *  p,
                          ulong              cnt,
                          fd_acc_t * const * accs ) {
  if( FD_LIKELY( !p ) ) return;
  ulong n = cnt<FD_EXEC_PAYER_TRACK_MAX ? cnt : FD_EXEC_PAYER_TRACK_MAX;
  p->track_cnt     = n;
  p->track_alias   = 0U;
  p->data_room_cnt = 0UL;
  if( FD_UNLIKELY( !n ) ) return;
  memset( p->track_map, 0, sizeof(p->track_map) );
  memset( p->room_bits, 0, n*sizeof(ushort) );
  for( ulong i=0UL; i<n; i++ ) {
    fd_acc_t const * a    = accs[ i ];
    ulong            dlen = a ? a->prior_data_len : 0UL;
    p->track[ i ].acc               = a;
    p->track[ i ].read_chunks       = 0UL;
    p->track[ i ].open_chunks       = 0UL;
    p->track[ i ].data_len          = dlen;
    p->track[ i ].chunk_shift       = (uchar)fd_wavestate_chunk_shift( dlen );
    p->track[ i ].data_read_touched = 0U;
    p->track[ i ].lazy_opened       = (uchar)( !dlen );
    p->track[ i ].read_rest         = 0U;
    p->track[ i ].read_except       = 0U;
    p->track[ i ].lazy_steps        = 0U;
    p->track[ i ].lazy_open_len     = 0U;
    p->track[ i ].read_lo           = ULONG_MAX;
    p->track[ i ].read_hi           = 0UL;
    if( FD_LIKELY( a ) ) {
      ulong slot = fd_exec_payer_track_slot( p, a );
      if( FD_LIKELY( !p->track_map[ slot ] ) ) p->track_map[ slot ] = (uchar)( i+1UL );
      else                                     p->track_alias = 1U;
    }
  }
}

/* fd_exec_payer_track_saw is called when bytes [lo,hi) of account ti
   were seen, or may have been stored to, by something that says no more
   about it. */

static inline void
fd_exec_payer_track_saw( fd_exec_payer_t * p,
                         ulong             ti,
                         ulong             lo,
                         ulong             hi ) {
  fd_exec_read_track_t * t = &p->track[ ti ];
  t->read_lo = fd_ulong_min( t->read_lo, lo );
  t->read_hi = fd_ulong_max( t->read_hi, hi );
  for( uint bits=p->room_bits[ ti ]; bits; bits &= bits-1U ) {
    uint e = (uint)fd_uint_find_lsb( bits );
    fd_exec_payer_data_room_t * r = &p->data_room[ e ];
    if( FD_LIKELY( hi<=(ulong)r->off || (ulong)r->off+8UL<=lo ) ) continue;
    r->least = r->most = r->start;
    r->seen  = 1U;
  }
}

/* fd_exec_payer_track_opaque marks all of account ti as read */

static inline void
fd_exec_payer_track_opaque( fd_exec_payer_t * p,
                            ulong             ti ) {
  p->track[ ti ].data_read_touched = 1U;
  p->track[ ti ].read_chunks       = ~0UL;
  p->track[ ti ].open_chunks       = ~0UL;
  p->track[ ti ].lazy_opened       = 1U;
  p->track[ ti ].lazy_open_len     = (ushort)fd_ulong_min( p->track[ ti ].data_len, (ulong)USHRT_MAX );
  fd_exec_payer_track_saw( p, ti, 0UL, ULONG_MAX );
}

/* fd_exec_payer_track_range marks bytes [off,off+sz) of account ti as
   read */

static inline void
fd_exec_payer_track_range( fd_exec_payer_t * p,
                           ulong             ti,
                           ulong             off,
                           ulong             sz ) {
  p->track[ ti ].data_read_touched = 1U;
  p->track[ ti ].read_chunks      |= fd_wavestate_chunk_range_mask( off, sz, (uint)p->track[ ti ].chunk_shift );
  fd_exec_payer_track_saw( p, ti, off, fd_ulong_sat_add( off, sz ) );
}

static inline fd_exec_read_track_t *
fd_exec_payer_track_find( fd_exec_payer_t * p,
                          fd_acc_t const *  acc ) {
  ulong ti = fd_exec_payer_track_idx( p, acc );
  return ti==ULONG_MAX ? NULL : &p->track[ ti ];
}

static inline void
fd_exec_payer_data_read_all( fd_acc_t const * acc ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_LIKELY( !p || !acc ) ) return;
  fd_exec_read_track_t * t = fd_exec_payer_track_find( p, acc );
  if( FD_LIKELY( t ) ) fd_exec_payer_track_opaque( p, (ulong)( t-p->track ) );
}

static inline void
fd_exec_payer_data_read_range( fd_exec_payer_t * p,
                               fd_acc_t const *  acc,
                               ulong             off,
                               ulong             sz ) {
  if( FD_LIKELY( !p || !acc || !sz ) ) return;
  fd_exec_read_track_t * t = fd_exec_payer_track_find( p, acc );
  if( FD_LIKELY( t ) ) fd_exec_payer_track_range( p, (ulong)( t-p->track ), off, sz );
}

static inline void
fd_exec_payer_data_lazy_open( fd_exec_payer_t * p,
                              fd_acc_t const *  acc ) {
  if( FD_LIKELY( !p || !acc ) ) return;
  fd_exec_read_track_t * t = fd_exec_payer_track_find( p, acc );
  if( FD_LIKELY( t ) ) fd_exec_payer_track_opaque( p, (ulong)( t-p->track ) );
}

/* fd_exec_payer_data_chunked returns whether the account is opened chunk
   by chunk, and not all of it is open for sure */

static inline int
fd_exec_payer_data_chunked( fd_exec_read_track_t const * t ) {
  return !t->lazy_opened && t->chunk_shift>=FD_EXEC_PAYER_VM_SHIFT_MIN;
}

/* fd_exec_payer_data_lazy_len returns the currently open readable prefix
   length of acc's data region for TRJITT_EXT_REGION_LAZY_READ: full_len
   once opened (or untracked), else what is open from the start on. */

static inline uint
fd_exec_payer_data_lazy_len_idx( fd_exec_payer_t const * p,
                                 ulong                   ti,
                                 uint                    full_len ) {
  if( FD_UNLIKELY( ti==ULONG_MAX ) ) return full_len;
  fd_exec_read_track_t const * t = &p->track[ ti ];
  if( fd_exec_payer_data_chunked( t ) ) {
    uint  shift = (uint)t->chunk_shift;
    ulong shut  = fd_wavestate_chunk_range_mask( 0UL, (ulong)full_len, shift ) & ~t->open_chunks;
    return shut ? (uint)fd_ulong_min( (ulong)fd_ulong_find_lsb( shut )<<shift, (ulong)full_len ) : full_len;
  }
  return t->lazy_opened ? full_len : fd_uint_min( (uint)t->lazy_open_len, full_len );
}

static inline uint
fd_exec_payer_data_lazy_len( fd_exec_payer_t const * p,
                             fd_acc_t const *        acc,
                             uint                    full_len ) {
  return fd_exec_payer_data_lazy_len_idx( p, fd_exec_payer_track_idx( p, acc ), full_len );
}

/* fd_exec_payer_data_lazy_step advances the progressive LAZY_READ prefix
   for a scalar load ending at end_off (aligned up to 4 bytes, matching
   WaveState's 4 B minimum chunk granularity for <= 256 B accounts so
   outer-router reads of mint [0..32) + owner [32..64) or mint_authority
   [0..36) leave token amount [64..72) and mint supply [36..44) guarded
   and unpoisoned).  After FD_EXEC_PAYER_LAZY_STEP_MAX steps, or when the
   load reaches data_len or the account exceeds FD_EXEC_PAYER_DATA_ACCT_MAX,
   promotes to opaque full-region open. */

static inline void
fd_exec_payer_data_lazy_step_idx( fd_exec_payer_t * p,
                                  ulong             ti,
                                  ulong             end_off ) {
  fd_exec_read_track_t * t = &p->track[ ti ];
  if( FD_UNLIKELY( t->lazy_opened ) ) return;
  if( FD_LIKELY( t->data_len<=FD_EXEC_PAYER_DATA_ACCT_MAX && end_off<t->data_len ) ) {
    ulong hi = fd_ulong_min( t->data_len, fd_ulong_align_up( end_off, 4UL ) );
    if( FD_LIKELY( hi<t->data_len ) ) {
      if( FD_UNLIKELY( hi<=(ulong)t->lazy_open_len ) ) return;
      if( FD_LIKELY( t->lazy_steps<FD_EXEC_PAYER_LAZY_STEP_MAX ) ) {
        t->lazy_steps++;
        t->lazy_open_len = (ushort)hi;
        fd_exec_payer_track_range( p, ti, 0UL, (ulong)t->lazy_open_len );
        return;
      }
    }
  }
  fd_exec_payer_track_opaque( p, ti );
}

static inline void
fd_exec_payer_data_lazy_step( fd_exec_payer_t * p,
                              fd_acc_t const *  acc,
                              ulong             end_off ) {
  ulong ti = fd_exec_payer_track_idx( p, acc );
  if( FD_LIKELY( ti!=ULONG_MAX ) ) fd_exec_payer_data_lazy_step_idx( p, ti, end_off );
}

/* fd_exec_payer_data_lazy_load opens at least the sz bytes at off of
   acc's data for loads, sz>0: the chunks they are in and no others, or
   what fd_exec_payer_data_lazy_step does if chunks are too small. */

static inline void
fd_exec_payer_data_lazy_load_idx( fd_exec_payer_t * p,
                                  ulong             ti,
                                  ulong             off,
                                  ulong             sz ) {
  if( FD_UNLIKELY( ti==ULONG_MAX ) ) return;
  fd_exec_read_track_t * t = &p->track[ ti ];
  if( FD_UNLIKELY( t->lazy_opened ) ) return;
  if( !fd_exec_payer_data_chunked( t ) ) { fd_exec_payer_data_lazy_step_idx( p, ti, off+sz ); return; }
  uint  shift = (uint)t->chunk_shift;
  ulong mask  = fd_wavestate_chunk_range_mask( off, sz, shift );
  if( FD_UNLIKELY( !( mask & ~t->open_chunks ) ) ) return;
  if( FD_UNLIKELY( t->lazy_steps>=FD_EXEC_PAYER_CHUNK_STEP_MAX ) ) { fd_exec_payer_track_opaque( p, ti ); return; }
  t->lazy_steps++;
  t->open_chunks |= mask;
  /* All of the chunks count as read.  The last one has no end. */
  ulong lo = (ulong)fd_ulong_find_lsb( mask )<<shift;
  ulong hi = mask>>63 ? ULONG_MAX : ( (ulong)fd_ulong_find_msb( mask )+1UL )<<shift;
  fd_exec_payer_track_range( p, ti, lo, hi-lo );
}

static inline void
fd_exec_payer_data_lazy_load( fd_exec_payer_t * p,
                              fd_acc_t const *  acc,
                              ulong             off,
                              ulong             sz ) {
  fd_exec_payer_data_lazy_load_idx( p, fd_exec_payer_track_idx( p, acc ), off, sz );
}

/* fd_exec_payer_data_room returns the room of the u64 at byte offset off
   of the data of acc, or NULL if it has none: nothing is watched, the
   account is too long, or somebody saw the word or could have written
   it before. */

static inline fd_exec_payer_data_room_t *
fd_exec_payer_data_room( fd_acc_t const * acc,
                         ulong            off ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_LIKELY( !p ) ) return NULL;
  fd_exec_read_track_t const * t = fd_exec_payer_track_find( p, acc );
  if( FD_UNLIKELY( !t ) ) return NULL;
  ulong ti   = (ulong)( t-p->track );
  int   over = 0;
  for( uint bits=p->room_bits[ ti ]; bits; bits &= bits-1U ) {
    uint e = (uint)fd_uint_find_lsb( bits );
    fd_exec_payer_data_room_t * r = &p->data_room[ e ];
    if( (ulong)r->off==off ) return r;
    over |= ( off<(ulong)r->off+8UL ) & ( (ulong)r->off<off+8UL );
  }
  if( FD_UNLIKELY( over || p->data_room_cnt>=FD_EXEC_PAYER_DATA_ROOM_MAX ) ) return NULL;
  if( FD_UNLIKELY( !acc->lamports || !acc->prior_data || acc->data_len!=t->data_len || t->data_len>FD_EXEC_PAYER_DATA_ACCT_MAX ) ) return NULL;
  if( FD_UNLIKELY( off>t->data_len || t->data_len-off<8UL ) ) return NULL;
  if( FD_UNLIKELY( t->read_lo<off+8UL && off<t->read_hi ) ) return NULL;
  if( FD_UNLIKELY( t->read_except &&
                   ( t->read_chunks & fd_wavestate_chunk_range_mask( off, 8UL, (uint)t->chunk_shift ) ) ) ) return NULL;
  ulong start = FD_LOAD( ulong, (uchar const *)acc->prior_data+off );
  if( FD_UNLIKELY( FD_LOAD( ulong, acc->data+off )!=start ) ) return NULL;
  ulong e = p->data_room_cnt++;
  p->room_bits[ ti ] |= (ushort)( 1U<<e );
  fd_exec_payer_data_room_t * r = &p->data_room[ e ];
  r->track = (uchar)ti;
  r->seen  = 0U;
  r->off   = (uint)off;
  r->start = start;
  r->least = 0UL;
  r->most  = ULONG_MAX;
  r->left  = start;
  return r;
}

/* fd_exec_payer_data_ask is to be called when it matters whether the
   word has now at least x.  Whether d>0 can be added to it is the
   question x = 0-d.  With x==0 it says that the word is there and that
   nothing depends on it. */

static inline void
fd_exec_payer_data_ask( fd_acc_t const * acc,
                        ulong            off,
                        ulong            x ) {
  if( FD_LIKELY( !fd_exec_payer_tls ) ) return;
  fd_exec_payer_data_room_t * r = fd_exec_payer_data_room( acc, off );
  if( FD_UNLIKELY( !r ) ) { fd_exec_payer_data_read_range( fd_exec_payer_tls, acc, off, 8UL ); return; }
  if( FD_UNLIKELY( r->seen ) ) return;
  ulong now = FD_LOAD( ulong, acc->data+off );
  r->least = trjitt_early_least( r->least, r->start, now, x );
  r->most  = trjitt_early_most ( r->most,  r->start, now, x );
}

/* fd_exec_payer_data_store stores v, which has to be what was in the
   word and as much more or less as does not depend on it.  The word was
   asked about before, and the data is the transaction's own. */

static inline void
fd_exec_payer_data_store( fd_acc_t * acc,
                          ulong      off,
                          ulong      v ) {
  FD_STORE( ulong, acc->data+off, v );
  if( FD_LIKELY( !fd_exec_payer_tls ) ) return;
  fd_exec_payer_data_room_t * r = fd_exec_payer_data_room( acc, off );
  if( FD_LIKELY( r ) ) r->left = v;
}

/* fd_exec_payer_data_read_rest says that all of the account was read but
   for the words that were asked about. */

static inline void
fd_exec_payer_data_read_rest( fd_acc_t const * acc ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_LIKELY( !p ) ) return;
  fd_exec_read_track_t * t = fd_exec_payer_track_find( p, acc );
  if( FD_UNLIKELY( !t ) ) return;
  t->data_read_touched = 1U;
  t->read_rest         = 1U;
}

/* fd_exec_payer_data_read_except says that all of acc was read except
   the ignored byte range [skip_off, skip_off+skip_sz), on which nothing
   depended and to which nothing is stored (e.g. a Mint's supply during
   TransferChecked / InitializeAccount3 / GetAccountDataSize).  When
   WaveState backs acc and the skipped range aligns cleanly to WaveState
   chunks, marks only the complement chunks in read_chunks (0 data_room
   slots, 0 prior_data copies, O(1) Tier-3 validation).  Otherwise falls
   back to a data_room (for 8-byte words) or opaque read_all. */

static inline void
fd_exec_payer_data_read_except( fd_acc_t const * acc,
                                ulong            skip_off,
                                ulong            skip_sz ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_LIKELY( !p || !acc ) ) return;
  fd_exec_read_track_t * t = fd_exec_payer_track_find( p, acc );
  if( FD_UNLIKELY( !t ) ) return;
  ulong dlen  = t->data_len;
  uint  shift = (uint)t->chunk_shift;
  ulong cmask = ( 1UL << shift ) - 1UL;
  int   exact = p->ws_chunks_ok && acc->_rec!=FD_WAVESTATE_REC_NULL &&
                dlen>0UL && dlen<=( 64UL << shift ) &&
                skip_off<=dlen && skip_sz<=dlen-skip_off &&
                ( ( skip_off & cmask )==0UL ) &&
                ( ( ( skip_off+skip_sz ) & cmask )==0UL );
  if( FD_LIKELY( exact ) ) {
    ulong all_chunks  = fd_wavestate_chunk_range_mask( 0UL, dlen, shift );
    ulong skip_chunks = fd_wavestate_chunk_range_mask( skip_off, skip_sz, shift );
    t->data_read_touched = 1U;
    t->read_except       = 1U;
    t->read_chunks      |= ( all_chunks & ~skip_chunks );
    ulong ti = (ulong)( t-p->track );
    for( uint bits=p->room_bits[ ti ]; bits; bits &= bits-1U ) {
      uint e = (uint)fd_uint_find_lsb( bits );
      fd_exec_payer_data_room_t * r = &p->data_room[ e ];
      if( (ulong)r->off<skip_off || (ulong)r->off+8UL>skip_off+skip_sz ) {
        r->least = r->most = r->start;
        r->seen  = 1U;
      }
    }
    return;
  }
  if( skip_sz==8UL ) {
    fd_exec_payer_data_ask( acc, skip_off, 0UL );
    fd_exec_payer_data_read_rest( acc );
  } else {
    fd_exec_payer_track_opaque( p, (ulong)( t-p->track ) );
  }
}

static inline int
fd_exec_payer_data_is_lazy( fd_exec_payer_t const * p,
                            fd_acc_t const *        acc ) {
  ulong ti = fd_exec_payer_track_idx( p, acc );
  return ti!=ULONG_MAX && !p->track[ ti ].lazy_opened;
}

/* fd_exec_payer_vm_enter and _leave enclose the execution of a program
   that is watched.  _enter has to come before the program's memory map
   is made: it gives up on tracking the stores to small accounts. */

void
fd_exec_payer_vm_enter( fd_exec_payer_t * p,
                        fd_vm_t const *   vm );

void
fd_exec_payer_vm_leave( fd_exec_payer_t * p );

static inline int
fd_exec_payer_slot_hidden( fd_exec_payer_t const * p,
                           uint                    slot ) {
  if( !slot ) return p->least!=p->most;
  ulong e = (ulong)( slot-1U );
  return e<p->extra_cnt && p->extra[ e ].least!=p->extra[ e ].most;
}

/* fd_exec_payer_hidden returns whether the program that is running has
   the fee payer's balance hidden, and where (legacy single-hole helper). */

static inline int
fd_exec_payer_hidden( fd_exec_payer_t const * p,
                      uint *                  region,
                      ulong *                 vaddr ) {
  if( FD_LIKELY( !p || !p->vm_cnt ) ) return 0;
  ulong k = p->vm_cnt-1UL;
  for( uint i=0U; i<p->vm[ k ].cnt; i++ ) {
    if( p->vm[ k ].slot[ i ]==0U && fd_exec_payer_slot_hidden( p, 0U ) ) {
      *region = p->vm[ k ].region[ i ];
      *vaddr  = p->vm[ k ].vaddr [ i ];
      return 1;
    }
  }
  return 0;
}

/* fd_exec_payer_hidden_all populates all hidden watched balance holes in
   the active VM frame, sorted by ascending vaddr.  Returns the count. */

static inline uint
fd_exec_payer_hidden_all( fd_exec_payer_t const * p,
                          uint                    region[ FD_EXEC_PAYER_ROOM_MAX ],
                          ulong                   vaddr [ FD_EXEC_PAYER_ROOM_MAX ],
                          uint                    slot  [ FD_EXEC_PAYER_ROOM_MAX ] ) {
  if( FD_LIKELY( !p || !p->vm_cnt ) ) return 0U;
  ulong k   = p->vm_cnt-1UL;
  uint  cnt = 0U;
  for( uint i=0U; i<p->vm[ k ].cnt; i++ ) {
    uint s = p->vm[ k ].slot[ i ];
    if( !fd_exec_payer_slot_hidden( p, s ) ) continue;
    uint  r = p->vm[ k ].region[ i ];
    ulong v = p->vm[ k ].vaddr [ i ];
    uint  pos = cnt++;
    while( pos>0U && vaddr[ pos-1U ]>v ) {
      region[ pos ] = region[ pos-1U ];
      vaddr [ pos ] = vaddr [ pos-1U ];
      slot  [ pos ] = slot  [ pos-1U ];
      pos--;
    }
    region[ pos ] = r;
    vaddr [ pos ] = v;
    slot  [ pos ] = s;
  }
  return cnt;
}

/* fd_exec_payer_interpreted is called before a program is interpreted. */

static inline void
fd_exec_payer_interpreted( void ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_UNLIKELY( p && p->vm_cnt ) ) {
    ulong k = p->vm_cnt-1UL;
    for( uint i=0U; i<p->vm[ k ].cnt; i++ ) {
      fd_exec_payer_saw_slot( p, p->vm[ k ].slot[ i ], FD_EXEC_PAYER_SEEN_INTERP );
    }
    for( uint d=0U; d<p->vm[ k ].data_cnt; d++ ) {
      uchar ti = p->vm[ k ].data_track[ d ];
      if( FD_LIKELY( ti<p->track_cnt ) ) fd_exec_payer_track_opaque( p, ti );
    }
  }
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_payer_h */
