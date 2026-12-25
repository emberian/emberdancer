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
   its region table (fd_vm_trjitt.c).  If it does touch them it ends with
   an access violation, and fault is set: nothing of the run is to be
   used, and the transaction has to be run again with show set, where the
   balance counts as seen from the start.  System calls see it through
   fd_vm_mvcc_tls_access_hook, but for the lamports that a call to another
   program copies from and to the account.  A program that is interpreted
   counts as one that sees it. */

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
#define FD_EXEC_PAYER_TRACK_MAX (MAX_TX_ACCOUNT_LOCKS)

struct fd_vm;
typedef struct fd_vm fd_vm_t;

struct fd_exec_read_track {
  fd_acc_t const * acc;
  ulong            read_chunks;        /* 64-bit chunk mask of account.data bytes read */
  ulong            data_len;           /* initial data_len when registered */
  uchar            chunk_shift;        /* fd_wavestate_chunk_shift(data_len) */
  uchar            data_read_touched;  /* 1 iff any byte of account.data was read */
  uchar            lazy_opened;        /* 1 once scalar load trap opened region[1] */
  uchar            pad_[ 5 ];
};
typedef struct fd_exec_read_track fd_exec_read_track_t;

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
  uint             fault_mask; /* out: bitmask of slots that faulted in native code */
  ulong            start; /* out: the balance before the fee */
  ulong            least; /* out: the result stands for balances from least to most */
  ulong            most;

  ulong                extra_cnt;
  fd_exec_payer_room_t extra[ FD_EXEC_PAYER_EXTRA_MAX ];

  /* Per-transaction account.data read tracking (Tier-1 unread severing
     + Tier-3 64-bit read_chunks).  Indexed by txn account index. */
  ulong                 track_cnt;
  fd_exec_read_track_t  track[ FD_EXEC_PAYER_TRACK_MAX ];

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
}

/* fd_exec_payer_watch_extra registers an additional plain zero-data
   account (txn_idx > 0) for generalized Tier-2 [least, most] tracking. */

static inline void
fd_exec_payer_watch_extra( fd_acc_t const * acc,
                           ushort           txn_idx ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_LIKELY( !p || !acc || acc==p->acc || p->extra_cnt>=FD_EXEC_PAYER_EXTRA_MAX ) ) return;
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

static inline void
fd_exec_payer_track_init( fd_exec_payer_t *  p,
                          ulong              cnt,
                          fd_acc_t * const * accs ) {
  if( FD_LIKELY( !p ) ) return;
  ulong n = cnt<FD_EXEC_PAYER_TRACK_MAX ? cnt : FD_EXEC_PAYER_TRACK_MAX;
  p->track_cnt = n;
  for( ulong i=0UL; i<n; i++ ) {
    fd_acc_t const * a    = accs[ i ];
    ulong            dlen = a ? a->prior_data_len : 0UL;
    p->track[ i ].acc               = a;
    p->track[ i ].read_chunks       = 0UL;
    p->track[ i ].data_len          = dlen;
    p->track[ i ].chunk_shift       = (uchar)fd_wavestate_chunk_shift( dlen );
    p->track[ i ].data_read_touched = 0U;
    p->track[ i ].lazy_opened       = (uchar)( !dlen );
  }
}

static inline fd_exec_read_track_t *
fd_exec_payer_track_find( fd_exec_payer_t * p,
                          fd_acc_t const *  acc ) {
  if( FD_LIKELY( !p || !acc ) ) return NULL;
  for( ulong i=0UL; i<p->track_cnt; i++ ) {
    if( p->track[ i ].acc==acc ) return &p->track[ i ];
  }
  return NULL;
}

static inline void
fd_exec_payer_data_read_all( fd_acc_t const * acc ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_LIKELY( !p || !acc ) ) return;
  fd_exec_read_track_t * t = fd_exec_payer_track_find( p, acc );
  if( FD_LIKELY( t ) ) {
    t->data_read_touched = 1U;
    t->read_chunks       = ~0UL;
    t->lazy_opened       = 1U;
  }
}

static inline void
fd_exec_payer_data_read_range( fd_exec_payer_t * p,
                               fd_acc_t const *  acc,
                               ulong             off,
                               ulong             sz ) {
  if( FD_LIKELY( !p || !acc || !sz ) ) return;
  fd_exec_read_track_t * t = fd_exec_payer_track_find( p, acc );
  if( FD_LIKELY( t ) ) {
    t->data_read_touched = 1U;
    t->read_chunks      |= fd_wavestate_chunk_range_mask( off, sz, (uint)t->chunk_shift );
  }
}

static inline void
fd_exec_payer_data_lazy_open( fd_exec_payer_t * p,
                              fd_acc_t const *  acc ) {
  if( FD_LIKELY( !p || !acc ) ) return;
  fd_exec_read_track_t * t = fd_exec_payer_track_find( p, acc );
  if( FD_LIKELY( t ) ) {
    t->data_read_touched = 1U;
    t->read_chunks       = ~0UL;
    t->lazy_opened       = 1U;
  }
}

static inline int
fd_exec_payer_data_is_lazy( fd_exec_payer_t const * p,
                            fd_acc_t const *        acc ) {
  if( FD_LIKELY( !p || !acc ) ) return 0;
  for( ulong i=0UL; i<p->track_cnt; i++ ) {
    if( p->track[ i ].acc==acc ) return !p->track[ i ].lazy_opened;
  }
  return 0;
}

/* fd_exec_payer_vm_enter and _leave enclose the execution of a program
   that is watched. */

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
      if( FD_LIKELY( ti<p->track_cnt ) ) {
        p->track[ ti ].data_read_touched = 1U;
        p->track[ ti ].read_chunks       = ~0UL;
        p->track[ ti ].lazy_opened       = 1U;
      }
    }
  }
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_payer_h */
