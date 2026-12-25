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

/* Who saw the balance */
#define FD_EXEC_PAYER_SEEN_RUNTIME (1) /* the runtime or a native program */
#define FD_EXEC_PAYER_SEEN_SYSCALL (2)
#define FD_EXEC_PAYER_SEEN_INTERP  (4) /* a program that was interpreted */
#define FD_EXEC_PAYER_SEEN_PROGRAM (8) /* native code, in the run before */

#define FD_EXEC_PAYER_VM_MAX (16UL)    /* programs that call each other */

struct fd_vm;
typedef struct fd_vm fd_vm_t;

struct fd_exec_payer {
  fd_acc_t const * acc;   /* NULL until its balance is known */
  int              show;
  int              fault; /* out: run it again with show */
  int              seen;  /* out: FD_EXEC_PAYER_SEEN_*, for counting */
  ulong            start; /* out: the balance before the fee */
  ulong            least; /* out: the result stands for balances from least to most */
  ulong            most;

  /* Where the programs that are running have the balance */
  ulong            vm_cnt;
  struct {
    ulong haddr;  /* 0: this one has not got it */
    ulong vaddr;
    uint  region; /* of the input regions */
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
fd_exec_payer_end( void );

/* fd_exec_payer_of returns the run that is watched if acc is its fee
   payer, or NULL. */

static inline fd_exec_payer_t *
fd_exec_payer_of( fd_acc_t const * acc ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  return FD_LIKELY( !p || p->acc!=acc ) ? NULL : p;
}

/* fd_exec_payer_ask is to be called when it matters whether acc, which
   has now lamports, has at least x. */

static inline void
fd_exec_payer_ask( fd_acc_t const * acc,
                   ulong            now,
                   ulong            x ) {
  fd_exec_payer_t * p = fd_exec_payer_of( acc );
  if( FD_LIKELY( !p ) ) return;
  p->least = trjitt_early_least( p->least, p->start, now, x );
  p->most  = trjitt_early_most ( p->most,  p->start, now, x );
}

static inline void
fd_exec_payer_saw( fd_exec_payer_t * p,
                   int               who ) {
  p->least = p->most = p->start;
  p->seen |= who;
}

static inline void
fd_exec_payer_see( fd_acc_t const * acc ) {
  fd_exec_payer_t * p = fd_exec_payer_of( acc );
  if( FD_UNLIKELY( p ) ) fd_exec_payer_saw( p, FD_EXEC_PAYER_SEEN_RUNTIME );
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
  if( p->show ) fd_exec_payer_saw( p, FD_EXEC_PAYER_SEEN_PROGRAM );
}

/* fd_exec_payer_vm_enter and _leave enclose the execution of a program
   that is watched. */

void
fd_exec_payer_vm_enter( fd_exec_payer_t * p,
                        fd_vm_t const *   vm );

static inline void
fd_exec_payer_vm_leave( fd_exec_payer_t * p ) { p->vm_cnt--; }

/* fd_exec_payer_hidden returns whether the program that is running has
   the balance and has not seen it, and where. */

static inline int
fd_exec_payer_hidden( fd_exec_payer_t const * p,
                      uint *                  region,
                      ulong *                 vaddr ) {
  if( FD_LIKELY( !p || !p->vm_cnt || p->least==p->most || !p->vm[ p->vm_cnt-1UL ].haddr ) ) return 0;
  *region = p->vm[ p->vm_cnt-1UL ].region;
  *vaddr  = p->vm[ p->vm_cnt-1UL ].vaddr;
  return 1;
}

/* fd_exec_payer_interpreted is called before a program is interpreted. */

static inline void
fd_exec_payer_interpreted( void ) {
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_UNLIKELY( p && p->vm_cnt && p->vm[ p->vm_cnt-1UL ].haddr ) ) fd_exec_payer_saw( p, FD_EXEC_PAYER_SEEN_INTERP );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_payer_h */
