#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_call_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_call_h

/* fd_exec_call runs single instructions on synthesized traces: a program that a
   transaction calls, or that another program calls, together with
   everything it calls in turn.

   fd_exec_fission keeps traces of whole transactions.  Most transactions
   that trade are not like any other as a whole, but made of parts that
   are: a router's route over three markets is new, the swap on each of
   them is not.  So this looks at every program right where the loader is
   about to run it.  By then the runtime has checked that the caller may
   make the call.  If a recorded trace holds, the accounts, compute units
   and return data become what they are after the call, and neither the
   program nor what it would have called is run.

     - A trace is recorded from an execution by the runtime, on a thread of
       its own, is proved by the library's checker to do what the programs
       do, and is used only after it gave what the runtime gave for that
       call: accounts, units, return data, and the number of calls.

     - One in EMBERDANCER_CALL_RECHECK (1024) calls on a trace is executed
       by the runtime as well, and what counts is the runtime's outcome.
       With EMBERDANCER_CALL_PATHS=verify all are, and a difference is
       fatal.

     - A lookup copies nothing.  A trace checks its guards on the
       accounts where they are, and one that holds writes the bytes it
       stores and no others, so an account that no byte of changes is
       not made ours to write, nor committed.

     - Recording takes a core some 25 ms, and that in the cache the block
       is executed from.  The recorder gets EMBERDANCER_CALL_DUTY (10) per
       cent of a core, and only calls that were timed and are worth it.

     - Many calls take less time than a lookup.  Both are timed for every
       kind of call, and there are lookups only where they have paid so
       far, apart from one call in 64.

     - The height in the stack is part of what a trace is for.  A call
       that would exceed the number of instructions a transaction may
       have, or that names a program that is on the stack already, is
       executed by the runtime.  So are programs of the deprecated
       loader, calls with a heap of more than 32 KiB, which programs are
       charged for, and everything while somebody wants the logs.

   Calls that create, close or resize an account have no traces, nor
   those that no account signs for.

   With EMBERDANCER_CALL_REPORT=1 the totals go to stderr at exit.

   Off by default (EMBERDANCER_CALL_PATHS=1).  Needs memory and a thread
   while it runs, so it is not for tiles in a sandbox. */

#include "context/fd_exec_instr_ctx.h"
#include "../progcache/fd_progcache_base.h"

#define FD_EXEC_CALL_OFF    (0)
#define FD_EXEC_CALL_ON     (1)
#define FD_EXEC_CALL_VERIFY (2)

/* Totals since process start.  Those by height: [0] for a transaction's
   own instructions, [1] for calls that programs make. */
struct fd_exec_call_stats {
  ulong seen [ 2 ];    /* programs that were about to run, but for those below one that is recorded or checked */
  ulong held [ 2 ];    /* of which: on a trace */
  ulong below;         /* calls that the programs on traces would have made */
  ulong units;         /* compute units of all on a trace */
  ulong checked;       /* of those on a trace: executed by the runtime as well */
  ulong contradicted;  /* ... with another outcome */
  ulong jobs;          /* calls handed to the recorder */
  ulong recorded;
  ulong unproved;      /* not recorded, because the checker does not accept the trace */
  ulong given_up;      /* not recorded for another reason */
  ulong published;     /* traces that gave what the runtime gave */
  ulong record_ns;
};
typedef struct fd_exec_call_stats fd_exec_call_stats_t;

FD_PROTOTYPES_BEGIN

extern int fd_exec_call_mode_private; /* -1: the environment was not looked at yet */

int
fd_exec_call_init_private( void );

static inline int
fd_exec_call_active( void ) {
  int mode = __atomic_load_n( &fd_exec_call_mode_private, __ATOMIC_RELAXED );
  return FD_UNLIKELY( mode<0 ) ? fd_exec_call_init_private() : mode;
}

/* fd_exec_call_set_mode overrides the environment.  With sync, a call
   that is recorded waits until its trace can be used: for tests. */

void
fd_exec_call_set_mode( int mode /* FD_EXEC_CALL_{OFF,ON,VERIFY} */,
                       int sync );

void
fd_exec_call_get_stats( fd_exec_call_stats_t * out );

/* fd_exec_call_wait_idle returns when all calls handed to the recorder
   so far are dealt with, for which it may use all of its core. */

void
fd_exec_call_wait_idle( void );

/* fd_exec_call_try does the work of fd_bpf_execute_vm_only and returns
   1, with *out_err what that would have returned, or returns 0 and has
   changed nothing. */

int
fd_exec_call_try( fd_exec_instr_ctx_t *           instr_ctx,
                  struct fd_progcache_rec const * cache_entry,
                  uchar                           is_deprecated,
                  int *                           out_err );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_call_h */
