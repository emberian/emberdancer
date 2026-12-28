#ifndef HEADER_fd_src_flamenco_vm_fd_vm_call_h
#define HEADER_fd_src_flamenco_vm_fd_vm_call_h

/* fd_vm_call executes an instruction of a program in one function: it
   finds the program, writes its input, runs it and takes over what it
   changed.  It is for the regular case: a program of loader v2 or v3
   that is in the program cache.  fd_execute_instr is the reference: it
   does the same in its steps, and whatever this does not take. */

#include "../fd_flamenco_base.h"
#include "../runtime/fd_runtime.h"

#define FD_VM_CALL_OFF    (0)
#define FD_VM_CALL_ON     (1)
#define FD_VM_CALL_VERIFY (2) /* everything is made both ways and has to come to the same */

/* Why fd_vm_call left an instruction to the reference */
#define FD_VM_CALL_LEFT_WATCHED (0) /* somebody watches, or lends accounts                       */
#define FD_VM_CALL_LEFT_BUILTIN (1) /* a program of the runtime, or an account that is no program */
#define FD_VM_CALL_LEFT_STACK   (2) /* one of the instruction stack's checks fails               */
#define FD_VM_CALL_LEFT_ACCOUNT (3) /* an account is missing or borrowed                         */
#define FD_VM_CALL_LEFT_HEAP    (4) /* too large, or too few units for it                        */
#define FD_VM_CALL_LEFT_SYSVAR  (5) /* the instructions sysvar                                   */
#define FD_VM_CALL_LEFT_PROGRAM (6) /* not deployed, not in the cache, or it may change          */
#define FD_VM_CALL_LEFT_CNT     (7)

/* Of this thread, for tests */
struct fd_vm_call_stat {
  ulong outer;    /* outermost instructions that fd_vm_call took */
  ulong planned;  /* calls that it took behind a plan (fd_vm_syscall_cpi_plan) */
  ulong other;    /* other calls that it took */
  ulong token;    /* of all these, the ones with an answer without the VM */
  ulong failed;   /* of all these, the ones that ended with an error */
  ulong left[ FD_VM_CALL_LEFT_CNT ];
  ulong verified; /* outermost instructions executed both ways, */
  ulong inputs;   /* inputs made both ways, */
  ulong tables;   /* and native code's tables */
};
typedef struct fd_vm_call_stat fd_vm_call_stat_t;

extern FD_TL fd_vm_call_stat_t fd_vm_call_stat;

FD_PROTOTYPES_BEGIN

/* fd_vm_call returns 1 if it executed instr, with the result in
   *out_err: everything is then what fd_execute_instr would have made.
   Returns 0 if instr is not for it, and has changed nothing.

   ticks is for the CPI syscall, and says that a plan of the call was
   made: no account is borrowed, and the calling program's accounts hold
   what they held together when it began.  It points to the time since
   when the call is being set up, and is set to the time when the program
   ended.  NULL for any other instruction. */
int
fd_vm_call( fd_runtime_t *      runtime,
            fd_bank_t *         bank,
            fd_txn_in_t const * txn_in,
            fd_txn_out_t *      txn_out,
            fd_instr_info_t *   instr,
            long *              ticks,
            int *               out_err );

/* fd_vm_call_stat_log logs the counts */
void
fd_vm_call_stat_log( void );

/* fd_vm_call_set_mode overrides EMBERDANCER_CALL (0, 1, verify) */
void
fd_vm_call_set_mode( int mode );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_vm_fd_vm_call_h */
