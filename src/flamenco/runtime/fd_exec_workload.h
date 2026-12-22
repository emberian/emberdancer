#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_workload_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_workload_h

/* fd_exec_workload counts what a block's programs do: calls, compute
   units, time, and system calls by kind, per program.  A diagnostic of
   the block executor (EMBERDANCER_WORKLOAD_CENSUS); a validator never
   turns it on.

   Each executing thread fills a collector of its own.  The runtime
   reports to fd_exec_workload_tls, which is NULL unless a census runs:
   that costs one test per instruction, and nothing per syscall, because
   programs are told to report syscalls when they start
   (FD_VM_SYSCALL_COUNT). */

#include "../fd_flamenco_base.h"
#include "../../ballet/sbpf/fd_sbpf_loader.h"
#include <stdio.h>

struct fd_exec_workload;
typedef struct fd_exec_workload fd_exec_workload_t;

extern FD_TL fd_exec_workload_t * fd_exec_workload_tls;

/* How an instruction was executed */
#define FD_EXEC_WORKLOAD_BUILTIN (0) /* a program that is part of the runtime     */
#define FD_EXEC_WORKLOAD_DIRECT  (1) /* a token program's instruction, without VM */
#define FD_EXEC_WORKLOAD_VM      (2)
#define FD_EXEC_WORKLOAD_HOW_CNT (3)

FD_PROTOTYPES_BEGIN

fd_exec_workload_t *
fd_exec_workload_new( void );

void
fd_exec_workload_delete( fd_exec_workload_t * w );

/* fd_exec_workload_instr_{begin,end} bracket an instruction, top-level
   or not.  cu is what is left of the transaction's budget.  how applies
   to the innermost instruction (BUILTIN until told otherwise). */

void
fd_exec_workload_instr_begin( fd_exec_workload_t * w,
                              fd_pubkey_t const *  program,
                              int                  is_cpi,
                              ulong                cu );

void
fd_exec_workload_how( fd_exec_workload_t * w,
                      int                  how );

void
fd_exec_workload_instr_end( fd_exec_workload_t * w,
                            ulong                cu );

/* A syscall of the innermost program, made by native code.  direct says
   whether it was answered from the region table.  Time spent in a
   program it invoked is not counted as the syscall's.  */

long
fd_exec_workload_syscall_begin( void );

void
fd_exec_workload_syscall_end( uint key,
                              long t0,
                              int  direct );

/* The same made by the interpreter, which is not timed */

void
fd_exec_workload_syscall_interp( uint key );

/* fd_exec_workload_write writes the sum of cnt collectors as text, one
   line per program and one per syscall a program made:

     program <key> top <n> cpi <n> builtin <n> direct <n> vm <n> cu <self> us <self>
     syscall <key> <name> calls <n> interp <n> direct <n> us <n>

   What a program invokes is not part of its own units and time. */

void
fd_exec_workload_write( fd_exec_workload_t * const * w,
                        ulong                        cnt,
                        double                       ticks_per_us,
                        FILE *                       out );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_workload_h */
