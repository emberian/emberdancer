#ifndef HEADER_fd_src_flamenco_vm_fd_vm_taint_h
#define HEADER_fd_src_flamenco_vm_fd_vm_taint_h

/* fd_vm_taint checks that a program's execution would be the same if some
   64-bit counters in its input were higher.

   The counters on the watch list are tainted.  Loads, arithmetic, stores to
   the stack and heap and the memcpy and memmove syscalls carry taint
   along.  Anything else that could let a tainted value show is a
   violation: a branch, an address, a divisor or a call target computed
   from one, a store of one into the input region, a syscall that reads
   one (logs, hashes, return data, the instruction, account list or seeds
   of a CPI) and a tainted return value.

   One kind of branch is not a violation: an unsigned comparison of a
   counter, unmodified, with an untainted value, if it comes out the same
   for every higher value of the counter.  (Programs check that an
   account's lamports are at least the rent-exempt minimum.)

   An execution without a violation takes the same path, uses the same
   compute units and has the same effects for all higher values of the
   counters.  That is a statement about this one execution, not about the
   program.

   Only sBPF v0 and v1 programs and the syscalls listed in fd_vm_taint.c
   are supported; anything else is reported as a violation. */

#include "fd_vm.h"

#define FD_VM_TAINT_WATCH_MAX (16UL)

struct fd_vm_taint {
  ulong  watch_cnt;
  ulong  watch[ FD_VM_TAINT_WATCH_MAX ]; /* addresses of the counters */

  /* A register is clean, tainted, or tainted and equal to a counter.
     So is a byte of memory: 0, 255, or 1+8*w+i if it equals byte i of
     counter w. */
  uint   reg;                            /* bit i: register i is tainted */
  uint   raw;                            /* bit i: and equal to counter raw_idx[ i ] */
  uchar  raw_idx[ 16 ];
  uint   saved    [ FD_VM_STACK_FRAME_MAX ]; /* reg and raw at each open call */
  uint   saved_raw[ FD_VM_STACK_FRAME_MAX ];
  uchar  saved_idx[ FD_VM_STACK_FRAME_MAX ][ 16 ];
  uchar  stack[ FD_VM_STACK_MAX ];
  uchar  heap [ FD_VM_HEAP_MAX  ];

  /* Results, accumulated over executions */
  ulong        exec_cnt;
  ulong        load_cnt;                 /* loads of counters */
  ulong        compare_cnt;              /* branches on one that any higher value takes as well */
  ulong        violation_cnt;
  char const * violation;                /* the first one */
  ulong        violation_pc;
  uint         violation_op;
};
typedef struct fd_vm_taint fd_vm_taint_t;

FD_PROTOTYPES_BEGIN

/* While fd_vm_taint_tls is set, fd_vm_exec_mvcc_tracked (the interpreter
   that the fd_vm_mvcc_tls_filter_hook selects) tracks taint. */

extern FD_TL fd_vm_taint_t * fd_vm_taint_tls;

/* Readies t for one execution of vm.  The watch list stays. */

void
fd_vm_taint_begin( fd_vm_taint_t * t,
                   fd_vm_t const * vm );

/* Accounts for the instruction at pc, before it executes. */

void
fd_vm_taint_step( fd_vm_taint_t * t,
                  fd_vm_t const * vm,
                  ulong           pc,
                  ulong           instr );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_vm_fd_vm_taint_h */
