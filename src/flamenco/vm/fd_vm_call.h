#ifndef HEADER_fd_src_flamenco_vm_fd_vm_call_h
#define HEADER_fd_src_flamenco_vm_fd_vm_call_h

/* fd_vm_call executes an instruction of a program in one function: it
   finds the program, writes its input, runs it and takes over what it
   changed.  It is for the regular case: a program of loader v2 or v3
   that is in the program cache.  fd_execute_instr is the reference: it
   does the same in its steps, and whatever this does not take. */

#include "../fd_flamenco_base.h"
#include "../runtime/fd_runtime.h"
#include "../runtime/program/fd_bpf_loader_serialization.h"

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

/* All expected addresses in an ordinary call come from the data
   region.  The guest may have changed any byte of the header. */
static inline ulong
fd_vm_call_header_addr( fd_vm_input_region_t const * regions,
                        fd_vm_call_account_t const * a ) {
  return FD_VM_MEM_MAP_INPUT_REGION_START + regions[ a->region_idx+1U ].vaddr_offset - sizeof(abiv1_acc_t);
}

static inline ulong
fd_vm_acc_key_addr( fd_vm_t const * vm,
                    ulong           i ) {
  if( !vm->call_input ) return vm->acc_region_metas[ i ].vm_key_addr;
  return fd_vm_call_header_addr( vm->input_mem_regions, &vm->call_input->account[ i ] ) + offsetof(abiv1_acc_t, key);
}

/* The caller view used by CPI and checked by call_verify_input.  Return
   by value so individual fields can be used without making an array. */
static inline __attribute__((always_inline)) fd_vm_acc_region_meta_t
fd_vm_acc_meta( fd_vm_t const * vm,
                ulong           i ) {
  if( !vm->call_input ) return vm->acc_region_metas[ i ];
  fd_vm_call_account_t const * a  = &vm->call_input->account[ i ];
  ulong const                  va = fd_vm_call_header_addr( vm->input_mem_regions, a );
  return (fd_vm_acc_region_meta_t){
    .region_idx        = a->region_idx,
    .original_data_len = fd_vm_acc_original_len( vm, i ),
    .acc               = a->acc,
    .touched           = fd_vm_acc_touched( vm, i ),
    .vm_addr           = va,
    .vm_key_addr       = va+offsetof(abiv1_acc_t, key),
    .vm_lamports_addr  = va+offsetof(abiv1_acc_t, lamports),
    .vm_owner_addr     = va+offsetof(abiv1_acc_t, owner),
    .vm_data_addr      = va+sizeof(abiv1_acc_t) };
}

/* Only set while verifying an outermost instruction.  Both VM paths
   save their final input while they still own its serialization frame. */
struct fd_vm_call_snapshot;
extern FD_TL struct fd_vm_call_snapshot * fd_vm_call_snapshot;

void
fd_vm_call_save_input( uchar const * buf,
                       ulong         sz );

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
