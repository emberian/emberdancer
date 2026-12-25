/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "fd_exec_payer.h"
#include "context/fd_exec_instr_ctx.h"
#include "../vm/fd_vm.h"

FD_TL fd_exec_payer_t * fd_exec_payer_tls = NULL;

/* The input of a program was translated for a system call */
static void
access_hook( ulong haddr,
             ulong sz,
             uchar is_write ) {
  (void)is_write;
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_LIKELY( !p || fd_vm_mvcc_tls_runtime_access ) ) return;
  for( ulong i=0UL; i<p->vm_cnt; i++ ) {
    ulong at = p->vm[ i ].haddr;
    if( FD_UNLIKELY( at && haddr<at+8UL && at<haddr+sz ) ) fd_exec_payer_saw( p, FD_EXEC_PAYER_SEEN_SYSCALL );
  }
}

/* The hook is for system calls: programs run as ever */
static int
filter_hook( fd_vm_t const * vm ) {
  (void)vm;
  return 0;
}

void
fd_exec_payer_begin( fd_exec_payer_t * payer,
                     int               show ) {
  FD_TEST( !fd_exec_payer_tls && !fd_vm_mvcc_tls_access_hook );
  payer->acc    = NULL;
  payer->show   = show;
  payer->fault  = 0;
  payer->seen   = 0;
  payer->start  = 0UL;
  payer->least  = 1UL; /* no balance will do, until it is watched */
  payer->most   = 0UL;
  payer->vm_cnt = 0UL;
  fd_exec_payer_tls = payer;
}

void
fd_exec_payer_end( void ) {
  fd_exec_payer_tls          = NULL;
  fd_vm_mvcc_tls_access_hook = NULL;
  fd_vm_mvcc_tls_filter_hook = NULL;
}

void
fd_exec_payer_vm_enter( fd_exec_payer_t * p,
                        fd_vm_t const *   vm ) {
  FD_TEST( p->vm_cnt<FD_EXEC_PAYER_VM_MAX );
  ulong k = p->vm_cnt++;
  p->vm[ k ].haddr = 0UL;
  if( FD_UNLIKELY( !p->acc || !vm->acc_region_metas ) ) return;

  /* Set only now: loading accounts asks whether there is a hook */
  fd_vm_mvcc_tls_access_hook = access_hook;
  fd_vm_mvcc_tls_filter_hook = filter_hook;

  for( ulong i=0UL; i<vm->instr_ctx->instr->acct_cnt; i++ ) {
    fd_vm_acc_region_meta_t const * meta = &vm->acc_region_metas[ i ];
    if( FD_LIKELY( meta->acc!=p->acc ) ) continue;
    ulong off = meta->vm_lamports_addr-FD_VM_MEM_MAP_INPUT_REGION_START;
    uint  r   = meta->region_idx; /* what is serialized ahead of its data */
    p->vm[ k ].haddr  = vm->input_mem_regions[ r ].haddr+( off-vm->input_mem_regions[ r ].vaddr_offset );
    p->vm[ k ].vaddr  = meta->vm_lamports_addr;
    p->vm[ k ].region = r;
    return; /* the others refer to this one */
  }
}
