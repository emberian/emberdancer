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
    uint cnt = p->vm[ i ].cnt;
    for( uint j=0U; j<cnt; j++ ) {
      ulong at = p->vm[ i ].haddr[ j ];
      if( FD_UNLIKELY( at && haddr<at+8UL && at<haddr+sz ) ) {
        fd_exec_payer_saw_slot( p, p->vm[ i ].slot[ j ], FD_EXEC_PAYER_SEEN_SYSCALL );
      }
    }
  }
}

/* The hook is for system calls: programs run as ever */
static int
filter_hook( fd_vm_t const * vm ) {
  (void)vm;
  return 0;
}

void
fd_exec_payer_begin_mask( fd_exec_payer_t * payer,
                          uint              show_mask ) {
  FD_TEST( !fd_exec_payer_tls && !fd_vm_mvcc_tls_access_hook );
  payer->acc        = NULL;
  payer->show       = !!( show_mask & 1U );
  payer->fault      = 0;
  payer->seen       = 0;
  payer->show_mask  = show_mask;
  payer->fault_mask = 0U;
  payer->start      = 0UL;
  payer->least      = 1UL; /* no balance will do, until it is watched */
  payer->most       = 0UL;
  payer->extra_cnt  = 0UL;
  payer->vm_cnt     = 0UL;
  fd_exec_payer_tls = payer;
}

void
fd_exec_payer_begin( fd_exec_payer_t * payer,
                     int               show ) {
  fd_exec_payer_begin_mask( payer, show ? ~0U : 0U );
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
  p->vm[ k ].cnt = 0U;
  if( FD_UNLIKELY( ( !p->acc && !p->extra_cnt ) || !vm->acc_region_metas ) ) return;

  /* Set only now: loading accounts asks whether there is a hook */
  fd_vm_mvcc_tls_access_hook = access_hook;
  fd_vm_mvcc_tls_filter_hook = filter_hook;

  uint found_mask = 0U;
  for( ulong i=0UL; i<vm->instr_ctx->instr->acct_cnt; i++ ) {
    fd_vm_acc_region_meta_t const * meta = &vm->acc_region_metas[ i ];
    if( FD_UNLIKELY( !meta->acc ) ) continue;
    uint slot = UINT_MAX;
    if( meta->acc==p->acc ) {
      slot = 0U;
    } else {
      for( ulong e=0UL; e<p->extra_cnt; e++ ) {
        if( meta->acc==p->extra[ e ].acc ) { slot = (uint)( e+1UL ); break; }
      }
    }
    if( FD_LIKELY( slot==UINT_MAX ) ) continue;
    if( FD_UNLIKELY( ( found_mask>>slot ) & 1U ) ) continue;
    found_mask |= 1U<<slot;

    ulong off = meta->vm_lamports_addr-FD_VM_MEM_MAP_INPUT_REGION_START;
    uint  r   = meta->region_idx; /* what is serialized ahead of its data */
    uint  pos = p->vm[ k ].cnt++;
    p->vm[ k ].slot  [ pos ] = slot;
    p->vm[ k ].region[ pos ] = r;
    p->vm[ k ].haddr [ pos ] = vm->input_mem_regions[ r ].haddr+( off-vm->input_mem_regions[ r ].vaddr_offset );
    p->vm[ k ].vaddr [ pos ] = meta->vm_lamports_addr;
  }
}
