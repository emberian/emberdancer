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
  fd_exec_payer_t * p = fd_exec_payer_tls;
  if( FD_LIKELY( !p || fd_vm_mvcc_tls_runtime_access ) ) return;

  /* Mostly the program that runs asked, and the access is in the region
     that its VM found last.  No two regions share memory, but for the
     data of one account that several programs were given. */
  fd_vm_t const * cur = p->vm_cnt ? p->vm[ p->vm_cnt-1UL ].vm : NULL;
  if( FD_LIKELY( cur && sz && cur->input_cur_idx<cur->input_mem_regions_cnt ) ) {
    fd_vm_input_region_t const * reg = &cur->input_mem_regions[ cur->input_cur_idx ];
    ulong                        off = haddr-reg->haddr;
    if( FD_LIKELY( off<(ulong)reg->region_sz && sz<=(ulong)reg->region_sz-off ) ) {
      ulong                   m     = reg->acc_region_meta_idx;
      fd_instr_info_t const * instr = cur->instr_ctx->instr;
      if( m==ULONG_MAX ) {
        ulong k = p->vm_cnt-1UL;
        for( uint j=0U; j<p->vm[ k ].cnt; j++ ) {
          ulong at = p->vm[ k ].haddr[ j ];
          if( FD_UNLIKELY( haddr<at+8UL && at<haddr+sz ) ) fd_exec_payer_saw_slot( p, p->vm[ k ].slot[ j ], FD_EXEC_PAYER_SEEN_SYSCALL );
        }
        return;
      }
      if( FD_LIKELY( cur->acc_region_metas && m<instr->acct_cnt ) ) {
        if( is_write ) return;
        ulong ti = fd_exec_payer_track_idx_hint( p, cur->acc_region_metas[ m ].acc, instr->accounts[ m ].index_in_transaction );
        if( FD_LIKELY( ti!=ULONG_MAX ) ) fd_exec_payer_track_range( p, ti, off, sz );
        return;
      }
    }
  }
  for( ulong i=0UL; i<p->vm_cnt; i++ ) {
    uint cnt = p->vm[ i ].cnt;
    for( uint j=0U; j<cnt; j++ ) {
      ulong at = p->vm[ i ].haddr[ j ];
      if( FD_UNLIKELY( at && haddr<at+8UL && at<haddr+sz ) ) {
        fd_exec_payer_saw_slot( p, p->vm[ i ].slot[ j ], FD_EXEC_PAYER_SEEN_SYSCALL );
      }
    }
    if( !is_write && sz && p->vm[ i ].vm ) {
      fd_vm_t const * vm = p->vm[ i ].vm;
      uint dcnt = p->vm[ i ].data_cnt;
      for( uint d=0U; d<dcnt; d++ ) {
        uint r_idx = p->vm[ i ].data_region[ d ];
        if( FD_UNLIKELY( r_idx>=vm->input_mem_regions_cnt ) ) continue;
        fd_vm_input_region_t const * reg = &vm->input_mem_regions[ r_idx ];
        ulong r_lo = reg->haddr;
        ulong r_sz = (ulong)reg->region_sz;
        if( FD_LIKELY( !r_sz || haddr>=r_lo+r_sz || haddr+sz<=r_lo ) ) continue;
        ulong lo = haddr>r_lo ? haddr-r_lo : 0UL;
        ulong hi = ( haddr+sz<r_lo+r_sz ? haddr+sz : r_lo+r_sz ) - r_lo;
        uchar ti = p->vm[ i ].data_track[ d ];
        if( FD_LIKELY( ti<p->track_cnt && hi>lo ) ) fd_exec_payer_track_range( p, ti, lo, hi-lo );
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
  payer->show_mask    = show_mask;
  payer->fault_mask   = 0U;
  payer->ws_chunks_ok = 0U;
  payer->start        = 0UL;
  payer->least      = 1UL; /* no balance will do, until it is watched */
  payer->most       = 0UL;
  payer->extra_cnt  = 0UL;
  payer->track_cnt  = 0UL;
  payer->track_alias = 0U;
  payer->data_room_cnt = 0UL;
  payer->vm_cnt     = 0UL;
  memset( payer->still, 0, sizeof(payer->still) );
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
  p->vm[ k ].vm       = vm;
  p->vm[ k ].cnt      = 0U;
  p->vm[ k ].data_cnt = 0U;

  /* Nobody says which very small chunks a program stores to */
  if( FD_LIKELY( vm->acc_region_metas ) ) {
    for( ulong i=0UL; i<vm->instr_ctx->instr->acct_cnt; i++ ) {
      fd_acc_t * acc = vm->acc_region_metas[ i ].acc;
      if( acc && acc->_dirty_shift<FD_EXEC_PAYER_VM_SHIFT_MIN ) acc->_dirty_shift = 0U;
    }
  }

  if( FD_UNLIKELY( ( !p->acc && !p->extra_cnt && !p->track_cnt ) || !vm->acc_region_metas ) ) return;

  /* Set only now: loading accounts asks whether there is a hook */
  fd_vm_mvcc_tls_access_hook = access_hook;
  fd_vm_mvcc_tls_filter_hook = filter_hook;

  uint  found_mask = 0U;
  ulong data_mask[ (FD_EXEC_PAYER_TRACK_MAX+63UL)/64UL ] = {0};
  for( ulong i=0UL; i<vm->instr_ctx->instr->acct_cnt; i++ ) {
    fd_vm_acc_region_meta_t const * meta = &vm->acc_region_metas[ i ];
    if( FD_UNLIKELY( !meta->acc ) ) continue;

    /* Track region[1] (account.data) for host read syscalls and
       interpreter fallback. */
    uint dr = meta->region_idx + 1U;
    if( FD_LIKELY( dr<vm->input_mem_regions_cnt &&
                   vm->input_mem_regions[ dr ].acc_region_meta_idx==i ) ) {
      ulong idx = vm->instr_ctx->instr->accounts[ i ].index_in_transaction;
      ulong ti  = fd_exec_payer_track_idx_hint( p, meta->acc, idx );
      if( ti!=ULONG_MAX && !( data_mask[ ti>>6 ] & ( 1UL<<( ti&63UL ) ) ) ) {
        data_mask[ ti>>6 ] |= 1UL<<( ti&63UL );
        uint dpos = p->vm[ k ].data_cnt++;
        p->vm[ k ].data_region[ dpos ] = dr;
        p->vm[ k ].data_track [ dpos ] = (uchar)ti;
        /* It may store to any of it, whatever was there */
        if( vm->input_mem_regions[ dr ].is_writable ) fd_exec_payer_track_saw( p, ti, 0UL, ULONG_MAX );
      }
    }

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

void
fd_exec_payer_vm_leave( fd_exec_payer_t * p ) {
  p->vm_cnt--;
  if( !p->vm_cnt ) {
    fd_vm_mvcc_tls_access_hook = NULL;
    fd_vm_mvcc_tls_filter_hook = NULL;
  }
}
