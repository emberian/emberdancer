/* Part of fd_vm_trjitt.c, for it writes the table that native code reads
   (trjitt_rows_t). */

#include "fd_vm_call.h"
#include "../runtime/fd_executor.h"
#include "../runtime/fd_exec_conveyor.h"
#include "../runtime/fd_exec_call.h"
#include "../runtime/fd_bpf_frames.h"
#include "../runtime/fd_borrowed_account.h"
#include "../runtime/program/fd_bpf_loader_program.h"
#include "../runtime/program/fd_bpf_loader_serialization.h"
#include "../runtime/sysvar/fd_sysvar_instructions.h"
#include "../log_collector/fd_log_collector.h"

FD_TL fd_vm_call_stat_t fd_vm_call_stat;

static int fd_vm_call_cfg = FD_VM_CALL_ON;

static FD_TL int call_verifying; /* the reference is executing */

void
fd_vm_call_set_mode( int mode ) {
  __atomic_store_n( &fd_vm_call_cfg, mode, __ATOMIC_RELAXED );
}

void
fd_vm_call_stat_log( void ) {
  fd_vm_call_stat_t const * s = &fd_vm_call_stat;
  FD_LOG_NOTICE(( "calls in one: %lu outermost, %lu planned, %lu other; %lu token, %lu failed, %lu verified, %lu inputs, %lu tables; left: watched %lu, builtin %lu, stack %lu, account %lu, heap %lu, sysvar %lu, program %lu",
                  s->outer, s->planned, s->other, s->token, s->failed, s->verified, s->inputs, s->tables,
                  s->left[ 0 ], s->left[ 1 ], s->left[ 2 ], s->left[ 3 ], s->left[ 4 ], s->left[ 5 ], s->left[ 6 ] ));
}

/* Leaves the instruction to the reference */
#define CALL_LEFT( why ) return ( fd_vm_call_stat.left[ FD_VM_CALL_LEFT_##why ]++, 0 )

/* When the process starts: a tile in its sandbox has no environment */
static __attribute__((constructor)) void
fd_vm_call_cfg_init( void ) {
  char const * env = fd_ed_env_cstr( "EMBERDANCER_CALL" );
  if( FD_UNLIKELY( env && !strcmp( env, "0"      ) ) ) fd_vm_call_set_mode( FD_VM_CALL_OFF    );
  if( FD_UNLIKELY( env && !strcmp( env, "verify" ) ) ) fd_vm_call_set_mode( FD_VM_CALL_VERIFY );
}

/* The transaction's index of key, or ULONG_MAX */
static inline ulong
call_find_key( fd_txn_out_t const * txn_out,
               fd_pubkey_t const *  key ) {
  fd_pubkey_t const * keys = txn_out->accounts.keys;
  ulong               cnt  = txn_out->accounts.cnt;
  ulong               w0   = key->ul[ 0 ];
  for( ulong i=0UL; i<cnt; i++ ) {
    if( FD_UNLIKELY( keys[ i ].ul[ 0 ]==w0 && fd_pubkey_eq( &keys[ i ], key ) ) ) return i;
  }
  return ULONG_MAX;
}

/* The program of account prog, if it can be executed: the checks of
   fd_bpf_loader_program_execute.  NULL if one of them fails or something
   about it is unusual.  To be given back with fd_progcache_unuse. */
static inline fd_progcache_rec_t *
call_program( fd_runtime_t *       runtime,
              fd_bank_t const *    bank,
              fd_txn_out_t const * txn_out,
              fd_pubkey_t const *  key,
              fd_acc_t const *     prog ) {
  fd_pubkey_t const * owner       = fd_type_pun_const( prog->owner );
  fd_acc_t const *    data        = prog;
  ulong               deploy_slot = 0UL;
  if( FD_LIKELY( fd_pubkey_eq( owner, &fd_solana_bpf_loader_upgradeable_program_id ) ) ) {
    if( FD_UNLIKELY( prog->data_len<SIZE_OF_PROGRAM || FD_LOAD( uint, prog->data )!=FD_BPF_STATE_PROGRAM ) ) return NULL;
    fd_pubkey_t const * data_key = (fd_pubkey_t const *)( prog->data+4UL );
    if( FD_UNLIKELY( !txn_out->accounts.executable_apart && call_find_key( txn_out, data_key )!=ULONG_MAX ) ) return NULL; /* the transaction may write it */
    ulong i   = 0UL;
    ulong cnt = txn_out->accounts.executable_cnt;
    while( i<cnt && !fd_pubkey_eq( fd_type_pun_const( txn_out->accounts.executable[ i ]->pubkey ), data_key ) ) i++;
    if( FD_UNLIKELY( i==cnt ) ) return NULL;
    data = txn_out->accounts.executable[ i ];
    if( FD_UNLIKELY( !data->lamports || data->data_len<PROGRAMDATA_METADATA_SIZE || FD_LOAD( uint, data->data )!=FD_BPF_STATE_PROGRAM_DATA || data->data[ 12 ]>1U ) ) return NULL;
    if( FD_UNLIKELY( !fd_pubkey_eq( fd_type_pun_const( data->owner ), &fd_solana_bpf_loader_upgradeable_program_id ) ) ) return NULL;
    deploy_slot = FD_LOAD( ulong, data->data+4UL );
    if( FD_UNLIKELY( txn_out->accounts.executable_from_parent[ i ] ? !!txn_out->accounts.executable_pd_write[ i ] : deploy_slot>=bank->f.slot ) ) return NULL;
  } else if( FD_UNLIKELY( !fd_pubkey_eq( owner, &fd_solana_bpf_loader_program_id ) ) ) {
    return NULL;
  }

  fd_progcache_t *     cache = runtime->progcache;
  fd_progcache_rec_t * rec   = fd_progcache_use_held( cache, bank->progcache_fork_id, bank->f.slot, key, deploy_slot );
  if( FD_LIKELY( rec ) ) return rec;
  fd_prog_load_env_t env[1];
  fd_progcache_load_env( cache, env, bank );
  rec = fd_progcache_use( cache, bank->progcache_fork_id, key, env, data );
  if( FD_UNLIKELY( rec && !rec->data_gaddr ) ) {
    fd_progcache_unuse( cache, rec );
    rec = NULL;
  }
  return rec;
}

/* What a program has while it runs.  Not cleared: it is large. */
struct call_frame {
  fd_vm_t                 vm     [ 1 ];
  fd_vm_input_region_t    region [ TRJITT_ROWS_MAX ];
  fd_vm_call_input_t      input  [ 1 ];
  trjitt_rows_t           rows   [ 1 ];
};
typedef struct call_frame call_frame_t;

struct call_input {
  uint  region_cnt;
  ulong data_va;     /* of the instruction data */
  ulong pointers_va; /* of the table of account addresses, if there is one */
  ulong sz;
};
typedef struct call_input call_input_t;

/* Host address p of the input lies at offset (ulong)p+d in the input
   region.  Notes that entry j, and after it entry j+1 if there is one
   with bytes in it, come first in the 8 KiB at offset off. */
static inline __attribute__((always_inline)) uint
call_note( trjitt_rows_t * rows,
           uint            n,
           ulong           off,
           uint            first,
           uint            second ) {
  rows->note[ n ].page  = (uint)( off>>13 ) & 511U;
  rows->note[ n ].guess = ( second<<16 ) | first;
  return n+1U;
}

/* Writes the program's input to buf, and in the same pass over the
   accounts the VM's regions, what CPI has to know of each account, and
   native code's table, and sums up their lamports.  The input is that of
   fd_bpf_loader_input_serialize_for_abiv1, which has the references.  No
   account is borrowed.

   Many programs run for less time than this takes, and outermost ones
   have some 15 accounts and as many repeats of them. */
static inline void
call_write_input( fd_instr_info_t * instr,
                  fd_txn_out_t *    txn_out,
                  uchar *           buf,
                  int               pointers,
                  call_frame_t *    f,
                  call_input_t *    in ) {
  ulong const               acct_cnt = instr->acct_cnt;
  fd_pubkey_t const * const program  = &txn_out->accounts.keys[ instr->program_id ];
  uchar *                   p        = buf;
  uchar *                   start    = buf;            /* of the region that p is in */
  ulong                     d        = 0UL-(ulong)buf; /* see call_note */
  uint                      j        = 0U;             /* its index */
  uint                      cow      = 0U;
  uint                      split    = 0U;
  uint                      n        = 0U;
  ulong                     high     = (ulong)buf;
  uint128                   sum      = (uint128)0;
  trjitt_rows_t *           rows     = f->rows;
  uchar                     first[ FD_TXN_ACCT_ADDR_MAX ]; /* position by index in the transaction, set for those that came */
  fd_vm_call_account_t *    meta     = f->input->account;
  fd_vm_input_region_t *    r        = f->region;
  TrjittExtRegion *         w        = rows->row+FD_TRJITT_REGION_LEAD;

  f->input->touched = txn_out->accounts.touched;
  FD_STORE( ulong, p, acct_cnt );
  p += sizeof(ulong);

  for( ulong i=0UL; i<acct_cnt; i++, meta++ ) {
    fd_instruction_account_t const * a = &instr->accounts[ i ];
    ulong const                      t = a->index_in_transaction;

    if( instr->is_duplicate[ i ] ) {
      ulong pos = first[ t ];
      FD_STORE( ulong, p, pos );
      p += sizeof(ulong);
      *meta = f->input->account[ pos ];
      continue;
    }
    first[ t ] = (uchar)i;

    fd_acc_t *    acc     = txn_out->accounts.account[ t ];
    uchar *       touched = &txn_out->accounts.touched[ t ];
    ulong const   dlen    = acc->data_len;
    uchar const * data    = acc->data;
    __builtin_prefetch( data       ); /* other tiles wrote many of these last */
    __builtin_prefetch( data+ 64UL );
    __builtin_prefetch( data+128UL );

    /* The header.  The five fields before the key are one word. */
    uint const    writer = !!a->is_writable;
    abiv1_acc_t * out    = fd_type_pun( p );
    ulong const   flags4 = (ulong)FD_NON_DUP_MARKER | (ulong)!!a->is_signer<<8 | (ulong)writer<<16 | (ulong)(uchar)acc->executable<<24;
    FD_STORE( ulong, p, flags4 );
    out->key      = txn_out->accounts.keys[ t ];
    memcpy( &out->owner, acc->owner, sizeof(fd_pubkey_t) );
    out->lamports = acc->lamports;
    out->data_len = dlen;
    sum += acc->lamports;
    uint const writable = writer & (uint)!!fd_pubkey_eq( fd_type_pun_const( acc->owner ), program );

    ulong const off    = (ulong)start+d;                          /* offset of the region with the header, */
    ulong const hdr_sz = (ulong)( p-start )+sizeof(abiv1_acc_t);
    ulong const doff   = off+hdr_sz;                              /* and of the data */

    *meta = (fd_vm_call_account_t){ .acc = acc, .region_idx = j, .txn_idx = (uint)t };

    /* See trjitt_region_flags and trjitt_in_pieces */
    uint flags = writable ? ( TRJITT_EXT_REGION_WRITABLE | TRJITT_EXT_REGION_GROWABLE ) : 0U;
    if( writable && ( !*touched || acc->_dirty_shift || acc->_lazy==FD_ACCDB_LAZY_UNOWN ) ) {
      flags  = TRJITT_EXT_REGION_COW;
      cow++;
      split |= (uint)( FD_TRJITT_SPLIT && *touched && acc->_lazy!=FD_ACCDB_LAZY_UNOWN && acc->_dirty_shift>=FD_EXEC_PAYER_VM_SHIFT_MIN );
    }

    r[ 0 ].vaddr_offset           = off;
    r[ 0 ].haddr                  = (ulong)start;
    r[ 0 ].region_sz              = (uint)hdr_sz;
    r[ 0 ].address_space_reserved = hdr_sz;
    r[ 0 ].is_writable            = 1;
    r[ 0 ].acc_region_meta_idx    = ULONG_MAX;
    r[ 1 ].vaddr_offset           = doff;
    r[ 1 ].haddr                  = (ulong)data;
    r[ 1 ].region_sz              = (uint)dlen;
    r[ 1 ].address_space_reserved = dlen+MAX_PERMITTED_DATA_INCREASE;
    r[ 1 ].is_writable            = (uchar)writable;
    r[ 1 ].acc_region_meta_idx    = i;

    w[ 0 ].vm_addr      = FD_VM_MEM_MAP_INPUT_REGION_START+off;
    w[ 0 ].len          = hdr_sz;
    w[ 0 ].host_ptr     = start;
    w[ 0 ].flags        = TRJITT_EXT_REGION_WRITABLE;
    w[ 0 ].region_index = j;
    w[ 1 ].vm_addr      = FD_VM_MEM_MAP_INPUT_REGION_START+doff;
    w[ 1 ].len          = dlen;
    w[ 1 ].host_ptr     = (uint8_t *)data;
    w[ 1 ].flags        = flags;
    w[ 1 ].region_index = j+1U;
    high |= dlen ? (ulong)data+dlen : 0UL;

    /* What trjitt_guess_regions would note.  The room to grow behind the
       data has more than 8 KiB, so nothing before off is in its page. */
    uint const k      = j+FD_TRJITT_REGION_LEAD;
    uint const second = dlen ? k+1U : 0xFFFFU;
    if( FD_LIKELY( off>>13==doff>>13 ) ) {
      n = call_note( rows, n, off, k, second );
    } else if( ( doff-1UL )>>13==off>>13 ) {
      n = call_note( rows, n, off, k, 0xFFFFU );
      if( dlen ) n = call_note( rows, n, doff, k+1U, 0xFFFFU );
    } else {
      n = call_note( rows, n, off,  k, 0xFFFFU );
      n = call_note( rows, n, doff, k, second  );
    }
    if( dlen && ( doff+dlen-1UL )>>13!=doff>>13 ) n = call_note( rows, n, doff+8192UL, k+1U, 0xFFFFU );
    j += 2U;
    r += 2;
    w += 2;

    /* The next region starts in the padding, so that the rent epoch is
       aligned for the program */
    FD_STATIC_ASSERT( FD_BPF_ALIGN_OF_U128==8UL, padding );
    p += sizeof(abiv1_acc_t);
    FD_STORE( ulong, p,     0UL       );
    FD_STORE( ulong, p+8UL, ULONG_MAX );
    start = p+8UL-( (0UL-dlen) & 7UL );
    d     = doff+dlen+MAX_PERMITTED_DATA_INCREASE-(ulong)start;
    p    += 16UL;
  }

  ulong const data_sz = instr->data_sz;
  FD_STORE( ulong, p, data_sz );
  p += sizeof(ulong);
  in->data_va = FD_VM_MEM_MAP_INPUT_REGION_START+(ulong)p+d;
  fd_memcpy( p, instr->data, data_sz );
  p += data_sz;
  FD_STORE( fd_pubkey_t, p, *program );
  p += sizeof(fd_pubkey_t);

  if( FD_UNLIKELY( pointers ) ) {
    ulong at  = FD_VM_MEM_MAP_INPUT_REGION_START+(ulong)p+d;
    ulong pad = fd_ulong_align_up( at, FD_BPF_ALIGN_OF_U128 )-at;
    memset( p, 0, FD_BPF_ALIGN_OF_U128 );
    p += pad;
    in->pointers_va = at+pad;
    for( ulong i=0UL; i<acct_cnt; i++ ) {
      FD_STORE( ulong, p, fd_vm_call_header_addr( f->region, &f->input->account[ i ] ) );
      p += sizeof(ulong);
    }
  }

  ulong const off    = (ulong)start+d;
  ulong const end_sz = (ulong)( p-start );
  *r = (fd_vm_input_region_t){
    .vaddr_offset = off, .haddr = (ulong)start, .region_sz = (uint)end_sz,
    .address_space_reserved = end_sz, .is_writable = 1, .acc_region_meta_idx = ULONG_MAX };
  uint const k = j+FD_TRJITT_REGION_LEAD;
  *w = (TrjittExtRegion){
    .vm_addr = FD_VM_MEM_MAP_INPUT_REGION_START+off, .len = end_sz, .host_ptr = start, .flags = TRJITT_EXT_REGION_WRITABLE, .region_index = j };
  n = call_note( rows, n, off, k, 0xFFFFU );
  if( FD_UNLIKELY( ( off+end_sz-1UL )>>13!=off>>13 ) ) n = call_note( rows, n, off+8192UL, k, 0xFFFFU );
  j++;

  rows->note_cnt  = n;
  rows->plain     = !split && ( off+end_sz )>>13<511UL; /* no two notes for one place */
  rows->cow_cnt   = cow;
  rows->has_split = split;
  rows->high      = high | (ulong)p;
  in->region_cnt  = j;
  in->sz          = (ulong)( p-buf );
  instr->starting_lamports_h = (ulong)( sum>>64 );
  instr->starting_lamports_l = (ulong)sum;
}

/* Takes over what the program left in the headers at buf: lamports,
   length and owner.  Returns the first error, or the instruction's if
   its accounts do not hold what they held together before. */
static inline int
call_take_output( fd_exec_instr_ctx_t * ctx,
                  uchar const *         buf,
                  call_frame_t const *  f,
                  int *                 unbalanced ) {
  fd_instr_info_t const * instr = ctx->instr;
  uint128                 sum   = (uint128)0;
  uchar const *           p     = buf+sizeof(ulong);
  for( ulong i=0UL; i<instr->acct_cnt; i++ ) {
    if( FD_UNLIKELY( instr->is_duplicate[ i ] ) ) {
      p += sizeof(ulong);
      continue;
    }
    abiv1_acc_t const *          in       = fd_type_pun_const( p );
    fd_vm_call_account_t const * a        = &f->input->account[ i ];
    fd_acc_t const *             acc      = a->acc;
    ulong const                  reserved = f->region[ a->region_idx+1U ].address_space_reserved;
    p += sizeof(abiv1_acc_t)+FD_BPF_ALIGN_OF_U128+sizeof(ulong);

    /* An account is as long as it was, or has grown within the limits
       in a program that this one called */
    if( FD_UNLIKELY( ( in->lamports!=acc->lamports ) | ( in->data_len!=acc->data_len ) |
                     ( in->data_len>reserved ) | ( in->data_len>MAX_PERMITTED_DATA_LENGTH ) |
                     !fd_pubkey_eq( &in->owner, fd_type_pun_const( acc->owner ) ) ) ) {
      int err = fd_bpf_loader_abiv1_changed( ctx, (ushort)i, in, reserved-MAX_PERMITTED_DATA_INCREASE );
      if( FD_UNLIKELY( err ) ) return err;
    }
    sum += acc->lamports;
  }
  *unbalanced = ( (ulong)sum!=instr->starting_lamports_l ) | ( (ulong)( sum>>64 )!=instr->starting_lamports_h );
  return FD_EXECUTOR_INSTR_SUCCESS;
}

/* Snapshot each successful outermost VM before its frame is released.
   A shared frame immediately becomes a free-list link and the reference
   can get a different frame.  No snapshot is needed for token answers. */
struct fd_vm_call_snapshot {
  uchar * bytes;
  ulong   sz;
};

FD_TL struct fd_vm_call_snapshot * fd_vm_call_snapshot;

__attribute__((noinline,cold)) void
fd_vm_call_save_input( uchar const * buf,
                       ulong         sz ) {
  struct fd_vm_call_snapshot * dst = fd_vm_call_snapshot;
  FD_TEST( !dst->bytes && sz );
  dst->bytes = malloc( sz );
  FD_TEST( dst->bytes );
  dst->sz = sz;
  memcpy( dst->bytes, buf, sz );
}

/* With EMBERDANCER_CALL=verify: aborts unless call_write_input made what
   the reference makes.  Keep the compact records for execution. */
static __attribute__((noinline,cold)) void
call_verify_input( fd_exec_instr_ctx_t * ctx,
                   uchar *               buf,
                   int                   pointers,
                   call_frame_t *        f,
                   call_input_t const *  in ) {
  ulong const cnt = ctx->instr->acct_cnt;
  struct reference {
    fd_vm_input_region_t    region[ TRJITT_ROWS_MAX ];
    fd_vm_acc_region_meta_t meta  [ FD_TXN_INSTR_ACCT_MAX ];
    uchar                   bytes[];
  } * ref = malloc( sizeof(*ref)+in->sz );
  FD_TEST( ref );
  memcpy( ref->bytes, buf, in->sz );
  memset( buf, 0xa5, in->sz ); /* what the reference does not write is a difference */

  ulong pre_lens[ 256 ];
  uint  region_cnt  = 0U;
  ulong data_va     = 0UL;
  ulong pointers_va = 0UL;
  ulong sz          = 0UL;
  FD_TEST( !fd_bpf_loader_input_serialize_parameters( ctx, pre_lens, ref->region, &region_cnt, ref->meta, pointers, 0, &data_va, &pointers_va, &sz ) );
  if( FD_UNLIKELY( region_cnt!=in->region_cnt || data_va!=in->data_va || sz!=in->sz || ( pointers && pointers_va!=in->pointers_va ) ) ) {
    FD_LOG_CRIT(( "input differs: %u regions, %lu bytes, data at %lx; the reference has %u, %lu, %lx", in->region_cnt, in->sz, in->data_va, region_cnt, sz, data_va ));
  }
  for( ulong i=0UL; i<sz; i++ ) {
    if( FD_UNLIKELY( ref->bytes[ i ]!=buf[ i ] ) ) FD_LOG_CRIT(( "input differs: byte %lu of %lu is %02x, not %02x", i, sz, (uint)ref->bytes[ i ], (uint)buf[ i ] ));
  }
  for( ulong j=0UL; j<region_cnt; j++ ) {
    fd_vm_input_region_t const * x = &f->region[ j ];
    fd_vm_input_region_t const * y = &ref->region[ j ];
    if( FD_UNLIKELY( x->vaddr_offset!=y->vaddr_offset || x->haddr!=y->haddr || x->region_sz!=y->region_sz || x->address_space_reserved!=y->address_space_reserved ||
                     x->is_writable!=y->is_writable || x->acc_region_meta_idx!=y->acc_region_meta_idx ) ) FD_LOG_CRIT(( "input region %lu of %u differs", j, region_cnt ));
  }
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_vm_acc_region_meta_t const   m = fd_vm_acc_meta( f->vm, i );
    fd_vm_acc_region_meta_t const * x = &m;
    fd_vm_acc_region_meta_t const * y = &ref->meta[ i ];
    if( FD_UNLIKELY( x->region_idx!=y->region_idx || x->original_data_len!=y->original_data_len || x->acc!=y->acc || x->touched!=y->touched || x->vm_addr!=y->vm_addr ||
                     x->vm_key_addr!=y->vm_key_addr || x->vm_lamports_addr!=y->vm_lamports_addr || x->vm_owner_addr!=y->vm_owner_addr || x->vm_data_addr!=y->vm_data_addr ) ) {
      FD_LOG_CRIT(( "what is known of account %lu of %lu differs", i, cnt ));
    }
  }
  free( ref );
  f->rows->check = 1;
  fd_vm_call_stat.inputs++;
}

/* Runs the program in rec on a VM of its own.  Returns its error, and
   sets *unbalanced if it has none. */
static __attribute__((noinline)) int
call_run_vm( fd_exec_instr_ctx_t *      ctx,
             fd_instr_info_t *          instr,
             fd_progcache_rec_t const * rec,
             ulong                      heap_cost,
             long *                     ticks,
             int *                      unbalanced ) {
  fd_runtime_t *          runtime = ctx->runtime;
  fd_txn_out_t *          txn_out = ctx->txn_out;
  fd_bank_t *             bank    = ctx->bank;
  long const              t0      = ticks ? *ticks : fd_tickcount();

  int const pointers = FD_FEATURE_ACTIVE_BANK( bank, direct_account_pointers_in_program_input );
  int const in_regs  = FD_FEATURE_ACTIVE_BANK( bank, pass_input_metadata_in_vm_r3_r5 );

  call_frame_t f[1];
  call_input_t in[1];

  /* Tiles holding frames can wait on the program cache spill lock, so
     its holder must never wait for a frame. */
  uchar * buf = fd_bpf_frames_acquire( runtime->bpf_frames, fd_progcache_spill_held( runtime->progcache ) );
  runtime->bpf_loader_serialization.frame[ runtime->instr.stack_sz-1UL ] = buf;

  call_write_input( instr, txn_out, buf, pointers, f, in );
  f->rows->check = 0;
  if( FD_UNLIKELY( __atomic_load_n( &fd_vm_call_cfg, __ATOMIC_RELAXED )==FD_VM_CALL_VERIFY ) ) {
    f->vm->input_mem_regions = f->region;
    f->vm->call_input        = f->input;
    call_verify_input( ctx, buf, pointers, f, in );
  }

  fd_sha256_t _sha[1];
  ulong const pre_cu    = txn_out->details.compute_budget.compute_meter;
  ulong const heap_size = txn_out->details.compute_budget.heap_size;
  txn_out->details.compute_budget.compute_meter = pre_cu-heap_cost;

  ulong reg[ FD_VM_REG_CNT ] = {0};
  reg[ 1 ] = FD_VM_MEM_MAP_INPUT_REGION_START;
  reg[ 2 ] = in->data_va;
  if( FD_UNLIKELY( in_regs ) ) {
    /* Match bpf_execute after the heap charge, before VM entry. */
    if( FD_UNLIKELY( !pointers ) ) {
      fd_log_collector_msg_literal( ctx, "Failed to create SBF VM: cannot determine account pointers offset" );
      fd_bpf_frames_release( runtime->bpf_frames, buf );
      return FD_EXECUTOR_INSTR_ERR_PROGRAM_ENVIRONMENT_SETUP_FAILURE;
    }
    reg[ 3 ] = instr->data_sz;
    reg[ 4 ] = in->pointers_va;
    reg[ 5 ] = instr->acct_cnt;
  }

  fd_wksp_t *  wksp   = runtime->progcache->join->data_base;
  void const * rodata = fd_progcache_rec_rodata( rec, wksp );
  fd_vm_t *    vm     = fd_vm_join( fd_vm_new( f->vm ) );
  vm = fd_vm_init( vm, ctx, heap_size, pre_cu-heap_cost, rodata, rec->rodata_sz, (ulong *)( (ulong)rodata+rec->text_off ),
                   rec->text_cnt, rec->text_off, rec->text_sz, rec->entry_pc, fd_progcache_rec_calldests( rec, wksp ), rec->sbpf_version,
                   NULL, fd_sha256_join( fd_sha256_new( _sha ) ), f->region, in->region_cnt, NULL, 0, 0, reg );
  int err;
  if( FD_UNLIKELY( !vm ) ) {
    err = FD_EXECUTOR_INSTR_ERR_PROGRAM_ENVIRONMENT_SETUP_FAILURE;
  } else {
    f->input->region_rows = f->rows;
    vm->call_input        = f->input;

    long const t1       = fd_tickcount();
    int const  exec_err = fd_vm_exec_cached( vm, rec );
    long const t2       = fd_tickcount();
    txn_out->details.compute_budget.compute_meter = vm->cu;

    fd_log_collector_program_consumed( ctx, pre_cu-heap_cost-vm->cu, pre_cu );
    if( FD_UNLIKELY( txn_out->details.return_data.len ) ) fd_log_collector_program_return( ctx );

    if( FD_UNLIKELY( exec_err || vm->reg[ 0 ] ) ) err = fd_bpf_exec_error( ctx, vm, exec_err );
    else                                          err = call_take_output( ctx, buf, f, unbalanced );

    if( ticks ) {
      runtime->metrics.cpi_setup_cum_ticks += (ulong)( t1-t0 );
      *ticks = t2;
    } else {
      runtime->metrics.vm_setup_cum_ticks  += (ulong)( t1-t0 );
      runtime->metrics.vm_exec_cum_ticks   += (ulong)( t2-t1 );
      runtime->metrics.vm_commit_cum_ticks += (ulong)( fd_tickcount()-t2 );
    }
  }
  if( FD_UNLIKELY( fd_vm_call_snapshot && runtime->instr.stack_sz==1UL && !err ) ) fd_vm_call_save_input( buf, in->sz );
  fd_bpf_frames_release( runtime->bpf_frames, buf );
  return err;
}

/* What of the instruction stack's checks (fd_instr_stack_push) and of
   the accounts stands in the way: 0 if nothing does, 1 if a check of
   the stack, 2 if an account */
static inline int
call_in_the_way( fd_runtime_t const *    runtime,
                 fd_bank_t const *       bank,
                 fd_txn_in_t const *     txn_in,
                 fd_txn_out_t *          txn_out,
                 fd_instr_info_t const * instr,
                 int                     planned ) {
  ulong const depth = runtime->instr.stack_sz;

  /* A program may call itself, but none that called it */
  if( depth ) {
    int above = 0;
    for( ulong l=0UL; l<depth-1UL; l++ ) above |= runtime->instr.stack[ l ].instr->program_id==instr->program_id;
    if( FD_UNLIKELY( above && runtime->instr.stack[ depth-1UL ].instr->program_id!=instr->program_id ) ) return 1;
  }

  ulong trace_length = runtime->instr.trace_length;
  if( FD_FEATURE_ACTIVE_BANK( bank, early_instruction_trace_overflow_detection ) ) {
    trace_length += (ulong)TXN( txn_in->txn )->instr_cnt-(ulong)runtime->instr.current_idx-1UL;
  }
  if( FD_UNLIKELY( trace_length>FD_MAX_INSTRUCTION_TRACE_LENGTH ) ) return 1;
  ulong depth_max = FD_FEATURE_ACTIVE_BANK( bank, raise_cpi_nesting_limit_to_8 ) ? FD_MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268 : FD_MAX_INSTRUCTION_STACK_DEPTH;
  if( FD_UNLIKELY( depth>=depth_max ) ) return 1;

  if( FD_LIKELY( planned ) ) return 0;

  int bad = instr->acct_cnt>FD_TXN_INSTR_ACCT_MAX;
  if( FD_UNLIKELY( bad ) ) return 2;
  for( ulong i=0UL; i<instr->acct_cnt; i++ ) {
    ulong t = instr->accounts[ i ].index_in_transaction;
    if( FD_UNLIKELY( t>=txn_out->accounts.cnt ) ) return 2;
    bad |= !!runtime->accounts.refcnt[ t ];
  }
  if( FD_UNLIKELY( bad ) ) return 2;

  /* The calling program's accounts have to hold what they held together
     when it began */
  if( depth ) {
    fd_instr_info_t const * caller = runtime->instr.stack[ depth-1UL ].instr;
    ulong h, l;
    if( FD_UNLIKELY( fd_instr_info_sum_account_lamports( caller, txn_out, &h, &l ) ) ) return 1;
    if( FD_UNLIKELY( h!=caller->starting_lamports_h || l!=caller->starting_lamports_l ) ) return 1;
  }
  return 0;
}

static int
vm_call_once( fd_runtime_t *      runtime,
              fd_bank_t *         bank,
              fd_txn_in_t const * txn_in,
              fd_txn_out_t *      txn_out,
              fd_instr_info_t *   instr,
              long *              ticks,
              int *               out_err ) {
  /* Whoever watches, or lends accounts that are not the transaction's,
     gets the steps */
  if( FD_UNLIKELY( fd_vm_mvcc_tls_access_hook || fd_exec_payer_tls || fd_exec_spec_tls_bind || fd_vm_gpu_tls_exec_hook || fd_exec_workload_tls ||
                   runtime->log.dump_proto_ctx || runtime->log.enable_vm_tracing || fd_exec_call_active() ) ) CALL_LEFT( WATCHED );

  ulong const prog_idx = instr->program_id;
  if( FD_UNLIKELY( prog_idx>=txn_out->accounts.cnt || runtime->accounts.refcnt[ prog_idx ] ) ) CALL_LEFT( ACCOUNT );
  fd_pubkey_t const * key  = &txn_out->accounts.keys[ prog_idx ];
  fd_acc_t *          prog = txn_out->accounts.account[ prog_idx ];
  if( FD_UNLIKELY( fd_pubkey_eq( fd_type_pun_const( prog->owner ), &fd_solana_native_loader_id ) ) ) CALL_LEFT( BUILTIN );
  int const way = call_in_the_way( runtime, bank, txn_in, txn_out, instr, !!ticks );
  if( FD_UNLIKELY( way==1 ) ) CALL_LEFT( STACK   );
  if( FD_UNLIKELY( way==2 ) ) CALL_LEFT( ACCOUNT );

  /* A precompile is known by its address, whoever owns it */
  if( FD_UNLIKELY( fd_pubkey_eq( key, &fd_solana_keccak_secp_256k_program_id   ) || fd_pubkey_eq( key, &fd_solana_ed25519_sig_verify_program_id ) ||
                   fd_pubkey_eq( key, &fd_solana_secp256r1_program_id ) ) ) CALL_LEFT( BUILTIN );

  ulong const heap_size = txn_out->details.compute_budget.heap_size;
  ulong const heap_cost = fd_ulong_sat_sub( ( heap_size+32767UL )/32768UL, 1UL )*FD_VM_HEAP_COST;
  if( FD_UNLIKELY( heap_size>FD_VM_HEAP_MAX || txn_out->details.compute_budget.compute_meter<heap_cost ) ) CALL_LEFT( HEAP );

  ulong sysvar = runtime->instr.instructions_sysvar;
  if( FD_UNLIKELY( !runtime->instr.stack_sz && ( !sysvar || !runtime->instr.current_idx ) ) ) {
    ulong found = call_find_key( txn_out, &fd_sysvar_instructions_id );
    sysvar = found==ULONG_MAX ? ULONG_MAX : found+1UL;
  }
  if( FD_UNLIKELY( !sysvar || ( sysvar!=ULONG_MAX && ( !txn_out->accounts.account[ sysvar-1UL ] || runtime->accounts.refcnt[ sysvar-1UL ] ) ) ) ) CALL_LEFT( SYSVAR );

  fd_progcache_rec_t * rec = call_program( runtime, bank, txn_out, key, prog );
  if( FD_UNLIKELY( !rec ) ) CALL_LEFT( PROGRAM );

  /* From here on it is executed */

  if( runtime->instr.stack_sz ) {
    runtime->metrics.cpi_cum++;
    if( ticks ) fd_vm_call_stat.planned++;
    else        fd_vm_call_stat.other++;
  } else {
    runtime->metrics.instr_cum++;
    fd_vm_call_stat.outer++;
    runtime->instr.instructions_sysvar = sysvar;
  }
  if( FD_UNLIKELY( sysvar!=ULONG_MAX ) ) fd_sysvar_instructions_update_current_instr_idx( txn_out->accounts.account[ sysvar-1UL ], (ushort)runtime->instr.current_idx );

  fd_exec_instr_ctx_t * ctx = &runtime->instr.stack[ runtime->instr.stack_sz++ ];
  ctx->instr                  = instr;
  ctx->runtime                = runtime;
  ctx->txn_in                 = txn_in;
  ctx->txn_out                = txn_out;
  ctx->sysvar_cache           = runtime->sysvar_cache;
  ctx->bank                   = bank;
  ctx->program_id_base58[ 0 ] = '\0';
  fd_log_collector_program_invoke( ctx );
  txn_out->details.return_data.len        = 0;
  txn_out->details.return_data.program_id = (fd_pubkey_t){0};

  int err        = FD_EXECUTOR_INSTR_SUCCESS;
  int unbalanced = 0;
  int answered   = 0;
  if( fd_exec_conveyor_is_token( key ) ) {
    /* rec is what fd_bpf_loader_program_execute would look up again */
    ulong sum_h = 0UL;
    ulong sum_l = 0UL;
    fd_instr_info_sum_account_lamports( instr, txn_out, &instr->starting_lamports_h, &instr->starting_lamports_l );
    long const t0 = ticks ? fd_tickcount() : 0L;
    answered = fd_exec_conveyor_try_token_fastpath( ctx, rec, 0, &err );
    if( FD_LIKELY( answered ) ) {
      fd_vm_call_stat.token++;
      fd_instr_info_sum_account_lamports( instr, txn_out, &sum_h, &sum_l );
      unbalanced = ( sum_h!=instr->starting_lamports_h ) | ( sum_l!=instr->starting_lamports_l );
      if( ticks ) {
        runtime->metrics.cpi_setup_cum_ticks += (ulong)( t0-*ticks );
        *ticks = fd_tickcount();
      }
    }
  }
  if( !answered ) {
    fd_vm_trjitt_prefetch( rec );
    err = call_run_vm( ctx, instr, rec, heap_cost, ticks, &unbalanced );
  }
  fd_progcache_unuse( runtime->progcache, rec );

  if( FD_LIKELY( !err ) ) fd_log_collector_program_success( ctx );
  else                    fd_execute_instr_failed( ctx, err, 0 );
  runtime->instr.stack_sz--;
  if( FD_UNLIKELY( !err && unbalanced ) ) {
    err = FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR;
    FD_TXN_PREPARE_ERR_OVERWRITE( txn_out );
    FD_TXN_ERR_FOR_LOG_INSTR( txn_out, err, txn_out->err.exec_err_idx );
  }
  fd_vm_call_stat.failed += (ulong)!!err;
  *out_err = err;
  return 1;
}

/* What an instruction can change, besides the data of its accounts */
struct call_state {
  __typeof__( ((fd_txn_out_t *)0)->err ) err;
  ulong                compute_meter;
  ulong                depleted_units;
  long                 accounts_resize_delta;
  fd_txn_return_data_t return_data;
  ulong                trace_length;
  fd_log_collector_t   log;
  struct {
    ulong lamports;
    ulong data_len;
    uchar owner[ 32 ];
    uchar executable;
    uchar touched;
    ulong off; /* of the data in the buffer behind this */
  } acct[ FD_TXN_INSTR_ACCT_MAX ];
};
typedef struct call_state call_state_t;

/* Keeps the state, with the data of the accounts that instr can write in
   data, which may be NULL.  Returns the bytes that it takes. */
static ulong
call_state_get( call_state_t *          st,
                uchar *                 data,
                fd_runtime_t const *    runtime,
                fd_txn_out_t const *    txn_out,
                fd_instr_info_t const * instr ) {
  fd_log_collector_t const * log = runtime->log.log_collector;
  memset( st, 0, offsetof(call_state_t, log) );
  st->err                   = txn_out->err;
  st->compute_meter         = txn_out->details.compute_budget.compute_meter;
  st->depleted_units        = txn_out->details.compute_budget.depleted_units;
  st->accounts_resize_delta = txn_out->details.accounts_resize_delta;
  st->return_data           = txn_out->details.return_data;
  st->trace_length          = runtime->instr.trace_length;
  if( log ) st->log = *log;
  ulong off = 0UL;
  for( ulong i=0UL; i<instr->acct_cnt; i++ ) {
    ulong            t = instr->accounts[ i ].index_in_transaction;
    fd_acc_t const * a = txn_out->accounts.account[ t ];
    st->acct[ i ].lamports   = a->lamports;
    st->acct[ i ].data_len   = a->data_len;
    st->acct[ i ].executable = (uchar)a->executable;
    st->acct[ i ].touched    = txn_out->accounts.touched[ t ];
    st->acct[ i ].off        = off;
    memcpy( st->acct[ i ].owner, a->owner, 32UL );
    if( !instr->accounts[ i ].is_writable || instr->is_duplicate[ i ] ) continue;
    if( data && a->data_len ) memcpy( data+off, a->data, a->data_len );
    off += a->data_len;
  }
  return off;
}

/* Puts the state of before back.  An account whose data moved to where
   it can be written stays there. */
static void
call_state_put( call_state_t const *    st,
                uchar const *           data,
                fd_runtime_t *          runtime,
                fd_txn_out_t *          txn_out,
                fd_instr_info_t const * instr ) {
  txn_out->err                                   = st->err;
  txn_out->details.compute_budget.compute_meter  = st->compute_meter;
  txn_out->details.compute_budget.depleted_units = st->depleted_units;
  txn_out->details.accounts_resize_delta         = st->accounts_resize_delta;
  txn_out->details.return_data                   = st->return_data;
  runtime->instr.trace_length                    = st->trace_length;
  if( runtime->log.log_collector ) *runtime->log.log_collector = st->log;
  for( ulong i=0UL; i<instr->acct_cnt; i++ ) {
    if( !instr->accounts[ i ].is_writable || instr->is_duplicate[ i ] ) continue;
    ulong      t = instr->accounts[ i ].index_in_transaction;
    fd_acc_t * a = txn_out->accounts.account[ t ];
    a->lamports                    = st->acct[ i ].lamports;
    a->data_len                    = st->acct[ i ].data_len;
    txn_out->accounts.touched[ t ] = st->acct[ i ].touched;
    memcpy( a->owner, st->acct[ i ].owner, 32UL );
    if( a->data_len && a->_lazy!=FD_ACCDB_LAZY_UNOWN ) memcpy( a->data, data+st->acct[ i ].off, a->data_len );
  }
}

/* Executes an outermost instruction by fd_vm_call, puts everything back
   and executes it by the steps, which then call no program by
   fd_vm_call either.  Aborts unless both come to the same.
   Allocates memory, so it is not for a tile in its sandbox. */
static __attribute__((noinline,cold)) int
call_verify( fd_runtime_t *      runtime,
             fd_bank_t *         bank,
             fd_txn_in_t const * txn_in,
             fd_txn_out_t *      txn_out,
             fd_instr_info_t *   instr,
             int *               out_err ) {
  for( ulong i=0UL; i<instr->acct_cnt; i++ ) if( FD_UNLIKELY( instr->accounts[ i ].index_in_transaction>=txn_out->accounts.cnt ) ) return 0;
  call_state_t * st = malloc( 3UL*sizeof(call_state_t) );
  FD_TEST( st );
  ulong   pre_sz = call_state_get( st+0, NULL, runtime, txn_out, instr );
  uchar * pre    = malloc( pre_sz+1UL );
  FD_TEST( pre );
  call_state_get( st+0, pre, runtime, txn_out, instr );

  struct fd_vm_call_snapshot input[ 2 ] = {0};
  fd_vm_call_snapshot = input;
  int err;
  if( !vm_call_once( runtime, bank, txn_in, txn_out, instr, NULL, &err ) ) {
    fd_vm_call_snapshot = NULL;
    free( pre ); free( st );
    return 0;
  }
  fd_vm_call_snapshot = NULL;
  ulong             got_sz  = call_state_get( st+1, NULL, runtime, txn_out, instr );
  ulong             called  = runtime->instr.trace_length-st[ 0 ].trace_length;
  uchar *           got     = malloc( got_sz+1UL );
  fd_instr_info_t * trace   = malloc( ( called+1UL )*sizeof(fd_instr_info_t) );
  FD_TEST( got && trace );
  call_state_get( st+1, got, runtime, txn_out, instr );
  memcpy( trace, runtime->instr.trace+st[ 0 ].trace_length, called*sizeof(fd_instr_info_t) );
  call_state_put( st+0, pre, runtime, txn_out, instr );

  fd_vm_call_snapshot = input+1;
  call_verifying = 1;
  int want_err = fd_execute_instr( runtime, bank, txn_in, txn_out, instr );
  call_verifying = 0;
  fd_vm_call_snapshot = NULL;

  uchar *         want = malloc( got_sz+1UL );
  FD_TEST( want );
# define SAME( x ) do { if( FD_UNLIKELY( !(x) ) ) { FD_BASE58_ENCODE_32_BYTES( txn_out->accounts.keys[ instr->program_id ].uc, _b58 ); \
    FD_LOG_CRIT(( "an instruction of %s (error %i by its steps, %i in one) differs: not %s", _b58, want_err, err, #x )); } } while(0)
  SAME( err==want_err );
  SAME( call_state_get( st+2, NULL, runtime, txn_out, instr )==got_sz );
  call_state_get( st+2, want, runtime, txn_out, instr );
  SAME( !memcmp( &st[ 1 ].err, &st[ 2 ].err, sizeof(st->err) ) );
  SAME( st[ 1 ].compute_meter        ==st[ 2 ].compute_meter         );
  SAME( st[ 1 ].depleted_units       ==st[ 2 ].depleted_units        );
  SAME( st[ 1 ].accounts_resize_delta==st[ 2 ].accounts_resize_delta );
  SAME( st[ 1 ].return_data.len==st[ 2 ].return_data.len && !memcmp( &st[ 1 ].return_data.program_id, &st[ 2 ].return_data.program_id, 32UL ) );
  SAME( !memcmp( st[ 1 ].return_data.data, st[ 2 ].return_data.data, st[ 1 ].return_data.len ) );
  SAME( st[ 1 ].trace_length==st[ 2 ].trace_length );
  SAME( !runtime->log.log_collector || ( st[ 1 ].log.buf_sz==st[ 2 ].log.buf_sz && st[ 1 ].log.log_sz==st[ 2 ].log.log_sz &&
                                         st[ 1 ].log.warn==st[ 2 ].log.warn && !memcmp( st[ 1 ].log.buf, st[ 2 ].log.buf, st[ 1 ].log.buf_sz ) ) );
  for( ulong k=0UL; k<called; k++ ) {
    fd_instr_info_t const * x = &trace[ k ];
    fd_instr_info_t const * y = &runtime->instr.trace[ st[ 0 ].trace_length+k ];
    SAME( x->program_id==y->program_id && x->stack_height==y->stack_height && x->acct_cnt==y->acct_cnt && x->data_sz==y->data_sz );
    SAME( !memcmp( x->data, y->data, x->data_sz ) );
    SAME( !memcmp( x->accounts, y->accounts, x->acct_cnt*sizeof(fd_instruction_account_t) ) );
  }
  for( ulong i=0UL; i<instr->acct_cnt; i++ ) {
    SAME( st[ 1 ].acct[ i ].lamports  ==st[ 2 ].acct[ i ].lamports   );
    SAME( st[ 1 ].acct[ i ].data_len  ==st[ 2 ].acct[ i ].data_len   );
    SAME( st[ 1 ].acct[ i ].executable==st[ 2 ].acct[ i ].executable );
    SAME( st[ 1 ].acct[ i ].touched   ==st[ 2 ].acct[ i ].touched    );
    SAME( !memcmp( st[ 1 ].acct[ i ].owner, st[ 2 ].acct[ i ].owner, 32UL ) );
  }
  SAME( !memcmp( got, want, got_sz ) );
  /* What the program saw last: its input as it left it, with what the
     programs that it called changed */
  if( !err ) {
    SAME( input[ 0 ].sz==input[ 1 ].sz );
    if( input[ 0 ].sz ) SAME( !memcmp( input[ 0 ].bytes, input[ 1 ].bytes, input[ 0 ].sz ) );
  }
# undef SAME
  free( input[ 1 ].bytes ); free( input[ 0 ].bytes );
  free( want ); free( trace ); free( got ); free( pre ); free( st );
  if( FD_UNLIKELY( fd_ulong_is_pow2( ++fd_vm_call_stat.verified ) ) ) FD_LOG_NOTICE(( "%lu instructions verified (this one with %lu calls)", fd_vm_call_stat.verified, called ));
  *out_err = want_err;
  return 1;
}

int
fd_vm_call( fd_runtime_t *      runtime,
            fd_bank_t *         bank,
            fd_txn_in_t const * txn_in,
            fd_txn_out_t *      txn_out,
            fd_instr_info_t *   instr,
            long *              ticks,
            int *               out_err ) {
  int const mode = __atomic_load_n( &fd_vm_call_cfg, __ATOMIC_RELAXED );
  if( FD_UNLIKELY( mode==FD_VM_CALL_OFF || call_verifying ) ) return 0;
  if( FD_UNLIKELY( mode==FD_VM_CALL_VERIFY && !runtime->instr.stack_sz ) ) return call_verify( runtime, bank, txn_in, txn_out, instr, out_err );
  return vm_call_once( runtime, bank, txn_in, txn_out, instr, ticks, out_err );
}
