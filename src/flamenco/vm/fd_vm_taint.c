#include "fd_vm_taint.h"
#include "fd_vm_private.h"
#include "syscall/fd_vm_syscall.h"

FD_TL fd_vm_taint_t * fd_vm_taint_tls = NULL;

void
fd_vm_taint_begin( fd_vm_taint_t * t,
                   fd_vm_t const * vm ) {
  (void)vm;
  t->reg = 0U;
  t->raw = 0U;
  memset( t->stack, 0, sizeof(t->stack) );
  memset( t->heap,  0, sizeof(t->heap ) );
  t->exec_cnt++;
}

static void
violation( fd_vm_taint_t * t,
           ulong           pc,
           ulong           instr,
           char const *    what ) {
  if( !t->violation_cnt++ ) {
    t->violation    = what;
    t->violation_pc = pc;
    t->violation_op = (uint)( instr & 255UL );
  }
}

/* Taint bytes of [vaddr,vaddr+sz) if it lies in the stack or heap.  An
   access that does not faults, so no taint can be lost there. */

static uchar *
shadow( fd_vm_taint_t * t,
        ulong           vaddr,
        ulong           sz ) {
  ulong off = vaddr & FD_VM_OFFSET_MASK;
  switch( vaddr>>32 ) {
  case FD_VM_STACK_REGION: return ( sz<=FD_VM_STACK_MAX && off<=FD_VM_STACK_MAX-sz ) ? t->stack+off : NULL;
  case FD_VM_HEAP_REGION:  return ( sz<=FD_VM_HEAP_MAX  && off<=FD_VM_HEAP_MAX -sz ) ? t->heap +off : NULL;
  default:                 return NULL;
  }
}

/* Taint of one byte of the input region */

static inline uchar
input_taint( fd_vm_taint_t const * t,
             ulong                 vaddr ) {
  for( ulong i=0UL; i<t->watch_cnt; i++ ) if( vaddr-t->watch[ i ]<8UL ) return (uchar)( 1UL+8UL*i+( vaddr-t->watch[ i ] ) );
  return 0U;
}

static int
mem_tainted( fd_vm_taint_t * t,
             ulong           vaddr,
             ulong           sz ) {
  if( vaddr>>32==FD_VM_INPUT_REGION ) {
    for( ulong i=0UL; i<t->watch_cnt; i++ ) {
      if( vaddr<t->watch[ i ]+8UL && t->watch[ i ]<vaddr+sz ) { t->load_cnt++; return 1; }
    }
    return 0;
  }
  uchar const * s = shadow( t, vaddr, sz );
  if( !s ) return 0;
  for( ulong i=0UL; i<sz; i++ ) if( s[ i ] ) return 1;
  return 0;
}

/* on_counter returns 1 if [vaddr,vaddr+sz) has a byte of a counter. */

static int
on_counter( fd_vm_taint_t const * t,
            ulong                 vaddr,
            ulong                 sz ) {
  if( vaddr>>32!=FD_VM_INPUT_REGION ) return 0;
  for( ulong i=0UL; i<t->watch_cnt; i++ ) {
    ulong w = t->watch[ i ];
    if( vaddr>=w ? vaddr-w<8UL : w-vaddr<sz ) return 1;
  }
  return 0;
}

/* Index of the counter whose eight bytes, in order, are at vaddr, or -1 */

static int
mem_raw( fd_vm_taint_t * t,
         ulong           vaddr ) {
  uchar const * s     = shadow( t, vaddr, 8UL );
  int           in    = vaddr>>32==FD_VM_INPUT_REGION;
  uint          first = s ? s[ 0 ] : in ? input_taint( t, vaddr ) : 0U;
  if( !first || first>8U*FD_VM_TAINT_WATCH_MAX || ( (first-1U) & 7U ) ) return -1;
  for( uint i=1U; i<8U; i++ ) if( ( s ? s[ i ] : in ? input_taint( t, vaddr+i ) : 0U )!=first+i ) return -1;
  return (int)( (first-1U)>>3 );
}

/* Host address of [vaddr,vaddr+sz) for a look at a syscall's arguments.
   NULL if it is not mapped, in which case the syscall fails on it. */

static void const *
peek( fd_vm_t const * vm,
      ulong           vaddr,
      ulong           sz ) {
  ulong region = vaddr>>32;
  ulong off    = vaddr & FD_VM_OFFSET_MASK;
  if( region==FD_VM_INPUT_REGION ) {
    if( !vm->input_mem_regions_cnt ) return NULL;
    fd_vm_input_region_t const * r = &vm->input_mem_regions[ fd_vm_get_input_mem_region_idx( vm, off ) ];
    if( off<r->vaddr_offset || sz>r->region_sz || off-r->vaddr_offset>r->region_sz-sz ) return NULL;
    return (void const *)( r->haddr+( off-r->vaddr_offset ) );
  }
  if( region>=FD_VM_INPUT_REGION ) return NULL;
  ulong max = region==FD_VM_STACK_REGION ? vm->stack_clean : region==FD_VM_HEAP_REGION ? vm->heap_clean : (ulong)vm->region_ld_sz[ region ];
  if( sz>max || off>max-sz ) return NULL;
  return (void const *)( vm->region_haddr[ region ]+off );
}

struct step {
  fd_vm_taint_t * t;
  fd_vm_t const * vm;
  ulong           pc;
  ulong           instr;
};

static void
need_clean( struct step const * s,
            ulong               vaddr,
            ulong               sz,
            char const *        what ) {
  if( sz && mem_tainted( s->t, vaddr, sz ) ) violation( s->t, s->pc, s->instr, what );
}

/* What is stored over a counter does not rise with it, however clean
   it is: the result is not the one shifted, and the runtime compares
   lamports that a program left behind with the account's.  (A program
   may store what happens to be there now.) */

static void
need_off_counters( struct step const * s,
                   ulong               vaddr,
                   ulong               sz ) {
  if( sz && on_counter( s->t, vaddr, sz ) ) violation( s->t, s->pc, s->instr, "store over a counter" );
}

/* An array of (address, length) byte slices, and the slices */

static void
need_clean_slices( struct step const * s,
                   ulong               vaddr,
                   ulong               cnt,
                   char const *        what ) {
  if( cnt>1024UL ) return; /* over every limit there is */
  need_clean( s, vaddr, cnt*sizeof(fd_vm_vec_t), what );
  fd_vm_vec_t const * v = cnt ? peek( s->vm, vaddr, cnt*sizeof(fd_vm_vec_t) ) : NULL;
  for( ulong i=0UL; v && i<cnt; i++ ) need_clean( s, v[ i ].addr, v[ i ].len, what );
}

static void
cpi( struct step const * s,
     ulong const *       r ) {
  char const * what = "CPI argument";
  need_clean( s, r[ 1 ], sizeof(fd_vm_rust_instruction_t), what );
  fd_vm_rust_instruction_t const * ix = peek( s->vm, r[ 1 ], sizeof(fd_vm_rust_instruction_t) );
  if( ix ) {
    need_clean( s, ix->accounts.addr, fd_ulong_min( ix->accounts.len, 1024UL )*FD_VM_RUST_ACCOUNT_META_SIZE, what );
    need_clean( s, ix->data.addr,     fd_ulong_min( ix->data.len, 1UL<<20 ),                                 what );
  }

  /* The lamports of an account info are a pointer to where the runtime
     serialized them (the syscall insists) and the runtime copies them
     between there and the account.  The program learns nothing. */
  ulong cnt = fd_ulong_min( r[ 3 ], 1024UL );
  need_clean( s, r[ 2 ], cnt*sizeof(fd_vm_rust_account_info_t), what );
  fd_vm_rust_account_info_t const * info = cnt ? peek( s->vm, r[ 2 ], cnt*sizeof(fd_vm_rust_account_info_t) ) : NULL;
  for( ulong i=0UL; info && i<cnt; i++ ) {
    need_clean( s, info[ i ].pubkey_addr,       32UL,                                          what );
    need_clean( s, info[ i ].owner_addr,        32UL,                                          what );
    need_clean( s, info[ i ].lamports_box_addr, sizeof(fd_vm_rc_refcell_t)+sizeof(ulong),      what );
    need_clean( s, info[ i ].data_box_addr,     sizeof(fd_vm_rc_refcell_t)+2UL*sizeof(ulong),  what );
  }

  ulong signer_cnt = fd_ulong_min( r[ 5 ], 1024UL );
  need_clean( s, r[ 4 ], signer_cnt*sizeof(fd_vm_vec_t), what );
  fd_vm_vec_t const * seeds = signer_cnt ? peek( s->vm, r[ 4 ], signer_cnt*sizeof(fd_vm_vec_t) ) : NULL;
  for( ulong i=0UL; seeds && i<signer_cnt; i++ ) need_clean_slices( s, seeds[ i ].addr, seeds[ i ].len, what );
}

static void
syscall( struct step const * s,
         uint                key ) {
  fd_vm_taint_t * t = s->t;
  ulong const *   r = s->vm->reg;

  /* Callers leave junk in argument registers a syscall does not take */
  static struct { uint key; uint arg_cnt; } const known[] = {
    { 0x717cc4a3U, 3U }, /* sol_memcpy_ */
    { 0x434371f8U, 3U }, /* sol_memmove_ */
    { 0x3770fb22U, 3U }, /* sol_memset_ */
    { 0x5fdcde31U, 4U }, /* sol_memcmp_ */
    { 0xd7449092U, 5U }, /* sol_invoke_signed_rust */
    { 0x686093bbU, 5U }, /* sol_panic_ */
    { 0xb6fc1a11U, 0U }, /* abort */
    { 0x207559bdU, 2U }, /* sol_log_ */
    { 0x5c2a3178U, 5U }, /* sol_log_64_ */
    { 0x52ba5096U, 0U }, /* sol_log_compute_units_ */
    { 0x7ef088caU, 1U }, /* sol_log_pubkey */
    { 0x7317b434U, 2U }, /* sol_log_data */
    { 0x9377323cU, 4U }, /* sol_create_program_address */
    { 0x48504a38U, 5U }, /* sol_try_find_program_address */
    { 0x11f49d86U, 3U }, /* sol_sha256 */
    { 0xd7793abbU, 3U }, /* sol_keccak256 */
    { 0xa226d3ebU, 2U }, /* sol_set_return_data */
    { 0x5d2245e4U, 3U }, /* sol_get_return_data */
    { 0xd56b5fe9U, 1U }, /* sol_get_clock_sysvar */
    { 0xbf7188f6U, 1U }, /* sol_get_rent_sysvar */
    { 0x13c1b505U, 4U }, /* sol_get_sysvar */
    { 0x85532d94U, 0U }, /* sol_get_stack_height */
  };
  ulong k = 0UL;
  while( k<sizeof(known)/sizeof(known[0]) && known[ k ].key!=key ) k++;
  if( FD_UNLIKELY( k==sizeof(known)/sizeof(known[0]) ) ) { violation( t, s->pc, s->instr, "syscall that is not covered" ); return; }
  uint args = ( (1U<<known[ k ].arg_cnt)-1U )<<1;
  if( FD_UNLIKELY( t->reg & args ) ) violation( t, s->pc, s->instr, "syscall argument" );
  t->reg &= ~1U; /* r0 is set by the syscall */
  t->raw &= ~1U;

  switch( key ) {

  case 0x717cc4a3U:
  case 0x434371f8U: {
    ulong dst = r[ 1 ], src = r[ 2 ], sz = r[ 3 ];
    need_off_counters( s, dst, sz );
    if( sz>FD_VM_STACK_MAX ) { need_clean( s, src, sz, "copy too large to follow" ); break; }
    uchar *       ds  = shadow( t, dst, sz );
    uchar const * ss  = shadow( t, src, sz );
    int           in  = src>>32==FD_VM_INPUT_REGION && mem_tainted( t, src, sz );
    if( !ds ) { need_clean( s, src, sz, "copy into the input region" ); break; }
    if( ss ) memmove( ds, ss, sz );
    else for( ulong i=0UL; i<sz; i++ ) ds[ i ] = in ? input_taint( t, src+i ) : 0U;
    break;
  }

  case 0x3770fb22U: {
    need_off_counters( s, r[ 1 ], r[ 3 ] );
    uchar * ds = shadow( t, r[ 1 ], r[ 3 ] );
    if( ds ) memset( ds, 0, r[ 3 ] );
    break;
  }

  case 0x5fdcde31U:
    need_clean( s, r[ 1 ], r[ 3 ], "memcmp" );
    need_clean( s, r[ 2 ], r[ 3 ], "memcmp" );
    need_off_counters( s, r[ 4 ], 4UL );
    break;

  case 0xd7449092U: cpi( s, r ); break;
  case 0x686093bbU: need_clean( s, r[ 1 ], r[ 2 ], "panic message" ); break;
  case 0x207559bdU: need_clean( s, r[ 1 ], r[ 2 ], "log" ); break;
  case 0x7ef088caU: need_clean( s, r[ 1 ], 32UL,   "log" ); break;
  case 0x7317b434U: need_clean_slices( s, r[ 1 ], r[ 2 ], "log" ); break;
  case 0x9377323cU:
  case 0x48504a38U:
    need_clean_slices( s, r[ 1 ], r[ 2 ], "address seed" );
    need_clean( s, r[ 3 ], 32UL, "address seed" );
    need_off_counters( s, r[ 4 ], 32UL );
    if( key==0x48504a38U ) need_off_counters( s, r[ 5 ], 1UL );
    break;
  case 0x11f49d86U:
  case 0xd7793abbU:
    need_clean_slices( s, r[ 1 ], r[ 2 ], "hash" );
    need_off_counters( s, r[ 3 ], 32UL );
    break;
  case 0xa226d3ebU: need_clean( s, r[ 1 ], r[ 2 ], "return data" ); break;

  /* Writes at most this much.  (The sysvar calls refuse to write to
     the input region.) */
  case 0x5d2245e4U:
    need_off_counters( s, r[ 1 ], r[ 2 ] );
    need_off_counters( s, r[ 3 ], 32UL );
    break;
  default: break;
  }
}

/* A call saves r6 to r9 and gives them back at its exit. */

static void
push( fd_vm_taint_t * t,
      fd_vm_t const * vm ) {
  if( FD_UNLIKELY( vm->frame_cnt>=FD_VM_STACK_FRAME_MAX ) ) return;
  t->saved    [ vm->frame_cnt ] = t->reg;
  t->saved_raw[ vm->frame_cnt ] = t->raw;
  memcpy( t->saved_idx[ vm->frame_cnt ], t->raw_idx, sizeof(t->raw_idx) );
}

/* higher_same returns 1 if the branch op, comparing d with s, goes the
   same way for all values of the counter from its present one up.  d_raw
   says that the counter is d, else it is s. */

static int
higher_same( uint  op,
             ulong d,
             ulong s,
             int   d_raw ) {
  ulong x = d_raw ? d : s; /* the counter */
  ulong c = d_raw ? s : d;
  ulong hi_d = d_raw ? ULONG_MAX : d;
  ulong hi_s = d_raw ? s : ULONG_MAX;
  switch( op>>4 ) {
  case 0x1U:
  case 0x5U: return x>c;                          /* jeq, jne */
  case 0x2U: return ( d> s )==( hi_d> hi_s );     /* the rest are monotone in the counter */
  case 0x3U: return ( d>=s )==( hi_d>=hi_s );
  case 0xaU: return ( d< s )==( hi_d< hi_s );
  case 0xbU: return ( d<=s )==( hi_d<=hi_s );
  default:   return 0;                            /* signed, jset */
  }
}

void
fd_vm_taint_step( fd_vm_taint_t * t,
                  fd_vm_t const * vm,
                  ulong           pc,
                  ulong           instr ) {
  uint  op  = (uint)( instr & 255UL );
  ulong d   = fd_vm_instr_dst( instr );
  ulong s   = fd_vm_instr_src( instr );
  ulong off = fd_vm_instr_offset( instr );
  uint  td  = ( t->reg>>d ) & 1U;
  uint  ts  = ( t->reg>>s ) & 1U;
  uint  rd  = ( t->raw>>d ) & 1U;
  uint  rs  = ( t->raw>>s ) & 1U;

  if( FD_UNLIKELY( vm->sbpf_version>FD_SBPF_V1 ) ) { violation( t, pc, instr, "sBPF version that is not covered" ); return; }

  static uchar const access_sz[ 4 ] = { 4U, 2U, 1U, 8U };
  ulong sz = access_sz[ (op>>3)&3U ];
# define SET( v, r ) do { t->reg = ( t->reg & ~(1U<<d) ) | ( (uint)(v)<<d ); t->raw = ( t->raw & ~(1U<<d) ) | ( (uint)(r)<<d ); } while(0)

  switch( op & 7U ) {

  case 0U: SET( 0U, 0U ); break; /* lddw */

  case 1U: /* load */
    if( FD_UNLIKELY( ts ) ) violation( t, pc, instr, "load address" );
    if( FD_UNLIKELY( mem_tainted( t, vm->reg[ s ]+off, sz ) ) ) {
      int w = sz==8UL ? mem_raw( t, vm->reg[ s ]+off ) : -1;
      SET( 1U, w>=0 );
      t->raw_idx[ d ] = (uchar)w;
    } else SET( 0U, 0U );
    break;

  case 2U: /* store immediate */
  case 3U: { /* store */
    uint v = ( op & 1U ) ? ts : 0U;
    if( FD_UNLIKELY( td ) ) violation( t, pc, instr, "store address" );
    uchar * m = shadow( t, vm->reg[ d ]+off, sz );
    if( FD_LIKELY( m ) ) {
      memset( m, v ? 255 : 0, sz );
      if( FD_UNLIKELY( v && rs && sz==8UL ) ) for( ulong i=0UL; i<8UL; i++ ) m[ i ] = (uchar)( 1UL+8UL*t->raw_idx[ s ]+i );
    }
    else if( FD_UNLIKELY( v ) ) violation( t, pc, instr, "store into the input region" );
    else if( FD_UNLIKELY( on_counter( t, vm->reg[ d ]+off, sz ) ) ) violation( t, pc, instr, "store over a counter" );
    break;
  }

  case 4U:
  case 7U: { /* arithmetic */
    uint code = op>>4;
    int  is_r = !!( op & 8U );
    if( code==0xbU )                  { SET( is_r ? ts : 0U, is_r && rs && ( op & 7U )==7U ); t->raw_idx[ d ] = t->raw_idx[ s ]; } /* mov */
    else if( code==0x8U || code==0xdU ) SET( td, 0U );                                        /* neg, byte order */
    else if( is_r ) {
      if( FD_UNLIKELY( ts && ( code==0x3U || code==0x9U ) ) ) violation( t, pc, instr, "divisor" );
      SET( td|ts, 0U );
    } else SET( td, 0U );
    break;
  }

  case 5U:
    if( op==0x05U ) break; /* ja */
    if( op==0x95U ) {      /* exit */
      if( vm->frame_cnt ) {
        t->reg = ( t->reg & 0x3fU ) | ( t->saved    [ vm->frame_cnt-1UL ] & 0x7c0U );
        t->raw = ( t->raw & 0x3fU ) | ( t->saved_raw[ vm->frame_cnt-1UL ] & 0x7c0U );
        memcpy( t->raw_idx+6, t->saved_idx[ vm->frame_cnt-1UL ]+6, 5UL );
      } else if( FD_UNLIKELY( t->reg & 1U ) ) violation( t, pc, instr, "return value" );
      break;
    }
    if( op==0x85U ) {      /* call or syscall */
      uint imm = fd_vm_instr_imm( instr );
      if( fd_vm_syscall_query( imm, vm->syscall_set ) ) {
        struct step st = { .t = t, .vm = vm, .pc = pc, .instr = instr };
        syscall( &st, imm );
      } else push( t, vm );
      break;
    }
    if( op==0x8dU ) {      /* callx */
      if( FD_UNLIKELY( td || ts || ( ( t->reg>>( fd_vm_instr_imm( instr )&15U ) )&1U ) ) ) violation( t, pc, instr, "call target" );
      push( t, vm );
      break;
    }
    if( !( op & 8U ) ) ts = rs = 0U;
    if( FD_UNLIKELY( td | ts ) ) {
      ulong b = ( op & 8U ) ? vm->reg[ s ] : (ulong)(long)(int)fd_vm_instr_imm( instr );
      if( FD_LIKELY( td+ts==1U && rd+rs==1U && higher_same( op, vm->reg[ d ], b, (int)rd ) ) ) t->compare_cnt++;
      else violation( t, pc, instr, "branch" );
    }
    break;

  default: violation( t, pc, instr, "instruction that is not covered" ); break;
  }
# undef SET
}
