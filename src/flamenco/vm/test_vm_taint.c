#include "fd_vm_taint.h"
#include "fd_vm_private.h"

/* Feeds instructions to the taint tracker with chosen register values.
   Two counters, A and B, sit next to each other in the input region. */

#define IN    (FD_VM_MEM_MAP_INPUT_REGION_START)
#define STACK (FD_VM_MEM_MAP_STACK_REGION_START)
#define HEAP  (FD_VM_MEM_MAP_HEAP_REGION_START)
#define A     (IN+64UL)
#define B     (IN+72UL)

static fd_vm_t       vm[1];
static fd_vm_taint_t t[1];

static void
reset( void ) {
  memset( vm, 0, sizeof(vm) );
  memset( t,  0, sizeof(t)  );
  vm->syscall_set = FD_SBPF_SYSCALL_ALL;
  t->watch_cnt = 2UL;
  t->watch[ 0 ] = A;
  t->watch[ 1 ] = B;
  fd_vm_taint_begin( t, vm );
}

static void
op( uchar opcode,
    ulong dst,
    ulong src,
    short off,
    uint  imm ) {
  fd_vm_taint_step( t, vm, 0UL, fd_vm_instr( opcode, dst, src, off, imm ) );
}

#define LDXDW 0x79
#define LDXW  0x61
#define STXDW 0x7b
#define STXW  0x63
#define MOV   0xbf
#define ADDI  0x07
#define ADD   0x0f
#define DIV   0x3f
#define CALL  0x85
#define EXIT  0x95

/* load puts counter vaddr in register r, holding val. */
static void
load( ulong r, ulong vaddr, ulong val ) {
  vm->reg[ 9 ] = vaddr;
  op( LDXDW, r, 9UL, 0, 0U );
  vm->reg[ r ] = val;
}

static ulong
branch( uchar opcode, ulong d, ulong s ) {
  ulong before = t->violation_cnt;
  vm->reg[ 1 ] = d;
  vm->reg[ 2 ] = s;
  op( opcode, 1UL, 2UL, 0, 0U );
  return t->violation_cnt-before;
}

static void
test_flow( void ) {
  /* A copy through registers, stack and heap stays harmless until used */
  reset();
  load( 1UL, A, 5UL );
  vm->reg[ 10 ] = STACK+4096UL;
  op( STXDW, 10UL, 1UL, -8, 0U );
  op( LDXDW, 2UL, 10UL, -8, 0U );
  vm->reg[ 3 ] = HEAP;
  op( STXDW, 3UL, 2UL, 16, 0U );
  op( LDXW,  4UL, 3UL, 20, 0U );
  FD_TEST( !t->violation_cnt && t->load_cnt==1UL );
  FD_TEST( ( t->reg & 0x16U )==0x16U && ( t->raw & 0x16U )==0x06U ); /* half of a counter is tainted, not equal to one */
  op( LDXDW, 5UL, 3UL, 24, 0U );
  FD_TEST( !( t->reg & 0x20U ) );

  /* Overwriting cleans */
  op( MOV, 1UL, 5UL, 0, 0U );
  op( STXDW, 10UL, 5UL, -8, 0U );
  op( LDXDW, 2UL, 10UL, -8, 0U );
  FD_TEST( !( t->reg & 0x6U ) );

  /* Every way out is a violation */
  struct { char const * name; uchar opcode; ulong dst; ulong src; } const sink[] = {
    { "load address",                0x79, 3UL, 1UL },
    { "store address",               0x7b, 1UL, 3UL },
    { "store into the input region", 0x7b, 4UL, 1UL },
    { "divisor",                     0x3f, 3UL, 1UL },
    { "divisor",                     0x9f, 3UL, 1UL },
    { "call target",                 0x8d, 1UL, 1UL },
    { "branch",                      0x5d, 1UL, 3UL }, /* equal now, not later */
    { "branch",                      0x4d, 1UL, 3UL },
    { "branch",                      0x6d, 1UL, 3UL },
  };
  for( ulong i=0UL; i<sizeof(sink)/sizeof(sink[0]); i++ ) {
    reset();
    load( 1UL, A, 7UL );
    vm->reg[ 3 ] = 7UL;
    vm->reg[ 4 ] = IN;
    op( sink[ i ].opcode, sink[ i ].dst, sink[ i ].src, 0, 1U );
    if( FD_UNLIKELY( t->violation_cnt!=1UL || strcmp( t->violation, sink[ i ].name ) ) ) FD_LOG_ERR(( "sink %lu: %lu %s", i, t->violation_cnt, t->violation ? t->violation : "none" ));
  }

  /* A return value, but only from the outermost frame */
  reset();
  load( 0UL, A, 1UL );
  vm->frame_cnt = 1UL;
  op( EXIT, 0UL, 0UL, 0, 0U );
  FD_TEST( !t->violation_cnt );
  vm->frame_cnt = 0UL;
  op( EXIT, 0UL, 0UL, 0, 0U );
  FD_TEST( t->violation_cnt==1UL );

  /* r6 to r9 come back at an exit, r0 to r5 do not */
  reset();
  load( 6UL, A, 1UL );
  op( CALL, 0UL, 0UL, 0, 1U );
  vm->frame_cnt = 1UL;
  op( 0xb7, 6UL, 0UL, 0, 0U );
  load( 5UL, B, 1UL );
  FD_TEST( ( t->reg & 0x60U )==0x20U );
  op( EXIT, 0UL, 0UL, 0, 0U );
  FD_TEST( ( t->reg & 0x60U )==0x60U && ( t->raw & 0x60U )==0x60U );

  /* Not covered: sBPF v2 */
  reset();
  vm->sbpf_version = 2UL;
  op( MOV, 1UL, 2UL, 0, 0U );
  FD_TEST( t->violation_cnt==1UL );
}

static void
test_compare( void ) {
  /* Every unsigned comparison and both equalities, with the counter on
     either side: accepted exactly if no higher value changes it. */
  uchar const ops[ 6 ] = { 0x1d, 0x2d, 0x3d, 0x5d, 0xad, 0xbd };
  for( ulong i=0UL; i<6UL; i++ ) for( ulong x=0UL; x<4UL; x++ ) for( ulong c=0UL; c<4UL; c++ ) for( int side=0; side<2; side++ ) {
    ulong val[ 6 ] = { x, x+1UL, x+2UL, x+3UL, x+4UL, ULONG_MAX };
    int   first = 0, same = 1;
    for( ulong k=0UL; k<6UL; k++ ) {
      ulong d = side ? c : val[ k ], s = side ? val[ k ] : c;
      int r = ops[ i ]==0x1d ? d==s : ops[ i ]==0x2d ? d>s : ops[ i ]==0x3d ? d>=s : ops[ i ]==0x5d ? d!=s : ops[ i ]==0xad ? d<s : d<=s;
      if( !k ) first = r; else same &= r==first;
    }
    reset();
    load( side ? 2UL : 1UL, A, x );
    ulong bad = branch( ops[ i ], side ? c : x, side ? x : c );
    if( FD_UNLIKELY( bad!=(ulong)!same ) ) FD_LOG_ERR(( "op %02x counter %lu against %lu side %d: %lu", ops[ i ], x, c, side, bad ));
    FD_TEST( t->compare_cnt==(ulong)same );
  }

  /* A changed counter, or two of them, gets no such treatment */
  reset(); load( 1UL, A, 100UL ); op( ADDI, 1UL, 0UL, 0, 1U );              FD_TEST( branch( 0x2d, 101UL, 5UL )==1UL );
  reset(); load( 1UL, A, 100UL ); load( 2UL, B, 5UL );                      FD_TEST( branch( 0x2d, 100UL, 5UL )==1UL );

  /* Nor does one put together from halves of two */
  reset();
  vm->reg[ 10 ] = STACK+4096UL;
  vm->reg[ 1 ] = STACK; vm->reg[ 2 ] = A;     vm->reg[ 3 ] = 4UL; op( CALL, 0UL, 0UL, 0, 0x717cc4a3U );
  vm->reg[ 1 ] = STACK+4UL; vm->reg[ 2 ] = B+4UL; vm->reg[ 3 ] = 4UL; op( CALL, 0UL, 0UL, 0, 0x717cc4a3U );
  load( 1UL, STACK, 100UL );
  FD_TEST( ( t->reg & 2U ) && !( t->raw & 2U ) );
  vm->reg[ 1 ] = STACK; vm->reg[ 2 ] = B; vm->reg[ 3 ] = 8UL; t->reg = 0U; op( CALL, 0UL, 0UL, 0, 0x717cc4a3U );
  load( 1UL, STACK, 100UL );
  FD_TEST( ( t->raw & 2U ) && t->raw_idx[ 1 ]==1U && !t->violation_cnt );
}

static void
test_syscalls( void ) {
  struct { uint key; ulong r1; ulong r2; ulong r3; ulong r4; int bad; } const call[] = {
    { 0x717cc4a3U, HEAP,     IN,       256UL, 0UL,   0 }, /* memcpy out of the input region */
    { 0x717cc4a3U, IN+512UL, IN,       256UL, 0UL,   1 }, /* and back into it */
    { 0x717cc4a3U, IN+512UL, IN,       64UL,  0UL,   0 },
    { 0x5fdcde31U, HEAP,     A,        1UL,   STACK, 1 }, /* memcmp */
    { 0x5fdcde31U, HEAP,     A-32UL,   32UL,  STACK, 0 },
    { 0x207559bdU, B,        1UL,      0UL,   0UL,   1 }, /* log */
    { 0x7ef088caU, A-31UL,   0UL,      0UL,   0UL,   1 },
    { 0xa226d3ebU, A,        8UL,      0UL,   0UL,   1 }, /* set return data */
    { 0x3770fb22U, HEAP,     0UL,      64UL,  0UL,   0 }, /* memset */
    { 0xc4947c21U, HEAP,     0UL,      0UL,   0UL,   1 }, /* not covered */
  };
  for( ulong i=0UL; i<sizeof(call)/sizeof(call[0]); i++ ) {
    reset();
    vm->reg[ 1 ] = call[ i ].r1; vm->reg[ 2 ] = call[ i ].r2; vm->reg[ 3 ] = call[ i ].r3; vm->reg[ 4 ] = call[ i ].r4;
    op( CALL, 0UL, 0UL, 0, call[ i ].key );
    if( FD_UNLIKELY( !!t->violation_cnt!=call[ i ].bad ) ) FD_LOG_ERR(( "syscall case %lu: %s", i, t->violation ? t->violation : "accepted" ));
  }

  /* memset cleans, a tainted length does not pass */
  reset();
  vm->reg[ 1 ] = HEAP; vm->reg[ 2 ] = A; vm->reg[ 3 ] = 8UL; op( CALL, 0UL, 0UL, 0, 0x717cc4a3U );
  FD_TEST( t->heap[ 0 ]==1U && t->heap[ 7 ]==8U && !t->heap[ 8 ] );
  vm->reg[ 2 ] = 0UL; op( CALL, 0UL, 0UL, 0, 0x3770fb22U );
  FD_TEST( !t->heap[ 0 ] && !t->violation_cnt );
  load( 3UL, A, 8UL );
  op( CALL, 0UL, 0UL, 0, 0x3770fb22U );
  FD_TEST( t->violation_cnt==1UL );
}

/* What is stored over a counter stays where it is when the counter is
   higher.  The value may be as clean as it likes. */
static void
test_overwrite( void ) {
  struct { uchar opcode; ulong addr; int bad; } const store[] = {
    { 0x7a, A,         1 }, /* stdw, an immediate */
    { 0x7b, B,         1 }, /* stxdw, a clean register */
    { 0x63, A+4UL,     1 }, /* half of it */
    { 0x73, B+7UL,     1 }, /* its last byte */
    { 0x7b, A-8UL,     0 }, /* the word before */
    { 0x73, B+8UL,     0 }, /* the byte after */
    { 0x7b, HEAP,      0 },
  };
  for( ulong i=0UL; i<sizeof(store)/sizeof(store[0]); i++ ) {
    reset();
    vm->reg[ 4 ] = store[ i ].addr;
    vm->reg[ 5 ] = 7UL;
    op( store[ i ].opcode, 4UL, 5UL, 0, 7U );
    if( FD_UNLIKELY( t->violation_cnt!=(ulong)store[ i ].bad || ( store[ i ].bad && strcmp( t->violation, "store over a counter" ) ) ) )
      FD_LOG_ERR(( "store case %lu: %lu %s", i, t->violation_cnt, t->violation ? t->violation : "none" ));
  }

  struct { uint key; ulong r1; ulong r2; ulong r3; ulong r4; ulong r5; int bad; } const call[] = {
    { 0x717cc4a3U, A-4UL,    HEAP,  8UL,   0UL,     0UL,   1 }, /* memcpy of clean bytes */
    { 0x434371f8U, B,        STACK, 8UL,   0UL,     0UL,   1 }, /* memmove */
    { 0x717cc4a3U, IN,       HEAP,  64UL,  0UL,     0UL,   0 }, /* up to the counter */
    { 0x717cc4a3U, B+8UL,    HEAP,  64UL,  0UL,     0UL,   0 }, /* and from behind it */
    { 0x3770fb22U, IN,       0UL,   65UL,  0UL,     0UL,   1 }, /* memset */
    { 0x3770fb22U, IN,       0UL,   64UL,  0UL,     0UL,   0 },
    { 0x5fdcde31U, HEAP,     STACK, 8UL,   A+6UL,   0UL,   1 }, /* the result of memcmp */
    { 0x11f49d86U, HEAP,     0UL,   A-31UL, 0UL,    0UL,   1 }, /* a hash */
    { 0x11f49d86U, HEAP,     0UL,   A-32UL, 0UL,    0UL,   0 },
    { 0x48504a38U, HEAP,     0UL,   HEAP,  HEAP,    B+7UL, 1 }, /* the bump of an address */
    { 0x5d2245e4U, A,        8UL,   HEAP,  0UL,     0UL,   1 }, /* return data */
    { 0x5d2245e4U, HEAP,     8UL,   B,     0UL,     0UL,   1 }, /* and whose it is */
  };
  for( ulong i=0UL; i<sizeof(call)/sizeof(call[0]); i++ ) {
    reset();
    vm->reg[ 1 ] = call[ i ].r1; vm->reg[ 2 ] = call[ i ].r2; vm->reg[ 3 ] = call[ i ].r3; vm->reg[ 4 ] = call[ i ].r4; vm->reg[ 5 ] = call[ i ].r5;
    op( CALL, 0UL, 0UL, 0, call[ i ].key );
    if( FD_UNLIKELY( t->violation_cnt!=(ulong)call[ i ].bad || ( call[ i ].bad && strcmp( t->violation, "store over a counter" ) ) ) )
      FD_LOG_ERR(( "overwriting syscall case %lu: %lu %s", i, t->violation_cnt, t->violation ? t->violation : "none" ));
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_flow();
  test_compare();
  test_syscalls();
  test_overwrite();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
