#include "fd_exec_workload.h"
#include "../vm/fd_vm_base.h"
#include "../../ballet/base58/fd_base58.h"

#include <stdlib.h>

FD_TL fd_exec_workload_t * fd_exec_workload_tls = NULL;

struct sys_ele {
  ulong native;
  ulong interp;
  ulong direct; /* of native */
  ulong ticks;  /* of native */
};

struct prog_ele {
  fd_pubkey_t    key;
  ulong          top;
  ulong          cpi;
  ulong          how[ FD_EXEC_WORKLOAD_HOW_CNT ];
  ulong          cu;
  ulong          ticks;
  struct sys_ele sys[ FD_SBPF_SYSCALL_SLOT_CNT ];
};

#define PROG_MAX  (8192UL) /* power of 2 */
#define FRAME_MAX (32UL)

struct frame {
  struct prog_ele * prog;
  long              t0;
  ulong             cu0;
  ulong             inner_ticks;
  ulong             inner_cu;
  int               how;
};

struct fd_exec_workload {
  ulong              prog_cnt;
  struct prog_ele ** prog; /* open addressing, indexed [0,PROG_MAX) */
  ulong              depth;
  struct frame       frame[ FRAME_MAX ];
};

fd_exec_workload_t *
fd_exec_workload_new( void ) {
  fd_exec_workload_t * w = calloc( 1UL, sizeof(fd_exec_workload_t) );
  if( FD_UNLIKELY( !w ) ) FD_LOG_ERR(( "out of memory" ));
  w->prog = calloc( PROG_MAX, sizeof(struct prog_ele *) );
  if( FD_UNLIKELY( !w->prog ) ) FD_LOG_ERR(( "out of memory" ));
  return w;
}

void
fd_exec_workload_delete( fd_exec_workload_t * w ) {
  for( ulong i=0UL; i<PROG_MAX; i++ ) free( w->prog[ i ] );
  free( w->prog );
  free( w );
}

static struct prog_ele *
prog_query( fd_exec_workload_t * w,
            fd_pubkey_t const *  key ) {
  ulong h = fd_ulong_hash( FD_LOAD( ulong, key->uc )^FD_LOAD( ulong, key->uc+8 ) ) & ( PROG_MAX-1UL );
  while( w->prog[ h ] ) {
    if( fd_pubkey_eq( &w->prog[ h ]->key, key ) ) return w->prog[ h ];
    h = ( h+1UL ) & ( PROG_MAX-1UL );
  }
  if( FD_UNLIKELY( 2UL*++w->prog_cnt>PROG_MAX ) ) FD_LOG_ERR(( "too many programs" ));
  w->prog[ h ] = calloc( 1UL, sizeof(struct prog_ele) );
  if( FD_UNLIKELY( !w->prog[ h ] ) ) FD_LOG_ERR(( "out of memory" ));
  w->prog[ h ]->key = *key;
  return w->prog[ h ];
}

void
fd_exec_workload_instr_begin( fd_exec_workload_t * w,
                              fd_pubkey_t const *  program,
                              int                  is_cpi,
                              ulong                cu ) {
  FD_TEST( w->depth<FRAME_MAX );
  struct prog_ele * p = prog_query( w, program );
  if( is_cpi ) p->cpi++;
  else         p->top++;
  w->frame[ w->depth++ ] = (struct frame){ .prog = p, .cu0 = cu, .how = FD_EXEC_WORKLOAD_BUILTIN, .t0 = fd_tickcount() };
}

void
fd_exec_workload_how( fd_exec_workload_t * w,
                      int                  how ) {
  if( FD_LIKELY( w->depth ) ) w->frame[ w->depth-1UL ].how = how;
}

void
fd_exec_workload_instr_end( fd_exec_workload_t * w,
                            ulong                cu ) {
  struct frame *    f     = &w->frame[ --w->depth ];
  struct prog_ele * p     = f->prog;
  ulong             ticks = (ulong)( fd_tickcount()-f->t0 );
  ulong             used  = fd_ulong_sat_sub( f->cu0, cu );
  p->how[ f->how ]++;
  p->ticks += fd_ulong_sat_sub( ticks, f->inner_ticks );
  p->cu    += fd_ulong_sat_sub( used,  f->inner_cu    );
  if( w->depth ) {
    f[ -1 ].inner_ticks += ticks;
    f[ -1 ].inner_cu    += used;
  }
}

long
fd_exec_workload_syscall_begin( void ) {
  fd_exec_workload_t * w = fd_exec_workload_tls;
  if( FD_UNLIKELY( !w || !w->depth ) ) return 0L;
  return fd_tickcount()-(long)w->frame[ w->depth-1UL ].inner_ticks;
}

void
fd_exec_workload_syscall_end( uint key,
                              long t0,
                              int  direct ) {
  fd_exec_workload_t * w = fd_exec_workload_tls;
  if( FD_UNLIKELY( !w || !w->depth ) ) return;
  struct frame *   f = &w->frame[ w->depth-1UL ];
  struct sys_ele * s = &f->prog->sys[ FD_SBPF_SYSCALL_SLOT( key ) ];
  s->native++;
  s->direct += (ulong)direct;
  s->ticks  += (ulong)( fd_tickcount()-(long)f->inner_ticks-t0 );
}

void
fd_exec_workload_syscall_interp( uint key ) {
  fd_exec_workload_t * w = fd_exec_workload_tls;
  if( FD_UNLIKELY( !w || !w->depth ) ) return;
  w->frame[ w->depth-1UL ].prog->sys[ FD_SBPF_SYSCALL_SLOT( key ) ].interp++;
}

void
fd_exec_workload_write( fd_exec_workload_t * const * w,
                        ulong                        cnt,
                        double                       ticks_per_us,
                        FILE *                       out ) {
  fd_exec_workload_t * sum = fd_exec_workload_new();
  for( ulong k=0UL; k<cnt; k++ ) {
    for( ulong i=0UL; i<PROG_MAX; i++ ) {
      struct prog_ele const * p = w[ k ]->prog[ i ];
      if( !p ) continue;
      struct prog_ele * s = prog_query( sum, &p->key );
      s->top   += p->top;
      s->cpi   += p->cpi;
      s->cu    += p->cu;
      s->ticks += p->ticks;
      for( ulong j=0UL; j<FD_EXEC_WORKLOAD_HOW_CNT; j++ ) s->how[ j ] += p->how[ j ];
      for( ulong j=0UL; j<FD_SBPF_SYSCALL_SLOT_CNT; j++ ) {
        s->sys[ j ].native += p->sys[ j ].native;
        s->sys[ j ].interp += p->sys[ j ].interp;
        s->sys[ j ].direct += p->sys[ j ].direct;
        s->sys[ j ].ticks  += p->sys[ j ].ticks;
      }
    }
  }
  for( ulong i=0UL; i<PROG_MAX; i++ ) {
    struct prog_ele const * p = sum->prog[ i ];
    if( !p ) continue;
    FD_BASE58_ENCODE_32_BYTES( p->key.uc, key );
    fprintf( out, "program %s top %lu cpi %lu builtin %lu direct %lu vm %lu cu %lu us %.1f\n", key, p->top, p->cpi,
             p->how[ FD_EXEC_WORKLOAD_BUILTIN ], p->how[ FD_EXEC_WORKLOAD_DIRECT ], p->how[ FD_EXEC_WORKLOAD_VM ], p->cu, (double)p->ticks/ticks_per_us );
    for( ulong j=0UL; j<FD_SBPF_SYSCALL_SLOT_CNT; j++ ) {
      struct sys_ele const * s = &p->sys[ j ];
      if( !( s->native+s->interp ) ) continue;
      fprintf( out, "syscall %s %s calls %lu interp %lu direct %lu us %.1f\n", key, fd_vm_syscall_tbl[ j ].name, s->native+s->interp, s->interp, s->direct,
               (double)s->ticks/ticks_per_us );
    }
  }
  fd_exec_workload_delete( sum );
}
