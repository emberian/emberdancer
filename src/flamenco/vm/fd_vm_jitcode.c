#define _GNU_SOURCE
#include "fd_vm_jitcode.h"
#include "../progcache/fd_progcache_clock.h"
#include "fd_vm_private.h"
#include "syscall/fd_vm_syscall.h"
#include "../../ballet/murmur3/fd_murmur3.h"
#include "../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../ballet/sha256/fd_sha256.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#if FD_HAS_X86
#include <cpuid.h>
#endif

#define FD_VM_JITCODE_MAGIC     (0xf17eda2ce7717c0eUL)
#define FD_VM_JITCODE_CTL_MAGIC (0xf17eda2ce7717c72UL)

#define IDX_MASK ((1U<<FD_VM_JITCODE_IDX_BITS)-1U)

FD_STATIC_ASSERT( FD_VM_JITCODE_ENTRY_MAX<=USHRT_MAX, directory_index );
FD_STATIC_ASSERT( FD_VM_JITCODE_ENTRY_MAX==(1UL<<FD_VM_JITCODE_IDX_BITS), native_word );
FD_STATIC_ASSERT( offsetof(fd_vm_jitcode_entry_t, key)<=64UL,             one_line     );

#define WANT_MASK ((1U<<FD_VM_JITCODE_WANT_BITS)-1U)

FD_STATIC_ASSERT( FD_VM_JITCODE_RUN_POOL_SZ>=256UL*sizeof(fd_vm_jitcode_run_t),         pool );
FD_STATIC_ASSERT( !( FD_VM_JITCODE_RUN_POOL_SZ & ( FD_VM_JITCODE_RUN_POOL_SZ-1UL ) ),   pool );

static inline uint
native_ready( ulong idx,
              uint  gen ) {
  return FD_VM_JITCODE_NATIVE_READY | (gen<<FD_VM_JITCODE_IDX_BITS) | (uint)idx;
}

/* Regions ************************************************************/

FD_FN_CONST ulong fd_vm_jitcode_align( void ) { return FD_VM_JITCODE_PAGE_SZ; }

static inline ulong
bitmap_sz( ulong page_cnt ) {
  return fd_ulong_align_up( ( page_cnt+63UL )/64UL*8UL, FD_VM_JITCODE_PAGE_SZ );
}

FD_FN_CONST ulong
fd_vm_jitcode_footprint( ulong code_sz ) {
  ulong page_cnt = code_sz/FD_VM_JITCODE_PAGE_SZ;
  if( FD_UNLIKELY( !page_cnt ) ) return 0UL;
  return fd_ulong_align_up( sizeof(fd_vm_jitcode_t), FD_VM_JITCODE_PAGE_SZ ) + bitmap_sz( page_cnt ) + page_cnt*FD_VM_JITCODE_PAGE_SZ;
}

void *
fd_vm_jitcode_new( void * mem,
                   ulong  code_sz,
                   uint   policy ) {
  ulong footprint = fd_vm_jitcode_footprint( code_sz );
  if( FD_UNLIKELY( !mem || !footprint || !fd_ulong_is_aligned( (ulong)mem, fd_vm_jitcode_align() ) ) ) {
    FD_LOG_WARNING(( "invalid jitcode region" ));
    return NULL;
  }
  if( FD_UNLIKELY( policy>FD_VM_JITCODE_POLICY_FULL ) ) {
    FD_LOG_WARNING(( "invalid jitcode policy %u", policy ));
    return NULL;
  }
  fd_vm_jitcode_t * code = mem;
  memset( code, 0, sizeof(fd_vm_jitcode_t) );
  code->free_cnt = FD_VM_JITCODE_ENTRY_MAX;
  for( ulong i=0UL; i<FD_VM_JITCODE_ENTRY_MAX; i++ ) code->free_idx[ i ] = (ushort)( FD_VM_JITCODE_ENTRY_MAX-1UL-i );
  code->policy     = policy;
  code->region_sz  = footprint;
  code->page_cnt   = code_sz/FD_VM_JITCODE_PAGE_SZ;
  code->bitmap_off = fd_ulong_align_up( sizeof(fd_vm_jitcode_t), FD_VM_JITCODE_PAGE_SZ );
  code->page_off   = code->bitmap_off + bitmap_sz( code->page_cnt );
  memset( (uchar *)mem+code->bitmap_off, 0, bitmap_sz( code->page_cnt ) );
  fd_rwlock_new( &code->lock );
  __atomic_store_n( &code->magic, FD_VM_JITCODE_MAGIC, __ATOMIC_RELEASE );
  return mem;
}

FD_FN_CONST ulong fd_vm_jitcode_ctl_align    ( void ) { return alignof(fd_vm_jitcode_ctl_t); }
FD_FN_CONST ulong fd_vm_jitcode_ctl_footprint( void ) { return sizeof (fd_vm_jitcode_ctl_t); }

void *
fd_vm_jitcode_ctl_new( void * mem ) {
  if( FD_UNLIKELY( !mem || !fd_ulong_is_aligned( (ulong)mem, fd_vm_jitcode_ctl_align() ) ) ) {
    FD_LOG_WARNING(( "invalid jitcode ctl region" ));
    return NULL;
  }
  fd_vm_jitcode_ctl_t * ctl = mem;
  memset( ctl, 0, sizeof(fd_vm_jitcode_ctl_t) );
  ctl->sample = FD_VM_JITCODE_SAMPLE_DEFAULT;
  __atomic_store_n( &ctl->magic, FD_VM_JITCODE_CTL_MAGIC, __ATOMIC_RELEASE );
  return mem;
}

/* Executor side ******************************************************/

fd_vm_jitcode_exec_t *
fd_vm_jitcode_exec_join( fd_vm_jitcode_exec_t *  exec,
                         fd_vm_jitcode_t const * code,
                         fd_vm_jitcode_ctl_t *   ctl ) {
  if( FD_UNLIKELY( !code || !ctl || __atomic_load_n( &code->magic, __ATOMIC_ACQUIRE )!=FD_VM_JITCODE_MAGIC
                                 || __atomic_load_n( &ctl->magic,  __ATOMIC_ACQUIRE )!=FD_VM_JITCODE_CTL_MAGIC ) ) {
    FD_LOG_WARNING(( "jitcode regions are not initialized" ));
    return NULL;
  }
  uint slot = __atomic_load_n( &ctl->reader_cnt, __ATOMIC_RELAXED );
  do {
    if( FD_UNLIKELY( slot>=FD_VM_JITCODE_READER_MAX ) ) {
      FD_LOG_WARNING(( "all %lu jitcode reader slots are taken", FD_VM_JITCODE_READER_MAX ));
      return NULL;
    }
  } while( !__atomic_compare_exchange_n( &ctl->reader_cnt, &slot, slot+1U, 1, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED ) );
  *exec = (fd_vm_jitcode_exec_t){
    .code       = code,
    .ctl        = ctl,
    .reader     = &ctl->reader[ slot ],
    .depth      = 0UL,
    .reuse_seen = __atomic_load_n( &code->reuse_seq, __ATOMIC_ACQUIRE )
  };
  return exec;
}

fd_vm_jitcode_counts_t
fd_vm_jitcode_counts( fd_vm_jitcode_ctl_t const * ctl ) {
  fd_vm_jitcode_counts_t sum = {0};
  uint cnt = __atomic_load_n( &ctl->reader_cnt, __ATOMIC_RELAXED );
  for( uint i=0U; i<cnt; i++ ) {
    fd_vm_jitcode_counts_t const * c = &ctl->reader[ i ].counts;
    sum.interp_calls  += __atomic_load_n( &c->interp_calls,  __ATOMIC_RELAXED );
    sum.interp_cu     += __atomic_load_n( &c->interp_cu,     __ATOMIC_RELAXED );
    sum.sampled_calls += __atomic_load_n( &c->sampled_calls, __ATOMIC_RELAXED );
    sum.sampled_cu    += __atomic_load_n( &c->sampled_cu,    __ATOMIC_RELAXED );
  }
  return sum;
}

/* Only the owning executor writes these.  Metrics can read concurrently. */
static inline void
count_call( ulong * calls,
            ulong * units,
            ulong   cu ) {
  __atomic_store_n( calls, __atomic_load_n( calls, __ATOMIC_RELAXED )+1UL, __ATOMIC_RELAXED );
  __atomic_store_n( units, __atomic_load_n( units, __ATOMIC_RELAXED )+cu,  __ATOMIC_RELAXED );
}

/* Tells compilers that there may be more to do. */
static inline void
need_changed( fd_vm_jitcode_ctl_t * ctl ) {
  __atomic_fetch_add( &ctl->need_seq, 1UL, __ATOMIC_RELEASE );
}

static inline int
need_cas( fd_vm_jitcode_need_t * need,
          uint                   from,
          uint                   to ) {
  return __atomic_load_n( &need->state, __ATOMIC_RELAXED )==from &&
         __atomic_compare_exchange_n( &need->state, &from, to, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED );
}

static inline void
want_free( fd_vm_jitcode_ctl_t *  ctl,
           fd_vm_jitcode_need_t * need ) {
  __atomic_store_n( &need->state, FD_VM_JITCODE_NEED_FREE, __ATOMIC_RELEASE );
  __atomic_fetch_sub( &ctl->want_cnt, 1U, __ATOMIC_RELAXED );
}

/* Gives rec, whose native word was seen, a place among the programs that
   wait for native code.  Returns it, or ULONG_MAX if there is none left
   or another executor was faster: a later call asks again. */
static ulong
request_first( fd_vm_jitcode_exec_t * exec,
               fd_progcache_rec_t *   rec,
               ulong                  rec_idx,
               uint                   syscall_set,
               uint                   seen ) {
  fd_vm_jitcode_ctl_t * ctl = exec->ctl;
  if( FD_UNLIKELY( __atomic_fetch_add( &ctl->want_cnt, 1U, __ATOMIC_RELAXED )>=FD_VM_JITCODE_WANT_MAX ) ) {
    __atomic_fetch_sub( &ctl->want_cnt, 1U, __ATOMIC_RELAXED );
    __atomic_fetch_add( &ctl->drop_cnt, 1UL, __ATOMIC_RELAXED );
    return ULONG_MAX;
  }
  /* The count above holds a place for this call.  The lowest one, so that
     compilers have little to look through. */
  ulong w = 0UL;
  while( !need_cas( &ctl->want[ w ].need, FD_VM_JITCODE_NEED_FREE, FD_VM_JITCODE_NEED_FILLING ) ) w = ( w+1UL )%FD_VM_JITCODE_WANT_MAX;
  fd_vm_jitcode_need_t * need = &ctl->want[ w ].need;

  /* The place stays taken while the record holds this word, so no other
     request can have the same one. */
  uint id      = __atomic_add_fetch( &ctl->req_id, 1U, __ATOMIC_RELAXED );
  uint pending = FD_VM_JITCODE_NATIVE_PENDING | ( ( id<<FD_VM_JITCODE_WANT_BITS ) & ~FD_VM_JITCODE_NATIVE_TAG ) | (uint)w;
  need->rec_idx     = (uint)rec_idx;
  need->syscall_set = syscall_set;
  need->text_cnt    = rec->text_cnt;
  __atomic_store_n( &need->prewarm,  0U,        __ATOMIC_RELAXED );
  __atomic_store_n( &need->native,   pending,   __ATOMIC_RELAXED );
  __atomic_store_n( &need->runs,     0U,        __ATOMIC_RELAXED );
  __atomic_store_n( &need->run_head, ULONG_MAX, __ATOMIC_RELAXED );
  __atomic_store_n( &need->cu,       0UL,       __ATOMIC_RELAXED );
  if( FD_UNLIKELY( !__atomic_compare_exchange_n( &rec->native, &seen, pending, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) ) {
    want_free( ctl, need );
    return ULONG_MAX;
  }
  uint high = __atomic_load_n( &ctl->want_high, __ATOMIC_RELAXED );
  while( high<=(uint)w && !__atomic_compare_exchange_n( &ctl->want_high, &high, (uint)w+1U, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED ) ) {}
  __atomic_store_n( &need->state, FD_VM_JITCODE_NEED_NEW, __ATOMIC_RELEASE );
  need_changed( ctl );
  return w;
}

void const *
fd_vm_jitcode_lookup( fd_vm_jitcode_exec_t * exec,
                      fd_progcache_rec_t *   rec,
                      ulong                  rec_idx,
                      uint                   syscall_set,
                      ulong *                out_idx ) {
  uint native = __atomic_load_n( &rec->native, __ATOMIC_ACQUIRE );
  uint tag    = native & FD_VM_JITCODE_NATIVE_TAG;
  if( FD_UNLIKELY( tag!=FD_VM_JITCODE_NATIVE_READY ) ) {
    *out_idx = !tag                              ? request_first( exec, rec, rec_idx, syscall_set, native ) :
               tag==FD_VM_JITCODE_NATIVE_PENDING ? (ulong)( native & WANT_MASK ) : ULONG_MAX;
    return NULL;
  }

  ulong idx = native & IDX_MASK;
  uint  gen = ( native & ~FD_VM_JITCODE_NATIVE_TAG ) >> FD_VM_JITCODE_IDX_BITS;
  fd_vm_jitcode_entry_t const * e = &exec->code->entry[ idx ];
  if( FD_UNLIKELY( __atomic_load_n( &e->gen, __ATOMIC_ACQUIRE )!=gen ) ) {
    /* evicted since: ask again */
    *out_idx = request_first( exec, rec, rec_idx, syscall_set, native );
    return NULL;
  }
  ulong code_off = __atomic_load_n( &e->code_off, __ATOMIC_ACQUIRE );
  /* The generation matched after the bracket was entered, so the entry
     and its code stay put until the bracket is left.  The identity check
     costs nothing on a line already in cache and catches a record whose
     features changed under it. */
  if( FD_UNLIKELY( !code_off                               ||
                   e->syscall_set  != syscall_set          ||
                   e->text_cnt     != rec->text_cnt        ||
                   e->entry_pc     != rec->entry_pc        ||
                   e->sbpf_version != (uint)rec->sbpf_version ) ) {
    *out_idx = ULONG_MAX;
    return NULL;
  }

  /* Code was written through another mapping by another core.  Caches are
     coherent, but instructions this core fetched ahead from memory that
     held older code are not covered, so the architecture asks for a
     serializing instruction before running code in reused memory. */
  ulong reuse_seq = __atomic_load_n( &exec->code->reuse_seq, __ATOMIC_ACQUIRE );
  if( FD_UNLIKELY( reuse_seq!=exec->reuse_seen ) ) {
#   if FD_HAS_X86
    uint a, b, c, d;
    __cpuid( 0U, a, b, c, d );
    (void)a; (void)b; (void)c; (void)d;
#   endif
    exec->reuse_seen = reuse_seq;
  }

  *out_idx = idx;
  return (uchar const *)exec->code + code_off;
}

fd_vm_jitspec_dir_t const *
fd_vm_jitcode_lookup_spec( fd_vm_jitcode_exec_t * exec,
                           ulong                  idx ) {
  if( FD_UNLIKELY( !exec || idx>=FD_VM_JITCODE_ENTRY_MAX || exec->ctl->spec_disabled ) ) return NULL;
  ulong off = __atomic_load_n( &exec->code->entry[ idx ].spec_off, __ATOMIC_ACQUIRE );
  if( FD_LIKELY( !off ) ) return NULL;
  ulong reuse_seq = __atomic_load_n( &exec->code->reuse_seq, __ATOMIC_ACQUIRE );
  if( FD_UNLIKELY( reuse_seq!=exec->reuse_seen ) ) {
#   if FD_HAS_X86
    uint a, b, c, d;
    __cpuid( 0U, a, b, c, d );
    (void)a; (void)b; (void)c; (void)d;
#   endif
    exec->reuse_seen = reuse_seq;
  }
  return (fd_vm_jitspec_dir_t const *)( (uchar const *)exec->code + off );
}

void
fd_vm_jitcode_spec_notify( fd_vm_jitcode_exec_t * exec,
                           uint                   q ) {
  if( FD_UNLIKELY( !exec || q>=FD_VM_JITSPEC_QUEUE_CNT ) ) return;
  __atomic_store_n( &exec->ctl->spec_job[ q ].state, FD_VM_JITSPEC_JOB_READY, __ATOMIC_RELEASE );
  __atomic_fetch_add( &exec->ctl->spec_pending, 1U, __ATOMIC_RELEASE );
  need_changed( exec->ctl );
}

void
fd_vm_jitcode_prewarm( fd_vm_jitcode_exec_t * exec,
                       fd_progcache_rec_t *   rec,
                       ulong                  rec_idx,
                       uint                   syscall_set ) {
  if( FD_UNLIKELY( !exec || !rec || !rec->data_gaddr ) ) return;
  uint native = __atomic_load_n( &rec->native, __ATOMIC_ACQUIRE );
  if( FD_LIKELY( native & FD_VM_JITCODE_NATIVE_TAG ) ) return;
  ulong w = request_first( exec, rec, rec_idx, syscall_set, native );
  if( FD_UNLIKELY( w==ULONG_MAX ) ) return;
  fd_vm_jitcode_need_t * need = &exec->ctl->want[ w ].need;
  if( FD_LIKELY( __atomic_load_n( &need->native, __ATOMIC_RELAXED )==__atomic_load_n( &rec->native, __ATOMIC_ACQUIRE ) ) ) {
    __atomic_store_n( &need->prewarm, 1U, __ATOMIC_RELEASE );
    need_changed( exec->ctl );
  }
}

ulong
fd_vm_jitcode_prewarm_waiting( fd_vm_jitcode_ctl_t * ctl ) {
  ulong high = __atomic_load_n( &ctl->want_high, __ATOMIC_ACQUIRE );
  ulong cnt  = 0UL;
  for( ulong i=0UL; i<high; i++ ) {
    fd_vm_jitcode_need_t * need  = &ctl->want[ i ].need;
    uint                   state = __atomic_load_n( &need->state, __ATOMIC_ACQUIRE );
    /* One that is TAKEN may only be looked up in the store and go back */
    if( state==FD_VM_JITCODE_NEED_FREE || state==FD_VM_JITCODE_NEED_FILLING ) continue;
    cnt += !__atomic_exchange_n( &need->prewarm, 1U, __ATOMIC_ACQ_REL );
  }
  if( cnt ) need_changed( ctl );
  return cnt;
}

static inline int
spec_eligible_prog( fd_vm_jitcode_t const *     code,
                    fd_vm_jitcode_ctl_t const * ctl,
                    ulong                       sbpf_version,
                    ulong                       text_cnt ) {
  return code->policy==FD_VM_JITCODE_POLICY_TIERED &&
         __atomic_load_n( &ctl->spec_capable, __ATOMIC_RELAXED ) &&
         !__atomic_load_n( &ctl->spec_disabled, __ATOMIC_RELAXED ) &&
         !FD_VM_SBPF_MANUAL_STACK_FRAME_BUMP( sbpf_version ) &&
         text_cnt>=16UL && text_cnt<=250000UL;
}

static inline void
ran_add( fd_vm_jitcode_t const *       code,
         fd_vm_jitcode_ctl_t *         ctl,
         fd_vm_jitcode_entry_t const * e,
         ulong                         idx,
         ulong                         cu,
         ulong                         calls,
         ulong                         line ) {
  fd_vm_jitcode_heat_t * h = &ctl->heat[ idx ];
  if( !__atomic_load_n( &h->settled, __ATOMIC_RELAXED ) && cu ) {
    ulong tot = __atomic_add_fetch( &h->need.cu, cu, __ATOMIC_RELAXED );
    /* Once, when it crosses the line: the rate goes back to 0 when there
       are calls enough. */
    if( FD_UNLIKELY( tot>=line && tot-cu<line ) ) __atomic_store_n( &h->sample, ctl->sample, __ATOMIC_RELAXED );
  }
  if( !__atomic_load_n( &h->spec_armed, __ATOMIC_RELAXED ) ) {
    if( !spec_eligible_prog( code, ctl, e->sbpf_version, e->text_cnt ) ) {
      __atomic_store_n( &h->spec_armed, 2U, __ATOMIC_RELAXED );
      return;
    }
    ulong tcu    = cu    ? __atomic_add_fetch( &h->total_cu,    cu,    __ATOMIC_RELAXED ) : __atomic_load_n( &h->total_cu,    __ATOMIC_RELAXED );
    ulong tcalls = calls ? __atomic_add_fetch( &h->total_calls, calls, __ATOMIC_RELAXED ) : __atomic_load_n( &h->total_calls, __ATOMIC_RELAXED );
    if( tcalls>=FD_VM_JITSPEC_HEAT_CALLS || tcu>=FD_VM_JITSPEC_HEAT_CU ) {
      __atomic_store_n( &h->spec_armed, 1U, __ATOMIC_RELEASE );
    }
  }
}

/* Accounts a call that the settled layout at idx knows nothing about.
   The one that crosses the line has the program sampled again. */
static void
ran_heavy( fd_vm_jitcode_exec_t * exec,
           ulong                  idx,
           ulong                  cu ) {
  fd_vm_jitcode_ctl_t *  ctl  = exec->ctl;
  fd_vm_jitcode_heat_t * h    = &ctl->heat[ idx ];
  ulong                  line = FD_VM_JITCODE_LAYOUT_CU*FD_VM_JITCODE_COST( exec->code->entry[ idx ].text_cnt );
  ulong                  tot  = __atomic_add_fetch( &h->need.cu, cu, __ATOMIC_RELAXED );
  if( FD_LIKELY( tot<line || tot-cu>=line ) ) return;
  __atomic_store_n( &h->heavy, UINT_MAX, __ATOMIC_RELAXED );
  __atomic_fetch_add( &h->relaid, 1U, __ATOMIC_RELAXED );
  __atomic_store_n( &h->settled, 0U, __ATOMIC_RELAXED );
  __atomic_store_n( &h->sample, ctl->sample, __ATOMIC_RELEASE );
}

void
fd_vm_jitcode_ran( fd_vm_jitcode_exec_t * exec,
                   ulong                  idx,
                   ulong                  cu ) {
  fd_vm_jitcode_ctl_t *  ctl = exec->ctl;
  fd_vm_jitcode_heat_t * h   = &ctl->heat[ idx ];
  if( FD_UNLIKELY( !__atomic_load_n( &h->ref, __ATOMIC_RELAXED ) ) ) __atomic_store_n( &h->ref, 1U, __ATOMIC_RELAXED );
  int const settled    = !!__atomic_load_n( &h->settled,    __ATOMIC_RELAXED );
  int const spec_done  = !!__atomic_load_n( &h->spec_armed, __ATOMIC_RELAXED );
  if( FD_UNLIKELY( cu>=(ulong)__atomic_load_n( &h->heavy, __ATOMIC_RELAXED ) ) ) ran_heavy( exec, idx, cu );
  if( FD_LIKELY( ( settled && spec_done ) || ( !cu && settled ) ) ) return;

  fd_vm_jitcode_entry_t const * e    = &exec->code->entry[ idx ];
  uint                          gen  = __atomic_load_n( &e->gen, __ATOMIC_RELAXED );
  ulong                         line = FD_VM_JITCODE_LAYOUT_CU*FD_VM_JITCODE_COST( e->text_cnt );
  ulong                         slot = idx & ( FD_VM_JITCODE_RAN_CNT-1UL );
  fd_vm_jitcode_ran_slot_t *    s    = &exec->ran[ slot ];

  if( FD_UNLIKELY( s->idx1!=(uint)idx+1U || s->gen!=gen ) ) {
    if( s->idx1 && ( s->cu || s->calls ) ) {
      ulong                         oidx = (ulong)( s->idx1-1U );
      fd_vm_jitcode_entry_t const * oe   = &exec->code->entry[ oidx ];
      if( __atomic_load_n( &oe->gen, __ATOMIC_RELAXED )==s->gen ) {
        ran_add( exec->code, ctl, oe, oidx, s->cu, (ulong)s->calls, FD_VM_JITCODE_LAYOUT_CU*FD_VM_JITCODE_COST( oe->text_cnt ) );
      }
      exec->ran_dirty &= ~( 1UL<<slot );
    }
    s->idx1  = (uint)idx+1U;
    s->gen   = gen;
    s->calls = 0U;
    s->cu    = 0UL;
  }

  ulong local   = s->cu + cu;
  uint  lcalls  = s->calls + 1U;
  ulong prev    = settled ? line : __atomic_load_n( &h->need.cu, __ATOMIC_RELAXED );
  if( FD_UNLIKELY( local>=FD_VM_JITCODE_RAN_BATCH || lcalls>=FD_VM_JITSPEC_RAN_CALLS || ( prev<line && prev+local>=line ) ) ) {
    s->cu    = 0UL;
    s->calls = 0U;
    exec->ran_dirty &= ~( 1UL<<slot );
    ran_add( exec->code, ctl, e, idx, local, (ulong)lcalls, line );
  } else {
    s->cu    = local;
    s->calls = lcalls;
    exec->ran_dirty |= 1UL<<slot;
  }
}

void
fd_vm_jitcode_flush( fd_vm_jitcode_exec_t * exec ) {
  ulong dirty = exec->ran_dirty;
  if( FD_LIKELY( !dirty ) ) return;
  exec->ran_dirty = 0UL;
  fd_vm_jitcode_ctl_t * ctl = exec->ctl;
  for( ; dirty; dirty=fd_ulong_pop_lsb( dirty ) ) {
    ulong                      slot  = (ulong)fd_ulong_find_lsb( dirty );
    fd_vm_jitcode_ran_slot_t * s     = &exec->ran[ slot ];
    ulong                      cu    = s->cu;
    uint                       calls = s->calls;
    s->cu    = 0UL;
    s->calls = 0U;
    if( FD_UNLIKELY( ( !cu && !calls ) || !s->idx1 ) ) continue;
    ulong                         idx = (ulong)( s->idx1-1U );
    fd_vm_jitcode_entry_t const * e   = &exec->code->entry[ idx ];
    if( __atomic_load_n( &e->gen, __ATOMIC_RELAXED )==s->gen ) {
      ran_add( exec->code, ctl, e, idx, cu, (ulong)calls, FD_VM_JITCODE_LAYOUT_CU*FD_VM_JITCODE_COST( e->text_cnt ) );
    }
  }
}

void
fd_vm_jitcode_interpreted( fd_vm_jitcode_exec_t *     exec,
                           fd_progcache_rec_t const * rec,
                           ulong                      want,
                           ulong                      cu ) {
  fd_vm_jitcode_ctl_t * ctl = exec->ctl;
  count_call( &exec->reader->counts.interp_calls, &exec->reader->counts.interp_cu, cu );
  if( FD_UNLIKELY( want==ULONG_MAX ) ) return;
  /* If the program was answered meanwhile, the place may be another's.
     Units that slip through between these two lines only move that one
     forward. */
  fd_vm_jitcode_need_t * need = &ctl->want[ want ].need;
  if( FD_UNLIKELY( __atomic_load_n( &need->native, __ATOMIC_RELAXED )!=__atomic_load_n( &rec->native, __ATOMIC_ACQUIRE ) ) ) return;
  __atomic_fetch_add( &need->cu, cu, __ATOMIC_RELAXED );
  need_changed( ctl );
}

/* Copies run into the pool, over the oldest ones there, and makes it the
   last one of need. */
static void
run_put( fd_vm_jitcode_ctl_t *  ctl,
         fd_vm_jitcode_need_t * need,
         uint                   native,
         ulong                  cu,
         fd_vm_jitcode_run_t *  run ) {
  ulong sz = fd_ulong_align_up( offsetof(fd_vm_jitcode_run_t, start)+(ulong)run->cnt*sizeof(uint), 64UL );
  ulong pos, at;
  do { /* a run does not wrap around */
    pos = __atomic_fetch_add( &ctl->run_pos, sz, __ATOMIC_SEQ_CST );
    at  = pos & ( FD_VM_JITCODE_RUN_POOL_SZ-1UL );
  } while( FD_UNLIKELY( at+sz>FD_VM_JITCODE_RUN_POOL_SZ ) );
  fd_vm_jitcode_run_t * r = (fd_vm_jitcode_run_t *)( ctl->run_pool+at );
  run->pos    = pos;
  run->native = native;
  run->cu     = (uint)fd_ulong_min( cu, UINT_MAX );
  run->prev   = __atomic_load_n( &need->run_head, __ATOMIC_RELAXED );
  memcpy( r, run, offsetof(fd_vm_jitcode_run_t, start)+(ulong)run->cnt*sizeof(uint) );
  while( !__atomic_compare_exchange_n( &need->run_head, &run->prev, pos, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) r->prev = run->prev;
}

void
fd_vm_jitcode_want_run( fd_vm_jitcode_exec_t *     exec,
                        fd_progcache_rec_t const * rec,
                        ulong                      want,
                        ulong                      cu,
                        fd_vm_jitcode_run_t *      run ) {
  fd_vm_jitcode_need_t * need   = &exec->ctl->want[ want ].need;
  uint                   native = __atomic_load_n( &rec->native, __ATOMIC_ACQUIRE );
  if( FD_UNLIKELY( !run->cnt || __atomic_load_n( &need->native, __ATOMIC_RELAXED )!=native ) ) return;
  run_put( exec->ctl, need, native, cu, run );
}

void
fd_vm_jitcode_sampled( fd_vm_jitcode_exec_t *     exec,
                       fd_progcache_rec_t const * rec,
                       ulong                      rec_idx,
                       uint                       syscall_set,
                       ulong                      idx,
                       ulong                      cu,
                       fd_vm_jitcode_run_t *      run ) {
  fd_vm_jitcode_ctl_t *  ctl  = exec->ctl;
  fd_vm_jitcode_heat_t * h    = &ctl->heat[ idx ];
  fd_vm_jitcode_need_t * need = &h->need;
  count_call( &exec->reader->counts.sampled_calls, &exec->reader->counts.sampled_cu, cu );
  uint native = __atomic_load_n( &rec->native, __ATOMIC_ACQUIRE );
  if( FD_UNLIKELY( !run->cnt || ( native & IDX_MASK )!=(uint)idx ) ) return;
  run_put( ctl, need, native, cu, run );
  if( FD_LIKELY( __atomic_add_fetch( &need->runs, 1U, __ATOMIC_ACQ_REL )<FD_VM_JITCODE_LAYOUT_RUNS ) ) return;
  __atomic_store_n( &h->sample, 0U, __ATOMIC_RELAXED );
  if( FD_UNLIKELY( !need_cas( need, FD_VM_JITCODE_NEED_FREE, FD_VM_JITCODE_NEED_FILLING ) ) ) return;
  need->native      = native;
  need->rec_idx     = (uint)rec_idx;
  need->syscall_set = syscall_set;
  need->text_cnt    = rec->text_cnt;
  __atomic_fetch_add( &ctl->layout_cnt, 1U, __ATOMIC_RELAXED );
  __atomic_store_n( &need->state, FD_VM_JITCODE_NEED_WAITING, __ATOMIC_RELEASE );
  need_changed( ctl );
}

/* Compiler side: code pages ******************************************/

static inline ulong *
page_bitmap( fd_vm_jitcode_t * code ) {
  return (ulong *)( (uchar *)code+code->bitmap_off );
}

static void
pages_mark( fd_vm_jitcode_t * code,
            ulong             page0,
            ulong             cnt,
            int               used ) {
  ulong * bm = page_bitmap( code );
  for( ulong p=page0; p<page0+cnt; p++ ) {
    ulong bit = 1UL<<( p&63UL );
    if( used ) { FD_TEST( !( bm[ p>>6 ] & bit ) ); bm[ p>>6 ] |=  bit; }
    else       { FD_TEST(    bm[ p>>6 ] & bit   ); bm[ p>>6 ] &= ~bit; }
  }
  if( used ) code->page_used += cnt; else code->page_used -= cnt;
}

/* First fit for cnt pages in [lo,hi), or ULONG_MAX */
static ulong
pages_find( fd_vm_jitcode_t * code,
            ulong             cnt,
            ulong             lo,
            ulong             hi ) {
  ulong const * bm  = page_bitmap( code );
  ulong         run = 0UL;
  for( ulong p=lo; p<hi; p++ ) {
    if( !( p&63UL ) && bm[ p>>6 ]==ULONG_MAX ) { run = 0UL; p += 63UL; continue; }
    if( bm[ p>>6 ] & ( 1UL<<( p&63UL ) ) ) { run = 0UL; continue; }
    if( ++run==cnt ) return p+1UL-cnt;
  }
  return ULONG_MAX;
}

static ulong
pages_alloc( fd_vm_jitcode_t * code,
             ulong             cnt ) {
  if( FD_UNLIKELY( cnt>code->page_cnt-code->page_used ) ) return ULONG_MAX;
  ulong p = pages_find( code, cnt, code->page_hint, code->page_cnt );
  if( p==ULONG_MAX ) p = pages_find( code, cnt, 0UL, code->page_cnt );
  if( p==ULONG_MAX ) return ULONG_MAX;
  pages_mark( code, p, cnt, 1 );
  code->page_hint = p+cnt;
  return p;
}

/* Waits until no executor can still be running code that was made
   unreachable before the call.  A slot joined later cannot have seen
   it either, so the count read here covers everyone. */
static void
quiesce( fd_vm_jitcode_ctl_t const * ctl ) {
  FD_HW_MFENCE();
  uint cnt = __atomic_load_n( &ctl->reader_cnt, __ATOMIC_SEQ_CST );
  for( uint i=0U; i<cnt; i++ ) {
    ulong seq = __atomic_load_n( &ctl->reader[ i ].seq, __ATOMIC_SEQ_CST );
    if( !( seq&1UL ) ) continue;
    while( __atomic_load_n( &ctl->reader[ i ].seq, __ATOMIC_ACQUIRE )==seq ) FD_SPIN_PAUSE();
  }
}

static void
free_entry_pages( fd_vm_jitcode_t *       code,
                  fd_vm_jitcode_ctl_t *   ctl,
                  fd_vm_jitcode_entry_t * e ) {
  pages_mark( code, e->page0, e->page_cnt, 0 );
  if( FD_UNLIKELY( e->spec_dir_off ) ) {
    fd_vm_jitspec_dir_t const * dir = (fd_vm_jitspec_dir_t const *)( (uchar const *)code + e->spec_dir_off );
    uint                        cnt = fd_uint_min( dir->cnt, FD_VM_JITSPEC_WAYS );
    ulong                       dp0 = dir->dir_page0;
    ulong                       dpc = dir->dir_page_cnt;
    for( uint w=0U; w<cnt; w++ ) {
      if( dir->page_cnt[ w ] ) pages_mark( code, dir->page0[ w ], dir->page_cnt[ w ], 0 );
    }
    if( dpc ) pages_mark( code, dp0, dpc, 0 );
    e->spec_dir_off = 0UL;
    e->spec_bytes   = 0UL;
  }
  /* Release any half-filled spec_job slots owned by the evicted entry now
     that quiesce(ctl) has guaranteed no executor is still in-flight on it. */
  if( FD_LIKELY( ctl ) ) {
    ulong idx = (ulong)( e - code->entry );
    for( uint w=0U; w<FD_VM_JITSPEC_WAYS; w++ ) {
      uint st = __atomic_load_n( &ctl->heat[ idx ].spec_state[ w ], __ATOMIC_ACQUIRE );
      if( st==FD_VM_JITSPEC_WAY_WANT_S1 || st==FD_VM_JITSPEC_WAY_BUSY_S0 || st==FD_VM_JITSPEC_WAY_BUSY_S1 ) {
        uint q = ctl->heat[ idx ].spec_qslot[ w ];
        if( q<FD_VM_JITSPEC_QUEUE_CNT && ctl->spec_job[ q ].entry_idx==(uint)idx ) {
          uint exp_f = FD_VM_JITSPEC_JOB_FILLING;
          (void)__atomic_compare_exchange_n( &ctl->spec_job[ q ].state, &exp_f, FD_VM_JITSPEC_JOB_FREE, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED );
        }
        __atomic_store_n( &ctl->heat[ idx ].spec_state[ w ], FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
      }
    }
  }
  if( FD_LIKELY( e->gen<FD_VM_JITCODE_GEN_MAX ) ) code->free_idx[ code->free_cnt++ ] = (ushort)( e-code->entry );
}

/* Directory keys are already digests.  Probe until a match or the
   first empty slot.  At most half the table is occupied. */
#define DIR_MASK (2UL*FD_VM_JITCODE_ENTRY_MAX-1UL)

static inline ulong
dir_slot( fd_vm_jitcode_t const * code,
          uchar const             key[ static 32 ] ) {
  ulong slot = FD_LOAD( ulong, key ) & DIR_MASK;
  while( code->key_idx[ slot ] && memcmp( code->entry[ code->key_idx[ slot ]-1U ].key, key, 32UL ) )
    slot = (slot+1UL) & DIR_MASK;
  return slot;
}

static inline fd_vm_jitcode_entry_t *
dir_query( fd_vm_jitcode_t * code,
           uchar const       key[ static 32 ] ) {
  ushort idx1 = code->key_idx[ dir_slot( code, key ) ];
  return idx1 ? &code->entry[ idx1-1U ] : NULL;
}

/* Close the gap after eviction.  Move a key only when its probe path
   crosses the hole, including paths wrapping around the table. */
static void
dir_remove( fd_vm_jitcode_t * code,
            uchar const       key[ static 32 ] ) {
  ulong hole = dir_slot( code, key );
  for( ulong i=(hole+1UL)&DIR_MASK; code->key_idx[ i ]; i=(i+1UL)&DIR_MASK ) {
    ushort idx1 = code->key_idx[ i ];
    ulong  home = FD_LOAD( ulong, code->entry[ idx1-1U ].key ) & DIR_MASK;
    if( ((hole-home)&DIR_MASK)<((i-home)&DIR_MASK) ) {
      code->key_idx[ hole ] = idx1;
      hole = i;
    }
  }
  code->key_idx[ hole ] = 0U;
}

/* Makes the next cold entry unreachable.  The caller quiesces before it
   frees the entry's pages.  Returns the entry, or NULL if none is live. */
static fd_vm_jitcode_entry_t *
evict_one( fd_vm_jitcode_t *     code,
           fd_vm_jitcode_ctl_t * ctl ) {
  for( ulong step=0UL; step<2UL*FD_VM_JITCODE_ENTRY_MAX; step++ ) {
    ulong idx = code->clock_hand++ % FD_VM_JITCODE_ENTRY_MAX;
    fd_vm_jitcode_entry_t * e = &code->entry[ idx ];
    if( !e->live ) continue;
    if( __atomic_exchange_n( &ctl->heat[ idx ].ref, 0U, __ATOMIC_RELAXED ) ) continue;
    __atomic_store_n( &e->gen, e->gen+1U, __ATOMIC_SEQ_CST );
    __atomic_store_n( &e->code_off, 0UL, __ATOMIC_SEQ_CST );
    __atomic_store_n( &e->spec_off, 0UL, __ATOMIC_SEQ_CST );
    dir_remove( code, e->key );
    e->live = 0U;
    code->stats.evictions++;
    code->stats.entry_cnt--;
    code->stats.code_bytes -= e->code_sz + e->spec_bytes;
    return e;
  }
  return NULL;
}

/* Allocates pages, evicting cold programs until they fit.  Returns
   ULONG_MAX only if they do not fit an empty region. */
static ulong
pages_alloc_evict( fd_vm_jitcode_t *     code,
                   fd_vm_jitcode_ctl_t * ctl,
                   ulong                 cnt ) {
  for(;;) {
    ulong p = pages_alloc( code, cnt );
    if( FD_LIKELY( p!=ULONG_MAX ) ) return p;
    /* One wait covers a batch that frees enough in total */
    fd_vm_jitcode_entry_t * batch[ 64 ];
    ulong                   batch_cnt = 0UL;
    ulong                   freed     = 0UL;
    while( batch_cnt<64UL && freed<cnt ) {
      fd_vm_jitcode_entry_t * e = evict_one( code, ctl );
      if( !e ) break;
      freed += e->page_cnt;
      batch[ batch_cnt++ ] = e;
    }
    if( FD_UNLIKELY( !batch_cnt ) ) return ULONG_MAX;
    quiesce( ctl );
    for( ulong i=0UL; i<batch_cnt; i++ ) free_entry_pages( code, ctl, batch[ i ] );
  }
}

/* Copies machine code into fresh pages.  Returns its offset, or 0. */
static ulong
code_place( fd_vm_jitcode_t *     code,
            fd_vm_jitcode_ctl_t * ctl,
            uchar const *         src,
            ulong                 sz,
            ulong *               out_page0,
            ulong *               out_page_cnt ) {
  ulong cnt = fd_ulong_align_up( sz, FD_VM_JITCODE_PAGE_SZ )/FD_VM_JITCODE_PAGE_SZ;
  ulong p   = pages_alloc_evict( code, ctl, cnt );
  if( FD_UNLIKELY( p==ULONG_MAX ) ) return 0UL;
  ulong off = code->page_off + p*FD_VM_JITCODE_PAGE_SZ;
  memcpy( (uchar *)code+off, src, sz );
  memset( (uchar *)code+off+sz, 0xCC, cnt*FD_VM_JITCODE_PAGE_SZ-sz ); /* int3 */
  if( p<code->page_high ) __atomic_store_n( &code->reuse_seq, code->reuse_seq+1UL, __ATOMIC_RELEASE );
  code->page_high = fd_ulong_max( code->page_high, p+cnt );
  *out_page0    = p;
  *out_page_cnt = cnt;
  return off;
}

/* Compiler side: requests ********************************************/

fd_vm_jitcode_svc_t *
fd_vm_jitcode_svc_init( fd_vm_jitcode_svc_t *            svc,
                        fd_vm_jitcode_t *                code,
                        fd_vm_jitcode_ctl_t *            ctl,
                        fd_progcache_join_t const *      progcache,
                        fd_vm_jitcode_compiler_t const * compiler,
                        fd_vm_jitcode_store_t *          store ) {
  if( FD_UNLIKELY( !code || !ctl || code->magic!=FD_VM_JITCODE_MAGIC || ctl->magic!=FD_VM_JITCODE_CTL_MAGIC ) ) {
    FD_LOG_WARNING(( "jitcode regions are not initialized" ));
    return NULL;
  }
  if( compiler->specialize && compiler->frame_sz ) __atomic_store_n( &ctl->spec_capable, 1U, __ATOMIC_RELEASE );
  code->frame_base    = compiler->frame_base;
  code->has_lazy_read = compiler->has_lazy_read;
  __atomic_store_n( &code->frame_sz, compiler->frame_sz, __ATOMIC_RELEASE );
  *svc = (fd_vm_jitcode_svc_t){ .code=code, .ctl=ctl, .progcache=progcache, .compiler=compiler, .store=store, .seen=ULONG_MAX };
  if( compiler->profile_new && code->policy!=FD_VM_JITCODE_POLICY_QUICK && ctl->sample ) {
    svc->run = malloc( sizeof(fd_vm_jitcode_run_t) );
    if( FD_LIKELY( svc->run ) ) __atomic_store_n( &ctl->learn, 1U, __ATOMIC_RELEASE );
  }
  return svc;
}

void
fd_vm_jitcode_svc_fini( fd_vm_jitcode_svc_t * svc ) {
  free( svc->run );
  free( svc->order );
  free( svc->buf );
  free( svc->code_buf );
  memset( svc, 0, sizeof(fd_vm_jitcode_svc_t) );
}

static uchar *
buf_reserve( uchar ** buf,
             ulong *  buf_sz,
             ulong    sz ) {
  if( FD_UNLIKELY( sz>*buf_sz ) ) {
    ulong nsz = fd_ulong_max( sz, 2UL*( *buf_sz ) );
    free( *buf );
    *buf    = malloc( nsz );
    *buf_sz = *buf ? nsz : 0UL;
  }
  return *buf;
}

/* The offset indirect calls are relative to, as fd_vm_init derives it */
static inline uint
rec_text_off( fd_progcache_rec_t const * rec ) {
  return FD_VM_SBPF_ENABLE_LOWER_RODATA_VADDR( (ulong)rec->sbpf_version ) ? 0U : rec->text_off;
}

/* Copies the program of req's record if the record still holds the
   native word of the request.  Returns 0 if it does not. */
static int
snapshot( fd_vm_jitcode_svc_t *        svc,
          fd_vm_jitcode_need_t const * req,
          fd_vm_jitcode_prog_t *       prog ) {
  fd_progcache_join_t const * pc = svc->progcache;
  if( FD_UNLIKELY( (ulong)req->rec_idx>=pc->rec.max ) ) return 0;
  fd_progcache_rec_t * rec = pc->rec.ele + req->rec_idx;

  /* A free record stays write-locked, so never wait for the lock: if a
     writer has it, the program this request is about is gone. */
  while( !fd_rwlock_tryread( &rec->lock ) ) {
    if( atomic_load_explicit( &rec->lock.value, memory_order_relaxed )==FD_RWLOCK_WRITE_LOCK ) return 0;
    FD_SPIN_PAUSE();
  }
  /* No one can recycle the record from here until the unlock. */
  int ok = 0;
  if( FD_LIKELY( __atomic_load_n( &rec->native, __ATOMIC_ACQUIRE )==req->native &&
                 !fd_prog_state_is_loading( rec ) && rec->data_gaddr && rec->text_cnt ) ) {
    fd_sbpf_calldests_t const * calldests = rec->sbpf_version<3 ? fd_progcache_rec_calldests( rec, pc->data_base ) : NULL;
    ulong text_sz   = 8UL*(ulong)rec->text_cnt;
    ulong pairs_max = rec->sbpf_version<3 ? 1UL + ( calldests ? fd_sbpf_calldests_cnt( calldests ) : 0UL ) : 0UL;
    ulong ro_sz     = (ulong)rec->rodata_sz;
    ulong ro_off    = fd_ulong_align_up( text_sz+8UL*pairs_max, 16UL );
    uchar * buf = buf_reserve( &svc->buf, &svc->buf_sz, ro_off+ro_sz );
    if( FD_LIKELY( buf ) ) {
      uchar const * rec_ro = fd_progcache_rec_rodata( rec, pc->data_base );
      memcpy( buf, rec_ro+rec->text_off, text_sz );
      uint * pairs = (uint *)( buf+text_sz );
      ulong  cnt   = 0UL;
      if( pairs_max ) {
        pairs[ 0 ] = FD_SBPF_ENTRYPOINT_HASH;
        pairs[ 1 ] = rec->entry_pc;
        cnt = 1UL;
        if( calldests ) {
          for( ulong pc_=fd_sbpf_calldests_const_iter_init( calldests ); !fd_sbpf_calldests_const_iter_done( pc_ );
                     pc_=fd_sbpf_calldests_const_iter_next( calldests, pc_ ) ) {
            if( FD_UNLIKELY( pc_>=(ulong)rec->text_cnt || cnt>=pairs_max ) ) break;
            pairs[ 2UL*cnt     ] = fd_pchash( (uint)pc_ );
            pairs[ 2UL*cnt+1UL ] = (uint)pc_;
            cnt++;
          }
        }
      }
      if( ro_sz ) memcpy( buf+ro_off, rec_ro, ro_sz );
      *prog = (fd_vm_jitcode_prog_t){
        .text           = buf,
        .text_sz        = text_sz,
        .text_off       = rec_text_off( rec ),
        .rodata         = buf+ro_off,
        .rodata_sz      = ro_sz,
        .entry_pc       = rec->entry_pc,
        .sbpf_version   = rec->sbpf_version,
        .syscall_set    = req->syscall_set,
        .func_pairs     = cnt ? pairs : NULL,
        .func_pairs_cnt = cnt
      };
      ok = 1;
    }
  }
  fd_rwlock_unread( &rec->lock );
  return ok;
}

/* The key covers every input of the compiler, so equal keys mean
   interchangeable code.  That includes the read-only data: code of the
   whole program does not depend on it, but a specialization, which is
   published in the same entry, has what it loads from there worked in. */
static void
prog_key( fd_vm_jitcode_prog_t const * prog,
          uchar                        key[ static 32 ] ) {
  ulong meta[ 7 ] = { prog->text_sz, prog->text_off, prog->entry_pc, prog->sbpf_version, prog->syscall_set, prog->func_pairs_cnt, prog->rodata_sz };
  fd_sha256_t _sha[1];
  fd_sha256_t * sha = fd_sha256_init( fd_sha256_join( fd_sha256_new( _sha ) ) );
  fd_sha256_append( sha, meta, sizeof(meta) );
  fd_sha256_append( sha, prog->text, prog->text_sz );
  if( prog->func_pairs_cnt ) fd_sha256_append( sha, prog->func_pairs, 8UL*prog->func_pairs_cnt );
  if( prog->rodata_sz      ) fd_sha256_append( sha, prog->rodata, prog->rodata_sz );
  fd_sha256_fini( sha, key );
}

static void
answer( fd_vm_jitcode_svc_t *       svc,
        fd_vm_jitcode_need_t const * req,
        uint                        native ) {
  uint expected = req->native;
  if( FD_UNLIKELY( !__atomic_compare_exchange_n( &svc->progcache->rec.ele[ req->rec_idx ].native, &expected, native, 0,
                                                 __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) ) {
    __atomic_fetch_add( &svc->code->stats.stale_requests, 1UL, __ATOMIC_RELAXED );
  }
}

/* What is known of a layout, in one word as it is in the store: the
   number of calls behind it and the units of the largest of them, in
   steps of LAID_STEP rounded up, 0 if they were not recorded. */
#define LAID_STEP (64UL)

static inline uint
laid_pack( ulong runs,
           ulong max_cu ) {
  return (uint)( fd_ulong_min( runs, USHORT_MAX ) | ( fd_ulong_min( ( max_cu+LAID_STEP-1UL )/LAID_STEP, USHORT_MAX )<<16 ) );
}

static inline ulong laid_runs  ( uint laid ) { return (ulong)( laid & USHORT_MAX );     }
static inline ulong laid_max_cu( uint laid ) { return (ulong)( laid>>16 )*LAID_STEP; }

/* Whether code laid out by laid stays as it is. */
static inline int
is_settled( fd_vm_jitcode_ctl_t const * ctl,
            uint                        laid ) {
  return !ctl->learn || laid_runs( laid )>=FD_VM_JITCODE_LAYOUT_RUNS_MIN;
}

/* The program of h has code laid out by laid that stays, unless calls
   turn up that are far heavier than those behind it. */
static void
heat_settle( fd_vm_jitcode_ctl_t const * ctl,
             fd_vm_jitcode_heat_t *      h,
             uint                        laid ) {
  ulong max_cu = laid_max_cu( laid );
  uint  heavy  = !ctl->learn || !max_cu || __atomic_load_n( &h->relaid, __ATOMIC_RELAXED )>=FD_VM_JITCODE_RELAYOUT_MAX ? UINT_MAX :
                 (uint)fd_ulong_max( FD_VM_JITCODE_HEAVY_GAIN*max_cu, FD_VM_JITCODE_HEAVY_CU );
  __atomic_store_n( &h->need.cu, 0UL,   __ATOMIC_RELAXED );
  __atomic_store_n( &h->settled, 1U,    __ATOMIC_RELEASE );
  __atomic_store_n( &h->heavy,   heavy, __ATOMIC_RELEASE );
}

/* Publishes code for a new program.  Returns its directory entry, or
   NULL if it is larger than the whole region.  Caller holds the lock. */
static fd_vm_jitcode_entry_t *
dir_insert( fd_vm_jitcode_t *            code,
            fd_vm_jitcode_ctl_t *        ctl,
            fd_vm_jitcode_prog_t const * prog,
            uchar const                  key[ static 32 ],
            uint                         tier,
            uint                         laid,
            uchar const *                src,
            ulong                        sz ) {
  ulong page0, page_cnt;
  ulong off = code_place( code, ctl, src, sz, &page0, &page_cnt );
  if( FD_UNLIKELY( !off ) ) return NULL;

  while( FD_UNLIKELY( !code->free_cnt ) ) {
    fd_vm_jitcode_entry_t * victim = evict_one( code, ctl );
    if( FD_UNLIKELY( !victim ) ) { /* every generation of every entry is used up */
      pages_mark( code, page0, page_cnt, 0 );
      return NULL;
    }
    quiesce( ctl );
    free_entry_pages( code, ctl, victim );
  }

  ulong idx = code->free_idx[ --code->free_cnt ];
  fd_vm_jitcode_entry_t * e = &code->entry[ idx ];
  /* Evicted while it waited for a second compile or left an orphaned half-filled spec_job */
  if( FD_UNLIKELY( need_cas( &ctl->heat[ idx ].need, FD_VM_JITCODE_NEED_WAITING, FD_VM_JITCODE_NEED_TAKEN ) ) ) __atomic_fetch_sub( &ctl->layout_cnt, 1U, __ATOMIC_RELAXED );
  for( uint w=0U; w<FD_VM_JITSPEC_WAYS; w++ ) {
    if( __atomic_load_n( &ctl->heat[ idx ].spec_state[ w ], __ATOMIC_ACQUIRE )==FD_VM_JITSPEC_WAY_WANT_S1 ) {
      uint q = ctl->heat[ idx ].spec_qslot[ w ];
      if( q<FD_VM_JITSPEC_QUEUE_CNT && ctl->spec_job[ q ].entry_idx==(uint)idx ) {
        uint exp_f = FD_VM_JITSPEC_JOB_FILLING;
        (void)__atomic_compare_exchange_n( &ctl->spec_job[ q ].state, &exp_f, FD_VM_JITSPEC_JOB_FREE, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED );
      }
    }
  }
  memset( &ctl->heat[ idx ], 0, sizeof(fd_vm_jitcode_heat_t) );
  ctl->heat[ idx ].ref           = 1U;
  ctl->heat[ idx ].heavy         = UINT_MAX;
  ctl->heat[ idx ].need.run_head = ULONG_MAX;
  if( is_settled( ctl, laid ) ) heat_settle( ctl, &ctl->heat[ idx ], laid );
  memcpy( e->key, key, 32UL );
  e->text_cnt     = (uint)( prog->text_sz/8UL );
  e->text_off     = (uint)prog->text_off;
  e->entry_pc     = (uint)prog->entry_pc;
  e->sbpf_version = (uint)prog->sbpf_version;
  e->syscall_set  = prog->syscall_set;
  e->code_sz      = sz;
  e->page0        = page0;
  e->page_cnt     = page_cnt;
  e->spec_dir_off = 0UL;
  e->spec_bytes   = 0UL;
  e->tier         = tier;
  e->live         = 1U;
  code->key_idx[ dir_slot( code, key ) ] = (ushort)(idx+1UL);
  __atomic_store_n( &e->spec_off, 0UL, __ATOMIC_RELEASE );
  __atomic_store_n( &e->code_off, off, __ATOMIC_RELEASE );
  code->stats.entry_cnt++;
  code->stats.code_bytes += sz;
  return e;
}

static int
store_get( fd_vm_jitcode_svc_t * svc,
           uchar const           key[ static 32 ],
           uint                  tier,
           uchar const **        code,
           ulong *               code_sz,
           uint *                laid );

static void
store_put( fd_vm_jitcode_svc_t *        svc,
           fd_vm_jitcode_prog_t const * prog,
           uchar const                  key[ static 32 ],
           uint                         tier,
           void const *                 blob,
           ulong                        blob_sz,
           uint                         laid );

static inline uint
policy_tier( fd_vm_jitcode_t const * code ) {
  return code->policy==FD_VM_JITCODE_POLICY_FULL ? FD_VM_JITCODE_TIER_FULL : FD_VM_JITCODE_TIER_QUICK;
}

/* Copies the run at pos of the pool to svc->run.  Returns 0 if it was
   overwritten. */
static int
run_get( fd_vm_jitcode_svc_t * svc,
         ulong                 pos ) {
  fd_vm_jitcode_ctl_t *       ctl = svc->ctl;
  fd_vm_jitcode_run_t const * r   = (fd_vm_jitcode_run_t const *)( ctl->run_pool+( pos & ( FD_VM_JITCODE_RUN_POOL_SZ-1UL ) ) );
  ulong const                 hdr = offsetof(fd_vm_jitcode_run_t, start);
  if( FD_UNLIKELY( __atomic_load_n( &ctl->run_pos, __ATOMIC_SEQ_CST )-pos>FD_VM_JITCODE_RUN_POOL_SZ ) ) return 0;
  memcpy( svc->run, r, hdr );
  ulong at = pos & ( FD_VM_JITCODE_RUN_POOL_SZ-1UL );
  ulong sz = (ulong)svc->run->cnt*sizeof(uint);
  if( FD_UNLIKELY( svc->run->pos!=pos || svc->run->cnt>FD_VM_JITCODE_RUN_BLOCK_MAX || at+hdr+sz>FD_VM_JITCODE_RUN_POOL_SZ ) ) return 0;
  memcpy( svc->run->start, r->start, sz );
  /* Executors move run_pos before they write */
  FD_HW_MFENCE();
  return __atomic_load_n( &ctl->run_pos, __ATOMIC_SEQ_CST )-pos<=FD_VM_JITCODE_RUN_POOL_SZ;
}

/* What is known about the blocks of the program with this key: what the
   store has and the calls noted for need, whose native word was native.
   NULL if nothing is.  *out_laid tells of the calls behind it. */
static void *
profile_make( fd_vm_jitcode_svc_t *        svc,
              fd_vm_jitcode_prog_t const * prog,
              uchar const                  key[ static 32 ],
              fd_vm_jitcode_need_t const * need,
              uint                         native,
              uint *                       out_laid ) {
  *out_laid = 0U;
  if( !svc->run ) return NULL;
  fd_vm_jitcode_compiler_t const * c = svc->compiler;
  void *        profile = NULL;
  uchar const * src;
  ulong         sz;
  uint          laid;
  ulong         max_cu = 0UL;
  if( store_get( svc, key, FD_VM_JITCODE_PROFILE, &src, &sz, &laid ) ) {
    /* A record's code starts 104 bytes into an aligned buffer */
    profile = c->profile_read( (uint const *)fd_type_pun_const( src ), sz/sizeof(uint) );
    if( FD_LIKELY( profile ) ) max_cu = laid_max_cu( laid );
  }
  if( !profile ) profile = c->profile_new();
  if( FD_UNLIKELY( !profile ) ) return NULL;
  if( FD_UNLIKELY( c->profile_program( profile, prog->text, prog->text_sz, (uint)prog->sbpf_version, prog->func_pairs, prog->func_pairs_cnt ) ) ) {
    c->profile_free( profile );
    return NULL;
  }
  uint noted = fd_uint_min( __atomic_load_n( &need->runs, __ATOMIC_ACQUIRE ), FD_VM_JITCODE_WANT_RUNS );
  uint got   = 0U;
  for( ulong pos=__atomic_load_n( &need->run_head, __ATOMIC_ACQUIRE ); pos!=ULONG_MAX && got<FD_VM_JITCODE_WANT_RUNS; got++ ) {
    if( FD_UNLIKELY( !run_get( svc, pos ) ) ) {
      __atomic_fetch_add( &svc->code->stats.runs_lost, (ulong)( noted-fd_uint_min( noted, got ) ), __ATOMIC_RELAXED );
      break;
    }
    if( FD_UNLIKELY( svc->run->native!=native ) ) break; /* left by a program that had this place before */
    if( FD_UNLIKELY( c->profile_add_run( profile, svc->run->kind, svc->run->start, svc->run->cnt ) ) ) break;
    max_cu = fd_ulong_max( max_cu, (ulong)svc->run->cu );
    /* Older ones only: a chain read while it changes must not go round */
    if( FD_UNLIKELY( svc->run->prev!=ULONG_MAX && svc->run->prev>=pos ) ) break;
    pos = svc->run->prev;
  }
  ulong runs = (ulong)c->profile_runs( profile );
  if( FD_LIKELY( runs ) ) {
    *out_laid = laid_pack( runs, max_cu );
    return profile;
  }
  c->profile_free( profile );
  return NULL;
}

/* Points prog->order at the layout profile asks for. */
static void
profile_apply( fd_vm_jitcode_svc_t *  svc,
               fd_vm_jitcode_prog_t * prog,
               void const *           profile ) {
  prog->order     = NULL;
  prog->order_cnt = 0UL;
  if( !profile ) return;
  long cnt = svc->compiler->profile_order( profile, svc->order, svc->order_max );
  if( FD_UNLIKELY( cnt>(long)svc->order_max ) ) {
    uint * order = realloc( svc->order, (ulong)cnt*sizeof(uint) );
    if( FD_UNLIKELY( !order ) ) return;
    svc->order     = order;
    svc->order_max = (ulong)cnt;
    cnt = svc->compiler->profile_order( profile, svc->order, svc->order_max );
  }
  if( FD_UNLIKELY( cnt<=0L ) ) return;
  prog->order     = svc->order;
  prog->order_cnt = (ulong)cnt;
}

/* Keeps profile for the program with this key: it outlives a change of
   the compiler. */
static void
profile_put( fd_vm_jitcode_svc_t *        svc,
             fd_vm_jitcode_prog_t const * prog,
             uchar const                  key[ static 32 ],
             void const *                 profile,
             uint                         laid ) {
  ulong  cnt  = svc->compiler->profile_write( profile, NULL, 0UL );
  uint * blob = malloc( cnt*sizeof(uint) );
  if( FD_UNLIKELY( !blob ) ) return;
  svc->compiler->profile_write( profile, blob, cnt );
  store_put( svc, prog, key, FD_VM_JITCODE_PROFILE, blob, cnt*sizeof(uint), laid );
  free( blob );
}

/* Compiles prog, laid out by the calls noted for need, and keeps code
   and profile.  Returns the compiler's handle, or NULL. */
static void *
compile( fd_vm_jitcode_svc_t *        svc,
         fd_vm_jitcode_prog_t *       prog,
         uchar const                  key[ static 32 ],
         fd_vm_jitcode_need_t const * need,
         uint                         native,
         uint *                       out_laid,
         uchar const **               out_code,
         ulong *                      out_sz ) {
  uint   tier    = policy_tier( svc->code );
  void * profile = profile_make( svc, prog, key, need, native, out_laid );
  profile_apply( svc, prog, profile );
  prog->resumable = spec_eligible_prog( svc->code, svc->ctl, prog->sbpf_version, prog->text_sz/8UL );
  void * h = svc->compiler->compile( svc->compiler->ctx, prog, tier, out_code, out_sz );
  if( FD_LIKELY( h ) ) {
    __atomic_fetch_add( tier==FD_VM_JITCODE_TIER_FULL ? &svc->code->stats.full_compiles : &svc->code->stats.quick_compiles, 1UL, __ATOMIC_RELAXED );
    if( svc->store ) {
      store_put( svc, prog, key, tier, *out_code, *out_sz, *out_laid );
      if( profile ) profile_put( svc, prog, key, profile, *out_laid );
    }
  }
  if( profile ) svc->compiler->profile_free( profile );
  return h;
}

/* Replaces the code of live entry e.  Caller holds the lock. */
static void
dir_replace( fd_vm_jitcode_t *       code,
             fd_vm_jitcode_ctl_t *   ctl,
             fd_vm_jitcode_entry_t * e,
             uchar const *           src,
             ulong                   sz ) {
  /* Placing the code may evict, and must not evict e */
  uint gen = e->gen;
  ctl->heat[ e-code->entry ].ref = 1U;
  ulong page0, page_cnt;
  ulong off = code_place( code, ctl, src, sz, &page0, &page_cnt );
  if( FD_UNLIKELY( !off ) ) return;
  if( FD_UNLIKELY( !e->live || e->gen!=gen ) ) {
    pages_mark( code, page0, page_cnt, 0 ); /* evicted to make room for itself */
    return;
  }
  ulong old_page0 = e->page0, old_cnt = e->page_cnt;
  code->stats.code_bytes += sz-e->code_sz;
  e->page0    = page0;
  e->page_cnt = page_cnt;
  e->code_sz  = sz;
  __atomic_store_n( &e->code_off, off, __ATOMIC_SEQ_CST );
  quiesce( ctl );
  pages_mark( code, old_page0, old_cnt, 0 );
}

/* Answers need with an entry that already exists.  Releases the lock. */
static void
answer_shared( fd_vm_jitcode_svc_t *         svc,
               fd_vm_jitcode_need_t const *  need,
               fd_vm_jitcode_entry_t const * e ) {
  ulong idx    = (ulong)( e-svc->code->entry );
  uint  native = native_ready( idx, e->gen );
  svc->code->stats.shared_hits++;
  svc->ctl->heat[ idx ].ref = 1U;
  fd_rwlock_unwrite( &svc->code->lock );
  answer( svc, need, native );
}

/* Publishes code for need's program unless another compiler was faster,
   and answers it. */
static void
publish( fd_vm_jitcode_svc_t *        svc,
         fd_vm_jitcode_need_t const * need,
         fd_vm_jitcode_prog_t const * prog,
         uchar const                  key[ static 32 ],
         uint                         laid,
         uchar const *                src,
         ulong                        sz ) {
  fd_vm_jitcode_t * code = svc->code;
  fd_rwlock_write( &code->lock );
  fd_vm_jitcode_entry_t * e = dir_query( code, key );
  if( FD_UNLIKELY( e ) ) {
    answer_shared( svc, need, e );
    return;
  }
  e = dir_insert( code, svc->ctl, prog, key, policy_tier( code ), laid, src, sz );
  uint native = e ? native_ready( (ulong)( e-code->entry ), e->gen ) : FD_VM_JITCODE_NATIVE_REJECTED;
  fd_rwlock_unwrite( &code->lock );
  answer( svc, need, native );
}

/* Serves the program at a place that this compiler has taken.  With
   look, only if there is code for it already: else it goes on waiting
   for its turn. */
static void
serve_first( fd_vm_jitcode_svc_t *  svc,
             fd_vm_jitcode_need_t * need,
             int                    look ) {
  fd_vm_jitcode_t *    code = svc->code;
  fd_vm_jitcode_prog_t prog[1];
  uchar                key[ 32 ];
  if( FD_UNLIKELY( !snapshot( svc, need, prog ) ) ) {
    answer( svc, need, 0U ); /* if the word is still there, let a later call ask again */
    want_free( svc->ctl, need );
    return;
  }
  prog_key( prog, key );

  fd_rwlock_write( &code->lock );
  fd_vm_jitcode_entry_t * e = dir_query( code, key );
  if( e ) {
    answer_shared( svc, need, e );
    want_free( svc->ctl, need );
    return;
  }
  fd_rwlock_unwrite( &code->lock );

  uchar const * src;
  ulong         sz;
  uint          laid;
  if( look ) {
    if( store_get( svc, key, policy_tier( code ), &src, &sz, &laid ) ) {
      __atomic_fetch_add( &code->stats.store_hits, 1UL, __ATOMIC_RELAXED );
      publish( svc, need, prog, key, laid, src, sz );
      want_free( svc->ctl, need );
      return;
    }
    __atomic_store_n( &need->state, FD_VM_JITCODE_NEED_WAITING, __ATOMIC_RELEASE );
    need_changed( svc->ctl );
    return;
  }

  void * handle = compile( svc, prog, key, need, need->native, &laid, &src, &sz );
  if( FD_UNLIKELY( !handle ) ) {
    __atomic_fetch_add( &code->stats.rejects, 1UL, __ATOMIC_RELAXED );
    answer( svc, need, FD_VM_JITCODE_NATIVE_REJECTED );
  } else {
    if( laid ) __atomic_fetch_add( &code->stats.laid_first, 1UL, __ATOMIC_RELAXED );
    publish( svc, need, prog, key, laid, src, sz );
    svc->compiler->free( svc->compiler->ctx, handle );
  }
  want_free( svc->ctl, need );
}

/* Compiles the program at idx again, laid out by its sampled calls. */
static void
serve_layout( fd_vm_jitcode_svc_t * svc,
              ulong                 idx ) {
  fd_vm_jitcode_t *       code = svc->code;
  fd_vm_jitcode_heat_t *  h    = &svc->ctl->heat[ idx ];
  fd_vm_jitcode_entry_t * e    = &code->entry[ idx ];
  fd_vm_jitcode_need_t    need[1];
  need->native      = h->need.native;
  need->rec_idx     = h->need.rec_idx;
  need->syscall_set = h->need.syscall_set;
  need->runs        = __atomic_load_n( &h->need.runs,     __ATOMIC_ACQUIRE );
  need->run_head    = __atomic_load_n( &h->need.run_head, __ATOMIC_ACQUIRE );
  uint gen = ( need->native & ~FD_VM_JITCODE_NATIVE_TAG ) >> FD_VM_JITCODE_IDX_BITS;

  if( FD_UNLIKELY( ( need->native & FD_VM_JITCODE_NATIVE_TAG )!=FD_VM_JITCODE_NATIVE_READY ||
                   __atomic_load_n( &e->gen, __ATOMIC_ACQUIRE )!=gen ) ) return; /* evicted, and with it this request */

  fd_vm_jitcode_prog_t prog[1];
  uchar                key[ 32 ];
  void *               handle = NULL;
  uchar const *        src;
  ulong                sz;
  uint                 laid;
  int                  ok = snapshot( svc, need, prog );
  if( FD_LIKELY( ok ) ) {
    prog_key( prog, key );
    handle = compile( svc, prog, key, need, need->native, &laid, &src, &sz );
  }

  fd_rwlock_write( &code->lock );
  /* The entry may have been evicted, and be another program's by now */
  if( FD_LIKELY( e->live && e->gen==gen ) ) {
    if( FD_UNLIKELY( !ok ) ) {
      /* The record went away.  The next sampled call of another record of
         the program asks again. */
      svc->code->stats.stale_requests++;
      __atomic_store_n( &h->need.state, FD_VM_JITCODE_NEED_FREE, __ATOMIC_RELEASE );
      __atomic_store_n( &h->sample,     svc->ctl->sample,        __ATOMIC_RELEASE );
    } else {
      if( FD_LIKELY( handle ) ) {
        code->stats.layouts++;
        dir_replace( code, svc->ctl, e, src, sz );
      }
      /* Ready for heavy calls to have it sampled again.  The calls behind
         this layout come back with the stored profile then.  Without a
         store they are left here, for as long as the pool has them. */
      if( svc->store ) __atomic_store_n( &h->need.run_head, ULONG_MAX, __ATOMIC_RELEASE );
      __atomic_store_n( &h->need.runs,  0U,                      __ATOMIC_RELEASE );
      __atomic_store_n( &h->need.state, FD_VM_JITCODE_NEED_FREE, __ATOMIC_RELEASE );
      heat_settle( svc->ctl, h, handle ? laid : 0U );
    }
  }
  fd_rwlock_unwrite( &code->lock );
  if( FD_LIKELY( handle ) ) svc->compiler->free( svc->compiler->ctx, handle );
}

/* Specializes a hot venue shape captured in ctl->spec_job[q] and publishes
   its zero-copy FastPrefix + KindSynth bundle into e->spec_off. */
static void
serve_spec( fd_vm_jitcode_svc_t * svc,
            ulong                 q ) {
  fd_vm_jitcode_t *     code = svc->code;
  fd_vm_jitcode_ctl_t * ctl  = svc->ctl;
  fd_vm_jitspec_job_t * job  = &ctl->spec_job[ q ];

  ulong idx = job->entry_idx;
  uint  gen = job->entry_gen;
  uint  way = job->way;
  if( FD_UNLIKELY( !svc->compiler->specialize || idx>=FD_VM_JITCODE_ENTRY_MAX || way>=FD_VM_JITSPEC_WAYS ||
                   __atomic_load_n( &code->entry[ idx ].gen, __ATOMIC_ACQUIRE )!=gen ) ) {
    __atomic_store_n( &job->state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
    return;
  }

  fd_vm_jitcode_need_t req[ 1 ] = {{
    .native      = job->native,
    .rec_idx     = job->rec_idx,
    .syscall_set = job->syscall_set,
  }};
  fd_vm_jitcode_prog_t prog[ 1 ];
  fd_vm_jitspec_t *    spec = NULL;
  if( FD_LIKELY( snapshot( svc, req, prog ) ) ) {
    prog->base_pool = code;
    spec = svc->compiler->specialize( svc->compiler->ctx, prog, prog->rodata, prog->rodata_sz, policy_tier( code ), job );
  }

  fd_rwlock_write( &code->lock );
  fd_vm_jitcode_entry_t * e = &code->entry[ idx ];
  if( FD_LIKELY( e->live && e->gen==gen ) ) {
    ctl->heat[ idx ].ref = 1U;
    int dup = 0;
    if( e->spec_dir_off ) {
      fd_vm_jitspec_dir_t const * cur_dir = (fd_vm_jitspec_dir_t const *)( (uchar const *)code + e->spec_dir_off );
      uint cur_cnt = fd_uint_min( cur_dir->cnt, FD_VM_JITSPEC_WAYS );
      for( uint d=0U; d<cur_cnt; d++ ) {
        if( cur_dir->shape_key[ d ]==job->shape_key ) { dup = 1; break; }
      }
    }
    if( !dup && spec && spec->total_sz>=sizeof(fd_vm_jitspec_t) ) {
      ulong sp_p0 = 0UL, sp_pc = 0UL;
      ulong sp_off = code_place( code, ctl, (uchar const *)spec, spec->total_sz, &sp_p0, &sp_pc );
      if( FD_LIKELY( sp_off && e->live && e->gen==gen ) ) {
        fd_vm_jitspec_dir_t new_dir;
        memset( &new_dir, 0, sizeof(new_dir) );
        ulong old_dir_off = e->spec_dir_off;
        ulong old_dir_p0  = 0UL;
        ulong old_dir_pc  = 0UL;
        if( old_dir_off ) {
          fd_vm_jitspec_dir_t const * old_dir = (fd_vm_jitspec_dir_t const *)( (uchar const *)code + old_dir_off );
          new_dir    = *old_dir;
          old_dir_p0 = old_dir->dir_page0;
          old_dir_pc = old_dir->dir_page_cnt;
        }
        int dup2 = 0;
        uint cur_cnt2 = fd_uint_min( new_dir.cnt, FD_VM_JITSPEC_WAYS );
        for( uint d=0U; d<cur_cnt2; d++ ) {
          if( new_dir.shape_key[ d ]==job->shape_key ) { dup2 = 1; break; }
        }
        if( !dup2 && new_dir.cnt < FD_VM_JITSPEC_WAYS ) {
          uint slot = new_dir.cnt++;
          new_dir.shape_key[ slot ] = job->shape_key;
          new_dir.spec_off [ slot ] = sp_off;
          new_dir.page0    [ slot ] = sp_p0;
          new_dir.page_cnt [ slot ] = sp_pc;
          ulong dp0 = 0UL, dpc = 0UL;
          ulong dir_off = code_place( code, ctl, (uchar const *)&new_dir, sizeof(new_dir), &dp0, &dpc );
          if( FD_LIKELY( dir_off && e->live && e->gen==gen ) ) {
            fd_vm_jitspec_dir_t * placed_dir = (fd_vm_jitspec_dir_t *)( (uchar *)code + dir_off );
            placed_dir->dir_page0    = dp0;
            placed_dir->dir_page_cnt = dpc;
            e->spec_dir_off          = dir_off;
            e->spec_bytes           += spec->total_sz;
            code->stats.code_bytes  += spec->total_sz;
            code->stats.spec_compiles++;
            if( spec->has_fast_prefix ) code->stats.spec_fast_prefix++;
            if( spec->has_kind        ) code->stats.spec_kinds++;
            __atomic_store_n( &e->spec_off, dir_off, __ATOMIC_SEQ_CST );
            if( old_dir_pc ) {
              quiesce( ctl );
              pages_mark( code, old_dir_p0, old_dir_pc, 0 );
            }
          } else {
            if( dir_off ) pages_mark( code, dp0, dpc, 0 );
            pages_mark( code, sp_p0, sp_pc, 0 );
          }
        } else {
          pages_mark( code, sp_p0, sp_pc, 0 );
        }
      } else if( sp_off ) {
        pages_mark( code, sp_p0, sp_pc, 0 );
      }
    } else if( !dup ) {
      code->stats.spec_refused++;
    }
    __atomic_store_n( &ctl->heat[ idx ].spec_state[ way ], FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
  }
  fd_rwlock_unwrite( &code->lock );

  if( spec && svc->compiler->free_spec ) svc->compiler->free_spec( svc->compiler->ctx, spec );
  __atomic_store_n( &job->state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
}

/* Units per unit of cost, scaled, that need's program has run up */
static inline ulong
need_score( fd_vm_jitcode_need_t const * need,
            ulong                        gain ) {
  return ( __atomic_load_n( &need->cu, __ATOMIC_RELAXED )*gain*1024UL )/FD_VM_JITCODE_COST( need->text_cnt );
}

int
fd_vm_jitcode_svc_poll( fd_vm_jitcode_svc_t * svc ) {
  fd_vm_jitcode_ctl_t * ctl = svc->ctl;
  ulong                 seq = __atomic_load_n( &ctl->need_seq, __ATOMIC_ACQUIRE );
  if( FD_LIKELY( seq==svc->seen ) ) return 0;

  for(;;) {
    ulong best = 0UL, best_i = ULONG_MAX;
    ulong prewarm_sz = ULONG_MAX, prewarm_i = ULONG_MAX;
    int   layout = 0;
    /* Programs far from paying for a compile keep their places.  When
       places run out they are compiled all the same. */
    ulong least = __atomic_load_n( &ctl->want_cnt, __ATOMIC_RELAXED )>FD_VM_JITCODE_WANT_MAX/4UL*3UL ? 0UL :
                  FD_VM_JITCODE_FIRST_CU*FD_VM_JITCODE_FIRST_GAIN*1024UL;
    ulong high  = __atomic_load_n( &ctl->want_high, __ATOMIC_RELAXED );
    for( ulong i=0UL; i<high; i++ ) {
      fd_vm_jitcode_need_t * need  = &ctl->want[ i ].need;
      uint                   state = __atomic_load_n( &need->state, __ATOMIC_ACQUIRE );
      if( state!=FD_VM_JITCODE_NEED_NEW && state!=FD_VM_JITCODE_NEED_WAITING ) continue;
      /* A new one may have code already, which takes no time to find out.
         One whose record was reused gives up its place. */
      int gone = (ulong)need->rec_idx>=svc->progcache->rec.max ||
                 __atomic_load_n( &svc->progcache->rec.ele[ need->rec_idx ].native, __ATOMIC_ACQUIRE )!=need->native;
      if( state==FD_VM_JITCODE_NEED_NEW || FD_UNLIKELY( gone ) ) {
        if( FD_UNLIKELY( !need_cas( need, state, FD_VM_JITCODE_NEED_TAKEN ) ) ) continue;
        serve_first( svc, need, 1 );
        return 1;
      }
      ulong score = need_score( need, FD_VM_JITCODE_FIRST_GAIN );
      if( score>=least && ( best_i==ULONG_MAX || score>best ) ) {
        best = score; best_i = i;
      } else if( __atomic_load_n( &need->prewarm, __ATOMIC_RELAXED ) && (ulong)need->text_cnt<prewarm_sz ) {
        prewarm_sz = (ulong)need->text_cnt;
        prewarm_i  = i;
      }
    }
    /* Hot-venue online specializations come right after urgent first-time
       compiles so genuinely hot contracts specialize in < 2.5 ms without
       waiting behind cold prewarms. */
    if( best_i==ULONG_MAX && svc->compiler->specialize && __atomic_load_n( &ctl->spec_pending, __ATOMIC_ACQUIRE ) ) {
      for( ulong q=0UL; q<FD_VM_JITSPEC_QUEUE_CNT; q++ ) {
        uint exp_r = FD_VM_JITSPEC_JOB_READY;
        if( __atomic_load_n( &ctl->spec_job[ q ].state, __ATOMIC_ACQUIRE )==FD_VM_JITSPEC_JOB_READY &&
            __atomic_compare_exchange_n( &ctl->spec_job[ q ].state, &exp_r, FD_VM_JITSPEC_JOB_TAKEN, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
          __atomic_fetch_sub( &ctl->spec_pending, 1U, __ATOMIC_RELAXED );
          serve_spec( svc, q );
          return 1;
        }
      }
    }
    /* Executors write to these lines at every call: left alone unless
       there is something to find. */
    if( FD_UNLIKELY( svc->run && __atomic_load_n( &ctl->layout_cnt, __ATOMIC_RELAXED ) ) ) for( ulong i=0UL; i<FD_VM_JITCODE_ENTRY_MAX; i++ ) {
      fd_vm_jitcode_need_t * need = &ctl->heat[ i ].need;
      if( FD_LIKELY( __atomic_load_n( &need->state, __ATOMIC_ACQUIRE )!=FD_VM_JITCODE_NEED_WAITING ) ) continue;
      ulong score = need_score( need, 1UL );
      if( best_i==ULONG_MAX || score>best ) { best = score; best_i = i; layout = 1; }
    }
    if( best_i==ULONG_MAX && prewarm_i!=ULONG_MAX ) {
      best_i = prewarm_i;
      layout = 0;
    }
    if( best_i==ULONG_MAX ) {
      __atomic_store_n( &svc->seen, seq, __ATOMIC_RELEASE ); /* what came after seq was read is looked at again */
      return 0;
    }
    fd_vm_jitcode_need_t * need = layout ? &ctl->heat[ best_i ].need : &ctl->want[ best_i ].need;
    if( FD_UNLIKELY( !need_cas( need, FD_VM_JITCODE_NEED_WAITING, FD_VM_JITCODE_NEED_TAKEN ) ) ) continue; /* another compiler has it */
    if( layout ) {
      __atomic_fetch_sub( &ctl->layout_cnt, 1U, __ATOMIC_RELAXED );
      serve_layout( svc, best_i );
    } else {
      serve_first( svc, need, 0 );
    }
    return 1;
  }
}

/* On-disk store ******************************************************/

#define STORE_MAGIC     (0x3330454443544a46UL) /* "FJTCDE03" */
#define STORE_REC_MAGIC (0x31304345524a4645UL)

struct store_hdr {
  ulong magic;
  uchar compiler_id[ 32 ];
  uchar pad[ 24 ];
};

struct store_rec {
  ulong magic;
  uint  tier;
  uint  code_sz;
  uchar key [ 32 ];
  uint  text_cnt; /* these five as in fd_vm_jitcode_entry_t */
  uint  text_off;
  uint  entry_pc;
  uint  sbpf_version;
  uint  syscall_set;
  uint  laid;     /* the calls behind the layout: see laid_pack */
  uchar hash[ 32 ]; /* SHA-256 of the 72 bytes above, then the code */
};

FD_STATIC_ASSERT( sizeof(struct store_hdr)==64UL, layout );
FD_STATIC_ASSERT( sizeof(struct store_rec)==104UL, layout );

struct store_idx {
  uchar key[ 32 ];
  uint  tier;
  uint  code_sz;
  uint  laid;
  uint  live; /* newest record for this key and tier */
  ulong off; /* of the store_rec */
};

struct fd_vm_jitcode_store {
  int                fd;
  ulong              sz;
  ulong              max_sz;
  int                full;    /* said that nothing more is written */
  struct store_idx * idx;
  ulong              idx_cnt;
  ulong              idx_max;
  ulong *            latest; /* 2*idx_max slots */
};

static int
pread_all( int    fd,
           void * buf,
           ulong  sz,
           ulong  off ) {
  while( sz ) {
    long n = pread( fd, buf, sz, (long)off );
    if( n<=0L ) { if( n<0L && errno==EINTR ) continue; return 0; }
    buf = (uchar *)buf+n; off += (ulong)n; sz -= (ulong)n;
  }
  return 1;
}

static int
pwrite_all( int          fd,
            void const * buf,
            ulong        sz,
            ulong        off ) {
  while( sz ) {
    long n = pwrite( fd, buf, sz, (long)off );
    if( n<=0L ) { if( n<0L && errno==EINTR ) continue; return 0; }
    buf = (uchar const *)buf+n; off += (ulong)n; sz -= (ulong)n;
  }
  return 1;
}

static void
store_rec_hash( struct store_rec const * rec,
                uchar const *            code,
                uchar                    hash[ static 32 ] ) {
  fd_sha256_t _sha[1];
  fd_sha256_t * sha = fd_sha256_init( fd_sha256_join( fd_sha256_new( _sha ) ) );
  fd_sha256_append( sha, rec, offsetof(struct store_rec, hash) );
  fd_sha256_append( sha, code, rec->code_sz );
  fd_sha256_fini( sha, hash );
}

/* Index the newest record of each (key,tier).  The offsets in latest
   are one-based so reallocating idx does not invalidate them. */
static inline ulong
store_slot( fd_vm_jitcode_store_t const * store,
            uchar const                   key[ static 32 ],
            uint                          tier ) {
  ulong mask = 2UL*store->idx_max-1UL;
  ulong slot = (FD_LOAD( ulong, key ) ^ fd_ulong_hash( tier )) & mask;
  while( store->latest[ slot ] ) {
    struct store_idx const * r = &store->idx[ store->latest[ slot ]-1UL ];
    if( r->tier==tier && !memcmp( r->key, key, 32UL ) ) break;
    slot = (slot+1UL) & mask;
  }
  return slot;
}

static struct store_idx const *
store_query( fd_vm_jitcode_store_t const * store,
             uchar const                   key[ static 32 ],
             uint                          tier ) {
  if( !store->idx_cnt ) return NULL;
  ulong idx1 = store->latest[ store_slot( store, key, tier ) ];
  return idx1 ? &store->idx[ idx1-1UL ] : NULL;
}

static void
store_reindex( fd_vm_jitcode_store_t * store ) {
  memset( store->latest, 0, 2UL*store->idx_max*sizeof(ulong) );
  for( ulong i=0UL; i<store->idx_cnt; i++ ) {
    struct store_idx const * r = &store->idx[ i ];
    if( r->live ) store->latest[ store_slot( store, r->key, r->tier ) ] = i+1UL;
  }
}

static int
store_idx_add( fd_vm_jitcode_store_t *  store,
               struct store_rec const * rec,
               ulong                    off ) {
  if( FD_UNLIKELY( store->idx_cnt==store->idx_max ) ) {
    ulong   nmax   = store->idx_max ? 2UL*store->idx_max : 1024UL;
    ulong * latest = malloc( 2UL*nmax*sizeof(ulong) );
    if( FD_UNLIKELY( !latest ) ) return 0;
    struct store_idx * nidx = realloc( store->idx, nmax*sizeof(struct store_idx) );
    if( FD_UNLIKELY( !nidx ) ) { free( latest ); return 0; }
    free( store->latest );
    store->latest  = latest;
    store->idx     = nidx;
    store->idx_max = nmax;
    store_reindex( store );
  }
  ulong slot = store_slot( store, rec->key, rec->tier );
  if( store->latest[ slot ] ) store->idx[ store->latest[ slot ]-1UL ].live = 0U;
  struct store_idx * i = &store->idx[ store->idx_cnt++ ];
  memcpy( i->key, rec->key, 32UL );
  i->tier    = rec->tier;
  i->code_sz = rec->code_sz;
  i->laid    = rec->laid;
  i->off     = off;
  i->live    = 1U;
  store->latest[ slot ] = store->idx_cnt;
  return 1;
}

/* Reads the good profile records among the file's file_sz bytes, which
   another compiler wrote.  Returns the number of bytes at *out, to be
   freed. */
static ulong
store_salvage_profiles( int      fd,
                        ulong    file_sz,
                        uchar ** out ) {
  uchar * buf = NULL;
  ulong   sz  = 0UL, max = 0UL;
  for( ulong off=sizeof(struct store_hdr); file_sz-off>=sizeof(struct store_rec); ) {
    struct store_rec rec[1];
    if( FD_UNLIKELY( !pread_all( fd, rec, sizeof(struct store_rec), off ) || rec->magic!=STORE_REC_MAGIC || !rec->code_sz ||
                     (ulong)rec->code_sz>file_sz-off-sizeof(struct store_rec) ) ) break;
    ulong tot = sizeof(struct store_rec)+(ulong)rec->code_sz;
    if( rec->tier==FD_VM_JITCODE_PROFILE ) {
      if( sz+tot>max ) {
        ulong   nmax = fd_ulong_max( sz+tot, 2UL*max );
        uchar * nbuf = realloc( buf, nmax );
        if( FD_UNLIKELY( !nbuf ) ) break;
        buf = nbuf;
        max = nmax;
      }
      uchar hash[ 32 ];
      if( FD_UNLIKELY( !pread_all( fd, buf+sz, tot, off ) ) ) break;
      store_rec_hash( rec, buf+sz+sizeof(struct store_rec), hash );
      if( FD_LIKELY( !memcmp( hash, rec->hash, 32UL ) ) ) sz += tot;
    }
    off += tot;
  }
  *out = buf;
  return sz;
}

/* Copies the records that still count, the newest one of each key and
   tier, to a new file and puts it in place of the one at path.  Does
   nothing unless that gives back a quarter of the file, or anything at
   all when the file is close to its limit.  Until the rename the old
   file is whole, and a failure leaves it in use. */
static void
store_compact( fd_vm_jitcode_store_t * store,
               char const *            path ) {
  ulong live_sz = sizeof(struct store_hdr), live = 0UL;
  for( ulong i=0UL; i<store->idx_cnt; i++ ) {
    struct store_idx const * r = &store->idx[ i ];
    if( !r->live ) continue;
    live_sz += sizeof(struct store_rec)+(ulong)r->code_sz;
    live++;
  }
  ulong dead = store->sz-live_sz;
  if( FD_LIKELY( !dead || ( dead<store->sz/4UL && store->sz<store->max_sz-store->max_sz/4UL ) ) ) return;

  char tmp[ PATH_MAX ];
  if( FD_UNLIKELY( !fd_cstr_printf_check( tmp, sizeof(tmp), NULL, "%s.compact", path ) ) ) return;
  if( FD_UNLIKELY( unlink( tmp ) && errno!=ENOENT ) ) {
    FD_LOG_WARNING(( "unlink(%s) failed (%i-%s)", tmp, errno, fd_io_strerror( errno ) ));
    return;
  }
  ulong const        buf_sz = 1UL<<20;
  uchar *            buf    = malloc( buf_sz );
  ulong              cap    = fd_ulong_pow2_up( live );
  struct store_idx * idx    = malloc( cap*sizeof(struct store_idx) );
  int                fd     = open( tmp, O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW, 0600 );
  int                ok     = buf && idx && fd>=0 && !flock( fd, LOCK_EX|LOCK_NB ) && pread_all( store->fd, buf, sizeof(struct store_hdr), 0UL ) &&
                              pwrite_all( fd, buf, sizeof(struct store_hdr), 0UL );
  ulong off = sizeof(struct store_hdr), cnt = 0UL;
  for( ulong i=0UL; ok && i<store->idx_cnt; i++ ) {
    struct store_idx const * r = &store->idx[ i ];
    if( !r->live ) continue;
    ulong tot = sizeof(struct store_rec)+(ulong)r->code_sz;
    for( ulong at=0UL; ok && at<tot; at+=buf_sz ) {
      ulong n = fd_ulong_min( buf_sz, tot-at );
      ok = pread_all( store->fd, buf, n, r->off+at ) && pwrite_all( fd, buf, n, off+at );
    }
    idx[ cnt ] = *r;
    idx[ cnt++ ].off = off;
    off += tot;
  }
  if( FD_UNLIKELY( !ok || rename( tmp, path ) ) ) {
    FD_LOG_WARNING(( "compacting %s failed (%i-%s); going on with the file as it is", path, errno, fd_io_strerror( errno ) ));
    if( fd>=0 ) { close( fd ); unlink( tmp ); }
    free( buf );
    free( idx );
    return;
  }
  FD_LOG_NOTICE(( "%s: %lu of %lu records were replaced by newer ones; %lu MiB instead of %lu", path, store->idx_cnt-cnt, store->idx_cnt, off>>20, store->sz>>20 ));
  if( FD_UNLIKELY( close( store->fd ) ) ) FD_LOG_WARNING(( "close failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  free( store->idx );
  free( buf );
  store->fd      = fd;
  store->sz      = off;
  store->idx     = idx;
  store->idx_cnt = cnt;
  store->idx_max = cap;
  store_reindex( store );
}

fd_vm_jitcode_store_t *
fd_vm_jitcode_store_open( char const * path,
                          uchar const  compiler_id[ static 32 ],
                          ulong        max_sz ) {
  int         fd;
  struct stat st;
  for(;;) {
    fd = open( path, O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW, 0600 );
    if( FD_UNLIKELY( fd<0 ) ) {
      FD_LOG_WARNING(( "open(%s) failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
      return NULL;
    }
    /* Two writers would write over each other's records.  The lock goes
       with the open file, also to a forked child. */
    if( FD_UNLIKELY( flock( fd, LOCK_EX|LOCK_NB ) ) ) {
      if( FD_LIKELY( errno==EWOULDBLOCK ) ) FD_LOG_WARNING(( "%s is in use by another process; going on without a store", path ));
      else                                  FD_LOG_WARNING(( "flock(%s) failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
      close( fd );
      return NULL;
    }
    struct stat now = {0};
    if( FD_UNLIKELY( fstat( fd, &st ) || ( stat( path, &now ) && errno!=ENOENT ) ) ) {
      FD_LOG_WARNING(( "stat(%s) failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
      close( fd );
      return NULL;
    }
    if( FD_LIKELY( st.st_nlink && st.st_dev==now.st_dev && st.st_ino==now.st_ino ) ) break;
    close( fd ); /* its last user put a compacted file in its place just before the lock was ours */
  }
  if( FD_UNLIKELY( !S_ISREG( st.st_mode ) || ( st.st_uid!=geteuid() && st.st_uid ) || ( st.st_mode & ( S_IWGRP|S_IWOTH ) ) ) ) {
    FD_LOG_WARNING(( "%s holds native code but is not a regular file only its owner can write; ignoring it", path ));
    close( fd );
    return NULL;
  }

  fd_vm_jitcode_store_t * store = calloc( 1UL, sizeof(fd_vm_jitcode_store_t) );
  if( FD_UNLIKELY( !store ) ) { close( fd ); return NULL; }
  store->fd     = fd;
  store->max_sz = max_sz;

  ulong            file_sz = (ulong)st.st_size;
  struct store_hdr hdr[1];
  int valid = file_sz>=sizeof(struct store_hdr) && pread_all( fd, hdr, sizeof(struct store_hdr), 0UL ) &&
              hdr->magic==STORE_MAGIC && !memcmp( hdr->compiler_id, compiler_id, 32UL );
  if( !valid ) {
    uchar * profiles    = NULL;
    ulong   profiles_sz = file_sz>=sizeof(struct store_hdr) && hdr->magic==STORE_MAGIC ? store_salvage_profiles( fd, file_sz, &profiles ) : 0UL;
    memset( hdr, 0, sizeof(struct store_hdr) );
    hdr->magic = STORE_MAGIC;
    memcpy( hdr->compiler_id, compiler_id, 32UL );
    int ok = !ftruncate( fd, 0L ) && pwrite_all( fd, hdr, sizeof(struct store_hdr), 0UL ) &&
             pwrite_all( fd, profiles, profiles_sz, sizeof(struct store_hdr) );
    free( profiles );
    if( FD_UNLIKELY( !ok ) ) {
      FD_LOG_WARNING(( "initializing %s failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
      fd_vm_jitcode_store_close( store );
      return NULL;
    }
    file_sz = sizeof(struct store_hdr)+profiles_sz;
  }

  /* Index the records.  Code is hashed when it is used, not here. */
  ulong off = sizeof(struct store_hdr);
  while( file_sz-off>=sizeof(struct store_rec) ) {
    struct store_rec rec[1];
    if( FD_UNLIKELY( !pread_all( fd, rec, sizeof(struct store_rec), off ) || rec->magic!=STORE_REC_MAGIC || !rec->code_sz ||
                     (ulong)rec->code_sz>file_sz-off-sizeof(struct store_rec) ) ) break;
    if( FD_UNLIKELY( !store_idx_add( store, rec, off ) ) ) {
      FD_LOG_WARNING(( "out of memory indexing %s", path ));
      fd_vm_jitcode_store_close( store );
      return NULL;
    }
    off += sizeof(struct store_rec)+(ulong)rec->code_sz;
  }
  if( FD_UNLIKELY( off!=file_sz ) ) {
    FD_LOG_WARNING(( "%s: dropping %lu damaged bytes at offset %lu", path, file_sz-off, off ));
    if( FD_UNLIKELY( ftruncate( fd, (long)off ) ) ) {
      FD_LOG_WARNING(( "ftruncate(%s) failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
      fd_vm_jitcode_store_close( store );
      return NULL;
    }
  }
  store->sz = off;
  store_compact( store, path );
  return store;
}

int   fd_vm_jitcode_store_fd ( fd_vm_jitcode_store_t const * store ) { return store->fd;      }
ulong fd_vm_jitcode_store_cnt( fd_vm_jitcode_store_t const * store ) { return store->idx_cnt; }

void
fd_vm_jitcode_store_close( fd_vm_jitcode_store_t * store ) {
  if( FD_UNLIKELY( close( store->fd ) ) ) FD_LOG_WARNING(( "close failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  free( store->idx );
  free( store->latest );
  free( store );
}

/* Reads and checks a record and the code behind it.  Valid until the
   next call. */
static struct store_rec const *
store_read( fd_vm_jitcode_svc_t *    svc,
            struct store_idx const * i ) {
  ulong   tot = sizeof(struct store_rec)+(ulong)i->code_sz;
  uchar * buf = buf_reserve( &svc->code_buf, &svc->code_buf_sz, tot );
  if( FD_UNLIKELY( !buf || !pread_all( svc->store->fd, buf, tot, i->off ) ) ) return NULL;
  struct store_rec const * rec = (struct store_rec const *)buf;
  if( FD_UNLIKELY( rec->magic!=STORE_REC_MAGIC || rec->tier!=i->tier || rec->code_sz!=i->code_sz || memcmp( rec->key, i->key, 32UL ) ) ) return NULL;
  uchar hash[ 32 ];
  store_rec_hash( rec, (uchar const *)( rec+1 ), hash );
  if( FD_UNLIKELY( memcmp( hash, rec->hash, 32UL ) ) ) {
    FD_LOG_WARNING(( "native code at offset %lu of the store is damaged; compiling instead", i->off ));
    return NULL;
  }
  return rec;
}

static int
store_get( fd_vm_jitcode_svc_t * svc,
           uchar const           key[ static 32 ],
           uint                  tier,
           uchar const **        code,
           ulong *               code_sz,
           uint *                laid ) {
  fd_vm_jitcode_store_t * store = svc->store;
  if( !store ) return 0;
  struct store_idx const * i = store_query( store, key, tier );
  if( !i ) return 0;
  struct store_rec const * rec = store_read( svc, i );
  if( FD_UNLIKELY( !rec ) ) return 0;
  *code    = (uchar const *)( rec+1 );
  *code_sz = i->code_sz;
  *laid    = i->laid;
  return 1;
}

/* Reserve a quarter of the region for programs seen since startup.
   Check under the directory lock both before reading and at publication. */
static inline int
preload_fits( fd_vm_jitcode_t const * code,
              ulong                   page_cnt ) {
  return code->page_used+page_cnt<=code->page_cnt-code->page_cnt/4UL && code->stats.entry_cnt<FD_VM_JITCODE_ENTRY_MAX/2UL;
}

ulong
fd_vm_jitcode_svc_preload( fd_vm_jitcode_svc_t * svc ) {
  fd_vm_jitcode_t *       code  = svc->code;
  fd_vm_jitcode_store_t * store = svc->store;
  if( !store ) return 0UL;

  ulong cnt = 0UL;
  for( ulong k=0UL; k<store->idx_cnt; k++ ) {
    struct store_idx const * i = &store->idx[ k ];
    if( !i->live || i->tier!=policy_tier( code ) ) continue;
    ulong sz       = i->code_sz;
    ulong page_cnt = fd_ulong_align_up( sz, FD_VM_JITCODE_PAGE_SZ )/FD_VM_JITCODE_PAGE_SZ;
    fd_rwlock_read( &code->lock );
    int fits = preload_fits( code, page_cnt );
    fd_rwlock_unread( &code->lock );
    if( !fits ) continue;
    struct store_rec const * rec = store_read( svc, i );
    if( FD_UNLIKELY( !rec ) ) continue;
    fd_vm_jitcode_prog_t prog[1] = {{ .text_sz=8UL*(ulong)rec->text_cnt, .text_off=rec->text_off, .entry_pc=rec->entry_pc,
                                      .sbpf_version=rec->sbpf_version,   .syscall_set=rec->syscall_set }};
    uchar const * src      = (uchar const *)( rec+1 );

    fd_rwlock_write( &code->lock );
    if( preload_fits( code, page_cnt ) ) {
      fd_vm_jitcode_entry_t * e = dir_query( code, i->key );
      if( !e ) {
        e = dir_insert( code, svc->ctl, prog, i->key, i->tier, i->laid, src, sz );
        if( FD_LIKELY( e ) ) {
          svc->ctl->heat[ e-code->entry ].ref = 0U; /* not used yet: evict it before what is */
          cnt++;
        }
      } else if( !svc->ctl->heat[ e-code->entry ].settled && is_settled( svc->ctl, i->laid ) ) { /* from another tile's store */
        dir_replace( code, svc->ctl, e, src, sz );
        heat_settle( svc->ctl, &svc->ctl->heat[ e-code->entry ], i->laid );
        cnt++;
      }
    }
    fd_rwlock_unwrite( &code->lock );
  }
  __atomic_fetch_add( &code->stats.store_hits, cnt, __ATOMIC_RELAXED );
  return cnt;
}

/* Counts a record that the store did not take, and says so once. */
static void
store_refuse( fd_vm_jitcode_svc_t * svc,
              char const *          why ) {
  __atomic_fetch_add( &svc->code->stats.store_refused, 1UL, __ATOMIC_RELAXED );
  if( svc->store->full ) return;
  svc->store->full = 1;
  FD_LOG_WARNING(( "the store of compiled programs %s at %lu MiB: what does not fit is compiled again after a restart", why, svc->store->sz>>20 ));
}

/* Appends a record, which replaces an older one for the same key and
   tier. */
static void
store_put( fd_vm_jitcode_svc_t *        svc,
           fd_vm_jitcode_prog_t const * prog,
           uchar const                  key[ static 32 ],
           uint                         tier,
           void const *                 code,
           ulong                        code_sz,
           uint                         laid ) {
  fd_vm_jitcode_store_t * store = svc->store;
  if( FD_UNLIKELY( !code_sz || code_sz>UINT_MAX ) ) return;
  if( FD_UNLIKELY( store->sz+sizeof(struct store_rec)+code_sz>store->max_sz ) ) { store_refuse( svc, "is full (jit_store_size_mib)" ); return; }
  struct store_rec rec[1];
  memset( rec, 0, sizeof(struct store_rec) );
  rec->magic   = STORE_REC_MAGIC;
  rec->tier    = tier;
  rec->code_sz = (uint)code_sz;
  memcpy( rec->key, key, 32UL );
  rec->text_cnt     = (uint)( prog->text_sz/8UL );
  rec->text_off     = (uint)prog->text_off;
  rec->entry_pc     = (uint)prog->entry_pc;
  rec->sbpf_version = (uint)prog->sbpf_version;
  rec->syscall_set  = prog->syscall_set;
  rec->laid         = laid;
  store_rec_hash( rec, code, rec->hash );
  /* Code first: a crash in between leaves no valid record header */
  if( FD_UNLIKELY( !pwrite_all( store->fd, code, code_sz, store->sz+sizeof(struct store_rec) ) ||
                   !pwrite_all( store->fd, rec, sizeof(struct store_rec), store->sz ) ) ) {
    FD_LOG_WARNING(( "writing native code to the store failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    store->max_sz = 0UL; /* stop */
    store_refuse( svc, "cannot be written" );
    return;
  }
  if( FD_UNLIKELY( !store_idx_add( store, rec, store->sz ) ) ) {
    store->max_sz = 0UL;
    store_refuse( svc, "cannot grow its index" );
  }
  store->sz += sizeof(struct store_rec)+code_sz;
}
