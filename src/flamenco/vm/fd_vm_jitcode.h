#ifndef HEADER_fd_src_flamenco_vm_fd_vm_jitcode_h
#define HEADER_fd_src_flamenco_vm_fd_vm_jitcode_h

/* fd_vm_jitcode shares native code for sBPF programs between one or
   more compiler tiles and the tiles that execute transactions.

   Two shared memory regions:

     code   Directory of compiled programs and the machine code itself.
            Compilers map it read-write.  Executors map it read-execute
            before they enter their sandbox and never write it.  No
            process has a mapping that is both writable and executable.

     ctl    Compile requests, reader epochs and usage counters.  Mapped
            read-write by everyone.

   A program's native code hangs off its program cache record: the
   record's native word (fd_progcache_rec_t::native) holds one of

     0         nothing requested yet
     PENDING   a compile request is queued or running
     READY     directory index and generation of the code
     REJECTED  the compiler does not take this program

   so a lookup costs one load from the record an executor already holds
   and one from the directory.  An executor that finds no code queues a
   request without blocking and interprets.  Everything an executor does
   here is loads, stores and atomics on memory mapped at start: it makes
   no system calls, opens no files and does not load the compiler.

   The compiler snapshots the program under the record's read lock,
   compiles without holding it, and publishes with a compare-and-swap of
   the exact PENDING word it was asked to serve, which a recycled record
   no longer holds.  Records with the same bytecode and configuration
   (the same program on another fork, or reloaded after an epoch
   boundary) share one directory entry, found by a SHA-256 over
   everything the compiler is given.

   Layout: which blocks of a program run decides where they go in its
   native code.  Executors run a few calls of a program in the
   interpreter, note the blocks they enter and pass the list on.  The
   compiler collects these lists per program and compiles the program
   again with the usual blocks of each kind of instruction together.
   The lists are hints: code compiled from any of them does the same.

   Reclamation: executors bracket every lookup and the native call it
   leads to with fd_vm_jitcode_enter / leave.  A compiler that evicts an
   entry or replaces its code first makes it unreachable (new generation
   or new code offset), then waits until every executor that was inside
   a bracket has left it, and only then reuses the memory. */

#include "../progcache/fd_progcache.h"
#include "../../ballet/sbpf/fd_sbpf_loader.h"

#define FD_VM_JITCODE_ENTRY_MAX  (8192UL)
#define FD_VM_JITCODE_READER_MAX (128UL)
#define FD_VM_JITCODE_RING_DEPTH (1024UL)  /* per priority */
#define FD_VM_JITCODE_PAGE_SZ    (4096UL)

#define FD_VM_JITCODE_TIER_QUICK (1U)
#define FD_VM_JITCODE_TIER_FULL  (2U)
#define FD_VM_JITCODE_PROFILE    (3U)  /* in the store: a block profile, no code */

/* Runs a layout is made from: a first one early, a second one from more
   kinds of instruction.  Before the first, one call in ctl->sample is
   interpreted, between them one in SAMPLE_RARE times as many.  An
   interpreted call takes several times as long as a native one, so the
   default costs a program a few percent until its first layout and next
   to nothing after it. */
#define FD_VM_JITCODE_LAYOUT_RUNS_0  (32U)
#define FD_VM_JITCODE_LAYOUT_RUNS_1  (128U)
#define FD_VM_JITCODE_SAMPLE_DEFAULT (64U)
#define FD_VM_JITCODE_SAMPLE_RARE    (8U)

#define FD_VM_JITCODE_RUN_BLOCK_MAX (2032UL)
#define FD_VM_JITCODE_RUN_DEPTH     (32UL)
#define FD_VM_JITCODE_SVC_MAX       (4UL)

/* What the compiler does with a program: compile it Quick on first
   sight and Full once it is hot, or always one of the two. */
#define FD_VM_JITCODE_POLICY_TIERED (0U)
#define FD_VM_JITCODE_POLICY_QUICK  (1U)
#define FD_VM_JITCODE_POLICY_FULL   (2U)

/* fd_progcache_rec_t::native */
#define FD_VM_JITCODE_NATIVE_TAG       (3U<<30)
#define FD_VM_JITCODE_NATIVE_PENDING   (1U<<30)  /* | request id (30 bits)            */
#define FD_VM_JITCODE_NATIVE_READY     (2U<<30)  /* | generation<<13 | directory index */
#define FD_VM_JITCODE_NATIVE_REJECTED  (3U<<30)
#define FD_VM_JITCODE_IDX_BITS         (13)
#define FD_VM_JITCODE_GEN_MAX          ((1U<<(30-FD_VM_JITCODE_IDX_BITS))-1U)

/* One compiled program.  gen, code_off and the identity fields are read
   by executors without a lock. */
struct __attribute__((aligned(64))) fd_vm_jitcode_entry {
  uint  gen;          /* bumped by eviction; an entry whose gen reaches GEN_MAX is never used again */
  uint  tier;
  ulong code_off;     /* from the start of the code region; 0 = none */
  ulong code_sz;
  uint  text_cnt;
  uint  text_off;     /* compiler input only: see fd_vm_jitcode_prog_t */
  uint  entry_pc;
  uint  sbpf_version;
  uint  syscall_set;
  uint  live;         /* the fields below are compiler-private */

  uchar key[ 32 ];
  ulong page0;
  ulong page_cnt;
};
typedef struct fd_vm_jitcode_entry fd_vm_jitcode_entry_t;

struct fd_vm_jitcode_stats {
  ulong quick_compiles;
  ulong full_compiles;
  ulong rejects;
  ulong shared_hits;     /* requests served by code another record already had */
  ulong store_hits;      /* programs taken from the on-disk store             */
  ulong store_refused;   /* records the on-disk store did not take: it is full
                            or cannot be written                              */
  ulong layouts;         /* programs compiled again, laid out by a profile    */
  ulong stale_requests;  /* the record was recycled before or while compiling  */
  ulong evictions;
  ulong code_bytes;      /* machine code live in the region */
  ulong entry_cnt;
};
typedef struct fd_vm_jitcode_stats fd_vm_jitcode_stats_t;

struct __attribute__((aligned(4096))) fd_vm_jitcode {
  ulong magic;
  uint  policy;
  ulong region_sz;
  ulong page_cnt;
  ulong page_off;     /* first code page, from the start of the region   */
  ulong bitmap_off;   /* one bit per page, set = in use                  */
  ulong reuse_seq;    /* bumped before code is published in memory that
                         held other code: see fd_vm_jitcode_lookup       */
  fd_rwlock_t lock;   /* directory and page map; compilers only          */
  ulong clock_hand;
  ulong page_hint;
  ulong page_used;
  ulong page_high;    /* pages at or above were never used               */
  /* What a call between functions of a program leaves on the native
     stack, as measured by the compiler side: a program that went n calls
     deep has written at least frame_base+n*frame_sz bytes below its
     entry.  frame_sz==0: unknown. */
  uint  frame_base;
  uint  frame_sz;
  fd_vm_jitcode_stats_t stats;
  fd_vm_jitcode_entry_t entry[ FD_VM_JITCODE_ENTRY_MAX ];
};
typedef struct fd_vm_jitcode fd_vm_jitcode_t;

struct __attribute__((aligned(64))) fd_vm_jitcode_req {
  ulong seq;
  uint  rec_idx;
  uint  native;       /* the record's native word when the request was made */
  uint  syscall_set;
};
typedef struct fd_vm_jitcode_req fd_vm_jitcode_req_t;

/* Bounded multi-producer multi-consumer queue */
struct __attribute__((aligned(128))) fd_vm_jitcode_ring {
  ulong               head __attribute__((aligned(128)));
  ulong               tail __attribute__((aligned(128)));
  fd_vm_jitcode_req_t req[ FD_VM_JITCODE_RING_DEPTH ] __attribute__((aligned(128)));
};
typedef struct fd_vm_jitcode_ring fd_vm_jitcode_ring_t;

/* The blocks one interpreted call entered, each once, in the order of
   first entry. */
struct __attribute__((aligned(128))) fd_vm_jitcode_run {
  ulong seq;
  uint  rec_idx;      /* these three as in fd_vm_jitcode_req_t */
  uint  native;
  uint  syscall_set;
  uint  kind;         /* first byte of the instruction data, 256 without data */
  uint  cnt;
  uint  start[ FD_VM_JITCODE_RUN_BLOCK_MAX ];
};
typedef struct fd_vm_jitcode_run fd_vm_jitcode_run_t;

struct __attribute__((aligned(128))) fd_vm_jitcode_run_ring {
  ulong               head __attribute__((aligned(128)));
  ulong               tail __attribute__((aligned(128)));
  fd_vm_jitcode_run_t run[ FD_VM_JITCODE_RUN_DEPTH ];
};
typedef struct fd_vm_jitcode_run_ring fd_vm_jitcode_run_ring_t;

struct fd_vm_jitcode_heat {
  uint  calls;
  uint  ref;          /* used since the eviction clock last passed */
  uint  promo;        /* a Full compile was requested              */
  uint  sample;       /* interpret one call in so many, 0: none    */
  ulong cu;
  uint  sampled;      /* calls counted for sample                  */
  uint  _pad;
};
typedef struct fd_vm_jitcode_heat fd_vm_jitcode_heat_t;

struct __attribute__((aligned(128))) fd_vm_jitcode_reader {
  ulong seq;          /* odd while inside a bracket */
};
typedef struct fd_vm_jitcode_reader fd_vm_jitcode_reader_t;

struct __attribute__((aligned(4096))) fd_vm_jitcode_ctl {
  ulong                  magic;
  uint                   reader_cnt;
  uint                   req_id  __attribute__((aligned(128)));
  ulong                  drop_cnt;
  fd_vm_jitcode_reader_t reader[ FD_VM_JITCODE_READER_MAX ];
  fd_vm_jitcode_ring_t   ring[ 2 ]; /* 0: first compile, 1: promotion */
  fd_vm_jitcode_heat_t   heat[ FD_VM_JITCODE_ENTRY_MAX ];
  uint                   svc_cnt;   /* compilers that collect runs */
  uint                   sample;    /* interpret one call in so many to see its blocks, 0: none.  Set
                                       it after fd_vm_jitcode_ctl_new and before compilers join. */
  fd_vm_jitcode_run_ring_t runs[ FD_VM_JITCODE_SVC_MAX ]; /* a program's runs all go to one of them */
};
typedef struct fd_vm_jitcode_ctl fd_vm_jitcode_ctl_t;

/* An executor thread's handle. */
struct fd_vm_jitcode_exec {
  fd_vm_jitcode_t const * code;   /* the read-execute mapping */
  fd_vm_jitcode_ctl_t *   ctl;
  ulong *                 seq;    /* this thread's reader epoch */
  ulong                   depth;
  ulong                   reuse_seen;
};
typedef struct fd_vm_jitcode_exec fd_vm_jitcode_exec_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong fd_vm_jitcode_align    ( void );
FD_FN_CONST ulong fd_vm_jitcode_footprint( ulong code_sz ); /* code_sz bytes of machine code */
void *            fd_vm_jitcode_new      ( void * mem, ulong code_sz, uint policy );

FD_FN_CONST ulong fd_vm_jitcode_ctl_align    ( void );
FD_FN_CONST ulong fd_vm_jitcode_ctl_footprint( void );
void *            fd_vm_jitcode_ctl_new      ( void * mem );

/* Executor side ******************************************************/

/* fd_vm_jitcode_exec_join gives the calling thread a reader slot.
   Returns NULL if the regions are not valid or all slots are taken. */
fd_vm_jitcode_exec_t *
fd_vm_jitcode_exec_join( fd_vm_jitcode_exec_t *  exec,
                         fd_vm_jitcode_t const * code,
                         fd_vm_jitcode_ctl_t *   ctl );

static inline void
fd_vm_jitcode_enter( fd_vm_jitcode_exec_t * exec ) {
  /* Ordered before every later load, so a compiler that made code
     unreachable either is seen to have done so or sees this bracket. */
  if( !exec->depth++ ) __atomic_store_n( exec->seq, *exec->seq+1UL, __ATOMIC_SEQ_CST );
}

static inline void
fd_vm_jitcode_leave( fd_vm_jitcode_exec_t * exec ) {
  if( !--exec->depth ) __atomic_store_n( exec->seq, *exec->seq+1UL, __ATOMIC_RELEASE );
}

/* fd_vm_jitcode_lookup returns the native entry point of rec's program,
   or NULL if it has none yet, in which case a compile was requested if
   none was pending.  The caller holds rec's read lock and is inside a
   bracket, which it leaves after the native call returns.  *out_idx is
   the directory index, for fd_vm_jitcode_ran. */
void const *
fd_vm_jitcode_lookup( fd_vm_jitcode_exec_t * exec,
                      fd_progcache_rec_t *   rec,
                      ulong                  rec_idx,
                      uint                   syscall_set,
                      ulong *                out_idx );

/* fd_vm_jitcode_ran accounts a native call of cu compute units and
   requests a Full compile once a Quick program is hot. */
void
fd_vm_jitcode_ran( fd_vm_jitcode_exec_t *     exec,
                   fd_progcache_rec_t const * rec,
                   ulong                      rec_idx,
                   uint                       syscall_set,
                   ulong                      idx,
                   ulong                      cu );

/* fd_vm_jitcode_sample returns 1 if this call of the program at idx
   should be interpreted to see which blocks it enters. */
static inline int
fd_vm_jitcode_sample( fd_vm_jitcode_exec_t * exec,
                      ulong                  idx ) {
  fd_vm_jitcode_heat_t * h     = &exec->ctl->heat[ idx ];
  uint                   every = __atomic_load_n( &h->sample, __ATOMIC_RELAXED );
  if( FD_LIKELY( !every ) ) return 0;
  return !( __atomic_fetch_add( &h->sampled, 1U, __ATOMIC_RELAXED ) % every );
}

/* fd_vm_jitcode_run_push hands run, with kind, cnt and start filled in,
   to the compiler that collects runs of the program at idx.  Dropped if
   its queue is full. */
void
fd_vm_jitcode_run_push( fd_vm_jitcode_exec_t *      exec,
                        fd_progcache_rec_t const *  rec,
                        ulong                       rec_idx,
                        uint                        syscall_set,
                        ulong                       idx,
                        fd_vm_jitcode_run_t const * run );

/* Compiler side ******************************************************/

/* A program as the compiler sees it. */
struct fd_vm_jitcode_prog {
  uchar const * text;
  ulong         text_sz;
  ulong         text_off;        /* fd_vm_t::text_off: what callx addresses are relative to */
  ulong         entry_pc;
  ulong         sbpf_version;
  uint          syscall_set;
  uint const *  func_pairs;      /* (key, pc) of every call target, sbpf_version<3 */
  ulong         func_pairs_cnt;
  uint const *  order;           /* starts of the blocks to place first, a hint */
  ulong         order_cnt;
};
typedef struct fd_vm_jitcode_prog fd_vm_jitcode_prog_t;

/* Compiles prog.  Returns a handle and sets *code, *code_sz to its
   position-independent machine code, valid until free is called on the
   handle, or returns NULL if the program is not supported. */
struct fd_vm_jitcode_compiler {
  void * (* compile)( void * ctx, fd_vm_jitcode_prog_t const * prog, uint tier, uchar const ** code, ulong * code_sz );
  void   (* free   )( void * ctx, void * handle );
  /* Block profiles.  All NULL: the compiler has none and no calls are
     sampled.  As trjitt_profile_* in trjitt_host.h. */
  void * (* profile_new    )( void );
  void   (* profile_free   )( void * profile );
  int    (* profile_add_run)( void * profile, uint kind, uint const * start, uint cnt );
  uint   (* profile_runs   )( void const * profile );
  long   (* profile_order  )( void const * profile, uint * out, ulong cap );
  ulong  (* profile_write  )( void const * profile, uint * out, ulong cap );
  void * (* profile_read   )( uint const * in, ulong cnt );
  void *    ctx;
  uint      frame_base; /* see fd_vm_jitcode_t */
  uint      frame_sz;
  uchar     id[ 32 ]; /* identifies the compiler build and target CPU features */
};
typedef struct fd_vm_jitcode_compiler fd_vm_jitcode_compiler_t;

/* On-disk store of compiled code, so that a restart does not compile
   again.  A log of (key, tier, code) records, valid for one compiler id
   and discarded when that changes.  Block profiles are kept in the same
   log and outlive a change of the compiler. */
struct fd_vm_jitcode_store;
typedef struct fd_vm_jitcode_store fd_vm_jitcode_store_t;

/* fd_vm_jitcode_store_open opens or creates the store at path and reads
   its index.  Native code from this file is executed: it must belong to
   the calling user (or root) and be writable by nobody else, or it is
   refused, and so is one that is open already, in this process or in
   another.  A torn or damaged tail is cut off.  max_sz bounds the file;
   nothing more is written once it is reached.  Returns NULL on failure
   (logged).  Records that newer ones have replaced are dropped here, by
   writing a new file beside the old one: that takes up to max_sz more
   disk for the moment.  Needs openat, fstat, ftruncate, unlink and
   rename; later use only pread64 and pwrite64 on
   fd_vm_jitcode_store_fd. */
fd_vm_jitcode_store_t *
fd_vm_jitcode_store_open( char const * path,
                          uchar const  compiler_id[ static 32 ],
                          ulong        max_sz );

int   fd_vm_jitcode_store_fd   ( fd_vm_jitcode_store_t const * store );
ulong fd_vm_jitcode_store_cnt  ( fd_vm_jitcode_store_t const * store );
void  fd_vm_jitcode_store_close( fd_vm_jitcode_store_t *       store );

/* A compiler thread's handle.  Several may serve the same regions. */
struct fd_vm_jitcode_svc {
  fd_vm_jitcode_t *                code;     /* the read-write mapping */
  fd_vm_jitcode_ctl_t *            ctl;
  fd_progcache_join_t const *      progcache;
  fd_vm_jitcode_compiler_t const * compiler;
  fd_vm_jitcode_store_t *          store;    /* optional; one svc per store */
  uchar *                          buf;      /* program snapshot, grown on demand */
  ulong                            buf_sz;
  uchar *                          code_buf; /* code read from the store */
  ulong                            code_buf_sz;
  ulong                            poll_cnt;
  ulong                            run_ring; /* this compiler's, ULONG_MAX if it collects no runs */
  struct fd_vm_jitcode_prof *      prof;     /* by directory index */
  uint *                           order;
  ulong                            order_max;
};
typedef struct fd_vm_jitcode_svc fd_vm_jitcode_svc_t;

fd_vm_jitcode_svc_t *
fd_vm_jitcode_svc_init( fd_vm_jitcode_svc_t *            svc,
                        fd_vm_jitcode_t *                code,
                        fd_vm_jitcode_ctl_t *            ctl,
                        fd_progcache_join_t const *      progcache,
                        fd_vm_jitcode_compiler_t const * compiler,
                        fd_vm_jitcode_store_t *          store );

void
fd_vm_jitcode_svc_fini( fd_vm_jitcode_svc_t * svc );

/* fd_vm_jitcode_svc_preload places the code in svc's store into the
   region, best tier first where there are two, until the region is three
   quarters full.  Call it once, before serving requests.  Every compiler
   writes a store of its own and requests go to any of them, so this is
   also how one compiler gets at what another one compiled in an earlier
   run.  Only needs pread64.  Returns the number of programs placed or
   upgraded. */
ulong
fd_vm_jitcode_svc_preload( fd_vm_jitcode_svc_t * svc );

/* fd_vm_jitcode_svc_poll serves at most one request, first compiles
   before promotions except for every eighth, and new layouts last.  Returns 1 if it served one, 0 if there was none. */
int
fd_vm_jitcode_svc_poll( fd_vm_jitcode_svc_t * svc );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_vm_fd_vm_jitcode_h */
