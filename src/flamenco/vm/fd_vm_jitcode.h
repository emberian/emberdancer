#ifndef HEADER_fd_src_flamenco_vm_fd_vm_jitcode_h
#define HEADER_fd_src_flamenco_vm_fd_vm_jitcode_h

/* fd_vm_jitcode shares native code for sBPF programs between one or
   more compiler tiles and the tiles that execute transactions.

   Two shared memory regions:

     code   Directory of compiled programs and the machine code itself.
            Compilers map it read-write.  Executors map it read-execute
            before they enter their sandbox and never write it.  No
            process has a mapping that is both writable and executable.

     ctl    Programs that wait for native code, the blocks their calls
            entered, reader epochs and usage counters.  Mapped read-write
            by everyone.

   A program's native code hangs off its program cache record: the
   record's native word (fd_progcache_rec_t::native) holds one of

     0         nothing requested yet
     PENDING   the program waits for native code: place in ctl->want
     READY     directory index and generation of the code
     REJECTED  the compiler does not take this program

   so a lookup costs one load from the record an executor already holds
   and one from the directory.  An executor that finds no code gives the
   program a place among those that wait, without blocking, and
   interprets.  Everything an executor does here is loads, stores and
   atomics on memory mapped at start: it makes no system calls, opens no
   files and does not load the compiler.

   What is compiled, and when: an executor leaves the compute units it
   interpreted with the program.  A compiler takes the program with the
   most units per instruction, as what a compile saves goes with the one
   and what it costs with the other.  A program with fewer than
   FIRST_CU units per instruction is not compiled.  Units are a
   program's own, without those of programs it calls.

   The compiler snapshots the program under the record's read lock,
   compiles without holding it, and publishes with a compare-and-swap of
   the exact PENDING word it was asked to serve, which a recycled record
   no longer holds.  Records with the same bytecode and configuration
   (the same program on another fork, or reloaded after an epoch
   boundary) share one directory entry, found by a SHA-256 over
   everything the compiler is given.

   Layout: which blocks of a program run decides where they go in its
   native code.  Executors note the blocks that the calls of a waiting
   program enter, so its first native code is laid out by them.  A
   program that was compiled before it had LAYOUT_RUNS_MIN such calls is
   compiled a second time, once it has run LAYOUT_CU units per
   instruction: from then on one call in ctl->sample is interpreted,
   until there are LAYOUT_RUNS of them.  The blocks are hints: code
   compiled from any of them does the same.

   The calls behind a layout may all have been small ones, of a program
   that does its work in others.  A call of HEAVY_GAIN times the units
   of the largest call the layout was made from, and of HEAVY_CU at
   least, is one the layout knows nothing about.  Once such calls have
   run LAYOUT_CU units per instruction, what a second compile has to run
   up too, the program is sampled and compiled again, RELAYOUT_MAX times
   at most while it stays in the directory.

   Reclamation: executors bracket every lookup and the native call it
   leads to with fd_vm_jitcode_enter / leave.  A compiler that evicts an
   entry or replaces its code first makes it unreachable (new generation
   or new code offset), then waits until every executor that was inside
   a bracket has left it, and only then reuses the memory. */

#include "../progcache/fd_progcache.h"
#include "../../ballet/sbpf/fd_sbpf_loader.h"

#define FD_VM_JITCODE_ENTRY_MAX  (8192UL)
#define FD_VM_JITCODE_READER_MAX (128UL)
#define FD_VM_JITCODE_WANT_BITS  (12)
#define FD_VM_JITCODE_WANT_MAX   (1UL<<FD_VM_JITCODE_WANT_BITS) /* programs waiting for their first compile */
#define FD_VM_JITCODE_PAGE_SZ    (4096UL)

#define FD_VM_JITCODE_TIER_QUICK (1U)
#define FD_VM_JITCODE_TIER_FULL  (2U)
#define FD_VM_JITCODE_PROFILE    (3U)  /* in the store: a block profile, no code */

/* Compute units per instruction of a program (FD_VM_JITCODE_COST) that
   make a compile worth its time.  Measured over an hour of mainnet: an
   interpreted unit takes 4.3 ns more than a native one, and code laid
   out by what runs saves 0.27 ns per unit over code that is not, a 16th
   of that.  Compiling takes 1 us per instruction, laid out or not (565
   mainnet programs, 3.3 GHz).  Both limits are far below the point where
   a compile takes less time than it saves, because executors hold up the
   replay and compilers do not.  They come from a simulation of
   425,708 recorded calls.  Below 3 units more programs are compiled
   before enough of their calls were noted for a layout, for little less
   interpreting.  From 100 to 5,000 units a lower LAYOUT_CU loses to
   the interpreted samples what it gains. */
#define FD_VM_JITCODE_FIRST_CU    (3UL)
#define FD_VM_JITCODE_LAYOUT_CU   (500UL)
#define FD_VM_JITCODE_FIRST_GAIN  (16UL)  /* of a first compile, per unit, over that of a layout */
#define FD_VM_JITCODE_COST( text_cnt ) ((ulong)(text_cnt)+100UL)

#define FD_VM_JITCODE_RAN_BATCH   (65536UL) /* units accumulated locally before touching shared heat */
#define FD_VM_JITCODE_RAN_CNT     (64UL)    /* power of 2, <= 64 (tracked in ran_dirty)             */

/* Calls of a waiting program whose blocks are noted.  Most programs are
   compiled within 64 calls, but one that is large, or starts with small
   calls, waits for hundreds (GcKJeQNP..: 239), and the later ones may be
   those it does its work in.  All of them count: a layout from only the
   64 with the most units touches more code lines than one from the first
   64, as it knows less about what most calls do (44 mainnet programs). */
#define FD_VM_JITCODE_WANT_RUNS       (256U)
#define FD_VM_JITCODE_LAYOUT_RUNS_MIN (16U) /* a layout by this many calls is kept */
#define FD_VM_JITCODE_LAYOUT_RUNS     (32U) /* calls sampled for a second compile  */
#define FD_VM_JITCODE_SAMPLE_DEFAULT  (16U)

/* When a layout is made again (see above).  Of 577 programs in 192
   slots of mainnet one does: its first 78 calls are of 764 units or
   less, and nearly all it runs later is in calls of 16 to 70 thousand. */
#define FD_VM_JITCODE_HEAVY_GAIN   (8UL)
#define FD_VM_JITCODE_HEAVY_CU     (16384UL)
#define FD_VM_JITCODE_RELAYOUT_MAX (2U)

/* Blocks beyond the first RUN_BLOCK_MAX of a call are not noted and stay
   in the tail of the layout.  A call of a large program enters 2 to 7
   thousand, one of a decision tree model compiled to sBPF (GcKJeQNP..)
   14 to 40 thousand.  A record in the pool is as long as its call. */
#define FD_VM_JITCODE_RUN_BLOCK_MAX (32752UL)
#define FD_VM_JITCODE_RUN_POOL_SZ   (1UL<<25)

/* Online hot-venue specialization (Stage 1 SlotSpecFast + Stage 2 KindSynth). */
#define FD_VM_JITSPEC_WAYS          (4U)
#define FD_VM_JITSPEC_ACCT_MAX      (32U)
#define FD_VM_JITSPEC_REGION_MAX    (68U)
#define FD_VM_JITSPEC_QUEUE_CNT     (16UL)
#define FD_VM_JITSPEC_SAMPLE_BYTES  (65536UL)
#define FD_VM_JITSPEC_HEAT_CALLS    (64UL)
#define FD_VM_JITSPEC_HEAT_CU       (2000000UL)
#define FD_VM_JITSPEC_RAN_CALLS     (16U)
#define FD_VM_JITSPEC_MIN_STEPS     (16U)

#define FD_VM_JITSPEC_WAY_FREE      (0U)
#define FD_VM_JITSPEC_WAY_WANT_S0   (1U)
#define FD_VM_JITSPEC_WAY_BUSY_S0   (2U)
#define FD_VM_JITSPEC_WAY_WANT_S1   (3U)
#define FD_VM_JITSPEC_WAY_BUSY_S1   (4U)
#define FD_VM_JITSPEC_WAY_QUEUED    (5U)
#define FD_VM_JITSPEC_WAY_DONE      (6U)

#define FD_VM_JITSPEC_JOB_FREE      (0U)
#define FD_VM_JITSPEC_JOB_FILLING   (1U)
#define FD_VM_JITSPEC_JOB_READY     (2U)
#define FD_VM_JITSPEC_JOB_TAKEN     (3U)

struct fd_vm_jitspec_acct {
  uchar is_dup;
  uchar dup_of;
  uchar is_signer;
  uchar is_writable;
  uchar executable;
  uchar data_writable;
  uchar check_key;
  uchar check_owner;
  uchar check_data_disc;
  uchar _pad[ 3 ];
  uint  data_region_idx; /* UINT_MAX if dup or no separate data region */
  ulong data_len;
  ulong expected_data_disc;
  uchar expected_owner[ 32 ];
  uchar expected_key  [ 32 ];
};
typedef struct fd_vm_jitspec_acct fd_vm_jitspec_acct_t;

struct fd_vm_jitspec_reg {
  ulong vaddr_offset;
  uint  region_sz;
  uchar is_writable;
  uchar _pad[ 3 ];
};
typedef struct fd_vm_jitspec_reg fd_vm_jitspec_reg_t;

struct fd_vm_jitspec_rpatch {
  uchar  reg;
  uchar  byte;
  ushort pad;
  uint   src_tag; /* 0xFFFFFFFF = flat input, else input_mem_regions index */
  ulong  src_off;
};
typedef struct fd_vm_jitspec_rpatch fd_vm_jitspec_rpatch_t;

struct fd_vm_jitspec_mpatch {
  uchar kind;     /* 1 = constRun, 2 = copyRun */
  uchar pad[ 3 ];
  uint  dst_tag;  /* 0xFFFFFFFD = stack, 0xFFFFFFFE = heap, 0xFFFFFFFF = input, else region index */
  ulong dst_off;
  uint  src_tag;  /* 0xFFFFFFFF = input, else region index */
  uint  len;
  ulong src_or_const_off;
};
typedef struct fd_vm_jitspec_mpatch fd_vm_jitspec_mpatch_t;

/* Self-contained, position-independent venue specialization bundle placed in
   jitcode (Shared mode) or RX pages (Private mode).  All payload offsets are
   relative to the start of this struct. */
struct __attribute__((aligned(64))) fd_vm_jitspec {
  ulong                shape_key;
  uint                 acct_cnt;
  uint                 region_cnt;
  uint                 instr_data_sz;
  uint                 disc_len;
  ulong                disc_val;
  ulong                disc_mask;
  ulong                reg_r2;
  ulong                reg_r3;
  ulong                reg_r4;
  ulong                reg_r5;
  ulong                reg_r10;
  ulong                rodata_vaddr;
  ulong                heap_max;
  uint                 reg0_instr_off;
  uchar                check_program_id;
  uchar                _pad_p[ 3 ];
  uchar                program_id[ 32 ];
  fd_vm_jitspec_acct_t acct[ FD_VM_JITSPEC_ACCT_MAX ];
  fd_vm_jitspec_reg_t  reg [ FD_VM_JITSPEC_REGION_MAX ];

  /* Stage 2: Constructive verified zero-copy trace graph (KindSynth) */
  uint                 has_kind;
  uint                 kind_solid;
  ulong                kind_code_off;
  ulong                kind_code_sz;
  ulong                kind_ret_off;
  ulong                kind_units_off;
  ulong                kind_jnl_vaddr;
  ulong                kind_jnl_end_vaddr;
  ulong                kind_fp;
  ulong                kind_stack_reach;
  ulong                kind_heap_reach;
  ulong                kind_lines[ 64 ];
  uint                 kind_n_facts;
  uint                 kind_facts_bytes;
  uint                 kind_facts_off;
  uint                 kind_cut_off; /* 0 or stack offset of r0..r10 and the sentinel */
  uint                 kind_cut_pc;
  uint                 kind_cut_idx; /* one-based leader table index */
  uint                 resume_idx;   /* likewise for the sparse prefix */

  /* Stage 1: Sub-ms pool- & user-general sparse prefix (SlotSpecFast) */
  uint                 has_fast_prefix;
  uint                 skipped_steps;
  uint                 resume_pc;
  uint                 skipped_log_len;
  ulong                cu_cost;
  ulong                base_regs[ 11 ];
  uint                 n_reg_patches;
  uint                 reg_patches_off;
  uint                 n_mem_patches;
  uint                 mem_patches_off;
  uint                 const_pool_len;
  uint                 const_pool_off;
  uint                 skipped_log_off;
  uint                 stage_bytes; /* copy sources saved before input writes */
  ulong                resume_code_off;
  ulong                resume_code_sz; /* zero for a shared base leader */

  ulong                total_sz;
};
typedef struct fd_vm_jitspec fd_vm_jitspec_t;

struct __attribute__((aligned(64))) fd_vm_jitspec_dir {
  uint  cnt;
  uint  _pad;
  ulong shape_key[ FD_VM_JITSPEC_WAYS ];
  ulong spec_off [ FD_VM_JITSPEC_WAYS ]; /* offset from start of fd_vm_jitcode_t */
  ulong page0    [ FD_VM_JITSPEC_WAYS ]; /* compiler-private page tracking */
  ulong page_cnt [ FD_VM_JITSPEC_WAYS ];
  ulong dir_page0;
  ulong dir_page_cnt;
};
typedef struct fd_vm_jitspec_dir fd_vm_jitspec_dir_t;

struct fd_vm_jitspec_sample {
  uint                 acct_cnt;
  uint                 region_cnt;
  uint                 instr_data_sz;
  uint                 quiet; /* 1 iff run completed OK (r0==0) with only quiet syscalls & no resize */
  ulong                cu_entry;
  ulong                heap_max;
  ulong                rodata_vaddr;
  ulong                regs[ 11 ];
  uchar                has_clock;
  uchar                has_program_id;
  uchar                _pad[ 2 ];
  uint                 reg0_instr_off;
  uchar                clock     [ 40 ];
  uchar                program_id[ 32 ];
  fd_vm_jitspec_acct_t acct    [ FD_VM_JITSPEC_ACCT_MAX ];
  fd_vm_jitspec_reg_t  reg     [ FD_VM_JITSPEC_REGION_MAX ];
  uint                 reg_off [ FD_VM_JITSPEC_REGION_MAX ];
  uint                 data_used;
  uint                 _pad2;
  uchar                data    [ FD_VM_JITSPEC_SAMPLE_BYTES ];
};
typedef struct fd_vm_jitspec_sample fd_vm_jitspec_sample_t;

struct __attribute__((aligned(64))) fd_vm_jitspec_job {
  uint                   state;
  uint                   entry_idx;
  uint                   entry_gen;
  uint                   way;
  uint                   native;
  uint                   rec_idx;
  uint                   syscall_set;
  uint                   _pad;
  ulong                  shape_key;
  fd_vm_jitspec_sample_t sample[ 2 ];
};
typedef struct fd_vm_jitspec_job fd_vm_jitspec_job_t;

/* What the compiler does with a program: compile it Quick and lay it
   out by the blocks that run, the same with Full, or compile it Quick
   once in the order of the program. */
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

/* One compiled program.  gen, code_off, spec_off and the identity fields
   are read by executors without a lock. */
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
  uint  live;         /* the fields below spec_off are compiler-private */
  ulong spec_off;     /* offset of fd_vm_jitspec_dir_t in code region; 0 = none */

  uchar key[ 32 ];
  ulong page0;
  ulong page_cnt;
  ulong spec_dir_off;
  ulong spec_bytes;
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
  ulong laid_first;      /* first compiles laid out by the calls before them  */
  ulong layouts;         /* programs compiled again to lay them out           */
  ulong runs_lost;       /* noted calls overwritten before a compiler came    */
  ulong stale_requests;  /* the record was recycled before or while compiling  */
  ulong evictions;
  ulong code_bytes;      /* machine code live in the region */
  ulong entry_cnt;
  ulong spec_compiles;   /* hot-venue specializations published */
  ulong spec_fast_prefix;/* specializations with Stage 1 SlotSpecFast active */
  ulong spec_kinds;      /* specializations with Stage 2 KindSynth active */
  ulong spec_refused;    /* hot-venue shapes with nothing worthwhile to specialize */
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
  uint  has_lazy_read; /* 1 iff compiler supports TRJITT_EXT_REGION_LAZY_READ load retry */
  fd_vm_jitcode_stats_t stats;
  fd_vm_jitcode_entry_t entry[ FD_VM_JITCODE_ENTRY_MAX ];

  /* Compiler-only, protected by lock.  Readers keep stable entry indices. */
  ushort key_idx[ 2UL*FD_VM_JITCODE_ENTRY_MAX ]; /* index+1, 0 empty */
  ushort free_idx[ FD_VM_JITCODE_ENTRY_MAX ];
  ulong  free_cnt;
};
typedef struct fd_vm_jitcode fd_vm_jitcode_t;

/* The blocks one interpreted call entered by a jump, a call or a return,
   taken or not, and where it began, each once, in the order of first
   entry.  Blocks it fell into from the code in front of them are not
   here: noting them would cost a look at every instruction, and they
   follow from the program's text, so the compiler side adds them
   (trjitt_profile_program in trjitt_host.h). */
struct fd_vm_jitcode_run {
  ulong pos;          /* where in the pool this is: pos modulo its size */
  ulong prev;         /* pos of the program's run before this one, ULONG_MAX: none */
  uint  native;       /* the record's native word when the call was made */
  uint  kind;         /* first byte of the instruction data, 256 without data */
  uint  cu;           /* of this call, without those of the programs it called */
  uint  cnt;
  uint  start[ FD_VM_JITCODE_RUN_BLOCK_MAX ]; /* the first cnt are stored */
};
typedef struct fd_vm_jitcode_run fd_vm_jitcode_run_t;

/* fd_vm_jitcode_need_t::state */
#define FD_VM_JITCODE_NEED_FREE    (0U)
#define FD_VM_JITCODE_NEED_FILLING (1U)
#define FD_VM_JITCODE_NEED_NEW     (2U) /* first compile: there may be code already    */
#define FD_VM_JITCODE_NEED_WAITING (3U) /* for a compiler, once it has units enough    */
#define FD_VM_JITCODE_NEED_TAKEN   (4U) /* a compiler has it                           */

/* What a compiler needs to choose a program and to compile it. */
struct fd_vm_jitcode_need {
  uint  state;
  uint  native;       /* the record's native word when the request was made */
  uint  rec_idx;
  uint  syscall_set;
  uint  text_cnt;
  uint  runs;         /* noted, or about to be */
  uint  prewarm;      /* 1: low-priority lookahead compile request when jit tiles are idle */
  ulong run_head;     /* pos of the last one, ULONG_MAX: none */
  ulong cu;           /* interpreted while waiting, or run natively since the first compile,
                         or once the layout is settled, in calls it knows nothing about */
};
typedef struct fd_vm_jitcode_need fd_vm_jitcode_need_t;

struct __attribute__((aligned(64))) fd_vm_jitcode_want {
  fd_vm_jitcode_need_t need;
};
typedef struct fd_vm_jitcode_want fd_vm_jitcode_want_t;

struct __attribute__((aligned(64))) fd_vm_jitcode_heat {
  fd_vm_jitcode_need_t need;    /* of a second compile */
  uint                 ref;     /* used since the eviction clock last passed */
  uint                 settled; /* no second compile will come, unless for heavy calls */
  uint                 sample;  /* interpret one call in so many, 0: none */
  uint                 sampled; /* calls counted for sample */
  ulong                total_cu;
  ulong                total_calls;
  uint                 spec_armed;
  uint                 heavy;   /* a call of so many units is one the settled layout knows nothing about, UINT_MAX: none is */
  ulong                spec_key  [ FD_VM_JITSPEC_WAYS ];
  uint                 spec_state[ FD_VM_JITSPEC_WAYS ];
  uint                 spec_qslot[ FD_VM_JITSPEC_WAYS ];
  uint                 spec_tries[ FD_VM_JITSPEC_WAYS ];
  uint                 relaid;  /* times that heavy calls had the program sampled again */
};
typedef struct fd_vm_jitcode_heat fd_vm_jitcode_heat_t;

typedef struct {
  ulong interp_calls;
  ulong interp_cu;
  ulong sampled_calls;
  ulong sampled_cu;
} fd_vm_jitcode_counts_t;

struct __attribute__((aligned(128))) fd_vm_jitcode_reader {
  ulong                  seq;    /* odd while inside a bracket */
  fd_vm_jitcode_counts_t counts; /* one writer per reader slot */
};
typedef struct fd_vm_jitcode_reader fd_vm_jitcode_reader_t;

struct __attribute__((aligned(4096))) fd_vm_jitcode_ctl {
  ulong                  magic;
  uint                   reader_cnt;
  uint                   learn;     /* compilers lay code out: note blocks */
  uint                   sample;    /* interpret one call in so many for a second compile, 0: note no blocks at
                                       all.  Set it after fd_vm_jitcode_ctl_new and before compilers join. */
  uint                   spec_capable;  /* a compiler can serve specialization jobs */
  uint                   spec_disabled; /* 1: disable online hot-venue specialization (--baseline) */
  uint                   req_id  __attribute__((aligned(128)));
  uint                   want_cnt;  /* places taken */
  uint                   want_high; /* places at or above were never taken */
  uint                   layout_cnt; /* programs that wait for a second compile */
  uint                   spec_pending; /* hot-venue jobs ready for compiler specialization */
  ulong                  need_seq;  /* bumped when a compiler may find more to do than before */
  ulong                  drop_cnt;
  fd_vm_jitcode_reader_t reader[ FD_VM_JITCODE_READER_MAX ];
  fd_vm_jitcode_want_t   want[ FD_VM_JITCODE_WANT_MAX ];
  fd_vm_jitcode_heat_t   heat[ FD_VM_JITCODE_ENTRY_MAX ];
  fd_vm_jitspec_job_t    spec_job[ FD_VM_JITSPEC_QUEUE_CNT ] __attribute__((aligned(128)));
  ulong                  run_pos __attribute__((aligned(128))); /* end of what was ever handed out of the pool */
  uchar                  run_pool[ FD_VM_JITCODE_RUN_POOL_SZ ] __attribute__((aligned(128)));
};
typedef struct fd_vm_jitcode_ctl fd_vm_jitcode_ctl_t;

/* Per-executor buffered compute units for unsettled native programs, so
   tiles do not contend on ctl->heat[idx].need.cu on every native call. */
struct fd_vm_jitcode_ran_slot {
  uint  idx1; /* directory index + 1, 0 = empty */
  uint  gen;
  uint  calls;
  uint  _pad;
  ulong cu;
};
typedef struct fd_vm_jitcode_ran_slot fd_vm_jitcode_ran_slot_t;

/* An executor thread's handle. */
struct fd_vm_jitcode_exec {
  fd_vm_jitcode_t const *  code;   /* the read-execute mapping */
  fd_vm_jitcode_ctl_t *    ctl;
  fd_vm_jitcode_reader_t * reader;
  ulong                    depth;
  ulong                    reuse_seen;
  ulong                    ran_dirty;
  fd_vm_jitcode_ran_slot_t ran[ FD_VM_JITCODE_RAN_CNT ];
};
typedef struct fd_vm_jitcode_exec fd_vm_jitcode_exec_t;

FD_PROTOTYPES_BEGIN

/* Each KindSynth bitmap word describes 64 stack lines of 64 bytes
   each.  Remove lines already cleaned by the checked-store prefix
   [0,reach) or syscall output [lo,hi).  Bounds are in bytes, rounded
   out to whole lines.  lo>=hi denotes no remaining syscall range. */
static inline ulong
fd_vm_jitspec_kind_lines( fd_vm_jitspec_t const * spec,
                          ulong                   i,
                          ulong                   reach,
                          ulong                   lo,
                          ulong                   hi ) {
  ulong lines = spec->kind_lines[ i ];
  if( !lines ) return 0UL;
  ulong base = i*4096UL;
  ulong end  = base+4096UL;
  if( reach>base ) lines &= ~fd_ulong_mask_lsb( (int)((fd_ulong_min( reach, end )-base)>>6) );
  ulong l = fd_ulong_max( lo, base );
  ulong h = fd_ulong_min( hi, end  );
  if( l<h ) lines = fd_ulong_clear( lines, (int)((l-base)>>6), (int)((h-base-1UL)>>6) );
  return lines;
}

FD_FN_CONST ulong fd_vm_jitcode_align    ( void );
FD_FN_CONST ulong fd_vm_jitcode_footprint( ulong code_sz ); /* code_sz bytes of machine code */
void *            fd_vm_jitcode_new      ( void * mem, ulong code_sz, uint policy );

FD_FN_CONST ulong fd_vm_jitcode_ctl_align    ( void );
FD_FN_CONST ulong fd_vm_jitcode_ctl_footprint( void );
void *            fd_vm_jitcode_ctl_new      ( void * mem );

/* Executor side ******************************************************/

/* Sum interpreted and sampled calls across all registered readers. */
fd_vm_jitcode_counts_t
fd_vm_jitcode_counts( fd_vm_jitcode_ctl_t const * ctl );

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
  if( !exec->depth++ ) __atomic_store_n( &exec->reader->seq, exec->reader->seq+1UL, __ATOMIC_SEQ_CST );
}

static inline void
fd_vm_jitcode_leave( fd_vm_jitcode_exec_t * exec ) {
  if( !--exec->depth ) __atomic_store_n( &exec->reader->seq, exec->reader->seq+1UL, __ATOMIC_RELEASE );
}

/* fd_vm_jitcode_lookup returns the native entry point of rec's program,
   or NULL if it has none yet.  The caller holds rec's read lock and is
   inside a bracket, which it leaves after the native call returns.
   *out_idx is the directory index, for fd_vm_jitcode_ran, or without
   code the program's place among those that wait, for
   fd_vm_jitcode_interpreted, ULONG_MAX if it has none. */
void const *
fd_vm_jitcode_lookup( fd_vm_jitcode_exec_t * exec,
                      fd_progcache_rec_t *   rec,
                      ulong                  rec_idx,
                      uint                   syscall_set,
                      ulong *                out_idx );

/* fd_vm_jitcode_lookup_spec returns the published hot-venue specialization
   directory for entry idx (inside an active enter/leave bracket), or NULL. */
fd_vm_jitspec_dir_t const *
fd_vm_jitcode_lookup_spec( fd_vm_jitcode_exec_t * exec,
                           ulong                  idx );

/* fd_vm_jitcode_spec_notify wakes compiler tiles when an executor finishes
   capturing both hot-venue samples into ctl->spec_job[q]. */
void
fd_vm_jitcode_spec_notify( fd_vm_jitcode_exec_t * exec,
                           uint                   q );

/* fd_vm_jitcode_prewarm enqueues rec for low-priority compilation when
   a jit tile has no hotter interpreted or layout work pending. */
void
fd_vm_jitcode_prewarm( fd_vm_jitcode_exec_t * exec,
                       fd_progcache_rec_t *   rec,
                       ulong                  rec_idx,
                       uint                   syscall_set );

/* fd_vm_jitcode_prewarm_waiting has compilers compile every program that
   waits for its first native code, also those that ran fewer than
   FIRST_CU units per instruction, once they have nothing better to do.
   Returns how many it was the first to ask for.  For replays that want
   everything compiled before the clock starts.  Any thread may call it,
   while others execute and compile: a place that changes hands under it
   can at most have one more program compiled early. */
ulong
fd_vm_jitcode_prewarm_waiting( fd_vm_jitcode_ctl_t * ctl );

/* fd_vm_jitcode_peek returns where the native code of rec's program
   begins, or NULL if it has none.  It needs no bracket, so the code may
   be gone or replaced at any time: the address is only good to be
   prefetched. */
static inline uchar const *
fd_vm_jitcode_peek( fd_vm_jitcode_t const *    code,
                    fd_progcache_rec_t const * rec ) {
  uint native = __atomic_load_n( &rec->native, __ATOMIC_RELAXED );
  if( FD_UNLIKELY( ( native & FD_VM_JITCODE_NATIVE_TAG )!=FD_VM_JITCODE_NATIVE_READY ) ) return NULL;
  ulong off = __atomic_load_n( &code->entry[ native & ( (1U<<FD_VM_JITCODE_IDX_BITS)-1U ) ].code_off, __ATOMIC_RELAXED );
  return off ? (uchar const *)code + off : NULL;
}

/* fd_vm_jitcode_ran accounts a native call of cu compute units, without
   those of the programs it called.  Units are batched per executor and
   flushed at FD_VM_JITCODE_RAN_BATCH, when crossing the layout line, or
   by fd_vm_jitcode_flush. */
void
fd_vm_jitcode_ran( fd_vm_jitcode_exec_t * exec,
                   ulong                  idx,
                   ulong                  cu );

void
fd_vm_jitcode_flush( fd_vm_jitcode_exec_t * exec );

/* fd_vm_jitcode_interpreted accounts a call of cu compute units, without
   those of the programs it called, that was interpreted because the
   program at place want (from fd_vm_jitcode_lookup, may be ULONG_MAX)
   had no code. */
void
fd_vm_jitcode_interpreted( fd_vm_jitcode_exec_t *     exec,
                           fd_progcache_rec_t const * rec,
                           ulong                      want,
                           ulong                      cu );

/* fd_vm_jitcode_want_noted returns 1 if the blocks of this call of the
   waiting program at place want should be noted. */
static inline int
fd_vm_jitcode_want_noted( fd_vm_jitcode_exec_t * exec,
                          ulong                  want ) {
  if( want==ULONG_MAX || !exec->ctl->learn ) return 0;
  uint * runs = &exec->ctl->want[ want ].need.runs;
  if( __atomic_load_n( runs, __ATOMIC_RELAXED )>=FD_VM_JITCODE_WANT_RUNS ) return 0;
  return __atomic_fetch_add( runs, 1U, __ATOMIC_RELAXED )<FD_VM_JITCODE_WANT_RUNS;
}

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

/* fd_vm_jitcode_want_run leaves run, with kind, cnt and start filled in,
   of a call of cu units, with the waiting program at place want.
   fd_vm_jitcode_sampled does so with the program at directory index idx,
   for a call that fd_vm_jitcode_sample picked, and asks for the second
   compile once there are enough.  Units are without those of the
   programs it called. */
void
fd_vm_jitcode_want_run( fd_vm_jitcode_exec_t *     exec,
                        fd_progcache_rec_t const * rec,
                        ulong                      want,
                        ulong                      cu,
                        fd_vm_jitcode_run_t *      run );

void
fd_vm_jitcode_sampled( fd_vm_jitcode_exec_t *     exec,
                       fd_progcache_rec_t const * rec,
                       ulong                      rec_idx,
                       uint                       syscall_set,
                       ulong                      idx,
                       ulong                      cu,
                       fd_vm_jitcode_run_t *      run );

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
  uchar const * rodata;          /* what specializations may work in: see prog_key */
  ulong         rodata_sz;
  uint const *  order;           /* starts of the blocks to place first, a hint */
  ulong         order_cnt;
  int           resumable;       /* a specialization may return to this program */
  fd_vm_jitcode_t * base_pool;   /* shared specialization only, borrow under its read lock */
};
typedef struct fd_vm_jitcode_prog fd_vm_jitcode_prog_t;

/* Compiles prog.  Returns a handle and sets *code, *code_sz to its
   position-independent machine code, valid until free is called on the
   handle, or returns NULL if the program is not supported. */
struct fd_vm_jitcode_compiler {
  void * (* compile)( void * ctx, fd_vm_jitcode_prog_t const * prog, uint tier, uchar const ** code, ulong * code_sz );
  void   (* free   )( void * ctx, void * handle );
  fd_vm_jitspec_t * (* specialize)( void * ctx, fd_vm_jitcode_prog_t const * prog, uchar const * rodata, ulong rodata_sz, uint tier, fd_vm_jitspec_job_t const * job );
  void              (* free_spec )( void * ctx, fd_vm_jitspec_t * spec );
  /* Block profiles.  All NULL: the compiler has none and no calls are
     sampled.  As trjitt_profile_* in trjitt_host.h. */
  void * (* profile_new    )( void );
  void   (* profile_free   )( void * profile );
  int    (* profile_program)( void * profile, uchar const * text, ulong text_sz, uint sbpf_version, uint const * func_pairs, ulong func_pairs_cnt );
  int    (* profile_add_run)( void * profile, uint kind, uint const * start, uint cnt );
  uint   (* profile_runs   )( void const * profile );
  long   (* profile_order  )( void const * profile, uint * out, ulong cap );
  ulong  (* profile_write  )( void const * profile, uint * out, ulong cap );
  void * (* profile_read   )( uint const * in, ulong cnt );
  void *    ctx;
  uint      frame_base; /* see fd_vm_jitcode_t */
  uint      frame_sz;
  uint      has_lazy_read;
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
  ulong                            seen;     /* need_seq when there was last nothing to do */
  fd_vm_jitcode_run_t *            run;      /* NULL: this compiler lays nothing out */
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
   region, as far as it is of the kind this policy makes, until the region is three
   quarters full.  Call it once, before serving requests.  Every compiler
   writes a store of its own and requests go to any of them, so this is
   also how one compiler gets at what another one compiled in an earlier
   run.  Only needs pread64.  Returns the number of programs placed or
   replaced by code with a better layout. */
ulong
fd_vm_jitcode_svc_preload( fd_vm_jitcode_svc_t * svc );

/* fd_vm_jitcode_svc_poll does one thing if there is any to do and
   returns 1, or returns 0: it answers a new request for which there is
   code, or else compiles the program that wins most by it. */
int
fd_vm_jitcode_svc_poll( fd_vm_jitcode_svc_t * svc );

/* fd_vm_jitcode_svc_idle returns 1 if this compiler has found nothing to
   do and nothing has come since.  Any thread may ask. */
static inline int
fd_vm_jitcode_svc_idle( fd_vm_jitcode_svc_t const * svc ) {
  return __atomic_load_n( &svc->seen, __ATOMIC_ACQUIRE )==__atomic_load_n( &svc->ctl->need_seq, __ATOMIC_ACQUIRE );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_vm_fd_vm_jitcode_h */
