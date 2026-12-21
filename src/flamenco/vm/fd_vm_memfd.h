#ifndef HEADER_fd_src_flamenco_vm_fd_vm_memfd_h
#define HEADER_fd_src_flamenco_vm_fd_vm_memfd_h

/* fd_vm_memfd: Sealed-memfd_create Out-of-Process Sandbox-Safe Zero-IPI
   sBPF JIT Compiler Service for Firedancer execution tiles (execrp / execle).

   Why in-process RW->RX JIT fails live sandboxed Firedancer execution tiles:
     1. Production execrp / execle seccomp policies forbid mprotect(PROT_EXEC),
        mmap(PROT_WRITE | PROT_EXEC), clone(), and dynamic filesystem dlopen().
     2. In-process mprotect(RW -> RX) broadcasts cross-core TLB shootdown IPIs
        onto sibling pinned validator tiles.

   Architecture:
     - Prior to fd_sandbox_enter(), fd_vm_memfd_server_spawn() forks an isolated
       compiler service connected via an AF_UNIX socketpair.
     - The compiler service loads libleansvm_jit.so, compiles sBPF v0..v3
       bytecode into position-independent native machine code (Quick or Full),
       writes an immutable header + native code into a fresh anonymous file via
       memfd_create("emberdancer_rx", MFD_CLOEXEC | MFD_ALLOW_SEALING), seals
       it permanently with F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL
       (kernel-enforced W^X immutability), caches the sealed fd by SHA-256 so
       sibling tiles share physical page-cache backing, and transfers the
       sealed fd via SCM_RIGHTS.
     - The sandboxed execution tile verifies F_GET_SEALS via fcntl(), maps the
       sealed fd strictly PROT_READ | PROT_EXEC with MAP_SHARED (zero PROT_WRITE
       mappings, zero mprotect transitions, zero TLB shootdown IPIs on map, and
       zero post-sandbox heap allocations), validates the embedded SHA-256 code
       digest, closes the fd, and executes native sBPF code directly. */

#include "fd_vm.h"

#define FD_VM_MEMFD_MAGIC           (0x313044464d424d45UL) /* "EMBMFD01" LE */
#define FD_VM_MEMFD_ABI_VERSION     (1U)
#define FD_VM_MEMFD_IMAGE_CODE_OFF  (64U)
#define FD_VM_MEMFD_MAX_PROGS_DEF   (1024U)

#define FD_VM_MEMFD_PRESET_QUICK    (1U)
#define FD_VM_MEMFD_PRESET_FULL     (2U)

#define FD_VM_MEMFD_SUCCESS         ( 0)
#define FD_VM_MEMFD_ERR_ARGS        (-1)
#define FD_VM_MEMFD_ERR_UNSUPPORTED (-2)
#define FD_VM_MEMFD_ERR_IO          (-3)
#define FD_VM_MEMFD_ERR_VERIFY      (-4)
#define FD_VM_MEMFD_ERR_SEAL        (-5)
#define FD_VM_MEMFD_ERR_MMAP        (-6)
#define FD_VM_MEMFD_ERR_FULL        (-7)
#define FD_VM_MEMFD_ERR_LIB         (-8)

/* Immutable 64-byte header written at offset 0 of every sealed memfd image.
   Native position-independent entry point begins at byte offset 64. */
struct __attribute__((aligned(64))) fd_vm_memfd_image_hdr {
  ulong magic;            /* FD_VM_MEMFD_MAGIC ("EMBMFD01") */
  uint  abi_version;      /* FD_VM_MEMFD_ABI_VERSION */
  uint  arch;             /* 1 = AArch64, 2 = x86_64 */
  uint  preset;           /* FD_VM_MEMFD_PRESET_{QUICK,FULL} */
  uint  sbpf_version;     /* 0..3 */
  ulong entry_pc;         /* Verified entry slot index */
  ulong code_off;         /* Always FD_VM_MEMFD_IMAGE_CODE_OFF (64) */
  ulong code_len;         /* Exact native machine-code byte length */
  uchar code_sha256[32];  /* SHA-256 over machine code [code_off..code_off+code_len) */
};
typedef struct fd_vm_memfd_image_hdr fd_vm_memfd_image_hdr_t;

FD_STATIC_ASSERT( sizeof(fd_vm_memfd_image_hdr_t) == 80UL || sizeof(fd_vm_memfd_image_hdr_t) == 128UL,
                  fd_vm_memfd_hdr_aligned );

/* Byte offset of native entry inside the sealed memfd (128B aligned for I-cache line start). */
#undef  FD_VM_MEMFD_IMAGE_CODE_OFF
#define FD_VM_MEMFD_IMAGE_CODE_OFF (128UL)

struct fd_vm_memfd_cfg {
  char const * lib_path;          /* Path to libleansvm_jit.so (or NULL for TRJITT_LIB env) */
  uint         default_preset;    /* FD_VM_MEMFD_PRESET_QUICK (default) or FULL */
  uint         max_client_progs;  /* Pre-allocated client program handles (0 => 1024) */
  uint         server_cache_cap;  /* Sealed-fd cache slots in server (0 => 256) */
};
typedef struct fd_vm_memfd_cfg fd_vm_memfd_cfg_t;

struct fd_vm_memfd_compile_req {
  uchar const * code;             /* Raw sBPF .text bytes (multiple of 8) */
  ulong         code_len;
  ulong         entry_pc;
  uint          sbpf_version;     /* 0..3 */
  uint          preset;           /* 0 => client default, or QUICK / FULL */
  ulong         text_vaddr;       /* e.g. 0x100000000 (v0..v2) or 0 (v3) */
  uint          max_call_depth;   /* 0 => 64 */
  uint          stack_frame_size; /* 0 => 4096 */
  uint          enable_stack_frame_gaps;
  uint const *  syscall_keys;     /* Optional registered v0..v2 syscall Murmur3 keys */
  ulong         syscall_keys_cnt;
  uint const *  func_keys_and_pcs;/* Optional v0..v2 (key, target_pc) pairs */
  ulong         func_pairs_cnt;
};
typedef struct fd_vm_memfd_compile_req fd_vm_memfd_compile_req_t;

struct fd_vm_memfd_stats {
  ulong requests_sent;
  ulong compiles_completed;
  ulong cache_hits;
  ulong verifier_rejections;
  ulong seal_failures;
  ulong active_mappings;
  ulong mapped_rx_bytes;
  ulong native_exec_calls;
};
typedef struct fd_vm_memfd_stats fd_vm_memfd_stats_t;

struct fd_vm_memfd_client;
typedef struct fd_vm_memfd_client fd_vm_memfd_client_t;

struct fd_vm_memfd_prog;
typedef struct fd_vm_memfd_prog fd_vm_memfd_prog_t;

FD_PROTOTYPES_BEGIN

/* Spawn the out-of-process sealed-memfd JIT compiler service before entering
   the execution tile's seccomp sandbox, returning an initialized client handle
   with pre-allocated program and LA48 scratch metadata (zero post-sandbox
   malloc/dlopen/mprotect calls).  Returns 0 on success, negative FD_VM_MEMFD_ERR_*. */
int
fd_vm_memfd_server_spawn( fd_vm_memfd_cfg_t const * cfg,
                          fd_vm_memfd_client_t **   out_client );

/* Shut down client, unmap any remaining RX mappings, close the IPC socket,
   and reap the helper process if owned by this process. */
void
fd_vm_memfd_client_destroy( fd_vm_memfd_client_t * client );

/* Return the client's AF_UNIX socket fd (so seccomp policies that whitelist
   explicit descriptor numbers can allow sendto/recvmsg on this fd). */
int
fd_vm_memfd_client_sock_fd( fd_vm_memfd_client_t const * client );

/* Return the spawned server PID (>0 when spawned by this process). */
int
fd_vm_memfd_client_server_pid( fd_vm_memfd_client_t const * client );

/* Synchronous compile + seal-verify + MAP_SHARED PROT_READ|PROT_EXEC map.
   If opt_dup_sealed_fd != NULL, stores a dup() of the received sealed memfd
   for caller seal/immutability inspection (caller must close(*opt_dup_sealed_fd));
   otherwise closes the received memfd immediately after mmap().
   Returns FD_VM_MEMFD_SUCCESS (0) on success or negative FD_VM_MEMFD_ERR_*. */
int
fd_vm_memfd_client_compile( fd_vm_memfd_client_t *            client,
                            fd_vm_memfd_compile_req_t const * req,
                            fd_vm_memfd_prog_t **             out_prog,
                            int *                             opt_dup_sealed_fd );

/* Non-blocking zero-stall async submission for live execution tiles:
   sends compile request with MSG_DONTWAIT and returns 0 with *out_req_id > 0
   (allowing the caller to run Tier-0 fd_vm_interp immediately with 0 stall). */
int
fd_vm_memfd_client_submit_async( fd_vm_memfd_client_t *            client,
                                 fd_vm_memfd_compile_req_t const * req,
                                 ulong *                           out_req_id );

/* Non-blocking poll for completed async compilation responses (MSG_DONTWAIT):
   - returns 1 when a sealed RX program was received, seal-verified, mapped,
     and stored into *out_prog (with its request ID in *out_req_id);
   - returns 0 when no response is ready yet (EAGAIN / EWOULDBLOCK);
   - returns negative FD_VM_MEMFD_ERR_* on verifier rejection or protocol error. */
int
fd_vm_memfd_client_poll_async( fd_vm_memfd_client_t * client,
                               ulong *                out_req_id,
                               fd_vm_memfd_prog_t **  out_prog );

/* Inspect mapped immutable RX program properties. */
ulong
fd_vm_memfd_prog_code_len( fd_vm_memfd_prog_t const * prog );

uint
fd_vm_memfd_prog_preset( fd_vm_memfd_prog_t const * prog );

int
fd_vm_memfd_prog_was_cache_hit( fd_vm_memfd_prog_t const * prog );

void const *
fd_vm_memfd_prog_rx_entry( fd_vm_memfd_prog_t const * prog );

/* Release a mapped PROT_READ|PROT_EXEC program and return its pre-allocated
   slot to the client's lock-free free list. */
void
fd_vm_memfd_prog_release( fd_vm_memfd_client_t * client,
                          fd_vm_memfd_prog_t *   prog );

/* Execute a mapped sealed-memfd native program directly against a Firedancer
   fd_vm_t context (handling flat & direct-mapping/COW input regions, Firedancer
   syscall dispatch, exact compute-unit accounting, and FD_VM_ERR_* translation). */
int
fd_vm_memfd_exec_vm( fd_vm_memfd_client_t *     client,
                     fd_vm_memfd_prog_t const * prog,
                     fd_vm_t *                  vm );

/* Snapshot client telemetry counters. */
void
fd_vm_memfd_client_get_stats( fd_vm_memfd_client_t const * client,
                              fd_vm_memfd_stats_t *        out_stats );

/* Verify that a file descriptor carries all four immutable Linux memfd seals
   (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL).
   Returns 1 if fully sealed, 0 otherwise. */
int
fd_vm_memfd_verify_seals( int mfd );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_vm_fd_vm_memfd_h */
