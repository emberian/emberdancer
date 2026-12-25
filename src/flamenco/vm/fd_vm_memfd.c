#define _GNU_SOURCE
#include "fd_vm_memfd.h"
#include "../runtime/fd_emberdancer_cfg.h"
#include "fd_vm_trjitt.h"
#include "fd_vm_private.h"
#include "syscall/fd_vm_syscall.h"
#include "../runtime/tests/fd_dump_pb.h"
#include "../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../ballet/sha256/fd_sha256.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__x86_64__) && defined(__AVX2__)
#include <immintrin.h>
#endif

#ifdef __linux__
#include <sys/prctl.h>
#endif

#if defined(__linux__) && defined(MFD_ALLOW_SEALING) && defined(F_ADD_SEALS)

#define FD_VM_MEMFD_REQ_SEALS (F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL)
#define FD_VM_MEMFD_LA48_LIMIT (1UL << 47)
#define FD_VM_MEMFD_MAX_CODE_SZ (16UL << 20) /* 16 MiB sanity ceiling */
#define FD_VM_MEMFD_MAX_REG_CNT (65536UL)

/* ============================================================================
 * Minimal Self-Contained Trjitt Host C ABI (0x918 = 2328B TrjittNativeCtx)
 * ============================================================================ */

#define MEMFD_TRJITT_EXIT_OK              (0U)
#define MEMFD_TRJITT_EXIT_OOC             (1U)
#define MEMFD_TRJITT_EXIT_DIV_ZERO        (2U)
#define MEMFD_TRJITT_EXIT_ACCESS_VIOL     (3U)
#define MEMFD_TRJITT_EXIT_CALL_DEPTH      (4U)
#define MEMFD_TRJITT_EXIT_INVALID_CALL    (5U)
#define MEMFD_TRJITT_EXIT_OVERRUN         (6U)
#define MEMFD_TRJITT_EXIT_SYSCALL_ABORT   (7U)

#define MEMFD_TRJITT_FAULT_NONE           (0U)
#define MEMFD_TRJITT_FAULT_LOAD_AV        (1U)
#define MEMFD_TRJITT_FAULT_STORE_AV       (2U)

#define MEMFD_TRJITT_EXT_WRITABLE         (1U << 0)
#define MEMFD_TRJITT_EXT_COW              (1U << 1)
#define MEMFD_TRJITT_EXT_GROWABLE         (1U << 2)

#define MEMFD_TRJITT_FLAG_QUICK           (1U << 1)
#define MEMFD_TRJITT_REGIONS_UNCHANGED    (0x80000000U)

#define MEMFD_SYSCALL_MEMCPY              (0x717cc4a3U)
#define MEMFD_SYSCALL_MEMMOVE             (0x434371f8U)
#define MEMFD_SYSCALL_MEMCMP              (0x5fdcde31U)
#define MEMFD_SYSCALL_MEMSET              (0x3770fb22U)
#define MEMFD_SYSCALL_INVOKE_C            (0xa22b9c85U)
#define MEMFD_SYSCALL_INVOKE_RUST         (0xd7449092U)
#define MEMFD_SYSCALL_MULTI3              (0xdb0f6d13U)

typedef struct {
  uint64_t  vm_addr;
  uint64_t  len;
  uint8_t * host_ptr;
  uint32_t  flags;
  uint32_t  region_index;
} memfd_ext_region_t;

typedef struct {
  uint64_t text_vaddr;
  uint32_t max_call_depth;
  uint32_t stack_frame_size;
  uint32_t enable_stack_frame_gaps;
  uint32_t flags;
  uint64_t reserved;
} memfd_host_cfg_t;

typedef struct memfd_native_ctx memfd_native_ctx_t;
typedef int64_t (*memfd_syscall_cb_t)( memfd_native_ctx_t * );
typedef void    (*memfd_native_fn_t)( memfd_native_ctx_t * );

struct memfd_native_ctx {
  uint64_t                   regs[11];           /* 0x00 */
  int64_t                    cu;                 /* 0x58 */
  uint32_t                   exit_code;          /* 0x60 */
  uint32_t                   syscall_id;         /* 0x64 */
  uint8_t *                  rodata_ptr;         /* 0x68 */
  uint64_t                   rodata_len;         /* 0x70 */
  uint8_t *                  stack_ptr;          /* 0x78 */
  uint64_t                   stack_len;          /* 0x80 */
  uint8_t *                  heap_ptr;           /* 0x88 */
  uint64_t                   heap_len;           /* 0x90 */
  uint8_t *                  input_ptr;          /* 0x98 */
  uint64_t                   input_len;          /* 0xA0 */
  uint64_t                   rodata_vaddr;       /* 0xA8 */
  memfd_syscall_cb_t         syscall_trampoline; /* 0xB0 */
  void *                     user_data;          /* 0xB8 */
  uint64_t                   halt_pc;            /* 0xC0 */
  uint8_t *                  stack_wptr;         /* 0xC8 */
  uint64_t                   stack_wlen;         /* 0xD0 */
  uint8_t *                  heap_wptr;          /* 0xD8 */
  uint64_t                   heap_wlen;          /* 0xE0 */
  uint8_t *                  input_wptr;         /* 0xE8 */
  uint64_t                   input_wlen;         /* 0xF0 */
  uint64_t                   fault_vaddr;        /* 0xF8 */
  uint32_t                   fault_len;          /* 0x100 */
  uint32_t                   fault_kind;         /* 0x104 */
  memfd_ext_region_t const * ext_regions_ptr;    /* 0x108 */
  uint64_t                   ext_regions_count;  /* 0x110 */
  uint32_t                   region_guess[ 512 ]; /* 0x118: only guesses, learned by the lookup */
};

FD_STATIC_ASSERT( sizeof(memfd_native_ctx_t) == 0x918UL, memfd_ctx_size_check );

typedef struct TrjittHostProgram memfd_host_prog_t;
typedef uint64_t       (*fn_memfd_ctx_size_t)( void );
typedef int64_t        (*fn_memfd_compile_reg_t)( uint8_t const *, uint64_t, uint64_t, uint32_t,
                                                  memfd_host_cfg_t const *,
                                                  uint32_t const *, uint64_t,
                                                  uint32_t const *, uint64_t,
                                                  memfd_host_prog_t ** );
typedef uint8_t const *(*fn_memfd_code_ptr_t)( memfd_host_prog_t const * );
typedef uint64_t       (*fn_memfd_code_len_t)( memfd_host_prog_t const * );
typedef void           (*fn_memfd_free_t)( memfd_host_prog_t * );

/* ============================================================================
 * Wire Protocol Over Pre-Opened AF_UNIX Socketpair
 * ============================================================================ */

#define MEMFD_OP_COMPILE  (1U)
#define MEMFD_OP_SHUTDOWN (2U)

typedef struct {
  ulong magic;
  ulong req_id;
  uint  op;
  uint  preset;
  uint  sbpf_version;
  uint  max_call_depth;
  uint  stack_frame_size;
  uint  enable_stack_frame_gaps;
  ulong entry_pc;
  ulong text_vaddr;
  ulong code_len;
  ulong syscall_keys_cnt;
  ulong func_pairs_cnt;
} fd_vm_memfd_wire_req_t;

typedef struct {
  ulong magic;
  ulong req_id;
  int   status;          /* FD_VM_MEMFD_SUCCESS or negative error */
  int   compiler_rc;     /* Underlying trjitt verifier/compiler code */
  uint  preset;
  uint  cache_hit;
  ulong code_off;
  ulong code_len;
  ulong image_sz;
  uchar code_sha256[32];
} fd_vm_memfd_wire_resp_t;

struct fd_vm_memfd_prog {
  uint                     in_use;
  uint                     preset;
  uint                     cache_hit;
  uint                     sbpf_version;
  uchar *                  map_base;
  ulong                    map_sz;
  memfd_native_fn_t        entry_fn;
  ulong                    code_len;
  uchar                    code_sha256[32];
  struct fd_vm_memfd_prog *free_next;
};

#define FD_VM_MEMFD_SCRATCH_DEPTH (16U)
#define FD_VM_MEMFD_STACK_CAP     (256UL * 1024UL)
#define FD_VM_MEMFD_HEAP_CAP      (256UL * 1024UL)

struct fd_vm_memfd_client {
  int                  sock_fd;
  pid_t                server_pid;
  uint                 default_preset;
  uint                 max_progs;
  ulong                next_req_id;
  fd_vm_memfd_prog_t * prog_pool;
  fd_vm_memfd_prog_t * free_head;
  /* Pre-allocated LA48 execution scratch frames (zero post-sandbox mmap/malloc) */
  uint                 exec_depth;
  uchar *              stack_frames[ FD_VM_MEMFD_SCRATCH_DEPTH ];
  uchar *              heap_frames [ FD_VM_MEMFD_SCRATCH_DEPTH ];
  fd_vm_memfd_stats_t  stats;
};

static uint
memfd_host_arch_id( void ) {
#if defined(__aarch64__)
  return 1U;
#elif defined(__x86_64__)
  return 2U;
#else
  return 0U;
#endif
}

static inline int
memfd_ptr_below_la48( void const * p, ulong len ) {
  if( !len ) return 1;
  ulong a = (ulong)(uintptr_t)p;
  if( a >= FD_VM_MEMFD_LA48_LIMIT ) return 0;
  return len <= (FD_VM_MEMFD_LA48_LIMIT - a);
}

static uchar *
memfd_alloc_rw_la48( ulong sz ) {
  ulong map_sz = (sz + 4095UL) & ~4095UL;
  void * p = mmap( NULL, (size_t)map_sz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
  if( p == MAP_FAILED ) return NULL;
  if( !memfd_ptr_below_la48( p, map_sz ) ) {
    munmap( p, (size_t)map_sz );
    p = mmap( (void *)0x10000000000UL, (size_t)map_sz, PROT_READ | PROT_WRITE,
              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
    if( p == MAP_FAILED ) return NULL;
    if( !memfd_ptr_below_la48( p, map_sz ) ) {
      munmap( p, (size_t)map_sz );
      return NULL;
    }
  }
  return (uchar *)p;
}

static uchar *
memfd_map_rx_la48( int mfd, ulong sz, ulong * out_map_sz ) {
  ulong map_sz = (sz + 4095UL) & ~4095UL;
  void * p = mmap( NULL, (size_t)map_sz, PROT_READ | PROT_EXEC,
                   MAP_SHARED, mfd, 0 );
  if( p == MAP_FAILED ) return NULL;
  if( !memfd_ptr_below_la48( p, map_sz ) ) {
    munmap( p, (size_t)map_sz );
    p = mmap( (void *)0x12000000000UL, (size_t)map_sz, PROT_READ | PROT_EXEC,
              MAP_SHARED, mfd, 0 );
    if( p == MAP_FAILED ) return NULL;
    if( !memfd_ptr_below_la48( p, map_sz ) ) {
      munmap( p, (size_t)map_sz );
      return NULL;
    }
  }
  *out_map_sz = map_sz;
  return (uchar *)p;
}

int
fd_vm_memfd_verify_seals( int mfd ) {
  if( mfd < 0 ) return 0;
  int seals = fcntl( mfd, F_GET_SEALS );
  if( seals < 0 ) return 0;
  return ((seals & FD_VM_MEMFD_REQ_SEALS) == FD_VM_MEMFD_REQ_SEALS) ? 1 : 0;
}

static int
write_all_fd( int fd, void const * buf, ulong len ) {
  uchar const * p = (uchar const *)buf;
  ulong rem = len;
  while( rem > 0UL ) {
    ssize_t n = send( fd, p, (size_t)rem, MSG_NOSIGNAL );
    if( n < 0 ) {
      if( errno == EINTR ) continue;
      return -1;
    }
    if( n == 0 ) return -1;
    p   += (ulong)n;
    rem -= (ulong)n;
  }
  return 0;
}

static int
read_all_fd( int fd, void * buf, ulong len ) {
  uchar * p = (uchar *)buf;
  ulong rem = len;
  while( rem > 0UL ) {
    ssize_t n = recv( fd, p, (size_t)rem, 0 );
    if( n < 0 ) {
      if( errno == EINTR ) continue;
      return -1;
    }
    if( n == 0 ) return -1;
    p   += (ulong)n;
    rem -= (ulong)n;
  }
  return 0;
}

static int
write_file_all( int fd, void const * buf, ulong len ) {
  uchar const * p = (uchar const *)buf;
  ulong rem = len;
  while( rem > 0UL ) {
    ssize_t n = write( fd, p, (size_t)rem );
    if( n < 0 ) {
      if( errno == EINTR ) continue;
      return -1;
    }
    p   += (ulong)n;
    rem -= (ulong)n;
  }
  return 0;
}

static int
send_resp_with_fd( int sock_fd, fd_vm_memfd_wire_resp_t const * resp, int pass_fd ) {
  struct iovec iov = {
    .iov_base = (void *)resp,
    .iov_len  = sizeof(*resp)
  };
  union {
    struct cmsghdr cm;
    char           ctrl[ CMSG_SPACE( sizeof(int) ) ];
  } cbuf;
  memset( &cbuf, 0, sizeof(cbuf) );

  struct msghdr msg;
  memset( &msg, 0, sizeof(msg) );
  msg.msg_iov    = &iov;
  msg.msg_iovlen = 1U;

  if( pass_fd >= 0 ) {
    msg.msg_control    = cbuf.ctrl;
    msg.msg_controllen = sizeof(cbuf.ctrl);
    struct cmsghdr * cmsg = CMSG_FIRSTHDR( &msg );
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type  = SCM_RIGHTS;
    cmsg->cmsg_len   = CMSG_LEN( sizeof(int) );
    memcpy( CMSG_DATA( cmsg ), &pass_fd, sizeof(int) );
  }

  ssize_t n;
  do {
    n = sendmsg( sock_fd, &msg, MSG_NOSIGNAL );
  } while( n < 0 && errno == EINTR );
  if( n <= 0 ) return -1;

  ulong sent = (ulong)n;
  if( sent < sizeof(*resp) ) {
    if( write_all_fd( sock_fd, ((uchar const *)resp) + sent, sizeof(*resp) - sent ) != 0 ) {
      return -1;
    }
  }
  return 0;
}

/* Receive response struct and optional SCM_RIGHTS fd.
   If nonblock != 0, returns 0 when no message is waiting (EAGAIN/EWOULDBLOCK),
   1 when a complete message was read, or -1 on error. */
static int
recv_resp_with_fd( int                       sock_fd,
                   int                       nonblock,
                   fd_vm_memfd_wire_resp_t * out_resp,
                   int *                     out_fd ) {
  *out_fd = -1;
  struct iovec iov = {
    .iov_base = out_resp,
    .iov_len  = sizeof(*out_resp)
  };
  union {
    struct cmsghdr cm;
    char           ctrl[ CMSG_SPACE( sizeof(int) ) ];
  } cbuf;
  memset( &cbuf, 0, sizeof(cbuf) );

  struct msghdr msg;
  memset( &msg, 0, sizeof(msg) );
  msg.msg_iov        = &iov;
  msg.msg_iovlen     = 1U;
  msg.msg_control    = cbuf.ctrl;
  msg.msg_controllen = sizeof(cbuf.ctrl);

  int flags = MSG_CMSG_CLOEXEC | (nonblock ? MSG_DONTWAIT : 0);
  ssize_t n;
  do {
    n = recvmsg( sock_fd, &msg, flags );
  } while( n < 0 && errno == EINTR );

  if( n < 0 ) {
    if( nonblock && (errno == EAGAIN || errno == EWOULDBLOCK) ) return 0;
    return -1;
  }
  if( n == 0 ) return -1;

  for( struct cmsghdr * cmsg = CMSG_FIRSTHDR( &msg );
       cmsg != NULL;
       cmsg = CMSG_NXTHDR( &msg, cmsg ) ) {
    if( cmsg->cmsg_level == SOL_SOCKET &&
        cmsg->cmsg_type  == SCM_RIGHTS &&
        cmsg->cmsg_len   >= CMSG_LEN( sizeof(int) ) ) {
      int rfd = -1;
      memcpy( &rfd, CMSG_DATA( cmsg ), sizeof(int) );
      *out_fd = rfd;
    }
  }

  ulong got = (ulong)n;
  if( got < sizeof(*out_resp) ) {
    if( read_all_fd( sock_fd, ((uchar *)out_resp) + got, sizeof(*out_resp) - got ) != 0 ) {
      if( *out_fd >= 0 ) { close( *out_fd ); *out_fd = -1; }
      return -1;
    }
  }
  return 1;
}

/* ============================================================================
 * Out-of-Process Compiler Service Event Loop (`fd_vm_memfd_server`)
 * ============================================================================ */

typedef struct {
  int   valid;
  uchar req_digest[32];
  int   sealed_fd;
  uint  preset;
  ulong code_len;
  ulong image_sz;
  uchar code_sha256[32];
} memfd_srv_cache_ent_t;

static void
compute_req_digest( fd_vm_memfd_wire_req_t const * req,
                    uchar const *                  code,
                    uint const *                   syscalls,
                    uint const *                   funcs,
                    uchar                          out_digest[32] ) {
  fd_sha256_t sha[1];
  fd_sha256_init( sha );
  fd_sha256_append( sha, &req->preset,                  sizeof(req->preset) );
  fd_sha256_append( sha, &req->sbpf_version,            sizeof(req->sbpf_version) );
  fd_sha256_append( sha, &req->max_call_depth,          sizeof(req->max_call_depth) );
  fd_sha256_append( sha, &req->stack_frame_size,        sizeof(req->stack_frame_size) );
  fd_sha256_append( sha, &req->enable_stack_frame_gaps, sizeof(req->enable_stack_frame_gaps) );
  fd_sha256_append( sha, &req->entry_pc,                sizeof(req->entry_pc) );
  fd_sha256_append( sha, &req->text_vaddr,              sizeof(req->text_vaddr) );
  fd_sha256_append( sha, &req->code_len,                sizeof(req->code_len) );
  fd_sha256_append( sha, &req->syscall_keys_cnt,        sizeof(req->syscall_keys_cnt) );
  fd_sha256_append( sha, &req->func_pairs_cnt,          sizeof(req->func_pairs_cnt) );
  if( req->code_len )         fd_sha256_append( sha, code,     req->code_len );
  if( req->syscall_keys_cnt ) fd_sha256_append( sha, syscalls, req->syscall_keys_cnt * sizeof(uint) );
  if( req->func_pairs_cnt )   fd_sha256_append( sha, funcs,    req->func_pairs_cnt * 2UL * sizeof(uint) );
  fd_sha256_fini( sha, out_digest );
}

static void
memfd_server_loop( int          sock_fd,
                   char const * lib_path,
                   uint         cache_cap ) {
  void * dl = NULL;
  fn_memfd_ctx_size_t    fn_ctx_sz   = NULL;
  fn_memfd_compile_reg_t fn_compile  = NULL;
  fn_memfd_code_ptr_t    fn_code_ptr = NULL;
  fn_memfd_code_len_t    fn_code_len = NULL;
  fn_memfd_free_t        fn_free     = NULL;
  int                    lib_ok      = 0;

  if( lib_path && *lib_path ) {
    dl = dlopen( lib_path, RTLD_NOW | RTLD_LOCAL );
    if( dl ) {
      void * s0 = dlsym( dl, "trjitt_host_ctx_size" );
      void * s1 = dlsym( dl, "trjitt_host_compile_with_registries" );
      void * s2 = dlsym( dl, "trjitt_host_code_ptr" );
      void * s3 = dlsym( dl, "trjitt_host_code_len" );
      void * s4 = dlsym( dl, "trjitt_host_free" );
      memcpy( &fn_ctx_sz,   &s0, sizeof(s0) );
      memcpy( &fn_compile,  &s1, sizeof(s1) );
      memcpy( &fn_code_ptr, &s2, sizeof(s2) );
      memcpy( &fn_code_len, &s3, sizeof(s3) );
      memcpy( &fn_free,     &s4, sizeof(s4) );
      if( fn_ctx_sz && fn_compile && fn_code_ptr && fn_code_len && fn_free &&
          fn_ctx_sz() == sizeof(memfd_native_ctx_t) ) {
        lib_ok = 1;
      }
    }
  }

  /* Report startup readiness byte (1 = library loaded & ABI verified, 0 = load failed) */
  uchar ready_byte = (uchar)(lib_ok ? 1U : 0U);
  if( write_all_fd( sock_fd, &ready_byte, 1UL ) != 0 || !lib_ok ) {
    if( dl ) dlclose( dl );
    close( sock_fd );
    _exit( lib_ok ? 0 : 2 );
  }

  if( cache_cap == 0U ) cache_cap = 256U;
  /* Round cache_cap to power of 2 */
  uint cap = 16U;
  while( cap < cache_cap && cap < 4096U ) cap <<= 1;
  memfd_srv_cache_ent_t * cache = (memfd_srv_cache_ent_t *)calloc( cap, sizeof(*cache) );
  for( uint i = 0U; cache && i < cap; i++ ) cache[i].sealed_fd = -1;

  for( ;; ) {
    fd_vm_memfd_wire_req_t req;
    if( read_all_fd( sock_fd, &req, sizeof(req) ) != 0 ) break;
    if( req.magic != FD_VM_MEMFD_MAGIC || req.op == MEMFD_OP_SHUTDOWN ) break;
    if( req.op != MEMFD_OP_COMPILE ||
        req.code_len == 0UL || (req.code_len & 7UL) != 0UL ||
        req.code_len > FD_VM_MEMFD_MAX_CODE_SZ ||
        req.syscall_keys_cnt > FD_VM_MEMFD_MAX_REG_CNT ||
        req.func_pairs_cnt   > FD_VM_MEMFD_MAX_REG_CNT ) {
      fd_vm_memfd_wire_resp_t err_resp;
      memset( &err_resp, 0, sizeof(err_resp) );
      err_resp.magic  = FD_VM_MEMFD_MAGIC;
      err_resp.req_id = req.req_id;
      err_resp.status = FD_VM_MEMFD_ERR_ARGS;
      (void)send_resp_with_fd( sock_fd, &err_resp, -1 );
      break;
    }

    uchar * code_buf = (uchar *)malloc( (size_t)req.code_len );
    uint *  sys_buf  = req.syscall_keys_cnt ? (uint *)malloc( (size_t)(req.syscall_keys_cnt * sizeof(uint)) ) : NULL;
    uint *  fn_buf   = req.func_pairs_cnt   ? (uint *)malloc( (size_t)(req.func_pairs_cnt * 2UL * sizeof(uint)) ) : NULL;

    if( !code_buf || (req.syscall_keys_cnt && !sys_buf) || (req.func_pairs_cnt && !fn_buf) ) {
      free( code_buf ); free( sys_buf ); free( fn_buf );
      break;
    }

    int io_err = 0;
    if( read_all_fd( sock_fd, code_buf, req.code_len ) != 0 ) io_err = 1;
    if( !io_err && req.syscall_keys_cnt &&
        read_all_fd( sock_fd, sys_buf, req.syscall_keys_cnt * sizeof(uint) ) != 0 ) io_err = 1;
    if( !io_err && req.func_pairs_cnt &&
        read_all_fd( sock_fd, fn_buf, req.func_pairs_cnt * 2UL * sizeof(uint) ) != 0 ) io_err = 1;
    if( io_err ) {
      free( code_buf ); free( sys_buf ); free( fn_buf );
      break;
    }

    uchar req_digest[32];
    compute_req_digest( &req, code_buf, sys_buf, fn_buf, req_digest );

    uint slot_idx = 0U;
    memcpy( &slot_idx, req_digest, sizeof(uint) );
    slot_idx &= (cap - 1U);

    if( cache && cache[slot_idx].valid &&
        memcmp( cache[slot_idx].req_digest, req_digest, 32UL ) == 0 &&
        cache[slot_idx].sealed_fd >= 0 ) {
      fd_vm_memfd_wire_resp_t hit;
      memset( &hit, 0, sizeof(hit) );
      hit.magic     = FD_VM_MEMFD_MAGIC;
      hit.req_id    = req.req_id;
      hit.status    = FD_VM_MEMFD_SUCCESS;
      hit.preset    = cache[slot_idx].preset;
      hit.cache_hit = 1U;
      hit.code_off  = FD_VM_MEMFD_IMAGE_CODE_OFF;
      hit.code_len  = cache[slot_idx].code_len;
      hit.image_sz  = cache[slot_idx].image_sz;
      memcpy( hit.code_sha256, cache[slot_idx].code_sha256, 32UL );
      free( code_buf ); free( sys_buf ); free( fn_buf );
      if( send_resp_with_fd( sock_fd, &hit, cache[slot_idx].sealed_fd ) != 0 ) break;
      continue;
    }

    memfd_host_cfg_t hcfg = {
      .text_vaddr              = req.text_vaddr,
      .max_call_depth          = req.max_call_depth ? req.max_call_depth : 64U,
      .stack_frame_size        = req.stack_frame_size ? req.stack_frame_size : 4096U,
      .enable_stack_frame_gaps = req.enable_stack_frame_gaps ? 1U : 0U,
      .flags                   = (req.preset == FD_VM_MEMFD_PRESET_FULL) ? 0U : MEMFD_TRJITT_FLAG_QUICK,
      .reserved                = 0UL
    };

    memfd_host_prog_t * hprog = NULL;
    int64_t crc = fn_compile( code_buf, req.code_len, req.entry_pc, req.sbpf_version,
                              &hcfg, sys_buf, req.syscall_keys_cnt,
                              fn_buf, req.func_pairs_cnt, &hprog );
    free( code_buf ); free( sys_buf ); free( fn_buf );

    fd_vm_memfd_wire_resp_t resp;
    memset( &resp, 0, sizeof(resp) );
    resp.magic       = FD_VM_MEMFD_MAGIC;
    resp.req_id      = req.req_id;
    resp.compiler_rc = (int)crc;
    resp.preset      = (req.preset == FD_VM_MEMFD_PRESET_FULL) ? FD_VM_MEMFD_PRESET_FULL : FD_VM_MEMFD_PRESET_QUICK;

    if( crc != 0 || !hprog ) {
      if( hprog ) fn_free( hprog );
      resp.status = FD_VM_MEMFD_ERR_VERIFY;
      if( send_resp_with_fd( sock_fd, &resp, -1 ) != 0 ) break;
      continue;
    }

    uint8_t const * code_ptr = fn_code_ptr( hprog );
    uint64_t        code_len = fn_code_len( hprog );
    if( !code_ptr || code_len == 0UL ) {
      fn_free( hprog );
      resp.status = FD_VM_MEMFD_ERR_VERIFY;
      if( send_resp_with_fd( sock_fd, &resp, -1 ) != 0 ) break;
      continue;
    }

    uchar code_sha[32];
    fd_sha256_hash( code_ptr, code_len, code_sha );

    int mfd = memfd_create( "emberdancer_rx", MFD_CLOEXEC | MFD_ALLOW_SEALING );
    if( mfd < 0 ) {
      fn_free( hprog );
      resp.status = FD_VM_MEMFD_ERR_SEAL;
      if( send_resp_with_fd( sock_fd, &resp, -1 ) != 0 ) break;
      continue;
    }

    uchar hdr_blk[ FD_VM_MEMFD_IMAGE_CODE_OFF ];
    memset( hdr_blk, 0, sizeof(hdr_blk) );
    fd_vm_memfd_image_hdr_t * ihdr = (fd_vm_memfd_image_hdr_t *)hdr_blk;
    ihdr->magic        = FD_VM_MEMFD_MAGIC;
    ihdr->abi_version  = FD_VM_MEMFD_ABI_VERSION;
    ihdr->arch         = memfd_host_arch_id();
    ihdr->preset       = resp.preset;
    ihdr->sbpf_version = req.sbpf_version;
    ihdr->entry_pc     = req.entry_pc;
    ihdr->code_off     = FD_VM_MEMFD_IMAGE_CODE_OFF;
    ihdr->code_len     = code_len;
    memcpy( ihdr->code_sha256, code_sha, 32UL );

    ulong const image_sz = FD_VM_MEMFD_IMAGE_CODE_OFF + code_len;
    int write_ok = (write_file_all( mfd, hdr_blk, sizeof(hdr_blk) ) == 0) &&
                   (write_file_all( mfd, code_ptr, code_len ) == 0);
    fn_free( hprog );

    if( !write_ok ||
        fcntl( mfd, F_ADD_SEALS, FD_VM_MEMFD_REQ_SEALS ) != 0 ||
        !fd_vm_memfd_verify_seals( mfd ) ) {
      close( mfd );
      resp.status = FD_VM_MEMFD_ERR_SEAL;
      if( send_resp_with_fd( sock_fd, &resp, -1 ) != 0 ) break;
      continue;
    }

    resp.status    = FD_VM_MEMFD_SUCCESS;
    resp.cache_hit = 0U;
    resp.code_off  = FD_VM_MEMFD_IMAGE_CODE_OFF;
    resp.code_len  = code_len;
    resp.image_sz  = image_sz;
    memcpy( resp.code_sha256, code_sha, 32UL );

    if( send_resp_with_fd( sock_fd, &resp, mfd ) != 0 ) {
      close( mfd );
      break;
    }

    if( cache ) {
      if( cache[slot_idx].valid && cache[slot_idx].sealed_fd >= 0 ) {
        close( cache[slot_idx].sealed_fd );
      }
      cache[slot_idx].valid     = 1;
      cache[slot_idx].sealed_fd = mfd;
      cache[slot_idx].preset    = resp.preset;
      cache[slot_idx].code_len  = code_len;
      cache[slot_idx].image_sz  = image_sz;
      memcpy( cache[slot_idx].req_digest,  req_digest, 32UL );
      memcpy( cache[slot_idx].code_sha256, code_sha,   32UL );
    } else {
      close( mfd );
    }
  }

  if( cache ) {
    for( uint i = 0U; i < cap; i++ ) {
      if( cache[i].valid && cache[i].sealed_fd >= 0 ) close( cache[i].sealed_fd );
    }
    free( cache );
  }
  close( sock_fd );
  _exit( 0 );
}

/* ============================================================================
 * Client Lifecycle, Pre-Sandbox Allocation & Sealed RX Mapping
 * ============================================================================ */

int
fd_vm_memfd_server_spawn( fd_vm_memfd_cfg_t const * cfg,
                          fd_vm_memfd_client_t **   out_client ) {
  if( !out_client ) return FD_VM_MEMFD_ERR_ARGS;
  *out_client = NULL;

  if( memfd_host_arch_id() == 0U ) return FD_VM_MEMFD_ERR_UNSUPPORTED;

  char lib_buf[ PATH_MAX ];
  char const * lib_path = (cfg && cfg->lib_path && *cfg->lib_path) ? cfg->lib_path : fd_trjitt_default_lib_path( lib_buf, sizeof(lib_buf) );
  if( !lib_path || !*lib_path ) return FD_VM_MEMFD_ERR_LIB;

  uint max_progs = (cfg && cfg->max_client_progs) ? cfg->max_client_progs : FD_VM_MEMFD_MAX_PROGS_DEF;
  uint def_preset = (cfg && cfg->default_preset == FD_VM_MEMFD_PRESET_FULL)
                      ? FD_VM_MEMFD_PRESET_FULL
                      : FD_VM_MEMFD_PRESET_QUICK;
  uint cache_cap = (cfg && cfg->server_cache_cap) ? cfg->server_cache_cap : 256U;

  int sv[2] = { -1, -1 };
  if( socketpair( AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv ) != 0 ) {
    return FD_VM_MEMFD_ERR_IO;
  }

  int sndbuf = 4 * 1024 * 1024;
  (void)setsockopt( sv[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf) );
  (void)setsockopt( sv[0], SOL_SOCKET, SO_RCVBUF, &sndbuf, sizeof(sndbuf) );
  (void)setsockopt( sv[1], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf) );
  (void)setsockopt( sv[1], SOL_SOCKET, SO_RCVBUF, &sndbuf, sizeof(sndbuf) );

  pid_t parent_pid = getpid();
  pid_t pid = fork();
  if( pid < 0 ) {
    close( sv[0] );
    close( sv[1] );
    return FD_VM_MEMFD_ERR_IO;
  }

  if( pid == 0 ) {
    close( sv[0] );
    (void)prctl( PR_SET_PDEATHSIG, SIGTERM );
    if( getppid() != parent_pid ) {
      close( sv[1] );
      _exit( 0 );
    }
    memfd_server_loop( sv[1], lib_path, cache_cap );
    _exit( 0 );
  }

  close( sv[1] );

  uchar ready_byte = 0U;
  if( read_all_fd( sv[0], &ready_byte, 1UL ) != 0 || ready_byte != 1U ) {
    close( sv[0] );
    int st = 0;
    (void)waitpid( pid, &st, 0 );
    return FD_VM_MEMFD_ERR_LIB;
  }

  fd_vm_memfd_client_t * c = (fd_vm_memfd_client_t *)calloc( 1UL, sizeof(*c) );
  fd_vm_memfd_prog_t *   pool = (fd_vm_memfd_prog_t *)calloc( max_progs, sizeof(*pool) );
  if( !c || !pool ) {
    free( c );
    free( pool );
    close( sv[0] );
    int st = 0;
    (void)waitpid( pid, &st, 0 );
    return FD_VM_MEMFD_ERR_MMAP;
  }

  c->sock_fd        = sv[0];
  c->server_pid     = pid;
  c->default_preset = def_preset;
  c->max_progs      = max_progs;
  c->next_req_id    = 1UL;
  c->prog_pool      = pool;
  c->free_head      = NULL;

  for( uint i = max_progs; i > 0U; i-- ) {
    pool[i - 1U].free_next = c->free_head;
    c->free_head = &pool[i - 1U];
  }

  /* Pre-allocate LA48 stack + heap scratch frames before seccomp entry! */
  for( uint d = 0U; d < FD_VM_MEMFD_SCRATCH_DEPTH; d++ ) {
    c->stack_frames[d] = memfd_alloc_rw_la48( FD_VM_MEMFD_STACK_CAP );
    c->heap_frames[d]  = memfd_alloc_rw_la48( FD_VM_MEMFD_HEAP_CAP );
    if( !c->stack_frames[d] || !c->heap_frames[d] ) {
      fd_vm_memfd_client_destroy( c );
      return FD_VM_MEMFD_ERR_MMAP;
    }
  }

  *out_client = c;
  return FD_VM_MEMFD_SUCCESS;
}

void
fd_vm_memfd_client_destroy( fd_vm_memfd_client_t * client ) {
  if( !client ) return;

  if( client->prog_pool ) {
    for( uint i = 0U; i < client->max_progs; i++ ) {
      if( client->prog_pool[i].in_use && client->prog_pool[i].map_base ) {
        munmap( client->prog_pool[i].map_base, (size_t)client->prog_pool[i].map_sz );
      }
    }
    free( client->prog_pool );
  }

  for( uint d = 0U; d < FD_VM_MEMFD_SCRATCH_DEPTH; d++ ) {
    if( client->stack_frames[d] ) munmap( client->stack_frames[d], FD_VM_MEMFD_STACK_CAP );
    if( client->heap_frames[d]  ) munmap( client->heap_frames[d],  FD_VM_MEMFD_HEAP_CAP  );
  }

  if( client->sock_fd >= 0 ) {
    fd_vm_memfd_wire_req_t bye;
    memset( &bye, 0, sizeof(bye) );
    bye.magic = FD_VM_MEMFD_MAGIC;
    bye.op    = MEMFD_OP_SHUTDOWN;
    (void)send( client->sock_fd, &bye, sizeof(bye), MSG_DONTWAIT | MSG_NOSIGNAL );
    close( client->sock_fd );
  }

  if( client->server_pid > 0 ) {
    int st = 0;
    (void)waitpid( client->server_pid, &st, 0 );
  }

  free( client );
}

int
fd_vm_memfd_client_sock_fd( fd_vm_memfd_client_t const * client ) {
  return client ? client->sock_fd : -1;
}

int
fd_vm_memfd_client_server_pid( fd_vm_memfd_client_t const * client ) {
  return client ? (int)client->server_pid : -1;
}

static int
send_compile_request( fd_vm_memfd_client_t *            client,
                      fd_vm_memfd_compile_req_t const * req,
                      int                               nonblock,
                      ulong *                           out_req_id ) {
  if( !client || !req || !req->code || req->code_len == 0UL ||
      (req->code_len & 7UL) != 0UL || req->sbpf_version > 3U ) {
    return FD_VM_MEMFD_ERR_ARGS;
  }
  if( (req->syscall_keys_cnt > 0UL && !req->syscall_keys) ||
      (req->func_pairs_cnt   > 0UL && !req->func_keys_and_pcs) ) {
    return FD_VM_MEMFD_ERR_ARGS;
  }

  ulong req_id = client->next_req_id++;
  uint preset = (req->preset == FD_VM_MEMFD_PRESET_FULL || req->preset == FD_VM_MEMFD_PRESET_QUICK)
                  ? req->preset
                  : client->default_preset;

  fd_vm_memfd_wire_req_t wreq = {
    .magic                   = FD_VM_MEMFD_MAGIC,
    .req_id                  = req_id,
    .op                      = MEMFD_OP_COMPILE,
    .preset                  = preset,
    .sbpf_version            = req->sbpf_version,
    .max_call_depth          = req->max_call_depth ? req->max_call_depth : 64U,
    .stack_frame_size        = req->stack_frame_size ? req->stack_frame_size : 4096U,
    .enable_stack_frame_gaps = req->enable_stack_frame_gaps ? 1U : 0U,
    .entry_pc                = req->entry_pc,
    .text_vaddr              = req->text_vaddr,
    .code_len                = req->code_len,
    .syscall_keys_cnt        = req->syscall_keys_cnt,
    .func_pairs_cnt          = req->func_pairs_cnt
  };

  struct iovec iov[4];
  uint iov_cnt = 0U;
  iov[iov_cnt++] = (struct iovec){ .iov_base = &wreq, .iov_len = sizeof(wreq) };
  iov[iov_cnt++] = (struct iovec){ .iov_base = (void *)req->code, .iov_len = (size_t)req->code_len };
  if( req->syscall_keys_cnt > 0UL ) {
    iov[iov_cnt++] = (struct iovec){
      .iov_base = (void *)req->syscall_keys,
      .iov_len  = (size_t)(req->syscall_keys_cnt * sizeof(uint))
    };
  }
  if( req->func_pairs_cnt > 0UL ) {
    iov[iov_cnt++] = (struct iovec){
      .iov_base = (void *)req->func_keys_and_pcs,
      .iov_len  = (size_t)(req->func_pairs_cnt * 2UL * sizeof(uint))
    };
  }

  ulong total_bytes = 0UL;
  for( uint i = 0U; i < iov_cnt; i++ ) total_bytes += (ulong)iov[i].iov_len;

  struct msghdr msg;
  memset( &msg, 0, sizeof(msg) );
  msg.msg_iov    = iov;
  msg.msg_iovlen = iov_cnt;

  int flags = MSG_NOSIGNAL | (nonblock ? MSG_DONTWAIT : 0);
  ssize_t n;
  do {
    n = sendmsg( client->sock_fd, &msg, flags );
  } while( n < 0 && errno == EINTR );

  if( n < 0 ) return FD_VM_MEMFD_ERR_IO;
  ulong sent = (ulong)n;

  /* Finish any remaining iovec bytes if socket buffer split the write */
  if( sent < total_bytes ) {
    ulong off = 0UL;
    for( uint i = 0U; i < iov_cnt; i++ ) {
      ulong ilen = (ulong)iov[i].iov_len;
      if( sent >= off + ilen ) {
        off += ilen;
        continue;
      }
      ulong skip = (sent > off) ? (sent - off) : 0UL;
      if( write_all_fd( client->sock_fd, ((uchar const *)iov[i].iov_base) + skip, ilen - skip ) != 0 ) {
        return FD_VM_MEMFD_ERR_IO;
      }
      off += ilen;
    }
  }

  client->stats.requests_sent++;
  if( out_req_id ) *out_req_id = req_id;
  return FD_VM_MEMFD_SUCCESS;
}

static int
materialize_received_prog( fd_vm_memfd_client_t *          client,
                           fd_vm_memfd_wire_resp_t const * resp,
                           int                             mfd,
                           int *                           opt_dup_sealed_fd,
                           fd_vm_memfd_prog_t **           out_prog ) {
  if( opt_dup_sealed_fd ) *opt_dup_sealed_fd = -1;
  if( out_prog ) *out_prog = NULL;

  if( resp->magic != FD_VM_MEMFD_MAGIC ) {
    if( mfd >= 0 ) close( mfd );
    return FD_VM_MEMFD_ERR_IO;
  }

  if( resp->status != FD_VM_MEMFD_SUCCESS ) {
    if( mfd >= 0 ) close( mfd );
    if( resp->status == FD_VM_MEMFD_ERR_VERIFY ) client->stats.verifier_rejections++;
    else if( resp->status == FD_VM_MEMFD_ERR_SEAL ) client->stats.seal_failures++;
    return resp->status;
  }

  if( mfd < 0 ||
      resp->code_off != FD_VM_MEMFD_IMAGE_CODE_OFF ||
      resp->code_len == 0UL ||
      resp->image_sz != FD_VM_MEMFD_IMAGE_CODE_OFF + resp->code_len ) {
    if( mfd >= 0 ) close( mfd );
    client->stats.seal_failures++;
    return FD_VM_MEMFD_ERR_SEAL;
  }

  /* Defense-in-depth inside sandbox: verify all 4 kernel seals BEFORE mmap! */
  if( !fd_vm_memfd_verify_seals( mfd ) ) {
    close( mfd );
    client->stats.seal_failures++;
    return FD_VM_MEMFD_ERR_SEAL;
  }

  fd_vm_memfd_prog_t * slot = client->free_head;
  if( !slot ) {
    close( mfd );
    return FD_VM_MEMFD_ERR_FULL;
  }

  /* Map strictly PROT_READ | PROT_EXEC, MAP_SHARED:
     - ZERO writable transition inside the execution tile process,
     - ZERO mprotect(RW->RX) cross-core TLB shootdown IPIs! */
  ulong map_sz = 0UL;
  uchar * base = memfd_map_rx_la48( mfd, resp->image_sz, &map_sz );

  if( opt_dup_sealed_fd && base ) {
    /* Optional test hook: return raw sealed fd when dup is permitted (or transfer ownership). */
    int dfd = fcntl( mfd, F_DUPFD_CLOEXEC, 0 );
    if( dfd >= 0 ) {
      *opt_dup_sealed_fd = dfd;
      close( mfd );
    } else {
      *opt_dup_sealed_fd = mfd;
    }
  } else {
    close( mfd );
  }

  if( !base ) return FD_VM_MEMFD_ERR_MMAP;

  fd_vm_memfd_image_hdr_t const * ihdr = (fd_vm_memfd_image_hdr_t const *)base;
  if( ihdr->magic       != FD_VM_MEMFD_MAGIC ||
      ihdr->abi_version != FD_VM_MEMFD_ABI_VERSION ||
      ihdr->arch        != memfd_host_arch_id() ||
      ihdr->code_off    != FD_VM_MEMFD_IMAGE_CODE_OFF ||
      ihdr->code_len    != resp->code_len ) {
    munmap( base, (size_t)map_sz );
    client->stats.seal_failures++;
    return FD_VM_MEMFD_ERR_SEAL;
  }

  /* Verify SHA-256 over the immutable mapped RX bytes so a corrupted image is impossible */
  uchar mapped_sha[32];
  fd_sha256_hash( base + FD_VM_MEMFD_IMAGE_CODE_OFF, resp->code_len, mapped_sha );
  if( memcmp( mapped_sha, ihdr->code_sha256, 32UL ) != 0 ||
      memcmp( mapped_sha, resp->code_sha256, 32UL ) != 0 ) {
    munmap( base, (size_t)map_sz );
    client->stats.seal_failures++;
    return FD_VM_MEMFD_ERR_SEAL;
  }

  client->free_head = slot->free_next;
  memset( slot, 0, sizeof(*slot) );
  slot->in_use       = 1U;
  slot->preset       = ihdr->preset;
  slot->cache_hit    = resp->cache_hit;
  slot->sbpf_version = ihdr->sbpf_version;
  slot->map_base     = base;
  slot->map_sz       = map_sz;
  slot->code_len     = resp->code_len;
  memcpy( slot->code_sha256, mapped_sha, 32UL );

  void * fn_addr = base + FD_VM_MEMFD_IMAGE_CODE_OFF;
  memcpy( &slot->entry_fn, &fn_addr, sizeof(fn_addr) );

  client->stats.compiles_completed++;
  if( resp->cache_hit ) client->stats.cache_hits++;
  client->stats.active_mappings++;
  client->stats.mapped_rx_bytes += map_sz;

  *out_prog = slot;
  return FD_VM_MEMFD_SUCCESS;
}

int
fd_vm_memfd_client_compile( fd_vm_memfd_client_t *            client,
                            fd_vm_memfd_compile_req_t const * req,
                            fd_vm_memfd_prog_t **             out_prog,
                            int *                             opt_dup_sealed_fd ) {
  if( !out_prog ) return FD_VM_MEMFD_ERR_ARGS;
  *out_prog = NULL;
  if( opt_dup_sealed_fd ) *opt_dup_sealed_fd = -1;

  ulong req_id = 0UL;
  int rc = send_compile_request( client, req, /*nonblock=*/0, &req_id );
  if( rc != FD_VM_MEMFD_SUCCESS ) return rc;

  fd_vm_memfd_wire_resp_t resp;
  int mfd = -1;
  if( recv_resp_with_fd( client->sock_fd, /*nonblock=*/0, &resp, &mfd ) != 1 ) {
    return FD_VM_MEMFD_ERR_IO;
  }
  return materialize_received_prog( client, &resp, mfd, opt_dup_sealed_fd, out_prog );
}

int
fd_vm_memfd_client_submit_async( fd_vm_memfd_client_t *            client,
                                 fd_vm_memfd_compile_req_t const * req,
                                 ulong *                           out_req_id ) {
  return send_compile_request( client, req, /*nonblock=*/1, out_req_id );
}

int
fd_vm_memfd_client_poll_async( fd_vm_memfd_client_t * client,
                               ulong *                out_req_id,
                               fd_vm_memfd_prog_t **  out_prog ) {
  if( !client || !out_prog ) return FD_VM_MEMFD_ERR_ARGS;
  *out_prog = NULL;
  if( out_req_id ) *out_req_id = 0UL;

  fd_vm_memfd_wire_resp_t resp;
  int mfd = -1;
  int r = recv_resp_with_fd( client->sock_fd, /*nonblock=*/1, &resp, &mfd );
  if( r == 0 ) return 0;
  if( r < 0 )  return FD_VM_MEMFD_ERR_IO;

  if( out_req_id ) *out_req_id = resp.req_id;
  int mrc = materialize_received_prog( client, &resp, mfd, NULL, out_prog );
  return (mrc == FD_VM_MEMFD_SUCCESS) ? 1 : mrc;
}

ulong
fd_vm_memfd_prog_code_len( fd_vm_memfd_prog_t const * prog ) {
  return (prog && prog->in_use) ? prog->code_len : 0UL;
}

uint
fd_vm_memfd_prog_preset( fd_vm_memfd_prog_t const * prog ) {
  return (prog && prog->in_use) ? prog->preset : 0U;
}

int
fd_vm_memfd_prog_was_cache_hit( fd_vm_memfd_prog_t const * prog ) {
  return (prog && prog->in_use && prog->cache_hit) ? 1 : 0;
}

void const *
fd_vm_memfd_prog_rx_entry( fd_vm_memfd_prog_t const * prog ) {
  if( !prog || !prog->in_use || !prog->map_base ) return NULL;
  return prog->map_base + FD_VM_MEMFD_IMAGE_CODE_OFF;
}

void
fd_vm_memfd_prog_release( fd_vm_memfd_client_t * client,
                          fd_vm_memfd_prog_t *   prog ) {
  if( !client || !prog || !prog->in_use ) return;
  if( prog->map_base ) {
    munmap( prog->map_base, (size_t)prog->map_sz );
    if( client->stats.active_mappings > 0UL ) client->stats.active_mappings--;
    if( client->stats.mapped_rx_bytes >= prog->map_sz ) client->stats.mapped_rx_bytes -= prog->map_sz;
  }
  memset( prog, 0, sizeof(*prog) );
  prog->free_next   = client->free_head;
  client->free_head = prog;
}

void
fd_vm_memfd_client_get_stats( fd_vm_memfd_client_t const * client,
                              fd_vm_memfd_stats_t *        out_stats ) {
  if( !out_stats ) return;
  if( !client ) {
    memset( out_stats, 0, sizeof(*out_stats) );
    return;
  }
  *out_stats = client->stats;
}

/* ============================================================================
 * Direct Sandboxed Execution Bridge Against Firedancer `fd_vm_t`
 * ============================================================================ */

#define MEMFD_MAX_INPUT_REGIONS (256U)

typedef struct {
  memfd_native_ctx_t ctx;
  fd_vm_t *          vm;
  ulong              syscall_cu_spent;
  uint               cow_cnt;
  uint               region0_in_ext;
  uint               la48_ok;
  memfd_ext_region_t regions[ MEMFD_MAX_INPUT_REGIONS ];
} fd_vm_memfd_inv_t;

static inline memfd_ext_region_t
memfd_make_ext_region( fd_vm_t const *              v,
                       fd_vm_input_region_t const * r,
                       uint                         idx,
                       uint *                       inout_cow_cnt,
                       uint *                       inout_la48_ok ) {
  uint flags = r->is_writable ? MEMFD_TRJITT_EXT_WRITABLE : 0U;
  if( flags && r->address_space_reserved > (ulong)r->region_sz ) {
    flags |= MEMFD_TRJITT_EXT_GROWABLE;
  }
  if( flags && v->acc_region_metas && r->acc_region_meta_idx != ULONG_MAX ) {
    if( fd_vm_acc_store_traps( &v->acc_region_metas[ r->acc_region_meta_idx ] ) ) {
      flags = MEMFD_TRJITT_EXT_COW;
      (*inout_cow_cnt)++;
    }
  }
  if( !memfd_ptr_below_la48( (void const *)r->haddr, (ulong)r->region_sz ) ) {
    *inout_la48_ok = 0U;
  }
  return (memfd_ext_region_t){
    .vm_addr      = FD_VM_MEM_MAP_INPUT_REGION_START + r->vaddr_offset,
    .len          = (uint64_t)r->region_sz,
    .host_ptr     = (uint8_t *)r->haddr,
    .flags        = flags,
    .region_index = idx
  };
}

static void
memfd_refresh_regions( fd_vm_memfd_inv_t * inv ) {
  memfd_native_ctx_t * c = &inv->ctx;
  fd_vm_t const *      v = inv->vm;
  uint                 n = v->input_mem_regions_cnt;
  if( n > MEMFD_MAX_INPUT_REGIONS ) {
    inv->la48_ok = 0U;
    return;
  }
  inv->cow_cnt        = 0U;
  inv->region0_in_ext = 0U;

  if( n == 0U ) {
    c->input_ptr         = NULL;
    c->input_wptr        = NULL;
    c->input_len         = 0UL;
    c->input_wlen        = 0UL;
    c->ext_regions_ptr   = NULL;
    c->ext_regions_count = 0UL;
    return;
  }

  for( uint j = 0U; j < n; j++ ) {
    inv->regions[j] = memfd_make_ext_region( v, &v->input_mem_regions[j], j,
                                             &inv->cow_cnt, &inv->la48_ok );
  }

  memfd_ext_region_t const * r0 = &inv->regions[0];
  if( r0->vm_addr == FD_VM_MEM_MAP_INPUT_REGION_START &&
      !(r0->flags & (MEMFD_TRJITT_EXT_COW | MEMFD_TRJITT_EXT_GROWABLE)) ) {
    c->input_ptr         = r0->host_ptr;
    c->input_wptr        = r0->host_ptr;
    c->input_len         = r0->len;
    c->input_wlen        = (r0->flags & MEMFD_TRJITT_EXT_WRITABLE) ? r0->len : 0UL;
    c->ext_regions_ptr   = (n > 1U) ? (inv->regions + 1) : NULL;
    c->ext_regions_count = (uint64_t)(n - 1U);
  } else {
    c->input_ptr         = NULL;
    c->input_wptr        = NULL;
    c->input_len         = 0UL;
    c->input_wlen        = 0UL;
    c->ext_regions_ptr   = inv->regions;
    c->ext_regions_count = (uint64_t)n;
    inv->region0_in_ext  = 1U;
  }
}

static int64_t
memfd_syscall_trampoline( memfd_native_ctx_t * c ) {
  fd_vm_memfd_inv_t * inv = (fd_vm_memfd_inv_t *)c;
  fd_vm_t *           v   = inv->vm;

  if( FD_UNLIKELY( c->fault_kind == MEMFD_TRJITT_FAULT_STORE_AV ||
                   c->fault_kind == MEMFD_TRJITT_FAULT_LOAD_AV ) ) {
    v->cu = (ulong)c->cu;
    if( (c->fault_vaddr >> 32) != FD_VM_INPUT_REGION ||
        !fd_vm_find_input_mem_region( v, (ulong)(uint)c->fault_vaddr, (ulong)c->fault_len,
                                      (uchar)(c->fault_kind == MEMFD_TRJITT_FAULT_STORE_AV), 0UL ) ) {
      c->exit_code = MEMFD_TRJITT_EXIT_ACCESS_VIOL;
      return (int64_t)MEMFD_TRJITT_EXIT_ACCESS_VIOL;
    }
    /* Everything after this store is not seen here */
    fd_vm_input_region_t * r = &v->input_mem_regions[ v->input_cur_idx ];
    if( v->acc_region_metas && r->acc_region_meta_idx!=ULONG_MAX && r->is_writable && v->acc_region_metas[ r->acc_region_meta_idx ].acc ) {
      fd_vm_input_region_own( r, v->acc_region_metas[ r->acc_region_meta_idx ].acc );
    }
    memfd_refresh_regions( inv );
    c->fault_vaddr = 0UL;
    c->fault_len   = 0U;
    c->fault_kind  = 0U;
    c->exit_code   = 0U;
    return 0;
  }

  fd_vm_syscall_t const * s = fd_vm_syscall_query( c->syscall_id, v->syscall_set );
  if( FD_UNLIKELY( !s ) ) {
    c->exit_code = MEMFD_TRJITT_EXIT_INVALID_CALL;
    return (int64_t)MEMFD_TRJITT_EXIT_INVALID_CALL;
  }

  ulong const cu_before = (ulong)c->cu;
  v->cu = cu_before;
  if( v->dump_syscall_to_pb & FD_VM_SYSCALL_DUMP ) {
    memcpy( v->reg, c->regs, sizeof(c->regs) );
    fd_dump_vm_syscall_to_protobuf( v, s->name );
  } else {
    v->reg[0] = c->regs[0];
    if( c->syscall_id == MEMFD_SYSCALL_MULTI3 ) v->reg[2] = c->regs[2];
  }

  int err = s->func( v, c->regs[1], c->regs[2], c->regs[3], c->regs[4], c->regs[5] );
  ulong const cu_after = (err == FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED)
                           ? 0UL
                           : fd_ulong_min( v->cu, cu_before );
  inv->syscall_cu_spent += (cu_before - cu_after);
  c->cu = (int64_t)cu_after;

  if( err ) {
    memcpy( v->reg, c->regs, sizeof(c->regs) );
    c->exit_code = MEMFD_TRJITT_EXIT_SYSCALL_ABORT;
    return (int64_t)MEMFD_TRJITT_EXIT_SYSCALL_ABORT;
  }

  c->regs[0] = v->reg[0];
  if( c->syscall_id == MEMFD_SYSCALL_MULTI3 ) c->regs[2] = v->reg[2];
  memfd_refresh_regions( inv );
  return 0;
}

/* Restore all-zero invariant on 64B-aligned scratch buffer [0..len) by reading
   L1/L2 cache lines first and ONLY writing to lines that became non-zero
   (eliminates the 288 KiB per-call memset tax and MESI RFO DRAM writebacks). */
static inline void
memfd_clean_zero_aligned( uchar * restrict buf, ulong len ) {
  if( FD_UNLIKELY( !len ) ) return;
  ulong const n64  = (len + 63UL) & ~63UL;
  ulong const n256 = n64 & ~255UL;
  ulong off = 0UL;
#if defined(__x86_64__) && defined(__AVX2__)
  __m256i const z = _mm256_setzero_si256();
  for( ; off < n256; off += 256UL ) {
    __m256i const * p = (__m256i const *)(buf + off);
    __m256i v0 = _mm256_load_si256( p + 0 );
    __m256i v1 = _mm256_load_si256( p + 1 );
    __m256i v2 = _mm256_load_si256( p + 2 );
    __m256i v3 = _mm256_load_si256( p + 3 );
    __m256i v4 = _mm256_load_si256( p + 4 );
    __m256i v5 = _mm256_load_si256( p + 5 );
    __m256i v6 = _mm256_load_si256( p + 6 );
    __m256i v7 = _mm256_load_si256( p + 7 );
    __m256i a  = _mm256_or_si256( _mm256_or_si256( v0, v1 ), _mm256_or_si256( v2, v3 ) );
    __m256i b  = _mm256_or_si256( _mm256_or_si256( v4, v5 ), _mm256_or_si256( v6, v7 ) );
    __m256i ab = _mm256_or_si256( a, b );
    if( FD_UNLIKELY( !_mm256_testz_si256( ab, ab ) ) ) {
      __m256i * wp = (__m256i *)(buf + off);
      __m256i c0 = _mm256_or_si256( v0, v1 );
      __m256i c1 = _mm256_or_si256( v2, v3 );
      __m256i c2 = _mm256_or_si256( v4, v5 );
      __m256i c3 = _mm256_or_si256( v6, v7 );
      if( !_mm256_testz_si256( c0, c0 ) ) { _mm256_store_si256( wp + 0, z ); _mm256_store_si256( wp + 1, z ); }
      if( !_mm256_testz_si256( c1, c1 ) ) { _mm256_store_si256( wp + 2, z ); _mm256_store_si256( wp + 3, z ); }
      if( !_mm256_testz_si256( c2, c2 ) ) { _mm256_store_si256( wp + 4, z ); _mm256_store_si256( wp + 5, z ); }
      if( !_mm256_testz_si256( c3, c3 ) ) { _mm256_store_si256( wp + 6, z ); _mm256_store_si256( wp + 7, z ); }
    }
  }
  for( ; off < n64; off += 64UL ) {
    __m256i v0  = _mm256_load_si256( (__m256i const *)(buf + off) );
    __m256i v1  = _mm256_load_si256( (__m256i const *)(buf + off + 32UL) );
    __m256i vor = _mm256_or_si256( v0, v1 );
    if( FD_UNLIKELY( !_mm256_testz_si256( vor, vor ) ) ) {
      _mm256_store_si256( (__m256i *)(buf + off),        z );
      _mm256_store_si256( (__m256i *)(buf + off + 32UL), z );
    }
  }
#else
  for( ; off < n64; off += 64UL ) {
    ulong w0, w1, w2, w3, w4, w5, w6, w7;
    memcpy( &w0, buf + off +  0UL, 8UL );
    memcpy( &w1, buf + off +  8UL, 8UL );
    memcpy( &w2, buf + off + 16UL, 8UL );
    memcpy( &w3, buf + off + 24UL, 8UL );
    memcpy( &w4, buf + off + 32UL, 8UL );
    memcpy( &w5, buf + off + 40UL, 8UL );
    memcpy( &w6, buf + off + 48UL, 8UL );
    memcpy( &w7, buf + off + 56UL, 8UL );
    if( FD_UNLIKELY( (w0 | w1 | w2 | w3 | w4 | w5 | w6 | w7) != 0UL ) ) {
      memset( buf + off, 0, 64UL );
    }
  }
#endif
}

int
fd_vm_memfd_exec_vm( fd_vm_memfd_client_t *     client,
                     fd_vm_memfd_prog_t const * prog,
                     fd_vm_t *                  vm ) {
  if( !client || !prog || !prog->in_use || !prog->entry_fn || !vm ) {
    return FD_VM_ERR_INVAL;
  }
  if( client->exec_depth >= FD_VM_MEMFD_SCRATCH_DEPTH ) {
    return fd_vm_exec_notrace_interp( vm );
  }

  uint const depth = client->exec_depth++;
  uchar * stack_buf = client->stack_frames[depth];
  uchar * heap_buf  = client->heap_frames[depth];

  ulong const stack_sz = FD_VM_STACK_MAX;
  ulong const heap_sz  = fd_ulong_min( vm->heap_max, FD_VM_MEMFD_HEAP_CAP );

  ulong const entry_cu = vm->cu;
  ulong const saved_stack_haddr = vm->region_haddr[ FD_VM_STACK_REGION ];
  ulong const saved_heap_haddr  = vm->region_haddr[ FD_VM_HEAP_REGION  ];

  vm->region_haddr[ FD_VM_PROG_REGION  ] = (ulong)vm->rodata;
  vm->region_haddr[ FD_VM_STACK_REGION ] = (ulong)stack_buf;
  vm->region_haddr[ FD_VM_HEAP_REGION  ] = (ulong)heap_buf;
  vm->region_ld_sz[ FD_VM_PROG_REGION  ] = (uint)vm->rodata_sz;
  vm->region_st_sz[ FD_VM_PROG_REGION  ] = 0U;
  vm->region_ld_sz[ FD_VM_STACK_REGION   ] = (uint)stack_sz;
  vm->region_st_sz[ FD_VM_STACK_REGION   ] = (uint)stack_sz;
  vm->region_ld_sz[ FD_VM_HEAP_REGION    ] = (uint)heap_sz;
  vm->region_st_sz[ FD_VM_HEAP_REGION    ] = (uint)heap_sz;
  vm->stack_clean                          = stack_sz;
  vm->heap_clean                           = heap_sz;

  fd_vm_memfd_inv_t inv;
  memset( &inv, 0, offsetof(fd_vm_memfd_inv_t, regions) );
  inv.vm      = vm;
  inv.la48_ok = 1U;

  memfd_native_ctx_t * c = &inv.ctx;
  memcpy( c->regs, vm->reg, sizeof(c->regs) );
  c->regs[1]            = FD_VM_MEM_MAP_INPUT_REGION_START;
  c->regs[10]           = FD_VM_MEM_MAP_STACK_REGION_START +
                          (FD_VM_SBPF_MANUAL_STACK_FRAME_BUMP( vm->sbpf_version ) ? FD_VM_STACK_MAX : vm->stack_frame_sz);
  c->cu                 = (int64_t)vm->cu;
  c->rodata_ptr         = (uint8_t *)(uintptr_t)vm->rodata;
  c->rodata_len         = vm->rodata_sz;
  c->rodata_vaddr       = (vm->sbpf_version >= 3UL) ? 0UL : FD_VM_MEM_MAP_PROGRAM_REGION_START;
  c->stack_ptr          = stack_buf;
  c->stack_len          = stack_sz;
  c->stack_wptr         = stack_buf;
  c->stack_wlen         = stack_sz;
  c->heap_ptr           = heap_buf;
  c->heap_len           = heap_sz;
  c->heap_wptr          = heap_buf;
  c->heap_wlen          = heap_sz;
  c->syscall_trampoline = memfd_syscall_trampoline;

  memfd_refresh_regions( &inv );

  if( !inv.la48_ok ||
      !memfd_ptr_below_la48( c, sizeof(*c) ) ||
      !memfd_ptr_below_la48( c->rodata_ptr, c->rodata_len ) ) {
    vm->region_haddr[ FD_VM_STACK_REGION ] = saved_stack_haddr;
    vm->region_haddr[ FD_VM_HEAP_REGION  ] = saved_heap_haddr;
    vm->stack_clean = 0UL;
    vm->heap_clean  = 0UL;
    client->exec_depth--;
    return fd_vm_exec_notrace_interp( vm );
  }

  /* Execute immutable kernel-sealed RX machine code! */
  prog->entry_fn( c );
  client->stats.native_exec_calls++;

  /* Restore all-zero scratch invariant using AVX2 dirty-cacheline skip-zeroing */
  memfd_clean_zero_aligned( stack_buf, stack_sz );
  if( heap_sz > 0UL ) memfd_clean_zero_aligned( heap_buf, heap_sz );

  vm->region_haddr[ FD_VM_STACK_REGION ] = saved_stack_haddr;
  vm->region_haddr[ FD_VM_HEAP_REGION  ] = saved_heap_haddr;
  vm->stack_clean = 0UL;
  vm->heap_clean  = 0UL;

  memcpy( vm->reg, c->regs, sizeof(c->regs) );
  vm->cu = (c->cu > 0) ? (ulong)c->cu : 0UL;
  vm->pc = c->halt_pc;
  ulong const spent_non_sys = (entry_cu >= vm->cu + inv.syscall_cu_spent)
                                ? (entry_cu - vm->cu - inv.syscall_cu_spent)
                                : 0UL;
  vm->ic = spent_non_sys;
  client->exec_depth--;

  switch( c->exit_code ) {
    case MEMFD_TRJITT_EXIT_OK:            return FD_VM_SUCCESS;
    case MEMFD_TRJITT_EXIT_OOC:           vm->cu = 0UL; return FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS;
    case MEMFD_TRJITT_EXIT_DIV_ZERO:      return FD_VM_ERR_EBPF_DIVIDE_BY_ZERO;
    case MEMFD_TRJITT_EXIT_ACCESS_VIOL:   return FD_VM_ERR_EBPF_ACCESS_VIOLATION;
    case MEMFD_TRJITT_EXIT_CALL_DEPTH:    return FD_VM_ERR_EBPF_CALL_DEPTH_EXCEEDED;
    case MEMFD_TRJITT_EXIT_INVALID_CALL:  return FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION;
    case MEMFD_TRJITT_EXIT_OVERRUN:       return FD_VM_ERR_EBPF_EXECUTION_OVERRUN;
    case MEMFD_TRJITT_EXIT_SYSCALL_ABORT: return FD_VM_ERR_EBPF_SYSCALL_ERROR;
    default:                              return FD_VM_ERR_INVAL;
  }
}

#else /* Non-Linux stub so macOS / non-Linux builds compile cleanly */

struct fd_vm_memfd_client { int unused; };
struct fd_vm_memfd_prog   { int unused; };

int  fd_vm_memfd_server_spawn( fd_vm_memfd_cfg_t const * cfg, fd_vm_memfd_client_t ** out_client ) {
  (void)cfg; if( out_client ) *out_client = NULL; return FD_VM_MEMFD_ERR_UNSUPPORTED;
}
void fd_vm_memfd_client_destroy( fd_vm_memfd_client_t * client ) { (void)client; }
int  fd_vm_memfd_client_sock_fd( fd_vm_memfd_client_t const * client ) { (void)client; return -1; }
int  fd_vm_memfd_client_server_pid( fd_vm_memfd_client_t const * client ) { (void)client; return -1; }
int  fd_vm_memfd_client_compile( fd_vm_memfd_client_t * client, fd_vm_memfd_compile_req_t const * req,
                                 fd_vm_memfd_prog_t ** out_prog, int * opt_dup_sealed_fd ) {
  (void)client; (void)req; if( out_prog ) *out_prog = NULL; if( opt_dup_sealed_fd ) *opt_dup_sealed_fd = -1;
  return FD_VM_MEMFD_ERR_UNSUPPORTED;
}
int  fd_vm_memfd_client_submit_async( fd_vm_memfd_client_t * client, fd_vm_memfd_compile_req_t const * req,
                                      ulong * out_req_id ) {
  (void)client; (void)req; if( out_req_id ) *out_req_id = 0UL; return FD_VM_MEMFD_ERR_UNSUPPORTED;
}
int  fd_vm_memfd_client_poll_async( fd_vm_memfd_client_t * client, ulong * out_req_id,
                                    fd_vm_memfd_prog_t ** out_prog ) {
  (void)client; if( out_req_id ) *out_req_id = 0UL; if( out_prog ) *out_prog = NULL;
  return FD_VM_MEMFD_ERR_UNSUPPORTED;
}
ulong fd_vm_memfd_prog_code_len( fd_vm_memfd_prog_t const * prog ) { (void)prog; return 0UL; }
uint  fd_vm_memfd_prog_preset( fd_vm_memfd_prog_t const * prog ) { (void)prog; return 0U; }
int   fd_vm_memfd_prog_was_cache_hit( fd_vm_memfd_prog_t const * prog ) { (void)prog; return 0; }
void const * fd_vm_memfd_prog_rx_entry( fd_vm_memfd_prog_t const * prog ) { (void)prog; return NULL; }
void  fd_vm_memfd_prog_release( fd_vm_memfd_client_t * client, fd_vm_memfd_prog_t * prog ) { (void)client; (void)prog; }
int   fd_vm_memfd_exec_vm( fd_vm_memfd_client_t * client, fd_vm_memfd_prog_t const * prog, fd_vm_t * vm ) {
  (void)client; (void)prog; (void)vm; return FD_VM_ERR_INVAL;
}
void  fd_vm_memfd_client_get_stats( fd_vm_memfd_client_t const * client, fd_vm_memfd_stats_t * out_stats ) {
  (void)client; if( out_stats ) memset( out_stats, 0, sizeof(*out_stats) );
}
int   fd_vm_memfd_verify_seals( int mfd ) { (void)mfd; return 0; }

#endif /* __linux__ */
