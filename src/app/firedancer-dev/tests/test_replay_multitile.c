#define _GNU_SOURCE
#include "../main.h"
#undef CHECK /* also a macro of the runtime headers */

/* test_replay_multitile replays captured mainnet blocks through the
   validator's own replay pipeline:

     this process --- FEC sets ---> replay <--- tasks ---> N execrp
         ^                            |                      |
         +---- slot completed --------+        accdb   jit --+

   The topology is the one the backtest command builds from a TOML
   configuration, and replay, execrp, accdb and jit are the real tiles,
   each in a process of its own started by fd_topo_run_tile with its
   sandbox on.  So everything from parsing the block bytes to the bank
   hash is what a validator does: PoH and signature checks, the
   dispatcher, execution with the status cache, out-of-band LtHash,
   footer certificates and vote rewards.

   This process stands in for the tiles that a capture cannot feed.  It
   loads the accounts the blocks use into the accounts database, builds
   a snapshot manifest and boots replay with it the way snapin does, and
   then publishes the blocks' shreds as repair would.

   Every block has to complete.  Replay compares each bank hash with the
   one in the signed footer of the block and marks the block dead if
   they differ; the test looks the reported hash up in the block as
   well.

   With --dup the last block gets one more transaction, a copy of one
   that was already processed ("block": earlier in the same block,
   "slot": in the parent block).  PoH and signatures of the changed block
   are valid, so the status cache is what has to reject it.  The
   original block must still go through afterwards.

   With --chain SEED the blocks come as they do to a validator that
   follows a chain, see chain_run.

   The capture is not in the repository.  Without --pack DIR (written by
   contrib/emberdancer-bench/pack_capture.py) the test does nothing.
   Workspaces go below --shmem-path, which should be on a tmpfs, and
   other files below --work-dir.  Mount that tmpfs with huge=always to
   measure anything: a validator's workspaces are huge pages that are in
   memory from the start, and with 4 KiB pages allocated on first use the
   page faults alone cost several microseconds per transaction.  The
   test takes up to 12 GiB.  Needs root for the sandbox.  --threads runs
   the tiles as threads, without one.

   The test also builds in a tree of upstream Firedancer, where there is
   nothing to switch on.  contrib/emberdancer-bench/upstream_baseline.sh
   prepares one, to compare with. */

#include "../../firedancer/topology.h"
#include "../../firedancer/config.h"
#include "../../shared/commands/run/run.h"
#include "../../../ballet/bmtree/fd_bmtree.h"
#include "../../../ballet/pb/fd_pb_gen.h"
#include "../../../disco/metrics/fd_metrics.h"
#include "../../../disco/store/fd_store.h"
#include "../../../disco/topo/fd_topob.h"
#include "../../../disco/repair/fd_repair_tile.h"
#include "../../../discof/genesis/fd_genesi_tile.h"
#include "../../../discof/genesis/genesis_hash.h"
#include "../../../discof/replay/fd_replay_tile.h"
#include "../../../discof/restore/utils/fd_ssload.h"
#include "../../../discof/restore/utils/fd_ssmsg.h"
#include "../../../discof/votor/fd_votor_tile.h"
#include "../../../flamenco/accdb/fd_accdb.h"
#include "../../../flamenco/accdb/fd_accdb_private.h"
#include "../../../flamenco/alpenglow/fd_block_marker_serde.h"
#include "../../../flamenco/features/fd_features.h"
#include "../../../flamenco/genesis/fd_genesis_create.h"
#include "../../../flamenco/runtime/fd_bank.h"
#include "../../../flamenco/runtime/fd_runtime.h"
#include "../../../flamenco/runtime/fd_runtime_stack_tmpl.h"
#include "../../../flamenco/runtime/fd_system_ids.h"
#include "../../../flamenco/runtime/fd_txncache.h"
#include "../../../flamenco/runtime/sysvar/fd_sysvar_epoch_schedule.h"
#include "../../../flamenco/runtime/tests/generated/block.pb.h"
#include "../../../flamenco/stakes/fd_stake_types.h"
#include "../../../util/pod/fd_pod_format.h"

#if __has_include("../../../flamenco/vm/fd_vm_jitcode.h")
#define IS_UPSTREAM 0
#include "../../../flamenco/log_collector/fd_log_collector_base.h"
#include "../../../flamenco/runtime/fd_zk_execwit.h"
#include "../../../flamenco/accdb/fd_wavestate.h"
#include "../../../flamenco/runtime/fd_emberdancer_cfg.h"
#include "../../../flamenco/runtime/fd_exec_early.h"
#include "../../../flamenco/runtime/fd_exec_conveyor.h"
#include "../../../flamenco/runtime/fd_exec_fission.h"
#include "../../../flamenco/vm/fd_vm_jitcode.h"
#include "../../../flamenco/vm/fd_vm_trjitt.h"
#else
#define IS_UPSTREAM 1
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <zstd.h>

#define MAINNET_GENESIS_HASH "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"

#define SLOT_MAX  (20000UL)
#define RING_MAX  (512UL)  /* blocks in memory at one time */
#define FEC_MAX   (2048UL) /* per block */
#define CHILD_MAX (64UL)
#define BLS_REC_SZ (121UL) /* vote key at 0, compressed BLS key at 72 */

struct pack_row { /* index.bin */
  ulong     slot;
  ulong     accts_end;
  ulong     txn_cnt;
  fd_hash_t block_id;
  fd_hash_t parent_block_id;
  ulong     parent_slot;
};
typedef struct pack_row pack_row_t;
FD_STATIC_ASSERT( sizeof(pack_row_t)==96UL, pack_row );

struct fec {
  uchar const * data;
  uint          sz;
  int           data_complete;
  ushort        shred_sz[ FD_FEC_SHRED_CNT ];
};
typedef struct fec fec_t;

struct block {
  ulong   slot;
  ulong   parent_slot;
  uchar * mem;    /* payload of all FEC sets, in order */
  ulong   sz;
  ulong   fec_cnt;
  ushort  shred_version;
  fec_t   fec[ FEC_MAX ];
};
typedef struct block block_t;

struct child {
  pid_t        pid;
  char const * name;
  ulong        kind_id;
};

static config_t     config[ 1 ];
static pack_row_t * rows;
static ulong        last_slot; /* of the window */
static struct child childs[ CHILD_MAX ];
static ulong        child_cnt;

/* Heterogeneous-CCX & --judge-cpus topology plan */
#define TOPO_CPU_MAX  (256UL)
#define TOPO_SIB_MAX  (4UL)

typedef struct {
  int   key;
  int   threads[ TOPO_SIB_MAX ];
  ulong thread_cnt;
  ulong max_freq_khz;
  ulong l3_sz_kb;
  ulong l3_id;
} topo_core_t;

typedef struct {
  int   enabled;
  int   main_cpu;
  int   main_cpu_fallback;
  int   reader_cpu; /* where this process reads blocks and hands them over, always one of the pool */
  int   replay_cpu;
  int   accdb_cpu;
  int   execrp_cpu[ CHILD_MAX ];
  int   jit_cpu   [ CHILD_MAX ];
  ulong execrp_cnt;
  ulong jit_cnt;
  ulong core_cnt;
  ulong logical_cnt;
  int   judge_pinned;
} topo_plan_t;

static topo_plan_t topo_plan;
static cpu_set_t exec_pool;

/* Capture files ******************************************************/

static void *
map_file( char const * dir,
          char const * name,
          ulong *      out_sz ) {
  char path[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "%s/%s", dir, name ) );
  int fd = open( path, O_RDONLY );
  if( FD_UNLIKELY( fd<0 ) ) FD_LOG_ERR(( "open(%s) failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
  struct stat st;
  FD_TEST( !fstat( fd, &st ) );
  void * mem = mmap( NULL, (ulong)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0 );
  FD_TEST( mem!=MAP_FAILED );
  FD_TEST( !close( fd ) );
  *out_sz = (ulong)st.st_size;
  return mem;
}

/* Reads the data shreds of a block and splits them into FEC sets. */
static void
block_load( block_t *    b,
            char const * dir,
            ulong        slot ) {
  char name[ 64 ];
  FD_TEST( fd_cstr_printf_check( name, sizeof(name), NULL, "shreds-%lu.bin", slot ) );
  ulong         sz;
  uchar const * raw = map_file( dir, name, &sz );
  memset( b, 0, sizeof(*b) );
  b->slot = slot;
  b->mem  = malloc( sz );
  FD_TEST( b->mem );
  ulong idx = 0UL;
  for( ulong off=0UL; off<sz; ) {
    ulong shred_sz = FD_LOAD( ushort, raw+off );
    fd_shred_t const * shred = fd_shred_parse( raw+off+2UL, shred_sz, FD_SHRED_BLK_MAX );
    FD_TEST( shred && shred->slot==slot && shred->idx==idx );
    FD_TEST( shred->fec_set_idx==idx/FD_FEC_SHRED_CNT*FD_FEC_SHRED_CNT );
    ulong f = idx/FD_FEC_SHRED_CNT;
    FD_TEST( f<FEC_MAX );
    if( idx%FD_FEC_SHRED_CNT==0UL ) b->fec[ f ].data = b->mem+b->sz;
    ulong payload_sz = fd_shred_payload_sz( shred );
    fd_memcpy( b->mem+b->sz, fd_shred_data_payload( shred ), payload_sz );
    b->sz          += payload_sz;
    b->fec[ f ].sz += (uint)payload_sz;
    b->fec[ f ].shred_sz[ idx%FD_FEC_SHRED_CNT ] = (ushort)payload_sz;
    b->fec[ f ].data_complete = !!( shred->data.flags & FD_SHRED_DATA_FLAG_DATA_COMPLETE );
    b->fec_cnt       = f+1UL;
    b->parent_slot   = slot-shred->data.parent_off;
    b->shred_version = shred->version;
    idx++;
    off += 2UL+shred_sz;
  }
  FD_TEST( idx%FD_FEC_SHRED_CNT==0UL );
  munmap( (void *)raw, sz );
}

/* Blocks from an archive, read while the clock runs *******************/

/* An archive has an index with a row of 384 bytes per slot (the first
   one is the parent of the window) and a file of zstd frames, one per
   block: a count of components, their lengths, and from the next
   multiple of 8 on their bytes.  The bytes of a component are cut into
   sets of 32 shreds as a leader does it. */

#define ROW_SZ         (384UL)
#define RAW_MAX        (32UL<<20)
#define SHRED_MAX      (963UL) /* payload of a data shred, and in the last set of a block: */
#define SHRED_LAST_MAX (899UL)

struct archive {
  uchar const * row;
  ulong         row_cnt;
  ulong         next;
  int           fd;
  uchar *       packed;
  ZSTD_DCtx *   dctx;
  ushort        shred_version;
};
typedef struct archive archive_t;

static long
raw_ns( void ) {
  struct timespec ts[ 1 ];
  clock_gettime( CLOCK_MONOTONIC_RAW, ts );
  return ts->tv_sec*(long)1e9+ts->tv_nsec;
}

static void
archive_open( archive_t *  a,
              char const * dir,
              ushort       shred_version ) {
  ulong sz;
  a->row     = map_file( dir, "slots.idx", &sz );
  a->row_cnt = sz/ROW_SZ;
  a->next    = 1UL;
  char path[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "%s/blocks.bin", dir ) );
  FD_TEST( (a->fd=open( path, O_RDONLY ))>=0 );
  posix_fadvise( a->fd, 0L, 0L, POSIX_FADV_DONTNEED ); /* the blocks come from the disk, not from memory */
  FD_TEST( (a->packed=malloc( RAW_MAX )) );
  FD_TEST( (a->dctx=ZSTD_createDCtx()) );
  a->shred_version = shred_version;
}

/* The next block that was not skipped.  b keeps its buffer. */
static void
archive_next( archive_t * a,
              block_t *   b ) {
  uchar const * r;
  do { FD_TEST( a->next<a->row_cnt ); r = a->row+ROW_SZ*a->next++; } while( FD_LOAD( uint, r+16UL ) & 1U );
  ulong at        = FD_LOAD( ulong, r+24UL );
  ulong packed_sz = FD_LOAD( ulong, r+32UL );
  ulong raw_sz    = FD_LOAD( ulong, r+296UL );
  int   packed    = !!( FD_LOAD( uint, r+16UL ) & 2U );
  if( !packed ) raw_sz = packed_sz; /* only a packed block has two lengths */
  FD_TEST( packed_sz<=RAW_MAX && raw_sz<=RAW_MAX );
  uchar * mem = b->mem;
  if( !mem ) FD_TEST( (mem=malloc( RAW_MAX )) );
  uchar * to = packed ? a->packed : mem;
  for( ulong done=0UL; done<packed_sz; ) {
    long n = pread( a->fd, to+done, packed_sz-done, (long)( at+done ) );
    FD_TEST( n>0L );
    done += (ulong)n;
  }
  FD_TEST( ( packed ? ZSTD_decompressDCtx( a->dctx, mem, RAW_MAX, a->packed, packed_sz ) : packed_sz )==raw_sz );
  memset( b, 0, offsetof( block_t, fec ) );
  b->slot          = FD_LOAD( ulong, r );
  b->parent_slot   = FD_LOAD( ulong, r+8UL );
  b->mem           = mem;
  b->sz            = raw_sz;
  b->shred_version = a->shred_version;
  ulong part_cnt = FD_LOAD( uint, mem );
  ulong off      = fd_ulong_align_up( 4UL+4UL*part_cnt, 8UL );
  for( ulong i=0UL; i<part_cnt; i++ ) {
    ulong left = FD_LOAD( uint, mem+4UL+4UL*i );
    do {
      ulong max = i+1UL==part_cnt && left<=FD_FEC_SHRED_CNT*SHRED_LAST_MAX ? SHRED_LAST_MAX : SHRED_MAX;
      ulong sz  = fd_ulong_min( left, FD_FEC_SHRED_CNT*max );
      FD_TEST( b->fec_cnt<FEC_MAX );
      fec_t * f = &b->fec[ b->fec_cnt++ ];
      f->data = mem+off;
      f->sz   = (uint)sz;
      for( ulong j=0UL, rest=sz; j<FD_FEC_SHRED_CNT; j++ ) { ulong n = fd_ulong_min( rest, max ); f->shred_sz[ j ] = (ushort)n; rest -= n; }
      off  += sz;
      left -= sz;
      f->data_complete = !left;
    } while( left );
  }
  FD_TEST( off==raw_sz );
}

/* Receipts ***********************************************************/

/* One record of 72 bytes per transaction, in the order of the ledger:
   length of the error and the error as it is on the wire, u64 fee at 16,
   u32 units at 32, u32 flags at 36. */

struct judge {
  uchar const * rec;     /* NULL: no comparison */
  ulong *       first;   /* of each block */
  uchar *       seen;
  ulong         cnt;
  ulong         bad;
  ulong         plant;   /* one record that is made wrong on purpose */
  ulong         block;   /* where the last transaction was */
};
typedef struct judge judge_t;

static judge_t judge[ 1 ];

static void
judge_txn( fd_replay_txn_executed_t const * t,
           ulong                            row_cnt ) {
  ulong i = judge->block;
  while( i>0UL     && rows[ i ].slot>t->slot ) i--;
  while( i<row_cnt && rows[ i ].slot<t->slot ) i++;
  FD_TEST( i<row_cnt && rows[ i ].slot==t->slot && t->index_in_slot<rows[ i ].txn_cnt );
  judge->block = i;
  ulong         n = judge->first[ i ]+t->index_in_slot;
  uchar const * r = judge->rec+72UL*n;
  int   txn_err = 0, exec_err = 0;
  uint  custom  = 0U;
  ulong idx     = 0UL;
  if( r[ 0 ] ) {
    int kind = FD_LOAD( int, r+1UL );
    txn_err = -1-kind;
    if( kind==8 ) {
      txn_err  = FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR;
      idx      = r[ 5 ];
      exec_err = -1-FD_LOAD( int, r+6UL );
      if( exec_err==-26 ) custom = FD_LOAD( uint, r+10UL );
    }
  }
  ulong fee   = FD_LOAD( ulong, r+16UL );
  uint  units = FD_LOAD( uint, r+32UL )+( n==judge->plant );
  int same = t->is_committable && t->txn_err==txn_err && t->receipt_units==units && t->transaction_fee+t->priority_fee==fee;
  if( txn_err==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR ) same &= t->exec_err==exec_err && t->exec_err_idx==idx && ( exec_err!=-26 || t->custom_err==custom );
  if( FD_UNLIKELY( judge->seen[ n ] ) ) same = 0;
  judge->seen[ n ] = 1;
  judge->cnt++;
  if( FD_LIKELY( same ) ) return;
  if( judge->bad++<20UL ) FD_LOG_WARNING(( "receipt differs: slot %lu transaction %lu: error %d instruction %u error %d code %u units %u fee %lu, receipt %d %lu %d %u %u %lu",
                                           t->slot, t->index_in_slot, t->txn_err, (uint)t->exec_err_idx, (int)t->exec_err, t->custom_err, t->receipt_units, t->transaction_fee+t->priority_fee,
                                           txn_err, idx, exec_err, custom, units, fee ));
}

#if !IS_UPSTREAM
/* What clients see ***************************************************/

/* Receipts have no logs, return data or called instructions, and nor do
   bank hashes.  So --digest writes a hash of these and of result and
   units for each transaction, in the order of the ledger, to compare two
   builds with cmp.  --digest-show SLOT:INDEX logs what one of them left. */

static struct {
  ulong * hash;  /* shared with the tiles.  0: not committed */
  ulong * first; /* of each block */
  ulong   row_cnt;
  ulong   cnt;
  ulong   show_slot;
  ulong   show_idx;
} digest[ 1 ];

static void
digest_txn( fd_runtime_t const * runtime,
            fd_bank_t const *    bank,
            fd_txn_in_t const *  txn_in,
            fd_txn_out_t const * txn_out ) {
  static ulong at; /* a tile's last block */
  while( at>0UL             && rows[ at ].slot>bank->f.slot ) at--;
  while( at<digest->row_cnt && rows[ at ].slot<bank->f.slot ) at++;
  FD_TEST( at<digest->row_cnt && rows[ at ].slot==bank->f.slot && txn_in->index_in_slot<rows[ at ].txn_cnt );

  int   err = txn_out->err.txn_err;
  ulong h   = fd_ulong_hash( (ulong)(uint)err | (ulong)txn_out->details.compute_budget.compute_meter<<32 );
  int   ran = !err || err==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR; /* else log and trace are those of another one */
  fd_log_collector_t const * log   = runtime->log.log_collector;
  fd_txn_return_data_t const * ret = &txn_out->details.return_data;
  if( FD_LIKELY( ran ) ) {
    if( err ) h = fd_ulong_hash( h ^ ( (ulong)(uint)txn_out->err.exec_err | (ulong)txn_out->err.exec_err_idx<<32 ) ^ fd_ulong_hash( txn_out->err.custom_err ) );
    h = fd_hash( h, log->buf, log->buf_sz );
    h = fd_ulong_hash( h ^ ( (ulong)log->buf_sz | ret->len<<32 ) );
    if( ret->len ) { h = fd_hash( h, ret->program_id.uc, 32UL ); h = fd_hash( h, ret->data, ret->len ); }
    for( ulong i=0UL; i<fd_ulong_min( runtime->instr.trace_length, FD_MAX_INSTRUCTION_TRACE_LENGTH ); i++ ) {
      fd_instr_info_t const * c = &runtime->instr.trace[ i ];
      h = fd_hash( h, c->data, c->data_sz );
      h = fd_ulong_hash( h ^ ( (ulong)c->program_id | (ulong)c->stack_height<<8 | (ulong)c->acct_cnt<<16 | (ulong)c->data_sz<<32 ) );
      for( ulong a=0UL; a<c->acct_cnt; a++ ) h = fd_ulong_hash( h ^ ( (ulong)c->accounts[ a ].index_in_transaction | (ulong)!!c->accounts[ a ].is_writable<<16 | (ulong)!!c->accounts[ a ].is_signer<<17 ) );
    }
  }
  FD_VOLATILE( digest->hash[ digest->first[ at ]+txn_in->index_in_slot ] ) = h | 1UL;

  if( FD_UNLIKELY( bank->f.slot==digest->show_slot && txn_in->index_in_slot==digest->show_idx ) ) {
    FD_LOG_NOTICE(( "digest: slot %lu transaction %lu: %016lx, error %d %d at %u, custom %u, %lu units left, %lu bytes returned, %lu instructions", bank->f.slot, txn_in->index_in_slot, h|1UL,
                    err, txn_out->err.exec_err, (uint)txn_out->err.exec_err_idx, txn_out->err.custom_err, (ulong)txn_out->details.compute_budget.compute_meter, ret->len, runtime->instr.trace_length ));
    char  line[ 512 ];
    ulong n = 0UL;
    for( ulong i=0UL; ran && i<=log->buf_sz; i++ ) {
      int c = i<log->buf_sz ? log->buf[ i ] : 0;
      if( c>=0x20 && c<0x7f && n<sizeof(line)-1UL ) { line[ n++ ] = (char)c; continue; }
      line[ n ] = 0;
      if( n>3UL ) FD_LOG_NOTICE(( "digest: %s", line ));
      n = 0UL;
    }
  }
}

static void
digest_init( ulong        row_cnt,
             char const * show ) {
  digest->row_cnt   = row_cnt;
  digest->show_slot = ULONG_MAX;
  if( show ) FD_TEST( 2==sscanf( show, "%lu:%lu", &digest->show_slot, &digest->show_idx ) );
  FD_TEST( (digest->first=calloc( row_cnt, sizeof(ulong) )) );
  for( ulong i=0UL; i<row_cnt; i++ ) { digest->first[ i ] = digest->cnt; digest->cnt += rows[ i ].txn_cnt; }
  digest->hash = mmap( NULL, digest->cnt*sizeof(ulong), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( digest->hash!=MAP_FAILED );
  fd_runtime_txn_observer = digest_txn;
}

static void
digest_write( char const * path ) {
  ulong sum = 0UL, missing = 0UL;
  for( ulong i=0UL; i<digest->cnt; i++ ) { sum = fd_ulong_hash( sum^digest->hash[ i ] ); missing += !digest->hash[ i ]; }
  FILE * f = fopen( path, "wb" );
  FD_TEST( f && digest->cnt==fwrite( digest->hash, sizeof(ulong), digest->cnt, f ) && !fclose( f ) );
  FD_LOG_NOTICE(( "digest: %lu transactions, all together %016lx, %lu missing", digest->cnt, sum, missing ));
  FD_TEST( !missing );
}
#endif

/* A block with one more transaction **********************************/

/* A block is a sequence of entry batches, each of which starts and ends
   on a FEC set boundary.  A batch is an entry count and that many
   entries, or if the count is zero a block marker.  An entry is a hash
   count (1), a hash and a list of transactions.  Its hash extends the
   previous entry's: sha256( previous ) without transactions, otherwise
   sha256( previous || root of the signature tree ). */

struct entry_ref {
  ulong hash_off;
  ulong txn_cnt;
  ulong txn0_off; /* first transaction */
  ulong txn0_sz;
};
typedef struct entry_ref entry_ref_t;

static ulong
block_entries( block_t const * b,
               entry_ref_t *   out,
               ulong           max,
               ulong *         out_footer_fec,
               uchar const **  wire,
               uchar const *   wire_end ) {
  ulong cnt   = 0UL;
  ulong off   = 0UL;
  *out_footer_fec = ULONG_MAX;
  for( ulong f=0UL; f<b->fec_cnt; ) {
    ulong end = off;
    ulong f1  = f;
    do end += b->fec[ f1 ].sz; while( !b->fec[ f1++ ].data_complete );
    ulong n = FD_LOAD( ulong, b->mem+off );
    ulong p = off+8UL;
    if( !n ) {
      fd_block_marker_t marker[ 1 ];
      if( !fd_block_marker_de( marker, b->mem+off, end-off ) && marker->kind==FD_BLOCK_MARKER_KIND_FOOTER ) *out_footer_fec = f;
    }
    for( ulong i=0UL; i<n; i++ ) {
      FD_TEST( (wire || cnt<max) && p+48UL<=end );
      if( !wire ) FD_TEST( FD_LOAD( ulong, b->mem+p )==1UL );
      entry_ref_t tmp;
      entry_ref_t * e = wire ? &tmp : &out[ cnt++ ];
      e->hash_off = p+8UL;
      e->txn_cnt  = FD_LOAD( ulong, b->mem+p+40UL );
      p += 48UL;
      for( ulong t=0UL; t<e->txn_cnt; t++ ) {
        uchar txn_mem[ FD_TXN_MAX_SZ ] __attribute__((aligned(alignof(fd_txn_t))));
        ulong txn_sz = 0UL;
        FD_TEST( fd_txn_parse_core( b->mem+p, fd_ulong_min( wire ? FD_TPU_MTU : FD_TXN_MTU, end-p ), txn_mem, NULL, &txn_sz ) );
        if( !t ) { e->txn0_off = p; e->txn0_sz = txn_sz; }
        if( wire ) {
          FD_TEST( (ulong)(wire_end-*wire)>=2UL+txn_sz && FD_LOAD( ushort, *wire )==txn_sz );
          FD_TEST( !memcmp( (*wire)+2, b->mem+p, txn_sz ) );
          *wire += 2UL+txn_sz;
        }
        p += txn_sz;
      }
    }
    FD_TEST( p<=end );
    off = end;
    f   = f1;
  }
  if( !wire ) FD_TEST( *out_footer_fec!=ULONG_MAX );
  return cnt;
}

static void
entry_hash( uchar         out[ 32 ],
            uchar const * prev,
            uchar const * txn,
            ulong         txn_sz ) {
  uchar buf[ 64 ];
  memcpy( buf, prev, 32UL );
  if( !txn ) { fd_sha256_hash( buf, 32UL, out ); return; }
  uchar txn_mem[ FD_TXN_MAX_SZ ] __attribute__((aligned(alignof(fd_txn_t))));
  FD_TEST( fd_txn_parse( txn, txn_sz, txn_mem, NULL ) );
  fd_txn_t const * t = (fd_txn_t const *)txn_mem;
  static uchar tree_mem[ FD_BMTREE_COMMIT_FOOTPRINT( 0 ) ] __attribute__((aligned(FD_BMTREE_COMMIT_ALIGN)));
  fd_bmtree_commit_t * tree = fd_bmtree_commit_init( tree_mem, 32UL, 1UL, 0UL );
  for( ulong i=0UL; i<t->signature_cnt; i++ ) {
    fd_bmtree_node_t leaf[ 1 ];
    fd_bmtree_hash_leaf( leaf, txn+t->signature_off+64UL*i, 64UL, 1UL );
    fd_bmtree_commit_append( tree, leaf, 1UL );
  }
  memcpy( buf+32, fd_bmtree_commit_fini( tree ), 32UL );
  fd_sha256_hash( buf, 64UL, out );
}

/* Copies src to dst with an entry batch in front of the footer that
   holds one transaction, the first one of block from. */
static void
block_add_copy( block_t *       dst,
                block_t const * src,
                block_t const * from ) {
  static entry_ref_t e[ FD_MAX_TXN_PER_SLOT+64UL ];
  ulong const e_max = sizeof(e)/sizeof(e[ 0 ]);

  ulong footer_fec;
  ulong e_cnt = block_entries( from, e, e_max, &footer_fec, NULL, NULL );
  ulong pick  = 0UL;
  while( pick<e_cnt && !e[ pick ].txn_cnt ) pick++;
  FD_TEST( pick<e_cnt );
  uchar txn[ FD_TXN_MTU ];
  ulong txn_sz = e[ pick ].txn0_sz;
  memcpy( txn, from->mem+e[ pick ].txn0_off, txn_sz );

  e_cnt = block_entries( src, e, e_max, &footer_fec, NULL, NULL );
  FD_TEST( e_cnt>=2UL && !e[ e_cnt-1UL ].txn_cnt );
  uchar const * last = src->mem+e[ e_cnt-2UL ].hash_off;
  uchar         tick[ 32 ];
  entry_hash( tick, last, NULL, 0UL );
  FD_TEST( !memcmp( tick, src->mem+e[ e_cnt-1UL ].hash_off, 32UL ) ); /* entry_hash is right about the original block */

  ulong batch_sz = 8UL+48UL+txn_sz;
  *dst     = *src;
  dst->mem = malloc( src->sz+batch_sz );
  FD_TEST( dst->mem );
  FD_TEST( src->fec_cnt<FEC_MAX );
  ulong at = (ulong)( src->fec[ footer_fec ].data-src->mem );
  FD_TEST( e[ e_cnt-2UL ].hash_off<at && at<e[ e_cnt-1UL ].hash_off );

  memcpy( dst->mem, src->mem, at );
  uchar * p   = dst->mem+at;
  ulong   one = 1UL;
  memcpy( p,      &one, 8UL );
  memcpy( p+ 8UL, &one, 8UL );
  entry_hash( p+16UL, last, txn, txn_sz );
  memcpy( p+48UL, &one, 8UL );
  memcpy( p+56UL, txn, txn_sz );
  memcpy( p+batch_sz, src->mem+at, src->sz-at );
  entry_hash( dst->mem+batch_sz+e[ e_cnt-1UL ].hash_off, p+16UL, NULL, 0UL );
  dst->sz      = src->sz+batch_sz;
  dst->fec_cnt = src->fec_cnt+1UL;

  memmove( &dst->fec[ footer_fec+1UL ], &src->fec[ footer_fec ], ( src->fec_cnt-footer_fec )*sizeof(fec_t) );
  memset( &dst->fec[ footer_fec ], 0, sizeof(fec_t) );
  dst->fec[ footer_fec ].sz            = (uint)batch_sz;
  dst->fec[ footer_fec ].data_complete = 1;
  for( ulong left=batch_sz, i=0UL; left; i++ ) {
    ulong n = fd_ulong_min( left, 900UL );
    dst->fec[ footer_fec ].shred_sz[ i ] = (ushort)n;
    left -= n;
  }
  ulong off = 0UL;
  for( ulong f=0UL; f<dst->fec_cnt; f++ ) { dst->fec[ f ].data = dst->mem+off; off += dst->fec[ f ].sz; }
  FD_TEST( off==dst->sz );
}

/* Snapshot loader ****************************************************/

/* Writes a batch of records to the database file and enters them into
   the index. */
static void
accts_flush( fd_accdb_t *  accdb,
             uchar const * buf,
             ulong         buf_sz,
             uchar const * pubkeys    [ static FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ],
             ulong const   lamports   [ static FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ],
             ulong const   data_lens  [ static FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ],
             int const     executables[ static FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ],
             ulong         cnt,
             ulong         slot ) {
  if( !cnt ) return;
  ulong base = fd_accdb_snapshot_reserve_write( accdb, buf_sz, 0UL );
  for( ulong done=0UL; done<buf_sz; ) {
    long n = pwrite( FD_ACCDB_FD_RW, buf+done, buf_sz-done, (long)( base+done ) );
    if( FD_UNLIKELY( n<=0L ) ) FD_LOG_ERR(( "pwrite(accounts) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    done += (ulong)n;
  }
  ulong slots  [ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  ulong offs   [ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  uchar results[ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  for( ulong i=0UL; i<cnt; i++ ) { slots[ i ] = slot; offs[ i ] = base+(ulong)( pubkeys[ i ]-buf ); }
  ulong ignored, replaced, loaded, replaced_lamports, ignored_lamports;
  FD_TEST( !fd_accdb_snapshot_write_batch( accdb, (fd_accdb_fork_id_t){ .val = USHORT_MAX }, cnt, pubkeys, slots, lamports, data_lens, executables, offs,
                                           &ignored, &replaced, &loaded, &replaced_lamports, &ignored_lamports, results ) );
  FD_TEST( loaded==cnt );
}

/* The accounts go straight to the database file, as snapin puts them
   there, and the cache starts empty. */
static void
accts_load( fd_accdb_t *             accdb,
            fd_stake_delegations_t * delegations,
            char const *             dir,
            ulong                    end,
            ulong                    slot ) {
  ulong         sz;
  uchar const * p0 = map_file( dir, "accts.bin", &sz );
  FD_TEST( end<=sz );
  ulong const   rec_max = sizeof(fd_accdb_disk_meta_t)+(10UL<<20);
  ulong const   buf_max = 2UL*rec_max;
  uchar *       buf     = malloc( buf_max );
  FD_TEST( buf );
  ulong         buf_sz  = 0UL;
  uchar const * pubkeys    [ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  ulong         lamports   [ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  ulong         data_lens  [ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  int           executables[ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  ulong         n   = 0UL;
  ulong         cnt = 0UL;
  fd_accdb_snapshot_load_begin( accdb );
  for( uchar const * p=p0; p<p0+end; cnt++ ) {
    ulong         lamps    = FD_LOAD( ulong, p+64UL );
    ulong         data_len = FD_LOAD( ulong, p+80UL );
    uchar const * data     = p+88UL;
    if( FD_LIKELY( lamps ) ) {
      ulong rec_sz = sizeof(fd_accdb_disk_meta_t)+data_len;
      FD_TEST( rec_sz<=rec_max );
      if( FD_UNLIKELY( n==FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX || buf_sz+rec_sz>buf_max ) ) {
        accts_flush( accdb, buf, buf_sz, pubkeys, lamports, data_lens, executables, n, slot );
        n = 0UL; buf_sz = 0UL;
      }
      fd_accdb_disk_meta_t meta = { .size = (uint)data_len };
      memcpy( meta.pubkey, p,      32UL );
      memcpy( meta.owner,  p+32UL, 32UL );
      memcpy( buf+buf_sz, &meta, sizeof(meta) );
      fd_memcpy( buf+buf_sz+sizeof(meta), data, data_len );
      pubkeys    [ n ] = buf+buf_sz;
      lamports   [ n ] = lamps;
      data_lens  [ n ] = data_len;
      executables[ n ] = !!FD_LOAD( ulong, p+72UL );
      n++;
      buf_sz += rec_sz;

      if( FD_UNLIKELY( !memcmp( p+32UL, fd_solana_stake_program_id.uc, 32UL ) ) ) {
        fd_stake_state_t const * s = fd_stake_state_view( data, data_len );
        if( s && s->stake_type==FD_STAKE_STATE_STAKE ) {
          fd_delegation_t const * d = &s->stake.stake.delegation;
          fd_stake_delegations_root_update( delegations, fd_type_pun_const( p ), &d->voter_pubkey, d->stake, d->activation_epoch,
                                            d->deactivation_epoch, s->stake.stake.credits_observed, lamps, (uint)data_len );
        }
      }
    }
    p = data+data_len;
  }
  accts_flush( accdb, buf, buf_sz, pubkeys, lamports, data_lens, executables, n, slot );
  fd_accdb_snapshot_load_end( accdb );
  if( FD_UNLIKELY( fdatasync( FD_ACCDB_FD_RW ) ) ) FD_LOG_ERR(( "fdatasync(accounts) failed (%i-%s)", errno, fd_io_strerror( errno ) )); /* not while blocks replay */
  free( buf );
  munmap( (void *)p0, sz );
  FD_LOG_NOTICE(( "loaded %lu accounts, %lu MiB", cnt, end>>20 ));
}

static void
epoch_schedule_read( fd_accdb_t *          accdb,
                     fd_accdb_fork_id_t    root,
                     fd_epoch_schedule_t * out ) {
  fd_acc_t acc = fd_accdb_read_one( accdb, root, fd_sysvar_epoch_schedule_id.uc );
  FD_TEST( acc.lamports && acc.data_len>=sizeof(fd_epoch_schedule_t) );
  memcpy( out, acc.data, sizeof(fd_epoch_schedule_t) );
  fd_accdb_unread_one( accdb, &acc );
}

/* Reads every account once, so that execution finds them in the cache as
   in a validator that has been running for a while. */
static void
accts_cache( fd_accdb_t *       accdb,
             fd_accdb_fork_id_t root,
             char const *       dir,
             ulong              end ) {
  ulong         sz;
  uchar const * p0 = map_file( dir, "accts.bin", &sz );
  for( uchar const * p=p0; p<p0+end; p+=88UL+FD_LOAD( ulong, p+80UL ) ) {
    fd_acc_t acc = fd_accdb_read_one( accdb, root, p );
    fd_accdb_unread_one( accdb, &acc );
  }
  munmap( (void *)p0, sz );
}

/* The capture lists active features without their activation slots. */
static void
features_load( fd_accdb_t *                       accdb,
               fd_accdb_fork_id_t                 root,
               fd_exec_test_feature_set_t const * set ) {
  for( ulong i=0UL; i<set->features_count; i++ ) {
    fd_feature_id_t const * id = fd_feature_id_query( set->features[ i ] );
    if( !id || fd_accdb_exists( accdb, root, id->id.uc ) ) continue;
    fd_feature_t feature = { .is_active = 1, .activation_slot = 0UL };
    fd_acc_t     acc     = fd_accdb_write_one( accdb, root, id->id.uc );
    memcpy( acc.data, &feature, sizeof(feature) );
    memcpy( acc.owner, fd_solana_feature_program_id.uc, 32UL );
    acc.data_len   = sizeof(feature);
    acc.lamports   = 100000000UL;
    acc.executable = 0;
    acc.commit     = 1;
    fd_accdb_unwrite_one( accdb, &acc );
  }
}

/* One fork per recent blockhash, the root last.  What the status cache
   of the real snapshot says about earlier blocks is not known. */
static fd_txncache_fork_id_t
txncache_load( fd_txncache_t *                              txncache,
               fd_exec_test_blockhash_queue_entry_t const * hash,
               ulong                                        hash_cnt ) {
  fd_txncache_reset( txncache );
  fd_txncache_fork_id_t fork = { .val = USHORT_MAX };
  for( ulong i=hash_cnt-fd_ulong_min( hash_cnt, 151UL ); i<hash_cnt; i++ ) {
    int first = fork.val==USHORT_MAX;
    fork = fd_txncache_attach_child( txncache, fork );
    fd_txncache_finalize_fork( txncache, fork, 0UL, hash[ i ].blockhash );
    if( !first ) fd_txncache_advance_root( txncache, fork );
  }
  return fork;
}

static void
vote_stakes_fill( fd_snapshot_manifest_epoch_stakes_t *    out,
                  ulong                                    epoch,
                  fd_exec_test_prev_vote_account_t const * va,
                  ulong                                    cnt,
                  uchar const *                            bls ) {
  out->epoch           = epoch;
  out->vote_stakes_len = cnt;
  FD_TEST( cnt<=FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_snapshot_manifest_vote_stakes_t * v = &out->vote_stakes[ i ];
    FD_TEST( va[ i ].version==FD_EXEC_TEST_VOTE_ACCOUNT_VERSION_V4 );
    memcpy( v->vote,                 va[ i ].address,     32UL );
    memcpy( v->identity,             va[ i ].node_pubkey, 32UL );
    memcpy( v->commission_inflation, va[ i ].inflation_rewards_collector.size==32U ? va[ i ].inflation_rewards_collector.bytes : va[ i ].address,     32UL );
    memcpy( v->commission_block,     va[ i ].block_revenue_collector.size    ==32U ? va[ i ].block_revenue_collector.bytes     : va[ i ].node_pubkey, 32UL );
    if( bls ) {
      FD_TEST( !memcmp( bls+BLS_REC_SZ*i, va[ i ].address, 32UL ) );
      v->has_identity_bls = 1;
      memcpy( v->identity_bls, bls+BLS_REC_SZ*i+72UL, 48UL );
    }
    v->stake                     = va[ i ].stake;
    v->commission                = (ushort)va[ i ].commission_bps;
    v->commission_block_bps      = (ushort)va[ i ].block_revenue_commission_bps;
    v->pending_delegator_rewards = va[ i ].pending_delegator_rewards;
    FD_TEST( va[ i ].epoch_credits_count<=FD_EPOCH_CREDITS_MAX );
    v->epoch_credits_history_len = va[ i ].epoch_credits_count;
    for( ulong j=0UL; j<va[ i ].epoch_credits_count; j++ ) {
      v->epoch_credits[ j ] = (epoch_credits_t){ .epoch        = va[ i ].epoch_credits[ j ].epoch,
                                                 .credits      = va[ i ].epoch_credits[ j ].credits,
                                                 .prev_credits = va[ i ].epoch_credits[ j ].prev_credits };
    }
    out->total_stake += va[ i ].stake;
  }
}

/* Fills the manifest of the snapshot at the parent of the capture's
   first block.  bb describes that block's bank before execution. */
static void
manifest_fill( fd_snapshot_manifest_t *          m,
               fd_exec_test_block_bank_t const * bb,
               uchar const *                     bls,
               ulong                             bls_cnt,
               fd_accdb_t *                      accdb,
               fd_accdb_fork_id_t                accdb_root,
               fd_txncache_fork_id_t             txncache_root,
               ushort                            shred_version ) {
  memset( m, 0, sizeof(*m) );
  m->slot                  = bb->parent_slot;
  m->parent_slot           = bb->parent_slot-1UL;
  m->block_height          = bb->block_height-1UL;
  m->creation_time_seconds = FD_RUNTIME_GENESIS_CREATION_TIME_MAINNET;
  m->capitalization        = bb->capitalization;
  m->signature_count       = bb->parent_signature_count;
  m->lamports_per_signature = bb->rbh_lamports_per_signature;
  memcpy( m->bank_hash, bb->parent_bank_hash, 32UL );
  m->has_accounts_lthash = 1;
  memcpy( m->accounts_lthash, bb->parent_lt_hash, 2048UL );
  m->has_block_id = 1;
  memcpy( m->block_id, rows[ 0 ].parent_block_id.uc, 32UL );
  m->accdb_fork_id    = accdb_root.val;
  m->txncache_fork_id = txncache_root.val;

  m->inflation_params = (fd_snapshot_manifest_inflation_params_t){
    .initial = bb->inflation.initial, .terminal = bb->inflation.terminal, .taper = bb->inflation.taper,
    .foundation = bb->inflation.foundation, .foundation_term = bb->inflation.foundation_term };

  fd_epoch_schedule_t es[ 1 ];
  epoch_schedule_read( accdb, accdb_root, es );
  m->epoch_schedule_params = (fd_snapshot_manifest_epoch_schedule_params_t){
    .slots_per_epoch = es->slots_per_epoch, .leader_schedule_slot_offset = es->leader_schedule_slot_offset, .warmup = es->warmup,
    .first_normal_epoch = es->first_normal_epoch, .first_normal_slot = es->first_normal_slot };

  m->fee_rate_governor = (fd_snapshot_manifest_fee_rate_governor_t){
    .target_lamports_per_signature = bb->fee_rate_governor.target_lamports_per_signature,
    .target_signatures_per_slot    = bb->fee_rate_governor.target_signatures_per_slot,
    .min_lamports_per_signature    = bb->fee_rate_governor.min_lamports_per_signature,
    .max_lamports_per_signature    = bb->fee_rate_governor.max_lamports_per_signature,
    .burn_percent                  = (uchar)bb->fee_rate_governor.burn_percent };

  m->blockhashes_len = bb->blockhash_queue_count;
  FD_TEST( m->blockhashes_len<=FD_BLOCKHASHES_MAX );
  for( ulong i=0UL; i<m->blockhashes_len; i++ ) {
    memcpy( m->blockhashes[ i ].hash, bb->blockhash_queue[ i ].blockhash, 32UL );
    m->blockhashes[ i ].lamports_per_signature = bb->blockhash_queue[ i ].lamports_per_signature;
    m->blockhashes[ i ].hash_index             = i;
  }

  /* Slot times follow from the features unless none of them applies */
  fd_features_t features[ 1 ];
  fd_features_disable_all( features );
  fd_features_restore( features, accdb, accdb_root, m->slot, es );
  fd_slot_params_t dflt = FD_SLOT_PARAMS_400MS;
  dflt.ns_per_slot    = FD_LOAD( ulong, bb->ns_per_slot );
  dflt.slots_per_year = (double)SECONDS_PER_YEAR*1e9/(double)dflt.ns_per_slot;
  fd_slot_params_t sp = fd_slot_params_lookup( &dflt, features, es, m->slot );
  FD_TEST( sp.ns_per_slot==FD_LOAD( ulong, bb->ns_per_slot ) );
  m->ns_per_slot         = sp.ns_per_slot;
  m->slots_per_year      = sp.slots_per_year;
  m->has_hashes_per_tick = 1;
  m->hashes_per_tick     = sp.hashes_per_tick;
  m->ticks_per_slot      = 64UL;
  m->tick_height         = m->max_tick_height = ( m->slot+1UL )*64UL;

  /* The capture does not have the list of hard forks.  What depends on
     it are the last one's slot, which programs can ask for, and the
     shred version it hashes to, which footer certificates sign. */
  fd_acc_t restart = fd_accdb_read_one( accdb, accdb_root, fd_sysvar_last_restart_slot_id.uc );
  FD_TEST( restart.lamports && restart.data_len>=8UL );
  m->hard_forks[ 0 ].slot = FD_LOAD( ulong, restart.data );
  fd_accdb_unread_one( accdb, &restart );
  fd_hash_t genesis_hash;
  FD_TEST( fd_base58_decode_32( MAINNET_GENESIS_HASH, genesis_hash.uc ) );
  m->hard_fork_cnt = 1UL;
  while( compute_shred_version( genesis_hash.uc, m->hard_forks, 1UL )!=shred_version ) m->hard_forks[ 0 ].cnt++;

  for( ulong i=0UL; i<FD_RUNTIME_MANIFEST_EPOCH_STAKES_LEN; i++ ) m->epoch_stakes[ i ].epoch = ULONG_MAX;
  ulong epoch = fd_slot_to_epoch( es, m->slot, NULL );
  FD_TEST( epoch>3UL && fd_slot_to_epoch( es, last_slot, NULL )==epoch );
  FD_TEST( fd_slot_to_leader_schedule_epoch( es, m->slot )==epoch+1UL );
  FD_TEST( bls_cnt==bb->vote_accounts_t_2_count );
  vote_stakes_fill( &m->epoch_stakes[ 3 ], epoch,     bb->vote_accounts_t_2, bb->vote_accounts_t_2_count, bls  );
  vote_stakes_fill( &m->epoch_stakes[ 4 ], epoch+1UL, bb->vote_accounts_t_1, bb->vote_accounts_t_1_count, NULL );
}

/* Links **************************************************************/

struct out_link {
  fd_topo_link_t * link;
  fd_wksp_t *      mem;
  ulong            chunk0;
  ulong            wmark;
  ulong            chunk;
  ulong            seq;
};
typedef struct out_link out_link_t;

static out_link_t
out_link( char const * name ) {
  fd_topo_t * topo = &config->topo;
  ulong idx = fd_topo_find_link( topo, name, 0UL );
  FD_TEST( idx!=ULONG_MAX );
  fd_topo_link_t * link = &topo->links[ idx ];
  out_link_t out = { .link = link, .mem = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp };
  out.chunk0 = out.chunk = fd_dcache_compact_chunk0( out.mem, link->dcache );
  out.wmark  = fd_dcache_compact_wmark( out.mem, link->dcache, link->mtu );
  return out;
}

static inline void *
out_buf( out_link_t * out ) {
  return fd_chunk_to_laddr( out->mem, out->chunk );
}

static void
out_publish( out_link_t * out,
             ulong        sig,
             ulong        sz,
             ulong        meta_sz ) {
  ulong depth = fd_mcache_depth( out->link->mcache );
  fd_mcache_publish( out->link->mcache, depth, out->seq, sig, out->chunk, meta_sz, 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
  out->seq   = fd_seq_inc( out->seq, 1UL );
  fd_mcache_seq_update( fd_mcache_seq_laddr( out->link->mcache ), out->seq );
  out->chunk = fd_dcache_compact_next( out->chunk, sz, out->chunk0, out->wmark );
}

/* Children ***********************************************************/

static void
childs_check( void ) {
  for( ulong i=0UL; i<child_cnt; i++ ) {
    int status;
    if( childs[ i ].pid<=0 ) continue; /* a thread */
    if( FD_UNLIKELY( waitpid( childs[ i ].pid, &status, WNOHANG )==childs[ i ].pid ) ) {
      childs[ i ].pid = -1;
      FD_LOG_ERR(( "tile %s:%lu ended (%s %d)", childs[ i ].name, childs[ i ].kind_id,
                   WIFSIGNALED( status ) ? "signal" : "exit code", WIFSIGNALED( status ) ? WTERMSIG( status ) : WEXITSTATUS( status ) ));
    }
  }
}

/* The longest that an execution tile has waited for its CPU because
   something else ran there, in ns.  Tiles never share a CPU with each
   other, so whatever this is, it is not the validator's. */
static ulong
childs_run_delay( void ) {
  ulong max = 0UL;
  DIR * proc = opendir( "/proc" );
  if( !proc ) return 0UL;
  for( struct dirent * e; (e=readdir( proc )); ) {
    if( e->d_name[ 0 ]<'0' || e->d_name[ 0 ]>'9' ) continue;
    /* /proc numbers processes as seen from outside of the namespace that
       the tiles are in; the last number of NSpid is theirs in it */
    char path[ 300 ];
    char line[ 256 ];
    int  name = 0;
    long pid  = 0L;
    snprintf( path, sizeof(path), "/proc/%s/status", e->d_name );
    FILE * f = fopen( path, "r" );
    if( !f ) continue;
    while( fgets( line, sizeof(line), f ) ) {
      if( !strncmp( line, "Name:\texecrp:", 13UL ) ) name = 1;
      if( !strncmp( line, "NSpid:", 6UL ) ) pid = strtol( strrchr( line, '\t' )+1, NULL, 10 );
    }
    fclose( f );
    int ours = 0;
    for( ulong i=0UL; i<child_cnt; i++ ) ours |= childs[ i ].pid>0 && (long)childs[ i ].pid==pid;
    if( !name || !ours ) continue;
    snprintf( path, sizeof(path), "/proc/%s/schedstat", e->d_name );
    f = fopen( path, "r" );
    if( !f ) continue; /* a kernel without it */
    ulong ran, waited;
    if( 2==fscanf( f, "%lu %lu", &ran, &waited ) ) max = fd_ulong_max( max, waited );
    fclose( f );
  }
  closedir( proc );
  return max;
}

static pid_t owner; /* the process that runs the cleanup */

static void
childs_stop( void ) {
  if( getpid()!=owner ) return;
  for( ulong i=0UL; i<child_cnt; i++ ) if( childs[ i ].pid>0 ) (void)kill( childs[ i ].pid, SIGKILL );
  for( ulong i=0UL; i<child_cnt; i++ ) if( childs[ i ].pid>0 ) (void)waitpid( childs[ i ].pid, NULL, 0 );
  child_cnt = 0UL;
}

/* Continues in a child that is the first process of a PID namespace, so
   that no tile outlives the test however it ends.  Tiles cannot see to
   that themselves: the kernel forgets PR_SET_PDEATHSIG when a process
   changes its user, which entering the sandbox does. */
static void
continue_in_namespace( void ) {
  if( FD_UNLIKELY( unshare( CLONE_NEWPID ) ) ) FD_LOG_ERR(( "unshare(CLONE_NEWPID) failed (%i-%s), run as root", errno, fd_io_strerror( errno ) ));
  int alive[ 2 ];
  FD_TEST( !pipe( alive ) );
  pid_t child = fork();
  FD_TEST( child>=0 );
  if( !child ) {
    FD_TEST( !prctl( PR_SET_PDEATHSIG, SIGKILL ) );
    /* The parent is in another namespace, getppid does not tell whether
       it died before the line above.  The pipe does. */
    FD_TEST( !close( alive[ 1 ] ) );
    struct pollfd p = { .fd = alive[ 0 ], .events = POLLIN };
    if( poll( &p, 1UL, 0 ) ) _exit( 1 );
    FD_TEST( !close( alive[ 0 ] ) );
    return;
  }
  int status;
  while( child!=waitpid( child, &status, 0 ) ) FD_TEST( errno==EINTR );
  _exit( WIFEXITED( status ) ? WEXITSTATUS( status ) : 128+WTERMSIG( status ) );
}

static ulong
parse_cpu_list( char const * spec,
                int *        out,
                ulong        max_cnt ) {
  ulong cnt = 0UL;
  if( !spec || !*spec ) return 0UL;
  char const * p = spec;
  while( *p && cnt<max_cnt ) {
    while( *p==',' || *p==' ' || *p=='\t' || *p=='\n' ) p++;
    if( !*p ) break;
    char * end = NULL;
    long a = strtol( p, &end, 10 );
    if( end==p || a<0L || a>=CPU_SETSIZE ) break;
    long b = a;
    p = end;
    if( *p=='-' ) {
      p++;
      b = strtol( p, &end, 10 );
      if( end==p || b<a || b>=CPU_SETSIZE ) break;
      p = end;
    }
    for( long c=a; c<=b && cnt<max_cnt; c++ ) {
      int dup = 0;
      for( ulong j=0UL; j<cnt; j++ ) if( out[ j ]==(int)c ) { dup = 1; break; }
      if( !dup ) out[ cnt++ ] = (int)c;
    }
  }
  return cnt;
}

static int
sysfs_read_str( char const * path,
                char *       buf,
                ulong        sz ) {
  int fd = open( path, O_RDONLY );
  if( fd<0 ) return 0;
  ssize_t n = read( fd, buf, (size_t)( sz-1UL ) );
  close( fd );
  if( n<=0 ) return 0;
  buf[ n ] = '\0';
  while( n>0 && ( buf[ n-1 ]=='\n' || buf[ n-1 ]==' ' || buf[ n-1 ]=='\t' ) ) buf[ --n ] = '\0';
  return n>0;
}

static ulong
sysfs_cpu_max_freq_khz( int cpu ) {
  char path[ 128 ], buf[ 64 ];
  snprintf( path, sizeof(path), "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", cpu );
  if( !sysfs_read_str( path, buf, sizeof(buf) ) ) {
    snprintf( path, sizeof(path), "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_max_freq", cpu );
    if( !sysfs_read_str( path, buf, sizeof(buf) ) ) return 0UL;
  }
  return strtoul( buf, NULL, 10 );
}

static void
sysfs_cpu_l3_info( int     cpu,
                   ulong * out_l3_id,
                   ulong * out_l3_kb ) {
  *out_l3_id = (ulong)cpu;
  *out_l3_kb = 0UL;
  char path[ 128 ], buf[ 256 ];
  snprintf( path, sizeof(path), "/sys/devices/system/cpu/cpu%d/cache/index3/shared_cpu_list", cpu );
  if( sysfs_read_str( path, buf, sizeof(buf) ) ) {
    int shared[ TOPO_CPU_MAX ];
    ulong scnt = parse_cpu_list( buf, shared, TOPO_CPU_MAX );
    if( scnt ) {
      int lo = shared[ 0 ];
      for( ulong i=1UL; i<scnt; i++ ) if( shared[ i ]<lo ) lo = shared[ i ];
      *out_l3_id = (ulong)lo;
    }
  }
  snprintf( path, sizeof(path), "/sys/devices/system/cpu/cpu%d/cache/index3/size", cpu );
  if( sysfs_read_str( path, buf, sizeof(buf) ) ) {
    char * end = NULL;
    ulong v = strtoul( buf, &end, 10 );
    if( end && (*end=='M' || *end=='m') ) v *= 1024UL;
    *out_l3_kb = v;
  }
}

static int
sysfs_cpu_core_key( int cpu ) {
  char path[ 128 ], buf[ 128 ];
  snprintf( path, sizeof(path), "/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", cpu );
  if( !sysfs_read_str( path, buf, sizeof(buf) ) ) return cpu;
  int sibs[ 16 ];
  ulong cnt = parse_cpu_list( buf, sibs, 16UL );
  if( !cnt ) return cpu;
  int lo = sibs[ 0 ];
  for( ulong i=1UL; i<cnt; i++ ) if( sibs[ i ]<lo ) lo = sibs[ i ];
  return lo;
}

static int
cmp_topo_core( void const * _a,
               void const * _b ) {
  topo_core_t const * a = _a;
  topo_core_t const * b = _b;
  /* Fastest frequency first, then largest L3 cache, then contiguous CCX,
     then lowest primary logical CPU ID. */
  if( a->max_freq_khz != b->max_freq_khz ) return a->max_freq_khz > b->max_freq_khz ? -1 : 1;
  if( a->l3_sz_kb     != b->l3_sz_kb     ) return a->l3_sz_kb     > b->l3_sz_kb     ? -1 : 1;
  if( a->l3_id        != b->l3_id        ) return a->l3_id        < b->l3_id        ? -1 : 1;
  return a->threads[ 0 ] < b->threads[ 0 ] ? -1 : ( a->threads[ 0 ] > b->threads[ 0 ] ? 1 : 0 );
}

static int
topo_pick_bg_cpu( topo_core_t const * cores,
                  ulong               core_cnt,
                  uchar               used[ TOPO_CPU_MAX ][ TOPO_SIB_MAX ],
                  ulong               protect_cores ) {
  /* 1. Unused primary on a non-protected core (highest index first). */
  for( ulong c=core_cnt; c-->protect_cores; ) {
    if( !used[ c ][ 0 ] ) { used[ c ][ 0 ]++; return cores[ c ].threads[ 0 ]; }
  }
  /* 2. Unused SMT sibling on a non-protected core (highest index first). */
  for( ulong c=core_cnt; c-->protect_cores; ) {
    for( ulong t=1UL; t<cores[ c ].thread_cnt; t++ ) {
      if( !used[ c ][ t ] ) { used[ c ][ t ]++; return cores[ c ].threads[ t ]; }
    }
  }
  /* 3. Unused SMT sibling on any core (highest index first). */
  for( ulong c=core_cnt; c-->0UL; ) {
    for( ulong t=1UL; t<cores[ c ].thread_cnt; t++ ) {
      if( !used[ c ][ t ] ) { used[ c ][ t ]++; return cores[ c ].threads[ t ]; }
    }
  }
  /* 4. The background tiles share a thread, the least loaded one, and
     take that of another tile only if there is no thread without. */
  ulong best_c = core_cnt-1UL, best_t = cores[ best_c ].thread_cnt-1UL;
  uchar best_u = 255U;
  for( int any=0; any<2 && best_u==255U; any++ ) {
    for( ulong c=core_cnt; c-->0UL; ) {
      for( ulong t=cores[ c ].thread_cnt; t-->0UL; ) {
        int taken = cores[ c ].threads[ t ]==topo_plan.replay_cpu;
        for( ulong e=0UL; e<CHILD_MAX; e++ ) taken |= cores[ c ].threads[ t ]==topo_plan.execrp_cpu[ e ];
        if( ( any || !taken ) && used[ c ][ t ]<best_u ) { best_u = used[ c ][ t ]; best_c = c; best_t = t; }
      }
    }
  }
  used[ best_c ][ best_t ]++;
  return cores[ best_c ].threads[ best_t ];
}

static void
topo_plan_build( char const * cpu_list,
                 char const * judge_list,
                 ulong        exec_cnt,
                 ulong        jit_cnt ) {
  memset( &topo_plan, 0, sizeof(topo_plan) );
  topo_plan.main_cpu          = -1;
  topo_plan.main_cpu_fallback = -1;
  topo_plan.reader_cpu        = -1;
  topo_plan.replay_cpu        = -1;
  topo_plan.accdb_cpu         = -1;
  topo_plan.execrp_cnt        = exec_cnt;
  topo_plan.jit_cnt           = jit_cnt;
  for( ulong i=0UL; i<CHILD_MAX; i++ ) { topo_plan.execrp_cpu[ i ] = -1; topo_plan.jit_cpu[ i ] = -1; }

  int   pool[ TOPO_CPU_MAX ];
  ulong pool_cnt = 0UL;
  if( cpu_list && *cpu_list ) {
    pool_cnt = parse_cpu_list( cpu_list, pool, TOPO_CPU_MAX );
  } else {
    cpu_set_t mask[ 1 ];
    CPU_ZERO( mask );
    if( !sched_getaffinity( 0, sizeof(mask), mask ) ) {
      for( int c=0; c<CPU_SETSIZE && pool_cnt<TOPO_CPU_MAX; c++ ) {
        if( CPU_ISSET( (ulong)c, mask ) ) pool[ pool_cnt++ ] = c;
      }
    }
  }
  if( !pool_cnt ) return;
  CPU_ZERO( &exec_pool );
  for( ulong i=0UL; i<pool_cnt; i++ ) CPU_SET( (ulong)pool[i], &exec_pool );

  static topo_core_t cores[ TOPO_CPU_MAX ];
  ulong core_cnt = 0UL;
  for( ulong i=0UL; i<pool_cnt; i++ ) {
    int c   = pool[ i ];
    int key = sysfs_cpu_core_key( c );
    ulong idx = core_cnt;
    for( ulong j=0UL; j<core_cnt; j++ ) if( cores[ j ].key==key ) { idx = j; break; }
    if( idx==core_cnt ) {
      topo_core_t * co = &cores[ core_cnt++ ];
      memset( co, 0, sizeof(*co) );
      co->key          = key;
      co->max_freq_khz = sysfs_cpu_max_freq_khz( c );
      sysfs_cpu_l3_info( c, &co->l3_id, &co->l3_sz_kb );
    }
    topo_core_t * co = &cores[ idx ];
    if( co->thread_cnt<TOPO_SIB_MAX ) {
      ulong pos = co->thread_cnt++;
      while( pos>0UL && co->threads[ pos-1UL ]>c ) { co->threads[ pos ] = co->threads[ pos-1UL ]; pos--; }
      co->threads[ pos ] = c;
    }
  }
  qsort( cores, core_cnt, sizeof(topo_core_t), cmp_topo_core );

  static uchar used[ TOPO_CPU_MAX ][ TOPO_SIB_MAX ];
  memset( used, 0, sizeof(used) );

  /* Place replay and Frontier execrp:0..1 on the fastest physical cores
     in the primary CCX, then Wavefront execrp:2.. on remaining primaries
     before touching Wavefront SMT siblings. */
  topo_plan.replay_cpu = cores[ 0 ].threads[ 0 ];
  used[ 0 ][ 0 ]++;

  ulong protect_cores = core_cnt>3UL ? 3UL : ( core_cnt>1UL ? 1UL : 0UL );
  for( ulong e=0UL; e<exec_cnt && e<CHILD_MAX; e++ ) {
    ulong target_core = 1UL + e;
    if( target_core<core_cnt && !used[ target_core ][ 0 ] ) {
      used[ target_core ][ 0 ]++;
      topo_plan.execrp_cpu[ e ] = cores[ target_core ].threads[ 0 ];
    } else {
      topo_plan.execrp_cpu[ e ] = topo_pick_bg_cpu( cores, core_cnt, used, protect_cores );
    }
  }

  /* Place accdb and jit tiles on non-Frontier cores / Wavefront SMT
     siblings so replay and Frontier execrp:0..1 never share a core. */
  topo_plan.accdb_cpu = topo_pick_bg_cpu( cores, core_cnt, used, protect_cores );
  for( ulong j=0UL; j<jit_cnt && j<CHILD_MAX; j++ ) {
    topo_plan.jit_cpu[ j ] = topo_pick_bg_cpu( cores, core_cnt, used, protect_cores );
  }

  int judge[ TOPO_CPU_MAX ];
  ulong judge_cnt = parse_cpu_list( judge_list, judge, TOPO_CPU_MAX );
  int bg_main = topo_pick_bg_cpu( cores, core_cnt, used, protect_cores );
  topo_plan.reader_cpu = bg_main;
  if( judge_cnt ) {
    topo_plan.main_cpu          = judge[ 0 ];
    topo_plan.main_cpu_fallback = bg_main;
    topo_plan.judge_pinned      = 1;
  } else {
    topo_plan.main_cpu          = bg_main;
    topo_plan.main_cpu_fallback = -1;
    topo_plan.judge_pinned      = 0;
  }

  topo_plan.core_cnt    = core_cnt;
  topo_plan.logical_cnt = pool_cnt;
  topo_plan.enabled     = 1;

  char exec_buf[ 256 ] = {0}, jit_buf[ 256 ] = {0};
  ulong off = 0UL;
  for( ulong e=0UL; e<exec_cnt && e<CHILD_MAX; e++ ) {
    off += (ulong)snprintf( exec_buf+off, sizeof(exec_buf)-off, "%s%d", e ? "," : "", topo_plan.execrp_cpu[ e ] );
  }
  off = 0UL;
  for( ulong j=0UL; j<jit_cnt && j<CHILD_MAX; j++ ) {
    off += (ulong)snprintf( jit_buf+off, sizeof(jit_buf)-off, "%s%d", j ? "," : "", topo_plan.jit_cpu[ j ] );
  }
  FD_LOG_NOTICE(( "topology: %lu physical cores (%lu logical, top %.2f GHz L3 %lu KiB): main=%d%s reader=%d replay=%d accdb=%d execrp=%s jit=%s",
                  core_cnt, pool_cnt, (double)cores[ 0 ].max_freq_khz/1e6, cores[ 0 ].l3_sz_kb,
                  topo_plan.main_cpu, topo_plan.judge_pinned ? "(judge)" : "", topo_plan.reader_cpu,
                  topo_plan.replay_cpu, topo_plan.accdb_cpu, exec_buf, jit_cnt ? jit_buf : "-" ));
}

static int
topo_plan_cpu_for_tile( fd_topo_tile_t const * tile ) {
  if( !topo_plan.enabled ) return -1;
  if( !strcmp( tile->name, "replay" ) ) return topo_plan.replay_cpu;
  if( !strcmp( tile->name, "accdb"  ) ) return topo_plan.accdb_cpu;
  if( !strcmp( tile->name, "execrp" ) && tile->kind_id<CHILD_MAX ) return topo_plan.execrp_cpu[ tile->kind_id ];
  if( !strcmp( tile->name, "jit"    ) && tile->kind_id<CHILD_MAX ) return topo_plan.jit_cpu[ tile->kind_id ];
  return topo_plan.main_cpu;
}

/* Returns the CPU it pinned the caller to, -1 if none */
static int
pin_cpu( int cpu,
         int fallback_cpu ) {
  if( cpu<0 ) return -1;
  cpu_set_t set[ 1 ];
  CPU_ZERO( set );
  CPU_SET( (ulong)cpu, set );
  if( FD_UNLIKELY( sched_setaffinity( 0, sizeof(set), set ) ) ) {
    if( fallback_cpu>=0 && fallback_cpu!=cpu ) {
      FD_LOG_WARNING(( "sched_setaffinity(%d) failed (%i-%s); falling back to CPU %d", cpu, errno, fd_io_strerror( errno ), fallback_cpu ));
      CPU_ZERO( set );
      CPU_SET( (ulong)fallback_cpu, set );
      if( FD_UNLIKELY( sched_setaffinity( 0, sizeof(set), set ) ) )
        FD_LOG_ERR(( "sched_setaffinity(%d) failed (%i-%s)", fallback_cpu, errno, fd_io_strerror( errno ) ));
      return fallback_cpu;
    }
    FD_LOG_ERR(( "sched_setaffinity(%d) failed (%i-%s)", cpu, errno, fd_io_strerror( errno ) ));
  }
  return cpu;
}

static fd_topo_run_tile_t
tile_run_of( char const * name ) {
  for( ulong i=0UL; TILES[ i ]; i++ ) if( !strcmp( TILES[ i ]->name, name ) ) return *TILES[ i ];
  FD_LOG_ERR(( "no tile %s", name ));
}

static int
tile_wanted( fd_topo_tile_t const * tile ) {
  return !strcmp( tile->name, "accdb" ) || !strcmp( tile->name, "replay" ) || !strcmp( tile->name, "execrp" ) || !strcmp( tile->name, "jit" );
}

/* Leaves the tile the descriptors that the validator's launcher gives it. */
static void
fds_trim( char const * name ) {
  int is_replay = !strcmp( name, "replay" );
  int is_execrp = !strcmp( name, "execrp" );
  int is_accdb  = !strcmp( name, "accdb"  );
  DIR * dir = opendir( "/proc/self/fd" );
  FD_TEST( dir );
  int   drop[ 64 ];
  ulong drop_cnt = 0UL;
  for( struct dirent const * e; (e=readdir( dir )); ) {
    if( e->d_name[ 0 ]=='.' ) continue;
    int fd   = atoi( e->d_name );
    int keep = fd==2 || fd==fd_log_private_logfile_fd() || fd==dirfd( dir ) ||
               ( fd==FD_ACCDB_FD_RW          && ( is_replay || is_execrp || is_accdb ) ) ||
               ( fd==FD_STAKE_DELEGATIONS_FD && ( is_replay || is_execrp ) ) ||
               ( fd==FD_VOTE_STAKES_FD       && ( is_replay || is_execrp ) ) ||
               ( fd==FD_TXNCACHE_FD          && ( is_replay || is_execrp ) ) ||
               ( fd==FD_EPOCH_CREDITS_FD     && is_replay ) ||
               ( fd==FD_COST_TRACKER_FD      && is_replay ) ||
               ( fd==FD_STORE_FD_RO          && is_replay );
    if( keep ) continue;
    FD_TEST( drop_cnt<64UL );
    drop[ drop_cnt++ ] = fd;
  }
  FD_TEST( !closedir( dir ) );
  for( ulong i=0UL; i<drop_cnt; i++ ) FD_TEST( !close( drop[ i ] ) );
}

/* With threads set the tiles are threads of this process and not
   sandboxed, as in the backtest command. */
struct thread_arg { fd_topo_tile_t * tile; int cpu; int sandbox; };

static int
tile_process( void * _arg ) {
  struct thread_arg * arg  = _arg;
  fd_topo_t *         topo = &config->topo;
  FD_TEST( !prctl( PR_SET_PDEATHSIG, SIGKILL ) );
  if( getppid()!=owner ) _exit( 1 );
  pin_cpu( arg->cpu, -1 );
  /* The tile maps what it uses itself, read-only where it should */
  fd_topo_leave_workspaces( topo );
  fds_trim( arg->tile->name );
  fd_topo_run_tile( topo, arg->tile, arg->sandbox, 0, FD_TOPO_CORE_DUMP_LEVEL_DISABLED, config->uid, config->gid, -1,
                    (fd_topo_run_tile_t[ 1 ]){ tile_run_of( arg->tile->name ) } );
  _exit( 1 );
}

static void *
tile_thread( void * _arg ) {
  struct thread_arg * arg  = _arg;
  fd_topo_tile_t *    tile = arg->tile;
  fd_topo_run_tile_t  run  = tile_run_of( tile->name );
  pin_cpu( arg->cpu, -1 );
  fd_log_thread_set( tile->name );
  fd_metrics_register( tile->metrics );
  if( run.privileged_init   ) run.privileged_init  ( &config->topo, tile );
  if( run.unprivileged_init ) run.unprivileged_init( &config->topo, tile );
  run.run( &config->topo, tile );
  FD_LOG_ERR(( "tile %s:%lu returned", tile->name, tile->kind_id ));
}

static void
tiles_start( int threads,
             int sandbox ) {
  fd_topo_t * topo = &config->topo;
  static struct thread_arg args[ CHILD_MAX ];
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    fd_topo_tile_t * tile = &topo->tiles[ i ];
    if( !tile_wanted( tile ) ) continue;
    FD_TEST( child_cnt<CHILD_MAX );
    ulong k = child_cnt++;
    int   c = topo_plan_cpu_for_tile( tile );
    childs[ k ] = (struct child){ .pid = -1, .name = tile->name, .kind_id = tile->kind_id };
    if( threads ) {
      args[ k ] = (struct thread_arg){ .tile = tile, .cpu = c };
      pthread_t thread;
      FD_TEST( !pthread_create( &thread, NULL, tile_thread, &args[ k ] ) );
      continue;
    }
    /* A stack of its own: the sandbox does not let one grow */
    uchar * stack = mmap( NULL, FD_TILE_PRIVATE_STACK_SZ, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_STACK|MAP_POPULATE, -1, 0 );
    FD_TEST( stack!=MAP_FAILED );
    args[ k ] = (struct thread_arg){ .tile = tile, .cpu = c, .sandbox = sandbox };
    childs[ k ].pid = clone( tile_process, stack+FD_TILE_PRIVATE_STACK_SZ, SIGCHLD, &args[ k ] );
    FD_TEST( childs[ k ].pid>0 );
    FD_TEST( !munmap( stack, FD_TILE_PRIVATE_STACK_SZ ) ); /* the child has a copy */
  }
}

/* Setup **************************************************************/

static void
config_build( char const * work_dir,
              ulong        execrp_cnt,
              char const * vm_mode,
              char const * jit_lib,
              ulong        jit_cnt,
              int          token_fastpath,
              char const * jit_store,
              int          paths,
              int          early,
              int          early_park,
              int          lt_early,
              ulong        rec_cnt,
              ulong const  lim[ static 7 ] ) {
  struct passwd const * pw = getpwuid( getuid() );
  char const * user = getuid() && pw ? pw->pw_name : "nobody"; /* tiles do not run as root */
  static char toml[ 8192 ];
  ulong len;
  FD_TEST( fd_cstr_printf_check( toml, sizeof(toml), &len,
    "name = \"mtreplay\"\n"
    "user = \"%s\"\n"
    "telemetry = false\n"
    "[hugetlbfs]\n    max_page_size = \"huge\"\n"
    "[paths]\n    base = \"%s\"\n    identity_key = \"%s/identity.json\"\n"
    "[gossip]\n    entrypoints = [ \"127.0.0.1:8001\" ]\n" /* boot from a snapshot, not from genesis */
    "[layout]\n    affinity = \"f63\"\n    execrp_tile_count = %lu\n"
    "[accounts]\n    max_accounts = %lu\n    cache_size_gib = %lu\n"
    "[runtime]\n    max_live_slots = %lu\n    program_cache_size_mib = %lu\n    stake_delegation_cache_cnt = 65536\n    transaction_cache_size_mib = %lu\n"
    "[tiles]\n    [tiles.gui]\n        enabled = false\n    [tiles.rpc]\n        enabled = false\n    [tiles.shred]\n        shred_cache_size_mib = %lu\n"
    "[development]\n"
    "    [development.genesis]\n        max_file_size_mib = 1\n"
    "    [development.accdb]\n        partition_size_gib = 1\n"
    , user, work_dir, work_dir, execrp_cnt, lim[ 0 ], lim[ 1 ], lim[ 2 ], lim[ 3 ], lim[ 4 ], lim[ 5 ] ) );
#if IS_UPSTREAM
  FD_TEST( !strcmp( vm_mode, "interp" ) && !token_fastpath && !paths );
  (void)jit_lib; (void)jit_cnt; (void)jit_store; (void)early; (void)early_park; (void)lt_early; (void)rec_cnt;
#else
  ulong sect_len;
  FD_TEST( fd_cstr_printf_check( toml+len, sizeof(toml)-len, &sect_len,
    "    [development.emberdancer]\n        vm_mode = \"%s\"\n        trjitt_lib = \"%s\"\n        jit_tile_count = %lu\n        jit_code_size_mib = %lu\n        token_cpi_fastpath = %s\n        token_cpi_fastpath_unproved = %s\n        jit_store_path = \"%s\"\n        kept_paths = %s\n        kept_paths_verify = %s\n        early_runs = \"%s\"\n        early_runs_park = %s\n        early_account_hashes = %s\n",
    vm_mode, jit_lib, jit_cnt, lim[ 6 ], token_fastpath ? "true" : "false", token_fastpath==1 ? "true" : "false", jit_store, paths ? "true" : "false", paths>1 ? "true" : "false",
    early==3 ? "in_turn" : early==2 ? "verify" : early ? "on" : "off", early_park ? "true" : "false", lt_early ? "true" : "false" ) );
  len += sect_len;
  if( rec_cnt ) {
    FD_TEST( fd_cstr_printf_check( toml+len, sizeof(toml)-len, &sect_len, "        wavestate_record_cnt = %lu\n", rec_cnt ) );
    len += sect_len;
  }
#endif
  fd_config_file_t dflt = fd_config_file_default();
  fd_config_load( 0, (char const *)dflt.data, dflt.data_sz, NULL, NULL, 0UL, toml, len, "test_replay_multitile", config, 1 );
  fd_action_backtest.topo( config );
}

/* fd_shmem_join locks what it maps.  That is right for a validator, but
   here it would allocate all workspaces in full.  From here on mlock
   does nothing and reports success, in the tiles as well. */
static void
no_mlock( void ) {
  struct sock_filter f[] = {
    BPF_STMT( BPF_LD|BPF_W|BPF_ABS, offsetof( struct seccomp_data, nr ) ),
    BPF_JUMP( BPF_JMP|BPF_JEQ|BPF_K, SYS_mlock, 0, 1 ),
    BPF_STMT( BPF_RET|BPF_K, SECCOMP_RET_ERRNO ),
    BPF_STMT( BPF_RET|BPF_K, SECCOMP_RET_ALLOW ),
  };
  struct sock_fprog prog = { .len = sizeof(f)/sizeof(f[ 0 ]), .filter = f };
  FD_TEST( !prctl( PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0 ) );
  FD_TEST( !prctl( PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog ) );
}

/* Like fd_topo_create_workspace, but leaves it to the kernel to allocate
   pages when they are first used.  Most of the 10 GiB never are. */
static void
workspace_create( char const *     shmem_path,
                  fd_topo_t *      topo,
                  fd_topo_wksp_t * wksp ) {
  char name[ PATH_MAX ];
  char path[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( name, PATH_MAX, NULL, "%s_%s.wksp", topo->app_name, wksp->name ) );
  FD_TEST( fd_cstr_printf_check( path, PATH_MAX, NULL, "%s/.normal/%s", shmem_path, name ) );
  int fd = open( path, O_RDWR|O_CREAT|O_EXCL, S_IRUSR|S_IWUSR );
  if( FD_UNLIKELY( fd<0 ) ) FD_LOG_ERR(( "open(%s) failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
  FD_TEST( !ftruncate( fd, (long)( wksp->page_cnt*wksp->page_sz ) ) && !close( fd ) );
  void * shmem = fd_shmem_join( name, FD_SHMEM_JOIN_MODE_READ_WRITE, 0, NULL, NULL, NULL );
  FD_TEST( shmem );
  fd_wksp_t * join = fd_wksp_join( fd_wksp_new( shmem, name, 0U, wksp->part_max, wksp->total_footprint ) );
  FD_TEST( join );
  if( wksp->known_footprint ) FD_TEST( fd_wksp_alloc( join, fd_topo_workspace_align(), wksp->known_footprint, 1UL ) );
  fd_wksp_leave( join );
  FD_TEST( !fd_shmem_leave( shmem, NULL, NULL ) );
}

static void
workspaces_create( char const * shmem_path ) {
  fd_topo_t * topo = &config->topo;
  int need[ FD_TOPO_MAX_WKSPS ] = {0};
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    fd_topo_tile_t const * tile = &topo->tiles[ i ];
    if( !tile_wanted( tile ) ) continue;
    for( ulong j=0UL; j<tile->uses_obj_cnt; j++ ) need[ topo->objs[ tile->uses_obj_id[ j ] ].wksp_id ] = 1;
  }
  ulong tot = 0UL;
  for( ulong i=0UL; i<topo->wksp_cnt; i++ ) {
    fd_topo_wksp_t * wksp = &topo->workspaces[ i ];
    if( !need[ i ] ) continue;
    wksp->page_cnt = wksp->page_cnt*wksp->page_sz/FD_SHMEM_NORMAL_PAGE_SZ;
    wksp->page_sz  = FD_SHMEM_NORMAL_PAGE_SZ;
    tot += wksp->page_cnt*wksp->page_sz;
    FD_LOG_INFO(( "workspace %s: %lu MiB", wksp->name, wksp->page_cnt*wksp->page_sz>>20 ));
  }
  FD_LOG_NOTICE(( "creating workspaces of %lu MiB", tot>>20 ));
  for( ulong i=0UL; i<topo->wksp_cnt; i++ ) {
    fd_topo_wksp_t * wksp = &topo->workspaces[ i ];
    if( !need[ i ] ) continue;
    workspace_create( shmem_path, topo, wksp );
    fd_topo_join_workspace( topo, wksp, FD_SHMEM_JOIN_MODE_READ_WRITE, 0 );
    fd_topo_wksp_new( topo, wksp, CALLBACKS );
    fd_topo_workspace_fill( topo, wksp );
  }
}

static void
workspaces_unlink( void ) {
  if( getpid()!=owner ) return;
  fd_topo_t * topo = &config->topo;
  for( ulong i=0UL; i<topo->wksp_cnt; i++ ) {
    fd_topo_wksp_t * wksp = &topo->workspaces[ i ];
    if( wksp->page_sz!=FD_SHMEM_NORMAL_PAGE_SZ || !wksp->wksp ) continue;
    char name[ PATH_MAX ];
    FD_TEST( fd_cstr_printf_check( name, PATH_MAX, NULL, "%s_%s.wksp", topo->app_name, wksp->name ) );
    (void)fd_shmem_unlink( name, wksp->page_sz );
  }
}

/* A list of the 2 MiB pages of the workspaces that a run has used.  The
   next run with the same settings takes them before its clock starts.
   So nothing is allocated while it runs, as in a validator, whose
   workspaces are locked in memory, but it takes no more than it uses. */

static void
pages_touch( char const * path ) {
  FILE * f = fopen( path, "r" );
  if( !f ) return; /* the first run */
  char  name[ 64 ];
  ulong page, cnt = 0UL;
  while( 2==fscanf( f, "%63s %lu", name, &page ) ) {
    for( ulong i=0UL; i<config->topo.wksp_cnt; i++ ) {
      fd_topo_wksp_t * wksp = &config->topo.workspaces[ i ];
      if( !wksp->wksp || strcmp( wksp->name, name ) || (page+1UL)*(2UL<<20)>wksp->page_cnt*wksp->page_sz ) continue;
      if( FD_UNLIKELY( madvise( (uchar *)wksp->wksp+page*(2UL<<20), 2UL<<20, MADV_POPULATE_WRITE ) ) ) FD_LOG_ERR(( "madvise(%s) failed (%i-%s)", name, errno, fd_io_strerror( errno ) ));
      cnt++;
    }
  }
  FD_TEST( !fclose( f ) );
  FD_LOG_NOTICE(( "%lu MiB of workspaces are in memory", 2UL*cnt ));
}

static void
pages_report( char const * path ) {
  FILE * f = path ? fopen( path, "w" ) : NULL;
  char   line[ 1024 ];
  ulong  len = 0UL, tot = 0UL;
  line[ 0 ] = 0;
  for( ulong i=0UL; i<config->topo.wksp_cnt; i++ ) {
    fd_topo_wksp_t * wksp = &config->topo.workspaces[ i ];
    if( !wksp->wksp ) continue;
    ulong   page_cnt = wksp->page_cnt*wksp->page_sz>>21;
    uchar * res      = malloc( 512UL*page_cnt );
    FD_TEST( res && !mincore( wksp->wksp, page_cnt<<21, res ) );
    ulong cnt = 0UL;
    for( ulong j=0UL; j<page_cnt; j++ ) {
      if( !( res[ 512UL*j ]&1 ) ) continue;
      cnt++;
      if( f ) fprintf( f, "%s %lu\n", wksp->name, j );
    }
    free( res );
    tot += cnt;
    if( cnt>=16UL && len<900UL ) len += (ulong)snprintf( line+len, sizeof(line)-len, " %s %lu", wksp->name, 2UL*cnt );
  }
  if( f ) FD_TEST( !fclose( f ) );
  FD_LOG_NOTICE(( "memory: %lu MiB of the workspaces were used:%s", 2UL*tot, line ));
}

static void
identity_write( void ) {
  uchar key[ 64 ];
  FD_TEST( fd_rng_secure( key, 32UL ) );
  fd_sha512_t sha[ 1 ];
  FD_TEST( fd_ed25519_public_from_private( key+32, key, fd_sha512_join( fd_sha512_new( sha ) ) ) );
  int fd = open( config->paths.identity_key, O_CREAT|O_TRUNC|O_WRONLY, 0600 );
  FD_TEST( fd>=0 );
  FD_TEST( dprintf( fd, "[" )==1 );
  for( ulong i=0UL; i<64UL; i++ ) FD_TEST( dprintf( fd, i ? ",%u" : "%u", (uint)key[ i ] )>0 );
  FD_TEST( dprintf( fd, "]" )==1 && !close( fd ) );
}

static ulong
tile_metric( char const * name,
             ulong        off ) {
  fd_topo_t * topo = &config->topo;
  ulong       sum  = 0UL;
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    if( !strcmp( topo->tiles[ i ].name, name ) ) sum += FD_VOLATILE_CONST( fd_metrics_tile( topo->tiles[ i ].metrics )[ off ] );
  }
  return sum;
}

/* A line per tile and counter: tile, name, value, and unit "ms" for
   durations.  Of a histogram the sum.  Most durations are counted in
   ticks.  Those of disk accesses and threads are in nanoseconds already,
   which their converter tells. */
static void
metrics_write_all( FILE *                    f,
                   fd_topo_tile_t const *    tile,
                   fd_metrics_meta_t const * meta,
                   ulong                     cnt,
                   double                    ns_per_tick ) {
  for( ulong i=0UL; i<cnt; i++ ) {
    ulong off = meta[ i ].offset + ( meta[ i ].type==FD_METRICS_TYPE_HISTOGRAM ? FD_HISTF_BUCKET_CNT : 0UL );
    ulong v   = FD_VOLATILE_CONST( fd_metrics_tile( tile->metrics )[ off ] );
    int   ticks = meta[ i ].converter==FD_METRICS_CONVERTER_NANOSECONDS;
    ulong len   = strlen( meta[ i ].name );
    int   nanos = len>=6UL && !strcmp( meta[ i ].name+len-6UL, "_nanos" );
    fprintf( f, "%s:%lu %s%s%s ", tile->name, tile->kind_id, meta[ i ].name, meta[ i ].enum_variant ? "." : "", meta[ i ].enum_variant ? meta[ i ].enum_variant : "" );
    if(      ticks ) fprintf( f, "%.3f ms\n", (double)v*ns_per_tick/1e6 );
    else if( nanos ) fprintf( f, "%.3f ms\n", (double)v/1e6 );
    else             fprintf( f, "%lu\n", v );
  }
}

static void
metrics_dump( char const * path,
              double       ns_per_tick ) {
  FILE * f = fopen( path, "w" );
  FD_TEST( f );
  fd_topo_t * topo = &config->topo;
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    fd_topo_tile_t const * tile = &topo->tiles[ i ];
    if( !tile_wanted( tile ) ) continue;
    metrics_write_all( f, tile, FD_METRICS_ALL, FD_METRICS_ALL_TOTAL, ns_per_tick );
    if( !strcmp( tile->name, "replay" ) ) metrics_write_all( f, tile, FD_METRICS_REPLAY, FD_METRICS_REPLAY_TOTAL, ns_per_tick );
    if( !strcmp( tile->name, "execrp" ) ) metrics_write_all( f, tile, FD_METRICS_EXECRP, FD_METRICS_EXECRP_TOTAL, ns_per_tick );
    if( !strcmp( tile->name, "accdb"  ) ) metrics_write_all( f, tile, FD_METRICS_ACCDB,  FD_METRICS_ACCDB_TOTAL,  ns_per_tick );
  }
  FD_TEST( !fclose( f ) );
}

/* What the lines of the accounts cache hold, by size class */
static void
census_log( fd_accdb_t * accdb,
            ulong        block_cnt ) {
  fd_accdb_census_t c[ 1 ];
  fd_accdb_cache_census( accdb, c );
  char line[ 512 ];
  ulong len = 0UL;
  for( ulong i=0UL; i<FD_ACCDB_CACHE_CLASS_CNT; i++ ) {
    ulong n;
    FD_TEST( fd_cstr_printf_check( line+len, sizeof(line)-len, &n, " %lu/%lu/%lu", c->live[ i ], c->dead[ i ], c->free[ i ] ) );
    len += n;
  }
  FD_LOG_NOTICE(( "census after %lu blocks, live/dead/free lines by size class:%s", block_cnt, line ));
}

/* Time that the tiles called name have spent on frags, in ticks */
static ulong
tile_work( char const * name ) {
  return tile_metric( name, FD_METRICS_COUNTER_TILE_REGIME_DURATION_NANOS_PROCESSING_POSTFRAG_OFF );
}

/* Time that execution tiles have spent on what is not a frag: early runs,
   and looking for the next one, in ticks */
static ulong
early_run_work( void ) {
#if !IS_UPSTREAM
  return tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_EARLY_RUN_DURATION_NANOS_OFF );
#else
  return 0UL;
#endif
}

static ulong
early_check_work( void ) {
#if !IS_UPSTREAM
  return tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_EARLY_CHECK_DURATION_NANOS_OFF );
#else
  return 0UL;
#endif
}

static ulong
tile_busy( char const * name ) { /* ticks */
  return tile_metric( name, FD_METRICS_COUNTER_TILE_REGIME_DURATION_NANOS_PROCESSING_HOUSEKEEPING_OFF )+
         tile_metric( name, FD_METRICS_COUNTER_TILE_REGIME_DURATION_NANOS_PROCESSING_PREFRAG_OFF      )+
         tile_metric( name, FD_METRICS_COUNTER_TILE_REGIME_DURATION_NANOS_PROCESSING_POSTFRAG_OFF     );
}

#if !IS_UPSTREAM
/* Programs compiled again, laid out by the blocks that ran */
static ulong
layout_cnt( void ) {
  fd_topo_t * topo = &config->topo;
  fd_vm_jitcode_t const * code = fd_topo_obj_laddr( topo, fd_pod_query_ulong( topo->props, "jitcode", ULONG_MAX ) );
  return FD_VOLATILE_CONST( code->stats.layouts );
}

/* Looks at every program in the program cache.  By the end of a run the
   jit tiles have answered all requests, so one that is not ready is
   either new or was interpreted all along. */
static void
native_check( void ) {
  fd_topo_t *           topo = &config->topo;
  fd_progcache_join_t   pc[ 1 ];
  FD_TEST( fd_progcache_shmem_join( pc, fd_topo_obj_laddr( topo, fd_pod_query_ulong( topo->props, "progcache", ULONG_MAX ) ) ) );
  fd_vm_jitcode_t const * code = fd_topo_obj_laddr( topo, fd_pod_query_ulong( topo->props, "jitcode", ULONG_MAX ) );
  ulong ready = 0UL, quick = 0UL, none = 0UL;
  for( ulong i=0UL; i<pc->rec.max; i++ ) {
    fd_progcache_rec_t const * rec = pc->rec.ele+i;
    if( !rec->exists || !rec->text_cnt ) continue;
    uint native = FD_VOLATILE_CONST( rec->native );
    if( ( native & FD_VM_JITCODE_NATIVE_TAG )==FD_VM_JITCODE_NATIVE_READY ) {
      fd_vm_jitcode_entry_t const * e = &code->entry[ native & ( FD_VM_JITCODE_ENTRY_MAX-1UL ) ];
      uint gen = ( native & ~FD_VM_JITCODE_NATIVE_TAG )>>FD_VM_JITCODE_IDX_BITS;
      ready++;
      quick += e->tier==FD_VM_JITCODE_TIER_QUICK;
      if( FD_LIKELY( e->live && e->gen==gen && e->code_off && e->text_cnt==rec->text_cnt && e->entry_pc==rec->entry_pc && e->sbpf_version==(uint)rec->sbpf_version ) ) continue;
    } else none++;
    FD_BASE58_ENCODE_32_BYTES( rec->pair.prog.uc, prog_b58 );
    FD_LOG_INFO(( "no native code: program %s, record %lu, native word %x, %u instructions, lock %x", prog_b58, i, native, rec->text_cnt, (uint)rec->lock.value ));
  }
  FD_LOG_NOTICE(( "native code: %lu programs, %lu of them by the quick compiler; %lu without", ready, quick, none ));
  FD_LOG_NOTICE(( "layouts: %lu times a program was compiled again, laid out by the blocks that ran", layout_cnt() ));
}
#endif

#if !IS_UPSTREAM
static void
early_report( void ) {
  fd_topo_t * topo = &config->topo;
  ulong early_obj_id = fd_pod_query_ulong( topo->props, "exec_early", ULONG_MAX );
  if( early_obj_id!=ULONG_MAX ) {
    fd_exec_early_metrics_t es[ 1 ];
    fd_exec_early_stats_sum( fd_exec_early_join( fd_topo_obj_laddr( topo, early_obj_id ) ), es );
    ulong runs = 0UL; /* those that executed something: kept, late, stopped, not to be committed */
    runs += es->run[ FD_EXEC_EARLY_RUN_KEPT ]+es->run[ FD_EXEC_EARLY_RUN_LATE ]+es->run[ FD_EXEC_EARLY_RUN_STOPPED ]+es->run[ FD_EXEC_EARLY_RUN_UNCOMMITTABLE ];
    FD_LOG_NOTICE(( "early runs: taken %lu moved %lu stale %lu stale_payer %lu running %lu refused %lu none %lu (again %lu looked %lu late %lu stopped %lu) copied_mib %lu; "
                    "runs %lu asked %lu woken %lu; wavefront: ov_reads %lu ov_taken %lu gated_waits %lu tier1 %lu tier3 %lu data_moved %lu; cross_block: runs %lu taken %lu mispredict %lu; blocks without %lu",
                    es->turn[ FD_EXEC_EARLY_TURN_TAKEN ], es->turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ],
                    es->turn[ FD_EXEC_EARLY_TURN_STALE ], es->turn[ FD_EXEC_EARLY_TURN_STALE_PAYER ],
                    es->turn[ FD_EXEC_EARLY_TURN_RUNNING ], es->turn[ FD_EXEC_EARLY_TURN_REFUSED ],
                    es->turn[ FD_EXEC_EARLY_TURN_NONE ], es->again, es->looked,
                    es->run[ FD_EXEC_EARLY_RUN_LATE ], es->run[ FD_EXEC_EARLY_RUN_STOPPED ],
                    es->copied_bytes>>20, runs, es->asked, es->woken,
                    es->overlay_reads, es->overlay_taken, es->gated_waits,
                    es->tier1_taken, es->tier3_taken, es->data_moved_taken,
                    es->cross_runs, es->cross_taken, es->cross_mispredict, es->braked ));
    double ms = 1.0/fd_tempo_tick_per_ns( NULL )/1e6;
#   define SPENT( x ) (double)es->spent[ FD_EXEC_EARLY_SPENT_##x ]*ms
    FD_LOG_NOTICE(( "time of early runs, ms: used %.1f made again %.1f stale at the turn %.1f stopped %.1f late %.1f no result %.1f",
                    SPENT( USED ), SPENT( AGAIN ), SPENT( STALE ), SPENT( STOPPED ), SPENT( LATE ), SPENT( OTHER ) ));
#   undef SPENT
  }
}
#endif

/* Replay *************************************************************/

/* A line of --timeline-out, all times in ticks of the CPU's counter.
   Kind 0, a transaction: slot, index, execution tile and tile that
   checked its signatures, error, compute units, then parsed, signatures
   handed out, checked, handed out, done, load, check, execute, commit,
   committed.  LONG_MAX: did not get there.  Kind 1, what the scheduler
   had to wait for: slot, state, begin and end.  Kind 2, a block: slot,
   when this process knew that it is done, and the five times of
   fd_replay_slot_completed_t in nanoseconds. */

struct timeline {
  uint  kind;
  uint  idx;
  ulong slot;
  uint  tile;
  uint  sig_tile;
  int   err;
  uint  units;
  long  t[ 10 ];
};
typedef struct timeline timeline_t;

struct player {
  out_link_t      repair[ 1 ];
  fd_store_t *    store;
  fd_store_map_t  store_map[ 1 ];

  /* What replay publishes about transactions.  This process reads along
     without holding replay back. */
  fd_frag_meta_t const * txn_mcache;
  fd_wksp_t *            txn_mem;
  ulong                  txn_seq;
  ulong                  txn_lost;
  ulong                  missing; /* times that replay asked for blocks again */
  ulong                  slot0; /* leave earlier slots out of the means below */
  ulong                  row_cnt;
  FILE *                 txn_file;
  FILE *                 timeline; /* records of timeline_t */
  struct {
    ulong cnt;
    long  wait;     /* parsed until handed to a tile */
    long  handover; /* handed out until started, and done until known to replay */
    long  load;
    long  check;
    long  exec;
    long  commit;
  } stage;

  fd_frag_meta_t const * slot_mcache;
  fd_wksp_t *            slot_mem;
  ulong                  slot_seq;
  ulong *                slot_fseq;
};
typedef struct player player_t;

/* Publishes a FEC set of a block as repair does.  variant tells apart
   two versions of a slot. */
static void
play_fec( player_t *         pl,
          block_t const *    b,
          ulong              f,
          fd_hash_t const *  block_id,
          fd_hash_t const *  parent_block_id,
          int                is_known,
          ulong              variant ) {
  fec_t const * fec = &b->fec[ f ];
  fd_hash_t     mr  = { .ul = { b->slot, f, variant, 0x6d74UL } };

  uint    data_idx;
  uchar * data = fd_store_fec_data_reserve( pl->store, FD_STORE_FD_RW, &data_idx, NULL );
  FD_TEST( data && fec->sz<=pl->store->fec_data_max );
  fd_memcpy( data, fec->data, fec->sz );
  fd_store_fec_t * ele;
  FD_TEST( !fd_store_insert( pl->store, pl->store_map, &mr, b->slot, 0UL, data_idx, fec->sz, fec->shred_sz, &ele ) && ele );

  fd_repair_out_fec_t * msg = out_buf( pl->repair );
  memset( msg, 0, sizeof(*msg) );
  msg->slot            = b->slot;
  msg->fec_set_idx     = (uint)( f*FD_FEC_SHRED_CNT );
  msg->mr              = mr;
  msg->parent_slot     = b->parent_slot;
  msg->parent_block_id = *parent_block_id;
  msg->is_known        = !!is_known;
  msg->data_complete   = !!fec->data_complete;
  msg->slot_complete   = f+1UL==b->fec_cnt;
  if( is_known || msg->slot_complete ) msg->block_id = *block_id;
  msg->highest_fec_complete_slot = b->slot;
  out_publish( pl->repair, REPAIR_SIG_FEC, sizeof(*msg), sizeof(*msg) );
}

static void
play_block( player_t *         pl,
            block_t const *    b,
            fd_hash_t const *  block_id,
            fd_hash_t const *  parent_block_id,
            int                is_known,
            ulong              variant ) {
  for( ulong f=0UL; f<b->fec_cnt; f++ ) play_fec( pl, b, f, block_id, parent_block_id, is_known, variant );
}

/* Returns nonzero if at least one record was consumed. */
static int
play_txns( player_t * pl ) {
  int   drained = 0;
  ulong depth   = fd_mcache_depth( pl->txn_mcache );
  for(;;) {
    fd_frag_meta_t const * m = pl->txn_mcache+fd_mcache_line_idx( pl->txn_seq, depth );
    ulong seq = fd_frag_meta_seq_query( m );
    if( FD_LIKELY( seq!=pl->txn_seq ) ) {
      if( FD_LIKELY( fd_seq_lt( seq, pl->txn_seq ) ) ) return drained;
      pl->txn_lost += fd_seq_diff( seq, pl->txn_seq )>0L ? (ulong)fd_seq_diff( seq, pl->txn_seq ) : 0UL;
      pl->txn_seq   = seq;
      continue;
    }
    FD_COMPILER_MFENCE();
    ulong sig = m->sig;
    static fd_replay_txn_executed_t t[ 1 ];
    static fd_replay_slot_states_t st[ 1 ];
    if( FD_LIKELY( sig==REPLAY_SIG_TXN_EXECUTED ) ) memcpy( t, fd_chunk_to_laddr_const( pl->txn_mem, m->chunk ), sizeof(*t) );
    if( FD_UNLIKELY( sig==REPLAY_SIG_SLOT_STATES && pl->timeline ) ) memcpy( st, fd_chunk_to_laddr_const( pl->txn_mem, m->chunk ), sizeof(*st) );
    FD_COMPILER_MFENCE();
    if( FD_UNLIKELY( fd_frag_meta_seq_query( m )!=pl->txn_seq ) ) continue;
    pl->txn_seq = fd_seq_inc( pl->txn_seq, 1UL );
    drained = 1;
    if( FD_UNLIKELY( sig==REPLAY_SIG_SLOT_STATES && pl->timeline ) ) {
      for( ulong i=0UL; i<fd_ulong_min( st->cnt, FD_SCHED_SLOT_STATE_MAX ); i++ ) {
        timeline_t l = { .kind = 1U, .idx = (uint)st->states[ i ].state, .slot = st->states[ i ].slot, .t = { st->states[ i ].start_tick, st->states[ i ].end_tick } };
        FD_TEST( 1UL==fwrite( &l, sizeof(l), 1UL, pl->timeline ) );
      }
    }
    pl->missing += (ulong)( sig==REPLAY_SIG_MISSING_FEC );
    if( FD_UNLIKELY( sig!=REPLAY_SIG_TXN_EXECUTED ) ) continue;
    if( judge->rec ) judge_txn( t, pl->row_cnt );
    if( pl->timeline ) {
      timeline_t l = { .kind = 0U, .idx = (uint)t->index_in_slot, .slot = t->slot, .tile = (uint)t->exec_tile_idx, .sig_tile = (uint)t->sigverify_exec_tile_idx,
                       .err = t->txn_err, .units = t->compute_units_consumed,
                       .t = { t->tick_parsed, t->tick_sigverify_disp, t->tick_sigverify_done, t->tick_exec_disp, t->tick_exec_done,
                              t->tick_load_start, t->tick_check_start, t->tick_exec_start, t->tick_commit_start, t->tick_commit_end } };
      FD_TEST( 1UL==fwrite( &l, sizeof(l), 1UL, pl->timeline ) );
    }
    int timed = t->tick_commit_end!=LONG_MAX && t->tick_exec_start!=LONG_MAX;
    if( pl->txn_file ) {
      /* The first program that is not the compute budget's */
      fd_txn_t const *       txn  = TXN( t->txn );
      fd_acct_addr_t const * keys = fd_txn_get_acct_addrs( txn, t->txn->payload );
      uchar const *          prog = fd_solana_system_program_id.uc;
      for( ulong i=0UL; i<txn->instr_cnt; i++ ) {
        prog = keys[ txn->instr[ i ].program_id ].b;
        if( memcmp( prog, fd_solana_compute_budget_program_id.uc, 32UL ) ) break;
      }
      FD_BASE58_ENCODE_32_BYTES( prog, prog_b58 );
      fprintf( pl->txn_file, "%lu %lu %d %d %lu %ld %ld %ld %ld %s\n", t->slot, t->index_in_slot, t->txn_err, t->is_committable, t->exec_tile_idx,
               timed ? t->tick_load_start : 0L,                    timed ? t->tick_exec_start-t->tick_load_start : 0L,
               timed ? t->tick_commit_start-t->tick_exec_start : 0L, timed ? t->tick_commit_end-t->tick_commit_start : 0L, prog_b58 );
    }
    if( FD_UNLIKELY( !timed || t->slot<pl->slot0 ) ) continue;
    pl->stage.cnt++;
    /* A tile may have it before it is done with the one before. */
    static long tile_end[ FD_SCHED_MAX_EXEC_TILE_CNT ];
    long * end  = &tile_end[ t->exec_tile_idx & ( FD_SCHED_MAX_EXEC_TILE_CNT-1UL ) ];
    long   from = *end<=t->tick_load_start ? fd_long_max( t->tick_exec_disp, *end ) : t->tick_exec_disp;
    *end = fd_long_max( *end, t->tick_commit_end );
    pl->stage.wait     += from-t->tick_parsed;
    pl->stage.handover += ( t->tick_load_start-from )+( t->tick_exec_done-t->tick_commit_end );
    pl->stage.load     += t->tick_check_start-t->tick_load_start;
    pl->stage.check    += t->tick_exec_start-t->tick_check_start;
    pl->stage.exec     += t->tick_commit_start-t->tick_exec_start;
    pl->stage.commit   += t->tick_commit_end-t->tick_commit_start;
  }
}

/* Returns the next message about a slot that completed or died, if it is
   there.  Sets *got if there was any message. */
static void const *
play_poll( player_t * pl,
           ulong *    out_sig,
           int *      got ) {
  for(;;) {
    fd_frag_meta_t const * m = pl->slot_mcache+fd_mcache_line_idx( pl->slot_seq, fd_mcache_depth( pl->slot_mcache ) );
    if( FD_LIKELY( fd_frag_meta_seq_query( m )!=pl->slot_seq ) ) return NULL;
    *got = 1;
    FD_COMPILER_MFENCE();
    *out_sig = m->sig;
    void const * msg = fd_chunk_to_laddr_const( pl->slot_mem, m->chunk );
    pl->slot_seq = fd_seq_inc( pl->slot_seq, 1UL );
    fd_fseq_update( pl->slot_fseq, pl->slot_seq );
    if( *out_sig==REPLAY_SIG_SLOT_COMPLETED || *out_sig==REPLAY_SIG_SLOT_DEAD ) return msg;
  }
}

/* Waits for the next such message. */
static void const *
play_wait( player_t * pl,
           ulong *    out_sig,
           long       timeout_ns ) {
  long  deadline = fd_log_wallclock()+timeout_ns;
  uint  idle_cnt = 0U;
  for( ulong i=0UL;; i++ ) {
    if( play_txns( pl ) ) idle_cnt = 0U;
    else if( idle_cnt<64U ) idle_cnt++;
    int          got = 0;
    void const * msg = play_poll( pl, out_sig, &got );
    if( FD_LIKELY( msg ) ) return msg;
    if( got ) { idle_cnt = 0U; continue; }
    /* A million polls can outlast the deadline when sleeping. */
    if( FD_UNLIKELY( !( i&4095UL ) ) ) {
      childs_check();
      if( FD_UNLIKELY( fd_log_wallclock()>deadline ) ) FD_LOG_ERR(( "no progress for %ld s", timeout_ns/(long)1e9 ));
    }
    if( idle_cnt==64U ) {
      struct timespec ts = { .tv_nsec = 25000L };
      (void)clock_nanosleep( CLOCK_REALTIME, 0, &ts, NULL );
    } else FD_SPIN_PAUSE();
  }
}

static fd_replay_slot_completed_t const *
play_wait_completed( player_t *      pl,
                     block_t const * b ) {
  ulong sig;
  void const * msg = play_wait( pl, &sig, (long)60e9 );
  if( FD_UNLIKELY( sig==REPLAY_SIG_SLOT_DEAD ) ) {
    usleep( 50000 );
    play_txns( pl );
    if( pl->txn_file ) fclose( pl->txn_file );
    FD_LOG_ERR(( "slot %lu is dead; transactions so far: %lu succeeded, %lu failed in an instruction, %lu had no valid fee payer, %lu were processed already",
                 ((fd_replay_slot_dead_t const *)msg)->slot,
                 tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_TXN_PROCESSED_SUCCESS_OFF ),
                 tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_TXN_PROCESSED_INSTRUCTION_ERROR_OFF ),
                 tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_TXN_PROCESSED_INVALID_ACCOUNT_FOR_FEE_OFF ),
                 tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_TXN_PROCESSED_ALREADY_PROCESSED_OFF ) ));
  }
  FD_TEST( sig==REPLAY_SIG_SLOT_COMPLETED );
  fd_replay_slot_completed_t const * done = msg;
  if( FD_UNLIKELY( b && done->slot!=b->slot ) ) FD_LOG_ERR(( "slot %lu completed instead of %lu", done->slot, b->slot ));
  if( b ) FD_TEST( memmem( b->mem, b->sz, done->bank_hash.uc, 32UL ) );
  return done;
}

/* A chain with forks *************************************************/

/* chain_run gives replay the recorded blocks the way a chain does.  The
   FEC sets of a block come a few at a time and with pauses, those of
   several blocks mixed.  Beside a recorded block there may be others for
   its slot, made from it, with ids of their own:

     PART   ends somewhere and never goes on
     TWIN   the same block.  Has to give the same bank hash if it gets to
            its end.
     SIG    a wrong signature in the middle
     HASH   a wrong bank hash in the footer
     COPY   a transaction that was processed already, at the end
     CERT   a wrong signature of a certificate in the footer
     LATE   the first part of the recorded block, given up because its
            time is over (SKIP_TIMEOUT).  Then the block comes again as a
            repaired one.
     SAME   the recorded block with its own id, as a repaired copy that
            comes beside the one from turbine
     CUT    the block without its last entries, or a block on such a
            one.  Nobody has recorded what its bank hash is.  It comes
            with a wrong one first and dies for it, and this process
            looks up what replay had computed.
     RIGHT  the same with that bank hash.  Has to be accepted.

   A TWIN leaves the accounts as the recorded block does.  Only the forks
   behind a CUT differ, so that an account from another fork shows.  The
   bank hashes found are logged: they must not depend on how the
   transactions are run.

   Blocks for the next slot may be built on these too.  The certificates
   in the recorded footers finalize the recorded blocks, so the root goes
   on behind them and everything else is pruned, whatever state it is in.

   The recorded blocks all have to complete, with their bank hashes, and
   nothing that is wrong may.  If replay has given up a bank for want of
   room, or misses a parent, the recorded blocks are sent again.  What
   comes when follows from the seed, but not what replay is doing at that
   time. */

#define CHAIN_REAL (0)
#define CHAIN_PART (1)
#define CHAIN_TWIN (2)
#define CHAIN_SIG  (3)
#define CHAIN_HASH (4)
#define CHAIN_COPY (5)
#define CHAIN_CERT (6)
#define CHAIN_CUT  (7)
#define CHAIN_RIGHT (8)
#define CHAIN_SAME (9)
#define CHAIN_LATE (10)
#define CHAIN_KIND_CNT (11)

#define CHAIN_SIDE_MAX (3UL)
#define CHAIN_HOLD     ((long)300e6)

struct fork_block {
  int                 kind;
  int                 is_known;
  int                 may_die;   /* it or one before it is wrong */
  int                 completed;
  int                 dead;
  int                 over;      /* LATE: replay was told.  CUT: the bank hash is known */
  block_t const *     b;
  fd_hash_t           id;
  struct fork_block * parent;    /* NULL: the block before the first */
  struct fork_block * after;     /* REAL: the LATE one that comes before it, RIGHT: the CUT */
  struct fork_block * rival;     /* REAL: does not begin before this RIGHT one is through, or CHAIN_HOLD after its parent */
  long                done_at;
  ulong               row;
  ulong               txn_cnt;
  fd_hash_t           poh;       /* CUT and RIGHT: the last hash, and where the bank hash is in the footer */
  ulong               hash_at;
  ulong               again;     /* times it was sent before */
  ulong               next;      /* FEC sets given to replay, and to be given */
  ulong               end;
  ulong               pause_at;
  long                pause;
  long                begin;     /* after its slot could begin */
  long                due;
};
typedef struct fork_block fork_block_t;

static block_t *
block_clone( block_t const * src ) {
  block_t * b = malloc( sizeof(block_t) );
  FD_TEST( b );
  *b = *src;
  FD_TEST( (b->mem=malloc( src->sz )) );
  memcpy( b->mem, src->mem, src->sz );
  for( ulong f=0UL; f<b->fec_cnt; f++ ) b->fec[ f ].data = b->mem+( src->fec[ f ].data-src->mem );
  return b;
}

/* The hash of an entry with cnt transactions at txns */
static void
entry_hash_all( uchar         out[ 32 ],
                uchar const * prev,
                uchar const * txns,
                ulong         cnt ) {
  uchar buf[ 64 ];
  memcpy( buf, prev, 32UL );
  if( !cnt ) { fd_sha256_hash( buf, 32UL, out ); return; }
  static uchar tree_mem[ FD_BMTREE_COMMIT_FOOTPRINT( 0 ) ] __attribute__((aligned(FD_BMTREE_COMMIT_ALIGN)));
  fd_bmtree_commit_t * tree = fd_bmtree_commit_init( tree_mem, 32UL, 1UL, 0UL );
  for( ulong t=0UL; t<cnt; t++ ) {
    uchar txn_mem[ FD_TXN_MAX_SZ ] __attribute__((aligned(alignof(fd_txn_t))));
    ulong sz = 0UL;
    FD_TEST( fd_txn_parse_core( txns, FD_TXN_MTU, txn_mem, NULL, &sz ) );
    fd_txn_t const * txn = (fd_txn_t const *)txn_mem;
    for( ulong i=0UL; i<txn->signature_cnt; i++ ) {
      fd_bmtree_node_t leaf[ 1 ];
      fd_bmtree_hash_leaf( leaf, txns+txn->signature_off+64UL*i, 64UL, 1UL );
      fd_bmtree_commit_append( tree, leaf, 1UL );
    }
    txns += sz;
  }
  memcpy( buf+32, fd_bmtree_commit_fini( tree ), 32UL );
  fd_sha256_hash( buf, 64UL, out );
}

/* The block src up to a batch of entries, if cut is set, built on a block
   that ends with the hash prev.  Sets what v has to know about it.
   Returns NULL if there is not enough of it. */
static block_t const *
block_rebuild( fork_block_t *    v,
               block_t const *   src,
               fd_hash_t const * prev,
               int               cut,
               ulong             pick ) {
  static entry_ref_t e[ FD_MAX_TXN_PER_SLOT+64UL ];
  ulong const e_max = sizeof(e)/sizeof(e[ 0 ]);
  ulong       footer_fec;
  ulong       cnt = block_entries( src, e, e_max, &footer_fec, NULL, NULL );
  ulong       at  = (ulong)( src->fec[ footer_fec ].data-src->mem );
  if( cnt<2UL || e[ cnt-1UL ].hash_off<at || e[ cnt-2UL ].hash_off>at ) return NULL;

  block_t * b = block_clone( src );
  if( cut ) {
    /* Batches that have entries begin with their number, which is not 0 */
    ulong first[ 64 ];
    ulong n    = 0UL;
    int   head = 1;
    for( ulong f=0UL; f<footer_fec && n<64UL; f++ ) {
      if( head && FD_LOAD( ulong, src->fec[ f ].data ) ) first[ n++ ] = f;
      head = src->fec[ f ].data_complete;
    }
    if( n<4UL ) { free( b->mem ); free( b ); return NULL; }
    ulong f0     = first[ n/2UL+pick%( n-n/2UL ) ];
    ulong off    = (ulong)( src->fec[ f0 ].data-src->mem );
    ulong gone   = at-off;
    memmove( b->mem+off, b->mem+at, src->sz-at );
    b->sz -= gone;
    memmove( &b->fec[ f0 ], &b->fec[ footer_fec ], ( src->fec_cnt-footer_fec )*sizeof(fec_t) );
    b->fec_cnt -= footer_fec-f0;
    ulong o = 0UL;
    for( ulong f=0UL; f<b->fec_cnt; f++ ) { b->fec[ f ].data = b->mem+o; o += b->fec[ f ].sz; }
    FD_TEST( o==b->sz );
    cnt = block_entries( b, e, e_max, &footer_fec, NULL, NULL );
    at  = off;
  }

  uchar const * last = prev->uc;
  v->txn_cnt = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    entry_hash_all( b->mem+e[ i ].hash_off, last, b->mem+e[ i ].txn0_off, e[ i ].txn_cnt );
    last        = b->mem+e[ i ].hash_off;
    v->txn_cnt += e[ i ].txn_cnt;
  }
  memcpy( v->poh.uc, last, 32UL );
  fd_block_marker_t marker[ 1 ];
  FD_TEST( !fd_block_marker_de( marker, b->mem+at, b->sz-at ) );
  uchar * p = memmem( b->mem+at, b->sz-at, marker->footer.bank_hash.uc, 32UL );
  FD_TEST( p );
  v->hash_at  = (ulong)( p-b->mem );
  p[ 0 ]     ^= 1U; /* wrong even if the block were the same */
  return b;
}

/* The last hash of a recorded block */
static fd_hash_t
block_poh( block_t const * b ) {
  static entry_ref_t e[ FD_MAX_TXN_PER_SLOT+64UL ];
  ulong     footer_fec;
  ulong     cnt = block_entries( b, e, sizeof(e)/sizeof(e[ 0 ]), &footer_fec, NULL, NULL );
  fd_hash_t h;
  memcpy( h.uc, b->mem+e[ cnt-1UL ].hash_off, 32UL );
  return h;
}

/* A block like src in which one thing is wrong, or NULL if it has no
   such thing */
static block_t const *
block_spoil( block_t const * src,
             int             kind,
             ulong           pick ) {
  if( kind==CHAIN_COPY ) {
    block_t * b = malloc( sizeof(block_t) );
    FD_TEST( b );
    block_add_copy( b, src, src );
    return b;
  }
  static entry_ref_t e[ FD_MAX_TXN_PER_SLOT+64UL ];
  ulong     footer_fec;
  ulong     cnt = block_entries( src, e, sizeof(e)/sizeof(e[ 0 ]), &footer_fec, NULL, NULL );
  block_t * b   = block_clone( src );
  if( kind==CHAIN_SIG ) {
    ulong i = cnt/8UL + pick%( cnt/2UL+1UL );
    while( i<cnt && !e[ i ].txn_cnt ) i++;
    if( i==cnt ) for( i=0UL; !e[ i ].txn_cnt; i++ ) FD_TEST( i+1UL<cnt );
    b->mem[ e[ i ].txn0_off+1UL+pick%64UL ] ^= 1U;
  } else {
    fd_block_marker_t marker[ 1 ];
    ulong   at  = (ulong)( src->fec[ footer_fec ].data-src->mem );
    FD_TEST( !fd_block_marker_de( marker, src->mem+at, src->sz-at ) );
    fd_block_footer_t const * footer = &marker->footer;
    uchar const * what = footer->bank_hash.uc;
    ulong         sz   = 32UL;
    if( kind==CHAIN_CERT ) {
      sz = FD_BLS_SIG_COMPRESSED_SZ;
      if(      footer->has_fast_final_cert   ) what = footer->fast_final_cert.sig;
      else if( footer->has_final_cert        ) what = footer->final_cert.sig;
      else if( footer->has_notar_reward_cert ) what = footer->notar_reward_cert.sig;
      else return NULL;
    }
    uchar * p = memmem( b->mem+at, src->sz-at, what, sz );
    FD_TEST( p );
    p[ 8UL+pick%( sz-8UL ) ] ^= 1U;
  }
  return b;
}

/* Reads what replay says about slots and compares */
static void
chain_poll( player_t *      pl,
            fork_block_t *  all,
            ulong           all_cnt,
            fork_block_t ** real,
            ulong *         done,
            fd_bank_t *     banks,
            ulong           bank_cnt ) {
  play_txns( pl );
  for(;;) {
    ulong        sig;
    int          got = 0;
    void const * msg = play_poll( pl, &sig, &got );
    if( !msg ) return;
    if( sig==REPLAY_SIG_SLOT_DEAD ) {
      fd_replay_slot_dead_t const * m = msg;
      for( ulong i=0UL; i<all_cnt; i++ ) {
        fork_block_t * v = &all[ i ];
        if( v->b->slot!=m->slot || memcmp( v->id.uc, m->block_id.uc, 32UL ) || v->kind==CHAIN_SAME ) continue;
        if( FD_UNLIKELY( v->kind==CHAIN_REAL || !v->may_die ) ) FD_LOG_ERR(( "chain: slot %lu (kind %d, id %lx) is dead", m->slot, v->kind, v->id.ul[ 0 ] ));
        v->dead = 1;
        if( v->kind!=CHAIN_CUT || v->over ) continue;
        /* The bank stays as it was until another block gets it */
        for( ulong j=0UL; j<bank_cnt; j++ ) {
          fd_bank_t const * bank = &banks[ j ];
          if( bank->f.slot!=m->slot || memcmp( bank->f.poh.uc, v->poh.uc, 32UL ) ) continue;
          fd_hash_t hash = bank->f.bank_hash;
          fd_hash_t none = {0};
          FD_COMPILER_MFENCE();
          if( bank->f.slot!=m->slot || !memcmp( hash.uc, none.uc, 32UL ) ) continue;
          fork_block_t * r = v+1;
          FD_TEST( r->kind==CHAIN_RIGHT && r->after==v );
          memcpy( (uchar *)r->b->mem+r->hash_at, hash.uc, 32UL );
          v->over = 1;
          FD_BASE58_ENCODE_32_BYTES( hash.uc, hash_b58 );
          FD_BASE58_ENCODE_32_BYTES( v->poh.uc, poh_b58 );
          FD_LOG_NOTICE(( "found: slot %lu, last hash %s: %lu transactions, bank hash %s", m->slot, poh_b58, v->txn_cnt, hash_b58 ));
          break;
        }
      }
      continue;
    }
    fd_replay_slot_completed_t const * m = msg;
    fork_block_t * v = NULL;
    for( ulong i=0UL; i<all_cnt; i++ ) if( all[ i ].b->slot==m->slot && all[ i ].kind<CHAIN_SAME && !memcmp( all[ i ].id.uc, m->block_id.uc, 32UL ) ) v = &all[ i ];
    if( FD_UNLIKELY( !v ) ) FD_LOG_ERR(( "chain: slot %lu completed with an unknown id", m->slot ));
    ulong txn_cnt = m->vote_success+m->vote_failed+m->nonvote_success+m->nonvote_failed;
    if( FD_UNLIKELY( v->may_die || ( v->kind!=CHAIN_REAL && ( v->completed || ( v->kind!=CHAIN_TWIN && v->kind!=CHAIN_RIGHT ) ) ) ) ) FD_LOG_ERR(( "chain: slot %lu (kind %d) completed", m->slot, v->kind ));
    if( FD_UNLIKELY( !memmem( v->b->mem, v->b->sz, m->bank_hash.uc, 32UL ) || txn_cnt!=v->txn_cnt ) ) FD_LOG_ERR(( "chain: slot %lu (kind %d) has a wrong bank hash or %lu transactions, not %lu", m->slot, v->kind, txn_cnt, v->txn_cnt ));
    int before = v->completed;
    v->completed = 1;
    v->done_at   = fd_log_wallclock();
    if( v->kind==CHAIN_REAL && !before ) {
      FD_TEST( v==real[ *done ] );
      (*done)++;
    }
  }
}

/* Where replay is in one of its input links */
static ulong
link_read( char const * name ) {
  fd_topo_t *            topo = &config->topo;
  fd_topo_tile_t const * tile = &topo->tiles[ fd_topo_find_tile( topo, "replay", 0UL ) ];
  return fd_fseq_query( tile->in_link_fseq[ fd_topo_find_tile_in_link( topo, tile, name, 0UL ) ] );
}

static void
chain_run( player_t *      pl,
           block_t const * blocks,
           ulong           cnt,
           ulong           seed,
           ulong           ahead,
           fd_bank_t *     banks,
           ulong           bank_cnt ) {
  fd_rng_t _rng[ 1 ];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)seed, 0UL ) );
  fork_block_t *  all  = calloc( cnt*( 3UL+2UL*CHAIN_SIDE_MAX ), sizeof(fork_block_t) );
  fork_block_t ** real = calloc( cnt, sizeof(fork_block_t *) );
  FD_TEST( all && real );
  ulong all_cnt = 0UL;
  ulong kind_cnt[ CHAIN_KIND_CNT ] = { 0UL };

  /* What there will be */
  ulong prev0 = 0UL, prev1 = 0UL; /* those of the slot before */
  for( ulong k=0UL; k<cnt; k++ ) {
    ulong           first = all_cnt;
    block_t const * b     = &blocks[ k ];
    FD_TEST( b->fec_cnt>=2UL );
    ulong side_cnt = fd_rng_uint_roll( rng, 3U ) ? fd_rng_uint_roll( rng, (uint)CHAIN_SIDE_MAX+1U ) : 0UL;
    fork_block_t * r = &all[ all_cnt++ ];
    r->kind     = CHAIN_REAL;
    r->id       = rows[ k ].block_id;
    r->is_known = !fd_rng_uint_roll( rng, 3U );
    r->b        = b;
    r->parent   = k ? real[ k-1UL ] : NULL;
    r->end      = b->fec_cnt;
    r->begin    = side_cnt && fd_rng_uint_roll( rng, 4U ) ? (long)fd_rng_uint_roll( rng, 25000000U ) : 0L; /* the others would be pruned before they do anything */
    real[ k ]   = r;
    if( !fd_rng_uint_roll( rng, 12U ) ) {
      fork_block_t * l = &all[ all_cnt++ ];
      *l       = *r;
      l->kind  = CHAIN_LATE;
      l->is_known = 0;
      l->end   = 1UL+fd_rng_ulong_roll( rng, b->fec_cnt-1UL );
      r->after = l;
      r->is_known = 1;
    } else if( !r->is_known && !fd_rng_uint_roll( rng, 6U ) ) {
      fork_block_t * c = &all[ all_cnt++ ];
      *c          = *r;
      c->kind     = CHAIN_SAME;
      c->is_known = 1;
      c->begin    = (long)fd_rng_uint_roll( rng, 10000000U );
    }
    for( ulong s=0UL; s<side_cnt; s++ ) {
      static int const pick[ 18 ] = { CHAIN_CUT, CHAIN_CUT, CHAIN_CUT, CHAIN_CUT, CHAIN_CUT, CHAIN_CUT, CHAIN_PART, CHAIN_PART, CHAIN_PART, CHAIN_PART, CHAIN_TWIN, CHAIN_TWIN, CHAIN_TWIN, CHAIN_SIG, CHAIN_HASH, CHAIN_COPY, CHAIN_CERT, CHAIN_CERT };
      fork_block_t * v = &all[ all_cnt ];
      v->kind     = pick[ fd_rng_uint_roll( rng, 18U ) ];
      v->is_known = 1;
      v->id       = (fd_hash_t){ .ul = { b->slot, all_cnt, 0xf0f0UL, seed } };
      v->b        = v->kind>=CHAIN_SIG && v->kind<CHAIN_CUT ? block_spoil( b, v->kind, fd_rng_ulong( rng ) ) : b;
      if( FD_UNLIKELY( !v->b ) ) { v->kind = CHAIN_TWIN; v->b = b; } /* no certificate */
      v->end      = v->kind==CHAIN_PART ? 1UL+fd_rng_ulong_roll( rng, b->fec_cnt-1UL ) : v->b->fec_cnt;
      v->begin    = (long)fd_rng_uint_roll( rng, 3000000U );
      v->parent   = r->parent;
      if( prev1>prev0 && fd_rng_uint_roll( rng, 3U ) ) { /* on another fork, if there is one */
        fork_block_t * p = &all[ prev0+fd_rng_ulong_roll( rng, prev1-prev0 ) ];
        if( p->kind!=CHAIN_PART && p->kind<CHAIN_SAME && p->kind!=CHAIN_CUT ) v->parent = p;
      }
      /* On a block that was cut only a rebuilt one fits */
      if( v->parent && v->parent->kind==CHAIN_RIGHT ) v->kind = CHAIN_CUT;
      if( v->kind==CHAIN_CUT ) {
        fd_hash_t       prev  = !v->parent ? (fd_hash_t){0} : v->parent->kind==CHAIN_RIGHT ? v->parent->poh : block_poh( v->parent->b );
        ulong           which = fd_rng_ulong( rng );
        int             whole = v->parent && v->parent->kind==CHAIN_RIGHT;
        block_t const * c     = !v->parent || v->parent->may_die ? NULL : block_rebuild( v, b, &prev, !whole, which );
        if( c ) {
          v->b       = c;
          v->end     = c->fec_cnt;
          v->may_die = 1;
          fork_block_t * w = v+1;
          *w         = *v;
          w->kind    = CHAIN_RIGHT;
          w->id.ul[ 1 ]++;
          w->b       = block_clone( c );
          w->after   = v;
          w->may_die = 0;
          all_cnt   += 2UL;
          continue;
        }
        v->kind = CHAIN_TWIN;
        if( whole ) v->parent = r->parent;
        v->b    = b;
        v->end  = b->fec_cnt;
      }
      v->may_die  = v->kind>=CHAIN_SIG || ( v->parent && v->parent->may_die );
      all_cnt++;
    }
    for( ulong i=first; i<all_cnt; i++ ) {
      fork_block_t * v = &all[ i ];
      v->row      = k;
      if( v->kind!=CHAIN_CUT && v->kind!=CHAIN_RIGHT ) v->txn_cnt = rows[ k ].txn_cnt;
      v->pause_at = fd_rng_uint_roll( rng, 2U ) ? 1UL+fd_rng_ulong_roll( rng, v->b->fec_cnt ) : ULONG_MAX;
      v->pause    = (long)fd_rng_uint_roll( rng, 12000000U );
      v->due      = LONG_MAX;
      if( v->kind==CHAIN_CUT || v->kind==CHAIN_RIGHT ) {
        v->begin    = 0L;
        v->pause_at = ULONG_MAX;
        if( v->kind==CHAIN_RIGHT && fd_rng_uint_roll( rng, 4U ) ) r->rival = v;
      }
      kind_cnt[ v->kind ]++;
    }
    prev0 = first;
    prev1 = all_cnt;
  }

  /* Votor finalized the block before the first.  Without that replay does
     not listen to SKIP_TIMEOUT. */
  out_link_t votor[ 1 ] = { out_link( "votor_out" ) };
  {
    fd_votor_certed_t * m = out_buf( votor );
    memset( m, 0, sizeof(*m) );
    m->kind     = FD_CERT_KIND_FINAL;
    m->slot     = rows[ 0 ].parent_slot;
    m->block_id = rows[ 0 ].parent_block_id;
    out_publish( votor, FD_VOTOR_SIG_CERTED, sizeof(*m), sizeof(*m) );
  }

  ulong done = 0UL;
  ulong open = 0UL; /* slots that could begin */
  ulong told = 0UL;
  ulong lo   = 0UL; /* blocks before that are all given */
  ulong asked = pl->missing;
  ulong resent = 0UL;
  ulong until  = 0UL; /* all that was sent again is out when this many slots are done */
  ulong last_done = 0UL;
  long  moved     = fd_log_wallclock();
  while( done<cnt ) {
    chain_poll( pl, all, all_cnt, real, &done, banks, bank_cnt );
    long now = fd_log_wallclock();
    if( done!=last_done ) { last_done = done; moved = now; }
    childs_check();
    if( FD_UNLIKELY( now-moved>(long)60e9 ) ) FD_LOG_ERR(( "chain: no progress for 60 s, slot %lu, %lu of %lu FEC sets given, repair link %lu of %lu read", rows[ done ].slot, real[ done ]->next, real[ done ]->end, link_read( "repair_out" ), pl->repair->seq ));

    while( open<cnt && open<done+ahead ) {
      for( ulong i=0UL; i<all_cnt; i++ ) if( all[ i ].row==open ) all[ i ].due = now+all[ i ].begin;
      open++;
    }

    while( lo<all_cnt && all[ lo ].next==all[ lo ].end && ( all[ lo ].kind!=CHAIN_LATE || all[ lo ].over ) ) lo++;
    /* What was sent again so far comes first */
    if( FD_UNLIKELY( pl->missing!=asked && real[ until ]->next==real[ until ]->end ) ) {
      asked = pl->missing;
      resent++;
      until = done;
      for( ulong k=done>16UL ? done-16UL : 0UL; k<open; k++ ) {
        fork_block_t * r = real[ k ];
        if( !r->next || ( r->after && !r->after->over ) ) break;
        r->next     = 0UL;
        r->is_known = 1;
        r->due      = now;
        r->pause_at = ULONG_MAX;
        r->again++;
        until       = k;
      }
      lo = 0UL;
    }

    fork_block_t * v = NULL;
    uint           n = 0U;
    for( ulong i=lo; i<all_cnt && all[ i ].row<open; i++ ) {
      fork_block_t * c = &all[ i ];
      if( c->next==c->end || c->due>now ) continue;
      if( c->parent && c->parent->next<c->parent->b->fec_cnt ) continue;
      if( c->after && !c->after->over ) continue;
      if( c->rival && !c->next && !c->rival->completed && !( c->parent->completed && now-c->parent->done_at>CHAIN_HOLD ) ) continue;
      if( !fd_rng_uint_roll( rng, ++n ) ) v = c;
    }
    if( !v ) { FD_SPIN_PAUSE(); continue; }

    ulong burst = fd_rng_uint_roll( rng, 4U ) ? 1UL+fd_rng_ulong_roll( rng, 8UL ) : ULONG_MAX;
    ulong ele   = (ulong)( v-all );
    while( burst-- && v->next<v->end ) {
      if( v->next==v->pause_at ) { v->pause_at = ULONG_MAX; v->due = now+v->pause; break; }
      fd_hash_t const * parent_id = v->parent ? &v->parent->id : &rows[ 0 ].parent_block_id;
      play_fec( pl, v->b, v->next, &v->id, parent_id, v->is_known, 16UL+ele+( v->again<<32 ) );
      v->next++;
    }

    if( v->kind==CHAIN_LATE && v->next==v->end ) {
      /* The timeout must not come before what it is about, nor after the
         block has begun again */
      long wait = (long)fd_rng_uint_roll( rng, 3000000U );
      while( link_read( "repair_out" )!=pl->repair->seq ) { chain_poll( pl, all, all_cnt, real, &done, banks, bank_cnt ); childs_check(); if( fd_log_wallclock()-moved>(long)60e9 ) FD_LOG_ERR(( "chain: replay does not take FEC sets" )); }
      for( long t=fd_log_wallclock(); fd_log_wallclock()-t<wait; ) chain_poll( pl, all, all_cnt, real, &done, banks, bank_cnt );
      fd_votor_skip_timeout_t * m = out_buf( votor );
      m->slot = v->b->slot;
      out_publish( votor, FD_VOTOR_SIG_SKIP_TIMEOUT, sizeof(*m), sizeof(*m) );
      while( link_read( "votor_out" )!=votor->seq ) { chain_poll( pl, all, all_cnt, real, &done, banks, bank_cnt ); childs_check(); if( fd_log_wallclock()-moved>(long)60e9 ) FD_LOG_ERR(( "chain: replay does not take a timeout" )); }
      v->over = 1;
      told++;
    }
  }

  /* What is left may still be in the works */
  for( long t=fd_log_wallclock(); fd_log_wallclock()-t<(long)300e6; ) { chain_poll( pl, all, all_cnt, real, &done, banks, bank_cnt ); childs_check(); }

  fd_sha256_t sha[ 1 ];
  fd_sha256_init( fd_sha256_join( fd_sha256_new( sha ) ) );
  ulong twin = 0UL, dead = 0UL, txn_cnt = 0UL, found = 0UL, right = 0UL;
  for( ulong i=0UL; i<all_cnt; i++ ) { twin += (ulong)( all[ i ].kind==CHAIN_TWIN && all[ i ].completed ); dead += (ulong)all[ i ].dead;
    found += (ulong)( all[ i ].kind==CHAIN_CUT && all[ i ].over ); right += (ulong)( all[ i ].kind==CHAIN_RIGHT && all[ i ].completed ); }
  for( ulong k=0UL; k<cnt; k++ ) txn_cnt += rows[ k ].txn_cnt;
  ulong paused   = tile_metric( "replay", FD_METRICS_COUNTER_REPLAY_SCHED_BLOCK_DEACTIVATED_NO_WORK_OFF );
  ulong minority = tile_metric( "replay", FD_METRICS_COUNTER_REPLAY_SCHED_BLOCK_DEACTIVATED_MINORITY_FORK_OFF );
  ulong given_up = tile_metric( "replay", FD_METRICS_COUNTER_REPLAY_SCHED_BLOCK_ABANDONED_OFF );
  ulong switched = tile_metric( "replay", FD_METRICS_COUNTER_REPLAY_SCHED_LANE_SWITCHED_OFF );
  FD_LOG_NOTICE(( "chain: seed %lu slots %lu txns %lu: all recorded blocks completed.  Beside them %lu partial, %lu twins (%lu completed), %lu with a wrong signature, %lu with a wrong hash, %lu with a copy, %lu with a wrong certificate, %lu timed out; %lu dead",
                  seed, cnt, txn_cnt, kind_cnt[ CHAIN_PART ], kind_cnt[ CHAIN_TWIN ], twin, kind_cnt[ CHAIN_SIG ], kind_cnt[ CHAIN_HASH ], kind_cnt[ CHAIN_COPY ], kind_cnt[ CHAIN_CERT ], told, dead ));
  FD_LOG_NOTICE(( "chain: %lu blocks cut or built on one, bank hash found for %lu, %lu completed with it; %lu copies from two sources; sent again %lu times (%lu FEC sets had no parent bank, %lu polls had no free bank)",
                  kind_cnt[ CHAIN_CUT ], found, right, kind_cnt[ CHAIN_SAME ], resent,
                  tile_metric( "replay", FD_METRICS_COUNTER_REPLAY_FEC_PARENT_MISSING_DROPPED_OFF ), tile_metric( "replay", FD_METRICS_COUNTER_REPLAY_FEC_POLL_SKIPPED_BANK_FULL_OFF ) ));
  FD_LOG_NOTICE(( "chain: %lu times a block ran out of work, %lu times its fork was pruned while it ran, %lu blocks abandoned, %lu fork switches", paused, minority, given_up, switched ));
  if( cnt>=40UL ) FD_TEST( twin && dead && told && paused && given_up && switched );
}

static int
cmp_double( void const * a,
            void const * b ) {
  double x = *(double const *)a, y = *(double const *)b;
  return ( x>y )-( x<y );
}

static int
has_cmdline_arg( int          argc,
                 char **      argv,
                 char const * key ) {
  ulong klen = strlen( key );
  for( int i=1; i<argc; i++ ) {
    if( !strcmp( argv[ i ], key ) ) return 1;
    if( !strncmp( argv[ i ], key, klen ) && argv[ i ][ klen ]=='=' ) return 1;
  }
  return 0;
}

/* Strips a boolean/int CLI switch that accepts either bare --flag (-> 1),
   --flag 0|1, or --flag=0|1. */
static int
strip_cmdline_flag( int *        pargc,
                    char ***     pargv,
                    char const * key,
                    int          def_val ) {
  int     argc = *pargc;
  char ** argv = *pargv;
  ulong   klen = strlen( key );
  int     val  = def_val;
  int     out  = 1;
  for( int i=1; i<argc; i++ ) {
    if( !strcmp( argv[ i ], key ) ) {
      if( i+1<argc && ( !strcmp( argv[ i+1 ], "0" ) || !strcmp( argv[ i+1 ], "1" ) ) ) {
        val = argv[ i+1 ][ 0 ]=='1';
        i++;
      } else {
        val = 1;
      }
      continue;
    }
    if( !strncmp( argv[ i ], key, klen ) && argv[ i ][ klen ]=='=' ) {
      val = fd_cstr_to_int( argv[ i ]+klen+1UL )!=0;
      continue;
    }
    argv[ out++ ] = argv[ i ];
  }
  argv[ out ] = NULL;
  *pargc = out;
  return val;
}

int
main( int     argc,
      char ** argv ) {
  char const * shmem_path = "/mnt/.fd"; /* fd_boot takes this one too */
  for( int i=1; i+1<argc; i++ ) if( !strcmp( argv[ i ], "--shmem-path" ) ) shmem_path = argv[ i+1 ];
  int const vm_mode_set = has_cmdline_arg( argc, argv, "--vm-mode" );
  int const token_set   = has_cmdline_arg( argc, argv, "--token-fastpath" );
  int const early_set   = has_cmdline_arg( argc, argv, "--early" );
  int const special_set = has_cmdline_arg( argc, argv, "--specialize" );
  int const verify_mode = strip_cmdline_flag( &argc, &argv, "--verify",   0 );
  int const base_mode   = strip_cmdline_flag( &argc, &argv, "--baseline", 0 );

  char const * pack       = fd_env_strip_cmdline_cstr ( &argc, &argv, "--pack",           NULL, NULL     );
  char const * work_dir   = fd_env_strip_cmdline_cstr ( &argc, &argv, "--work-dir",       NULL, "/tmp"   );
  ulong        slot_cnt   = fd_env_strip_cmdline_ulong( &argc, &argv, "--slots",          NULL, 32UL     );
  ulong        warm_cnt   = fd_env_strip_cmdline_ulong( &argc, &argv, "--warm",           NULL, 0UL      ); /* leave these out of the statistics */
  ulong        exec_cnt   = fd_env_strip_cmdline_ulong( &argc, &argv, "--execrp",         NULL, 4UL      );
  ulong        ahead      = fd_env_strip_cmdline_ulong( &argc, &argv, "--ahead",          NULL, 8UL      ); /* blocks published ahead of replay */
#if IS_UPSTREAM
  char const * vm_mode    = fd_env_strip_cmdline_cstr ( &argc, &argv, "--vm-mode",        NULL, "interp" );
  int          token      = fd_env_strip_cmdline_int  ( &argc, &argv, "--token-fastpath", NULL, 0        );
  int          early      = fd_env_strip_cmdline_int  ( &argc, &argv, "--early",          NULL, 0        );
#else
  char const * vm_mode    = fd_env_strip_cmdline_cstr ( &argc, &argv, "--vm-mode",        NULL, "tiered" );
  int          token      = fd_env_strip_cmdline_int  ( &argc, &argv, "--token-fastpath", NULL, 1        );
  int          early      = fd_env_strip_cmdline_int  ( &argc, &argv, "--early",          NULL, 1        );
#endif
  char const * jit_lib    = fd_env_strip_cmdline_cstr ( &argc, &argv, "--jit-lib",        NULL, ""       );
  ulong        jit_cnt    = fd_env_strip_cmdline_ulong( &argc, &argv, "--jit-tiles",      NULL, 1UL      );
  char const * jit_store  = fd_env_strip_cmdline_cstr ( &argc, &argv, "--jit-store",      NULL, ""       ); /* keeps native code from one run to the next */
  int          paths      = fd_env_strip_cmdline_int  ( &argc, &argv, "--paths",          NULL, 0        ); /* 1: chains on kept paths, 2: and executed by the runtime as well */
  int          lt_memo    = fd_env_strip_cmdline_int  ( &argc, &argv, "--lthash-memo",    NULL, 1        ); /* 0: hash every account version again */
  int          lt_trees   = fd_env_strip_cmdline_int  ( &argc, &argv, "--lthash-trees",   NULL, 1        ); /* 0: hash large accounts as a whole */
  int          early_park = fd_env_strip_cmdline_int  ( &argc, &argv, "--early-park",     NULL, 0        ); /* 1: early runs wait for what still changes their accounts */
  int          lt_early   = fd_env_strip_cmdline_int  ( &argc, &argv, "--lthash-early",   NULL, 1        ); /* 1: idle tiles hash and store accounts before the end of their block */
  int          special    = fd_env_strip_cmdline_int  ( &argc, &argv, "--specialize",     NULL, 0        ); /* 1: jit tiles make code for one shape of call (online_specialize) */
  int          signers    = fd_env_strip_cmdline_int  ( &argc, &argv, "--signer-cache",   NULL, 1        ); /* 0: no tables of keys that sign often */
  ulong        rec_cnt    = fd_env_strip_cmdline_ulong( &argc, &argv, "--ws-records",     NULL, 0UL      ); /* size of the table of shared accounts, 32768 sweeps it all the time */
  int          cached     = fd_env_strip_cmdline_int  ( &argc, &argv, "--cached",         NULL, 0        ); /* accounts start in the cache, not only on disk */
  int          sandbox    = fd_env_strip_cmdline_int  ( &argc, &argv, "--sandbox",        NULL, 1        );
  int          threads    = fd_env_strip_cmdline_contains( &argc, &argv, "--threads" );
  char const * dup        = fd_env_strip_cmdline_cstr ( &argc, &argv, "--dup",            NULL, NULL     );
  ulong        chain      = fd_env_strip_cmdline_ulong( &argc, &argv, "--chain",          NULL, ULONG_MAX ); /* see chain_run */
  char const * txn_out    = fd_env_strip_cmdline_cstr ( &argc, &argv, "--txn-out",        NULL, NULL     ); /* slot, index, error, committable, tile in ticks start, load, execute, commit, and program of every transaction */
  char const * line_out   = fd_env_strip_cmdline_cstr ( &argc, &argv, "--timeline-out",   NULL, NULL     ); /* when each transaction went through each stage, see timeline_t */
  char const * met_out    = fd_env_strip_cmdline_cstr ( &argc, &argv, "--metrics-out",    NULL, NULL     ); /* every counter of the tiles, at the end */
  ulong        census     = fd_env_strip_cmdline_ulong( &argc, &argv, "--census",         NULL, 0UL      ); /* count what the cache's lines hold every so many blocks, not only at the end */
  char const * cpu_list    = fd_env_strip_cmdline_cstr ( &argc, &argv, "--cpus",           NULL, NULL      ); /* execution CPU pool (auto-mapped by freq/CCX) */
  char const * judge_list  = fd_env_strip_cmdline_cstr ( &argc, &argv, "--judge-cpus",     NULL, NULL      ); /* optional CPUs outside of --cpus for checking results */
  char const * archive_dir = fd_env_strip_cmdline_cstr ( &argc, &argv, "--archive",        NULL, NULL      ); /* read and unpack the blocks from there while the clock runs */
  char const * digest_out  = fd_env_strip_cmdline_cstr ( &argc, &argv, "--digest",         NULL, NULL      ); /* a hash of each transaction's result, logs, return data and calls.  No early runs or kept paths then. */
  char const * digest_show = fd_env_strip_cmdline_cstr ( &argc, &argv, "--digest-show",    NULL, NULL      ); /* SLOT:INDEX, with --digest */
  char const * receipts    = fd_env_strip_cmdline_cstr ( &argc, &argv, "--receipts",       NULL, NULL      ); /* compare each transaction with this file */
  ulong        shred_ver   = fd_env_strip_cmdline_ulong( &argc, &argv, "--shred-version",  NULL, 0UL       );
  char const * slot_out    = fd_env_strip_cmdline_cstr ( &argc, &argv, "--slot-out",       NULL, NULL      ); /* slot, milliseconds since the start of the clock, own time of the slot */
  int          prefault    = fd_env_strip_cmdline_int  ( &argc, &argv, "--prefault",       NULL, 0         ); /* all pages of the workspaces are in memory before the clock starts */
  char const * touched     = fd_env_strip_cmdline_cstr ( &argc, &argv, "--touched",        NULL, NULL      ); /* list of pages, see pages_touch */
  int          drain       = fd_env_strip_cmdline_int  ( &argc, &argv, "--drain",          NULL, 0         ); /* behind the clock: have everything that ran compiled, whether it pays or not (fills --jit-store) */
  int          rest_ok     = fd_env_strip_cmdline_int  ( &argc, &argv, "--keep-going",     NULL, 0         ); /* a wrong receipt does not end the test with an error */
  judge->plant             = fd_env_strip_cmdline_ulong( &argc, &argv, "--plant",          NULL, ULONG_MAX );
  ulong const  lim[ 7 ]    = {
    fd_env_strip_cmdline_ulong( &argc, &argv, "--max-accounts",  NULL, 1000000UL ),
    fd_env_strip_cmdline_ulong( &argc, &argv, "--cache-gib",     NULL, 7UL       ),
    fd_env_strip_cmdline_ulong( &argc, &argv, "--live-slots",    NULL, 32UL      ),
    fd_env_strip_cmdline_ulong( &argc, &argv, "--progcache-mib", NULL, 2048UL    ),
    fd_env_strip_cmdline_ulong( &argc, &argv, "--txncache-mib",  NULL, 128UL     ),
    fd_env_strip_cmdline_ulong( &argc, &argv, "--store-mib",     NULL, 256UL     ),
    fd_env_strip_cmdline_ulong( &argc, &argv, "--jit-code-mib",  NULL, 1536UL    ) };
  fd_boot( &argc, &argv );

  if( FD_UNLIKELY( !pack ) ) {
    FD_LOG_NOTICE(( "skip: needs --pack, see contrib/emberdancer-bench/pack_capture.py" ));
    fd_halt();
    return 77; /* skipped, see contrib/test/run_unit_tests.sh */
  }
#if !IS_UPSTREAM
  if( base_mode ) {
    if( !early_set ) early = 0;
    if( !token_set ) token = 0;
    special = 0;
  }
  if( verify_mode ) {
    if( !early_set ) early = 2;
    if( !special_set && !base_mode ) special = 1; /* off by default, and to be checked all the same */
    setenv( "EMBERDANCER_VERIFY", "1", 1 );
    fd_vm_trjitt_set_verify_specialize( 1 );
  }
  static char auto_jit_lib[ PATH_MAX ];
  if( strcmp( vm_mode, "interp" ) && ( !jit_lib || !jit_lib[ 0 ] ) ) {
    char const * found = fd_trjitt_default_lib_path( auto_jit_lib, sizeof(auto_jit_lib) );
    if( found ) {
      jit_lib = found;
    } else if( !vm_mode_set ) {
      FD_LOG_WARNING(( "no trjitt JIT library found (checked EMBERDANCER_TRJITT_LIB, relative trjitt/.lake/build/lib/libleansvm_jit.so, and LD_LIBRARY_PATH); falling back to --vm-mode interp" ));
      vm_mode = "interp";
    }
  }
#else
  (void)vm_mode_set; (void)token_set; (void)early_set; (void)special_set; (void)verify_mode; (void)base_mode;
#endif
  if( !threads ) continue_in_namespace();
  topo_plan_build( cpu_list, judge_list, exec_cnt, strcmp( vm_mode, "interp" ) ? jit_cnt : 0UL );

  ulong sz;
  rows = map_file( pack, "index.bin", &sz );
  FD_TEST( slot_cnt && slot_cnt<=SLOT_MAX && slot_cnt*sizeof(pack_row_t)<=sz && warm_cnt<slot_cnt );

  last_slot = rows[ slot_cnt-1UL ].slot;
  static block_t blocks[ RING_MAX ];
  static archive_t archive[ 1 ];
  FD_TEST( archive_dir || slot_cnt<=RING_MAX );
  if( !archive_dir ) for( ulong i=0UL; i<slot_cnt; i++ ) {
    block_load( &blocks[ i ], pack, rows[ i ].slot );
    FD_TEST( blocks[ i ].parent_slot==rows[ i ].parent_slot );
  }
  ulong const ring = archive_dir ? fd_ulong_min( ahead+2UL, RING_MAX ) : RING_MAX;
  FD_TEST( ahead+2UL<=RING_MAX );
  if( archive_dir ) {
    FD_TEST( !dup );
    FD_TEST( shred_ver );
    archive_open( archive, archive_dir, (ushort)shred_ver );
    for( ulong i=0UL; i<ring; i++ ) { /* room for the blocks, in memory before the clock starts */
      FD_TEST( (blocks[ i ].mem=aligned_alloc( 2UL<<20, RAW_MAX )) );
      madvise( blocks[ i ].mem, RAW_MAX, MADV_HUGEPAGE );
      memset( blocks[ i ].mem, 0, 4UL<<20 );
    }
  }
  if( receipts ) {
    ulong rec_sz, all_cnt = 0UL;
    judge->rec = map_file( receipts, "receipts.bin", &rec_sz );
    FD_TEST( (judge->first=calloc( slot_cnt, sizeof(ulong) )) );
    for( ulong i=0UL; i<slot_cnt; i++ ) { judge->first[ i ] = all_cnt; all_cnt += rows[ i ].txn_cnt; }
    FD_TEST( all_cnt*72UL<=rec_sz && (judge->seen=calloc( all_cnt+1UL, 1UL )) );
  }

#if !IS_UPSTREAM
  if( digest_out ) digest_init( slot_cnt, digest_show );
#else
  FD_TEST( !digest_out && !digest_show );
#endif

  config_build( work_dir, exec_cnt, vm_mode, jit_lib, jit_cnt, token, jit_store, paths, early, early_park, lt_early, rec_cnt, lim );
  fd_topo_t * topo = &config->topo;
#if !IS_UPSTREAM
  if( special     ) FD_TEST( fd_pod_insert_int( topo->props, "emberdancer.online_specialize", 1 ) );
  if( verify_mode ) FD_TEST( fd_pod_insert_int( topo->props, "emberdancer.verify", 1 ) );
  if( !lt_memo ) FD_TEST( !fd_pod_remove( topo->props, "lthash_memo"  ) );
  if( !lt_trees ) FD_TEST( !fd_pod_remove( topo->props, "lthash_trees" ) );
  if( !signers ) FD_TEST( !fd_pod_remove( topo->props, "signer_cache" ) );
#else
  (void)lt_memo; (void)lt_trees; (void)lt_early; (void)signers; (void)special;
#endif
  identity_write();
  initialize_accdb_fd            ( config );
  initialize_epoch_credits_fd    ( config );
  initialize_cost_tracker_fd     ( config );
  initialize_vote_stakes_fd      ( config );
  initialize_stake_delegations_fd( config );
  initialize_txncache_fd         ( config );
  initialize_store_fds           ( config );
  FD_TEST( !ftruncate( FD_ACCDB_FD_RW, 0L ) );
  no_mlock();
  workspaces_create( shmem_path );
  if( prefault ) {
    ulong tot = 0UL;
    for( ulong i=0UL; i<config->topo.wksp_cnt; i++ ) {
      fd_topo_wksp_t * wksp = &config->topo.workspaces[ i ];
      if( !wksp->wksp ) continue;
      ulong sz1 = wksp->page_cnt*wksp->page_sz;
      if( FD_UNLIKELY( madvise( wksp->wksp, sz1, MADV_POPULATE_WRITE ) ) ) FD_LOG_ERR(( "madvise(%s) failed (%i-%s)", wksp->name, errno, fd_io_strerror( errno ) ));
      tot += sz1;
    }
    FD_LOG_NOTICE(( "%lu MiB of workspaces are in memory", tot>>20 ));
  }
  if( touched ) pages_touch( touched );
  owner = getpid();
  if( FD_UNLIKELY( atexit( workspaces_unlink ) || atexit( childs_stop ) ) ) FD_LOG_ERR(( "atexit failed" ));

  /* Snapshot */

  void *  spad_mem = aligned_alloc( FD_SPAD_ALIGN, fd_ulong_align_up( fd_spad_footprint( 64UL<<20 ), FD_SPAD_ALIGN ) );
  fd_spad_t * spad = fd_spad_join( fd_spad_new( spad_mem, 64UL<<20 ) );
  FD_TEST( spad );
  fd_spad_push( spad );
  uchar const * bank_pb = map_file( pack, "bank.pb", &sz );
  static fd_exec_test_block_bank_t bb[ 1 ];
  FD_TEST( fd_pb_decode( &fd_exec_test_block_bank_desc, bb, bank_pb, sz, spad ) );
  FD_TEST( bb->slot==rows[ 0 ].slot && bb->parent_slot==rows[ 0 ].parent_slot );
  uchar const * bls = map_file( pack, "bls.bin", &sz );
  ulong         bls_cnt = sz/BLS_REC_SZ;

  fd_accdb_shmem_t * accdb_shmem = fd_accdb_shmem_join( fd_topo_obj_laddr( topo, fd_pod_query_ulong( topo->props, "accdb", ULONG_MAX ) ) );
  void *             accdb_mem   = aligned_alloc( fd_accdb_align(), fd_ulong_align_up( fd_accdb_footprint( config->firedancer.runtime.max_live_slots, 1 ), fd_accdb_align() ) );
  fd_accdb_t *       accdb       = fd_accdb_join( fd_accdb_new( accdb_mem, accdb_shmem, FD_ACCDB_FD_RW, 0UL, NULL, NULL, 0UL, 1 ) );
  FD_TEST( accdb );
  fd_accdb_fork_id_t accdb_root = fd_accdb_attach_child( accdb, (fd_accdb_fork_id_t){ .val = USHORT_MAX } );

  fd_banks_t * banks = fd_banks_join( fd_topo_obj_laddr( topo, fd_pod_query_ulong( topo->props, "banks", ULONG_MAX ) ) );
  FD_TEST( banks );
  fd_bank_t * bank = fd_banks_init_bank( banks );
  FD_TEST( bank && bank->idx==0UL );
  fd_stake_delegations_t * delegations = fd_banks_stake_delegations_root_query( banks );
  fd_stake_delegations_reset( delegations );
  accts_load   ( accdb, delegations, pack, rows[ slot_cnt-1UL ].accts_end, bb->parent_slot );
  features_load( accdb, accdb_root, &bb->features );
  if( cached ) accts_cache( accdb, accdb_root, pack, rows[ slot_cnt-1UL ].accts_end );
  epoch_schedule_read( accdb, accdb_root, &bank->f.epoch_schedule );
  fd_features_disable_all( &bank->f.features );
  fd_features_restore( &bank->f.features, accdb, accdb_root, bb->parent_slot, &bank->f.epoch_schedule );
  for( fd_feature_id_t const * id=fd_feature_iter_init(); !fd_feature_iter_done( id ); id=fd_feature_iter_next( id ) ) {
    int captured = 0;
    for( ulong i=0UL; i<bb->features.features_count; i++ ) captured |= fd_feature_id_query( bb->features.features[ i ] )==id;
    int restored = bank->f.features.f[ id->index ]<=bb->parent_slot;
    if( FD_UNLIKELY( captured!=restored ) ) FD_LOG_WARNING(( "feature %s: %s in the capture, %s in the restored bank", id->name, captured ? "active" : "inactive", restored ? "active" : "inactive" ));
  }

  fd_txncache_shmem_t * txncache_shmem = fd_txncache_shmem_join( fd_topo_obj_laddr( topo, fd_pod_query_ulong( topo->props, "txncache", ULONG_MAX ) ) );
  void *                txncache_mem   = aligned_alloc( fd_txncache_align(), fd_ulong_align_up( fd_txncache_footprint( config->firedancer.runtime.max_live_slots ), fd_txncache_align() ) );
  fd_txncache_t *       txncache       = fd_txncache_join( fd_txncache_new( txncache_mem, txncache_shmem, FD_TXNCACHE_FD ) );
  FD_TEST( txncache );
  fd_txncache_fork_id_t txncache_root = txncache_load( txncache, bb->blockhash_queue, bb->blockhash_queue_count );

  out_link_t manif[ 1 ] = { out_link( "snapin_manif" ) };
  fd_snapshot_manifest_t * manifest = out_buf( manif );
  manifest_fill( manifest, bb, bls, bls_cnt, accdb, accdb_root, txncache_root, archive_dir ? (ushort)shred_ver : blocks[ 0 ].shred_version );

  /* A manifest names the leader of its slot, the capture does not */
  FD_TEST( !fd_ssload_recover( manifest, banks, bank ) );
  void * stack_mem = aligned_alloc( fd_runtime_stack_align(), fd_ulong_align_up( fd_runtime_stack_footprint( 2048UL, 2048UL, 2048UL ), fd_runtime_stack_align() ) );
  fd_runtime_stack_t * stack = fd_runtime_stack_join( fd_runtime_stack_new( stack_mem, 2048UL, 2048UL, 2048UL, 1UL ) );
  FD_TEST( stack );
  fd_runtime_update_leaders( bank, stack );
  fd_pubkey_t const * leader = fd_epoch_leaders_get( fd_bank_epoch_leaders_query( bank, bank->f.epoch ), bank->f.slot );
  FD_TEST( leader );
  memcpy( manifest->leader_id, leader->uc, 32UL );

  /* Start the tiles and boot replay */

  ulong backt = fd_topo_find_tile( topo, "backt", 0UL );
  player_t pl[ 1 ] = {{ .repair = { out_link( "repair_out" ) } }};
  pl->store = fd_store_join( fd_topo_obj_laddr( topo, fd_pod_query_ulong( topo->props, "store", ULONG_MAX ) ) );
  FD_TEST( pl->store && fd_store_map_ljoin( pl->store, pl->store_map ) );
  ulong slot_in = fd_topo_find_tile_in_link( topo, &topo->tiles[ backt ], "replay_slot", 0UL );
  fd_topo_link_t const * slot_link = &topo->links[ topo->tiles[ backt ].in_link_id[ slot_in ] ];
  pl->slot_mcache = slot_link->mcache;
  pl->slot_mem    = topo->workspaces[ topo->objs[ slot_link->dcache_obj_id ].wksp_id ].wksp;
  pl->slot_fseq   = topo->tiles[ backt ].in_link_fseq[ slot_in ];
  fd_fseq_update( pl->slot_fseq, 0UL );

  fd_topo_link_t const * txn_link = &topo->links[ fd_topo_find_link( topo, "replay_out", 0UL ) ];
  pl->txn_mcache = txn_link->mcache;
  pl->txn_mem    = topo->workspaces[ topo->objs[ txn_link->dcache_obj_id ].wksp_id ].wksp;
  pl->slot0      = rows[ warm_cnt ].slot;
  pl->row_cnt    = slot_cnt;
  if( txn_out ) FD_TEST( (pl->txn_file=fopen( txn_out, "w" )) );
  if( line_out ) FD_TEST( (pl->timeline=fopen( line_out, "w" )) && !setvbuf( pl->timeline, NULL, _IOFBF, 4UL<<20 ) );

  topo_plan.main_cpu = pin_cpu( topo_plan.main_cpu, topo_plan.main_cpu_fallback );
  tiles_start( threads, sandbox );
#if !IS_UPSTREAM
  ulong wit_id = fd_pod_query_ulong( topo->props, "zk_execwit", ULONG_MAX );
  if( wit_id!=ULONG_MAX ) {
    fd_wavestate_t * ws = fd_wavestate_join( fd_topo_obj_laddr( topo, fd_pod_query_ulong( topo->props, "wavestate", ULONG_MAX ) ) );
    /* Writers share the execution budget. Do not inherit a CPU
       dedicated to checking, or force both onto the reader's CPU. */
    cpu_set_t saved;
    FD_TEST( !sched_getaffinity( 0, sizeof(saved), &saved ) );
    if( topo_plan.enabled ) FD_TEST( !sched_setaffinity( 0, sizeof(exec_pool), &exec_pool ) );
    fd_zk_execwit_start_db( fd_topo_obj_laddr( topo, wit_id ), accdb_shmem, ws, FD_ACCDB_FD_RW );
    FD_TEST( !sched_setaffinity( 0, sizeof(saved), &saved ) );
  }
#endif

  out_link_t genesi[ 1 ] = { out_link( "genesi_out" ) };
  fd_genesis_meta_t * meta = out_buf( genesi );
  memset( meta, 0, sizeof(*meta) );
  FD_TEST( fd_base58_decode_32( MAINNET_GENESIS_HASH, meta->genesis_hash.uc ) );
  meta->creation_time_seconds = FD_RUNTIME_GENESIS_CREATION_TIME_MAINNET;
  static uchar smem[ 1UL<<24 ] __attribute__((aligned(FD_SCRATCH_SMEM_ALIGN)));
  static ulong fmem[ 8 ];
  fd_scratch_attach( smem, fmem, sizeof(smem), 8UL );
  fd_genesis_options_t options = { .creation_time = meta->creation_time_seconds, .ticks_per_slot = 64UL, .target_tick_duration_micros = 6250UL,
                                   .faucet_balance = 1000000000UL, .vote_account_stake = 1000000000UL };
  options.identity_pubkey.uc[ 0 ] = 1; options.faucet_pubkey.uc[ 0 ] = 2; options.stake_pubkey.uc[ 0 ] = 3; options.vote_pubkey.uc[ 0 ] = 4;
  fd_scratch_push();
  meta->blob_sz = fd_genesis_create( meta+1, (1UL<<20), &options );
  FD_TEST( meta->blob_sz );
  fd_scratch_pop();
  out_publish( genesi, 0UL, sizeof(*meta)+meta->blob_sz, 0UL );
  out_publish( manif, fd_ssmsg_sig( FD_SSMSG_MANIFEST_FULL ), sizeof(fd_snapshot_manifest_t), 0UL );
  out_publish( manif, fd_ssmsg_sig( FD_SSMSG_DONE ), 0UL, 0UL );

  fd_replay_slot_completed_t const * boot = play_wait_completed( pl, NULL );
  FD_TEST( boot->slot==bb->parent_slot && !memcmp( boot->bank_hash.uc, bb->parent_bank_hash, 32UL ) );
  FD_LOG_NOTICE(( "booted at slot %lu", boot->slot ));

  /* A validator loads a snapshot for longer than any tile takes to start,
     but here a jit tile may still be reading its store. */
  long up_deadline = fd_log_wallclock()+(long)30e9;
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    if( !tile_wanted( &topo->tiles[ i ] ) ) continue;
    while( FD_VOLATILE_CONST( fd_metrics_tile( topo->tiles[ i ].metrics )[ FD_METRICS_GAUGE_TILE_STATE_OFF ] )!=FD_METRICS_ENUM_TILE_STATE_V_RUNNING_IDX ) {
      childs_check();
      if( FD_UNLIKELY( fd_log_wallclock()>up_deadline ) ) FD_LOG_ERR(( "tile %s:%lu did not start", topo->tiles[ i ].name, topo->tiles[ i ].kind_id ));
      FD_SPIN_PAUSE();
    }
  }

  if( chain!=ULONG_MAX ) {
    FD_TEST( !archive_dir && !dup && !receipts );
    chain_run( pl, blocks, slot_cnt, chain, ahead, bank, config->firedancer.runtime.max_live_slots );
#if !IS_UPSTREAM
    if( early ) early_report();
#endif
    if( met_out ) metrics_dump( met_out, 1.0/fd_tempo_tick_per_ns( NULL ) );
    childs_stop();
    workspaces_unlink();
    owner = 0;
    FD_LOG_NOTICE(( "pass" ));
    if( threads ) _exit( 0 );
    fd_halt();
    return 0;
  }

  /* Replay */

  /* A pair of pipes to the program that keeps the machine quiet: R before
     the clock, wait for its answer, D when the clock is off */
  int gate[ 2 ] = { -1, -1 };
  char const * gate_env = getenv( "RS_GATE" );
  if( gate_env ) FD_TEST( 2==sscanf( gate_env, "%d,%d", &gate[ 0 ], &gate[ 1 ] ) );
  long   tick0 = 0L, tick1 = 0L, raw0 = 0L, raw1 = 0L, read_ticks = 0L;
  static char const * const busy_name[ 4 ] = { "replay", "accdb", "execrp", "jit" };
  ulong  busy0[ 4 ] = { 0UL };
  long   part_ns[ 4 ] = { 0L }; /* of the blocks: before the first transaction, transactions, end of the block, largest end */
  FILE * slot_file = slot_out ? fopen( slot_out, "w" ) : NULL;
  static long slot_tick[ SLOT_MAX ];
  static double ms[ SLOT_MAX ];
#if !IS_UPSTREAM
  static ulong  held   [ SLOT_MAX ]; /* transactions on kept paths up to and with this slot */
  static long   held_at[ SLOT_MAX ];
#endif
  ulong const   good_cnt = dup ? slot_cnt-1UL : slot_cnt;
  ulong         sent     = 0UL;
  long          t0       = 0L;
  ulong         delay0   = childs_run_delay();
  long          t1       = 0L;
  ulong         exec0    = 0UL;
  ulong         replay0  = 0UL;
  ulong         run0     = 0UL;
  ulong         check0   = 0UL;
  ulong         txn_cnt  = 0UL;
  fd_sha256_t   sha[ 1 ];
  fd_sha256_init( fd_sha256_join( fd_sha256_new( sha ) ) );
  for( ulong done=0UL; done<good_cnt; done++ ) {
    if( done==warm_cnt ) {
      exec0   = tile_work( "execrp" );
      replay0 = tile_work( "replay" );
      run0    = early_run_work();
      check0  = early_check_work();
      if( gate_env ) { char c; FD_TEST( write( gate[ 1 ], "R", 1UL )==1L && read( gate[ 0 ], &c, 1UL )==1L ); delay0 = childs_run_delay(); }
      read_ticks = 0L;
      for( ulong i=0UL; i<4UL; i++ ) busy0[ i ] = tile_busy( busy_name[ i ] );
      raw0  = raw_ns();
      tick0 = fd_tickcount();
      t0    = fd_log_wallclock();
    }
    /* The judge's CPU is not part of the machine that is timed.  Only
       checking belongs there: blocks are read, unpacked and handed over
       on a CPU of the pool. */
    ulong const upto  = fd_ulong_min( done+ahead, done<warm_cnt ? warm_cnt : good_cnt );
    int   const moved = sent<upto && topo_plan.reader_cpu!=topo_plan.main_cpu;
    if( moved ) FD_TEST( pin_cpu( topo_plan.reader_cpu, -1 )==sched_getcpu() );
    while( sent<upto ) {
      if( archive_dir ) {
        long t = fd_tickcount();
        archive_next( archive, &blocks[ sent%ring ] );
        read_ticks += fd_tickcount()-t;
        FD_TEST( blocks[ sent%ring ].slot==rows[ sent ].slot && blocks[ sent%ring ].parent_slot==rows[ sent ].parent_slot );
      }
      play_block( pl, &blocks[ sent%ring ], &rows[ sent ].block_id, &rows[ sent ].parent_block_id, 0, 0UL );
      sent++;
    }
    if( moved ) pin_cpu( topo_plan.main_cpu, -1 );
    fd_replay_slot_completed_t const * msg = play_wait_completed( pl, &blocks[ done%ring ] );
    ulong msg_txn_cnt = msg->vote_success+msg->vote_failed+msg->nonvote_success+msg->nonvote_failed;
    if( done>=warm_cnt ) {
      long end_ns = msg->completion_time_nanos-msg->last_transaction_finished_nanos;
      part_ns[ 0 ] += msg->first_transaction_scheduled_nanos-msg->preparation_begin_nanos;
      part_ns[ 1 ] += msg->last_transaction_finished_nanos-msg->first_transaction_scheduled_nanos;
      part_ns[ 2 ] += end_ns;
      part_ns[ 3 ]  = fd_long_max( part_ns[ 3 ], end_ns );
    }
    if( FD_UNLIKELY( msg_txn_cnt!=rows[ done ].txn_cnt ) ) FD_LOG_ERR(( "slot %lu: %lu transactions, expected %lu", msg->slot, msg_txn_cnt, rows[ done ].txn_cnt ));
    fd_sha256_append( sha, msg->bank_hash.uc, 32UL );
    ms[ done ] = (double)( msg->completion_time_nanos-msg->preparation_begin_nanos )/1e6;
#if !IS_UPSTREAM
    if( paths ) {
      fd_exec_fission_shm_stats_t st[ 1 ];
      fd_exec_fission_shm_stats( fd_topo_obj_laddr( topo, fd_pod_query_ulong( topo->props, "fission", ULONG_MAX ) ), st );
      held   [ done ] = st->held;
      held_at[ done ] = fd_log_wallclock();
    }
#endif
    if( done>=warm_cnt ) txn_cnt += rows[ done ].txn_cnt;
    if( census && !( ( done+1UL )%census ) && done+1UL<good_cnt ) census_log( accdb, done+1UL );
    t1 = fd_log_wallclock();
    slot_tick[ done ] = tick1 = fd_tickcount();
    raw1 = raw_ns();
    if( FD_UNLIKELY( good_cnt>1024UL && !( (done+1UL)%1024UL ) ) )
      FD_LOG_NOTICE(( "%lu blocks, slot %lu, %.1f s, receipts compared %lu, different %lu", done+1UL, msg->slot, (double)( raw1-raw0 )/1e9, judge->cnt, judge->bad ));
    if( pl->timeline ) {
      timeline_t l = { .kind = 2U, .slot = msg->slot, .t = { fd_tickcount(), msg->first_fec_set_received_nanos, msg->preparation_begin_nanos, msg->first_transaction_scheduled_nanos,
                                                              msg->last_transaction_finished_nanos, msg->completion_time_nanos, t1 } };
      FD_TEST( 1UL==fwrite( &l, sizeof(l), 1UL, pl->timeline ) );
    }
  }
  ulong delay1 = childs_run_delay(); /* before the other processes go on */
  if( gate_env ) { FD_TEST( write( gate[ 1 ], "D", 1UL )==1L ); usleep( 300000 ); } /* the tiles stay until they have been looked at */
  fd_hash_t all;
  fd_sha256_fini( sha, all.uc );
  FD_TEST( !tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_TXN_PROCESSED_ALREADY_PROCESSED_OFF ) );

  if( dup ) {
    /* A copy */
    static block_t bad[ 1 ];
    int in_block = !strcmp( dup, "block" );
    FD_TEST( in_block || !strcmp( dup, "slot" ) );
    FD_TEST( slot_cnt>=2UL );
    block_t const * orig = &blocks[ slot_cnt-1UL ];
    block_add_copy( bad, orig, in_block ? orig : &blocks[ slot_cnt-2UL ] );
    fd_hash_t bad_id = { .ul = { orig->slot, 0xbadUL } };
    play_block( pl, bad, &bad_id, &rows[ slot_cnt-1UL ].parent_block_id, 0, 1UL );
    ulong sig;
    void const * msg = play_wait( pl, &sig, (long)60e9 );
    if( FD_UNLIKELY( sig!=REPLAY_SIG_SLOT_DEAD ) ) FD_LOG_ERR(( "a block with a transaction that was processed already was accepted" ));
    FD_TEST( ((fd_replay_slot_dead_t const *)msg)->slot==orig->slot );
    long deadline = fd_log_wallclock()+(long)5e9;
    while( tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_TXN_PROCESSED_ALREADY_PROCESSED_OFF )!=1UL ) FD_TEST( fd_log_wallclock()<deadline );

    /* The block as it was */
    play_block( pl, orig, &rows[ slot_cnt-1UL ].block_id, &rows[ slot_cnt-1UL ].parent_block_id, 1, 2UL );
    play_wait_completed( pl, orig );
    FD_LOG_NOTICE(( "slot %lu: rejected with a copy of a transaction (%s), accepted without", orig->slot, dup ));
  }

#if !IS_UPSTREAM
  if( wit_id!=ULONG_MAX ) {
    FD_TEST( fd_zk_execwit_flush() && fd_zk_execwit_written()==slot_cnt );
    FD_LOG_NOTICE(( "execwit: clock through file drain %.3f ms", (double)(fd_log_wallclock()-t0)/1e6 ));
    double rate = fd_tempo_tick_per_ns( NULL );
    FD_LOG_NOTICE(( "execwit: producer %.3f ns/tx, excluding ring waits %.3f ns/tx",
                    fd_zk_execwit_ticks_per_tx( 1 )/rate, fd_zk_execwit_ticks_per_tx( 0 )/rate ));
    /* Check against the original FEC payloads, independently of
       EXECWIT1. The archive ring may already have wrapped. */
    if( !archive_dir ) for( ulong i=0UL; i<slot_cnt; i++ ) {
      char name[64];
      FD_TEST( fd_cstr_printf_check( name, sizeof(name), NULL, "block-%lu.wire", rows[i].slot ) );
      ulong wire_sz, footer;
      uchar const * wire = map_file( getenv( "EMBERDANCER_ZK_EXECWIT_DIR" ), name, &wire_sz );
      FD_TEST( wire_sz>=8UL && !memcmp( wire, "SVMWIRE1", 8UL ) );
      uchar const * at = wire+8;
      block_entries( &blocks[i], NULL, 0UL, &footer, &at, wire+wire_sz );
      FD_TEST( at==wire+wire_sz && !munmap( (void *)wire, wire_sz ) );
    }
  }
#endif

  /* Report */

  usleep( 50000 ); /* metrics are written out in housekeeping */
#if !IS_UPSTREAM
  if( drain && strcmp( vm_mode, "interp" ) ) {
    ulong ctl_id = fd_pod_query_ulong( topo->props, "jitctl", ULONG_MAX );
    FD_TEST( ctl_id!=ULONG_MAX );
    fd_vm_jitcode_ctl_t * ctl = fd_topo_obj_laddr( topo, ctl_id );
    ulong last = ULONG_MAX;
    for( ulong same=0UL; same<5UL; ) {
      ulong marked  = fd_vm_jitcode_prewarm_waiting( ctl );
      ulong pending = (ulong)__atomic_load_n( &ctl->want_cnt, __ATOMIC_ACQUIRE );
      ulong now     = tile_metric( "jit", FD_METRICS_COUNTER_JIT_QUICK_COMPILED_OFF )+tile_metric( "jit", FD_METRICS_COUNTER_JIT_FULL_COMPILED_OFF )+layout_cnt();
      same = ( !marked && !pending && now==last ) ? same+1UL : 0UL;
      last = now;
      sleep( 1U );
    }
  }
#else
  (void)drain;
#endif
  childs_check(); /* replay does not need the jit tiles to go on */
  double ns_per_tick = 1.0/fd_tempo_tick_per_ns( NULL );
# define EXEC_MS( m ) ( (double)tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_##m##_OFF )*ns_per_tick/1e6 )
  FD_BASE58_ENCODE_32_BYTES( all.uc, all_b58 );
  ulong  n      = good_cnt-warm_cnt;
  double wall   = (double)( t1-t0 )/1e6;
  static double sorted[ SLOT_MAX ];
  memcpy( sorted, ms+warm_cnt, n*sizeof(double) );
  qsort( sorted, n, sizeof(double), cmp_double );
  FD_LOG_NOTICE(( "result: execrp %lu vm %s jit %lu token %d ahead %lu slots %lu txns %lu wall_ms %.1f txn_per_s %.0f slot_ms_p50 %.2f slot_ms_p99 %.2f hashes %s",
                  exec_cnt, vm_mode, strcmp( vm_mode, "interp" ) ? jit_cnt : 0UL, token, ahead, n, txn_cnt, wall, (double)txn_cnt/( wall/1e3 ), sorted[ n/2UL ], sorted[ (n*99UL)/100UL ], all_b58 ));
  double ms_per_tick = ( (double)( raw1-raw0 )/1e6 )/(double)( tick1-tick0 );
  FD_LOG_NOTICE(( "clock: raw_ms %.3f ticks %ld reading_ms %.3f", (double)( raw1-raw0 )/1e6, tick1-tick0, (double)read_ticks*ms_per_tick ));
  {
    FD_LOG_NOTICE(( "blocks, ms summed: begin %.2f transactions %.2f end %.2f largest_end %.2f", (double)part_ns[ 0 ]/1e6, (double)part_ns[ 1 ]/1e6, (double)part_ns[ 2 ]/1e6, (double)part_ns[ 3 ]/1e6 ));
    FD_LOG_NOTICE(( "busy, ms summed over the tiles of a kind: replay %.1f accdb %.1f execrp %.1f jit %.1f",
                    (double)( tile_busy( "replay" )-busy0[ 0 ] )*ms_per_tick, (double)( tile_busy( "accdb" )-busy0[ 1 ] )*ms_per_tick,
                    (double)( tile_busy( "execrp" )-busy0[ 2 ] )*ms_per_tick, (double)( tile_busy( "jit" )-busy0[ 3 ] )*ms_per_tick ));
  }
  if( slot_file ) {
    for( ulong i=0UL; i<good_cnt; i++ ) fprintf( slot_file, "%lu %.4f %.4f\n", rows[ i ].slot, (double)( slot_tick[ i ]-tick0 )*ms_per_tick, ms[ i ] );
    FD_TEST( !fclose( slot_file ) );
  }
  FD_LOG_NOTICE(( "stages, all %lu slots, summed over execrp tiles: load_ms %.1f exec_ms %.1f commit_ms %.1f vm_setup_ms %.1f vm_commit_ms %.1f cpi_setup_ms %.1f cpi_commit_ms %.1f vm_run_ms %.1f",
                  slot_cnt, EXEC_MS( TXN_REGIME_DURATION_NANOS_LOAD ), EXEC_MS( TXN_REGIME_DURATION_NANOS_EXECUTE ), EXEC_MS( TXN_REGIME_DURATION_NANOS_COMMIT ),
                  EXEC_MS( VM_REGIME_DURATION_NANOS_SETUP ), EXEC_MS( VM_REGIME_DURATION_NANOS_COMMIT ), EXEC_MS( VM_REGIME_DURATION_NANOS_SETUP_CPI ),
                  EXEC_MS( VM_REGIME_DURATION_NANOS_COMMIT_CPI ), EXEC_MS( VM_REGIME_DURATION_NANOS_INTERPRETER ) ));
#if !IS_UPSTREAM
# define TASK( t ) tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_TASK_PROCESSED_##t##_OFF ), EXEC_MS( TASK_DURATION_NANOS_##t )
  FD_LOG_NOTICE(( "tasks, all %lu slots, number and ms summed over execrp tiles: txn %lu %.1f sigverify %lu %.1f poh %lu %.1f lthash_sub %lu %.1f lthash_add %lu %.1f cert %lu %.1f rewards %lu %.1f",
                  slot_cnt, TASK( TXN_EXEC ), TASK( TXN_SIGVERIFY ), TASK( POH_HASH ), TASK( LTHASH_SUB ), TASK( LTHASH_ADD ), TASK( CERT_VERIFY ), TASK( REWARDS ) ));
# undef TASK
  FD_LOG_NOTICE(( "chains: %lu transactions given to a tile that still executed what they wait for, %lu came too late for that",
                  tile_metric( "replay", FD_METRICS_COUNTER_REPLAY_SCHED_TXN_CHAINED_OFF ), tile_metric( "replay", FD_METRICS_COUNTER_REPLAY_SCHED_TXN_CHAIN_MISSED_OFF ) ));
  FD_LOG_NOTICE(( "parsing: %lu slices, %lu cut short because an execution tile had reported something",
                  tile_metric( "replay", FD_METRICS_COUNTER_REPLAY_FEC_PARSE_SLICED_OFF ), tile_metric( "replay", FD_METRICS_COUNTER_REPLAY_FEC_PARSE_YIELDED_OFF ) ));
  FD_LOG_NOTICE(( "lthash batches: %lu accounts hashed, %lu MiB, %lu remembered; %lu hashed early, %lu of them taken back",
                  tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_OOB_LTHASH_ACCOUNT_HASHED_OFF ), tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_OOB_LTHASH_HASHED_BYTES_OFF )>>20,
                  tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_OOB_LTHASH_ACCOUNT_REMEMBERED_OFF ),
                  tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_OOB_LTHASH_ACCOUNT_EARLY_HASHED_OFF ), tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_OOB_LTHASH_ACCOUNT_EARLY_UNDONE_OFF ) ));
#endif
  double task_ms  = (double)( tile_work( "execrp" )-exec0  )*ns_per_tick/1e6;
  double run_ms   = early==3 ? 0.0 : (double)( early_run_work()-run0 )*ns_per_tick/1e6; /* those in their own turn are part of a task */
  double check_ms = (double)( early_check_work()   -check0 )*ns_per_tick/1e6;
  FD_LOG_NOTICE(( "work: execrp %.1f of %.1f ms on all tiles together, replay %.1f ms", task_ms+run_ms+check_ms, (double)exec_cnt*wall,
                  (double)( tile_work( "replay" )-replay0 )*ns_per_tick/1e6 ));
  FD_LOG_NOTICE(( "work of execrp, ms: tasks %.1f early runs %.1f looking for them %.1f", task_ms, run_ms, check_ms ));
  double delay_ms = (double)( delay1-delay0 )/1e6;
  if( FD_UNLIKELY( delay_ms>0.02*wall ) ) FD_LOG_WARNING(( "an execution tile waited %.0f ms for its CPU: other processes run there, and these times are not to be used", delay_ms ));
  else                                    FD_LOG_NOTICE (( "execution tiles waited at most %.1f ms for their CPUs", delay_ms ));
  play_txns( pl );
  if( judge->rec ) {
    ulong all_cnt = judge->first[ slot_cnt-1UL ]+rows[ slot_cnt-1UL ].txn_cnt;
    FD_LOG_NOTICE(( "receipts: %lu of %lu compared, %lu different, %lu messages missed", judge->cnt, all_cnt, judge->bad, pl->txn_lost ));
    if( FD_UNLIKELY( !rest_ok && ( judge->bad || judge->cnt!=all_cnt ) ) ) FD_LOG_ERR(( "receipts are not all equal" ));
  }
#if !IS_UPSTREAM
  if( digest_out ) digest_write( digest_out );
#endif
  if( pl->txn_file ) FD_TEST( !fclose( pl->txn_file ) );
  if( pl->timeline ) FD_TEST( !fclose( pl->timeline ) );
  if( met_out ) metrics_dump( met_out, ns_per_tick );
  if( pl->stage.cnt ) {
    double us = ns_per_tick/1e3/(double)pl->stage.cnt;
    FD_LOG_NOTICE(( "mean us of %lu transactions: wait %.1f handover %.1f load %.1f check %.1f exec %.1f commit %.1f (%lu messages missed)",
                    pl->stage.cnt, (double)pl->stage.wait*us, (double)pl->stage.handover*us, (double)pl->stage.load*us, (double)pl->stage.check*us,
                    (double)pl->stage.exec*us, (double)pl->stage.commit*us, pl->txn_lost ));
  }
#if !IS_UPSTREAM
  FD_LOG_NOTICE(( "derived addresses: %lu from the tile's own table, %lu from the shared one, %lu computed",
                  tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_PDA_REMEMBERED_OFF ), tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_PDA_SHARED_OFF ),
                  tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_PDA_DERIVED_OFF ) ));
#endif
  /* A spilled program is loaded again and interpreted at every use */
  ulong spilled = 0UL;
  for( ulong i=0UL; i<FD_METRICS_ENUM_PROGCACHE_CLASS_CNT; i++ ) spilled += tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_PROGCACHE_SPILLED_OFF+i );
  FD_LOG_NOTICE(( "program cache: %lu lookups, %lu misses, %lu loads in %.1f ms, %lu spilled",
                  tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_PROGCACHE_LOOKED_UP_OFF ), tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_PROGCACHE_MISS_OFF ),
                  tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_PROGCACHE_LOADED_OFF ), EXEC_MS( PROGCACHE_LOAD_DURATION_NANOS ), spilled ));
# define ACCDB_CLASSES( m ) tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_ACCOUNT_##m##_OFF     )+tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_ACCOUNT_##m##_OFF+1UL )+ \
                            tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_ACCOUNT_##m##_OFF+2UL )+tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_ACCOUNT_##m##_OFF+3UL )+ \
                            tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_ACCOUNT_##m##_OFF+4UL )+tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_ACCOUNT_##m##_OFF+5UL ), \
                            tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_ACCOUNT_##m##_OFF+6UL ),tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_ACCOUNT_##m##_OFF+7UL )
  FD_LOG_NOTICE(( "accounts database, execrp tiles, accounts up to 128 KiB/1 MiB/10 MiB: missed %lu/%lu/%lu evicted dirty %lu/%lu/%lu; read %lu times %lu MiB %.1f ms, wrote %lu times %lu MiB %.1f ms, waited for a load %lu times, copied %lu MiB",
                  ACCDB_CLASSES( CACHE_MISSED ), ACCDB_CLASSES( EVICTED ),
                  tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_DISK_READ_OFF ),    tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_DISK_READ_BYTES_OFF    )>>20,
                  (double)tile_metric( "execrp", FD_METRICS_HISTOGRAM_EXECRP_ACCDB_DISK_READ_DURATION_NANOS_OFF +FD_HISTF_BUCKET_CNT )/1e6,
                  tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_DISK_WRITTEN_OFF ), tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_DISK_WRITTEN_BYTES_OFF )>>20,
                  (double)tile_metric( "execrp", FD_METRICS_HISTOGRAM_EXECRP_ACCDB_DISK_WRITE_DURATION_NANOS_OFF+FD_HISTF_BUCKET_CNT )/1e6,
                  tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_ACCOUNT_WAITED_OFF ), tile_metric( "execrp", FD_METRICS_COUNTER_EXECRP_ACCDB_COPIED_BYTES_OFF )>>20 ));
# undef ACCDB_CLASSES
  census_log( accdb, good_cnt );
#if !IS_UPSTREAM
  if( strcmp( vm_mode, "interp" ) ) {
    ulong const volatile * jit = fd_metrics_tile( topo->tiles[ fd_topo_find_tile( topo, "jit", 0UL ) ].metrics ); /* each jit tile reports the work of all */
    ulong compiled = jit[ FD_METRICS_COUNTER_JIT_QUICK_COMPILED_OFF ]+jit[ FD_METRICS_COUNTER_JIT_FULL_COMPILED_OFF ];
    ulong loaded   = jit[ FD_METRICS_COUNTER_JIT_STORE_LOADED_OFF ];
    FD_LOG_NOTICE(( "jit: %lu compiles, %lu from the store, %lu rejected, %lu evicted, %lu MiB", compiled, loaded, jit[ FD_METRICS_COUNTER_JIT_REJECTED_OFF ],
                    jit[ FD_METRICS_COUNTER_JIT_EVICTED_OFF ], jit[ FD_METRICS_GAUGE_JIT_CODE_USED_BYTES_OFF ]>>20 ));
    FD_LOG_NOTICE(( "jit: %lu programs laid out by the calls before their first compile, %lu compiled a second time, %lu noted calls lost, %lu programs pending; "
                    "interpreted %lu calls of %.1f million units without native code, %lu of %.1f million to note their blocks",
                    jit[ FD_METRICS_COUNTER_JIT_LAYOUT_APPLIED_OFF ], jit[ FD_METRICS_COUNTER_JIT_SECOND_COMPILED_OFF ], jit[ FD_METRICS_COUNTER_JIT_NOTED_CALL_DROPPED_OFF ],
                    jit[ FD_METRICS_GAUGE_JIT_PROGRAM_PENDING_OFF ], jit[ FD_METRICS_COUNTER_JIT_CALL_INTERPRETED_OFF ], (double)jit[ FD_METRICS_COUNTER_JIT_COMPUTE_UNIT_INTERPRETED_OFF ]/1e6,
                    jit[ FD_METRICS_COUNTER_JIT_CALL_SAMPLED_OFF ], (double)jit[ FD_METRICS_COUNTER_JIT_COMPUTE_UNIT_SAMPLED_OFF ]/1e6 ));
    FD_TEST( compiled || loaded );
    ulong jc_id = fd_pod_query_ulong( topo->props, "jitcode", ULONG_MAX );
    if( jc_id!=ULONG_MAX ) {
      fd_vm_jitcode_t const * jc = fd_topo_obj_laddr( topo, jc_id );
      if( jc && ( jc->stats.spec_compiles || jc->stats.spec_refused ) ) {
        FD_LOG_NOTICE(( "jit online venue specialization: %lu published (%lu fast_prefix, %lu kinds), %lu refused",
                        jc->stats.spec_compiles, jc->stats.spec_fast_prefix, jc->stats.spec_kinds, jc->stats.spec_refused ));
      }
    }
    native_check();
  }

  if( paths ) {
    fd_exec_fission_shm_stats_t st[ 1 ];
    fd_exec_fission_shm_stats( fd_topo_obj_laddr( topo, fd_pod_query_ulong( topo->props, "fission", ULONG_MAX ) ), st );
    FD_LOG_NOTICE(( "kept paths: %lu chains, %lu transactions on paths (%lu with a nonce), %lu executed in full in a chain, %lu left to the ordinary executor; %lu paths recorded in %.1f ms, %lu confirmed, %lu attempts given up, renewed %lu times",
                    st->chains, st->held, st->nonce, st->full, st->left, st->recorded, (double)st->record_ns/1e6, st->published, st->given_up, st->renewed ));
    /* How soon they are in use: the first one, and half as many per slot as in the second half of the run */
    ulong first = warm_cnt;
    while( first<good_cnt && !held[ first ] ) first++;
    if( FD_LIKELY( n>=40UL && first<good_cnt ) ) {
      ulong  mid  = warm_cnt+n/2UL;
      double rate = (double)( held[ good_cnt-1UL ]-held[ mid ] )/(double)( good_cnt-1UL-mid );
      ulong  half = first;
      while( half+5UL<mid && (double)( held[ half+5UL ]-held[ half ] )<2.5*rate ) half++;
      FD_LOG_NOTICE(( "kept paths: first used in slot %lu, %.0f ms after the start; from slot %lu, %.0f ms after the start, on at least half as often as later (%.0f transactions per slot)",
                      first-warm_cnt+1UL, (double)( held_at[ first ]-t0 )/1e6, half-warm_cnt+1UL, (double)( held_at[ half ]-t0 )/1e6, rate ));
    }
    if( FD_UNLIKELY( slot_cnt>=120UL && !st->held ) ) FD_LOG_NOTICE(( "kept paths: no transaction of these blocks fitted one" ));
  }

  if( early ) early_report();

  if( threads ) { /* counted in the memory of the execution tiles */
    fd_exec_conveyor_stats_t st[ 1 ];
    fd_exec_conveyor_get_stats( st );
    FD_LOG_NOTICE(( "direct token instructions: %lu SPL Token, %lu Token-2022, %lu that open, close or sync accounts; %lu left to the program",
                    st->token_fastpath_spl_hits, st->token_fastpath_t22_hits, st->token_fastpath_lifecycle_hits, st->token_fastpath_fallbacks ));
    FD_TEST( !!token==!!st->token_fastpath_spl_hits );
  }
#endif

  childs_stop();
  pages_report( touched );
  workspaces_unlink();
  owner = 0;
  FD_LOG_NOTICE(( "pass" ));
  if( threads ) _exit( 0 ); /* the tiles do not return */
  fd_halt();
  return 0;
}
