#ifndef HEADER_fd_src_flamenco_accdb_fd_accdb_wal_h
#define HEADER_fd_src_flamenco_accdb_fd_accdb_wal_h

/* fd_accdb_wal: DDR5 RAM-Resident Hot Working-Set Arena + Append-Only
   Cryptographic Sequential Slot Delta-WAL ("EMBWAL01").

   Eliminates random 4 KiB NVMe write amplification during Solana transaction
   execution:
     1. Hot Working-Set Arena: Hugepage-friendly (MADV_HUGEPAGE) flat DDR5
        account payload arena indexed by a 128-byte cache-line-aligned
        open-addressed hash table with per-record optimistic seqlocks for
        wait-free O(1) reader lookups and O(1) per-slot dirty deduplication
        (a hot DeFi pool mutated 5,000 times inside one slot incurs ZERO disk
        I/O during execution and emits ONE final delta record at slot freeze).
     2. Sequential Slot Delta-WAL ("EMBWAL01"): At slot commit/freeze, packs
        all deduplicated dirty accounts of the slot into one contiguous
        4096-byte page-aligned sequential frame carrying (slot, parent_slot,
        dirty_count, bank_hash, lthash_delta_tag), chained cryptographically
        to the previous frame's BLAKE3-256 MAC and sealed with a BLAKE3-256
        frame MAC streamed via sequential writev / O_APPEND (~200 MB/s
        sequential = 1,000,000 account updates/sec on a single NVMe drive).
     3. Deterministic Crash/Truncation Recovery & Checkpoint Compaction:
        fd_accdb_wal_recover() verifies every frame's chained BLAKE3-256 MAC,
        truncates incomplete power-loss torn tails cleanly back to the last
        verified slot boundary, hard-rejects any in-frame bit-flip or chain
        tampering (FD_ACCDB_WAL_ERR_CORRUPT), and fd_accdb_wal_compact()
        atomically rotates the WAL into a single compacted checkpoint frame. */

#include "fd_accdb_base.h"

#define FD_ACCDB_WAL_MAGIC             (0x31304c4157424d45UL) /* "EMBWAL01" LE */
#define FD_ACCDB_WAL_VERSION           (1U)
#define FD_ACCDB_WAL_PAGE_SZ           (4096UL)

#define FD_ACCDB_WAL_FRAME_DELTA       (1U << 0)
#define FD_ACCDB_WAL_FRAME_CHECKPOINT  (1U << 1)

#define FD_ACCDB_WAL_SUCCESS           ( 0)
#define FD_ACCDB_WAL_ERR_ARGS          (-1)
#define FD_ACCDB_WAL_ERR_NOMEM         (-2)
#define FD_ACCDB_WAL_ERR_FULL          (-3)
#define FD_ACCDB_WAL_ERR_NOT_FOUND     (-4)
#define FD_ACCDB_WAL_ERR_IO            (-5)
#define FD_ACCDB_WAL_ERR_CORRUPT       (-6)

/* 128-byte on-disk frame header at the start of every 4096B-aligned EMBWAL01 frame */
struct __attribute__((aligned(64))) fd_accdb_wal_frame_hdr {
  ulong magic;                /* FD_ACCDB_WAL_MAGIC ("EMBWAL01") */
  uint  version;              /* FD_ACCDB_WAL_VERSION */
  uint  flags;                /* FD_ACCDB_WAL_FRAME_{DELTA,CHECKPOINT} */
  ulong frame_seq;            /* Monotonic 1-based WAL frame sequence */
  ulong slot;                 /* Committed Solana slot */
  ulong parent_slot;          /* Parent slot */
  uint  dirty_count;          /* Deduplicated dirty account records in frame */
  uint  header_bytes;         /* sizeof(fd_accdb_wal_frame_hdr_t) == 128 */
  ulong payload_bytes;        /* Byte length of packed dirty account records */
  ulong total_frame_bytes;    /* 4096B-aligned total frame bytes incl. MAC + pad */
  uchar bank_hash[32];        /* Committed 32B Solana bank hash */
  uchar lthash_delta_tag[32]; /* 32B cryptographic tag / digest of slot LtHash delta */
};
typedef struct fd_accdb_wal_frame_hdr fd_accdb_wal_frame_hdr_t;

FD_STATIC_ASSERT( sizeof(fd_accdb_wal_frame_hdr_t) == 128UL, fd_accdb_wal_frame_hdr_sz );

/* 88-byte packed dirty account entry header followed by data[data_len] + 0..7 zero pad */
struct fd_accdb_wal_entry_hdr {
  uchar pubkey[32];
  uchar owner[32];
  ulong lamports;
  ulong slot_ver;
  uint  data_len;
  uchar executable;
  uchar _pad[3];
};
typedef struct fd_accdb_wal_entry_hdr fd_accdb_wal_entry_hdr_t;

FD_STATIC_ASSERT( sizeof(fd_accdb_wal_entry_hdr_t) == 88UL, fd_accdb_wal_entry_hdr_sz );

struct fd_accdb_wal_cfg {
  char const * wal_path;       /* Path to sequential WAL file */
  ulong        max_accounts;   /* Hash-table capacity (rounded to power of 2, default 262144) */
  ulong        arena_bytes;    /* DDR5 hot payload arena size (default 256 MiB) */
  ulong        stage_bytes;    /* Pre-allocated sequential WAL staging buffer (default 32 MiB) */
  int          sync_on_commit; /* If non-zero, fdatasync/fsync after sequential writev */
  int          truncate_new;   /* If non-zero, start a fresh empty WAL file */
};
typedef struct fd_accdb_wal_cfg fd_accdb_wal_cfg_t;

/* Read-only snapshot view returned by O(1) lock-free lookup */
struct fd_accdb_wal_view {
  uchar         owner[32];
  ulong         lamports;
  ulong         slot_ver;
  uchar const * data;
  uint          data_len;
  uchar         executable;
};
typedef struct fd_accdb_wal_view fd_accdb_wal_view_t;

struct fd_accdb_wal_recover_info {
  ulong frames_verified;
  ulong records_replayed;
  ulong last_slot;
  ulong last_parent_slot;
  uchar last_bank_hash[32];
  uchar last_lthash_tag[32];
  uchar tip_frame_mac[32];
  int   torn_tail_truncated;
  ulong truncated_bytes;
};
typedef struct fd_accdb_wal_recover_info fd_accdb_wal_recover_info_t;

struct fd_accdb_wal_stats {
  ulong live_accounts;
  ulong arena_used_bytes;
  ulong arena_cap_bytes;
  ulong total_upserts;
  ulong in_slot_dedup_hits;
  ulong frames_committed;
  ulong wal_bytes_written;
  ulong compactions;
};
typedef struct fd_accdb_wal_stats fd_accdb_wal_stats_t;

struct fd_accdb_wal;
typedef struct fd_accdb_wal fd_accdb_wal_t;

FD_PROTOTYPES_BEGIN

/* Create and initialize DDR5 RAM-resident hot working-set arena + sequential WAL. */
int
fd_accdb_wal_open( fd_accdb_wal_cfg_t const * cfg,
                   fd_accdb_wal_t **          out_db );

/* Flush/close WAL descriptor and unmap hugepage DDR5 arena. */
void
fd_accdb_wal_close( fd_accdb_wal_t * db );

/* Replay an existing EMBWAL01 log from offset 0 into db's RAM-resident arena:
   - Verifies chained BLAKE3-256 MAC on every committed frame.
   - Cleanly truncates incomplete EOF torn-tail frames from power-loss crashes.
   - Returns FD_ACCDB_WAL_ERR_CORRUPT on any bit-flip, header tampering, or
     broken frame MAC chain. */
int
fd_accdb_wal_recover( fd_accdb_wal_t *              db,
                      fd_accdb_wal_recover_info_t * opt_info );

/* Mutate or insert an account purely in the DDR5 hot working-set arena
   (ZERO SSD writes during slot execution; O(1) per-slot dirty deduplication).
   Setting lamports == 0 records a Solana zero-lamport deletion tombstone for
   the current slot's delta frame. */
int
fd_accdb_wal_upsert( fd_accdb_wal_t * db,
                     ulong            slot,
                     void const *     pubkey32,
                     void const *     owner32,
                     ulong            lamports,
                     uchar            executable,
                     void const *     data,
                     uint             data_len );

/* Wait-free O(1) optimistic-seqlock lookup from the DDR5 hot arena.
   Copies metadata into *out_view (pointing out_view->data directly into the
   arena when opt_data_buf == NULL, or copying up to data_buf_cap bytes into
   opt_data_buf under the seqlock for concurrent writer safety).
   Returns FD_ACCDB_WAL_SUCCESS (0) or FD_ACCDB_WAL_ERR_NOT_FOUND. */
int
fd_accdb_wal_get( fd_accdb_wal_t const * db,
                  void const *           pubkey32,
                  fd_accdb_wal_view_t *  out_view,
                  void *                 opt_data_buf,
                  uint                   data_buf_cap );

/* Commit/freeze the current slot: streams one contiguous 4096B-aligned
   EMBWAL01 frame containing all deduplicated dirty accounts + chained
   BLAKE3-256 MAC via sequential writev, advances the chain MAC, and resets
   the per-slot dirty list in O(1).  If out_frame_bytes != NULL, stores the
   total sequential bytes written. */
int
fd_accdb_wal_commit_slot( fd_accdb_wal_t * db,
                          ulong            slot,
                          ulong            parent_slot,
                          void const *     bank_hash32,
                          void const *     lthash_delta_tag32,
                          ulong *          opt_out_frame_bytes );

/* Background checkpoint compaction: writes all live non-zero-lamport hot
   accounts into a fresh single-frame compacted EMBWAL01 checkpoint file,
   fsyncs, and atomically replaces the active WAL via rename(). */
int
fd_accdb_wal_compact( fd_accdb_wal_t * db,
                      ulong            checkpoint_slot,
                      ulong            parent_slot,
                      void const *     bank_hash32,
                      void const *     lthash_delta_tag32 );

/* Snapshot live memory & sequential WAL throughput counters. */
void
fd_accdb_wal_get_stats( fd_accdb_wal_t const * db,
                        fd_accdb_wal_stats_t * out_stats );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_accdb_fd_accdb_wal_h */
