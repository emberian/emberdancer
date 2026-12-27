#ifndef HEADER_fd_src_flamenco_runtime_fd_zk_execwit_h
#define HEADER_fd_src_flamenco_runtime_fd_zk_execwit_h

#include "../fd_flamenco_base.h"
#include "../accdb/fd_accdb.h"
#include "../../disco/fd_txn_p.h"

/* EXECWIT1. Little endian, all offsets in bytes from file start.
   Read the 96 byte header, the tx_cnt contiguous 64 byte tx records
   in ledger order and two arrays of system account transitions.
   Apply pre[], tx[0..tx_cnt), post[] in this order. Each transaction
   references acct_cnt contiguous account records in resolved message
   order followed by dependencies, cpi_cnt contiguous CPI records and
   exactly wire_len bytes of signed payload (no length prefix here).
   All tables and state headers are 8-aligned. Offsets can alias.
   Final 8 bytes are fd_hash(0,file,file_sz-8), little endian.
   The state header is followed immediately by data_len bytes.
   Zero lamports means absent (zero length, owner and executable).
   A repeated state offset means an identity transition. WaveState
   versions are rec->ver without lock bits. UINT_MAX denotes a private
   or database image. Version 0 denotes an unversioned image, for
   which the file-local state offset supplies identity. No pointers,
   native bitfields or cache line indices are part of the format.

   The last SYSVAR rows of pre[] give the slot's cached sysvars as
   seen at transaction start. The Instructions sysvar is synthesized
   from the message. PD rows hold the upgradeable loader's ProgramData
   account (deployment slot at data+4, ELF at data+45). For a legacy
   loader the ELF starts at data+0 of the executable account. ELF
   e_flags at offset 48 gives the sBPF version.

   Features reflect the effective runtime. Bits 0..2 are always on in
   this runtime. Bit 3 enables r3..r5 for non-deprecated loaders. Bit 4
   denotes v0 frame gaps (off). Bit 5 enables direct account pointers
   in the serialized input. Readers should reject unknown bits. */

typedef struct {
  char  magic[8];     /*  0 "EXECWIT1" */
  ulong slot;         /*  8 */
  ulong parent_slot;  /* 16 */
  ulong tx_cnt;       /* 24 */
  ulong tx_off;       /* 32 */
  ulong pre_cnt;      /* 40 */
  ulong pre_off;      /* 48 */
  ulong post_cnt;     /* 56 */
  ulong post_off;     /* 64 */
  ulong file_sz;      /* 72 */
  ulong dropped;      /* 80 must be zero */
  ulong flags;        /* 88 bit 0 CPI capture requested */
} fd_zk_execwit_hdr_t;

typedef struct {
  ulong tx_idx;       /*  0 zero based */
  int   status;       /*  8 signed runtime transaction error */
  uint  features;     /* 12 bits 0 VAS adjustment, 1 direct mapping, 2 instruction data in r2 */
  ulong fee_lamports; /* 16 execution + priority */
  ulong cu_consumed;  /* 24 */
  ulong wire_off;     /* 32 */
  ulong acct_off;     /* 40 */
  ulong cpi_off;      /* 48 */
  ushort wire_len;    /* 56 */
  ushort acct_cnt;    /* 58 */
  ushort cpi_cnt;     /* 60 */
  ushort resolved;    /* 62 number of message accounts */
} fd_zk_execwit_tx_t;

#define FD_ZK_EXECWIT_SIGNER    (1U)
#define FD_ZK_EXECWIT_WRITABLE  (2U)
#define FD_ZK_EXECWIT_ALT       (4U)
#define FD_ZK_EXECWIT_PD        (8U)
#define FD_ZK_EXECWIT_SYSTEM   (16U)
#define FD_ZK_EXECWIT_SYSVAR   (32U)

typedef struct {
  uchar key[32];      /*  0 */
  uint  flags;        /* 32 FD_ZK_EXECWIT_* */
  uint  rec_id;       /* 36 */
  ulong ver_before;   /* 40 */
  ulong ver_after;    /* 48 */
  ulong before;       /* 56 state offset */
  ulong after;        /* 64 state offset */
} fd_zk_execwit_acct_t;

typedef struct {
  ulong lamports;     /*  0 */
  uchar owner[32];    /*  8 */
  uint  data_len;     /* 40 */
  uint  executable;   /* 44 0 or 1 */
} fd_zk_execwit_state_t;

typedef struct {
  ulong caller_inv_idx;  /*  0 runtime instruction trace index */
  uchar callee[32];      /*  8 */
  ulong r0;              /* 40 */
  ulong cu_before;       /* 48 immediately before callee */
  ulong cu_after;        /* 56 immediately after callee */
} fd_zk_execwit_cpi_t;

FD_STATIC_ASSERT( sizeof(fd_zk_execwit_hdr_t  )==96UL, execwit_hdr   );
FD_STATIC_ASSERT( sizeof(fd_zk_execwit_tx_t   )==64UL, execwit_tx    );
FD_STATIC_ASSERT( sizeof(fd_zk_execwit_acct_t )==72UL, execwit_acct  );
FD_STATIC_ASSERT( sizeof(fd_zk_execwit_state_t)==48UL, execwit_state );
FD_STATIC_ASSERT( sizeof(fd_zk_execwit_cpi_t  )==64UL, execwit_cpi   );

struct fd_txn_in;
struct fd_txn_out;
struct fd_runtime;
struct fd_wavestate;
struct fd_zk_execwit;
typedef struct fd_zk_execwit fd_zk_execwit_t;
typedef struct fd_zk_execwit_msg fd_zk_execwit_msg_t;

FD_PROTOTYPES_BEGIN
extern fd_zk_execwit_t * fd_zk_execwit;
extern int fd_zk_execwit_cpi_enabled;

ulong fd_zk_execwit_footprint( void );
void * fd_zk_execwit_new( void * mem );
void fd_zk_execwit_attach( void * mem );
void fd_zk_execwit_start( void * mem, fd_accdb_t * writer );
void fd_zk_execwit_start_db( void * mem, fd_accdb_shmem_t * shmem, struct fd_wavestate * ws, int fd );
ulong fd_zk_execwit_written( void );
double fd_zk_execwit_ticks_per_tx( int include_wait );
void fd_zk_execwit_local( void );
int  fd_zk_execwit_flush( void );
void fd_zk_execwit_begin( fd_bank_t * bank );
void fd_zk_execwit_sysvars( fd_bank_t * bank, fd_accdb_t * db );
void fd_zk_execwit_phase( fd_bank_t * bank, int phase );
void fd_zk_execwit_end( fd_bank_t * bank );
void fd_zk_execwit_incomplete( fd_bank_t * bank );
void fd_zk_execwit_abort( fd_bank_t * bank );

fd_zk_execwit_msg_t *
fd_zk_execwit_pre( struct fd_runtime * rt, fd_bank_t * bank,
                   struct fd_txn_in const * in, struct fd_txn_out * out );
void
fd_zk_execwit_post( fd_zk_execwit_msg_t * msg, fd_accdb_t * db, fd_bank_t * bank );

/* Kept paths make several private transitions before one accdb write. */
void fd_zk_execwit_index( ulong pos, ulong idx );
void fd_zk_execwit_group_begin( void );
fd_zk_execwit_msg_t *
fd_zk_execwit_step( fd_bank_t * bank, fd_txn_p_t const * p, ulong pos, int tile,
                    ulong cnt, int status, ulong fee, ulong cu );
void fd_zk_execwit_step_cpi( fd_zk_execwit_msg_t * msg, struct fd_txn_out * out );
void fd_zk_execwit_step_account( fd_zk_execwit_msg_t * m, fd_accdb_t * db, fd_bank_t * bank,
                                 uchar const * key, int writable, int dirty, ulong lamports,
                                 uchar const * owner, int executable, uchar const * data, ulong len );
void fd_zk_execwit_group_end( fd_bank_t * bank, int commit );

ulong fd_zk_execwit_cpi_save( struct fd_txn_out const * out, void * dst );
void fd_zk_execwit_cpi_restore( struct fd_txn_out * out, void const * src, ulong sz );
void fd_zk_execwit_cpi_reset( struct fd_txn_out * out );
void fd_zk_execwit_cpi( struct fd_txn_out * out, ulong caller, uchar const * callee,
                        ulong r0, ulong before, ulong after );

FD_PROTOTYPES_END

#endif
