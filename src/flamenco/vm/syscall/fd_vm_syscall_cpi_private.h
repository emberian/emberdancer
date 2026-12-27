#ifndef HEADER_fd_src_flamenco_vm_syscall_fd_vm_syscall_cpi_private_h
#define HEADER_fd_src_flamenco_vm_syscall_fd_vm_syscall_cpi_private_h

#include "fd_vm_syscall.h"

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L225-L235 */
#define FD_CPI_MAX_ACCOUNT_INFOS (255UL)

/* A bucket chain contains positions in the original array.  UCHAR_MAX
   terminates the chain, so only the heads need initialization. */
typedef struct {
  uchar head[ 256 ];
  uchar next[ FD_CPI_MAX_ACCOUNT_INFOS ];
} fd_cpi_key_index_t;

FD_STATIC_ASSERT( FD_CPI_MAX_ACCOUNT_INFOS<=UCHAR_MAX,         cpi_key_index_fits );
FD_STATIC_ASSERT( MAX_TX_ACCOUNT_LOCKS<=FD_CPI_MAX_ACCOUNT_INFOS, cpi_txn_index_fits );

static inline uint
fd_cpi_key_bucket( ulong w0 ) {
  return (uint)(fd_ulong_hash( w0 ) & 255UL);
}

static inline void
fd_cpi_key_index_insert( fd_cpi_key_index_t * index,
                         ulong                w0,
                         uchar                pos ) {
  uint b = fd_cpi_key_bucket( w0 );
  index->next[pos] = index->head[b];
  index->head[b]   = pos;
}

/* Push in transaction order to match fd_runtime_find_index_of_account's
   backward search. */
static inline void
fd_cpi_txn_key_index( fd_cpi_key_index_t * index,
                      fd_pubkey_t const *  keys,
                      ulong                cnt ) {
  memset( index->head, 0xff, sizeof(index->head) );
  for( ulong j=0UL; j<cnt; j++ )
    fd_cpi_key_index_insert( index, FD_LOAD( ulong, keys[j].uc ), (uchar)j );
}

static inline ulong
fd_cpi_txn_key_find( fd_cpi_key_index_t const * index,
                     fd_pubkey_t const *        keys,
                     fd_pubkey_t const *        key ) {
  ulong w0 = FD_LOAD( ulong, key->uc );
  for( uchar j=index->head[ fd_cpi_key_bucket( w0 ) ]; j!=UCHAR_MAX; j=index->next[j] )
    if( FD_LOAD( ulong, keys[j].uc )==w0 && fd_pubkey_eq( &keys[j], key ) ) return (ulong)j;
  return ULONG_MAX;
}

/* AccountInfo lookup instead selects the lowest matching position. */
static inline void
fd_cpi_info_key_index( fd_cpi_key_index_t * index,
                       ulong const *        words,
                       ulong                cnt ) {
  memset( index->head, 0xff, sizeof(index->head) );
  for( ulong j=cnt; j; j-- )
    fd_cpi_key_index_insert( index, words[j-1UL], (uchar)(j-1UL) );
}

static inline ushort
fd_cpi_info_key_find( fd_cpi_key_index_t const * index,
                      fd_pubkey_t const * const * keys,
                      ulong const *               words,
                      fd_pubkey_t const *         key ) {
  ulong w0 = FD_LOAD( ulong, key->uc );
  for( uchar j=index->head[ fd_cpi_key_bucket( w0 ) ]; j!=UCHAR_MAX; j=index->next[j] )
    if( words[j]==w0 && fd_pubkey_eq( keys[j], key ) ) return (ushort)j;
  return USHORT_MAX;
}

/* Whether a CPI is planned in one pass (see fd_vm_syscall_cpi_plan_c).
   From EMBERDANCER_CPI_PLAN: 0, 1 (default) or verify. */
#define FD_VM_CPI_PLAN_OFF    (0)
#define FD_VM_CPI_PLAN_ON     (1)
#define FD_VM_CPI_PLAN_VERIFY (2) /* take the steps, and abort if a plan differs from them */

void
fd_vm_cpi_plan_set_mode( int mode );

/* Totals of the calling thread */
typedef struct {
  ulong planned;  /* CPIs that had a plan */
  ulong stock;    /* that were looked at and had none */
  ulong verified; /* plans that the steps agreed with */
} fd_vm_cpi_plan_stat_t;

extern FD_TL fd_vm_cpi_plan_stat_t fd_vm_cpi_plan_stat;

#endif /* HEADER_fd_src_flamenco_vm_syscall_fd_vm_syscall_cpi_private_h */
