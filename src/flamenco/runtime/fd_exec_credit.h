#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_credit_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_credit_h

/* fd_exec_credit lets the block executor run transactions side by side
   that all pay into the same token account.

   Every PumpSwap pool quoted in wrapped SOL pays its protocol fees into
   the same eight sets of token accounts, so by account locks alone 256
   unrelated pools run eight at a time.  But two transfers into an
   account commute, as long as nothing in either transaction depends on
   the balance they start from.

   A transaction is a creditor of an account if every instruction that
   names the account is one of a short list (see credit_cert in
   fd_exec_credit.c): a known instruction of a known program image, with
   the account in a place where that program only ever pays into it.
   The conflict DAG does not order creditors of an account among each
   other.  It orders them against every other use of the account.

   A creditor runs against a private copy of the account, taken when the
   account was last at rest.  What it leaves there may differ from the
   copy only by a higher token amount, and by as many lamports if the
   account holds wrapped SOL.  The difference is added to a sum.  The sum
   goes to the account before the next transaction that uses the account
   in another way, or at the end of the block.

   What this rests on:

     - The token program (known image) does not let the balance of the
       destination influence a transfer: the addition cannot overflow,
       because the balance is part of the mint's supply.

     - The listed programs do load the balance, as part of the account,
       but do nothing with it except check that the lamports are at least
       the rent-exempt minimum.  An account below that is left alone, and
       credits only add.  This is not proved for the program as a whole.  EMBERDANCER_VERIFY_CREDIT=1 checks it for each transaction
       it executes, by tracking where the balance goes (fd_vm_taint), and
       is fatal if it reaches anything that matters.  An image that is
       not listed gets no special treatment.

   Off by default (EMBERDANCER_OPT_VAULT=1). */

#include "fd_exec_wave.h"
#include "fd_runtime.h"

struct fd_exec_credit;
typedef struct fd_exec_credit fd_exec_credit_t;

/* Totals since process start */
struct fd_exec_credit_stats {
  ulong blocks;       /* blocks with a creditor */
  ulong accts;        /* accounts with one, summed over blocks */
  ulong txns;         /* creditor transactions executed */
  ulong credits;      /* credits added to a sum */
  ulong flushes;      /* sums written to an account */
  ulong taint_execs;  /* program executions checked by EMBERDANCER_VERIFY_CREDIT=1 */
  ulong taint_loads;  /* loads of a balance those made */
  ulong taint_compares; /* branches on one, all sure to go the same way */
};
typedef struct fd_exec_credit_stats fd_exec_credit_stats_t;

FD_PROTOTYPES_BEGIN

fd_exec_credit_t *
fd_exec_credit_new( fd_exec_wave_pool_t * pool,
                    uint                  worker_cnt );

void
fd_exec_credit_delete( fd_exec_credit_t * c );

/* fd_exec_credit_block_begin readies c for a block.  enable is zero to
   find no creditors in it. */

void
fd_exec_credit_block_begin( fd_exec_credit_t * c,
                            fd_bank_t *        bank,
                            fd_accdb_t *       accdb,
                            int                enable );

/* fd_exec_credit_mark finds the accounts that txn only credits and
   lists them in m, whose keys and is_writable are filled in.  Called by
   several threads at once, for different transactions, each with an
   accdb of its own. */

void
fd_exec_credit_mark( fd_exec_credit_t *   c,
                     fd_accdb_t *         accdb,
                     fd_txn_p_t const *   txn,
                     fd_exec_wave_txn_t * m );

/* Accounts with a creditor in this block */

ulong
fd_exec_credit_acct_cnt( fd_exec_credit_t const * c );

/* fd_exec_credit_sync brings the accounts of m up to date before a
   transaction with credit_sync set, or a barrier, executes. */

void
fd_exec_credit_sync( fd_exec_credit_t *         c,
                     fd_runtime_t *             runtime,
                     fd_exec_wave_txn_t const * m );

/* fd_exec_credit_txn_{begin,end} bracket the execution of a creditor
   (credit_cnt non-zero) on the calling worker.  end comes before the
   commit. */

void
fd_exec_credit_txn_begin( fd_exec_credit_t *         c,
                          uint                       worker_idx,
                          fd_runtime_t *             runtime,
                          fd_exec_wave_txn_t const * m );

void
fd_exec_credit_txn_end( fd_exec_credit_t *   c,
                        uint                 worker_idx,
                        fd_txn_out_t const * txn_out );

/* fd_exec_credit_block_end writes all sums out.  No transaction may be
   executing. */

void
fd_exec_credit_block_end( fd_exec_credit_t * c,
                          fd_runtime_t *     runtime );

void
fd_exec_credit_get_stats( fd_exec_credit_stats_t * out );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_credit_h */
