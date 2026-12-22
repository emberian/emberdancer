#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_opt_vault_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_opt_vault_h

/* fd_exec_opt_vault executes in parallel transactions whose only
   conflicts are on a few hot shared accounts that most of them leave
   unchanged, merely credit, or merely pay from: router intermediary
   vaults (tokens go in and come out again within the transaction), fee
   and tip collectors (every transaction adds to one balance), and
   wallets that pay the fees of many unrelated transactions.

   A wave is a run of consecutive transactions with no read/write
   conflict on any account outside the shared set.  Every transaction
   of a wave executes at once, each against a private copy of the
   shared accounts taken before the wave (the snapshot).  The results
   are then accepted or rejected strictly in transaction order.

   A shared account has up to two counters, the only fields the engine
   lets move without a serial re-execution:

     TOKEN   an initialized SPL Token or Token-2022 token account whose
             extensions, if any, are ones a transfer into the account
             does not consult for anything but the two counters
             (ImmutableOwner, TransferFeeAmount, MemoTransfer with
             incoming memos not required, CpiGuard unlocked).  Counter 0
             is the amount, counter 1 the withheld fee of a
             TransferFeeAmount extension.
     SYSTEM  a System account without data.  Counter 0 is its lamports.
     EXACT   anything else: no counter.

   At the point a transaction is judged, each shared account it
   references is in one of four states relative to the snapshot:

     CLEAN    The committed account equals the snapshot.  The
              transaction saw exactly the bytes serial execution would
              have shown it.

     CREDITED The committed account differs from the snapshot only in
              its counters, each of which is at or above the snapshot.

     DEBITED  (SYSTEM only)  The committed account differs from the
              snapshot only in its lamports, which are lower.

     DIRTY    Anything else.

   A transaction is accepted iff, for every shared account it
   references, one of these holds:

     - The account is CLEAN, and the transaction left it unchanged or
       changed in its counters only (token counters upward only; a
       lamport debit must leave the account rent exempt), or failed.

     - The account is CREDITED, the transaction succeeded, it left the
       account unchanged or raised its counters, and nothing observed
       a counter other than the canonical SPL Token / Token-2022
       Transfer and TransferChecked instructions (see below for
       lamports).

     - The account is DEBITED, the transaction succeeded, nothing
       observed the lamports, it left the lamports unchanged or lower,
       and with D the furthest the lamports were below the snapshot at
       any moment of the transaction, the committed lamports less D
       are at least the rent-exempt minimum.

     - The account is DEBITED and is the transaction's fee payer and no
       instruction of the transaction names it (the transaction may
       have failed), and the committed lamports less the fee are at
       least the rent-exempt minimum.

   Observing lamports.  The lamports of a SYSTEM account count as
   observed if an sBPF program reads or writes the eight serialized
   bytes it is handed, directly or through a syscall.  Every VM that is
   handed a shared SYSTEM account therefore runs under the tracking
   interpreter; a transaction that only pays its fee from one hands it
   to no VM and runs at full speed.  The lamports do not count as
   observed when the runtime copies them between the account and a CPI
   caller's serialized view, nor when a native program adjusts them.  A program that writes the field without
   reading it has still tested it: the runtime compares the value it
   finds there with the account.

   Why CREDITED is sound: the transaction ran against a counter B and
   serial execution would have run it against B+d, d>=0.  The only code
   that looked at the counter is the token program's transfer (source:
   fail if balance < amount, else subtract; destination: checked add,
   for the amount and for the withheld fee alike) or the System
   program's transfer and the rent state check, and a path that
   succeeded at B takes the same branches at B+d and produces the same
   result shifted by d.  (No addition can overflow at B+d that did not
   at B: a token balance never exceeds the mint supply and lamports
   never exceed capitalization, both of which fit in 64 bits.)  A
   failed transaction gets no such argument, since more balance can
   turn its failure into success, so it is rejected.

   Why DEBITED is sound: the transaction ran against lamports B and
   serial execution would have run it against B-e, e>0.  The code that
   looked at the lamports is the fee payer check, the System program
   (a transfer fails if it would take more than there is; creating an
   account fails if the target holds any lamports) and the rent state
   checks.  Every one of them passed while the lamports were at or
   above B-D, and is a comparison that passes for any balance at or
   above the rent-exempt minimum that covers what is about to be
   taken.  With B-e-D at or above that minimum, each passes again
   along the same path with every balance e lower, and the same path
   leaves the same result e lower.  A transaction whose only dealing
   with the account is paying its fee does not depend on the account
   beyond that check at all, whether it succeeds or fails.  Any other
   failed transaction is rejected, since the instruction at which it
   fails may differ.

   A rejected transaction is discarded and re-executed serially against
   the committed state, after pending counter changes are written back;
   the states of the shared accounts are then re-derived from what it
   left behind.  Counter changes of accepted transactions are summed
   and written to the account once per wave.

   The engine declines a block (returns 0) when it finds no eligible
   hot shared account; the caller then uses another executor. */

#include "fd_runtime.h"
#include "fd_bank.h"
#include "fd_exec_wave.h"
#include "fd_exec_conveyor.h"

#define FD_OPT_VAULT_MAX_SHARED_ACCTS  (8U) /* at most FD_EXEC_SPEC_BIND_MAX */
#define FD_OPT_VAULT_MAX_WORKERS       (16U)
#define FD_OPT_VAULT_MAX_ACCT_BYTES    (512UL)
#define FD_OPT_VAULT_SPL_TOKEN_LEN     (165UL) /* token account without extensions */
#define FD_OPT_VAULT_SPL_AMT_OFF       (64UL)
#define FD_OPT_VAULT_SPL_STATE_OFF     (108UL)
#define FD_OPT_VAULT_T22_TYPE_OFF      (165UL) /* account type byte of an extended Token-2022 account */
#define FD_OPT_VAULT_T22_TLV_OFF       (166UL) /* first extension: u16 type, u16 length, value */

/* Token-2022 account extensions a shared token account may carry */
#define FD_OPT_VAULT_T22_EXT_UNINITIALIZED        (0U)  /* ends the list */
#define FD_OPT_VAULT_T22_EXT_TRANSFER_FEE_AMOUNT  (2U)  /* u64 withheld_amount */
#define FD_OPT_VAULT_T22_EXT_IMMUTABLE_OWNER      (7U)  /* empty */
#define FD_OPT_VAULT_T22_EXT_MEMO_TRANSFER        (8U)  /* u8 require_incoming_transfer_memos */
#define FD_OPT_VAULT_T22_EXT_CPI_GUARD            (11U) /* u8 lock_cpi */

/* What a shared account can absorb. */
#define FD_OPT_VAULT_KIND_EXACT            (0U) /* must be left byte-identical */
#define FD_OPT_VAULT_KIND_TOKEN            (1U) /* credits of the amount and of the withheld fee */
#define FD_OPT_VAULT_KIND_SYSTEM_LAMPORTS  (2U) /* lamport credits, or lamport debits */

/* State of a shared account relative to the wave snapshot. */
#define FD_OPT_VAULT_STATE_CLEAN     (0)
#define FD_OPT_VAULT_STATE_CREDITED  (1)
#define FD_OPT_VAULT_STATE_DEBITED   (2)
#define FD_OPT_VAULT_STATE_DIRTY     (3)

#define FD_OPT_VAULT_VALID_UNCHANGED       (0)
#define FD_OPT_VAULT_VALID_CREDIT          (1)
#define FD_OPT_VAULT_VALID_DEBIT           (2)
#define FD_OPT_VAULT_REJECT_STALE          (-1) /* account DIRTY at this point of the wave */
#define FD_OPT_VAULT_REJECT_FAILED_STALE   (-2) /* failed transaction on a CREDITED or DEBITED account */
#define FD_OPT_VAULT_REJECT_BALANCE_READ   (-3) /* counter observed on a CREDITED or DEBITED account */
#define FD_OPT_VAULT_REJECT_CHANGED        (-4) /* left the account changed outside its counters */
#define FD_OPT_VAULT_REJECT_DEBIT          (-5) /* lowered a token counter, or the lamports of a CREDITED account */
#define FD_OPT_VAULT_REJECT_U64_OVERFLOW   (-6) /* summed credits would overflow */
#define FD_OPT_VAULT_REJECT_CREDIT         (-7) /* raised the lamports of a DEBITED account */
#define FD_OPT_VAULT_REJECT_FUNDS          (-8) /* the committed lamports do not cover the debit and the rent-exempt minimum */

/* One shared account as seen by one speculative transaction. */
struct fd_opt_vault_spec_slot {
  uint          acct_kind;        /* FD_OPT_VAULT_KIND_* */
  int           idx_in_txn;       /* index in the transaction, -1 if not bound */
  ulong         withheld_off;     /* TOKEN: offset of the withheld fee in the data, 0 if the account has none */

  uchar const * base_data;        /* wave snapshot */
  ulong         base_data_len;
  ulong         base_lamports;
  uchar         base_owner[ 32 ];
  int           base_executable;

  uchar *       priv_buf;         /* private data image handed to the transaction */
  ulong         priv_buf_cap;
  ulong         priv_dirty_tail;
  fd_acc_t      staged_acc;

  uchar         balance_observed; /* see the acceptance rule above */
};
typedef struct fd_opt_vault_spec_slot fd_opt_vault_spec_slot_t;

/* What the engine knows, besides the staged image, about one
   transaction's dealing with one shared account when it judges it. */
struct fd_opt_vault_tx_view {
  int   state;         /* FD_OPT_VAULT_STATE_* of the account at this point of the wave */
  int   failed;        /* the transaction executed and failed, or was a no-op (its fee payer could not pay) */
  int   touched;       /* the transaction holds the account writable and wrote it */
  int   fee_payer;     /* the account paid the transaction's fee (not set for a no-op) */
  int   named;         /* some instruction of the transaction names the account */
  ulong fee_lamports;  /* fee_payer: the account's lamports right after the fee was taken */
  ulong lamports_lo;   /* lowest lamports an instruction gave the account (the snapshot's if none did) */
  ulong rent_min;      /* rent-exempt minimum of an account without data */
  ulong cur[ 2 ];      /* committed counters, including what the wave has accepted so far */
};
typedef struct fd_opt_vault_tx_view fd_opt_vault_tx_view_t;

/* Optional per-transaction log digest, for differential tests */
struct fd_opt_vault_tx_log {
  ushort buf_sz;
  ushort log_sz;
  uchar  warn;
  uchar  sha256[ 32 ];
};
typedef struct fd_opt_vault_tx_log fd_opt_vault_tx_log_t;

struct fd_exec_opt_vault_stats {
  ulong opt_blocks;
  ulong opt_waves;
  ulong shared_accts_detected;
  ulong speculative_txns_run;
  ulong parallel_committed_txns;  /* accepted as executed */
  ulong unchanged_checks_ok;      /* shared account references accepted unchanged */
  ulong credit_merges;            /* shared account references accepted as a credit */
  ulong debit_merges;             /* shared account references accepted as a lamport debit */
  ulong changed_fallbacks;        /* rejected: CHANGED / DEBIT / CREDIT / OVERFLOW / FUNDS */
  ulong stale_fallbacks;          /* rejected: STALE / FAILED_STALE / BALANCE_READ / not committable */
  ulong serial_txns_run;
  ulong tracked_vms;              /* sBPF VMs of speculative transactions run under the tracking interpreter */
  ulong validator_cum_ns;
};
typedef struct fd_exec_opt_vault_stats fd_exec_opt_vault_stats_t;

FD_PROTOTYPES_BEGIN

void
fd_exec_opt_vault_set_enabled( int enabled );

int
fd_exec_opt_vault_get_enabled( void );

/* Unit tests deploy a small stand-in token program at the SPL Token
   address.  With trust set, its Transfer (tag 3) and TransferChecked
   (tag 12) instructions are treated like the canonical program's.
   Never set outside tests: production identifies the token program by
   the digest of its loaded image. */
void
fd_exec_opt_vault_set_trust_test_token_elf( int trust );

void
fd_exec_opt_vault_get_stats( fd_exec_opt_vault_stats_t * out );

void
fd_exec_opt_vault_reset_stats( void );

/* When log_out is non-NULL, records for each transaction index below
   log_cap the lengths, warning flag and SHA-256 of its log buffer. */
void
fd_exec_opt_vault_bind_log_capture( fd_opt_vault_tx_log_t * log_out,
                                    ulong                   log_cap );

/* Returns the FD_OPT_VAULT_KIND_* of an account.  For a TOKEN account,
   *out_withheld_off is the offset in data of the u64 withheld fee of
   its TransferFeeAmount extension, 0 if it has none (and 0 for the
   other kinds). */
uint
fd_opt_vault_classify_account( uchar const   owner[ static 32 ],
                               ulong         lamports,
                               int           executable,
                               uchar const * data,
                               ulong         data_len,
                               ulong *       out_withheld_off );

/* Judges what one speculative transaction did to one shared account it
   references, per the acceptance rule above.  Returns
   FD_OPT_VAULT_VALID_UNCHANGED, FD_OPT_VAULT_VALID_CREDIT (with the
   amounts to add to the two counters in out_delta),
   FD_OPT_VAULT_VALID_DEBIT (with the lamports to subtract in
   out_delta[ 0 ]) or FD_OPT_VAULT_REJECT_*. */
int
fd_opt_vault_validate_account( fd_opt_vault_spec_slot_t const * slot,
                               fd_opt_vault_tx_view_t const *   tx,
                               ulong                            out_delta[ static 2 ] );

/* Executes the block as described above if it has an eligible hot
   shared account and returns 1 (with the block's committable status in
   *out_all_committable).  Returns 0 without executing anything
   otherwise. */
int
fd_exec_opt_vault_try_execute_block( fd_exec_wave_pool_t *        pool,
                                     fd_bank_t *                  bank,
                                     fd_txn_p_t const *           txn_ptrs,
                                     ulong                        txn_cnt,
                                     fd_exec_wave_txn_t const *   txn_meta,
                                     fd_exec_wave_tx_summary_t *  summaries,
                                     ulong *                      out_cpu_txns_done,
                                     ulong *                      out_failed_arb_demoted,
                                     ulong *                      out_vm_cpu_ticks,
                                     int *                        out_all_committable );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_opt_vault_h */
