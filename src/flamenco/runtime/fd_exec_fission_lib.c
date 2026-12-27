#define _GNU_SOURCE
#include "fd_exec_fission_lib.h"
#include "fd_emberdancer_cfg.h"
#include "../vm/fd_vm_trjitt.h"

#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

static ulong
fission_abi( void ) {
  ulong const size[] = { sizeof(sim_clock_t), sizeof(sim_rent_t), sizeof(sim_epoch_schedule_t), sizeof(sim_acct_t), sizeof(sim_ix_t),
                         sizeof(sim_tx_t), sizeof(fission_options_t), sizeof(fission_run_t), sizeof(fission_result_t), sizeof(fission_stats_t) };
  ulong h = 2UL; /* version */
  for( ulong i=0UL; i<sizeof(size)/sizeof(ulong); i++ ) h = (h^size[ i ])*0x100000001B3UL;
  return h;
}

static ulong
fission_path_abi( void ) {
  ulong const size[] = { sizeof(path_receipt_t), sizeof(path_call_t), sizeof(path_acct_t), sizeof(path_outcome_t), sizeof(path_stats_t), sizeof(sim_tx_t), sizeof(sim_ix_t), sizeof(sim_clock_t), sizeof(sim_options_t) };
  ulong h = 8UL; /* version */
  for( ulong i=0UL; i<sizeof(size)/sizeof(ulong); i++ ) h = (h^size[ i ])*0x100000001B3UL;
  return h;
}

void
fission_load_lib( fission_lib_t * lib,
                  char const *    path ) {
  if( !path ) path = fd_ed_env_cstr( "EMBERDANCER_SIM_LIB" );
  void * handle = NULL;
  if( path && *path ) {
    handle = dlopen( path, RTLD_NOW|RTLD_LOCAL );
    if( FD_UNLIKELY( !handle ) ) FD_LOG_ERR(( "kept paths and call traces need a trjitt library: dlopen(%s) failed (%s)", path, dlerror() ));
  } else {
    handle = fd_vm_trjitt_lib_handle();
    if( FD_UNLIKELY( !handle ) ) FD_LOG_ERR(( "kept paths and call traces need a trjitt library: none is loaded, and EMBERDANCER_SIM_LIB is not set" ));
  }
  /* Where the library lies that is in use, whoever loaded it */
  Dl_info where[ 1 ] = {0};
  void *  any = dlsym( handle, "trjitt_host_exec" );
  if( FD_LIKELY( any && dladdr( any, where ) && where->dli_fname ) ) path = where->dli_fname;
  if( !path || !*path ) path = "(linked in)";
  struct { char const * name; void * fn; } const sym[] = {
    { "trjitt_path_abi",                       &lib->path_abi          },
    { "trjitt_path_store_new",                 &lib->path_store_new    },
    { "trjitt_path_store_free",                &lib->path_store_free   },
    { "trjitt_path_run_memo",                  &lib->path_run          },
    { "trjitt_path_memo_footprint",            &lib->path_memo_sz      },
    { "trjitt_path_memo_init",                 &lib->path_memo_init    },
    { "trjitt_path_record",                    &lib->path_record       },
    { "trjitt_path_try",                       &lib->path_try          },
    { "trjitt_path_run_call",                  &lib->path_run_call     },
    { "trjitt_path_try_call",                  &lib->path_try_call     },
    { "trjitt_path_run_receipt",               &lib->path_run_receipt  },
    { "trjitt_path_take",                      &lib->path_take         },
    { "trjitt_path_publish",                   &lib->path_publish      },
    { "trjitt_path_drop",                      &lib->path_drop         },
    { "trjitt_path_stats",                     &lib->path_stats        },
    { "trjitt_path_store_new_shared",          &lib->path_store_shared },
    { "trjitt_path_attach",                    &lib->path_attach       },
    { "trjitt_sim_program_retain",             &lib->program_retain    },
    { "trjitt_fission_abi",                    &lib->abi               },
    { "trjitt_sim_program_store_new",          &lib->store_new         },
    { "trjitt_sim_program_store_free",         &lib->store_free        },
    { "trjitt_sim_program_store_get",          &lib->store_get         },
    { "trjitt_sim_program_release",            &lib->program_release   },
    { "trjitt_sim_snapshot_new_in_store",      &lib->snap_new          },
    { "trjitt_sim_snapshot_free",              &lib->snap_free         },
    { "trjitt_sim_snapshot_set_clock",         &lib->snap_clock        },
    { "trjitt_sim_snapshot_set_rent",          &lib->snap_rent         },
    { "trjitt_sim_snapshot_set_epoch_schedule",&lib->snap_schedule     },
    { "trjitt_sim_snapshot_add_accounts",      &lib->snap_add_accounts },
    { "trjitt_sim_snapshot_add_program_ref",   &lib->snap_add_program  },
    { "trjitt_sim_snapshot_seal",              &lib->snap_seal         },
    { "trjitt_fission_new",                    &lib->new_              },
    { "trjitt_fission_free",                   &lib->free_             },
    { "trjitt_fission_open",                   &lib->open              },
    { "trjitt_fission_serve",                  &lib->serve             },
    { "trjitt_fission_close",                  &lib->close             },
    { "trjitt_fission_rebind",                 &lib->rebind            },
    { "trjitt_fission_set_full",               &lib->set_full          },
    { "trjitt_fission_extract",                &lib->extract           },
    { "trjitt_fission_reduce",                 &lib->reduce            },
    { "trjitt_fission_post",                   &lib->post              },
    { "trjitt_fission_results",                &lib->results           },
    { "trjitt_fission_stats",                  &lib->stats             },
    { "trjitt_fission_changed_accounts",       &lib->changed           },
  };
  for( ulong i=0UL; i<sizeof(sym)/sizeof(sym[0]); i++ ) {
    void * p = dlsym( handle, sym[ i ].name );
    if( FD_UNLIKELY( !p ) ) FD_LOG_ERR(( "kept paths and call traces need another trjitt library: %s has no %s", path, sym[ i ].name ));
    memcpy( sym[ i ].fn, &p, sizeof(void *) );
  }
  /* Optional reducer API used only by the block witness. */
  {
    void * p = dlsym( handle, "trjitt_fission_digests" );
    memcpy( &lib->digests, &p, sizeof(void *) );
    p = dlsym( handle, "trjitt_fission_outs" );
    memcpy( &lib->outs, &p, sizeof(void *) );
    p = dlsym( handle, "trjitt_fission_arena" );
    memcpy( &lib->arena, &p, sizeof(void *) );
    p = dlsym( handle, "trjitt_fission_eval" );
    memcpy( &lib->eval, &p, sizeof(void *) );
  }
  {
    void * p = dlsym( handle, "trjitt_path_run_write" );
    memcpy( &lib->path_run_write, &p, sizeof(void *) );
  }
  {
    void * p = dlsym( handle, "trjitt_path_take_chunks" );
    memcpy( &lib->path_take_chunks, &p, sizeof(void *) );
  }
  if( FD_UNLIKELY( lib->abi()!=fission_abi() || lib->path_abi()!=fission_path_abi() ) )
    FD_LOG_ERR(( "kept paths and call traces need another trjitt library: the interface of %s is %016lx and %016lx, this program was built for %016lx and %016lx",
                 path, lib->abi(), lib->path_abi(), fission_abi(), fission_path_abi() ));
}
