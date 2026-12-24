#define _GNU_SOURCE
#include "fd_exec_fission_lib.h"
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
  ulong h = 7UL; /* version */
  for( ulong i=0UL; i<sizeof(size)/sizeof(ulong); i++ ) h = (h^size[ i ])*0x100000001B3UL;
  return h;
}

/* path is the library, or NULL for the default */
int
fission_load_lib( fission_lib_t * lib,
                  char const *    path ) {
  if( !path ) path = getenv( "EMBERDANCER_SIM_LIB" );
  void *       handle = NULL;
  if( path && *path ) {
    handle = dlopen( path, RTLD_NOW|RTLD_LOCAL );
    if( FD_UNLIKELY( !handle ) ) {
      FD_LOG_WARNING(( "fd_exec_fission: dlopen(%s) failed (%s)", path, dlerror() ));
      return 0;
    }
  } else {
    handle = fd_vm_trjitt_lib_handle();
    if( FD_UNLIKELY( !handle ) ) {
      FD_LOG_WARNING(( "fd_exec_fission: no JIT library loaded and EMBERDANCER_SIM_LIB not set" ));
      return 0;
    }
  }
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
    if( FD_UNLIKELY( !p ) ) {
      FD_LOG_WARNING(( "fd_exec_fission: the library has no %s", sym[ i ].name ));
      return 0;
    }
    memcpy( sym[ i ].fn, &p, sizeof(void *) );
  }
  if( FD_UNLIKELY( lib->abi()!=fission_abi() || lib->path_abi()!=fission_path_abi() ) ) {
    FD_LOG_WARNING(( "fd_exec_fission: the library's interface is of another version" ));
    return 0;
  }
  return 1;
}
