#ifndef HEADER_fd_src_flamenco_runtime_fd_emberdancer_cfg_h
#define HEADER_fd_src_flamenco_runtime_fd_emberdancer_cfg_h

/* Centralized runtime configuration and environment helpers.
   All optional environment overrides and the default JIT library path
   resolver live here so production defaults stay fast out of the box
   without scattered ad-hoc getenv() sprawl across execution hot files. */

#include "../../util/fd_util_base.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static inline char const *
fd_ed_env_cstr( char const * name ) {
  if( !name ) return NULL;
  char const * s = getenv( name );
  return ( s && *s ) ? s : NULL;
}

static inline int
fd_ed_env_bool( char const * name,
                int          def_val ) {
  char const * s = fd_ed_env_cstr( name );
  if( !s ) return def_val;
  if( !strcmp( s, "1" ) || !strcasecmp( s, "true"  ) || !strcasecmp( s, "yes" ) || !strcasecmp( s, "on"  ) ) return 1;
  if( !strcmp( s, "0" ) || !strcasecmp( s, "false" ) || !strcasecmp( s, "no"  ) || !strcasecmp( s, "off" ) ) return 0;
  return def_val;
}

static inline ulong
fd_ed_env_ulong( char const * name,
                 ulong        def_val,
                 ulong        min_val,
                 ulong        max_val ) {
  char const * s = fd_ed_env_cstr( name );
  if( !s ) return def_val;
  char * end = NULL;
  errno = 0;
  unsigned long long v = strtoull( s, &end, 10 );
  if( errno!=0 || end==s || *end!='\0' ) return def_val;
  ulong r = (ulong)v;
  if( r<min_val ) r = min_val;
  if( r>max_val ) r = max_val;
  return r;
}

/* Master differential verification switch (EMBERDANCER_VERIFY=1) with
   optional per-subsystem override when specific_name is explicitly set. */
static inline int
fd_ed_env_verify( char const * specific_name ) {
  if( specific_name ) {
    int spec = fd_ed_env_bool( specific_name, -1 );
    if( spec>=0 ) return spec;
  }
  return fd_ed_env_bool( "EMBERDANCER_VERIFY", 0 );
}

static inline char const *
fd_ed_env_vm_mode( void ) {
  return fd_ed_env_cstr( "EMBERDANCER_VM_MODE" );
}

static inline int
fd_trjitt_probe_lib_candidate( char *       out,
                               ulong        out_sz,
                               char const * dir,
                               char const * rel ) {
  if( !out || !out_sz ) return 0;
  int n = dir ? snprintf( out, (size_t)out_sz, "%s/%s", dir, rel )
              : snprintf( out, (size_t)out_sz, "%s", rel );
  if( n<=0 || (ulong)n>=out_sz ) return 0;
  return access( out, R_OK )==0;
}

/* Resolves the default trjitt JIT shared library path into out[0..out_sz):
   1. EMBERDANCER_TRJITT_LIB (or silent fallback TRJITT_LIB);
   2. Relative paths beside the executable (walking up to 6 parent dirs)
      and relative to the current working directory;
   3. Directories in LD_LIBRARY_PATH, /usr/local/lib, and /usr/lib.
   Returns out on success, or NULL if no readable library was found. */
static inline char const *
fd_trjitt_default_lib_path( char * out,
                            ulong  out_sz ) {
  if( !out || !out_sz ) return NULL;

  char const * env = fd_ed_env_cstr( "EMBERDANCER_TRJITT_LIB" );
  if( !env ) env = fd_ed_env_cstr( "TRJITT_LIB" );
  if( env ) {
    int n = snprintf( out, (size_t)out_sz, "%s", env );
    if( n>0 && (ulong)n<out_sz ) return out;
    return NULL;
  }

  static char const * const rels[] = {
    "libleansvm_jit.so",
    "trjitt/.lake/build/lib/libleansvm_jit.so",
    "../trjitt/.lake/build/lib/libleansvm_jit.so",
  };

#ifdef __linux__
  char exe[ PATH_MAX ];
  ssize_t exe_len = readlink( "/proc/self/exe", exe, sizeof(exe)-1UL );
  if( exe_len>0 ) {
    exe[ exe_len ] = '\0';
    for( ulong depth=0UL; depth<7UL; depth++ ) {
      char * slash = strrchr( exe, '/' );
      if( !slash ) break;
      *slash = '\0';
      char const * dir = exe[ 0 ] ? exe : "/";
      for( ulong r=0UL; r<sizeof(rels)/sizeof(rels[ 0 ]); r++ ) {
        if( fd_trjitt_probe_lib_candidate( out, out_sz, dir, rels[ r ] ) ) return out;
      }
      if( !exe[ 0 ] ) break;
    }
  }
#endif

  static char const * const cwd_rels[] = {
    "./libleansvm_jit.so",
    "../trjitt/.lake/build/lib/libleansvm_jit.so",
    "../../trjitt/.lake/build/lib/libleansvm_jit.so",
  };
  for( ulong r=0UL; r<sizeof(cwd_rels)/sizeof(cwd_rels[ 0 ]); r++ ) {
    if( fd_trjitt_probe_lib_candidate( out, out_sz, NULL, cwd_rels[ r ] ) ) return out;
  }

  char const * ld_path = fd_ed_env_cstr( "LD_LIBRARY_PATH" );
  if( ld_path ) {
    char const * p = ld_path;
    while( *p ) {
      char const * colon = strchr( p, ':' );
      ulong dlen = colon ? (ulong)( colon - p ) : strlen( p );
      if( dlen>0UL && dlen<PATH_MAX ) {
        char dir[ PATH_MAX ];
        memcpy( dir, p, dlen );
        dir[ dlen ] = '\0';
        if( fd_trjitt_probe_lib_candidate( out, out_sz, dir, "libleansvm_jit.so" ) ) return out;
      }
      if( !colon ) break;
      p = colon + 1;
    }
  }

  if( fd_trjitt_probe_lib_candidate( out, out_sz, "/usr/local/lib", "libleansvm_jit.so" ) ) return out;
  if( fd_trjitt_probe_lib_candidate( out, out_sz, "/usr/lib",       "libleansvm_jit.so" ) ) return out;

  out[ 0 ] = '\0';
  return NULL;
}

#endif /* HEADER_fd_src_flamenco_runtime_fd_emberdancer_cfg_h */
