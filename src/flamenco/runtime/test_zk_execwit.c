#define _GNU_SOURCE
#include "fd_alut.h"
#include "fd_zk_execwit.h"
#include "fd_hashes.h"
#include "fd_exec_conveyor.h"
#include "test_exec_spec_util.h"
#include "../accdb/fd_wavestate.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/hex/fd_hex.h"
#include <poll.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>

typedef fd_zk_execwit_hdr_t   hdr_t;
typedef fd_zk_execwit_tx_t    tx_t;
typedef fd_zk_execwit_acct_t  row_t;
typedef fd_zk_execwit_state_t state_t;

static uchar counter_image[1UL<<20];
static ulong counter_sz;
static uchar token_image[1UL<<20];
static ulong token_sz;

/* --pair LIFETIME --counter crossing_counter.so runs init and
   add in one transaction.  Observe the direct-mapped account at both
   VM boundaries.  EXECWIT1 itself only contains transaction images. */
static ulong pair_calls;
static ulong pair_cu;
static uchar pair_data[2][2][40];

static int
observe_pair( fd_vm_t * vm, struct fd_progcache_rec const * rec ) {
  fd_exec_instr_ctx_t const * ctx = vm->instr_ctx;
  fd_instr_info_t const * ix = ctx->instr;
  ulong i = pair_calls++;
  FD_TEST( rec && vm->sbpf_version==FD_SBPF_V3 && i<2UL && ctx->runtime->instr.current_idx==(int)i );
  FD_TEST( ix->stack_height==1U && ix->program_id==2U && ix->acct_cnt==2UL+i );
  FD_TEST( ix->data_sz==1U && ix->data[0]==(i ? 7U : 0U) );
  FD_TEST( ix->accounts[0].index_in_transaction==1U && ix->accounts[0].is_writable );
  FD_TEST( ix->accounts[1].index_in_transaction==0U && ix->accounts[1].is_signer );
  if( i ) FD_TEST( ix->is_duplicate[2] && ix->accounts[2].index_in_transaction==1U && ix->accounts[2].is_writable );
  fd_acc_t const * payer   = ctx->txn_out->accounts.account[0];
  fd_acc_t const * counter = ctx->txn_out->accounts.account[1];
  FD_TEST( payer->lamports==4995000UL && !payer->data_len && !payer->executable );
  FD_TEST( !memcmp( payer->owner, fd_solana_system_program_id.uc, 32UL ) );
  FD_TEST( counter->lamports==5000000UL && counter->data_len==40UL && !counter->executable );
  FD_TEST( !memcmp( counter->owner, ctx->txn_out->accounts.keys[2].uc, 32UL ) );
  memcpy( pair_data[i][0], counter->data, 40UL );

  /* Count the actual dispatched instructions separately from CU. */
  ulong const cap = 1UL<<20;
  void * mem = aligned_alloc( fd_vm_trace_align(), fd_vm_trace_footprint( cap ) );
  FD_TEST( mem && !vm->trace );
  vm->trace = fd_vm_trace_join( fd_vm_trace_new( mem, cap ) );
  FD_TEST( vm->trace );
  int err = fd_vm_exec_trace( vm );
  FD_TEST( !err && !vm->reg[0] && vm->cu<vm->entry_cu );
  memcpy( pair_data[i][1], counter->data, 40UL );
  uchar const * events = fd_vm_trace_event( vm->trace );
  ulong sz = fd_vm_trace_event_sz( vm->trace );
  ulong steps = 0UL;
  printf( "pc[%lu]=", i );
  for( ulong off=0UL; off<sz; ) {
    fd_vm_trace_event_exe_t const * e = (fd_vm_trace_event_exe_t const *)(events+off);
    FD_TEST( e->ic==steps );
    printf( "%s%lu", steps ? "," : "", e->pc );
    off += sizeof(*e) - (e->multiword ? 0UL : 8UL);
    steps++;
  }
  putchar( '\n' );
  FD_TEST( steps && steps==vm->ic );
  free( fd_vm_trace_delete( fd_vm_trace_leave( vm->trace ) ) );
  vm->trace = NULL;
  ulong used = vm->entry_cu-vm->cu;
  pair_cu += used;
  char before[81], after[81];
  *fd_hex_encode( before, pair_data[i][0], 40UL ) = '\0';
  *fd_hex_encode( after,  pair_data[i][1], 40UL ) = '\0';
  printf( "ix=%lu height=%u tag=%u cu_before=%lu cu_after=%lu units=%lu steps=%lu ic=%lu r0=%lu payer=%lu counter=%lu before=%s after=%s\n",
          i, (uint)ix->stack_height, (uint)ix->data[0], vm->entry_cu, vm->cu, used, steps, vm->ic, vm->reg[0],
          payer->lamports, counter->lamports, before, after );
  return err;
}

static void
build_pair( fd_txn_p_t * packet, test_kp_t const * payer, fd_pubkey_t const * keys,
            fd_hash_t const * bh, fd_sha512_t * sha ) {
  test_ix_t ix[2] = {
    { .prog_idx=2, .acct_cnt=2, .acct_idxs={1,0},   .data=(uchar[]){0}, .data_sz=1 },
    { .prog_idx=2, .acct_cnt=3, .acct_idxs={1,0,1}, .data=(uchar[]){7}, .data_sz=1 }
  };
  build_signed_legacy_txn_multi( packet, payer, 1U, 3U, keys, bh, ix, 2U, sha );
  uchar * msg = packet->payload + TXN(packet)->message_off;
  ulong sz = packet->payload_sz - (ulong)TXN(packet)->message_off;
  FD_TEST( sz==146UL && packet->payload_sz==211U );
  FD_TEST( TXN(packet)->transaction_version==FD_TXN_VLEGACY );
  FD_TEST( TXN(packet)->signature_cnt==1U && TXN(packet)->instr_cnt==2U );
  FD_TEST( fd_ed25519_verify( msg, sz, packet->payload+1, payer->pub.uc, sha )==FD_ED25519_SUCCESS );
}

static ulong
read_elf( char const * path, uchar * image, ulong cap, uint version ) {
  FILE * fp = fopen( path, "rb" );
  FD_TEST( fp );
  ulong sz = fread( image, 1UL, cap, fp );
  FD_TEST( sz>64UL && sz<cap && !fclose( fp ) );
  FD_TEST( !memcmp( image, "\177ELF", 4UL ) && FD_LOAD( uint, image+48UL )==version );
  return sz;
}

static uchar *
load( char const * dir, ulong slot, char const * ext, ulong * sz ) {
  char path[1280];
  snprintf( path, sizeof(path), "%s/block-%lu.%s", dir, slot, ext );
  FILE * f = fopen( path, "rb" );
  FD_TEST( f && !fseek( f, 0L, SEEK_END ) );
  long n = ftell( f );
  FD_TEST( n>0L && !fseek( f, 0L, SEEK_SET ) );
  *sz = (ulong)n;
  uchar * data = mmap( NULL, *sz, PROT_READ|PROT_WRITE, MAP_PRIVATE, fileno( f ), 0L );
  FD_TEST( data!=MAP_FAILED && !fclose( f ) );
  return data;
}

static int
range_ok( ulong n, ulong off, ulong size ) {
  return !(off&7UL) && off>=sizeof(hdr_t) && off<=n && size<=n-off;
}

static int
rows_ok( uchar const * f, ulong n, ulong off, ulong cnt, fd_lthash_value_t * sum ) {
  if( cnt>n/sizeof(row_t) || !range_ok( n, off, cnt*sizeof(row_t) ) ) return 0;
  row_t const * r = (row_t const *)(f+off);
  for( ulong i=0UL; i<cnt; i++ ) {
    if( (r[i].ver_before|r[i].ver_after)&3UL ) return 0;
    if( !(r[i].flags&FD_ZK_EXECWIT_WRITABLE) &&
        (r[i].before!=r[i].after || r[i].ver_before!=r[i].ver_after) ) return 0;
    for( ulong k=0UL; k<2UL; k++ ) {
      ulong at = k ? r[i].after : r[i].before;
      if( !range_ok( n, at, sizeof(state_t) ) ) return 0;
      state_t const * s = (state_t const *)(f+at);
      if( !range_ok( n, at, sizeof(*s)+s->data_len ) || s->executable>1U ) return 0;
      if( r[i].before==r[i].after ) continue;
      fd_lthash_value_t hash[1];
      fd_hashes_account_lthash_simple( r[i].key, s->owner, s->lamports, (int)s->executable, f+at+sizeof(*s), s->data_len, hash );
      if( k ) fd_lthash_add( sum, hash );
      else    fd_lthash_sub( sum, hash );
    }
  }
  return 1;
}

static int
valid( uchar const * f, ulong n, uchar const * w, ulong wn, uchar const * bank ) {
  if( n<sizeof(hdr_t)+8UL || wn<8UL || memcmp( f, "EXECWIT1", 8UL ) || memcmp( w, "SVMWIRE1", 8UL ) ) return 0;
  hdr_t const * h = (hdr_t const *)f;
  if( h->file_sz!=n || h->dropped || FD_LOAD( ulong, f+n-8UL )!=fd_hash( 0UL, f, n-8UL ) ) return 0;
  n -= 8UL;
  if( h->tx_cnt>n/sizeof(tx_t) || !range_ok( n, h->tx_off, h->tx_cnt*sizeof(tx_t) ) ) return 0;
  fd_lthash_value_t sum[1];
  memcpy( sum->bytes, bank+168UL, 2048UL );
  if( !rows_ok( f, n, h->pre_off, h->pre_cnt, sum ) ) return 0;
  row_t const * pre = (row_t const *)(f+h->pre_off);
  ulong sysvars = 0UL;
  for( ulong i=0UL; i<h->pre_cnt; i++ ) sysvars += !!(pre[i].flags&FD_ZK_EXECWIT_SYSVAR);
  if( sysvars!=8UL ) return 0;
  tx_t const * tx = (tx_t const *)(f+h->tx_off);
  ulong p = 8UL;
  for( ulong i=0UL; i<h->tx_cnt; i++ ) {
    tx_t const * t = tx+i;
    if( t->features & ~63U ) return 0;
    if( !range_ok( n, t->cpi_off, t->cpi_cnt*sizeof(fd_zk_execwit_cpi_t) ) ) return 0;
    fd_zk_execwit_cpi_t const * calls = (fd_zk_execwit_cpi_t const *)(f+t->cpi_off);
    for( ulong j=0UL; j<t->cpi_cnt; j++ )
      if( calls[j].caller_inv_idx>=FD_MAX_INSTRUCTION_TRACE_LENGTH || calls[j].cu_after>calls[j].cu_before ) return 0;
    if( t->tx_idx!=i || !t->wire_len || p+2UL+t->wire_len>wn ||
        !range_ok( n, t->wire_off, t->wire_len ) || FD_LOAD( ushort, w+p )!=t->wire_len ||
        memcmp( w+p+2UL, f+t->wire_off, t->wire_len ) ) return 0;
    fd_txn_p_t packet;
    if( !fd_txn_parse( w+p+2UL, t->wire_len, TXN(&packet), NULL ) ) return 0;
    fd_txn_t const * desc = TXN(&packet);
    if( t->resolved!=desc->acct_addr_cnt+desc->addr_table_adtl_cnt ||
        t->acct_cnt<t->resolved+desc->addr_table_lookup_cnt ||
        !rows_ok( f, n, t->acct_off, t->acct_cnt, sum ) ) return 0;
    row_t const * rows = (row_t const *)(f+t->acct_off);
    for( ulong j=0UL; j<desc->acct_addr_cnt; j++ ) {
      if( memcmp( rows[j].key, w+p+2UL+desc->acct_addr_off+32UL*j, 32UL ) ||
          !!(rows[j].flags&FD_ZK_EXECWIT_SIGNER)!=(j<desc->signature_cnt) ) return 0;
    }
    ulong wr = desc->acct_addr_cnt;
    ulong ro = wr+desc->addr_table_adtl_writable_cnt;
    for( ulong j=0UL; j<desc->addr_table_lookup_cnt; j++ ) {
      row_t const * a = rows+t->resolved+j;
      if( !(a->flags&FD_ZK_EXECWIT_ALT) ||
          memcmp( a->key, w+p+2UL+fd_txn_get_address_tables_const( desc )[j].addr_off, 32UL ) ) return 0;
      fd_txn_acct_addr_lut_t const * table = &fd_txn_get_address_tables_const( desc )[j];
      state_t const * s = (state_t const *)(f+a->before);
      for( ulong k=0UL; k<2UL; k++ ) {
        ulong indices = k ? table->readonly_off : table->writable_off;
        ulong count   = k ? table->readonly_cnt : table->writable_cnt;
        for( ulong z=0UL; z<count; z++ ) {
          ulong idx = k ? ro++ : wr++;
          ulong off = FD_LOOKUP_TABLE_META_SIZE+32UL*w[p+2UL+indices+z];
          if( idx>=t->resolved || off+32UL>s->data_len ||
              memcmp( rows[idx].key, (uchar const *)(s+1)+off, 32UL ) ) return 0;
        }
      }
    }
    if( ro!=t->resolved || t->resolved>MAX_TX_ACCOUNT_LOCKS ) return 0;
    fd_pubkey_t keys[MAX_TX_ACCOUNT_LOCKS];
    uchar writable[MAX_TX_ACCOUNT_LOCKS] = {0};
    for( ulong j=0UL; j<t->resolved; j++ ) memcpy( keys[j].uc, rows[j].key, 32UL );
    fd_runtime_compute_writable( desc, keys, t->resolved, writable );
    for( ulong j=0UL; j<t->resolved; j++ )
      if( !!(rows[j].flags & FD_ZK_EXECWIT_WRITABLE)!=!!writable[j] ) return 0;
    ulong dep = (ulong)t->resolved+desc->addr_table_lookup_cnt;
    for( ulong j=0UL; j<t->resolved; j++ ) {
      state_t const * s = (state_t const *)(f+rows[j].before);
      uchar const * data = (uchar const *)(s+1);
      if( s->data_len<36U || memcmp( s->owner, fd_solana_bpf_loader_upgradeable_program_id.uc, 32UL ) ||
          FD_LOAD( uint, data )!=2U ) continue;
      if( dep>=t->acct_cnt || rows[dep].flags!=FD_ZK_EXECWIT_PD || memcmp( data+4, rows[dep].key, 32UL ) ) return 0;
      dep++;
    }
    if( dep!=t->acct_cnt ) return 0;
    p += 2UL+t->wire_len;
  }
  return p==wn && rows_ok( f, n, h->post_off, h->post_cnt, sum ) && !memcmp( sum->bytes, bank+2216UL, 2048UL );
}

static void
check_slot( char const * dir, ulong slot, fd_txn_p_t const * input, ulong count, int mutate ) {
  ulong n, wn, bn, mn;
  uchar * f = load( dir, slot, "execwit", &n );
  uchar * w = load( dir, slot, "wire", &wn );
  uchar * b = load( dir, slot, "bank", &bn );
  uchar * manifest = load( dir, slot, "zkwit", &mn );
  FD_TEST( bn>=4272UL && !memcmp( b, "SBNK", 4UL ) && FD_LOAD( uint, b+4 )==2U && FD_LOAD( ulong, b+8 )==slot );
  FD_TEST( mn==208UL && (FD_LOAD( uint, manifest+12 )&14U)==14U );
  FD_TEST( valid( f, n, w, wn, b ) );
  hdr_t * h = (hdr_t *)f;
  FD_TEST( h->slot==slot && h->tx_cnt==FD_LOAD( ulong, manifest+40 ) );
  tx_t * tx = (tx_t *)(f+h->tx_off);
  if( input ) {
    FD_TEST( h->tx_cnt==count );
    for( ulong i=0UL; i<count; i++ ) {
      FD_TEST( tx[i].wire_len==input[i].payload_sz && !memcmp( f+tx[i].wire_off, input[i].payload, tx[i].wire_len ) );
      FD_TEST( !tx[i].status && tx[i].cu_consumed && tx[i].fee_lamports );
      row_t * r = (row_t *)(f+tx[i].acct_off);
      if( i<2UL ) {
        FD_TEST( r[1].rec_id!=UINT_MAX && r[1].ver_before && r[1].ver_after>r[1].ver_before );
        FD_TEST( ((state_t *)(f+r[1].before))->data_len==40U && ((state_t *)(f+r[1].after))->data_len==40U );
        if( count==1UL ) {
          FD_TEST( h->flags==1UL && !tx->cpi_cnt && tx->features==7U && tx->resolved==3U );
          FD_TEST( tx->fee_lamports==5000UL && tx->cu_consumed==pair_cu );
          FD_TEST( ((state_t *)(f+r[0].before))->lamports==5000000UL && ((state_t *)(f+r[0].after))->lamports==4995000UL );
          FD_TEST( !memcmp( pair_data[0][0], (uchar[40]){0}, 40UL ) );
          FD_TEST( !memcmp( pair_data[0][1], r[0].key, 32UL ) && !FD_LOAD( ulong, pair_data[0][1]+32 ) );
          FD_TEST( !memcmp( pair_data[0][1], pair_data[1][0], 40UL ) );
          FD_TEST( !memcmp( pair_data[1][1], r[0].key, 32UL ) );
          FD_TEST( !memcmp( pair_data[0][0], f+r[1].before+sizeof(state_t), 40UL ) );
          FD_TEST( !memcmp( pair_data[1][1], f+r[1].after +sizeof(state_t), 40UL ) );
        } else FD_TEST( !memcmp( r[0].key, f+r[1].before+sizeof(state_t), 32UL ) );
        ulong before = counter_sz ? (i ? 7UL : 0UL) : i;
        ulong after  = before+(counter_sz ? 7UL+i : 1UL);
        FD_TEST( FD_LOAD( ulong, f+r[1].before+sizeof(state_t)+32UL )==before );
        FD_TEST( FD_LOAD( ulong, f+r[1].after +sizeof(state_t)+32UL )==after );
        FD_TEST( tx[i].acct_cnt==4U && (r[3].flags&FD_ZK_EXECWIT_PD) );
        FD_TEST( !memcmp( f+r[3].before+sizeof(state_t)+45UL, "\177ELF", 4UL ) );
        if( counter_sz ) {
          FD_TEST( ((state_t *)(f+r[3].before))->data_len==counter_sz+45UL );
          FD_TEST( !memcmp( f+r[3].before+sizeof(state_t)+45UL, counter_image, counter_sz ) );
        }
        if( i ) FD_TEST( ((row_t *)(f+tx[0].acct_off))[1].ver_after==r[1].ver_before );
      } else {
        FD_TEST( !r[3].flags && !r[4].flags && ((state_t *)(f+r[3].before))->data_len==82U );
        FD_TEST( !memcmp( f+r[4].before+sizeof(state_t), "\177ELF", 4UL ) );
        FD_TEST( ((state_t *)(f+r[4].before))->data_len==token_sz );
        FD_TEST( !memcmp( f+r[4].before+sizeof(state_t), token_image, token_sz ) );
        FD_TEST( FD_LOAD( ulong, f+r[1].after+sizeof(state_t)+64UL )==993UL );
      }
    }
  }
  if( mutate && h->tx_cnt ) {
    row_t * pin = NULL;
    row_t * ro  = NULL;
    for( ulong i=0UL; i<h->tx_cnt && (!pin || !ro); i++ ) {
      row_t * rows = (row_t *)(f+tx[i].acct_off);
      for( ulong j=0UL; j<tx[i].resolved; j++ ) {
        if( rows[j].ver_before ) pin = &rows[j];
        if( !(rows[j].flags & FD_ZK_EXECWIT_WRITABLE) ) ro = &rows[j];
      }
    }
    FD_TEST( pin && ro );
    ulong save = pin->ver_before;
    pin->ver_before = 0UL; FD_TEST( !valid( f,n,w,wn,b ) );
    pin->ver_before = save+4UL; FD_TEST( !valid( f,n,w,wn,b ) );
    pin->ver_before = save;
    ro->key[0] ^= 1U; FD_TEST( !valid( f,n,w,wn,b ) ); ro->key[0] ^= 1U;
    tx[0].acct_cnt--; FD_TEST( !valid( f,n,w,wn,b ) ); tx[0].acct_cnt++;
    w[10] ^= 1U; FD_TEST( !valid( f,n,w,wn,b ) ); w[10] ^= 1U;
    FD_TEST( !valid( f,n,w,wn-1UL,b ) && valid( f,n,w,wn,b ) );
  }
  FD_TEST( !munmap( f, n ) && !munmap( w, wn ) && !munmap( b, bn ) && !munmap( manifest, mn ) );
}

static void
test_block( fd_svm_mini_t * mini, char const * dir, char const * spl, char const * pair ) {
  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  params->root_slot = 100UL;
  params->mock_validator_cnt = 2UL;
  params->slots_per_epoch = 4096UL;
  fd_hash_t lifetime;
  if( pair ) {
    FD_TEST( strlen( pair )==64UL && fd_hex_decode( lifetime.uc, pair, 32UL )==32UL );
    params->genesis_hash = &lifetime;
    FD_TEST( !setenv( "EMBERDANCER_ZK_EXECWIT_CPI", "1", 1 ) );
  }
  ulong root = fd_svm_mini_reset( mini, params );
  fd_bank_t * parent = fd_svm_mini_bank( mini, root );
  fd_accdb_t * db = mini->runtime->accdb;
  fd_accdb_fork_id_t fk = parent->accdb_fork_id;
  fd_features_enable_cleaned_up( &parent->f.features );
  parent->f.features.enable_sbpf_v3_deployment_and_execution = 0UL;
  fd_sha512_t ctx[1];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( ctx ) );
  test_kp_t payer;
  if( pair ) {
    memset( payer.priv, 0x61, 32UL ); /* signed_pair_and_atomic_failure */
    fd_ed25519_public_from_private( payer.pub.uc, payer.priv, sha );
  } else make_kp( &payer, "execwit", 0U, sha );
  put_acct( db, fk, parent, &payer.pub, &fd_solana_system_program_id, pair ? 5000000UL : 10000000000UL, 0, NULL, 0UL );
  fd_pubkey_t prog, counter;
  memset( prog.uc, 0xc0, 32UL );
  memset( counter.uc, 0xc1, 32UL );
  mini_sbpf_asm_t code = {0};
  masm_emit( &code, FD_SBPF_OP_LDXDW, 2, 1, 128, 0 );
  masm_emit( &code, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 1 );
  masm_emit( &code, FD_SBPF_OP_STXDW, 1, 2, 128, 0 );
  masm_emit( &code, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0 );
  masm_emit( &code, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
  ulong addr = 0x100000000UL;
  fd_elf64_ehdr eh = {
    .e_ident={127,'E','L','F',2,1,1}, .e_type=FD_ELF_ET_DYN, .e_machine=FD_ELF_EM_BPF,
    .e_version=1U, .e_entry=addr, .e_phoff=64UL, .e_flags=3U, .e_ehsize=64, .e_phentsize=56, .e_phnum=1
  };
  fd_elf64_phdr ph = { .p_type=FD_ELF_PT_LOAD, .p_flags=1U, .p_offset=120UL, .p_vaddr=addr, .p_paddr=addr,
                       .p_filesz=40UL, .p_memsz=40UL, .p_align=8UL };
  uchar elf[160];
  memcpy( elf, &eh, 64UL ); memcpy( elf+64, &ph, 56UL ); memcpy( elf+120, code.insns, 40UL );
  deploy_v3_prog( db, fk, parent, &prog, counter_sz ? counter_image : elf, counter_sz ? counter_sz : sizeof(elf), 99UL );
  uchar data[40] = {0};
  if( !pair ) memcpy( data, payer.pub.uc, 32UL );
  put_acct( db, fk, parent, &counter, &prog, pair ? 5000000UL : 100000000UL, 0, data, 40UL );
  fd_txn_p_t packet[3];
  fd_hash_t bh = parent->f.poh;
  fd_pubkey_t keys[3] = { payer.pub, counter, prog };
  if( pair ) {
    build_pair( packet, &payer, keys, &bh, sha );
  } else for( uint i=0U; i<2U; i++ ) {
    uchar tag = (uchar)(7U+i);
    build_signed_legacy_txn( packet+i, &payer, 1U, 3U, keys, &bh, 2U, counter_sz ? 2U : 1U,
                             (uchar[]){1,0}, &tag, 1U, sha );
  }
  if( spl ) {
    token_sz = read_elf( spl, token_image, sizeof(token_image), 0U );
    fd_pubkey_t token, mint, src, dst;
    FD_TEST( fd_base58_decode_32( "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", token.uc ) );
    memset( mint.uc, 51, 32UL ); memset( src.uc, 52, 32UL ); memset( dst.uc, 53, 32UL );
    put_acct( db, fk, parent, &token, &fd_solana_bpf_loader_program_id, 10000000000UL, 1, token_image, token_sz );
    uchar md[82] = {0};
    FD_STORE( ulong, md+36, 2000UL ); md[44] = 6U; md[45] = 1U;
    put_acct( db, fk, parent, &mint, &token, 100000000UL, 0, md, 82UL );
    uchar ad[165] = {0};
    memcpy( ad, mint.uc, 32UL ); memcpy( ad+32, payer.pub.uc, 32UL );
    FD_STORE( ulong, ad+64, 1000UL ); ad[108] = 1U;
    put_acct( db, fk, parent, &src, &token, 100000000UL, 0, ad, 165UL );
    put_acct( db, fk, parent, &dst, &token, 100000000UL, 0, ad, 165UL );
    fd_pubkey_t tk[5] = { payer.pub, src, dst, mint, token };
    uchar ix[10] = {12,7,0,0,0,0,0,0,0,6};
    build_signed_legacy_txn( packet+2, &payer, 2U, 5U, tk, &bh, 4U, 4U, (uchar[]){1,3,2,0}, ix, 10U, sha );
    fd_exec_conveyor_set_token_fastpath( FD_EXEC_TOKEN_FASTPATH_ALL );
    fd_exec_conveyor_set_verify_token_fastpath( 1 );
  }
  ulong sz = fd_wavestate_footprint( 4096UL, 256UL, 8UL );
  void * mem = aligned_alloc( fd_wavestate_align(), sz );
  fd_wavestate_t * ws = fd_wavestate_join( fd_wavestate_new( mem, 4096UL, 256UL, 8UL, 123UL ) );
  FD_TEST( ws && !setenv( "EMBERDANCER_ZK_EXECWIT_DIR", dir, 1 ) );
  void * ring = aligned_alloc( 128UL, fd_zk_execwit_footprint() );
  FD_TEST( ring );
  fd_zk_execwit_start_db( fd_zk_execwit_new( ring ), mini->accdb_shmem_mem, ws, mini->accdb_fd );
  ulong idx = fd_svm_mini_attach_child( mini, root, 101UL );
  fd_bank_t * bank = fd_svm_mini_bank( mini, idx );
  fd_wavestate_attach( db, ws );
  fd_wavestate_follow( db, bank->accdb_fork_id, fk );
  for( ulong i=0UL; i<3UL; i++ ) {
    uint r = fd_wavestate_make( ws, keys[i].uc, fd_wavestate_metrics( db ) );
    FD_TEST( r!=UINT_MAX && fd_wavestate_fill( db, r ) );
  }
  /* Hold a copy of the first version independently of writer timing. */
  fd_wavestate_rec_t saved;
  uint id;
  FD_TEST( fd_wavestate_export_pin( db, bank->accdb_fork_id, counter.uc, &id, &saved )==1 );
  FD_TEST( id==fd_wavestate_find( ws, counter.uc ) && saved.ver && saved.line!=FD_WAVESTATE_REC_NOLINE );
  fd_exec_wave_tx_summary_t sums[3];
  ulong cnt = pair ? 1UL : (spl ? 3UL : 2UL);
  if( pair ) {
    FD_TEST( !fd_vm_gpu_tls_exec_hook );
    fd_vm_gpu_tls_exec_hook = observe_pair;
  }
  run_sequential( mini->runtime, bank, packet, cnt, sums, !!pair );
  if( pair ) {
    fd_vm_gpu_tls_exec_hook = NULL;
    FD_TEST( pair_calls==2UL && mini->runtime->instr.trace_length==2UL && pair_cu==sums[0].cu_used );
  }
  for( ulong i=0UL; i<cnt; i++ )
    if( !sums[i].committable || sums[i].res ) FD_LOG_ERR(( "txn %lu failed %d exec %d", i, sums[i].res, sums[i].exec_err ));
  fd_wavestate_settle( db, bank->accdb_fork_id );
  FD_TEST( saved.ver<fd_wavestate_rec( ws, id )->ver );
  FD_TEST( !memcmp( data, fd_wavestate_line_data( db, saved.line ), sizeof(data) ) );
  fd_wavestate_export_unpin( db, saved.line );
  fd_svm_mini_freeze( mini, idx );
  FD_TEST( fd_zk_execwit_flush() && fd_zk_execwit_written()==1UL );
  check_slot( dir, 101UL, packet, cnt, 1 );
  fd_wavestate_attach( db, NULL );
}

int
main( int argc, char ** argv ) {
  char const * replay = fd_env_strip_cmdline_cstr( &argc, &argv, "--replay", NULL, NULL );
  ulong slots = fd_env_strip_cmdline_ulong( &argc, &argv, "--slots", NULL, 200UL );
  char const * spl = fd_env_strip_cmdline_cstr( &argc, &argv, "--spl", NULL, NULL );
  int consume = fd_env_strip_cmdline_contains( &argc, &argv, "--consume" );
  char const * counter = fd_env_strip_cmdline_cstr( &argc, &argv, "--counter", NULL, NULL );
  char const * pair = fd_env_strip_cmdline_cstr( &argc, &argv, "--pair", NULL, NULL );
  if( pair ) FD_TEST( counter && !spl && !replay );
  if( replay ) {
    fd_boot( &argc, &argv );
    /* --consume is for a fresh, throwaway replay directory. The
       writer publishes the manifest last. Drain through the last
       publication when the producer closes its pipe on stdin. Leave
       .wire for the independent comparison against packed shreds. */
    ulong cnt = 0UL;
    ulong bytes = 0UL;
    ulong physical = 0UL;
    int done = !consume;
    for(;;) {
      DIR * d = opendir( replay );
      FD_TEST( d );
      for( struct dirent * e; (e=readdir( d )); ) {
        ulong slot;
        int end = 0;
        if( sscanf( e->d_name, "block-%lu.zkwit%n", &slot, &end )!=1 || !end || e->d_name[end] ) continue;
        check_slot( replay, slot, NULL, 0UL, !cnt );
        cnt++;
        char name[96];
        snprintf( name, sizeof(name), "block-%lu.execwit", slot );
        struct stat st;
        FD_TEST( !fstatat( dirfd( d ), name, &st, 0 ) );
        bytes += (ulong)st.st_size;
        physical += 512UL*(ulong)st.st_blocks;
        if( consume ) {
          FD_TEST( !unlinkat( dirfd( d ), e->d_name, 0 ) );
          FD_TEST( !unlinkat( dirfd( d ), name, 0 ) );
          snprintf( name, sizeof(name), "block-%lu.bank", slot );
          FD_TEST( !unlinkat( dirfd( d ), name, 0 ) );
        }
      }
      FD_TEST( !closedir( d ) );
      if( done ) break;
      struct pollfd pfd = { .fd=0, .events=POLLIN };
      int rc = poll( &pfd, 1UL, 25 );
      FD_TEST( rc>=0 );
      done = rc>0;
    }
    FD_TEST( cnt==slots );
    FD_LOG_NOTICE(( "pass: %lu slots, %lu bytes, %lu allocated", cnt, bytes, physical ));
    fd_halt();
    return 0;
  }
  fd_svm_mini_limits_t limits[1];
  fd_svm_mini_limits_default( limits );
  limits->accdb_joiner_cnt = 4UL;
  limits->max_accounts = 4096UL;
  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );
  char dir[1024];
  snprintf( dir, sizeof(dir), "%s/execwit.XXXXXX", getenv( "TMPDIR" ) ? getenv( "TMPDIR" ) : "." );
  FD_TEST( mkdtemp( dir ) );
  if( counter ) counter_sz = read_elf( counter, counter_image, sizeof(counter_image), 3U );
  FD_LOG_NOTICE(( "fixture directory %s", dir ));
  test_block( mini, dir, spl, pair );
  FD_LOG_NOTICE(( "pass: v3 counter%s", pair ? " init and add in one transaction" : (spl ? " and SPL TransferChecked" : "") ));
  fd_svm_test_halt( mini );
  return 0;
}
