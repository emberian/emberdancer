#define _POSIX_C_SOURCE 200809L
#include "fd_gpu_reedsol.h"
#include "fd_vk_dyn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
#include <pthread.h>
#endif

/* ============================================================================
 * Self-Contained GF(2^8) [0x11d] & Cantor Subspace Basis Precomputation
 * Always compiled (even on non-Vulkan builds) for deterministic host setup.
 * ============================================================================ */

static int           g_gf_init_done = 0;
static short         g_gf_log[256];      /* log_2(x) in 0..254; log[0] = -512 */
static uchar         g_gf_exp[1024];     /* offset +512: 0 for <512, 2^(k mod 255) for >=512 */
static uchar         g_cantor_sbar[8][256];
static uchar         g_cantor_B[256];
static uchar         g_cantor_invB[256];

static uchar
gf256_mul_scalar( uchar a, uchar b ) {
  uint p  = 0U;
  uint aa = a;
  uint bb = b;
  for( uint i = 0U; i < 8U; i++ ) {
    if( bb & 1U ) p ^= aa;
    uint hi = aa & 0x80U;
    aa = ((aa << 1) & 0xFFU) ^ (hi ? 0x1DU : 0U);
    bb >>= 1;
  }
  return (uchar)p;
}

static uchar
gf256_inv_scalar( uchar a ) {
  if( a == 0U ) return 0U;
  uchar r = 1U;
  uchar base = a;
  uint  e = 254U;
  while( e > 0U ) {
    if( e & 1U ) r = gf256_mul_scalar( r, base );
    base = gf256_mul_scalar( base, base );
    e >>= 1;
  }
  return r;
}

static void
ensure_gf256_tables( void ) {
  if( __atomic_load_n( &g_gf_init_done, __ATOMIC_ACQUIRE ) ) return;

  short loc_log[256];
  uchar loc_exp[1024];
  memset( loc_exp, 0, sizeof(loc_exp) );
  loc_log[0] = -512;

  uchar cur = 1U;
  for( uint j = 0U; j < 255U; j++ ) {
    loc_log[cur]       = (short)j;
    loc_exp[512U + j]  = cur;
    loc_exp[512U + 255U + j] = cur;
    cur = gf256_mul_scalar( cur, 2U );
  }
  loc_exp[512U + 510U] = 1U;
  loc_exp[512U + 511U] = 2U;

  uchar svals[8][256];
  uchar sbar[8][256];
  for( uint x = 0U; x < 256U; x++ ) svals[0][x] = (uchar)x;
  for( uint j = 1U; j < 8U; j++ ) {
    uint bit = 1U << (j - 1U);
    for( uint x = 0U; x < 256U; x++ ) {
      svals[j][x] = gf256_mul_scalar( svals[j - 1U][x], svals[j - 1U][x ^ bit] );
    }
  }
  for( uint j = 0U; j < 8U; j++ ) {
    uchar inv_norm = gf256_inv_scalar( svals[j][1U << j] );
    for( uint x = 0U; x < 256U; x++ ) {
      sbar[j][x] = gf256_mul_scalar( svals[j][x], inv_norm );
    }
  }

  uchar sbarprime[8];
  sbarprime[0] = 1U;
  for( uint l = 1U; l < 8U; l++ ) {
    uchar prod = 1U;
    for( uint k = 1U; k < (1U << l); k++ ) {
      prod = gf256_mul_scalar( prod, (uchar)k );
    }
    sbarprime[l] = gf256_mul_scalar( prod, gf256_inv_scalar( svals[l][1U << l] ) );
  }

  uchar B[256], invB[256];
  for( uint i = 0U; i < 256U; i++ ) {
    uchar p = 1U;
    for( uint j = 0U; j < 8U; j++ ) {
      if( i & (1U << j) ) p = gf256_mul_scalar( p, sbarprime[j] );
    }
    B[i]    = p;
    invB[i] = gf256_inv_scalar( p );
  }

  memcpy( g_gf_log,      loc_log, sizeof(loc_log) );
  memcpy( g_gf_exp,      loc_exp, sizeof(loc_exp) );
  memcpy( g_cantor_sbar, sbar,    sizeof(sbar)    );
  memcpy( g_cantor_B,    B,       sizeof(B)       );
  memcpy( g_cantor_invB, invB,    sizeof(invB)    );
  __atomic_store_n( &g_gf_init_done, 1, __ATOMIC_RELEASE );
}

void
fd_gpu_reedsol_build_const_table( uint out_words[640] ) {
  ensure_gf256_tables();
  for( uint r = 0U; r < 8U; r++ ) {
    for( uint w = 0U; w < 64U; w++ ) {
      uint x = w << 2;
      out_words[(r << 6) + w] =
          (uint)g_cantor_sbar[r][x + 0U]
        | ((uint)g_cantor_sbar[r][x + 1U] << 8)
        | ((uint)g_cantor_sbar[r][x + 2U] << 16)
        | ((uint)g_cantor_sbar[r][x + 3U] << 24);
    }
  }
  for( uint w = 0U; w < 64U; w++ ) {
    uint x = w << 2;
    out_words[512U + w] =
        (uint)g_cantor_B[x + 0U]
      | ((uint)g_cantor_B[x + 1U] << 8)
      | ((uint)g_cantor_B[x + 2U] << 16)
      | ((uint)g_cantor_B[x + 3U] << 24);
    out_words[576U + w] =
        (uint)g_cantor_invB[x + 0U]
      | ((uint)g_cantor_invB[x + 1U] << 8)
      | ((uint)g_cantor_invB[x + 2U] << 16)
      | ((uint)g_cantor_invB[x + 3U] << 24);
  }
}

/* Compute Pi(i) for !_erased[i] and 1/Pi'(i) for _erased[i] over [0..N)
   using O(N * |E|) log-domain accumulation in Z/255Z (zero branches/divisions). */
static void
compute_pi_table( uchar const * eff_erased,
                  uint          N,
                  uchar *       out_pi ) {
  ensure_gf256_tables();
  uchar er_idx[256];
  uint  er_cnt = 0U;
  for( uint i = 0U; i < N; i++ ) {
    if( eff_erased[i] ) er_idx[er_cnt++] = (uchar)i;
  }
  if( er_cnt == 0U ) {
    memset( out_pi, 1, N );
    return;
  }
  for( uint i = 0U; i < N; i++ ) {
    uint sum = 0U;
    for( uint k = 0U; k < er_cnt; k++ ) {
      uint d = i ^ (uint)er_idx[k];
      if( d != 0U ) {
        ushort lg = (ushort)g_gf_log[d];
        sum += (uint)lg;
      }
    }
    uint mod255 = sum % 255U;
    if( eff_erased[i] ) {
      mod255 = (mod255 == 0U) ? 0U : (255U - mod255);
    }
    out_pi[i] = g_gf_exp[512U + mod255];
  }
}

int
fd_gpu_reedsol_prepare_encode_desc( fd_gpu_reedsol_set_desc_t * out_desc,
                                    ulong                       data_shred_cnt,
                                    ulong                       parity_shred_cnt,
                                    ulong                       shred_sz,
                                    uint                        shred_word_stride,
                                    uint                        base_word_off ) {
  if( !out_desc || shred_sz < 32UL ||
      data_shred_cnt == 0UL || data_shred_cnt > FD_REEDSOL_DATA_SHREDS_MAX ||
      parity_shred_cnt == 0UL || parity_shred_cnt > FD_REEDSOL_PARITY_SHREDS_MAX ) {
    return FD_REEDSOL_ERR_PARTIAL;
  }
  uint const req_words = (uint)((shred_sz + 3UL) >> 2);
  if( shred_word_stride < req_words ) return FD_REEDSOL_ERR_PARTIAL;

  /* Fast dedicated 160 / 384 butterfly path for 32:32 and 64:64 (and 32:<=32, 64:<=64) */
  if( (data_shred_cnt == 32UL && parity_shred_cnt <= 32UL) ||
      (data_shred_cnt == 64UL && parity_shred_cnt <= 64UL) ) {
    memset( out_desc, 0, sizeof(*out_desc) );
    out_desc->mode              = 0U;
    out_desc->data_cnt          = (uint)data_shred_cnt;
    out_desc->parity_cnt        = (uint)parity_shred_cnt;
    out_desc->fft_n             = (uint)data_shred_cnt;
    out_desc->shred_sz          = (uint)shred_sz;
    out_desc->shred_word_stride = shred_word_stride;
    out_desc->base_word_off     = base_word_off;
    out_desc->lg_n              = (data_shred_cnt == 32UL) ? 5U : 6U;
    return FD_REEDSOL_SUCCESS;
  }

  /* Variable-(K, M) encode reduces identically to recovery with erased = [0..0, 1..1] */
  uchar erased[ FD_GPU_REEDSOL_MAX_SHREDS_PER_SET ];
  memset( erased, 0, data_shred_cnt );
  memset( erased + data_shred_cnt, 1, parity_shred_cnt );
  return fd_gpu_reedsol_prepare_recover_desc( out_desc, data_shred_cnt, parity_shred_cnt,
                                              shred_sz, erased, shred_word_stride, base_word_off );
}

int
fd_gpu_reedsol_prepare_recover_desc( fd_gpu_reedsol_set_desc_t * out_desc,
                                     ulong                       data_shred_cnt,
                                     ulong                       parity_shred_cnt,
                                     ulong                       shred_sz,
                                     uchar const *               erased,
                                     uint                        shred_word_stride,
                                     uint                        base_word_off ) {
  if( !out_desc || !erased || shred_sz < 32UL ||
      data_shred_cnt == 0UL || data_shred_cnt > FD_REEDSOL_DATA_SHREDS_MAX ||
      parity_shred_cnt == 0UL || parity_shred_cnt > FD_REEDSOL_PARITY_SHREDS_MAX ) {
    return FD_REEDSOL_ERR_PARTIAL;
  }
  uint const req_words = (uint)((shred_sz + 3UL) >> 2);
  if( shred_word_stride < req_words ) return FD_REEDSOL_ERR_PARTIAL;

  ulong const total = data_shred_cnt + parity_shred_cnt;
  ulong unerased = 0UL;
  ulong last_idx = 0UL;
  for( ulong i = 0UL; i < total; i++ ) {
    if( !erased[i] ) {
      unerased++;
      if( unerased == data_shred_cnt ) {
        last_idx = i;
        break;
      }
    }
  }
  if( unerased < data_shred_cnt ) return FD_REEDSOL_ERR_PARTIAL;

  uint N    = 16U;
  uint lg_n = 4U;
  while( (ulong)N <= last_idx ) {
    N <<= 1;
    lg_n++;
  }

  memset( out_desc, 0, sizeof(*out_desc) );
  out_desc->mode              = 1U;
  out_desc->data_cnt          = (uint)data_shred_cnt;
  out_desc->parity_cnt        = (uint)parity_shred_cnt;
  out_desc->fft_n             = N;
  out_desc->shred_sz          = (uint)shred_sz;
  out_desc->shred_word_stride = shred_word_stride;
  out_desc->base_word_off     = base_word_off;
  out_desc->lg_n              = lg_n;

  for( ulong i = 0UL; i < total; i++ ) {
    if( erased[i] ) {
      out_desc->erased_bits[i >> 5] |= (1U << (i & 31UL));
    }
  }

  uchar eff_erased[256];
  memset( eff_erased, 1, N );
  ulong loaded = 0UL;
  for( uint i = 0U; i < N && (ulong)i < total; i++ ) {
    if( !erased[i] && loaded < data_shred_cnt ) {
      eff_erased[i] = 0U;
      loaded++;
    }
  }
  for( uint i = 0U; i < N; i++ ) {
    if( eff_erased[i] ) {
      out_desc->eff_erased_bits[i >> 5] |= (1U << (i & 31U));
    }
  }

  compute_pi_table( eff_erased, N, out_desc->pi );
  return FD_REEDSOL_SUCCESS;
}

#if FD_HAS_VULKAN_HEADERS

#include "fd_gpu_shaders_glsl.h"

#ifdef FD_GPU_EMBED_SHADERS
#include "fd_gpu_shaders_spv.h"
#endif

#define FD_GPU_RS_DEF_MAX_SETS    (2048UL)
#define FD_GPU_RS_DEF_ARENA_BYTES (256UL << 20) /* 256 MiB */

typedef struct {
  VkBuffer       handle;
  VkDeviceMemory memory;
  VkDeviceSize   size;
  void *         map;
} rs_vk_buf_t;

typedef struct {
  uint n_sets;
  uint first_set;
  uint _pad0;
  uint _pad1;
} rs_push_t;

struct fd_gpu_reedsol {
  fd_vk_api_t           vk;
#ifndef _WIN32
  pthread_mutex_t       submit_mu;
  int                   mu_init;
#endif
  VkInstance            instance;
  fd_vk_caps_t          caps;
  VkDevice              device;
  VkQueue               queue;
  VkCommandPool         cmd_pool;
  VkCommandBuffer       cmd;
  VkQueryPool           query_pool;
  int                   use_direct_bar;
  char                  dev_name[256];

  VkDescriptorPool      desc_pool;
  VkDescriptorSetLayout set_layout;
  VkPipelineLayout      pipe_layout;
  VkPipeline            pipe;
  VkDescriptorSet       desc_set;

  ulong                 max_sets;
  ulong                 max_arena_bytes;
  rs_vk_buf_t           consts_dev;      /* 2,560B GF(2^8) Cantor constants */
  rs_vk_buf_t           descs_dev;
  rs_vk_buf_t           descs_stg;
  rs_vk_buf_t           arena_dev;
  rs_vk_buf_t           arena_stg;
  rs_vk_buf_t           arena_readback;  /* HOST_CACHED fast PCIe DMA readback */
  rs_vk_buf_t           status_dev;
  rs_vk_buf_t           status_readback; /* HOST_CACHED status words */
  VkBufferCopy *        copy_regs;       /* Pre-allocated per-set parity/erasure DMA regions */

  fd_gpu_coproc_stats_t last_stats;
};

static double
rs_now_ms( void ) {
#ifdef _WIN32
  LARGE_INTEGER freq, ctr;
  QueryPerformanceFrequency( &freq );
  QueryPerformanceCounter( &ctr );
  return 1000.0 * (double)ctr.QuadPart / (double)freq.QuadPart;
#else
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return 1000.0 * (double)ts.tv_sec + 1e-6 * (double)ts.tv_nsec;
#endif
}

static inline void
rs_lock( fd_gpu_reedsol_t * rs ) {
#ifndef _WIN32
  pthread_mutex_lock( &rs->submit_mu );
#else
  (void)rs;
#endif
}

static inline void
rs_unlock( fd_gpu_reedsol_t * rs ) {
#ifndef _WIN32
  pthread_mutex_unlock( &rs->submit_mu );
#else
  (void)rs;
#endif
}

static int
rs_alloc_buf( fd_gpu_reedsol_t *    rs,
              VkDeviceSize          bytes,
              VkBufferUsageFlags    usage,
              VkMemoryPropertyFlags req_flags,
              rs_vk_buf_t *         out ) {
  memset( out, 0, sizeof(*out) );
  VkDeviceSize alloc_sz = (bytes < 64U) ? 64U : ((bytes + 63U) & ~(VkDeviceSize)63U);
  if( (usage & VK_BUFFER_USAGE_STORAGE_BUFFER_BIT) &&
      alloc_sz > rs->caps.props.limits.maxStorageBufferRange ) {
    return FD_GPU_COPROC_ERR_OVERFLOW;
  }

  VkBufferCreateInfo bci = {
    .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
    .size  = alloc_sz,
    .usage = usage
  };
  if( rs->vk.CreateBuffer( rs->device, &bci, NULL, &out->handle ) != VK_SUCCESS ) {
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  VkMemoryRequirements mreq;
  rs->vk.GetBufferMemoryRequirements( rs->device, out->handle, &mreq );

  VkPhysicalDeviceMemoryProperties mprops;
  rs->vk.GetPhysicalDeviceMemoryProperties( rs->caps.phys_dev, &mprops );

  uint mem_idx = UINT32_MAX;
  for( uint i = 0U; i < mprops.memoryTypeCount; i++ ) {
    if( (mreq.memoryTypeBits & (1U << i)) &&
        (mprops.memoryTypes[i].propertyFlags & req_flags) == req_flags ) {
      mem_idx = i;
      break;
    }
  }
  /* Graceful fallback if HOST_CACHED is unavailable on a platform memory type */
  if( mem_idx == UINT32_MAX && (req_flags & VK_MEMORY_PROPERTY_HOST_CACHED_BIT) ) {
    VkMemoryPropertyFlags fb = req_flags & ~(VkMemoryPropertyFlags)VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
    for( uint i = 0U; i < mprops.memoryTypeCount; i++ ) {
      if( (mreq.memoryTypeBits & (1U << i)) &&
          (mprops.memoryTypes[i].propertyFlags & fb) == fb ) {
        mem_idx = i;
        break;
      }
    }
  }
  if( mem_idx == UINT32_MAX ) {
    rs->vk.DestroyBuffer( rs->device, out->handle, NULL );
    out->handle = VK_NULL_HANDLE;
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  VkMemoryAllocateInfo mai = {
    .sType           = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
    .allocationSize  = mreq.size,
    .memoryTypeIndex = mem_idx
  };
  if( rs->vk.AllocateMemory( rs->device, &mai, NULL, &out->memory ) != VK_SUCCESS ) {
    rs->vk.DestroyBuffer( rs->device, out->handle, NULL );
    out->handle = VK_NULL_HANDLE;
    return FD_GPU_COPROC_ERR_VULKAN;
  }
  if( rs->vk.BindBufferMemory( rs->device, out->handle, out->memory, 0U ) != VK_SUCCESS ) {
    rs->vk.FreeMemory( rs->device, out->memory, NULL );
    rs->vk.DestroyBuffer( rs->device, out->handle, NULL );
    memset( out, 0, sizeof(*out) );
    return FD_GPU_COPROC_ERR_VULKAN;
  }
  if( req_flags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT ) {
    if( rs->vk.MapMemory( rs->device, out->memory, 0U, alloc_sz, 0U, &out->map ) != VK_SUCCESS ) {
      rs->vk.FreeMemory( rs->device, out->memory, NULL );
      rs->vk.DestroyBuffer( rs->device, out->handle, NULL );
      memset( out, 0, sizeof(*out) );
      return FD_GPU_COPROC_ERR_VULKAN;
    }
  }
  out->size = alloc_sz;
  return FD_GPU_COPROC_SUCCESS;
}

static void
rs_free_buf( fd_gpu_reedsol_t * rs, rs_vk_buf_t * b ) {
  if( !b || !rs || !rs->device ) return;
  if( b->map && b->memory ) rs->vk.UnmapMemory( rs->device, b->memory );
  if( b->handle )           rs->vk.DestroyBuffer( rs->device, b->handle, NULL );
  if( b->memory )           rs->vk.FreeMemory( rs->device, b->memory, NULL );
  memset( b, 0, sizeof(*b) );
}

static void
rs_bind_ssbo( fd_gpu_reedsol_t * rs, uint binding, rs_vk_buf_t const * buf ) {
  VkDescriptorBufferInfo dbi = {
    .buffer = buf->handle,
    .offset = 0U,
    .range  = buf->size
  };
  VkWriteDescriptorSet w = {
    .sType           = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
    .dstSet          = rs->desc_set,
    .dstBinding      = binding,
    .descriptorCount = 1U,
    .descriptorType  = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
    .pBufferInfo     = &dbi
  };
  rs->vk.UpdateDescriptorSets( rs->device, 1U, &w, 0U, NULL );
}

static int
upload_const_tables( fd_gpu_reedsol_t * rs ) {
  ulong const bytes = 640UL * sizeof(uint);
  rs_vk_buf_t stg;
  if( rs_alloc_buf( rs, bytes, VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                    VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                    VK_MEMORY_PROPERTY_HOST_COHERENT_BIT |
                    VK_MEMORY_PROPERTY_HOST_CACHED_BIT, &stg ) != 0 ) {
    return FD_GPU_COPROC_ERR_VULKAN;
  }
  fd_gpu_reedsol_build_const_table( (uint *)stg.map );

  VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
  rs->vk.BeginCommandBuffer( rs->cmd, &bi );
  VkBufferCopy cpy = { 0U, 0U, bytes };
  rs->vk.CmdCopyBuffer( rs->cmd, stg.handle, rs->consts_dev.handle, 1U, &cpy );
  VkMemoryBarrier mb = {
    .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
    .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
    .dstAccessMask = VK_ACCESS_SHADER_READ_BIT
  };
  rs->vk.CmdPipelineBarrier( rs->cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                             VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0U, 1U, &mb, 0U, NULL, 0U, NULL );
  rs->vk.EndCommandBuffer( rs->cmd );

  VkSubmitInfo si = {
    .sType              = VK_STRUCTURE_TYPE_SUBMIT_INFO,
    .commandBufferCount = 1U,
    .pCommandBuffers    = &rs->cmd
  };
  VkResult rc0 = rs->vk.QueueSubmit( rs->queue, 1U, &si, VK_NULL_HANDLE );
  VkResult rc1 = rs->vk.QueueWaitIdle( rs->queue );
  rs_free_buf( rs, &stg );
  return (rc0 == VK_SUCCESS && rc1 == VK_SUCCESS) ? FD_GPU_COPROC_SUCCESS : FD_GPU_COPROC_ERR_VULKAN;
}

fd_gpu_reedsol_t *
fd_gpu_reedsol_init( fd_gpu_reedsol_cfg_t const * cfg ) {
  fd_gpu_reedsol_t * rs = (fd_gpu_reedsol_t *)calloc( 1UL, sizeof(*rs) );
  if( !rs ) return NULL;

#ifndef _WIN32
  if( pthread_mutex_init( &rs->submit_mu, NULL ) != 0 ) {
    free( rs );
    return NULL;
  }
  rs->mu_init = 1;
#endif

  if( fd_vk_load_global( &rs->vk ) != 0 ) {
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }

  rs->max_sets        = (cfg && cfg->max_fec_sets)    ? cfg->max_fec_sets    : FD_GPU_RS_DEF_MAX_SETS;
  rs->max_arena_bytes = (cfg && cfg->max_arena_bytes) ? cfg->max_arena_bytes : FD_GPU_RS_DEF_ARENA_BYTES;
  rs->copy_regs       = (VkBufferCopy *)calloc( rs->max_sets, sizeof(VkBufferCopy) );
  if( !rs->copy_regs ) {
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }

  VkApplicationInfo app = {
    .sType            = VK_STRUCTURE_TYPE_APPLICATION_INFO,
    .pApplicationName = "emberdancer_gpu_reedsol",
    .apiVersion       = VK_API_VERSION_1_3
  };
  VkInstanceCreateInfo ici = {
    .sType            = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
    .pApplicationInfo = &app
  };
  if( rs->vk.CreateInstance( &ici, NULL, &rs->instance ) != VK_SUCCESS ||
      fd_vk_load_instance( &rs->vk, rs->instance ) != 0 ) {
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }

  if( fd_vk_select_and_create_device( &rs->vk, rs->instance,
                                      /*req_sg_ops=*/0U,
                                      /*req_int64=*/0,
                                      (cfg && cfg->force_wave64) ? 1 : 0,
                                      &rs->caps, &rs->device, &rs->queue ) != 0 ) {
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }

  rs->use_direct_bar = (rs->caps.has_bar && !(cfg && cfg->force_staging)) ? 1 : 0;
  snprintf( rs->dev_name, sizeof(rs->dev_name), "%s", rs->caps.props.deviceName );

  VkCommandPoolCreateInfo cpci = {
    .sType            = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
    .flags            = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
    .queueFamilyIndex = rs->caps.queue_family
  };
  if( rs->vk.CreateCommandPool( rs->device, &cpci, NULL, &rs->cmd_pool ) != VK_SUCCESS ) {
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }
  VkCommandBufferAllocateInfo cbai = {
    .sType              = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
    .commandPool        = rs->cmd_pool,
    .level              = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
    .commandBufferCount = 1U
  };
  if( rs->vk.AllocateCommandBuffers( rs->device, &cbai, &rs->cmd ) != VK_SUCCESS ) {
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }

  if( rs->caps.ts_mask != 0ULL ) {
    VkQueryPoolCreateInfo qpci = {
      .sType      = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO,
      .queryType  = VK_QUERY_TYPE_TIMESTAMP,
      .queryCount = 4U
    };
    if( rs->vk.CreateQueryPool( rs->device, &qpci, NULL, &rs->query_pool ) != VK_SUCCESS ) {
      fd_gpu_reedsol_destroy( rs );
      return NULL;
    }
  }

  VkDescriptorSetLayoutBinding b4[4];
  for( uint i = 0U; i < 4U; i++ ) {
    b4[i] = (VkDescriptorSetLayoutBinding){
      .binding         = i,
      .descriptorType  = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
      .descriptorCount = 1U,
      .stageFlags      = VK_SHADER_STAGE_COMPUTE_BIT
    };
  }
  VkDescriptorSetLayoutCreateInfo dlci = {
    .sType        = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
    .bindingCount = 4U,
    .pBindings    = b4
  };
  if( rs->vk.CreateDescriptorSetLayout( rs->device, &dlci, NULL, &rs->set_layout ) != VK_SUCCESS ) {
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }

  VkDescriptorPoolSize psz = { VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 4U };
  VkDescriptorPoolCreateInfo dpci = {
    .sType         = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
    .maxSets       = 1U,
    .poolSizeCount = 1U,
    .pPoolSizes    = &psz
  };
  if( rs->vk.CreateDescriptorPool( rs->device, &dpci, NULL, &rs->desc_pool ) != VK_SUCCESS ) {
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }
  VkDescriptorSetAllocateInfo dsai = {
    .sType              = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
    .descriptorPool     = rs->desc_pool,
    .descriptorSetCount = 1U,
    .pSetLayouts        = &rs->set_layout
  };
  if( rs->vk.AllocateDescriptorSets( rs->device, &dsai, &rs->desc_set ) != VK_SUCCESS ) {
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }

  VkPushConstantRange pcr = {
    .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
    .offset     = 0U,
    .size       = sizeof(rs_push_t)
  };
  VkPipelineLayoutCreateInfo plci = {
    .sType                  = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
    .setLayoutCount         = 1U,
    .pSetLayouts            = &rs->set_layout,
    .pushConstantRangeCount = 1U,
    .pPushConstantRanges    = &pcr
  };
  if( rs->vk.CreatePipelineLayout( rs->device, &plci, NULL, &rs->pipe_layout ) != VK_SUCCESS ) {
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }

  uint *       spv_dyn = NULL;
  uint const * spv     = NULL;
  ulong        spv_sz  = 0UL;
  if( cfg && cfg->spv_path ) {
    spv_dyn = fd_vk_read_spv_file( cfg->spv_path, &spv_sz );
    spv     = spv_dyn;
  }
#ifdef FD_GPU_EMBED_SHADERS
  if( !spv ) {
    spv    = fd_gpu_reedsol_turbine_spv;
    spv_sz = sizeof(fd_gpu_reedsol_turbine_spv);
  }
#endif
  if( !spv ) {
    if( fd_vk_compile_glsl_to_spv( fd_gpu_reedsol_turbine_glsl,
                                   sizeof(fd_gpu_reedsol_turbine_glsl) - 1UL,
                                   "reedsol_turbine", &spv_dyn, &spv_sz ) == 0 ) {
      spv = spv_dyn;
    }
  }
  if( !spv ||
      fd_vk_create_compute_pipeline( &rs->vk, rs->device, &rs->caps,
                                     rs->pipe_layout, spv, spv_sz, &rs->pipe ) != 0 ) {
    free( spv_dyn );
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }
  free( spv_dyn );

  VkBufferUsageFlags const ssbo_usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                                        VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                                        VK_BUFFER_USAGE_TRANSFER_DST_BIT;
  VkMemoryPropertyFlags const host_cached = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                            VK_MEMORY_PROPERTY_HOST_COHERENT_BIT |
                                            VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  VkMemoryPropertyFlags const bar_flags   = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT |
                                            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                            VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  VkMemoryPropertyFlags const dev_only    = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
  VkMemoryPropertyFlags const in_flags    = rs->use_direct_bar ? bar_flags : dev_only;

  ulong const descs_bytes  = rs->max_sets * sizeof(fd_gpu_reedsol_set_desc_t);
  ulong const status_bytes = rs->max_sets * sizeof(uint);

  if( rs_alloc_buf( rs, 640UL * sizeof(uint), ssbo_usage, dev_only, &rs->consts_dev ) != 0 ||
      rs_alloc_buf( rs, descs_bytes,          ssbo_usage, in_flags, &rs->descs_dev  ) != 0 ||
      rs_alloc_buf( rs, descs_bytes,          VK_BUFFER_USAGE_TRANSFER_SRC_BIT, host_cached, &rs->descs_stg ) != 0 ||
      rs_alloc_buf( rs, rs->max_arena_bytes,  ssbo_usage, in_flags, &rs->arena_dev  ) != 0 ||
      rs_alloc_buf( rs, rs->max_arena_bytes,  VK_BUFFER_USAGE_TRANSFER_SRC_BIT, host_cached, &rs->arena_stg ) != 0 ||
      rs_alloc_buf( rs, rs->max_arena_bytes,  VK_BUFFER_USAGE_TRANSFER_DST_BIT, host_cached, &rs->arena_readback ) != 0 ||
      rs_alloc_buf( rs, status_bytes,         ssbo_usage, dev_only, &rs->status_dev ) != 0 ||
      rs_alloc_buf( rs, status_bytes,         VK_BUFFER_USAGE_TRANSFER_DST_BIT, host_cached, &rs->status_readback ) != 0 ) {
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }

  rs_bind_ssbo( rs, 0U, &rs->consts_dev );
  rs_bind_ssbo( rs, 1U, &rs->descs_dev  );
  rs_bind_ssbo( rs, 2U, &rs->arena_dev  );
  rs_bind_ssbo( rs, 3U, &rs->status_dev );

  if( upload_const_tables( rs ) != FD_GPU_COPROC_SUCCESS ) {
    fd_gpu_reedsol_destroy( rs );
    return NULL;
  }

  return rs;
}

void
fd_gpu_reedsol_destroy( fd_gpu_reedsol_t * rs ) {
  if( !rs ) return;
  if( rs->device ) {
    rs->vk.DeviceWaitIdle( rs->device );
    rs_free_buf( rs, &rs->consts_dev );
    rs_free_buf( rs, &rs->descs_dev );
    rs_free_buf( rs, &rs->descs_stg );
    rs_free_buf( rs, &rs->arena_dev );
    rs_free_buf( rs, &rs->arena_stg );
    rs_free_buf( rs, &rs->arena_readback );
    rs_free_buf( rs, &rs->status_dev );
    rs_free_buf( rs, &rs->status_readback );

    if( rs->pipe        ) rs->vk.DestroyPipeline( rs->device, rs->pipe, NULL );
    if( rs->pipe_layout ) rs->vk.DestroyPipelineLayout( rs->device, rs->pipe_layout, NULL );
    if( rs->desc_pool   ) rs->vk.DestroyDescriptorPool( rs->device, rs->desc_pool, NULL );
    if( rs->set_layout  ) rs->vk.DestroyDescriptorSetLayout( rs->device, rs->set_layout, NULL );
    if( rs->query_pool  ) rs->vk.DestroyQueryPool( rs->device, rs->query_pool, NULL );
    if( rs->cmd_pool    ) rs->vk.DestroyCommandPool( rs->device, rs->cmd_pool, NULL );
    rs->vk.DestroyDevice( rs->device, NULL );
  }
  if( rs->instance && rs->vk.DestroyInstance ) rs->vk.DestroyInstance( rs->instance, NULL );
  fd_vk_unload( &rs->vk );
  free( rs->copy_regs );
#ifndef _WIN32
  if( rs->mu_init ) pthread_mutex_destroy( &rs->submit_mu );
#endif
  free( rs );
}

char const *
fd_gpu_reedsol_device_name( fd_gpu_reedsol_t const * rs ) {
  return rs ? rs->dev_name : "";
}

int
fd_gpu_reedsol_has_resizable_bar( fd_gpu_reedsol_t const * rs ) {
  return rs ? rs->use_direct_bar : 0;
}

uint
fd_gpu_reedsol_subgroup_size( fd_gpu_reedsol_t const * rs ) {
  return rs ? rs->caps.subgroup_size : 0U;
}

void
fd_gpu_reedsol_last_stats( fd_gpu_reedsol_t const * rs,
                           fd_gpu_coproc_stats_t *  out_stats ) {
  if( rs && out_stats ) *out_stats = rs->last_stats;
}

fd_gpu_reedsol_set_desc_t *
fd_gpu_reedsol_descs_map( fd_gpu_reedsol_t * rs,
                          ulong *            out_max_sets ) {
  if( !rs ) return NULL;
  if( out_max_sets ) *out_max_sets = rs->max_sets;
  return (fd_gpu_reedsol_set_desc_t *)(rs->use_direct_bar ? rs->descs_dev.map : rs->descs_stg.map);
}

uchar *
fd_gpu_reedsol_arena_map( fd_gpu_reedsol_t * rs,
                          ulong *            out_max_bytes ) {
  if( !rs ) return NULL;
  if( out_max_bytes ) *out_max_bytes = rs->max_arena_bytes;
  return (uchar *)(rs->use_direct_bar ? rs->arena_dev.map : rs->arena_stg.map);
}

static void
rs_record_stats( fd_gpu_reedsol_t * rs, double t0_wall, double host_upload_ms ) {
  if( rs->query_pool && rs->caps.ts_mask != 0ULL ) {
    uint64_t ts[4] = {0ULL, 0ULL, 0ULL, 0ULL};
    rs->vk.GetQueryPoolResults( rs->device, rs->query_pool, 0U, 4U, sizeof(ts), ts, sizeof(uint64_t),
                                VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WAIT_BIT );
    double const scale = 1e-6 * (double)rs->caps.props.limits.timestampPeriod;
    rs->last_stats.gpu_upload_ms   = (double)((ts[1] - ts[0]) & rs->caps.ts_mask) * scale;
    rs->last_stats.gpu_kernel_ms   = (double)((ts[2] - ts[1]) & rs->caps.ts_mask) * scale;
    rs->last_stats.gpu_readback_ms = (double)((ts[3] - ts[2]) & rs->caps.ts_mask) * scale;
    rs->last_stats.gpu_total_ms    = (double)((ts[3] - ts[0]) & rs->caps.ts_mask) * scale;
  } else {
    memset( &rs->last_stats, 0, sizeof(rs->last_stats) );
  }
  rs->last_stats.host_upload_ms = host_upload_ms;
  rs->last_stats.wall_ms        = rs_now_ms() - t0_wall;
}

static int
rs_submit_internal( fd_gpu_reedsol_t *                rs,
                    fd_gpu_reedsol_set_desc_t const * descs,
                    ulong                             n_sets,
                    int                               upload_from_stg,
                    ulong                             arena_upload_bytes,
                    uint                              max_shred_words,
                    VkBufferCopy const *              dl_regions,
                    uint                              dl_region_cnt,
                    int                               check_status,
                    double                            t0_wall,
                    double                            host_upload_ms,
                    int *                             opt_out_results ) {
  void * descs_dst = upload_from_stg ? rs->descs_stg.map : rs->descs_dev.map;
  ulong const descs_bytes  = n_sets * sizeof(fd_gpu_reedsol_set_desc_t);
  ulong const status_bytes = ((n_sets * sizeof(uint)) + 3UL) & ~3UL;

  if( (void const *)descs != descs_dst ) {
    memcpy( descs_dst, descs, descs_bytes );
  }

  uint n_tiles = (max_shred_words + 31U) / 32U;
  if( n_tiles == 0U ) n_tiles = 1U;

  VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
  if( rs->vk.BeginCommandBuffer( rs->cmd, &bi ) != VK_SUCCESS ) {
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  if( rs->query_pool ) {
    rs->vk.CmdResetQueryPool( rs->cmd, rs->query_pool, 0U, 4U );
    rs->vk.CmdWriteTimestamp( rs->cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, rs->query_pool, 0U );
  }

  if( check_status ) {
    rs->vk.CmdFillBuffer( rs->cmd, rs->status_dev.handle, 0U, status_bytes, 0U );
  }

  if( upload_from_stg ) {
    VkBufferCopy c_desc = { 0U, 0U, descs_bytes };
    rs->vk.CmdCopyBuffer( rs->cmd, rs->descs_stg.handle, rs->descs_dev.handle, 1U, &c_desc );
    if( arena_upload_bytes > 0UL ) {
      VkBufferCopy c_arena = { 0U, 0U, arena_upload_bytes };
      rs->vk.CmdCopyBuffer( rs->cmd, rs->arena_stg.handle, rs->arena_dev.handle, 1U, &c_arena );
    }
    VkMemoryBarrier mb_up = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT
    };
    rs->vk.CmdPipelineBarrier( rs->cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                               VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0U, 1U, &mb_up, 0U, NULL, 0U, NULL );
  } else {
    VkMemoryBarrier mb_host = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_HOST_WRITE_BIT | (check_status ? VK_ACCESS_TRANSFER_WRITE_BIT : 0U),
      .dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT
    };
    VkPipelineStageFlags src_stg = VK_PIPELINE_STAGE_HOST_BIT |
                                   (check_status ? VK_PIPELINE_STAGE_TRANSFER_BIT : 0U);
    rs->vk.CmdPipelineBarrier( rs->cmd, src_stg,
                               VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0U, 1U, &mb_host, 0U, NULL, 0U, NULL );
  }

  if( rs->query_pool ) {
    rs->vk.CmdWriteTimestamp( rs->cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, rs->query_pool, 1U );
  }

  rs->vk.CmdBindPipeline( rs->cmd, VK_PIPELINE_BIND_POINT_COMPUTE, rs->pipe );
  rs->vk.CmdBindDescriptorSets( rs->cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                                rs->pipe_layout, 0U, 1U, &rs->desc_set, 0U, NULL );

  rs_push_t pc = { .n_sets = (uint)n_sets, .first_set = 0U, ._pad0 = 0U, ._pad1 = 0U };
  rs->vk.CmdPushConstants( rs->cmd, rs->pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0U, sizeof(pc), &pc );
  rs->vk.CmdDispatch( rs->cmd, n_tiles, (uint)n_sets, 1U );

  if( rs->query_pool ) {
    rs->vk.CmdWriteTimestamp( rs->cmd, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, rs->query_pool, 2U );
  }

  if( dl_region_cnt > 0U || check_status ) {
    VkMemoryBarrier mb_dl = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT
    };
    rs->vk.CmdPipelineBarrier( rs->cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                               VK_PIPELINE_STAGE_TRANSFER_BIT, 0U, 1U, &mb_dl, 0U, NULL, 0U, NULL );

    if( dl_region_cnt > 0U ) {
      rs->vk.CmdCopyBuffer( rs->cmd, rs->arena_dev.handle, rs->arena_readback.handle,
                            dl_region_cnt, dl_regions );
    }
    if( check_status ) {
      VkBufferCopy c_st = { 0U, 0U, status_bytes };
      rs->vk.CmdCopyBuffer( rs->cmd, rs->status_dev.handle, rs->status_readback.handle, 1U, &c_st );
    }

    VkMemoryBarrier mb_rd = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_HOST_READ_BIT
    };
    rs->vk.CmdPipelineBarrier( rs->cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                               VK_PIPELINE_STAGE_HOST_BIT, 0U, 1U, &mb_rd, 0U, NULL, 0U, NULL );
  }

  if( rs->query_pool ) {
    rs->vk.CmdWriteTimestamp( rs->cmd, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, rs->query_pool, 3U );
  }

  if( rs->vk.EndCommandBuffer( rs->cmd ) != VK_SUCCESS ) return FD_GPU_COPROC_ERR_VULKAN;

  VkSubmitInfo si = {
    .sType              = VK_STRUCTURE_TYPE_SUBMIT_INFO,
    .commandBufferCount = 1U,
    .pCommandBuffers    = &rs->cmd
  };
  if( rs->vk.QueueSubmit( rs->queue, 1U, &si, VK_NULL_HANDLE ) != VK_SUCCESS ||
      rs->vk.QueueWaitIdle( rs->queue ) != VK_SUCCESS ) {
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  if( check_status && opt_out_results ) {
    uint const * st_words = (uint const *)rs->status_readback.map;
    for( ulong s = 0UL; s < n_sets; s++ ) {
      if( opt_out_results[s] == FD_REEDSOL_SUCCESS && (st_words[s] & 1U) != 0U ) {
        opt_out_results[s] = FD_REEDSOL_ERR_CORRUPT;
      }
    }
  }

  rs_record_stats( rs, t0_wall, host_upload_ms );
  return FD_GPU_COPROC_SUCCESS;
}

int
fd_gpu_reedsol_dispatch_arena( fd_gpu_reedsol_t *                rs,
                               fd_gpu_reedsol_set_desc_t const * descs,
                               ulong                             n_sets,
                               ulong                             arena_bytes_used,
                               uint                              max_shred_words,
                               int                               readback_arena,
                               int *                             opt_out_results ) {
  if( !rs || (!descs && n_sets > 0UL) ) return FD_GPU_COPROC_ERR_ARGS;
  if( n_sets == 0UL ) return FD_GPU_COPROC_SUCCESS;

  rs_lock( rs );
  if( n_sets > rs->max_sets || arena_bytes_used > rs->max_arena_bytes ) {
    rs_unlock( rs );
    return FD_GPU_COPROC_ERR_OVERFLOW;
  }

  double const t0 = rs_now_ms();
  if( opt_out_results ) {
    for( ulong s = 0UL; s < n_sets; s++ ) opt_out_results[s] = FD_REEDSOL_SUCCESS;
  }

  VkBufferCopy c_all = { 0U, 0U, arena_bytes_used };
  int rc = rs_submit_internal( rs, descs, n_sets,
                               /*upload_from_stg=*/!rs->use_direct_bar,
                               rs->use_direct_bar ? 0UL : arena_bytes_used,
                               max_shred_words,
                               (readback_arena && arena_bytes_used > 0UL) ? &c_all : NULL,
                               (readback_arena && arena_bytes_used > 0UL) ? 1U : 0U,
                               opt_out_results != NULL,
                               t0, 0.0, opt_out_results );
  rs_unlock( rs );
  return rc;
}

int
fd_gpu_reedsol_encode_batch( fd_gpu_reedsol_t *          rs,
                             fd_gpu_reedsol_job_t const *jobs,
                             ulong                       n_sets ) {
  if( !rs || (!jobs && n_sets > 0UL) ) return FD_GPU_COPROC_ERR_ARGS;
  if( n_sets == 0UL ) return FD_GPU_COPROC_SUCCESS;

  rs_lock( rs );
  if( n_sets > rs->max_sets ) {
    rs_unlock( rs );
    return FD_GPU_COPROC_ERR_OVERFLOW;
  }

  double const t0 = rs_now_ms();
  /* Always pack scattered host shred pointers into HOST_CACHED staging + 1 contiguous PCIe DMA! */
  fd_gpu_reedsol_set_desc_t * descs = (fd_gpu_reedsol_set_desc_t *)rs->descs_stg.map;
  uchar *                     arena = (uchar *)rs->arena_stg.map;

  ulong cur_word_off    = 0UL;
  uint  max_shred_words = 0U;

  for( ulong s = 0UL; s < n_sets; s++ ) {
    fd_gpu_reedsol_job_t const * j = &jobs[s];
    if( !j->data_shreds || !j->parity_shreds ) {
      rs_unlock( rs );
      return FD_GPU_COPROC_ERR_ARGS;
    }
    uint const words   = (uint)((j->shred_sz + 3UL) >> 2);
    /* Align every shred to 32 uint32 words (128B cache line) */
    uint const wstride = (words + 31U) & ~31U;
    ulong const tot_shreds = j->data_shred_cnt + j->parity_shred_cnt;
    ulong const set_words  = tot_shreds * (ulong)wstride;
    if( (cur_word_off + set_words) * sizeof(uint) > rs->max_arena_bytes ||
        cur_word_off > (ulong)UINT32_MAX ) {
      rs_unlock( rs );
      return FD_GPU_COPROC_ERR_OVERFLOW;
    }

    if( fd_gpu_reedsol_prepare_encode_desc( &descs[s], j->data_shred_cnt, j->parity_shred_cnt,
                                            j->shred_sz, wstride, (uint)cur_word_off ) != FD_REEDSOL_SUCCESS ) {
      rs_unlock( rs );
      return FD_GPU_COPROC_ERR_ARGS;
    }

    for( ulong d = 0UL; d < j->data_shred_cnt; d++ ) {
      uchar * dst = arena + ((cur_word_off + d * (ulong)wstride) * sizeof(uint));
      memcpy( dst, j->data_shreds[d], j->shred_sz );
    }

    if( words > max_shred_words ) max_shred_words = words;
    cur_word_off += set_words;
  }

  double const host_upload_ms = rs_now_ms() - t0;
  ulong const  arena_bytes    = cur_word_off * sizeof(uint);
  VkBufferCopy const c_all    = { .srcOffset = 0U, .dstOffset = 0U, .size = arena_bytes };

  int rc = rs_submit_internal( rs, descs, n_sets, /*upload_from_stg=*/1,
                               arena_bytes, max_shred_words,
                               &c_all, 1U, /*check_status=*/0,
                               t0, host_upload_ms, NULL );
  if( rc == FD_GPU_COPROC_SUCCESS ) {
    uchar const * rb = (uchar const *)rs->arena_readback.map;
    for( ulong s = 0UL; s < n_sets; s++ ) {
      fd_gpu_reedsol_job_t const *      j  = &jobs[s];
      fd_gpu_reedsol_set_desc_t const * ds = &descs[s];
      for( ulong p = 0UL; p < j->parity_shred_cnt; p++ ) {
        ulong off = ((ulong)ds->base_word_off + (j->data_shred_cnt + p) * (ulong)ds->shred_word_stride) * sizeof(uint);
        memcpy( j->parity_shreds[p], rb + off, j->shred_sz );
      }
    }
    rs->last_stats.wall_ms = rs_now_ms() - t0;
  }

  rs_unlock( rs );
  return rc;
}

int
fd_gpu_reedsol_recover_batch( fd_gpu_reedsol_t *          rs,
                              fd_gpu_reedsol_job_t const *jobs,
                              ulong                       n_sets,
                              int *                       out_results ) {
  if( !rs || (!jobs && n_sets > 0UL) || (!out_results && n_sets > 0UL) ) {
    return FD_GPU_COPROC_ERR_ARGS;
  }
  if( n_sets == 0UL ) return FD_GPU_COPROC_SUCCESS;

  rs_lock( rs );
  if( n_sets > rs->max_sets ) {
    rs_unlock( rs );
    return FD_GPU_COPROC_ERR_OVERFLOW;
  }

  double const t0 = rs_now_ms();
  fd_gpu_reedsol_set_desc_t * descs = (fd_gpu_reedsol_set_desc_t *)rs->descs_stg.map;
  uchar *                     arena = (uchar *)rs->arena_stg.map;

  ulong cur_word_off    = 0UL;
  uint  max_shred_words = 0U;
  uint  active_sets     = 0U;

  ulong * job_to_slot = (ulong *)malloc( n_sets * sizeof(ulong) );
  int *   slot_res    = (int *)malloc( n_sets * sizeof(int) );
  if( !job_to_slot || !slot_res ) {
    free( job_to_slot );
    free( slot_res );
    rs_unlock( rs );
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  for( ulong s = 0UL; s < n_sets; s++ ) {
    fd_gpu_reedsol_job_t const * j = &jobs[s];
    if( !j->shreds || !j->erased ) {
      free( job_to_slot ); free( slot_res );
      rs_unlock( rs );
      return FD_GPU_COPROC_ERR_ARGS;
    }

    uint const  words      = (uint)((j->shred_sz + 3UL) >> 2);
    uint const  wstride    = (words + 31U) & ~31U;
    ulong const tot_shreds = j->data_shred_cnt + j->parity_shred_cnt;
    ulong const set_words  = tot_shreds * (ulong)wstride;

    if( (cur_word_off + set_words) * sizeof(uint) > rs->max_arena_bytes ||
        cur_word_off > (ulong)UINT32_MAX ) {
      free( job_to_slot ); free( slot_res );
      rs_unlock( rs );
      return FD_GPU_COPROC_ERR_OVERFLOW;
    }

    fd_gpu_reedsol_set_desc_t tmp_desc;
    int prc = fd_gpu_reedsol_prepare_recover_desc( &tmp_desc, j->data_shred_cnt, j->parity_shred_cnt,
                                                   j->shred_sz, j->erased, wstride, (uint)cur_word_off );
    if( prc != FD_REEDSOL_SUCCESS ) {
      out_results[s] = prc; /* FD_REEDSOL_ERR_PARTIAL */
      job_to_slot[s] = ULONG_MAX;
      continue;
    }

    uint slot = active_sets++;
    descs[slot]     = tmp_desc;
    slot_res[slot]  = FD_REEDSOL_SUCCESS;
    job_to_slot[s]  = (ulong)slot;

    for( ulong i = 0UL; i < tot_shreds; i++ ) {
      if( !j->erased[i] ) {
        uchar * dst = arena + ((cur_word_off + i * (ulong)wstride) * sizeof(uint));
        memcpy( dst, j->shreds[i], j->shred_sz );
        uint rem = (uint)(j->shred_sz & 3UL);
        if( rem != 0U ) memset( dst + j->shred_sz, 0, 4U - rem );
      }
    }

    if( words > max_shred_words ) max_shred_words = words;
    cur_word_off += set_words;
  }

  double const host_upload_ms = rs_now_ms() - t0;
  int rc = FD_GPU_COPROC_SUCCESS;

  if( active_sets > 0U ) {
    ulong const  arena_bytes = cur_word_off * sizeof(uint);
    VkBufferCopy const c_all = { .srcOffset = 0U, .dstOffset = 0U, .size = arena_bytes };
    rc = rs_submit_internal( rs, descs, (ulong)active_sets, /*upload_from_stg=*/1,
                             arena_bytes, max_shred_words,
                             &c_all, 1U, /*check_status=*/1,
                             t0, host_upload_ms, slot_res );
    if( rc == FD_GPU_COPROC_SUCCESS ) {
      uchar const * rb = (uchar const *)rs->arena_readback.map;
      for( ulong s = 0UL; s < n_sets; s++ ) {
        ulong slot = job_to_slot[s];
        if( slot == ULONG_MAX ) continue;
        out_results[s] = slot_res[slot];
        if( slot_res[slot] == FD_REEDSOL_SUCCESS ) {
          fd_gpu_reedsol_job_t const *      j  = &jobs[s];
          fd_gpu_reedsol_set_desc_t const * ds = &descs[slot];
          ulong const tot_shreds = j->data_shred_cnt + j->parity_shred_cnt;
          for( ulong i = 0UL; i < tot_shreds; i++ ) {
            if( j->erased[i] ) {
              ulong off = ((ulong)ds->base_word_off + i * (ulong)ds->shred_word_stride) * sizeof(uint);
              memcpy( j->shreds[i], rb + off, j->shred_sz );
            }
          }
        }
      }
      rs->last_stats.wall_ms = rs_now_ms() - t0;
    }
  }

  free( job_to_slot );
  free( slot_res );
  rs_unlock( rs );
  return rc;
}

#else /* !FD_HAS_VULKAN_HEADERS */

struct fd_gpu_reedsol { int unused; };

fd_gpu_reedsol_t * fd_gpu_reedsol_init( fd_gpu_reedsol_cfg_t const * cfg ) { (void)cfg; return NULL; }
void fd_gpu_reedsol_destroy( fd_gpu_reedsol_t * rs ) { (void)rs; }
char const * fd_gpu_reedsol_device_name( fd_gpu_reedsol_t const * rs ) { (void)rs; return ""; }
int fd_gpu_reedsol_has_resizable_bar( fd_gpu_reedsol_t const * rs ) { (void)rs; return 0; }
uint fd_gpu_reedsol_subgroup_size( fd_gpu_reedsol_t const * rs ) { (void)rs; return 0U; }
void fd_gpu_reedsol_last_stats( fd_gpu_reedsol_t const * rs, fd_gpu_coproc_stats_t * out_stats ) {
  (void)rs; if( out_stats ) memset( out_stats, 0, sizeof(*out_stats) );
}
fd_gpu_reedsol_set_desc_t * fd_gpu_reedsol_descs_map( fd_gpu_reedsol_t * rs, ulong * out_max_sets ) {
  (void)rs; if( out_max_sets ) *out_max_sets = 0UL; return NULL;
}
uchar * fd_gpu_reedsol_arena_map( fd_gpu_reedsol_t * rs, ulong * out_max_bytes ) {
  (void)rs; if( out_max_bytes ) *out_max_bytes = 0UL; return NULL;
}
int fd_gpu_reedsol_dispatch_arena( fd_gpu_reedsol_t * rs, fd_gpu_reedsol_set_desc_t const * descs,
                                   ulong n_sets, ulong arena_bytes_used, uint max_shred_words,
                                   int readback_arena, int * opt_out_results ) {
  (void)rs; (void)descs; (void)n_sets; (void)arena_bytes_used; (void)max_shred_words;
  (void)readback_arena; (void)opt_out_results;
  return FD_GPU_COPROC_ERR_VULKAN;
}
int fd_gpu_reedsol_encode_batch( fd_gpu_reedsol_t * rs, fd_gpu_reedsol_job_t const * jobs, ulong n_sets ) {
  (void)rs; (void)jobs; (void)n_sets; return FD_GPU_COPROC_ERR_VULKAN;
}
int fd_gpu_reedsol_recover_batch( fd_gpu_reedsol_t * rs, fd_gpu_reedsol_job_t const * jobs,
                                  ulong n_sets, int * out_results ) {
  (void)rs; (void)jobs; (void)n_sets; (void)out_results; return FD_GPU_COPROC_ERR_VULKAN;
}

#endif /* FD_HAS_VULKAN_HEADERS */
