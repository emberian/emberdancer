#define _POSIX_C_SOURCE 200809L
#include "fd_gpu_coproc.h"
#include "fd_vk_dyn.h"
#include "../ed25519/fd_curve25519.h"
#include "../ed25519/fd_f25519.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if FD_HAS_VULKAN_HEADERS

#include "fd_gpu_shaders_glsl.h"

#ifdef FD_GPU_EMBED_SHADERS
#include "fd_gpu_shaders_spv.h"
#endif

#define FD_GPU_DEFAULT_MAX_ACCT_ITEMS    (32768UL)
#define FD_GPU_DEFAULT_MAX_ACCT_ARENA_SZ (128UL << 20) /* 128 MiB */
#define FD_GPU_DEFAULT_MAX_ED25519_ITEMS (65536UL)
#define FD_GPU_DEFAULT_MAX_MSG_ARENA_SZ  (64UL  << 20) /*  64 MiB */
#define FD_GPU_LTHASH_MAX_WGS            (160U)        /* 4 WGs/CU on 40-CU RX 6750 XT */

typedef struct {
  VkBuffer       handle;
  VkDeviceMemory memory;
  VkDeviceSize   size;
  void *         map;
} fd_vk_buf_t;

typedef struct {
  uint n_items;
  uint arg1; /* lthash: mode; ed25519: first_idx */
  uint arg2; /* lthash: first_idx */
  uint arg3;
} fd_gpu_push_t;

struct fd_gpu_coproc {
  fd_vk_api_t                vk;
  pthread_mutex_t            submit_mu;
  int                        mu_init;

  VkInstance                 instance;
  VkPhysicalDevice           phys_dev;
  VkPhysicalDeviceProperties props;
  fd_vk_caps_t               caps;
  VkDevice                   device;
  VkQueue                    queue;
  VkCommandPool              cmd_pool;
  VkCommandBuffer            cmd;
  VkQueryPool                query_pool;
  ulong                      ts_mask;
  uint                       subgroup_size;
  int                        has_bar;
  int                        use_direct_bar;
  char                       dev_name[256];

  /* Pipelines & descriptor sets */
  VkDescriptorPool           desc_pool;
  VkDescriptorSetLayout      lthash_set_layout;
  VkPipelineLayout           lthash_pipe_layout;
  VkPipeline                 lthash_pipe;
  VkDescriptorSet            lthash_set;

  VkDescriptorSetLayout      ed25519_set_layout;
  VkPipelineLayout           ed25519_pipe_layout;
  VkPipeline                 ed25519_pipe;
  VkDescriptorSet            ed25519_set;

  /* Persistent LtHash buffers */
  ulong                      max_acct_items;
  ulong                      max_acct_arena_sz;
  fd_vk_buf_t                acct_items_dev;
  fd_vk_buf_t                acct_items_stg;
  fd_vk_buf_t                acct_arena_dev;
  fd_vk_buf_t                acct_arena_stg;
  fd_vk_buf_t                lthash_partials_dev;
  fd_vk_buf_t                lthash_readback; /* 2048B HOST_CACHED */

  uchar const *              bound_acct_arena;
  ulong                      bound_acct_arena_sz;

  /* Persistent Ed25519 buffers */
  ulong                      max_ed25519_items;
  ulong                      max_msg_arena_sz;
  fd_vk_buf_t                b_comb_dev;      /* 64 KiB precomputed [1..8][16^i]B */
  fd_vk_buf_t                ed_items_dev;
  fd_vk_buf_t                ed_items_stg;
  fd_vk_buf_t                msg_arena_dev;
  fd_vk_buf_t                msg_arena_stg;
  fd_vk_buf_t                ed_flags_dev;
  fd_vk_buf_t                ed_flags_readback; /* HOST_CACHED */

  fd_gpu_coproc_stats_t      last_stats;

  ulong                      inject_failures; /* fd_gpu_coproc_inject_failures */
};

static double
now_ms( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return 1000.0 * (double)ts.tv_sec + 1e-6 * (double)ts.tv_nsec;
}

static int
alloc_vk_buf( fd_gpu_coproc_t *     gpu,
              VkDeviceSize          bytes,
              VkBufferUsageFlags    usage,
              VkMemoryPropertyFlags req_flags,
              fd_vk_buf_t *         out ) {
  memset( out, 0, sizeof(*out) );
  VkDeviceSize alloc_sz = (bytes < 64U) ? 64U : ((bytes + 63U) & ~(VkDeviceSize)63U);
  if( alloc_sz > gpu->props.limits.maxStorageBufferRange &&
      (usage & VK_BUFFER_USAGE_STORAGE_BUFFER_BIT) ) {
    return FD_GPU_COPROC_ERR_OVERFLOW;
  }

  VkBufferCreateInfo bci = {
    .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
    .size  = alloc_sz,
    .usage = usage
  };
  if( gpu->vk.CreateBuffer( gpu->device, &bci, NULL, &out->handle ) != VK_SUCCESS ) {
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  VkMemoryRequirements mreq;
  gpu->vk.GetBufferMemoryRequirements( gpu->device, out->handle, &mreq );

  VkPhysicalDeviceMemoryProperties mprops;
  gpu->vk.GetPhysicalDeviceMemoryProperties( gpu->phys_dev, &mprops );

  uint mem_idx = UINT32_MAX;
  for( uint i = 0U; i < mprops.memoryTypeCount; i++ ) {
    if( (mreq.memoryTypeBits & (1U << i)) &&
        (mprops.memoryTypes[i].propertyFlags & req_flags) == req_flags ) {
      mem_idx = i;
      break;
    }
  }
  if( mem_idx == UINT32_MAX ) {
    gpu->vk.DestroyBuffer( gpu->device, out->handle, NULL );
    out->handle = VK_NULL_HANDLE;
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  VkMemoryAllocateInfo mai = {
    .sType           = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
    .allocationSize  = mreq.size,
    .memoryTypeIndex = mem_idx
  };
  if( gpu->vk.AllocateMemory( gpu->device, &mai, NULL, &out->memory ) != VK_SUCCESS ) {
    gpu->vk.DestroyBuffer( gpu->device, out->handle, NULL );
    out->handle = VK_NULL_HANDLE;
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  if( gpu->vk.BindBufferMemory( gpu->device, out->handle, out->memory, 0U ) != VK_SUCCESS ) {
    gpu->vk.FreeMemory( gpu->device, out->memory, NULL );
    gpu->vk.DestroyBuffer( gpu->device, out->handle, NULL );
    memset( out, 0, sizeof(*out) );
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  if( req_flags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT ) {
    if( gpu->vk.MapMemory( gpu->device, out->memory, 0U, alloc_sz, 0U, &out->map ) != VK_SUCCESS ) {
      gpu->vk.FreeMemory( gpu->device, out->memory, NULL );
      gpu->vk.DestroyBuffer( gpu->device, out->handle, NULL );
      memset( out, 0, sizeof(*out) );
      return FD_GPU_COPROC_ERR_VULKAN;
    }
  }
  out->size = alloc_sz;
  return FD_GPU_COPROC_SUCCESS;
}

static void
free_vk_buf( fd_gpu_coproc_t * gpu, fd_vk_buf_t * b ) {
  if( !b || !gpu || !gpu->device ) return;
  if( b->map && b->memory ) gpu->vk.UnmapMemory( gpu->device, b->memory );
  if( b->handle )           gpu->vk.DestroyBuffer( gpu->device, b->handle, NULL );
  if( b->memory )           gpu->vk.FreeMemory( gpu->device, b->memory, NULL );
  memset( b, 0, sizeof(*b) );
}

static int
create_compute_pipeline( fd_gpu_coproc_t *  gpu,
                         VkPipelineLayout   pipe_layout,
                         uint const *       spv_words,
                         ulong              spv_bytes,
                         VkPipeline *       out_pipe ) {
  return (fd_vk_create_compute_pipeline( &gpu->vk, gpu->device, &gpu->caps,
                                         pipe_layout, spv_words, spv_bytes, out_pipe ) == 0)
           ? FD_GPU_COPROC_SUCCESS
           : FD_GPU_COPROC_ERR_VULKAN;
}

/* Pack a canonical 32-byte little-endian GF(2^255-19) field element into
   Fiat-Crypto curve25519_32's 10-limb (26,25,26,25,26,25,26,25,26,25) layout. */
static void
pack_fiat10_from_le32( uchar const b[32], uint out_limbs[10] ) {
  uint w[8];
  memcpy( w, b, 32UL );
  uint w7 = w[7] & 0x7fffffffU;
  out_limbs[0] =   w[0]                         & 0x3ffffffU;
  out_limbs[1] = ((w[0] >> 26) | (w[1] <<  6))  & 0x1ffffffU;
  out_limbs[2] = ((w[1] >> 19) | (w[2] << 13))  & 0x3ffffffU;
  out_limbs[3] = ((w[2] >> 13) | (w[3] << 19))  & 0x1ffffffU;
  out_limbs[4] =  (w[3] >>  6)                  & 0x3ffffffU;
  out_limbs[5] =   w[4]                         & 0x1ffffffU;
  out_limbs[6] = ((w[4] >> 25) | (w[5] <<  7))  & 0x3ffffffU;
  out_limbs[7] = ((w[5] >> 19) | (w[6] << 13))  & 0x1ffffffU;
  out_limbs[8] = ((w[6] >> 12) | (w7   << 20))  & 0x3ffffffU;
  out_limbs[9] =  (w7   >>  6)                  & 0x1ffffffU;
}

/* Build the 64 x 8 precomputed fixed-base comb table [1..8][16^i]B in
   extended affine table form (Y+X, Y-X, 2*d*T), 32 uint32 words per entry. */
static int
init_ed25519_base_comb_table( fd_gpu_coproc_t * gpu ) {
  static uchar const B_bytes[32] = {
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66
  };
  static uchar const two_d_bytes[32] = {
    0x59, 0xf1, 0xb2, 0x26, 0x94, 0x9b, 0xd6, 0xeb,
    0x56, 0xb1, 0x83, 0x82, 0x9a, 0x14, 0xe0, 0x00,
    0x30, 0xd1, 0xf3, 0xee, 0xf2, 0x80, 0x8e, 0x19,
    0xe7, 0xfc, 0xdf, 0x56, 0xdc, 0xd9, 0x06, 0x24
  };

  ulong const tbl_bytes = 64UL * 8UL * 32UL * sizeof(uint); /* 65536 bytes */
  fd_vk_buf_t stg;
  if( alloc_vk_buf( gpu, tbl_bytes, VK_BUFFER_USAGE_TRANSFER_SRC_BIT,
                    VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                    VK_MEMORY_PROPERTY_HOST_COHERENT_BIT |
                    VK_MEMORY_PROPERTY_HOST_CACHED_BIT, &stg ) != FD_GPU_COPROC_SUCCESS ) {
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  uint * dst = (uint *)stg.map;
  memset( dst, 0, tbl_bytes );

  fd_f25519_t two_d[1];
  fd_f25519_frombytes( two_d, two_d_bytes );

  fd_ed25519_point_t base_pow[1];
  if( !fd_ed25519_point_frombytes( base_pow, B_bytes ) ) {
    free_vk_buf( gpu, &stg );
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  for( uint i = 0U; i < 64U; i++ ) {
    if( i > 0U ) {
      fd_ed25519_point_dbln( base_pow, base_pow, 4 );
    }
    fd_ed25519_point_t cur[1];
    fd_ed25519_point_set( cur, base_pow );

    for( uint e = 0U; e < 8U; e++ ) {
      if( e > 0U ) {
        fd_ed25519_point_add( cur, cur, base_pow );
      }
      fd_ed25519_point_t aff[1];
      fd_ed25519_point_set( aff, cur );
      fd_curve25519_into_affine( aff );

      fd_f25519_t x[1], y[1], z[1], t[1], ypx[1], ymx[1], t2d[1];
      fd_ed25519_point_to( x, y, z, t, aff );
      fd_f25519_add( ypx, y, x );
      fd_f25519_sub( ymx, y, x );
      fd_f25519_mul( t2d, two_d, t );

      uchar ypx_b[32], ymx_b[32], t2d_b[32];
      fd_f25519_tobytes( ypx_b, ypx );
      fd_f25519_tobytes( ymx_b, ymx );
      fd_f25519_tobytes( t2d_b, t2d );

      uint * ent = dst + ((ulong)(i * 8U + e) * 32UL);
      pack_fiat10_from_le32( ypx_b, ent +  0 );
      pack_fiat10_from_le32( ymx_b, ent + 10 );
      pack_fiat10_from_le32( t2d_b, ent + 20 );
    }
  }

  VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
  gpu->vk.BeginCommandBuffer( gpu->cmd, &bi );
  VkBufferCopy copy_reg = { .srcOffset = 0U, .dstOffset = 0U, .size = tbl_bytes };
  gpu->vk.CmdCopyBuffer( gpu->cmd, stg.handle, gpu->b_comb_dev.handle, 1U, &copy_reg );
  VkMemoryBarrier mb = {
    .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
    .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
    .dstAccessMask = VK_ACCESS_SHADER_READ_BIT
  };
  gpu->vk.CmdPipelineBarrier( gpu->cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                              VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0U, 1U, &mb, 0U, NULL, 0U, NULL );
  gpu->vk.EndCommandBuffer( gpu->cmd );

  VkSubmitInfo si = {
    .sType              = VK_STRUCTURE_TYPE_SUBMIT_INFO,
    .commandBufferCount = 1U,
    .pCommandBuffers    = &gpu->cmd
  };
  VkResult rc0 = gpu->vk.QueueSubmit( gpu->queue, 1U, &si, VK_NULL_HANDLE );
  VkResult rc1 = gpu->vk.QueueWaitIdle( gpu->queue );
  free_vk_buf( gpu, &stg );
  return (rc0 == VK_SUCCESS && rc1 == VK_SUCCESS) ? FD_GPU_COPROC_SUCCESS : FD_GPU_COPROC_ERR_VULKAN;
}

static void
bind_ssbo( fd_gpu_coproc_t * gpu, VkDescriptorSet set, uint binding, fd_vk_buf_t const * buf ) {
  VkDescriptorBufferInfo dbi = {
    .buffer = buf->handle,
    .offset = 0U,
    .range  = buf->size
  };
  VkWriteDescriptorSet w = {
    .sType           = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
    .dstSet          = set,
    .dstBinding      = binding,
    .descriptorCount = 1U,
    .descriptorType  = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
    .pBufferInfo     = &dbi
  };
  gpu->vk.UpdateDescriptorSets( gpu->device, 1U, &w, 0U, NULL );
}

fd_gpu_coproc_t *
fd_gpu_coproc_init( fd_gpu_coproc_cfg_t const * cfg ) {
  fd_gpu_coproc_t * gpu = (fd_gpu_coproc_t *)calloc( 1UL, sizeof(fd_gpu_coproc_t) );
  if( !gpu ) return NULL;

  if( pthread_mutex_init( &gpu->submit_mu, NULL ) != 0 ) {
    free( gpu );
    return NULL;
  }
  gpu->mu_init = 1;

  if( fd_vk_load_global( &gpu->vk ) != 0 ) {
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }

  gpu->max_acct_items    = (cfg && cfg->max_acct_items)    ? cfg->max_acct_items    : FD_GPU_DEFAULT_MAX_ACCT_ITEMS;
  gpu->max_acct_arena_sz = (cfg && cfg->max_acct_arena_sz) ? cfg->max_acct_arena_sz : FD_GPU_DEFAULT_MAX_ACCT_ARENA_SZ;
  gpu->max_ed25519_items = (cfg && cfg->max_ed25519_items) ? cfg->max_ed25519_items : FD_GPU_DEFAULT_MAX_ED25519_ITEMS;
  gpu->max_msg_arena_sz  = (cfg && cfg->max_msg_arena_sz)  ? cfg->max_msg_arena_sz  : FD_GPU_DEFAULT_MAX_MSG_ARENA_SZ;

  VkApplicationInfo app = {
    .sType            = VK_STRUCTURE_TYPE_APPLICATION_INFO,
    .pApplicationName = "emberdancer_gpu_coproc",
    .apiVersion       = VK_API_VERSION_1_3
  };
  VkInstanceCreateInfo ici = {
    .sType            = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
    .pApplicationInfo = &app
  };
  if( gpu->vk.CreateInstance( &ici, NULL, &gpu->instance ) != VK_SUCCESS ||
      fd_vk_load_instance( &gpu->vk, gpu->instance ) != 0 ) {
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }

  uint const req_sg = VK_SUBGROUP_FEATURE_BASIC_BIT |
                      VK_SUBGROUP_FEATURE_BALLOT_BIT |
                      VK_SUBGROUP_FEATURE_SHUFFLE_BIT;
  if( fd_vk_select_and_create_device( &gpu->vk, gpu->instance, req_sg,
                                      /*req_int64=*/1,
                                      (cfg && cfg->force_wave64) ? 1 : 0,
                                      &gpu->caps, &gpu->device, &gpu->queue ) != 0 ) {
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }

  gpu->phys_dev       = gpu->caps.phys_dev;
  gpu->props          = gpu->caps.props;
  gpu->ts_mask        = (ulong)gpu->caps.ts_mask;
  gpu->subgroup_size  = gpu->caps.subgroup_size;
  gpu->has_bar        = gpu->caps.has_bar;
  gpu->use_direct_bar = (gpu->has_bar && !(cfg && cfg->force_staging)) ? 1 : 0;
  snprintf( gpu->dev_name, sizeof(gpu->dev_name), "%s", gpu->props.deviceName );

  VkMemoryPropertyFlags const bar_flags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT |
                                          VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                          VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  uint const qfam = gpu->caps.queue_family;

  VkCommandPoolCreateInfo cpci = {
    .sType            = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
    .flags            = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
    .queueFamilyIndex = qfam
  };
  if( gpu->vk.CreateCommandPool( gpu->device, &cpci, NULL, &gpu->cmd_pool ) != VK_SUCCESS ) {
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }
  VkCommandBufferAllocateInfo cbai = {
    .sType              = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
    .commandPool        = gpu->cmd_pool,
    .level              = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
    .commandBufferCount = 1U
  };
  if( gpu->vk.AllocateCommandBuffers( gpu->device, &cbai, &gpu->cmd ) != VK_SUCCESS ) {
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }

  VkQueryPoolCreateInfo qpci = {
    .sType      = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO,
    .queryType  = VK_QUERY_TYPE_TIMESTAMP,
    .queryCount = 4U
  };
  if( gpu->vk.CreateQueryPool( gpu->device, &qpci, NULL, &gpu->query_pool ) != VK_SUCCESS ) {
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }

  /* Descriptor layouts, pool, sets & pipeline layouts */
  VkDescriptorSetLayoutBinding b4[4];
  for( uint i = 0U; i < 4U; i++ ) {
    b4[i] = (VkDescriptorSetLayoutBinding){
      .binding         = i,
      .descriptorType  = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
      .descriptorCount = 1U,
      .stageFlags      = VK_SHADER_STAGE_COMPUTE_BIT
    };
  }
  VkDescriptorSetLayoutCreateInfo dl3 = {
    .sType        = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
    .bindingCount = 3U,
    .pBindings    = b4
  };
  VkDescriptorSetLayoutCreateInfo dl4 = {
    .sType        = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
    .bindingCount = 4U,
    .pBindings    = b4
  };
  if( gpu->vk.CreateDescriptorSetLayout( gpu->device, &dl3, NULL, &gpu->lthash_set_layout ) != VK_SUCCESS ||
      gpu->vk.CreateDescriptorSetLayout( gpu->device, &dl4, NULL, &gpu->ed25519_set_layout ) != VK_SUCCESS ) {
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }

  VkDescriptorPoolSize psz = { VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 7U };
  VkDescriptorPoolCreateInfo dpci = {
    .sType         = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
    .maxSets       = 2U,
    .poolSizeCount = 1U,
    .pPoolSizes    = &psz
  };
  if( gpu->vk.CreateDescriptorPool( gpu->device, &dpci, NULL, &gpu->desc_pool ) != VK_SUCCESS ) {
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }

  VkDescriptorSetLayout layouts[2] = { gpu->lthash_set_layout, gpu->ed25519_set_layout };
  VkDescriptorSet sets[2] = { VK_NULL_HANDLE, VK_NULL_HANDLE };
  VkDescriptorSetAllocateInfo dsai = {
    .sType              = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
    .descriptorPool     = gpu->desc_pool,
    .descriptorSetCount = 2U,
    .pSetLayouts        = layouts
  };
  if( gpu->vk.AllocateDescriptorSets( gpu->device, &dsai, sets ) != VK_SUCCESS ) {
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }
  gpu->lthash_set  = sets[0];
  gpu->ed25519_set = sets[1];

  VkPushConstantRange pcr = {
    .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
    .offset     = 0U,
    .size       = sizeof(fd_gpu_push_t)
  };
  VkPipelineLayoutCreateInfo pl_lt = {
    .sType                  = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
    .setLayoutCount         = 1U,
    .pSetLayouts            = &gpu->lthash_set_layout,
    .pushConstantRangeCount = 1U,
    .pPushConstantRanges    = &pcr
  };
  VkPipelineLayoutCreateInfo pl_ed = {
    .sType                  = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
    .setLayoutCount         = 1U,
    .pSetLayouts            = &gpu->ed25519_set_layout,
    .pushConstantRangeCount = 1U,
    .pPushConstantRanges    = &pcr
  };
  if( gpu->vk.CreatePipelineLayout( gpu->device, &pl_lt, NULL, &gpu->lthash_pipe_layout ) != VK_SUCCESS ||
      gpu->vk.CreatePipelineLayout( gpu->device, &pl_ed, NULL, &gpu->ed25519_pipe_layout ) != VK_SUCCESS ) {
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }

  /* Load SPIR-V shaders: explicit spv_path -> embedded SPIR-V -> cached GLSL compile */
  uint *       lt_spv_dyn = NULL;
  uint const * lt_spv     = NULL;
  ulong        lt_spv_sz  = 0UL;
  if( cfg && cfg->lthash_spv_path ) {
    lt_spv_dyn = fd_vk_read_spv_file( cfg->lthash_spv_path, &lt_spv_sz );
    lt_spv     = lt_spv_dyn;
  }
#ifdef FD_GPU_EMBED_SHADERS
  if( !lt_spv ) {
    lt_spv    = fd_gpu_blake3_lthash_spv;
    lt_spv_sz = sizeof(fd_gpu_blake3_lthash_spv);
  }
#endif
  if( !lt_spv ) {
    if( fd_vk_compile_glsl_to_spv( fd_gpu_blake3_lthash_glsl,
                                   sizeof(fd_gpu_blake3_lthash_glsl) - 1UL,
                                   "blake3_lthash", &lt_spv_dyn, &lt_spv_sz ) == 0 ) {
      lt_spv = lt_spv_dyn;
    }
  }

  uint *       ed_spv_dyn = NULL;
  uint const * ed_spv     = NULL;
  ulong        ed_spv_sz  = 0UL;
  if( cfg && cfg->ed25519_spv_path ) {
    ed_spv_dyn = fd_vk_read_spv_file( cfg->ed25519_spv_path, &ed_spv_sz );
    ed_spv     = ed_spv_dyn;
  }
#ifdef FD_GPU_EMBED_SHADERS
  if( !ed_spv ) {
    ed_spv    = fd_gpu_ed25519_verify_spv;
    ed_spv_sz = sizeof(fd_gpu_ed25519_verify_spv);
  }
#endif
  if( !ed_spv ) {
    if( fd_vk_compile_glsl_to_spv( fd_gpu_ed25519_verify_glsl,
                                   sizeof(fd_gpu_ed25519_verify_glsl) - 1UL,
                                   "ed25519_verify", &ed_spv_dyn, &ed_spv_sz ) == 0 ) {
      ed_spv = ed_spv_dyn;
    }
  }

  if( !lt_spv || !ed_spv ||
      create_compute_pipeline( gpu, gpu->lthash_pipe_layout,  lt_spv, lt_spv_sz, &gpu->lthash_pipe  ) != FD_GPU_COPROC_SUCCESS ||
      create_compute_pipeline( gpu, gpu->ed25519_pipe_layout, ed_spv, ed_spv_sz, &gpu->ed25519_pipe ) != FD_GPU_COPROC_SUCCESS ) {
    free( lt_spv_dyn );
    free( ed_spv_dyn );
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }
  free( lt_spv_dyn );
  free( ed_spv_dyn );

  /* Allocate persistent buffers */
  VkBufferUsageFlags const ssbo_usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                                        VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                                        VK_BUFFER_USAGE_TRANSFER_DST_BIT;
  VkMemoryPropertyFlags const host_cached = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                            VK_MEMORY_PROPERTY_HOST_COHERENT_BIT |
                                            VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
  VkMemoryPropertyFlags const dev_only     = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
  VkMemoryPropertyFlags const in_mem_flags = gpu->use_direct_bar ? bar_flags : dev_only;

  ulong const acct_items_bytes = gpu->max_acct_items * sizeof(fd_gpu_acct_delta_t);
  ulong const partials_bytes   = (ulong)FD_GPU_LTHASH_MAX_WGS * FD_LTHASH_LEN_BYTES;
  ulong const ed_items_bytes   = gpu->max_ed25519_items * sizeof(fd_gpu_ed25519_item_t);
  ulong const ed_flags_bytes   = ((gpu->max_ed25519_items + 3UL) & ~3UL);

  if( alloc_vk_buf( gpu, acct_items_bytes,       ssbo_usage, in_mem_flags, &gpu->acct_items_dev      ) != 0 ||
      alloc_vk_buf( gpu, gpu->max_acct_arena_sz, ssbo_usage, in_mem_flags, &gpu->acct_arena_dev      ) != 0 ||
      alloc_vk_buf( gpu, partials_bytes,         ssbo_usage, dev_only,     &gpu->lthash_partials_dev ) != 0 ||
      alloc_vk_buf( gpu, FD_LTHASH_LEN_BYTES,    VK_BUFFER_USAGE_TRANSFER_DST_BIT, host_cached, &gpu->lthash_readback ) != 0 ||
      alloc_vk_buf( gpu, 65536UL,                ssbo_usage, dev_only,     &gpu->b_comb_dev          ) != 0 ||
      alloc_vk_buf( gpu, ed_items_bytes,         ssbo_usage, in_mem_flags, &gpu->ed_items_dev        ) != 0 ||
      alloc_vk_buf( gpu, gpu->max_msg_arena_sz,  ssbo_usage, in_mem_flags, &gpu->msg_arena_dev       ) != 0 ||
      alloc_vk_buf( gpu, ed_flags_bytes,         ssbo_usage, dev_only,     &gpu->ed_flags_dev        ) != 0 ||
      alloc_vk_buf( gpu, ed_flags_bytes,         VK_BUFFER_USAGE_TRANSFER_DST_BIT, host_cached, &gpu->ed_flags_readback ) != 0 ) {
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }

  if( !gpu->use_direct_bar ) {
    if( alloc_vk_buf( gpu, acct_items_bytes,       VK_BUFFER_USAGE_TRANSFER_SRC_BIT, host_cached, &gpu->acct_items_stg ) != 0 ||
        alloc_vk_buf( gpu, gpu->max_acct_arena_sz, VK_BUFFER_USAGE_TRANSFER_SRC_BIT, host_cached, &gpu->acct_arena_stg ) != 0 ||
        alloc_vk_buf( gpu, ed_items_bytes,         VK_BUFFER_USAGE_TRANSFER_SRC_BIT, host_cached, &gpu->ed_items_stg   ) != 0 ||
        alloc_vk_buf( gpu, gpu->max_msg_arena_sz,  VK_BUFFER_USAGE_TRANSFER_SRC_BIT, host_cached, &gpu->msg_arena_stg  ) != 0 ) {
      fd_gpu_coproc_destroy( gpu );
      return NULL;
    }
  }

  /* Bind persistent descriptor sets once for the lifetime of gpu */
  bind_ssbo( gpu, gpu->lthash_set,  0U, &gpu->acct_items_dev      );
  bind_ssbo( gpu, gpu->lthash_set,  1U, &gpu->acct_arena_dev      );
  bind_ssbo( gpu, gpu->lthash_set,  2U, &gpu->lthash_partials_dev );

  bind_ssbo( gpu, gpu->ed25519_set, 0U, &gpu->b_comb_dev    );
  bind_ssbo( gpu, gpu->ed25519_set, 1U, &gpu->ed_items_dev  );
  bind_ssbo( gpu, gpu->ed25519_set, 2U, &gpu->msg_arena_dev );
  bind_ssbo( gpu, gpu->ed25519_set, 3U, &gpu->ed_flags_dev  );

  gpu->bound_acct_arena    = (uchar const *)(gpu->use_direct_bar ? gpu->acct_arena_dev.map : gpu->acct_arena_stg.map);
  gpu->bound_acct_arena_sz = 0UL;

  if( init_ed25519_base_comb_table( gpu ) != FD_GPU_COPROC_SUCCESS ) {
    fd_gpu_coproc_destroy( gpu );
    return NULL;
  }

  return gpu;
}

void
fd_gpu_coproc_destroy( fd_gpu_coproc_t * gpu ) {
  if( !gpu ) return;
  if( gpu->device ) {
    gpu->vk.DeviceWaitIdle( gpu->device );
    free_vk_buf( gpu, &gpu->acct_items_dev );
    free_vk_buf( gpu, &gpu->acct_items_stg );
    free_vk_buf( gpu, &gpu->acct_arena_dev );
    free_vk_buf( gpu, &gpu->acct_arena_stg );
    free_vk_buf( gpu, &gpu->lthash_partials_dev );
    free_vk_buf( gpu, &gpu->lthash_readback );

    free_vk_buf( gpu, &gpu->b_comb_dev );
    free_vk_buf( gpu, &gpu->ed_items_dev );
    free_vk_buf( gpu, &gpu->ed_items_stg );
    free_vk_buf( gpu, &gpu->msg_arena_dev );
    free_vk_buf( gpu, &gpu->msg_arena_stg );
    free_vk_buf( gpu, &gpu->ed_flags_dev );
    free_vk_buf( gpu, &gpu->ed_flags_readback );

    if( gpu->lthash_pipe         ) gpu->vk.DestroyPipeline( gpu->device, gpu->lthash_pipe, NULL );
    if( gpu->ed25519_pipe        ) gpu->vk.DestroyPipeline( gpu->device, gpu->ed25519_pipe, NULL );
    if( gpu->lthash_pipe_layout  ) gpu->vk.DestroyPipelineLayout( gpu->device, gpu->lthash_pipe_layout, NULL );
    if( gpu->ed25519_pipe_layout ) gpu->vk.DestroyPipelineLayout( gpu->device, gpu->ed25519_pipe_layout, NULL );
    if( gpu->desc_pool           ) gpu->vk.DestroyDescriptorPool( gpu->device, gpu->desc_pool, NULL );
    if( gpu->lthash_set_layout   ) gpu->vk.DestroyDescriptorSetLayout( gpu->device, gpu->lthash_set_layout, NULL );
    if( gpu->ed25519_set_layout  ) gpu->vk.DestroyDescriptorSetLayout( gpu->device, gpu->ed25519_set_layout, NULL );
    if( gpu->query_pool          ) gpu->vk.DestroyQueryPool( gpu->device, gpu->query_pool, NULL );
    if( gpu->cmd_pool            ) gpu->vk.DestroyCommandPool( gpu->device, gpu->cmd_pool, NULL );
    gpu->vk.DestroyDevice( gpu->device, NULL );
  }
  if( gpu->instance && gpu->vk.DestroyInstance ) gpu->vk.DestroyInstance( gpu->instance, NULL );
  fd_vk_unload( &gpu->vk );
  if( gpu->mu_init ) pthread_mutex_destroy( &gpu->submit_mu );
  free( gpu );
}

char const *
fd_gpu_coproc_device_name( fd_gpu_coproc_t const * gpu ) {
  return gpu ? gpu->dev_name : "";
}

int
fd_gpu_coproc_has_resizable_bar( fd_gpu_coproc_t const * gpu ) {
  return gpu ? gpu->use_direct_bar : 0;
}

uint
fd_gpu_coproc_subgroup_size( fd_gpu_coproc_t const * gpu ) {
  return gpu ? gpu->subgroup_size : 0U;
}

void
fd_gpu_coproc_last_stats( fd_gpu_coproc_t const * gpu,
                          fd_gpu_coproc_stats_t * out_stats ) {
  if( gpu && out_stats ) *out_stats = gpu->last_stats;
}

fd_gpu_acct_delta_t *
fd_gpu_coproc_acct_items_map( fd_gpu_coproc_t * gpu,
                              ulong *           out_max_items ) {
  if( !gpu ) return NULL;
  if( out_max_items ) *out_max_items = gpu->max_acct_items;
  return (fd_gpu_acct_delta_t *)(gpu->use_direct_bar ? gpu->acct_items_dev.map : gpu->acct_items_stg.map);
}

uchar *
fd_gpu_coproc_acct_arena_map( fd_gpu_coproc_t * gpu,
                              ulong *           out_max_bytes ) {
  if( !gpu ) return NULL;
  if( out_max_bytes ) *out_max_bytes = gpu->max_acct_arena_sz;
  return (uchar *)(gpu->use_direct_bar ? gpu->acct_arena_dev.map : gpu->acct_arena_stg.map);
}

fd_gpu_ed25519_item_t *
fd_gpu_coproc_ed25519_items_map( fd_gpu_coproc_t * gpu,
                                 ulong *           out_max_items ) {
  if( !gpu ) return NULL;
  if( out_max_items ) *out_max_items = gpu->max_ed25519_items;
  return (fd_gpu_ed25519_item_t *)(gpu->use_direct_bar ? gpu->ed_items_dev.map : gpu->ed_items_stg.map);
}

uchar *
fd_gpu_coproc_msg_arena_map( fd_gpu_coproc_t * gpu,
                             ulong *           out_max_bytes ) {
  if( !gpu ) return NULL;
  if( out_max_bytes ) *out_max_bytes = gpu->max_msg_arena_sz;
  return (uchar *)(gpu->use_direct_bar ? gpu->msg_arena_dev.map : gpu->msg_arena_stg.map);
}

void
fd_gpu_coproc_inject_failures( fd_gpu_coproc_t * gpu,
                               ulong             n ) {
  if( !gpu ) return;
  pthread_mutex_lock( &gpu->submit_mu );
  gpu->inject_failures = n;
  pthread_mutex_unlock( &gpu->submit_mu );
}

void
fd_gpu_coproc_bind_acct_arena( fd_gpu_coproc_t * gpu,
                               uchar const *     arena,
                               ulong             arena_sz ) {
  if( !gpu ) return;
  gpu->bound_acct_arena    = arena;
  gpu->bound_acct_arena_sz = arena_sz;
}

static void
record_stats( fd_gpu_coproc_t * gpu, double t0_wall, double host_upload_ms ) {
  ulong ts[4] = {0UL, 0UL, 0UL, 0UL};
  gpu->vk.GetQueryPoolResults( gpu->device, gpu->query_pool, 0U, 4U, sizeof(ts), ts, sizeof(ulong),
                               VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WAIT_BIT );
  double const scale = 1e-6 * (double)gpu->props.limits.timestampPeriod;
  gpu->last_stats.host_upload_ms  = host_upload_ms;
  gpu->last_stats.gpu_upload_ms   = (double)((ts[1] - ts[0]) & gpu->ts_mask) * scale;
  gpu->last_stats.gpu_kernel_ms   = (double)((ts[2] - ts[1]) & gpu->ts_mask) * scale;
  gpu->last_stats.gpu_readback_ms = (double)((ts[3] - ts[2]) & gpu->ts_mask) * scale;
  gpu->last_stats.gpu_total_ms    = (double)((ts[3] - ts[0]) & gpu->ts_mask) * scale;
  gpu->last_stats.wall_ms         = now_ms() - t0_wall;
}

int
fd_gpu_lthash_accumulate_deltas( fd_gpu_coproc_t *           gpu,
                                 fd_gpu_acct_delta_t const * items,
                                 ulong                       n_items,
                                 fd_lthash_value_t *         inout_bank_lthash ) {
  if( FD_UNLIKELY( !gpu || !inout_bank_lthash || (!items && n_items > 0UL) ) ) {
    return FD_GPU_COPROC_ERR_ARGS;
  }
  if( FD_UNLIKELY( n_items == 0UL ) ) {
    return FD_GPU_COPROC_SUCCESS;
  }

  pthread_mutex_lock( &gpu->submit_mu );

  if( FD_UNLIKELY( gpu->inject_failures ) ) {
    gpu->inject_failures--;
    pthread_mutex_unlock( &gpu->submit_mu );
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  if( FD_UNLIKELY( n_items > gpu->max_acct_items ||
                   gpu->bound_acct_arena_sz > gpu->max_acct_arena_sz ) ) {
    pthread_mutex_unlock( &gpu->submit_mu );
    return FD_GPU_COPROC_ERR_OVERFLOW;
  }

  double const t0 = now_ms();

  void * items_dst = gpu->use_direct_bar ? gpu->acct_items_dev.map : gpu->acct_items_stg.map;
  void * arena_dst = gpu->use_direct_bar ? gpu->acct_arena_dev.map : gpu->acct_arena_stg.map;

  ulong const items_bytes = n_items * sizeof(fd_gpu_acct_delta_t);
  ulong const arena_bytes = gpu->bound_acct_arena_sz;

  if( (void const *)items != items_dst ) {
    memcpy( items_dst, items, items_bytes );
  }
  if( arena_bytes > 0UL && gpu->bound_acct_arena && (void const *)gpu->bound_acct_arena != arena_dst ) {
    memcpy( arena_dst, gpu->bound_acct_arena, arena_bytes );
  }
  double const host_upload_ms = now_ms() - t0;

  /* 4 Wave32 subgroups (128 items) per workgroup */
  uint n_wgs = (uint)((n_items + 127UL) / 128UL);
  if( n_wgs == 0U ) n_wgs = 1U;
  if( n_wgs > FD_GPU_LTHASH_MAX_WGS ) n_wgs = FD_GPU_LTHASH_MAX_WGS;

  VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
  if( gpu->vk.BeginCommandBuffer( gpu->cmd, &bi ) != VK_SUCCESS ) {
    pthread_mutex_unlock( &gpu->submit_mu );
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  gpu->vk.CmdResetQueryPool( gpu->cmd, gpu->query_pool, 0U, 4U );
  gpu->vk.CmdWriteTimestamp( gpu->cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, gpu->query_pool, 0U );

  if( !gpu->use_direct_bar ) {
    VkBufferCopy c_items = { 0U, 0U, items_bytes };
    gpu->vk.CmdCopyBuffer( gpu->cmd, gpu->acct_items_stg.handle, gpu->acct_items_dev.handle, 1U, &c_items );
    if( arena_bytes > 0UL ) {
      VkBufferCopy c_arena = { 0U, 0U, arena_bytes };
      gpu->vk.CmdCopyBuffer( gpu->cmd, gpu->acct_arena_stg.handle, gpu->acct_arena_dev.handle, 1U, &c_arena );
    }
    VkMemoryBarrier mb_up = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_SHADER_READ_BIT
    };
    gpu->vk.CmdPipelineBarrier( gpu->cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0U, 1U, &mb_up, 0U, NULL, 0U, NULL );
  } else {
    VkMemoryBarrier mb_host = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_HOST_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_SHADER_READ_BIT
    };
    gpu->vk.CmdPipelineBarrier( gpu->cmd, VK_PIPELINE_STAGE_HOST_BIT,
                                VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0U, 1U, &mb_host, 0U, NULL, 0U, NULL );
  }

  gpu->vk.CmdWriteTimestamp( gpu->cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, gpu->query_pool, 1U );

  gpu->vk.CmdBindPipeline( gpu->cmd, VK_PIPELINE_BIND_POINT_COMPUTE, gpu->lthash_pipe );
  gpu->vk.CmdBindDescriptorSets( gpu->cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                                 gpu->lthash_pipe_layout, 0U, 1U, &gpu->lthash_set, 0U, NULL );

  fd_gpu_push_t pc0 = { .n_items = (uint)n_items, .arg1 = 0U, .arg2 = 0U, .arg3 = 0U };
  gpu->vk.CmdPushConstants( gpu->cmd, gpu->lthash_pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0U, sizeof(pc0), &pc0 );
  gpu->vk.CmdDispatch( gpu->cmd, n_wgs, 1U, 1U );

  if( n_wgs > 1U ) {
    VkMemoryBarrier mb_mid = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT
    };
    gpu->vk.CmdPipelineBarrier( gpu->cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                                VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0U, 1U, &mb_mid, 0U, NULL, 0U, NULL );

    fd_gpu_push_t pc1 = { .n_items = n_wgs, .arg1 = 1U, .arg2 = 0U, .arg3 = 0U };
    gpu->vk.CmdPushConstants( gpu->cmd, gpu->lthash_pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0U, sizeof(pc1), &pc1 );
    gpu->vk.CmdDispatch( gpu->cmd, 4U, 1U, 1U );
  }

  gpu->vk.CmdWriteTimestamp( gpu->cmd, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, gpu->query_pool, 2U );

  VkMemoryBarrier mb_dl = {
    .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
    .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT,
    .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT
  };
  gpu->vk.CmdPipelineBarrier( gpu->cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                              VK_PIPELINE_STAGE_TRANSFER_BIT, 0U, 1U, &mb_dl, 0U, NULL, 0U, NULL );

  VkBufferCopy c_out = { 0U, 0U, FD_LTHASH_LEN_BYTES };
  gpu->vk.CmdCopyBuffer( gpu->cmd, gpu->lthash_partials_dev.handle, gpu->lthash_readback.handle, 1U, &c_out );

  VkMemoryBarrier mb_host_rd = {
    .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
    .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
    .dstAccessMask = VK_ACCESS_HOST_READ_BIT
  };
  gpu->vk.CmdPipelineBarrier( gpu->cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                              VK_PIPELINE_STAGE_HOST_BIT, 0U, 1U, &mb_host_rd, 0U, NULL, 0U, NULL );

  gpu->vk.CmdWriteTimestamp( gpu->cmd, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, gpu->query_pool, 3U );

  if( gpu->vk.EndCommandBuffer( gpu->cmd ) != VK_SUCCESS ) {
    pthread_mutex_unlock( &gpu->submit_mu );
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  VkSubmitInfo si = {
    .sType              = VK_STRUCTURE_TYPE_SUBMIT_INFO,
    .commandBufferCount = 1U,
    .pCommandBuffers    = &gpu->cmd
  };
  if( gpu->vk.QueueSubmit( gpu->queue, 1U, &si, VK_NULL_HANDLE ) != VK_SUCCESS ||
      gpu->vk.QueueWaitIdle( gpu->queue ) != VK_SUCCESS ) {
    pthread_mutex_unlock( &gpu->submit_mu );
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  fd_lthash_add( inout_bank_lthash, (fd_lthash_value_t const *)gpu->lthash_readback.map );
  record_stats( gpu, t0, host_upload_ms );
  pthread_mutex_unlock( &gpu->submit_mu );
  return FD_GPU_COPROC_SUCCESS;
}

int
fd_gpu_ed25519_verify_batch_ex( fd_gpu_coproc_t *             gpu,
                                fd_gpu_ed25519_item_t const * items,
                                uchar const *                 msg_arena,
                                ulong                         msg_arena_sz,
                                ulong                         n_items,
                                uchar *                       out_valid_flags ) {
  if( FD_UNLIKELY( !gpu || (!items && n_items > 0UL) || (!out_valid_flags && n_items > 0UL) ) ) {
    return FD_GPU_COPROC_ERR_ARGS;
  }
  if( FD_UNLIKELY( n_items == 0UL ) ) {
    return FD_GPU_COPROC_SUCCESS;
  }

  pthread_mutex_lock( &gpu->submit_mu );

  if( FD_UNLIKELY( gpu->inject_failures ) ) {
    gpu->inject_failures--;
    pthread_mutex_unlock( &gpu->submit_mu );
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  if( FD_UNLIKELY( n_items > gpu->max_ed25519_items || msg_arena_sz > gpu->max_msg_arena_sz ) ) {
    pthread_mutex_unlock( &gpu->submit_mu );
    return FD_GPU_COPROC_ERR_OVERFLOW;
  }

  double const t0 = now_ms();

  void * items_dst = gpu->use_direct_bar ? gpu->ed_items_dev.map  : gpu->ed_items_stg.map;
  void * arena_dst = gpu->use_direct_bar ? gpu->msg_arena_dev.map : gpu->msg_arena_stg.map;

  ulong const items_bytes = n_items * sizeof(fd_gpu_ed25519_item_t);
  ulong const flags_bytes = ((n_items + 3UL) & ~3UL);

  if( (void const *)items != items_dst ) {
    memcpy( items_dst, items, items_bytes );
  }
  if( msg_arena_sz > 0UL && msg_arena && (void const *)msg_arena != arena_dst ) {
    memcpy( arena_dst, msg_arena, msg_arena_sz );
  }
  double const host_upload_ms = now_ms() - t0;

  uint const n_wgs = (uint)((n_items + 63UL) / 64UL);

  VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
  if( gpu->vk.BeginCommandBuffer( gpu->cmd, &bi ) != VK_SUCCESS ) {
    pthread_mutex_unlock( &gpu->submit_mu );
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  gpu->vk.CmdResetQueryPool( gpu->cmd, gpu->query_pool, 0U, 4U );
  gpu->vk.CmdWriteTimestamp( gpu->cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, gpu->query_pool, 0U );

  if( !gpu->use_direct_bar ) {
    VkBufferCopy c_items = { 0U, 0U, items_bytes };
    gpu->vk.CmdCopyBuffer( gpu->cmd, gpu->ed_items_stg.handle, gpu->ed_items_dev.handle, 1U, &c_items );
    if( msg_arena_sz > 0UL ) {
      VkBufferCopy c_arena = { 0U, 0U, msg_arena_sz };
      gpu->vk.CmdCopyBuffer( gpu->cmd, gpu->msg_arena_stg.handle, gpu->msg_arena_dev.handle, 1U, &c_arena );
    }
    VkMemoryBarrier mb_up = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_SHADER_READ_BIT
    };
    gpu->vk.CmdPipelineBarrier( gpu->cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0U, 1U, &mb_up, 0U, NULL, 0U, NULL );
  } else {
    VkMemoryBarrier mb_host = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_HOST_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_SHADER_READ_BIT
    };
    gpu->vk.CmdPipelineBarrier( gpu->cmd, VK_PIPELINE_STAGE_HOST_BIT,
                                VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0U, 1U, &mb_host, 0U, NULL, 0U, NULL );
  }

  gpu->vk.CmdWriteTimestamp( gpu->cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, gpu->query_pool, 1U );

  gpu->vk.CmdBindPipeline( gpu->cmd, VK_PIPELINE_BIND_POINT_COMPUTE, gpu->ed25519_pipe );
  gpu->vk.CmdBindDescriptorSets( gpu->cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                                 gpu->ed25519_pipe_layout, 0U, 1U, &gpu->ed25519_set, 0U, NULL );

  fd_gpu_push_t pc = { .n_items = (uint)n_items, .arg1 = 0U, .arg2 = 0U, .arg3 = 0U };
  gpu->vk.CmdPushConstants( gpu->cmd, gpu->ed25519_pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0U, sizeof(pc), &pc );
  gpu->vk.CmdDispatch( gpu->cmd, n_wgs, 1U, 1U );

  gpu->vk.CmdWriteTimestamp( gpu->cmd, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, gpu->query_pool, 2U );

  VkMemoryBarrier mb_dl = {
    .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
    .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT,
    .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT
  };
  gpu->vk.CmdPipelineBarrier( gpu->cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                              VK_PIPELINE_STAGE_TRANSFER_BIT, 0U, 1U, &mb_dl, 0U, NULL, 0U, NULL );

  VkBufferCopy c_out = { 0U, 0U, flags_bytes };
  gpu->vk.CmdCopyBuffer( gpu->cmd, gpu->ed_flags_dev.handle, gpu->ed_flags_readback.handle, 1U, &c_out );

  VkMemoryBarrier mb_host_rd = {
    .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
    .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
    .dstAccessMask = VK_ACCESS_HOST_READ_BIT
  };
  gpu->vk.CmdPipelineBarrier( gpu->cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                              VK_PIPELINE_STAGE_HOST_BIT, 0U, 1U, &mb_host_rd, 0U, NULL, 0U, NULL );

  gpu->vk.CmdWriteTimestamp( gpu->cmd, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, gpu->query_pool, 3U );

  if( gpu->vk.EndCommandBuffer( gpu->cmd ) != VK_SUCCESS ) {
    pthread_mutex_unlock( &gpu->submit_mu );
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  VkSubmitInfo si = {
    .sType              = VK_STRUCTURE_TYPE_SUBMIT_INFO,
    .commandBufferCount = 1U,
    .pCommandBuffers    = &gpu->cmd
  };
  if( gpu->vk.QueueSubmit( gpu->queue, 1U, &si, VK_NULL_HANDLE ) != VK_SUCCESS ||
      gpu->vk.QueueWaitIdle( gpu->queue ) != VK_SUCCESS ) {
    pthread_mutex_unlock( &gpu->submit_mu );
    return FD_GPU_COPROC_ERR_VULKAN;
  }

  memcpy( out_valid_flags, gpu->ed_flags_readback.map, n_items );
  record_stats( gpu, t0, host_upload_ms );
  pthread_mutex_unlock( &gpu->submit_mu );
  return FD_GPU_COPROC_SUCCESS;
}

int
fd_gpu_ed25519_verify_batch( fd_gpu_coproc_t *             gpu,
                             fd_gpu_ed25519_item_t const * items,
                             uchar const *                 msg_arena,
                             ulong                         n_items,
                             uchar *                       out_valid_flags ) {
  if( FD_UNLIKELY( !gpu || (!items && n_items > 0UL) || (!out_valid_flags && n_items > 0UL) ) ) {
    return FD_GPU_COPROC_ERR_ARGS;
  }
  ulong arena_sz = 0UL;
  void const * arena_bar = gpu->use_direct_bar ? gpu->msg_arena_dev.map : gpu->msg_arena_stg.map;
  if( msg_arena && (void const *)msg_arena != arena_bar ) {
    for( ulong i = 0UL; i < n_items; i++ ) {
      ulong end = (ulong)items[i].msg_off + (ulong)items[i].msg_len;
      if( end > arena_sz ) arena_sz = end;
    }
  }
  return fd_gpu_ed25519_verify_batch_ex( gpu, items, msg_arena, arena_sz, n_items, out_valid_flags );
}

#else /* !FD_HAS_VULKAN_HEADERS */

struct fd_gpu_coproc { int unused; };

void fd_gpu_coproc_inject_failures( fd_gpu_coproc_t * gpu, ulong n ) { (void)gpu; (void)n; }
fd_gpu_coproc_t * fd_gpu_coproc_init( fd_gpu_coproc_cfg_t const * cfg ) { (void)cfg; return NULL; }
void fd_gpu_coproc_destroy( fd_gpu_coproc_t * gpu ) { (void)gpu; }
char const * fd_gpu_coproc_device_name( fd_gpu_coproc_t const * gpu ) { (void)gpu; return ""; }
int fd_gpu_coproc_has_resizable_bar( fd_gpu_coproc_t const * gpu ) { (void)gpu; return 0; }
uint fd_gpu_coproc_subgroup_size( fd_gpu_coproc_t const * gpu ) { (void)gpu; return 0U; }
void fd_gpu_coproc_last_stats( fd_gpu_coproc_t const * gpu, fd_gpu_coproc_stats_t * out_stats ) {
  (void)gpu; if( out_stats ) memset( out_stats, 0, sizeof(*out_stats) );
}
fd_gpu_acct_delta_t * fd_gpu_coproc_acct_items_map( fd_gpu_coproc_t * gpu, ulong * out_max_items ) {
  (void)gpu; if( out_max_items ) *out_max_items = 0UL; return NULL;
}
uchar * fd_gpu_coproc_acct_arena_map( fd_gpu_coproc_t * gpu, ulong * out_max_bytes ) {
  (void)gpu; if( out_max_bytes ) *out_max_bytes = 0UL; return NULL;
}
fd_gpu_ed25519_item_t * fd_gpu_coproc_ed25519_items_map( fd_gpu_coproc_t * gpu, ulong * out_max_items ) {
  (void)gpu; if( out_max_items ) *out_max_items = 0UL; return NULL;
}
uchar * fd_gpu_coproc_msg_arena_map( fd_gpu_coproc_t * gpu, ulong * out_max_bytes ) {
  (void)gpu; if( out_max_bytes ) *out_max_bytes = 0UL; return NULL;
}
void fd_gpu_coproc_bind_acct_arena( fd_gpu_coproc_t * gpu, uchar const * arena, ulong arena_sz ) {
  (void)gpu; (void)arena; (void)arena_sz;
}
int fd_gpu_lthash_accumulate_deltas( fd_gpu_coproc_t * gpu, fd_gpu_acct_delta_t const * items, ulong n_items, fd_lthash_value_t * inout_bank_lthash ) {
  (void)gpu; (void)items; (void)n_items; (void)inout_bank_lthash; return FD_GPU_COPROC_ERR_VULKAN;
}
int fd_gpu_ed25519_verify_batch_ex( fd_gpu_coproc_t * gpu, fd_gpu_ed25519_item_t const * items, uchar const * msg_arena, ulong msg_arena_sz, ulong n_items, uchar * out_valid_flags ) {
  (void)gpu; (void)items; (void)msg_arena; (void)msg_arena_sz; (void)n_items; (void)out_valid_flags; return FD_GPU_COPROC_ERR_VULKAN;
}
int fd_gpu_ed25519_verify_batch( fd_gpu_coproc_t * gpu, fd_gpu_ed25519_item_t const * items, uchar const * msg_arena, ulong n_items, uchar * out_valid_flags ) {
  (void)gpu; (void)items; (void)msg_arena; (void)n_items; (void)out_valid_flags; return FD_GPU_COPROC_ERR_VULKAN;
}

#endif /* FD_HAS_VULKAN_HEADERS */
