#ifndef HEADER_fd_src_ballet_gpu_fd_vk_dyn_h
#define HEADER_fd_src_ballet_gpu_fd_vk_dyn_h

/* fd_vk_dyn.h provides zero-link-dependency dynamic Vulkan 1.3 loading
   via dlopen("libvulkan.so.1") + vkGetInstanceProcAddr, plus thread-safe
   content-addressed GLSL -> SPIR-V compilation and caching in /dev/shm
   (or /tmp).  Allows libfd_ballet.a and libfd_flamenco.a to link cleanly
   into every Firedancer binary and shared library without adding -lvulkan
   to 200+ Local.mk targets. */

#if (defined(__linux__) || defined(_WIN32)) && defined(__has_include)
#  if __has_include(<vulkan/vulkan.h>)
#    define FD_HAS_VULKAN_HEADERS 1
#  endif
#endif

#ifndef FD_HAS_VULKAN_HEADERS
#define FD_HAS_VULKAN_HEADERS 0
#endif

#if FD_HAS_VULKAN_HEADERS

#ifndef VK_NO_PROTOTYPES
#define VK_NO_PROTOTYPES
#endif
#include <vulkan/vulkan.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#include <glob.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

typedef struct fd_vk_api {
  void *                                         lib_handle;
  PFN_vkGetInstanceProcAddr                      GetInstanceProcAddr;
  PFN_vkCreateInstance                           CreateInstance;

  /* Instance-level entrypoints */
  PFN_vkDestroyInstance                          DestroyInstance;
  PFN_vkEnumeratePhysicalDevices                 EnumeratePhysicalDevices;
  PFN_vkGetPhysicalDeviceProperties              GetPhysicalDeviceProperties;
  PFN_vkGetPhysicalDeviceProperties2             GetPhysicalDeviceProperties2;
  PFN_vkGetPhysicalDeviceFeatures2               GetPhysicalDeviceFeatures2;
  PFN_vkGetPhysicalDeviceMemoryProperties        GetPhysicalDeviceMemoryProperties;
  PFN_vkGetPhysicalDeviceQueueFamilyProperties   GetPhysicalDeviceQueueFamilyProperties;
  PFN_vkCreateDevice                             CreateDevice;
  PFN_vkGetDeviceProcAddr                        GetDeviceProcAddr;

  /* Device-level entrypoints */
  PFN_vkDestroyDevice                            DestroyDevice;
  PFN_vkDeviceWaitIdle                           DeviceWaitIdle;
  PFN_vkGetDeviceQueue                           GetDeviceQueue;
  PFN_vkCreateBuffer                             CreateBuffer;
  PFN_vkDestroyBuffer                            DestroyBuffer;
  PFN_vkGetBufferMemoryRequirements              GetBufferMemoryRequirements;
  PFN_vkAllocateMemory                           AllocateMemory;
  PFN_vkFreeMemory                               FreeMemory;
  PFN_vkBindBufferMemory                         BindBufferMemory;
  PFN_vkMapMemory                                MapMemory;
  PFN_vkUnmapMemory                              UnmapMemory;
  PFN_vkFlushMappedMemoryRanges                  FlushMappedMemoryRanges;
  PFN_vkInvalidateMappedMemoryRanges             InvalidateMappedMemoryRanges;
  PFN_vkCreateShaderModule                       CreateShaderModule;
  PFN_vkDestroyShaderModule                      DestroyShaderModule;
  PFN_vkCreatePipelineCache                      CreatePipelineCache;
  PFN_vkDestroyPipelineCache                     DestroyPipelineCache;
  PFN_vkCreateComputePipelines                   CreateComputePipelines;
  PFN_vkDestroyPipeline                          DestroyPipeline;
  PFN_vkCreatePipelineLayout                     CreatePipelineLayout;
  PFN_vkDestroyPipelineLayout                    DestroyPipelineLayout;
  PFN_vkCreateDescriptorSetLayout                CreateDescriptorSetLayout;
  PFN_vkDestroyDescriptorSetLayout               DestroyDescriptorSetLayout;
  PFN_vkCreateDescriptorPool                     CreateDescriptorPool;
  PFN_vkDestroyDescriptorPool                    DestroyDescriptorPool;
  PFN_vkAllocateDescriptorSets                   AllocateDescriptorSets;
  PFN_vkUpdateDescriptorSets                     UpdateDescriptorSets;
  PFN_vkCreateCommandPool                        CreateCommandPool;
  PFN_vkDestroyCommandPool                       DestroyCommandPool;
  PFN_vkAllocateCommandBuffers                   AllocateCommandBuffers;
  PFN_vkBeginCommandBuffer                       BeginCommandBuffer;
  PFN_vkEndCommandBuffer                         EndCommandBuffer;
  PFN_vkResetCommandBuffer                       ResetCommandBuffer;
  PFN_vkCreateQueryPool                          CreateQueryPool;
  PFN_vkDestroyQueryPool                         DestroyQueryPool;
  PFN_vkGetQueryPoolResults                      GetQueryPoolResults;
  PFN_vkCmdResetQueryPool                        CmdResetQueryPool;
  PFN_vkCmdWriteTimestamp                        CmdWriteTimestamp;
  PFN_vkCmdCopyBuffer                            CmdCopyBuffer;
  PFN_vkCmdFillBuffer                            CmdFillBuffer;
  PFN_vkCmdPipelineBarrier                       CmdPipelineBarrier;
  PFN_vkCmdBindPipeline                          CmdBindPipeline;
  PFN_vkCmdBindDescriptorSets                    CmdBindDescriptorSets;
  PFN_vkCmdPushConstants                         CmdPushConstants;
  PFN_vkCmdDispatch                              CmdDispatch;
  PFN_vkCreateFence                              CreateFence;
  PFN_vkDestroyFence                             DestroyFence;
  PFN_vkWaitForFences                            WaitForFences;
  PFN_vkResetFences                              ResetFences;
  PFN_vkQueueSubmit                              QueueSubmit;
  PFN_vkQueueWaitIdle                            QueueWaitIdle;
} fd_vk_api_t;

static inline int
fd_vk_load_global( fd_vk_api_t * vk ) {
  memset( vk, 0, sizeof(*vk) );
#ifdef _WIN32
  HMODULE hmod = LoadLibraryA( "vulkan-1.dll" );
  if( !hmod ) return -1;
  vk->lib_handle = (void *)hmod;
  FARPROC sym_gipa = GetProcAddress( hmod, "vkGetInstanceProcAddr" );
  memcpy( &vk->GetInstanceProcAddr, &sym_gipa, sizeof(sym_gipa) );
  if( !vk->GetInstanceProcAddr ) {
    FreeLibrary( hmod );
    vk->lib_handle = NULL;
    return -1;
  }
#else
  /* NOTE: Do NOT force VK_DRIVER_FILES=radeon_icd globally here, because
     Ubuntu/Debian hosts with NVIDIA L4/A100/RTX GPUs often also install
     mesa-vulkan-drivers (radeon_icd.x86_64.json), and setting VK_DRIVER_FILES
     to radeon_icd hides nvidia_icd.json from the Vulkan loader!  Instead,
     enumerate all system ICDs and prefer Mesa RADV over AMDVLK in
     fd_vk_select_compute_device() via VkPhysicalDeviceDriverProperties. */
  vk->lib_handle = dlopen( "libvulkan.so.1", RTLD_LAZY | RTLD_LOCAL );
  if( !vk->lib_handle ) {
    vk->lib_handle = dlopen( "libvulkan.so", RTLD_LAZY | RTLD_LOCAL );
  }
  if( !vk->lib_handle ) return -1;

  void * sym_gipa = dlsym( vk->lib_handle, "vkGetInstanceProcAddr" );
  memcpy( &vk->GetInstanceProcAddr, &sym_gipa, sizeof(sym_gipa) );
  if( !vk->GetInstanceProcAddr ) {
    dlclose( vk->lib_handle );
    vk->lib_handle = NULL;
    return -1;
  }
#endif
  vk->CreateInstance = (PFN_vkCreateInstance)vk->GetInstanceProcAddr( VK_NULL_HANDLE, "vkCreateInstance" );
  if( !vk->CreateInstance ) {
#ifdef _WIN32
    FreeLibrary( (HMODULE)vk->lib_handle );
#else
    dlclose( vk->lib_handle );
#endif
    vk->lib_handle = NULL;
    return -1;
  }
  return 0;
}

static inline int
fd_vk_load_instance( fd_vk_api_t * vk, VkInstance inst ) {
# define FD_VK_INST_FN( name ) do {                                                    \
    vk->name = (PFN_vk##name)vk->GetInstanceProcAddr( inst, "vk" #name );              \
    if( !vk->name ) return -1;                                                         \
  } while(0)

  FD_VK_INST_FN( DestroyInstance );
  FD_VK_INST_FN( EnumeratePhysicalDevices );
  FD_VK_INST_FN( GetPhysicalDeviceProperties );
  FD_VK_INST_FN( GetPhysicalDeviceProperties2 );
  FD_VK_INST_FN( GetPhysicalDeviceFeatures2 );
  FD_VK_INST_FN( GetPhysicalDeviceMemoryProperties );
  FD_VK_INST_FN( GetPhysicalDeviceQueueFamilyProperties );
  FD_VK_INST_FN( CreateDevice );
  FD_VK_INST_FN( GetDeviceProcAddr );
# undef FD_VK_INST_FN
  return 0;
}

static inline int
fd_vk_load_device( fd_vk_api_t * vk, VkDevice dev ) {
# define FD_VK_DEV_FN( name ) do {                                                     \
    vk->name = (PFN_vk##name)vk->GetDeviceProcAddr( dev, "vk" #name );                 \
    if( !vk->name ) return -1;                                                         \
  } while(0)

  FD_VK_DEV_FN( DestroyDevice );
  FD_VK_DEV_FN( DeviceWaitIdle );
  FD_VK_DEV_FN( GetDeviceQueue );
  FD_VK_DEV_FN( CreateBuffer );
  FD_VK_DEV_FN( DestroyBuffer );
  FD_VK_DEV_FN( GetBufferMemoryRequirements );
  FD_VK_DEV_FN( AllocateMemory );
  FD_VK_DEV_FN( FreeMemory );
  FD_VK_DEV_FN( BindBufferMemory );
  FD_VK_DEV_FN( MapMemory );
  FD_VK_DEV_FN( UnmapMemory );
  FD_VK_DEV_FN( FlushMappedMemoryRanges );
  FD_VK_DEV_FN( InvalidateMappedMemoryRanges );
  FD_VK_DEV_FN( CreateShaderModule );
  FD_VK_DEV_FN( DestroyShaderModule );
  FD_VK_DEV_FN( CreatePipelineCache );
  FD_VK_DEV_FN( DestroyPipelineCache );
  FD_VK_DEV_FN( CreateComputePipelines );
  FD_VK_DEV_FN( DestroyPipeline );
  FD_VK_DEV_FN( CreatePipelineLayout );
  FD_VK_DEV_FN( DestroyPipelineLayout );
  FD_VK_DEV_FN( CreateDescriptorSetLayout );
  FD_VK_DEV_FN( DestroyDescriptorSetLayout );
  FD_VK_DEV_FN( CreateDescriptorPool );
  FD_VK_DEV_FN( DestroyDescriptorPool );
  FD_VK_DEV_FN( AllocateDescriptorSets );
  FD_VK_DEV_FN( UpdateDescriptorSets );
  FD_VK_DEV_FN( CreateCommandPool );
  FD_VK_DEV_FN( DestroyCommandPool );
  FD_VK_DEV_FN( AllocateCommandBuffers );
  FD_VK_DEV_FN( BeginCommandBuffer );
  FD_VK_DEV_FN( EndCommandBuffer );
  FD_VK_DEV_FN( ResetCommandBuffer );
  FD_VK_DEV_FN( CreateQueryPool );
  FD_VK_DEV_FN( DestroyQueryPool );
  FD_VK_DEV_FN( GetQueryPoolResults );
  FD_VK_DEV_FN( CmdResetQueryPool );
  FD_VK_DEV_FN( CmdWriteTimestamp );
  FD_VK_DEV_FN( CmdCopyBuffer );
  FD_VK_DEV_FN( CmdFillBuffer );
  FD_VK_DEV_FN( CmdPipelineBarrier );
  FD_VK_DEV_FN( CmdBindPipeline );
  FD_VK_DEV_FN( CmdBindDescriptorSets );
  FD_VK_DEV_FN( CmdPushConstants );
  FD_VK_DEV_FN( CmdDispatch );
  FD_VK_DEV_FN( CreateFence );
  FD_VK_DEV_FN( DestroyFence );
  FD_VK_DEV_FN( WaitForFences );
  FD_VK_DEV_FN( ResetFences );
  FD_VK_DEV_FN( QueueSubmit );
  FD_VK_DEV_FN( QueueWaitIdle );
# undef FD_VK_DEV_FN
  return 0;
}

static inline void
fd_vk_unload( fd_vk_api_t * vk ) {
  if( vk && vk->lib_handle ) {
#ifdef _WIN32
    FreeLibrary( (HMODULE)vk->lib_handle );
#else
    dlclose( vk->lib_handle );
#endif
    vk->lib_handle = NULL;
  }
}

/* Vendor- & Subgroup-General Vulkan 1.2/1.3 Compute Capability Selector:
   Supports:
     1. Explicit requiredSubgroupSize = 32 via VK_EXT_subgroup_size_control /
        Vulkan 1.3 subgroupSizeControl (AMD RDNA Wave32, Intel Xe, NVIDIA Vulkan 1.3).
     2. Native Warp32 (subgroupSize == 32) without requiring subgroupSizeControl
        (NVIDIA L4, L40S, A100, H100, RTX 3080/4090/5090).
     3. Wave64 (subgroupSize == 64 or requiredSubgroupSize == 64) fallback for
        AMD CDNA data-center GPUs (MI100 / MI250X / MI300X) and explicit Wave64
        qualification (force_wave64 != 0 or EMBERDANCER_GPU_FORCE_WAVE64=1). */
typedef struct fd_vk_caps {
  VkPhysicalDevice           phys_dev;
  VkPhysicalDeviceProperties props;
  VkDriverId                 driver_id;
  char                       driver_name[256];
  uint                       queue_family;
  uint64_t                   ts_mask;
  uint                       subgroup_size;       /* Negotiated 32 or 64 */
  int                        use_sg_size_control; /* Attach RequiredSubgroupSizeCreateInfo */
  int                        use_full_subgroups;  /* Set REQUIRE_FULL_SUBGROUPS_BIT */
  int                        has_shader_int64;
  int                        has_sg_extended_types;
  int                        has_bar;
} fd_vk_caps_t;

static inline int
fd_vk_select_and_create_device( fd_vk_api_t *  vk,
                                VkInstance     inst,
                                uint           req_sg_ops,
                                int            req_int64,
                                int            force_wave64,
                                fd_vk_caps_t * out_caps,
                                VkDevice *     out_dev,
                                VkQueue *      out_queue ) {
  if( !vk || !inst || !out_caps || !out_dev || !out_queue ) return -1;
  memset( out_caps, 0, sizeof(*out_caps) );
  *out_dev   = VK_NULL_HANDLE;
  *out_queue = VK_NULL_HANDLE;

  char const * env_w64 = getenv( "EMBERDANCER_GPU_FORCE_WAVE64" );
  if( env_w64 && atoi( env_w64 ) != 0 ) force_wave64 = 1;
  char const * env_dev = getenv( "EMBERDANCER_GPU_DEVICE" );

  uint dev_cnt = 0U;
  if( vk->EnumeratePhysicalDevices( inst, &dev_cnt, NULL ) != VK_SUCCESS || dev_cnt == 0U ) {
    return -1;
  }
  VkPhysicalDevice devs[32];
  if( dev_cnt > 32U ) dev_cnt = 32U;
  if( vk->EnumeratePhysicalDevices( inst, &dev_cnt, devs ) != VK_SUCCESS ) return -1;

  int          best_score = -1;
  fd_vk_caps_t best_caps;
  memset( &best_caps, 0, sizeof(best_caps) );

  for( uint i = 0U; i < dev_cnt; i++ ) {
    VkPhysicalDeviceDriverProperties drv_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES
    };
    VkPhysicalDeviceSubgroupSizeControlProperties sg_sz = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_SIZE_CONTROL_PROPERTIES,
      .pNext = &drv_props
    };
    VkPhysicalDeviceSubgroupProperties sg_props = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES,
      .pNext = &sg_sz
    };
    VkPhysicalDeviceProperties2 p2 = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
      .pNext = &sg_props
    };
    vk->GetPhysicalDeviceProperties2( devs[i], &p2 );

    if( env_dev && *env_dev && !strstr( p2.properties.deviceName, env_dev ) ) {
      continue;
    }

    VkPhysicalDeviceVulkan13Features f13_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES
    };
    VkPhysicalDeviceVulkan12Features f12_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES,
      .pNext = &f13_avail
    };
    VkPhysicalDeviceFeatures2 f2_avail = {
      .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,
      .pNext = &f12_avail
    };
    vk->GetPhysicalDeviceFeatures2( devs[i], &f2_avail );

    if( req_int64 && !f2_avail.features.shaderInt64 ) continue;
    if( req_sg_ops != 0U ) {
      if( !(sg_props.supportedStages & VK_SHADER_STAGE_COMPUTE_BIT) ) continue;
      if( (sg_props.supportedOperations & req_sg_ops) != req_sg_ops ) continue;
    }

    int const can_ctrl_32 = (f13_avail.subgroupSizeControl == VK_TRUE) &&
                            ((sg_sz.requiredSubgroupSizeStages & VK_SHADER_STAGE_COMPUTE_BIT) != 0U) &&
                            (sg_sz.minSubgroupSize <= 32U && 32U <= sg_sz.maxSubgroupSize);
    int const can_nat_32  = (sg_props.subgroupSize == 32U);
    int const can_ctrl_64 = (f13_avail.subgroupSizeControl == VK_TRUE) &&
                            ((sg_sz.requiredSubgroupSizeStages & VK_SHADER_STAGE_COMPUTE_BIT) != 0U) &&
                            (sg_sz.minSubgroupSize <= 64U && 64U <= sg_sz.maxSubgroupSize);
    int const can_nat_64  = (sg_props.subgroupSize == 64U);

    uint chosen_sg   = 0U;
    int  use_sg_ctrl = 0;
    if( force_wave64 ) {
      if( can_ctrl_64 )      { chosen_sg = 64U; use_sg_ctrl = 1; }
      else if( can_nat_64 )  { chosen_sg = 64U; use_sg_ctrl = 0; }
    } else {
      if( can_ctrl_32 )      { chosen_sg = 32U; use_sg_ctrl = 1; }
      else if( can_nat_32 )  { chosen_sg = 32U; use_sg_ctrl = 0; }
      else if( can_ctrl_64 ) { chosen_sg = 64U; use_sg_ctrl = 1; }
      else if( can_nat_64 )  { chosen_sg = 64U; use_sg_ctrl = 0; }
    }
    if( chosen_sg == 0U ) continue;

    /* Find compute queue family (preferring timestamp support) */
    VkQueueFamilyProperties qf[32];
    uint qcnt = 32U;
    vk->GetPhysicalDeviceQueueFamilyProperties( devs[i], &qcnt, qf );
    uint qfam = UINT32_MAX;
    for( uint q = 0U; q < qcnt; q++ ) {
      if( (qf[q].queueFlags & VK_QUEUE_COMPUTE_BIT) && qf[q].timestampValidBits > 0U ) {
        qfam = q;
        break;
      }
    }
    if( qfam == UINT32_MAX ) {
      for( uint q = 0U; q < qcnt; q++ ) {
        if( qf[q].queueFlags & VK_QUEUE_COMPUTE_BIT ) { qfam = q; break; }
      }
    }
    if( qfam == UINT32_MAX ) continue;

    int score = 100;
    if( p2.properties.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU )        score += 1000;
    else if( p2.properties.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU ) score += 500;
    else if( p2.properties.deviceType == VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU )    score += 300;
    else if( p2.properties.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU )            score -= 50;

    if( !force_wave64 && chosen_sg == 32U ) score += 40;

    /* Prefer NVIDIA native / NVK and Mesa RADV (64 KiB LDS, >2 GiB buffers) over AMDVLK */
    if( drv_props.driverID == VK_DRIVER_ID_NVIDIA_PROPRIETARY ||
        drv_props.driverID == VK_DRIVER_ID_MESA_RADV ||
        drv_props.driverID == VK_DRIVER_ID_INTEL_OPEN_SOURCE_MESA ) {
      score += 25;
    } else if( drv_props.driverID == VK_DRIVER_ID_AMD_OPEN_SOURCE ||
               drv_props.driverID == VK_DRIVER_ID_AMD_PROPRIETARY ) {
      score += 10;
    }

    if( score > best_score ) {
      best_score = score;
      memset( &best_caps, 0, sizeof(best_caps) );
      best_caps.phys_dev              = devs[i];
      best_caps.props                 = p2.properties;
      best_caps.driver_id             = drv_props.driverID;
      snprintf( best_caps.driver_name, sizeof(best_caps.driver_name), "%s", drv_props.driverName );
      best_caps.queue_family          = qfam;
      best_caps.ts_mask               = (qf[qfam].timestampValidBits >= 64U)
                                          ? UINT64_MAX
                                          : (qf[qfam].timestampValidBits > 0U
                                               ? ((1ULL << qf[qfam].timestampValidBits) - 1ULL)
                                               : 0ULL);
      best_caps.subgroup_size         = chosen_sg;
      best_caps.use_sg_size_control   = use_sg_ctrl;
      best_caps.use_full_subgroups    = (use_sg_ctrl && f13_avail.computeFullSubgroups == VK_TRUE) ? 1 : 0;
      best_caps.has_shader_int64      = (f2_avail.features.shaderInt64 == VK_TRUE) ? 1 : 0;
      best_caps.has_sg_extended_types = (f12_avail.shaderSubgroupExtendedTypes == VK_TRUE) ? 1 : 0;

      /* Probe Resizable BAR */
      VkPhysicalDeviceMemoryProperties mprops;
      vk->GetPhysicalDeviceMemoryProperties( devs[i], &mprops );
      VkDeviceSize total_local = 0U, bar_local = 0U;
      VkMemoryPropertyFlags const bar_flags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT |
                                              VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                              VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
      for( uint h = 0U; h < mprops.memoryHeapCount; h++ ) {
        if( (mprops.memoryHeaps[h].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT) &&
            mprops.memoryHeaps[h].size > total_local ) {
          total_local = mprops.memoryHeaps[h].size;
        }
      }
      for( uint m = 0U; m < mprops.memoryTypeCount; m++ ) {
        if( (mprops.memoryTypes[m].propertyFlags & bar_flags) == bar_flags ) {
          VkDeviceSize hsz = mprops.memoryHeaps[mprops.memoryTypes[m].heapIndex].size;
          if( hsz > bar_local ) bar_local = hsz;
        }
      }
      best_caps.has_bar = (bar_local > 0U && bar_local >= (total_local >> 1)) ? 1 : 0;
    }
  }

  if( best_score < 0 ) return -1;

  float qprio = 1.0f;
  VkDeviceQueueCreateInfo dqci = {
    .sType            = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
    .queueFamilyIndex = best_caps.queue_family,
    .queueCount       = 1U,
    .pQueuePriorities = &qprio
  };
  VkPhysicalDeviceVulkan13Features f13_en = {
    .sType                = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES,
    .subgroupSizeControl  = best_caps.use_sg_size_control ? VK_TRUE : VK_FALSE,
    .computeFullSubgroups = best_caps.use_full_subgroups  ? VK_TRUE : VK_FALSE
  };
  VkPhysicalDeviceVulkan12Features f12_en = {
    .sType                       = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES,
    .pNext                       = (best_caps.use_sg_size_control || best_caps.use_full_subgroups) ? &f13_en : NULL,
    .shaderSubgroupExtendedTypes = best_caps.has_sg_extended_types ? VK_TRUE : VK_FALSE
  };
  VkPhysicalDeviceFeatures f10_en;
  memset( &f10_en, 0, sizeof(f10_en) );
  if( req_int64 && best_caps.has_shader_int64 ) f10_en.shaderInt64 = VK_TRUE;

  void * next_chain = NULL;
  if( best_caps.has_sg_extended_types ) next_chain = &f12_en;
  else if( best_caps.use_sg_size_control || best_caps.use_full_subgroups ) next_chain = &f13_en;

  VkDeviceCreateInfo dci = {
    .sType                = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
    .pNext                = next_chain,
    .queueCreateInfoCount = 1U,
    .pQueueCreateInfos    = &dqci,
    .pEnabledFeatures     = &f10_en
  };

  VkDevice dev = VK_NULL_HANDLE;
  if( vk->CreateDevice( best_caps.phys_dev, &dci, NULL, &dev ) != VK_SUCCESS ) {
    return -1;
  }
  if( fd_vk_load_device( vk, dev ) != 0 ) {
    PFN_vkDestroyDevice pfn_destroy = (PFN_vkDestroyDevice)vk->GetDeviceProcAddr( dev, "vkDestroyDevice" );
    if( pfn_destroy ) pfn_destroy( dev, NULL );
    return -1;
  }

  VkQueue q = VK_NULL_HANDLE;
  vk->GetDeviceQueue( dev, best_caps.queue_family, 0U, &q );
  *out_caps  = best_caps;
  *out_dev   = dev;
  *out_queue = q;
  return 0;
}

static inline int
fd_vk_create_compute_pipeline( fd_vk_api_t const *  vk,
                               VkDevice             dev,
                               fd_vk_caps_t const * caps,
                               VkPipelineLayout     pipe_layout,
                               uint const *         spv_words,
                               ulong                spv_bytes,
                               VkPipeline *         out_pipe ) {
  VkShaderModuleCreateInfo smci = {
    .sType    = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
    .codeSize = (size_t)spv_bytes,
    .pCode    = spv_words
  };
  VkShaderModule mod = VK_NULL_HANDLE;
  if( vk->CreateShaderModule( dev, &smci, NULL, &mod ) != VK_SUCCESS ) {
    return -1;
  }

  VkPipelineShaderStageRequiredSubgroupSizeCreateInfo sg_req = {
    .sType                = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_REQUIRED_SUBGROUP_SIZE_CREATE_INFO,
    .requiredSubgroupSize = caps->subgroup_size
  };
  VkComputePipelineCreateInfo cpci = {
    .sType  = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
    .stage  = {
      .sType  = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
      .pNext  = caps->use_sg_size_control ? &sg_req : NULL,
      .flags  = caps->use_full_subgroups  ? VK_PIPELINE_SHADER_STAGE_CREATE_REQUIRE_FULL_SUBGROUPS_BIT : 0U,
      .stage  = VK_SHADER_STAGE_COMPUTE_BIT,
      .module = mod,
      .pName  = "main"
    },
    .layout = pipe_layout
  };
  VkResult rc = vk->CreateComputePipelines( dev, VK_NULL_HANDLE, 1U, &cpci, NULL, out_pipe );
  vk->DestroyShaderModule( dev, mod, NULL );
  return (rc == VK_SUCCESS) ? 0 : -1;
}

static inline uint *
fd_vk_read_spv_file( char const * path, ulong * out_sz ) {
  FILE * f = fopen( path, "rb" );
  if( !f ) return NULL;
  if( fseek( f, 0L, SEEK_END ) != 0 ) { fclose( f ); return NULL; }
  long sz = ftell( f );
  if( sz <= 0L || (sz & 3L) != 0L ) { fclose( f ); return NULL; }
  rewind( f );
  uint * buf = (uint *)malloc( (size_t)sz );
  if( !buf ) { fclose( f ); return NULL; }
  if( fread( buf, 1UL, (size_t)sz, f ) != (size_t)sz ) {
    free( buf );
    fclose( f );
    return NULL;
  }
  fclose( f );
  *out_sz = (ulong)sz;
  return buf;
}

#ifdef _WIN32
static inline int
fd_vk_compile_glsl_to_spv( char const * glsl_src,
                           ulong        glsl_len,
                           char const * tag,
                           uint **      out_spv,
                           ulong *      out_spv_bytes ) {
  (void)glsl_src; (void)glsl_len; (void)tag;
  if( out_spv ) *out_spv = NULL;
  if( out_spv_bytes ) *out_spv_bytes = 0UL;
  return -1;
}
#else
static inline int
fd_vk_find_shader_compiler( char * out_bin, size_t cap, int * out_is_glslang ) {
  char const * env_bin = getenv( "EMBERDANCER_GLSLC" );
  if( env_bin && access( env_bin, X_OK ) == 0 ) {
    snprintf( out_bin, cap, "%s", env_bin );
    *out_is_glslang = (strstr( env_bin, "glslang" ) != NULL);
    return 0;
  }
  char const * sdk = getenv( "VULKAN_SDK" );
  if( sdk ) {
    snprintf( out_bin, cap, "%s/bin/glslc", sdk );
    if( access( out_bin, X_OK ) == 0 ) { *out_is_glslang = 0; return 0; }
  }
  char const * home = getenv( "HOME" );
  char pattern[512];
  for( int pass = 0; pass < 2; pass++ ) {
    if( pass == 0 && home ) {
      snprintf( pattern, sizeof(pattern), "%s/tools/vulkansdk/*/x86_64/bin/glslc", home );
    } else if( pass == 1 ) {
      snprintf( pattern, sizeof(pattern), "/opt/vulkansdk/*/x86_64/bin/glslc" );
    } else continue;
    glob_t g;
    memset( &g, 0, sizeof(g) );
    if( glob( pattern, 0, NULL, &g ) == 0 && g.gl_pathc > 0 ) {
      char const * pick = g.gl_pathv[ g.gl_pathc - 1 ];
      if( access( pick, X_OK ) == 0 ) {
        snprintf( out_bin, cap, "%s", pick );
        globfree( &g );
        *out_is_glslang = 0;
        return 0;
      }
    }
    globfree( &g );
  }
  static char const * const sys_candidates[] = {
    "/usr/local/bin/glslc",
    "/usr/bin/glslc",
    "/usr/local/bin/glslangValidator",
    "/usr/bin/glslangValidator"
  };
  for( size_t i = 0; i < sizeof(sys_candidates)/sizeof(sys_candidates[0]); i++ ) {
    if( access( sys_candidates[i], X_OK ) == 0 ) {
      snprintf( out_bin, cap, "%s", sys_candidates[i] );
      *out_is_glslang = (strstr( sys_candidates[i], "glslang" ) != NULL);
      return 0;
    }
  }
  return -1;
}

/* Resolves the SPIR-V cache directory: a directory private to the
   effective user under $XDG_RUNTIME_DIR, /dev/shm or /tmp.  Cached SPIR-V
   is loaded and executed without recompilation, so the directory must not
   be writable by anyone else: a pre-existing directory that is a symlink,
   owned by another user, or group/world writable is refused. */
static inline int
fd_vk_shader_cache_dir( char * out, size_t cap ) {
  char const * base = getenv( "XDG_RUNTIME_DIR" );
  if( !base || !base[0] || access( base, W_OK | X_OK ) != 0 ) {
    base = (access( "/dev/shm", W_OK | X_OK ) == 0) ? "/dev/shm" : "/tmp";
  }
  int n = snprintf( out, cap, "%s/emberdancer-shaders-%lu", base, (unsigned long)geteuid() );
  if( n <= 0 || (size_t)n >= cap ) return -1;
  if( mkdir( out, 0700 ) != 0 && errno != EEXIST ) return -1;
  struct stat st;
  if( lstat( out, &st ) != 0 ) return -1;
  if( !S_ISDIR( st.st_mode ) || st.st_uid != geteuid() || (st.st_mode & 022) != 0 ) return -1;
  return 0;
}

/* Thread-safe content-addressed GLSL -> SPIR-V compiler backed by the
   per-user cache directory.  Caller frees *out_spv with free(). */
static inline int
fd_vk_compile_glsl_to_spv( char const * glsl_src,
                           ulong        glsl_len,
                           char const * tag,
                           uint **      out_spv,
                           ulong *      out_spv_bytes ) {
  if( !glsl_src || !glsl_len || !out_spv || !out_spv_bytes ) return -1;
  *out_spv       = NULL;
  *out_spv_bytes = 0UL;

  /* 64-bit FNV-1a content hash so identical shaders hit /dev/shm cache in <50 us */
  ulong h = 14695981039346656037UL;
  for( ulong i = 0UL; i < glsl_len; i++ ) {
    h ^= (ulong)(unsigned char)glsl_src[i];
    h *= 1099511628211UL;
  }

  char dir[256];
  if( fd_vk_shader_cache_dir( dir, sizeof(dir) ) != 0 ) return -1;
  char cache_spv[512];
  snprintf( cache_spv, sizeof(cache_spv), "%s/emberdancer_vk13_%s_%016lx.spv",
            dir, tag ? tag : "comp", h );

  uint * cached = fd_vk_read_spv_file( cache_spv, out_spv_bytes );
  if( cached ) {
    *out_spv = cached;
    return 0;
  }

  char compiler[512];
  int  is_glslang = 0;
  if( fd_vk_find_shader_compiler( compiler, sizeof(compiler), &is_glslang ) != 0 ) {
    return -1;
  }

  static unsigned volatile s_seq = 0U;
  unsigned seq = __atomic_add_fetch( &s_seq, 1U, __ATOMIC_RELAXED );
  int      pid = (int)getpid();

  char src_path[512], tmp_spv[512];
  snprintf( src_path, sizeof(src_path), "%s/emberdancer_src_%d_%u_%016lx.comp", dir, pid, seq, h );
  snprintf( tmp_spv,  sizeof(tmp_spv),  "%s/emberdancer_tmp_%d_%u_%016lx.spv",  dir, pid, seq, h );

  FILE * sf = fopen( src_path, "wb" );
  if( !sf ) return -1;
  if( fwrite( glsl_src, 1UL, (size_t)glsl_len, sf ) != (size_t)glsl_len ) {
    fclose( sf );
    unlink( src_path );
    return -1;
  }
  fclose( sf );

  pid_t child = fork();
  if( child < 0 ) {
    unlink( src_path );
    return -1;
  }
  if( child == 0 ) {
    /* Redirect compiler stdout/stderr to /dev/null unless EMBERDANCER_GPU_DEBUG is set */
    if( !getenv( "EMBERDANCER_GPU_DEBUG" ) ) {
      FILE * dn = freopen( "/dev/null", "w", stdout );
      FILE * de = freopen( "/dev/null", "w", stderr );
      (void)dn; (void)de;
    }
    if( is_glslang ) {
      char * const argv[] = {
        compiler, "-V", "--target-env", "vulkan1.3", "-S", "comp",
        "-o", tmp_spv, src_path, NULL
      };
      execv( compiler, argv );
    } else {
      /* Omit glslc -O (spirv-opt inline-exhaustive blows up large compute
         shaders by 10x and adds 6-12s compile latency; Mesa RADV's own NIR +
         ACO backend optimizes the SPIR-V directly in <50 ms). */
      char * const argv[] = {
        compiler, "--target-env=vulkan1.3", "-fshader-stage=compute",
        src_path, "-o", tmp_spv, NULL
      };
      execv( compiler, argv );
    }
    _exit( 127 );
  }

  int wstatus = 0;
  int wrc     = 0;
  while( (wrc = (int)waitpid( child, &wstatus, 0 )) < 0 ) {
    if( errno != EINTR ) break;
  }
  unlink( src_path );

  if( wrc < 0 || !WIFEXITED( wstatus ) || WEXITSTATUS( wstatus ) != 0 ) {
    unlink( tmp_spv );
    return -1;
  }

  /* Atomically publish into content-addressed cache */
  if( rename( tmp_spv, cache_spv ) != 0 ) {
    uint * spv = fd_vk_read_spv_file( tmp_spv, out_spv_bytes );
    unlink( tmp_spv );
    if( !spv ) return -1;
    *out_spv = spv;
    return 0;
  }

  cached = fd_vk_read_spv_file( cache_spv, out_spv_bytes );
  if( !cached ) return -1;
  *out_spv = cached;
  return 0;
}
#endif /* !_WIN32 */

#endif /* FD_HAS_VULKAN_HEADERS */

#endif /* HEADER_fd_src_ballet_gpu_fd_vk_dyn_h */
