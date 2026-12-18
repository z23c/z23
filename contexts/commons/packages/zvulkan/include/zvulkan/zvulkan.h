/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVULKAN_H
#define ZVULKAN_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#define ZVK_CALL __stdcall
#else
#define ZVK_CALL
#endif

enum {
    VK_API_VERSION_1_2 = 0x00402000,
    VK_API_VERSION_1_3 = 0x00403000
};
#define VK_MAX_MEMORY_TYPES 32U
#define VK_MAX_MEMORY_HEAPS 16U
#define VK_MAX_PHYSICAL_DEVICE_NAME_SIZE 256U
#define VK_UUID_SIZE 16U
#define VK_QUEUE_FAMILY_IGNORED UINT32_MAX
#define VK_WHOLE_SIZE UINT64_MAX

typedef int32_t VkResult;
typedef uint32_t VkBool32;
typedef uint32_t VkFlags;
typedef uint64_t VkFlags64;
typedef uint32_t VkStructureType;
typedef uint32_t VkInstanceCreateFlags;
typedef uint32_t VkQueueFlags;
typedef uint32_t VkMemoryPropertyFlags;
typedef uint32_t VkMemoryHeapFlags;
typedef uint32_t VkImageAspectFlags;
typedef uint32_t VkSampleCountFlags;
typedef uint32_t VkCommandPoolCreateFlags;
typedef uint32_t VkCommandBufferUsageFlags;
typedef uint32_t VkFenceCreateFlags;
typedef uint32_t VkSemaphoreCreateFlags;
typedef uint32_t VkQueryPoolCreateFlags;
typedef uint32_t VkQueryResultFlags;
typedef uint32_t VkSubmitFlags;
typedef uint32_t VkDependencyFlags;
typedef uint32_t VkCommandPoolResetFlags;
typedef uint32_t VkCommandBufferResetFlags;
typedef uint32_t VkDeviceQueueCreateFlags;
typedef uint32_t VkDeviceCreateFlags;
typedef uint64_t VkDeviceSize;
typedef uint64_t VkPipelineStageFlags2;
typedef uint64_t VkAccessFlags2;
typedef int32_t VkPhysicalDeviceType;
typedef int32_t VkImageLayout;
typedef int32_t VkCommandBufferLevel;
typedef int32_t VkQueryType;
typedef int32_t VkSemaphoreType;
typedef int32_t VkPipelineStageFlagBits;

typedef struct zvk_instance *VkInstance;
typedef struct zvk_physical_device *VkPhysicalDevice;
typedef struct zvk_device *VkDevice;
typedef struct zvk_queue *VkQueue;
typedef struct zvk_command_buffer *VkCommandBuffer;
typedef uint64_t VkImage;
typedef uint64_t VkBuffer;
typedef uint64_t VkCommandPool;
typedef uint64_t VkFence;
typedef uint64_t VkSemaphore;
typedef uint64_t VkQueryPool;

enum {
    VK_SUCCESS = 0, VK_NOT_READY = 1, VK_TIMEOUT = 2, VK_INCOMPLETE = 5,
    VK_ERROR_OUT_OF_HOST_MEMORY = -1, VK_ERROR_OUT_OF_DEVICE_MEMORY = -2,
    VK_ERROR_INITIALIZATION_FAILED = -3, VK_ERROR_DEVICE_LOST = -4,
    VK_ERROR_EXTENSION_NOT_PRESENT = -7, VK_ERROR_FEATURE_NOT_PRESENT = -8,
    VK_ERROR_INCOMPATIBLE_DRIVER = -9
};

enum {
    VK_STRUCTURE_TYPE_APPLICATION_INFO = 0,
    VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO = 1,
    VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO = 2,
    VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO = 3,
    VK_STRUCTURE_TYPE_FENCE_CREATE_INFO = 8,
    VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO = 9,
    VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO = 11,
    VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO = 39,
    VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO = 40,
    VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO = 42,
    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES = 51,
    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES = 53,
    VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2 = 1000059000,
    VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO = 1000207002,
    VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO = 1000207004,
    VK_STRUCTURE_TYPE_MEMORY_BARRIER_2 = 1000314000,
    VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2 = 1000314002,
    VK_STRUCTURE_TYPE_DEPENDENCY_INFO = 1000314003,
    VK_STRUCTURE_TYPE_SUBMIT_INFO_2 = 1000314004,
    VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO = 1000314005,
    VK_STRUCTURE_TYPE_COMMAND_BUFFER_SUBMIT_INFO = 1000314006
};

enum {
    VK_PHYSICAL_DEVICE_TYPE_OTHER = 0, VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU = 1,
    VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU = 2, VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU = 3,
    VK_PHYSICAL_DEVICE_TYPE_CPU = 4
};

enum {
    VK_IMAGE_LAYOUT_UNDEFINED = 0, VK_IMAGE_LAYOUT_GENERAL = 1,
    VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL = 2,
    VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL = 3,
    VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL = 5,
    VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL = 6, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL = 7,
    VK_IMAGE_LAYOUT_PRESENT_SRC_KHR = 1000001002
};

enum {
    VK_QUEUE_GRAPHICS_BIT = 0x1, VK_QUEUE_COMPUTE_BIT = 0x2,
    VK_QUEUE_TRANSFER_BIT = 0x4, VK_QUEUE_VIDEO_DECODE_BIT_KHR = 0x20,
    VK_QUEUE_VIDEO_ENCODE_BIT_KHR = 0x40
};

enum {
    VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT = 0x1, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT = 0x2,
    VK_MEMORY_PROPERTY_HOST_COHERENT_BIT = 0x4, VK_MEMORY_PROPERTY_HOST_CACHED_BIT = 0x8
};

enum {
    VK_MEMORY_HEAP_DEVICE_LOCAL_BIT = 0x1,
    VK_IMAGE_ASPECT_COLOR_BIT = 0x1, VK_IMAGE_ASPECT_DEPTH_BIT = 0x2,
    VK_IMAGE_ASPECT_STENCIL_BIT = 0x4,
    VK_COMMAND_POOL_CREATE_TRANSIENT_BIT = 0x1,
    VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT = 0x2,
    VK_COMMAND_BUFFER_LEVEL_PRIMARY = 0,
    VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT = 0x1,
    VK_QUERY_TYPE_TIMESTAMP = 2, VK_QUERY_RESULT_64_BIT = 0x1,
    VK_SEMAPHORE_TYPE_BINARY = 0, VK_SEMAPHORE_TYPE_TIMELINE = 1,
    VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT = 0x1,
    VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT = 0x2000,
    VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR = 0x1
};

#define VK_PIPELINE_STAGE_2_NONE UINT64_C(0)
#define VK_PIPELINE_STAGE_2_TOP_OF_PIPE_BIT UINT64_C(0x1)
#define VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT UINT64_C(0x80)
#define VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT UINT64_C(0x100)
#define VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT UINT64_C(0x200)
#define VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT UINT64_C(0x400)
#define VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT UINT64_C(0x800)
#define VK_PIPELINE_STAGE_2_TRANSFER_BIT UINT64_C(0x1000)
#define VK_PIPELINE_STAGE_2_BOTTOM_OF_PIPE_BIT UINT64_C(0x2000)
#define VK_PIPELINE_STAGE_2_ALL_GRAPHICS_BIT UINT64_C(0x8000)
#define VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT UINT64_C(0x10000)
#define VK_PIPELINE_STAGE_2_COPY_BIT UINT64_C(0x100000000)

#define VK_ACCESS_2_NONE UINT64_C(0)
#define VK_ACCESS_2_SHADER_READ UINT64_C(0x20)
#define VK_ACCESS_2_SHADER_WRITE UINT64_C(0x40)
#define VK_ACCESS_2_COLOR_ATTACHMENT_READ UINT64_C(0x80)
#define VK_ACCESS_2_COLOR_ATTACHMENT_WRITE UINT64_C(0x100)
#define VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_READ UINT64_C(0x200)
#define VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE UINT64_C(0x400)
#define VK_ACCESS_2_TRANSFER_READ UINT64_C(0x800)
#define VK_ACCESS_2_TRANSFER_WRITE UINT64_C(0x1000)

struct VkExtent3D { uint32_t width, height, depth; };
struct VkPhysicalDeviceSparseProperties {
    VkBool32 residencyStandard2DBlockShape, residencyStandard2DMultisampleBlockShape;
    VkBool32 residencyStandard3DBlockShape, residencyAliased, residencyNonResidentStrict;
};

struct VkPhysicalDeviceLimits {
    uint32_t maxImageDimension1D, maxImageDimension2D, maxImageDimension3D;
    uint32_t maxImageDimensionCube, maxImageArrayLayers, maxTexelBufferElements;
    uint32_t maxUniformBufferRange, maxStorageBufferRange, maxPushConstantsSize;
    uint32_t maxMemoryAllocationCount, maxSamplerAllocationCount;
    VkDeviceSize bufferImageGranularity, sparseAddressSpaceSize;
    uint32_t maxBoundDescriptorSets, maxPerStageDescriptorSamplers;
    uint32_t maxPerStageDescriptorUniformBuffers, maxPerStageDescriptorStorageBuffers;
    uint32_t maxPerStageDescriptorSampledImages, maxPerStageDescriptorStorageImages;
    uint32_t maxPerStageDescriptorInputAttachments, maxPerStageResources;
    uint32_t maxDescriptorSetSamplers, maxDescriptorSetUniformBuffers;
    uint32_t maxDescriptorSetUniformBuffersDynamic, maxDescriptorSetStorageBuffers;
    uint32_t maxDescriptorSetStorageBuffersDynamic, maxDescriptorSetSampledImages;
    uint32_t maxDescriptorSetStorageImages, maxDescriptorSetInputAttachments;
    uint32_t maxVertexInputAttributes, maxVertexInputBindings;
    uint32_t maxVertexInputAttributeOffset, maxVertexInputBindingStride;
    uint32_t maxVertexOutputComponents, maxTessellationGenerationLevel;
    uint32_t maxTessellationPatchSize, maxTessellationControlPerVertexInputComponents;
    uint32_t maxTessellationControlPerVertexOutputComponents;
    uint32_t maxTessellationControlPerPatchOutputComponents;
    uint32_t maxTessellationControlTotalOutputComponents;
    uint32_t maxTessellationEvaluationInputComponents, maxTessellationEvaluationOutputComponents;
    uint32_t maxGeometryShaderInvocations, maxGeometryInputComponents;
    uint32_t maxGeometryOutputComponents, maxGeometryOutputVertices;
    uint32_t maxGeometryTotalOutputComponents, maxFragmentInputComponents;
    uint32_t maxFragmentOutputAttachments, maxFragmentDualSrcAttachments;
    uint32_t maxFragmentCombinedOutputResources, maxComputeSharedMemorySize;
    uint32_t maxComputeWorkGroupCount[3], maxComputeWorkGroupInvocations;
    uint32_t maxComputeWorkGroupSize[3], subPixelPrecisionBits, subTexelPrecisionBits;
    uint32_t mipmapPrecisionBits, maxDrawIndexedIndexValue, maxDrawIndirectCount;
    float maxSamplerLodBias, maxSamplerAnisotropy;
    uint32_t maxViewports, maxViewportDimensions[2];
    float viewportBoundsRange[2];
    uint32_t viewportSubPixelBits;
    size_t minMemoryMapAlignment;
    VkDeviceSize minTexelBufferOffsetAlignment, minUniformBufferOffsetAlignment;
    VkDeviceSize minStorageBufferOffsetAlignment;
    int32_t minTexelOffset;
    uint32_t maxTexelOffset;
    int32_t minTexelGatherOffset;
    uint32_t maxTexelGatherOffset;
    float minInterpolationOffset, maxInterpolationOffset;
    uint32_t subPixelInterpolationOffsetBits, maxFramebufferWidth, maxFramebufferHeight;
    uint32_t maxFramebufferLayers;
    VkSampleCountFlags framebufferColorSampleCounts, framebufferDepthSampleCounts;
    VkSampleCountFlags framebufferStencilSampleCounts, framebufferNoAttachmentsSampleCounts;
    uint32_t maxColorAttachments;
    VkSampleCountFlags sampledImageColorSampleCounts, sampledImageIntegerSampleCounts;
    VkSampleCountFlags sampledImageDepthSampleCounts, sampledImageStencilSampleCounts;
    VkSampleCountFlags storageImageSampleCounts;
    uint32_t maxSampleMaskWords;
    VkBool32 timestampComputeAndGraphics;
    float timestampPeriod;
    uint32_t maxClipDistances, maxCullDistances, maxCombinedClipAndCullDistances;
    uint32_t discreteQueuePriorities;
    float pointSizeRange[2], lineWidthRange[2], pointSizeGranularity, lineWidthGranularity;
    VkBool32 strictLines, standardSampleLocations;
    VkDeviceSize optimalBufferCopyOffsetAlignment, optimalBufferCopyRowPitchAlignment;
    VkDeviceSize nonCoherentAtomSize;
};

struct VkPhysicalDeviceProperties {
    uint32_t apiVersion, driverVersion, vendorID, deviceID;
    VkPhysicalDeviceType deviceType;
    char deviceName[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
    uint8_t pipelineCacheUUID[VK_UUID_SIZE];
    struct VkPhysicalDeviceLimits limits;
    struct VkPhysicalDeviceSparseProperties sparseProperties;
};

struct VkQueueFamilyProperties {
    VkQueueFlags queueFlags;
    uint32_t queueCount, timestampValidBits;
    struct VkExtent3D minImageTransferGranularity;
};

struct VkMemoryType { VkMemoryPropertyFlags propertyFlags; uint32_t heapIndex; };
struct VkMemoryHeap { VkDeviceSize size; VkMemoryHeapFlags flags; };
struct VkPhysicalDeviceMemoryProperties {
    uint32_t memoryTypeCount;
    struct VkMemoryType memoryTypes[VK_MAX_MEMORY_TYPES];
    uint32_t memoryHeapCount;
    struct VkMemoryHeap memoryHeaps[VK_MAX_MEMORY_HEAPS];
};

struct VkApplicationInfo {
    VkStructureType sType;
    const void *pNext;
    const char *pApplicationName;
    uint32_t applicationVersion;
    const char *pEngineName;
    uint32_t engineVersion, apiVersion;
};
struct VkInstanceCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkInstanceCreateFlags flags;
    const struct VkApplicationInfo *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
};

struct VkPhysicalDeviceVulkan12Features {
    VkStructureType sType;
    void *pNext;
    VkBool32 samplerMirrorClampToEdge, drawIndirectCount, storageBuffer8BitAccess;
    VkBool32 uniformAndStorageBuffer8BitAccess, storagePushConstant8;
    VkBool32 shaderBufferInt64Atomics, shaderSharedInt64Atomics, shaderFloat16, shaderInt8;
    VkBool32 descriptorIndexing, shaderInputAttachmentArrayDynamicIndexing;
    VkBool32 shaderUniformTexelBufferArrayDynamicIndexing;
    VkBool32 shaderStorageTexelBufferArrayDynamicIndexing;
    VkBool32 shaderUniformBufferArrayNonUniformIndexing;
    VkBool32 shaderSampledImageArrayNonUniformIndexing;
    VkBool32 shaderStorageBufferArrayNonUniformIndexing;
    VkBool32 shaderStorageImageArrayNonUniformIndexing;
    VkBool32 shaderInputAttachmentArrayNonUniformIndexing;
    VkBool32 shaderUniformTexelBufferArrayNonUniformIndexing;
    VkBool32 shaderStorageTexelBufferArrayNonUniformIndexing;
    VkBool32 descriptorBindingUniformBufferUpdateAfterBind;
    VkBool32 descriptorBindingSampledImageUpdateAfterBind;
    VkBool32 descriptorBindingStorageImageUpdateAfterBind;
    VkBool32 descriptorBindingStorageBufferUpdateAfterBind;
    VkBool32 descriptorBindingUniformTexelBufferUpdateAfterBind;
    VkBool32 descriptorBindingStorageTexelBufferUpdateAfterBind;
    VkBool32 descriptorBindingUpdateUnusedWhilePending, descriptorBindingPartiallyBound;
    VkBool32 descriptorBindingVariableDescriptorCount, runtimeDescriptorArray;
    VkBool32 samplerFilterMinmax, scalarBlockLayout, imagelessFramebuffer;
    VkBool32 uniformBufferStandardLayout, shaderSubgroupExtendedTypes;
    VkBool32 separateDepthStencilLayouts, hostQueryReset, timelineSemaphore;
    VkBool32 bufferDeviceAddress, bufferDeviceAddressCaptureReplay;
    VkBool32 bufferDeviceAddressMultiDevice, vulkanMemoryModel;
    VkBool32 vulkanMemoryModelDeviceScope, vulkanMemoryModelAvailabilityVisibilityChains;
    VkBool32 shaderOutputViewportIndex, shaderOutputLayer, subgroupBroadcastDynamicId;
};

struct VkPhysicalDeviceVulkan13Features {
    VkStructureType sType;
    void *pNext;
    VkBool32 robustImageAccess, inlineUniformBlock;
    VkBool32 descriptorBindingInlineUniformBlockUpdateAfterBind, pipelineCreationCacheControl;
    VkBool32 privateData, shaderDemoteToHelperInvocation, shaderTerminateInvocation;
    VkBool32 subgroupSizeControl, computeFullSubgroups, synchronization2;
    VkBool32 textureCompressionASTC_HDR, shaderZeroInitializeWorkgroupMemory;
    VkBool32 dynamicRendering, shaderIntegerDotProduct, maintenance4;
};

struct VkPhysicalDeviceFeatures {
    VkBool32 robustBufferAccess, fullDrawIndexUint32, imageCubeArray, independentBlend;
    VkBool32 geometryShader, tessellationShader, sampleRateShading, dualSrcBlend, logicOp;
    VkBool32 multiDrawIndirect, drawIndirectFirstInstance, depthClamp, depthBiasClamp;
    VkBool32 fillModeNonSolid, depthBounds, wideLines, largePoints, alphaToOne, multiViewport;
    VkBool32 samplerAnisotropy, textureCompressionETC2, textureCompressionASTC_LDR;
    VkBool32 textureCompressionBC, occlusionQueryPrecise, pipelineStatisticsQuery;
    VkBool32 vertexPipelineStoresAndAtomics, fragmentStoresAndAtomics;
    VkBool32 shaderTessellationAndGeometryPointSize, shaderImageGatherExtended;
    VkBool32 shaderStorageImageExtendedFormats, shaderStorageImageMultisample;
    VkBool32 shaderStorageImageReadWithoutFormat, shaderStorageImageWriteWithoutFormat;
    VkBool32 shaderUniformBufferArrayDynamicIndexing, shaderSampledImageArrayDynamicIndexing;
    VkBool32 shaderStorageBufferArrayDynamicIndexing, shaderStorageImageArrayDynamicIndexing;
    VkBool32 shaderClipDistance, shaderCullDistance, shaderFloat64, shaderInt64, shaderInt16;
    VkBool32 shaderResourceResidency, shaderResourceMinLod, sparseBinding;
    VkBool32 sparseResidencyBuffer, sparseResidencyImage2D, sparseResidencyImage3D;
    VkBool32 sparseResidency2Samples, sparseResidency4Samples, sparseResidency8Samples;
    VkBool32 sparseResidency16Samples, sparseResidencyAliased;
    VkBool32 variableMultisampleRate, inheritedQueries;
};

struct VkPhysicalDeviceFeatures2 {
    VkStructureType sType;
    void *pNext;
    struct VkPhysicalDeviceFeatures features;
};

struct VkMemoryBarrier2 {
    VkStructureType sType;
    const void *pNext;
    VkPipelineStageFlags2 srcStageMask, srcAccessMask, dstStageMask, dstAccessMask;
};
struct VkImageSubresourceRange {
    VkImageAspectFlags aspectMask;
    uint32_t baseMipLevel, levelCount, baseArrayLayer, layerCount;
};
struct VkImageMemoryBarrier2 {
    VkStructureType sType;
    const void *pNext;
    VkPipelineStageFlags2 srcStageMask, srcAccessMask, dstStageMask, dstAccessMask;
    VkImageLayout oldLayout, newLayout;
    uint32_t srcQueueFamilyIndex, dstQueueFamilyIndex;
    VkImage image;
    struct VkImageSubresourceRange subresourceRange;
};
struct VkDependencyInfo {
    VkStructureType sType;
    const void *pNext;
    VkDependencyFlags dependencyFlags;
    uint32_t memoryBarrierCount;
    const struct VkMemoryBarrier2 *pMemoryBarriers;
    uint32_t bufferMemoryBarrierCount;
    const void *pBufferMemoryBarriers;
    uint32_t imageMemoryBarrierCount;
    const struct VkImageMemoryBarrier2 *pImageMemoryBarriers;
};

struct VkCommandPoolCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkCommandPoolCreateFlags flags;
    uint32_t queueFamilyIndex;
};
struct VkCommandBufferAllocateInfo {
    VkStructureType sType;
    const void *pNext;
    VkCommandPool commandPool;
    VkCommandBufferLevel level;
    uint32_t commandBufferCount;
};
struct VkCommandBufferBeginInfo {
    VkStructureType sType;
    const void *pNext;
    VkCommandBufferUsageFlags flags;
    const void *pInheritanceInfo;
};
struct VkFenceCreateInfo { VkStructureType sType; const void *pNext; VkFenceCreateFlags flags; };
struct VkSemaphoreCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkSemaphoreCreateFlags flags;
};
struct VkSemaphoreTypeCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkSemaphoreType semaphoreType;
    uint64_t initialValue;
};
struct VkSemaphoreWaitInfo {
    VkStructureType sType;
    const void *pNext;
    VkFlags flags;
    uint32_t semaphoreCount;
    const VkSemaphore *pSemaphores;
    const uint64_t *pValues;
};
struct VkQueryPoolCreateInfo {
    VkStructureType sType;
    const void *pNext;
    VkQueryPoolCreateFlags flags;
    VkQueryType queryType;
    uint32_t queryCount;
    VkFlags pipelineStatistics;
};
struct VkCommandBufferSubmitInfo {
    VkStructureType sType;
    const void *pNext;
    VkCommandBuffer commandBuffer;
    uint32_t deviceMask;
};
struct VkSemaphoreSubmitInfo {
    VkStructureType sType;
    const void *pNext;
    VkSemaphore semaphore;
    uint64_t value;
    VkPipelineStageFlags2 stageMask;
    uint32_t deviceIndex;
};
struct VkSubmitInfo2 {
    VkStructureType sType;
    const void *pNext;
    VkSubmitFlags flags;
    uint32_t waitSemaphoreInfoCount;
    const struct VkSemaphoreSubmitInfo *pWaitSemaphoreInfos;
    uint32_t commandBufferInfoCount;
    const struct VkCommandBufferSubmitInfo *pCommandBufferInfos;
    uint32_t signalSemaphoreInfoCount;
    const struct VkSemaphoreSubmitInfo *pSignalSemaphoreInfos;
};

typedef void (ZVK_CALL *PFN_vkVoidFunction)(void);
typedef PFN_vkVoidFunction (ZVK_CALL *PFN_vkGetInstanceProcAddr)(VkInstance, const char *);
typedef PFN_vkVoidFunction (ZVK_CALL *PFN_vkGetDeviceProcAddr)(VkDevice, const char *);
typedef VkResult (ZVK_CALL *PFN_vkEnumerateInstanceVersion)(uint32_t *);
typedef VkResult (ZVK_CALL *PFN_vkCreateInstance)(const struct VkInstanceCreateInfo *, const void *, VkInstance *);
typedef void (ZVK_CALL *PFN_vkDestroyInstance)(VkInstance, const void *);
typedef VkResult (ZVK_CALL *PFN_vkEnumeratePhysicalDevices)(VkInstance, uint32_t *, VkPhysicalDevice *);
typedef void (ZVK_CALL *PFN_vkGetPhysicalDeviceProperties)(VkPhysicalDevice, struct VkPhysicalDeviceProperties *);
typedef void (ZVK_CALL *PFN_vkGetPhysicalDeviceFeatures2)(VkPhysicalDevice, struct VkPhysicalDeviceFeatures2 *);
typedef void (ZVK_CALL *PFN_vkGetPhysicalDeviceQueueFamilyProperties)(VkPhysicalDevice, uint32_t *, struct VkQueueFamilyProperties *);
typedef void (ZVK_CALL *PFN_vkGetPhysicalDeviceMemoryProperties)(VkPhysicalDevice, struct VkPhysicalDeviceMemoryProperties *);
typedef VkResult (ZVK_CALL *PFN_vkCreateCommandPool)(VkDevice, const struct VkCommandPoolCreateInfo *, const void *, VkCommandPool *);
typedef void (ZVK_CALL *PFN_vkDestroyCommandPool)(VkDevice, VkCommandPool, const void *);
typedef VkResult (ZVK_CALL *PFN_vkResetCommandPool)(VkDevice, VkCommandPool, VkCommandPoolResetFlags);
typedef VkResult (ZVK_CALL *PFN_vkAllocateCommandBuffers)(VkDevice, const struct VkCommandBufferAllocateInfo *, VkCommandBuffer *);
typedef VkResult (ZVK_CALL *PFN_vkBeginCommandBuffer)(VkCommandBuffer, const struct VkCommandBufferBeginInfo *);
typedef VkResult (ZVK_CALL *PFN_vkEndCommandBuffer)(VkCommandBuffer);
typedef VkResult (ZVK_CALL *PFN_vkCreateFence)(VkDevice, const struct VkFenceCreateInfo *, const void *, VkFence *);
typedef void (ZVK_CALL *PFN_vkDestroyFence)(VkDevice, VkFence, const void *);
typedef VkResult (ZVK_CALL *PFN_vkResetFences)(VkDevice, uint32_t, const VkFence *);
typedef VkResult (ZVK_CALL *PFN_vkWaitForFences)(VkDevice, uint32_t, const VkFence *, VkBool32, uint64_t);
typedef VkResult (ZVK_CALL *PFN_vkCreateSemaphore)(VkDevice, const struct VkSemaphoreCreateInfo *, const void *, VkSemaphore *);
typedef void (ZVK_CALL *PFN_vkDestroySemaphore)(VkDevice, VkSemaphore, const void *);
typedef VkResult (ZVK_CALL *PFN_vkWaitSemaphores)(VkDevice, const struct VkSemaphoreWaitInfo *, uint64_t);
typedef VkResult (ZVK_CALL *PFN_vkCreateQueryPool)(VkDevice, const struct VkQueryPoolCreateInfo *, const void *, VkQueryPool *);
typedef void (ZVK_CALL *PFN_vkDestroyQueryPool)(VkDevice, VkQueryPool, const void *);
typedef VkResult (ZVK_CALL *PFN_vkGetQueryPoolResults)(VkDevice, VkQueryPool, uint32_t, uint32_t, size_t, void *, VkDeviceSize, VkQueryResultFlags);
typedef void (ZVK_CALL *PFN_vkCmdResetQueryPool)(VkCommandBuffer, VkQueryPool, uint32_t, uint32_t);
typedef void (ZVK_CALL *PFN_vkCmdWriteTimestamp)(VkCommandBuffer, VkPipelineStageFlagBits, VkQueryPool, uint32_t);
typedef void (ZVK_CALL *PFN_vkCmdPipelineBarrier2)(VkCommandBuffer, const struct VkDependencyInfo *);
typedef PFN_vkCmdPipelineBarrier2 PFN_vkCmdPipelineBarrier2KHR;
typedef VkResult (ZVK_CALL *PFN_vkQueueSubmit2)(VkQueue, uint32_t, const struct VkSubmitInfo2 *, VkFence);
typedef PFN_vkQueueSubmit2 PFN_vkQueueSubmit2KHR;

struct zvk_dispatch {
    PFN_vkGetInstanceProcAddr vkGetInstanceProcAddr;
    PFN_vkGetDeviceProcAddr vkGetDeviceProcAddr;
    PFN_vkEnumerateInstanceVersion vkEnumerateInstanceVersion;
    PFN_vkCreateInstance vkCreateInstance;
    PFN_vkDestroyInstance vkDestroyInstance;
    PFN_vkEnumeratePhysicalDevices vkEnumeratePhysicalDevices;
    PFN_vkGetPhysicalDeviceProperties vkGetPhysicalDeviceProperties;
    PFN_vkGetPhysicalDeviceFeatures2 vkGetPhysicalDeviceFeatures2;
    PFN_vkGetPhysicalDeviceQueueFamilyProperties vkGetPhysicalDeviceQueueFamilyProperties;
    PFN_vkGetPhysicalDeviceMemoryProperties vkGetPhysicalDeviceMemoryProperties;
    PFN_vkCreateCommandPool vkCreateCommandPool;
    PFN_vkDestroyCommandPool vkDestroyCommandPool;
    PFN_vkResetCommandPool vkResetCommandPool;
    PFN_vkAllocateCommandBuffers vkAllocateCommandBuffers;
    PFN_vkBeginCommandBuffer vkBeginCommandBuffer;
    PFN_vkEndCommandBuffer vkEndCommandBuffer;
    PFN_vkCreateFence vkCreateFence;
    PFN_vkDestroyFence vkDestroyFence;
    PFN_vkResetFences vkResetFences;
    PFN_vkWaitForFences vkWaitForFences;
    PFN_vkCreateSemaphore vkCreateSemaphore;
    PFN_vkDestroySemaphore vkDestroySemaphore;
    PFN_vkWaitSemaphores vkWaitSemaphores;
    PFN_vkCreateQueryPool vkCreateQueryPool;
    PFN_vkDestroyQueryPool vkDestroyQueryPool;
    PFN_vkGetQueryPoolResults vkGetQueryPoolResults;
    PFN_vkCmdResetQueryPool vkCmdResetQueryPool;
    PFN_vkCmdWriteTimestamp vkCmdWriteTimestamp;
    PFN_vkCmdPipelineBarrier2 vkCmdPipelineBarrier2;
    PFN_vkCmdPipelineBarrier2 vkCmdPipelineBarrier2KHR;
    PFN_vkQueueSubmit2 vkQueueSubmit2;
    PFN_vkQueueSubmit2 vkQueueSubmit2KHR;
};

enum zvk_status {
    ZVK_OK = 0, ZVK_ERR_INVALID = -1, ZVK_ERR_NO_LOADER = -2,
    ZVK_ERR_NO_DEVICE = -3, ZVK_ERR_DEVICE_LOST = -4,
    ZVK_ERR_CAPACITY = -5, ZVK_ERR_UNSUPPORTED = -6,
    ZVK_ERR_RECOVERY = -7, ZVK_ERR_VULKAN = -8, ZVK_ERR_STATE = -9
};

enum zvk_backend_kind {
    ZVK_BACKEND_CPU_REF = 0, ZVK_BACKEND_VULKAN = 1, ZVK_BACKEND_METAL = 2,
    ZVK_BACKEND_D3D12 = 3, ZVK_BACKEND_GL = 4, ZVK_BACKEND_CUDA = 5,
    ZVK_BACKEND_ROCM = 6
};
enum zvk_vendor {
    ZVK_VENDOR_UNKNOWN = 0, ZVK_VENDOR_CPU = 1, ZVK_VENDOR_NVIDIA = 2,
    ZVK_VENDOR_AMD = 3, ZVK_VENDOR_INTEL = 4, ZVK_VENDOR_APPLE = 5,
    ZVK_VENDOR_QUALCOMM = 6, ZVK_VENDOR_ARM = 7
};
struct zvk_caps {
    enum zvk_backend_kind backend;
    enum zvk_vendor vendor;
    char device_name[64];
    uint64_t vram_bytes, max_buffer_bytes;
    uint32_t max_workgroup_x, max_workgroup_y, max_workgroup_z;
    bool available, hardware_qualified;
    bool supports_compute, supports_f16, supports_bf16, supports_int8_dp4a;
    bool supports_video_decode, supports_video_encode, unified_memory;
};

#define ZVK_MAX_QUEUE_FAMILIES 32U
struct zvk_device_info {
    VkPhysicalDevice handle;
    struct VkPhysicalDeviceProperties properties;
    struct VkPhysicalDeviceMemoryProperties memory;
    struct VkPhysicalDeviceVulkan12Features features12;
    struct VkPhysicalDeviceVulkan13Features features13;
    struct VkQueueFamilyProperties queues[ZVK_MAX_QUEUE_FAMILIES];
    size_t queue_count;
};
struct zvk_queue_plan {
    uint32_t graphics_family, compute_family, transfer_family;
    bool dedicated_compute, dedicated_transfer;
};
struct zvk_memory_plan {
    uint32_t device_local_type, host_visible_type, bar_type;
    uint64_t dedicated_vram_bytes, host_visible_bytes, bar_bytes;
    bool unified_memory, resizable_bar;
};
struct zvk_device_selection {
    size_t device_index;
    uint64_t score;
    struct zvk_queue_plan queues;
    struct zvk_memory_plan memory;
    struct zvk_caps caps;
};

struct zvk_loader {
    struct zvk_dispatch dispatch;
    uint32_t api_version;
    bool mock;
};
struct zvk_host_report {
    enum zvk_status status;
    uint32_t api_version;
    size_t device_count;
    bool mock;
    struct zvk_device_selection selection;
};

enum zvk_resource_state {
    ZVK_RESOURCE_UNDEFINED = 0, ZVK_RESOURCE_TRANSFER_DST,
    ZVK_RESOURCE_SHADER_READ, ZVK_RESOURCE_SHADER_WRITE,
    ZVK_RESOURCE_COLOR_ATTACHMENT, ZVK_RESOURCE_DEPTH_WRITE, ZVK_RESOURCE_PRESENT
};
struct zvk_barrier {
    enum zvk_resource_state before, after;
    VkImage image;
    uint32_t src_queue_family, dst_queue_family;
    struct VkImageSubresourceRange subresource;
};
enum zvk_device_state {
    ZVK_DEVICE_READY = 0, ZVK_DEVICE_LOST, ZVK_DEVICE_RECOVERING, ZVK_DEVICE_FAILED
};
struct zvk_frame_slot {
    VkCommandPool command_pool;
    VkCommandBuffer command_buffer;
    VkFence fence;
    VkSemaphore timeline;
    VkQueryPool timestamp_pool;
    uint64_t timeline_value, completed_value;
    bool pending;
};
struct zvk_frame_ring {
    const struct zvk_dispatch *dispatch;
    struct zvk_frame_slot *slots;
    VkDevice device;
    VkQueue queue;
    size_t slot_count, next, current;
    uint32_t queue_family, epoch;
    uint64_t submitted, completed;
    enum zvk_device_state state;
    bool use_timeline, recording;
};

const char *zvk_status_string(enum zvk_status status);
enum zvk_status zvk_status_from_vk(VkResult result);
/* The package never loads a library: the caller resolves vkGetInstanceProcAddr and
 * keeps its library loaded until every object created through it is destroyed.
 * A NULL get_proc yields ZVK_ERR_NO_LOADER. */
enum zvk_status zvk_loader_open(struct zvk_loader *loader, PFN_vkGetInstanceProcAddr get_proc);
enum zvk_status zvk_loader_bind_mock(struct zvk_loader *loader, const struct zvk_dispatch *dispatch);
void zvk_loader_close(struct zvk_loader *loader);
enum zvk_status zvk_loader_create_instance(struct zvk_loader *loader, VkInstance *instance);
enum zvk_status zvk_loader_load_device(struct zvk_loader *loader, VkDevice device);
enum zvk_status zvk_device_load(const struct zvk_dispatch *dispatch, VkInstance instance,
                                struct zvk_device_info *devices, size_t capacity, size_t *count);
uint64_t zvk_device_score(const struct zvk_device_info *device);
bool zvk_plan_queues(const struct zvk_device_info *device, struct zvk_queue_plan *plan);
bool zvk_classify_memory(const struct zvk_device_info *device, struct zvk_memory_plan *plan);
bool zvk_select_device(const struct zvk_device_info *devices, size_t count,
                       struct zvk_device_selection *selection);
enum zvk_status zvk_probe_host(PFN_vkGetInstanceProcAddr get_proc, struct zvk_host_report *report);
enum zvk_status zvk_probe_mock(const struct zvk_dispatch *dispatch, struct zvk_host_report *report);
bool zvk_translate_memory_barrier(enum zvk_resource_state before, enum zvk_resource_state after,
                                  struct VkMemoryBarrier2 *barrier);
bool zvk_translate_image_barrier(const struct zvk_barrier *transition,
                                 struct VkImageMemoryBarrier2 *barrier);
enum zvk_status zvk_frame_ring_init(struct zvk_frame_ring *ring,
                                    const struct zvk_dispatch *dispatch, VkDevice device,
                                    VkQueue queue, uint32_t queue_family,
                                    struct zvk_frame_slot *slots, size_t slot_count,
                                    bool use_timeline);
void zvk_frame_ring_destroy(struct zvk_frame_ring *ring);
enum zvk_status zvk_frame_begin(struct zvk_frame_ring *ring, size_t *frame_index);
enum zvk_status zvk_frame_record_barrier(struct zvk_frame_ring *ring,
                                         const struct zvk_barrier *transition);
enum zvk_status zvk_frame_record_memory_barrier(struct zvk_frame_ring *ring,
                                                enum zvk_resource_state before,
                                                enum zvk_resource_state after);
enum zvk_status zvk_frame_end(struct zvk_frame_ring *ring);
enum zvk_status zvk_frame_timestamps(struct zvk_frame_ring *ring, size_t frame_index,
                                     uint64_t *begin, uint64_t *end);
enum zvk_status zvk_frame_wait_all(struct zvk_frame_ring *ring);
enum zvk_status zvk_frame_note_result(struct zvk_frame_ring *ring, VkResult result);
enum zvk_status zvk_frame_recover(struct zvk_frame_ring *ring, VkDevice device,
                                  VkQueue queue, uint32_t queue_family, bool use_timeline);

#endif
