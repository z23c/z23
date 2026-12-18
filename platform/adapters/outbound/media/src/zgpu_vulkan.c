/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Enumerate Vulkan adapters and verify live compute against a CPU reference.
 */
#include "ports/zgpu_port.h"

#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
#include "platform/clock.h"

#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#define ZGPU_VK_CALL WINAPI
#else
#include "zgpu_loader_internal.h"
#define ZGPU_VK_CALL
#endif

/* Vulkan C ABI subset from Khronos Vulkan-Headers v1.3.275.
 * Copyright 2015-2024 The Khronos Group Inc. SPDX-License-Identifier: Apache-2.0
 * https://github.com/KhronosGroup/Vulkan-Headers/tree/v1.3.275
 */
#define VK_MAX_PHYSICAL_DEVICE_NAME_SIZE 256
#define VK_UUID_SIZE 16
#define VK_MAX_MEMORY_TYPES 32
#define VK_MAX_MEMORY_HEAPS 16
#define VK_API_VERSION_1_1 ((1U << 22) | (1U << 12))
#define VK_WHOLE_SIZE UINT64_MAX
enum {
    VK_SUCCESS = 0,
    VK_ERROR_DEVICE_LOST = -4,
    VK_ERROR_INCOMPATIBLE_DRIVER = -9,
    VK_INCOMPLETE = 5,
    VK_STRUCTURE_TYPE_APPLICATION_INFO = 0,
    VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO = 1,
    VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO = 2,
    VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO = 3,
    VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO = 12,
    VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO = 5,
    VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO = 32,
    VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO = 33,
    VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO = 34,
    VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET = 35,
    VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO = 16,
    VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO = 30,
    VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO = 18,
    VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO = 29,
    VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO = 39,
    VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO = 40,
    VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO = 42,
    VK_STRUCTURE_TYPE_MEMORY_BARRIER = 46,
    VK_STRUCTURE_TYPE_SUBMIT_INFO = 4,
    VK_QUEUE_COMPUTE_BIT = 0x00000002,
    VK_MEMORY_HEAP_DEVICE_LOCAL_BIT = 0x00000001,
    VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT = 0x00000002,
    VK_MEMORY_PROPERTY_HOST_COHERENT_BIT = 0x00000004,
    VK_BUFFER_USAGE_STORAGE_BUFFER_BIT = 0x00000020,
    VK_DESCRIPTOR_TYPE_STORAGE_BUFFER = 7,
    VK_SHADER_STAGE_COMPUTE_BIT = 0x00000020,
    VK_PIPELINE_BIND_POINT_COMPUTE = 1,
    VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT = 0x00000001,
    VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT = 0x00000800,
    VK_PIPELINE_STAGE_HOST_BIT = 0x00004000,
    VK_ACCESS_SHADER_WRITE_BIT = 0x00000040,
    VK_ACCESS_HOST_READ_BIT = 0x00002000
};

#define VK_HANDLE(name) typedef struct name##_T *name;
VK_HANDLE(VkInstance) VK_HANDLE(VkPhysicalDevice) VK_HANDLE(VkDevice) VK_HANDLE(VkQueue) VK_HANDLE(VkCommandBuffer)
#if UINTPTR_MAX == UINT64_MAX
#define VK_OBJECT(name) VK_HANDLE(name)
#else
#define VK_OBJECT(name) typedef uint64_t name;
#endif
VK_OBJECT(VkBuffer) VK_OBJECT(VkDeviceMemory) VK_OBJECT(VkShaderModule) VK_OBJECT(VkPipelineCache) VK_OBJECT(VkPipelineLayout) VK_OBJECT(VkPipeline)
VK_OBJECT(VkDescriptorSetLayout) VK_OBJECT(VkSampler) VK_OBJECT(VkDescriptorSet) VK_OBJECT(VkDescriptorPool) VK_OBJECT(VkCommandPool)
VK_OBJECT(VkFence) VK_OBJECT(VkSemaphore) VK_OBJECT(VkBufferView)
#undef VK_OBJECT
#undef VK_HANDLE

typedef uint32_t VkStructureType;
typedef uint32_t VkInstanceCreateFlags;
typedef uint64_t VkDeviceSize;
typedef uint32_t VkSampleCountFlags;
typedef uint32_t VkBool32;
typedef uint32_t VkPhysicalDeviceType;
typedef uint32_t VkQueueFlags;
typedef uint32_t VkMemoryPropertyFlags;
typedef uint32_t VkMemoryHeapFlags;
typedef uint32_t VkDeviceQueueCreateFlags;
typedef uint32_t VkDeviceCreateFlags;
typedef struct VkPhysicalDeviceFeatures VkPhysicalDeviceFeatures;
typedef uint32_t VkBufferCreateFlags;
typedef uint32_t VkBufferUsageFlags;
typedef uint32_t VkSharingMode;
typedef uint32_t VkDescriptorType;
typedef uint32_t VkShaderStageFlags;
typedef uint32_t VkDescriptorSetLayoutCreateFlags;
typedef uint32_t VkDescriptorPoolCreateFlags;
typedef struct VkDescriptorImageInfo VkDescriptorImageInfo;
typedef uint32_t VkShaderModuleCreateFlags;
typedef uint32_t VkPipelineLayoutCreateFlags;
typedef struct VkPushConstantRange VkPushConstantRange;
typedef uint32_t VkPipelineShaderStageCreateFlags;
typedef uint32_t VkShaderStageFlagBits;
typedef struct VkSpecializationInfo VkSpecializationInfo;
typedef uint32_t VkPipelineCreateFlags;
typedef uint32_t VkCommandPoolCreateFlags;
typedef uint32_t VkCommandBufferLevel;
typedef uint32_t VkCommandBufferUsageFlags;
typedef struct VkCommandBufferInheritanceInfo VkCommandBufferInheritanceInfo;
typedef uint32_t VkAccessFlags;
typedef uint32_t VkPipelineStageFlags;
typedef int32_t VkResult;
typedef struct VkAllocationCallbacks VkAllocationCallbacks;
typedef uint32_t VkMemoryMapFlags;
typedef struct VkCopyDescriptorSet VkCopyDescriptorSet;
typedef uint32_t VkPipelineBindPoint;
typedef uint32_t VkDependencyFlags;
typedef struct VkBufferMemoryBarrier VkBufferMemoryBarrier;
typedef struct VkImageMemoryBarrier VkImageMemoryBarrier;

typedef struct VkExtent3D {
    uint32_t width, height, depth;
} VkExtent3D;

typedef struct VkApplicationInfo {
    VkStructureType sType;
    const void* pNext;
    const char* pApplicationName;
    uint32_t applicationVersion;
    const char* pEngineName;
    uint32_t engineVersion, apiVersion;
} VkApplicationInfo;

typedef struct VkInstanceCreateInfo {
    VkStructureType sType;
    const void* pNext;
    VkInstanceCreateFlags flags;
    const VkApplicationInfo* pApplicationInfo;
    uint32_t enabledLayerCount;
    const char* const* ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char* const* ppEnabledExtensionNames;
} VkInstanceCreateInfo;

typedef struct VkPhysicalDeviceLimits {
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
    uint32_t maxVertexInputAttributes, maxVertexInputBindings, maxVertexInputAttributeOffset;
    uint32_t maxVertexInputBindingStride, maxVertexOutputComponents;
    uint32_t maxTessellationGenerationLevel, maxTessellationPatchSize;
    uint32_t maxTessellationControlPerVertexInputComponents;
    uint32_t maxTessellationControlPerVertexOutputComponents;
    uint32_t maxTessellationControlPerPatchOutputComponents;
    uint32_t maxTessellationControlTotalOutputComponents;
    uint32_t maxTessellationEvaluationInputComponents;
    uint32_t maxTessellationEvaluationOutputComponents, maxGeometryShaderInvocations;
    uint32_t maxGeometryInputComponents, maxGeometryOutputComponents;
    uint32_t maxGeometryOutputVertices, maxGeometryTotalOutputComponents;
    uint32_t maxFragmentInputComponents, maxFragmentOutputAttachments;
    uint32_t maxFragmentDualSrcAttachments, maxFragmentCombinedOutputResources;
    uint32_t maxComputeSharedMemorySize, maxComputeWorkGroupCount[3];
    uint32_t maxComputeWorkGroupInvocations, maxComputeWorkGroupSize[3];
    uint32_t subPixelPrecisionBits, subTexelPrecisionBits, mipmapPrecisionBits;
    uint32_t maxDrawIndexedIndexValue, maxDrawIndirectCount;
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
} VkPhysicalDeviceLimits;

typedef struct VkPhysicalDeviceSparseProperties {
    VkBool32 residencyStandard2DBlockShape, residencyStandard2DMultisampleBlockShape;
    VkBool32 residencyStandard3DBlockShape, residencyAlignedMipSize;
    VkBool32 residencyNonResidentStrict;
} VkPhysicalDeviceSparseProperties;

typedef struct VkPhysicalDeviceProperties {
    uint32_t apiVersion, driverVersion, vendorID, deviceID;
    VkPhysicalDeviceType deviceType;
    char deviceName[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE];
    uint8_t pipelineCacheUUID[VK_UUID_SIZE];
    VkPhysicalDeviceLimits limits;
    VkPhysicalDeviceSparseProperties sparseProperties;
} VkPhysicalDeviceProperties;

typedef struct VkQueueFamilyProperties {
    VkQueueFlags queueFlags;
    uint32_t queueCount, timestampValidBits;
    VkExtent3D minImageTransferGranularity;
} VkQueueFamilyProperties;

typedef struct VkMemoryType {
    VkMemoryPropertyFlags propertyFlags;
    uint32_t heapIndex;
} VkMemoryType;

typedef struct VkMemoryHeap {
    VkDeviceSize size;
    VkMemoryHeapFlags flags;
} VkMemoryHeap;

typedef struct VkPhysicalDeviceMemoryProperties {
    uint32_t memoryTypeCount;
    VkMemoryType memoryTypes[VK_MAX_MEMORY_TYPES];
    uint32_t memoryHeapCount;
    VkMemoryHeap memoryHeaps[VK_MAX_MEMORY_HEAPS];
} VkPhysicalDeviceMemoryProperties;

typedef struct VkDeviceQueueCreateInfo {
    VkStructureType sType;
    const void* pNext;
    VkDeviceQueueCreateFlags flags;
    uint32_t queueFamilyIndex, queueCount;
    const float* pQueuePriorities;
} VkDeviceQueueCreateInfo;

typedef struct VkDeviceCreateInfo {
    VkStructureType sType;
    const void* pNext;
    VkDeviceCreateFlags flags;
    uint32_t queueCreateInfoCount;
    const VkDeviceQueueCreateInfo* pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char* const* ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char* const* ppEnabledExtensionNames;
    const VkPhysicalDeviceFeatures* pEnabledFeatures;
} VkDeviceCreateInfo;

typedef struct VkBufferCreateInfo {
    VkStructureType sType;
    const void* pNext;
    VkBufferCreateFlags flags;
    VkDeviceSize size;
    VkBufferUsageFlags usage;
    VkSharingMode sharingMode;
    uint32_t queueFamilyIndexCount;
    const uint32_t* pQueueFamilyIndices;
} VkBufferCreateInfo;

typedef struct VkMemoryRequirements {
    VkDeviceSize size, alignment;
    uint32_t memoryTypeBits;
} VkMemoryRequirements;

typedef struct VkMemoryAllocateInfo {
    VkStructureType sType;
    const void* pNext;
    VkDeviceSize allocationSize;
    uint32_t memoryTypeIndex;
} VkMemoryAllocateInfo;


typedef struct VkDescriptorSetLayoutBinding {
    uint32_t binding;
    VkDescriptorType descriptorType;
    uint32_t descriptorCount;
    VkShaderStageFlags stageFlags;
    const VkSampler* pImmutableSamplers;
} VkDescriptorSetLayoutBinding;

typedef struct VkDescriptorSetLayoutCreateInfo {
    VkStructureType sType;
    const void* pNext;
    VkDescriptorSetLayoutCreateFlags flags;
    uint32_t bindingCount;
    const VkDescriptorSetLayoutBinding* pBindings;
} VkDescriptorSetLayoutCreateInfo;

typedef struct VkDescriptorPoolSize {
    VkDescriptorType type;
    uint32_t descriptorCount;
} VkDescriptorPoolSize;

typedef struct VkDescriptorPoolCreateInfo {
    VkStructureType sType;
    const void* pNext;
    VkDescriptorPoolCreateFlags flags;
    uint32_t maxSets, poolSizeCount;
    const VkDescriptorPoolSize* pPoolSizes;
} VkDescriptorPoolCreateInfo;

typedef struct VkDescriptorSetAllocateInfo {
    VkStructureType sType;
    const void* pNext;
    VkDescriptorPool descriptorPool;
    uint32_t descriptorSetCount;
    const VkDescriptorSetLayout* pSetLayouts;
} VkDescriptorSetAllocateInfo;

typedef struct VkDescriptorBufferInfo {
    VkBuffer buffer;
    VkDeviceSize offset, range;
} VkDescriptorBufferInfo;

typedef struct VkWriteDescriptorSet {
    VkStructureType sType;
    const void* pNext;
    VkDescriptorSet dstSet;
    uint32_t dstBinding, dstArrayElement, descriptorCount;
    VkDescriptorType descriptorType;
    const VkDescriptorImageInfo* pImageInfo;
    const VkDescriptorBufferInfo* pBufferInfo;
    const VkBufferView* pTexelBufferView;
} VkWriteDescriptorSet;

typedef struct VkShaderModuleCreateInfo {
    VkStructureType sType;
    const void* pNext;
    VkShaderModuleCreateFlags flags;
    size_t codeSize;
    const uint32_t* pCode;
} VkShaderModuleCreateInfo;

typedef struct VkPipelineLayoutCreateInfo {
    VkStructureType sType;
    const void* pNext;
    VkPipelineLayoutCreateFlags flags;
    uint32_t setLayoutCount;
    const VkDescriptorSetLayout* pSetLayouts;
    uint32_t pushConstantRangeCount;
    const VkPushConstantRange* pPushConstantRanges;
} VkPipelineLayoutCreateInfo;

typedef struct VkPipelineShaderStageCreateInfo {
    VkStructureType sType;
    const void* pNext;
    VkPipelineShaderStageCreateFlags flags;
    VkShaderStageFlagBits stage;
    VkShaderModule module;
    const char* pName;
    const VkSpecializationInfo* pSpecializationInfo;
} VkPipelineShaderStageCreateInfo;

typedef struct VkComputePipelineCreateInfo {
    VkStructureType sType;
    const void* pNext;
    VkPipelineCreateFlags flags;
    VkPipelineShaderStageCreateInfo stage;
    VkPipelineLayout layout;
    VkPipeline basePipelineHandle;
    int32_t basePipelineIndex;
} VkComputePipelineCreateInfo;

typedef struct VkCommandPoolCreateInfo {
    VkStructureType sType;
    const void* pNext;
    VkCommandPoolCreateFlags flags;
    uint32_t queueFamilyIndex;
} VkCommandPoolCreateInfo;

typedef struct VkCommandBufferAllocateInfo {
    VkStructureType sType;
    const void* pNext;
    VkCommandPool commandPool;
    VkCommandBufferLevel level;
    uint32_t commandBufferCount;
} VkCommandBufferAllocateInfo;

typedef struct VkCommandBufferBeginInfo {
    VkStructureType sType;
    const void* pNext;
    VkCommandBufferUsageFlags flags;
    const VkCommandBufferInheritanceInfo* pInheritanceInfo;
} VkCommandBufferBeginInfo;

typedef struct VkMemoryBarrier {
    VkStructureType sType;
    const void* pNext;
    VkAccessFlags srcAccessMask, dstAccessMask;
} VkMemoryBarrier;

typedef struct VkSubmitInfo {
    VkStructureType sType;
    const void* pNext;
    uint32_t waitSemaphoreCount;
    const VkSemaphore* pWaitSemaphores;
    const VkPipelineStageFlags* pWaitDstStageMask;
    uint32_t commandBufferCount;
    const VkCommandBuffer* pCommandBuffers;
    uint32_t signalSemaphoreCount;
    const VkSemaphore* pSignalSemaphores;
} VkSubmitInfo;

typedef void (ZGPU_VK_CALL *PFN_vkVoidFunction)(void);
typedef PFN_vkVoidFunction (ZGPU_VK_CALL *PFN_vkGetInstanceProcAddr)(VkInstance instance, const char* pName);
typedef PFN_vkVoidFunction (ZGPU_VK_CALL *PFN_vkGetDeviceProcAddr)(VkDevice device, const char* pName);
typedef VkResult (ZGPU_VK_CALL *PFN_vkEnumerateInstanceVersion)(uint32_t* pApiVersion);
typedef VkResult (ZGPU_VK_CALL *PFN_vkCreateInstance)(const VkInstanceCreateInfo* pCreateInfo, const VkAllocationCallbacks* pAllocator, VkInstance* pInstance);
typedef void (ZGPU_VK_CALL *PFN_vkDestroyInstance)(VkInstance instance, const VkAllocationCallbacks* pAllocator);
typedef VkResult (ZGPU_VK_CALL *PFN_vkEnumeratePhysicalDevices)(VkInstance instance,
    uint32_t* pPhysicalDeviceCount, VkPhysicalDevice* pPhysicalDevices);
typedef void (ZGPU_VK_CALL *PFN_vkGetPhysicalDeviceProperties)(VkPhysicalDevice physicalDevice, VkPhysicalDeviceProperties* pProperties);
typedef void (ZGPU_VK_CALL *PFN_vkGetPhysicalDeviceQueueFamilyProperties)(VkPhysicalDevice physicalDevice,
    uint32_t* pQueueFamilyPropertyCount, VkQueueFamilyProperties* pQueueFamilyProperties);
typedef void (ZGPU_VK_CALL *PFN_vkGetPhysicalDeviceMemoryProperties)(VkPhysicalDevice physicalDevice, VkPhysicalDeviceMemoryProperties* pMemoryProperties);
typedef VkResult (ZGPU_VK_CALL *PFN_vkCreateDevice)(VkPhysicalDevice physicalDevice,
    const VkDeviceCreateInfo* pCreateInfo, const VkAllocationCallbacks* pAllocator, VkDevice* pDevice);
typedef void (ZGPU_VK_CALL *PFN_vkDestroyDevice)(VkDevice device, const VkAllocationCallbacks* pAllocator);
typedef void (ZGPU_VK_CALL *PFN_vkGetDeviceQueue)(VkDevice device, uint32_t queueFamilyIndex, uint32_t queueIndex, VkQueue* pQueue);
typedef VkResult (ZGPU_VK_CALL *PFN_vkCreateBuffer)(VkDevice device,
    const VkBufferCreateInfo* pCreateInfo, const VkAllocationCallbacks* pAllocator, VkBuffer* pBuffer);
typedef void (ZGPU_VK_CALL *PFN_vkDestroyBuffer)(VkDevice device, VkBuffer buffer, const VkAllocationCallbacks* pAllocator);
typedef void (ZGPU_VK_CALL *PFN_vkGetBufferMemoryRequirements)(VkDevice device, VkBuffer buffer, VkMemoryRequirements* pMemoryRequirements);
typedef VkResult (ZGPU_VK_CALL *PFN_vkAllocateMemory)(VkDevice device,
    const VkMemoryAllocateInfo* pAllocateInfo, const VkAllocationCallbacks* pAllocator, VkDeviceMemory* pMemory);
typedef void (ZGPU_VK_CALL *PFN_vkFreeMemory)(VkDevice device, VkDeviceMemory memory, const VkAllocationCallbacks* pAllocator);
typedef VkResult (ZGPU_VK_CALL *PFN_vkBindBufferMemory)(VkDevice device, VkBuffer buffer, VkDeviceMemory memory, VkDeviceSize memoryOffset);
typedef VkResult (ZGPU_VK_CALL *PFN_vkMapMemory)(VkDevice device,
    VkDeviceMemory memory,
    VkDeviceSize offset, VkDeviceSize size, VkMemoryMapFlags flags, void** ppData);
typedef void (ZGPU_VK_CALL *PFN_vkUnmapMemory)(VkDevice device, VkDeviceMemory memory);
typedef VkResult (ZGPU_VK_CALL *PFN_vkCreateDescriptorSetLayout)(VkDevice device,
    const VkDescriptorSetLayoutCreateInfo* pCreateInfo,
    const VkAllocationCallbacks* pAllocator, VkDescriptorSetLayout* pSetLayout);
typedef void (ZGPU_VK_CALL *PFN_vkDestroyDescriptorSetLayout)(VkDevice device,
    VkDescriptorSetLayout descriptorSetLayout, const VkAllocationCallbacks* pAllocator);
typedef VkResult (ZGPU_VK_CALL *PFN_vkCreateDescriptorPool)(VkDevice device,
    const VkDescriptorPoolCreateInfo* pCreateInfo,
    const VkAllocationCallbacks* pAllocator, VkDescriptorPool* pDescriptorPool);
typedef void (ZGPU_VK_CALL *PFN_vkDestroyDescriptorPool)(VkDevice device,
    VkDescriptorPool descriptorPool, const VkAllocationCallbacks* pAllocator);
typedef VkResult (ZGPU_VK_CALL *PFN_vkAllocateDescriptorSets)(VkDevice device,
    const VkDescriptorSetAllocateInfo* pAllocateInfo, VkDescriptorSet* pDescriptorSets);
typedef void (ZGPU_VK_CALL *PFN_vkUpdateDescriptorSets)(VkDevice device,
    uint32_t descriptorWriteCount,
    const VkWriteDescriptorSet* pDescriptorWrites,
    uint32_t descriptorCopyCount, const VkCopyDescriptorSet* pDescriptorCopies);
typedef VkResult (ZGPU_VK_CALL *PFN_vkCreateShaderModule)(VkDevice device,
    const VkShaderModuleCreateInfo* pCreateInfo,
    const VkAllocationCallbacks* pAllocator, VkShaderModule* pShaderModule);
typedef void (ZGPU_VK_CALL *PFN_vkDestroyShaderModule)(VkDevice device,
    VkShaderModule shaderModule, const VkAllocationCallbacks* pAllocator);
typedef VkResult (ZGPU_VK_CALL *PFN_vkCreatePipelineLayout)(VkDevice device,
    const VkPipelineLayoutCreateInfo* pCreateInfo,
    const VkAllocationCallbacks* pAllocator, VkPipelineLayout* pPipelineLayout);
typedef void (ZGPU_VK_CALL *PFN_vkDestroyPipelineLayout)(VkDevice device,
    VkPipelineLayout pipelineLayout, const VkAllocationCallbacks* pAllocator);
typedef VkResult (ZGPU_VK_CALL *PFN_vkCreateComputePipelines)(VkDevice device,
    VkPipelineCache pipelineCache,
    uint32_t createInfoCount,
    const VkComputePipelineCreateInfo* pCreateInfos, const VkAllocationCallbacks* pAllocator, VkPipeline* pPipelines);
typedef void (ZGPU_VK_CALL *PFN_vkDestroyPipeline)(VkDevice device, VkPipeline pipeline, const VkAllocationCallbacks* pAllocator);
typedef VkResult (ZGPU_VK_CALL *PFN_vkCreateCommandPool)(VkDevice device,
    const VkCommandPoolCreateInfo* pCreateInfo,
    const VkAllocationCallbacks* pAllocator, VkCommandPool* pCommandPool);
typedef void (ZGPU_VK_CALL *PFN_vkDestroyCommandPool)(VkDevice device,
    VkCommandPool commandPool, const VkAllocationCallbacks* pAllocator);
typedef VkResult (ZGPU_VK_CALL *PFN_vkAllocateCommandBuffers)(VkDevice device,
    const VkCommandBufferAllocateInfo* pAllocateInfo, VkCommandBuffer* pCommandBuffers);
typedef VkResult (ZGPU_VK_CALL *PFN_vkBeginCommandBuffer)(VkCommandBuffer commandBuffer, const VkCommandBufferBeginInfo* pBeginInfo);
typedef VkResult (ZGPU_VK_CALL *PFN_vkEndCommandBuffer)(VkCommandBuffer commandBuffer);
typedef void (ZGPU_VK_CALL *PFN_vkCmdBindPipeline)(VkCommandBuffer commandBuffer, VkPipelineBindPoint pipelineBindPoint, VkPipeline pipeline);
typedef void (ZGPU_VK_CALL *PFN_vkCmdBindDescriptorSets)(VkCommandBuffer commandBuffer,
    VkPipelineBindPoint pipelineBindPoint,
    VkPipelineLayout layout,
    uint32_t firstSet,
    uint32_t descriptorSetCount,
    const VkDescriptorSet* pDescriptorSets, uint32_t dynamicOffsetCount, const uint32_t* pDynamicOffsets);
typedef void (ZGPU_VK_CALL *PFN_vkCmdDispatch)(VkCommandBuffer commandBuffer, uint32_t groupCountX, uint32_t groupCountY, uint32_t groupCountZ);
typedef void (ZGPU_VK_CALL *PFN_vkCmdPipelineBarrier)(VkCommandBuffer commandBuffer,
    VkPipelineStageFlags srcStageMask,
    VkPipelineStageFlags dstStageMask,
    VkDependencyFlags dependencyFlags,
    uint32_t memoryBarrierCount,
    const VkMemoryBarrier* pMemoryBarriers,
    uint32_t bufferMemoryBarrierCount,
    const VkBufferMemoryBarrier* pBufferMemoryBarriers,
    uint32_t imageMemoryBarrierCount, const VkImageMemoryBarrier* pImageMemoryBarriers);
typedef VkResult (ZGPU_VK_CALL *PFN_vkQueueSubmit)(VkQueue queue, uint32_t submitCount, const VkSubmitInfo* pSubmits, VkFence fence);
typedef VkResult (ZGPU_VK_CALL *PFN_vkQueueWaitIdle)(VkQueue queue);


/* Dispatch scopes follow Vulkan's instance and device ownership. */
#define INSTANCE_FUNCTIONS(X) \
    X(EnumeratePhysicalDevices) \
    X(GetPhysicalDeviceProperties) \
    X(GetPhysicalDeviceQueueFamilyProperties) \
    X(GetPhysicalDeviceMemoryProperties) \
    X(CreateDevice)
#define DEVICE_FUNCTIONS(X) \
    X(GetDeviceQueue) \
    X(CreateBuffer) \
    X(DestroyBuffer) \
    X(GetBufferMemoryRequirements) \
    X(AllocateMemory) \
    X(FreeMemory) \
    X(BindBufferMemory) \
    X(MapMemory) \
    X(UnmapMemory) \
    X(CreateDescriptorSetLayout) \
    X(DestroyDescriptorSetLayout) \
    X(CreateDescriptorPool) \
    X(DestroyDescriptorPool) \
    X(AllocateDescriptorSets) \
    X(UpdateDescriptorSets) \
    X(CreateShaderModule) \
    X(DestroyShaderModule) \
    X(CreatePipelineLayout) \
    X(DestroyPipelineLayout) \
    X(CreateComputePipelines) \
    X(DestroyPipeline) \
    X(CreateCommandPool) \
    X(DestroyCommandPool) \
    X(AllocateCommandBuffers) \
    X(BeginCommandBuffer) \
    X(EndCommandBuffer) \
    X(CmdBindPipeline) \
    X(CmdBindDescriptorSets) \
    X(CmdDispatch) \
    X(CmdPipelineBarrier) \
    X(QueueSubmit) \
    X(QueueWaitIdle)

#define DECLARE(name) PFN_vk##name name;
struct vulkan_probe {
    void *library;
    VkInstance instance;
    PFN_vkDestroyInstance DestroyInstance;
    uint32_t count;
    VkPhysicalDevice adapters[256];
    PFN_vkGetDeviceProcAddr device_proc;
    PFN_vkDestroyDevice destroy_device;
    INSTANCE_FUNCTIONS(DECLARE)
};

struct vulkan_compute {
    VkDevice device;
    VkQueue queue;
    VkBuffer buffers[3];
    VkDeviceMemory memory;
    VkDescriptorSetLayout set_layout;
    VkDescriptorPool descriptor_pool;
    VkDescriptorSet set;
    VkShaderModule shader;
    VkPipelineLayout pipeline_layout;
    VkPipeline pipeline;
    VkCommandPool command_pool;
    VkCommandBuffer cmd;
    VkDeviceSize stride;
    void *mapped;
    bool dispatch_may_be_pending;
    DEVICE_FUNCTIONS(DECLARE)
};
#undef DECLARE
static PFN_vkGetInstanceProcAddr open_loader(struct vulkan_probe *probe)
{
#if defined(_WIN32)
    HMODULE library = LoadLibraryExW(L"vulkan-1.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    probe->library = library;
    FARPROC entry = library ? GetProcAddress(library, "vkGetInstanceProcAddr") : NULL;
#else
    void *entry;
    probe->library = zgpu_linux_loader_open(&entry);
#endif
    PFN_vkGetInstanceProcAddr proc;
    static_assert(sizeof(proc) == sizeof(entry));
    memcpy(&proc, &entry, sizeof(proc));
    return proc;
}

static void close_probe(const struct vulkan_probe *probe)
{
    if (probe->instance)
        probe->DestroyInstance(probe->instance, NULL);
    if (probe->library) {
#if defined(_WIN32)
        (void)FreeLibrary(probe->library);
#else
        zgpu_linux_loader_close(probe->library);
#endif
    }
}

static bool vulkan_1_1(uint32_t version)
{
    return version >> 29 == 0 && version >= VK_API_VERSION_1_1;
}

static int create_instance(struct vulkan_probe *probe, PFN_vkGetInstanceProcAddr proc)
{
    if (!proc)
        return ZGPU_PROBE_UNAVAILABLE;

    PFN_vkEnumerateInstanceVersion version =
        (PFN_vkEnumerateInstanceVersion)proc(NULL, "vkEnumerateInstanceVersion");
    PFN_vkCreateInstance create = (PFN_vkCreateInstance)proc(NULL, "vkCreateInstance");
    uint32_t api_version = 0;
    if (!version || !create || version(&api_version) != VK_SUCCESS || !vulkan_1_1(api_version))
        return ZGPU_PROBE_UNAVAILABLE;

    const VkApplicationInfo app = {
        .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .pApplicationName = "Z23 GPU probe",
        .apiVersion = VK_API_VERSION_1_1
    };
    const VkInstanceCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app
    };
    VkInstance instance = NULL;
    VkResult result = create(&info, NULL, &instance);
    if (result == VK_ERROR_INCOMPATIBLE_DRIVER)
        return ZGPU_PROBE_UNAVAILABLE;
    if (result != VK_SUCCESS)
        return ZGPU_PROBE_ERROR;

    /* A conforming loader must return this core entry point for a live instance. */
    probe->DestroyInstance = (PFN_vkDestroyInstance)proc(instance, "vkDestroyInstance");
    if (!probe->DestroyInstance) {
        /* Keep the loader resident if the live instance cannot be destroyed. */
        if (instance)
            probe->library = NULL;
        return ZGPU_PROBE_ERROR;
    }
    probe->instance = instance;
    return ZGPU_PROBE_OK;
}

static int enumerate_adapters(struct vulkan_probe *probe, PFN_vkGetInstanceProcAddr proc)
{
#define LOAD(name) probe->name = (PFN_vk##name)proc(probe->instance, "vk" #name);
    INSTANCE_FUNCTIONS(LOAD)
#undef LOAD
#define MISSING(name) || !probe->name
    if (false INSTANCE_FUNCTIONS(MISSING))
        return ZGPU_PROBE_ERROR;
#undef MISSING
    probe->device_proc = (PFN_vkGetDeviceProcAddr)proc(probe->instance, "vkGetDeviceProcAddr");
    probe->destroy_device = (PFN_vkDestroyDevice)proc(probe->instance, "vkDestroyDevice");

    probe->count = sizeof(probe->adapters) / sizeof(probe->adapters[0]);
    VkResult status = probe->EnumeratePhysicalDevices(probe->instance, &probe->count, probe->adapters);
    switch (status) {
    case VK_SUCCESS: return probe->count ? ZGPU_PROBE_OK : ZGPU_PROBE_UNAVAILABLE;
    case VK_INCOMPLETE: return ZGPU_PROBE_ERROR;
    default: return ZGPU_PROBE_ERROR;
    }
}

static int open_probe(struct vulkan_probe *probe)
{
    PFN_vkGetInstanceProcAddr proc = open_loader(probe);
    int status = create_instance(probe, proc);
    return status == ZGPU_PROBE_OK ? enumerate_adapters(probe, proc) : status;
}

static int compute_family(const struct vulkan_probe *probe, VkPhysicalDevice adapter,
    uint32_t *family)
{
    VkQueueFamilyProperties families[256];
    uint32_t count = 0;
    probe->GetPhysicalDeviceQueueFamilyProperties(adapter, &count, NULL);
    if (count > sizeof(families) / sizeof(families[0]))
        return ZGPU_PROBE_ERROR;
    probe->GetPhysicalDeviceQueueFamilyProperties(adapter, &count, families);
    for (uint32_t i = 0; i < count; ++i) {
        if (families[i].queueCount && (families[i].queueFlags & VK_QUEUE_COMPUTE_BIT)) {
            *family = i;
            return ZGPU_PROBE_OK;
        }
    }
    return ZGPU_PROBE_UNSUPPORTED;
}

static void sanitize_name(char out[static 64], const char *name)
{
    for (size_t i = 0; i < 63 && name[i]; ++i) {
        unsigned char ch = (unsigned char)name[i];
        out[i] = ch >= 32 && ch <= 126 ? (char)ch : '?';
    }
}

static uint64_t local_memory(const VkPhysicalDeviceMemoryProperties *memory)
{
    uint64_t sum = 0;
    for (uint32_t i = 0; i < memory->memoryHeapCount; ++i) {
        const VkMemoryHeap *heap = &memory->memoryHeaps[i];
        if (heap->flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT)
            sum = heap->size <= UINT64_MAX - sum ? sum + heap->size : UINT64_MAX;
    }
    return sum;
}

static int describe_adapter(const struct vulkan_probe *probe, VkPhysicalDevice adapter,
    struct zgpu_adapter_info *out)
{
    static const enum zgpu_device_type types[] = {
        ZGPU_DEVICE_OTHER, ZGPU_DEVICE_INTEGRATED, ZGPU_DEVICE_DISCRETE,
        ZGPU_DEVICE_VIRTUAL, ZGPU_DEVICE_CPU
    };
    VkPhysicalDeviceProperties props;
    VkPhysicalDeviceMemoryProperties memory;
    uint32_t family;
    int status = compute_family(probe, adapter, &family);
    if (status == ZGPU_PROBE_ERROR)
        return status;
    probe->GetPhysicalDeviceProperties(adapter, &props);
    probe->GetPhysicalDeviceMemoryProperties(adapter, &memory);
    *out = (struct zgpu_adapter_info){
        .vendor_id = props.vendorID, .device_id = props.deviceID, .api_version = props.apiVersion,
        .device_type = props.deviceType <= 4 ? types[props.deviceType] : ZGPU_DEVICE_OTHER,
        .vram_bytes = local_memory(&memory), .max_workgroup_x = props.limits.maxComputeWorkGroupSize[0],
        .supports_compute = status == ZGPU_PROBE_OK,
        .evidence = ZGPU_EVIDENCE_ENUMERATED
    };
    sanitize_name(out->device_name, props.deviceName);
    return ZGPU_PROBE_OK;
}

static int open_device(const struct vulkan_probe *probe, VkPhysicalDevice adapter,
    uint32_t family, struct vulkan_compute *compute)
{
    if (!probe->device_proc || !probe->destroy_device)
        return ZGPU_PROBE_ERROR;
    const float priority = 1.0f;
    const VkDeviceQueueCreateInfo queue = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = family, .queueCount = 1, .pQueuePriorities = &priority
    };
    const VkDeviceCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1,
        .pQueueCreateInfos = &queue
    };
    VkDevice device = NULL;
    if (probe->CreateDevice(adapter, &info, NULL, &device) != VK_SUCCESS)
        return ZGPU_PROBE_ERROR;
    compute->device = device;
#define LOAD(name) compute->name = (PFN_vk##name)probe->device_proc(device, "vk" #name);
    DEVICE_FUNCTIONS(LOAD)
#undef LOAD
#define MISSING(name) || !compute->name
    if (false DEVICE_FUNCTIONS(MISSING))
        return ZGPU_PROBE_ERROR;
#undef MISSING
    compute->GetDeviceQueue(device, family, 0, &compute->queue);
    return compute->queue ? ZGPU_PROBE_OK : ZGPU_PROBE_ERROR;
}

static void close_compute_resources(const struct vulkan_compute *compute)
{
    VkDevice device = compute->device;
    if (compute->command_pool)
        compute->DestroyCommandPool(device, compute->command_pool, NULL);
    if (compute->pipeline)
        compute->DestroyPipeline(device, compute->pipeline, NULL);
    if (compute->pipeline_layout)
        compute->DestroyPipelineLayout(device, compute->pipeline_layout, NULL);
    if (compute->shader)
        compute->DestroyShaderModule(device, compute->shader, NULL);
    if (compute->descriptor_pool)
        compute->DestroyDescriptorPool(device, compute->descriptor_pool, NULL);
    if (compute->set_layout)
        compute->DestroyDescriptorSetLayout(device, compute->set_layout, NULL);
}

static void close_device(struct vulkan_probe *probe, const struct vulkan_compute *compute)
{
    VkDevice device = compute->device;
    if (!device)
        return;
    if (compute->dispatch_may_be_pending) {
        /* A failed wait can leave resources in use. Keep the device, its
         * parent instance and the loader resident until process exit. */
        probe->instance = NULL;
        probe->library = NULL;
        return;
    }
    close_compute_resources(compute);
    if (compute->mapped)
        compute->UnmapMemory(device, compute->memory);
    for (size_t i = 0; i < 3; ++i)
        if (compute->buffers[i])
            compute->DestroyBuffer(device, compute->buffers[i], NULL);
    if (compute->memory)
        compute->FreeMemory(device, compute->memory, NULL);
    probe->destroy_device(device, NULL);
}

enum { VECTOR_LENGTH = 64, VECTOR_BYTES = VECTOR_LENGTH * sizeof(float) };
static_assert(sizeof(float) == 4);

static uint32_t host_memory_type(const VkPhysicalDeviceMemoryProperties *memory, uint32_t bits)
{
    /* Core Vulkan guarantees a visible, coherent type for these buffers. */
    const VkMemoryPropertyFlags required =
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    for (uint32_t i = 0; i < memory->memoryTypeCount; ++i)
        if ((bits & (UINT32_C(1) << i)) &&
            (memory->memoryTypes[i].propertyFlags & required) == required)
            return i;
    return UINT32_MAX;
}

/* Ordinary create calls can leave undefined output on failure. */
#define CREATE_RESOURCE(compute, fn, info, slot) \
    ((compute)->fn((compute)->device, (info), NULL, &(slot)) == VK_SUCCESS \
        ? true : ((slot) = 0, false))

static int allocate_buffer_memory(struct vulkan_compute *compute,
    const VkPhysicalDeviceMemoryProperties *memory, const VkMemoryRequirements *requirements)
{
    uint32_t type = host_memory_type(memory, requirements->memoryTypeBits);
    if (type == UINT32_MAX)
        return ZGPU_PROBE_ERROR;
    VkDeviceSize align = requirements->alignment;
    VkDeviceSize size = requirements->size;
    if (!align || align > SIZE_MAX / 6 || size < VECTOR_BYTES || size > SIZE_MAX / 6)
        return ZGPU_PROBE_ERROR;
    compute->stride = ((size + align - 1) / align) * align;
    const VkMemoryAllocateInfo info = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .allocationSize = 3 * compute->stride,
        .memoryTypeIndex = type
    };
    VkDevice device = compute->device;
    if (!CREATE_RESOURCE(compute, AllocateMemory, &info, compute->memory))
        return ZGPU_PROBE_ERROR;
    for (size_t i = 0; i < 3; ++i)
        if (compute->BindBufferMemory(device, compute->buffers[i], compute->memory,
                i * compute->stride) != VK_SUCCESS)
            return ZGPU_PROBE_ERROR;
    void *mapping;
    if (compute->MapMemory(device, compute->memory, 0, VK_WHOLE_SIZE, 0, &mapping) != VK_SUCCESS)
        return ZGPU_PROBE_ERROR;
    compute->mapped = mapping;
    return ZGPU_PROBE_OK;
}

static int create_buffers(struct vulkan_compute *compute,
    const VkPhysicalDeviceMemoryProperties *memory)
{
    const VkBufferCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = VECTOR_BYTES,
        .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT
    };
    for (size_t i = 0; i < 3; ++i)
        if (!CREATE_RESOURCE(compute, CreateBuffer, &info, compute->buffers[i]))
            return ZGPU_PROBE_ERROR;

    /* Identical buffer creation parameters guarantee identical requirements. */
    VkMemoryRequirements requirements;
    compute->GetBufferMemoryRequirements(compute->device, compute->buffers[0], &requirements);
    return allocate_buffer_memory(compute, memory, &requirements);
}

static bool create_descriptors(struct vulkan_compute *compute)
{
    VkDescriptorSetLayoutBinding bindings[3];
    for (uint32_t i = 0; i < 3; ++i)
        bindings[i] = (VkDescriptorSetLayoutBinding){
            .binding = i, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
            .descriptorCount = 1, .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT
        };
    const VkDescriptorSetLayoutCreateInfo layout = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
        .bindingCount = 3, .pBindings = bindings
    };
    const VkDescriptorPoolSize size = {VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 3};
    const VkDescriptorPoolCreateInfo pool = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
        .maxSets = 1, .poolSizeCount = 1, .pPoolSizes = &size
    };
    VkDevice device = compute->device;
    if (!CREATE_RESOURCE(compute, CreateDescriptorSetLayout, &layout, compute->set_layout) ||
        !CREATE_RESOURCE(compute, CreateDescriptorPool, &pool, compute->descriptor_pool))
        return false;
    const VkDescriptorSetAllocateInfo set = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, .descriptorPool = compute->descriptor_pool,
        .descriptorSetCount = 1, .pSetLayouts = &compute->set_layout
    };
    return compute->AllocateDescriptorSets(device, &set, &compute->set) == VK_SUCCESS;
}

static void write_descriptors(const struct vulkan_compute *compute)
{
    VkDescriptorBufferInfo buffers[3];
    VkWriteDescriptorSet writes[3];
    for (uint32_t i = 0; i < 3; ++i) {
        buffers[i] = (VkDescriptorBufferInfo){.buffer = compute->buffers[i], .range = VECTOR_BYTES};
        writes[i] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = compute->set, .dstBinding = i,
            .descriptorCount = 1, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
            .pBufferInfo = &buffers[i]
        };
    }
    compute->UpdateDescriptorSets(compute->device, 3, writes, 0, NULL);
}

/* SPIR-V 1.0, built with glslangValidator -V --target-env vulkan1.0 -Os -g0.
 * #version 450
 * layout(local_size_x = 64) in;
 * layout(std430, binding = 0) readonly buffer A { float a[64]; };
 * layout(std430, binding = 1) readonly buffer B { float b[64]; };
 * layout(std430, binding = 2) writeonly buffer C { float c[64]; };
 * void main() { uint i = gl_LocalInvocationID.x; c[i] = a[i] + b[i]; }
 */
static const uint32_t vec_add_spirv[] = {
    0x07230203, 0x00010000, 0x0008000b, 0x0000002c, 0x00000000,
    0x00020011, 0x00000001, /* OpCapability Shader */
    0x0006000b, 0x00000001, 0x4c534c47, 0x6474732e, 0x3035342e, 0x00000000,
    0x0003000e, 0x00000000, 0x00000001, /* OpMemoryModel Logical GLSL450 */
    0x0006000f, 0x00000005,
    0x00000004, 0x6e69616d, 0x00000000, 0x0000000b, 0x00060010, 0x00000004,
    0x00000011, 0x00000040, 0x00000001, 0x00000001, 0x00040047, 0x0000000b,
    0x0000000b, 0x0000001b, 0x00040047, 0x00000012, 0x00000006, 0x00000004,
    0x00030047, 0x00000013, 0x00000003, 0x00040048, 0x00000013, 0x00000000,
    0x00000019, 0x00050048, 0x00000013, 0x00000000, 0x00000023, 0x00000000,
    0x00030047, 0x00000015, 0x00000019, 0x00040047, 0x00000015, 0x00000021,
    0x00000002, 0x00040047, 0x00000015, 0x00000022, 0x00000000, 0x00040047,
    0x00000019, 0x00000006, 0x00000004, 0x00030047, 0x0000001a, 0x00000003,
    0x00040048, 0x0000001a, 0x00000000, 0x00000018, 0x00050048, 0x0000001a,
    0x00000000, 0x00000023, 0x00000000, 0x00030047, 0x0000001c, 0x00000018,
    0x00040047, 0x0000001c, 0x00000021, 0x00000000, 0x00040047, 0x0000001c,
    0x00000022, 0x00000000, 0x00040047, 0x00000021, 0x00000006, 0x00000004,
    0x00030047, 0x00000022, 0x00000003, 0x00040048, 0x00000022, 0x00000000,
    0x00000018, 0x00050048, 0x00000022, 0x00000000, 0x00000023, 0x00000000,
    0x00030047, 0x00000024, 0x00000018, 0x00040047, 0x00000024, 0x00000021,
    0x00000001, 0x00040047, 0x00000024, 0x00000022, 0x00000000, 0x00040047,
    0x0000002b, 0x0000000b, 0x00000019, 0x00020013, 0x00000002, 0x00030021,
    0x00000003, 0x00000002, 0x00040015, 0x00000006, 0x00000020, 0x00000000,
    0x00040017, 0x00000009, 0x00000006, 0x00000003, 0x00040020, 0x0000000a,
    0x00000001, 0x00000009, 0x0004003b, 0x0000000a, 0x0000000b, 0x00000001,
    0x0004002b, 0x00000006, 0x0000000c, 0x00000000, 0x00040020, 0x0000000d,
    0x00000001, 0x00000006, 0x00030016, 0x00000010, 0x00000020, 0x0004002b,
    0x00000006, 0x00000011, 0x00000040, 0x0004001c, 0x00000012, 0x00000010,
    0x00000011, 0x0003001e, 0x00000013, 0x00000012, 0x00040020, 0x00000014,
    0x00000002, 0x00000013, 0x0004003b, 0x00000014, 0x00000015, 0x00000002,
    0x00040015, 0x00000016, 0x00000020, 0x00000001, 0x0004002b, 0x00000016,
    0x00000017, 0x00000000, 0x0004001c, 0x00000019, 0x00000010, 0x00000011,
    0x0003001e, 0x0000001a, 0x00000019, 0x00040020, 0x0000001b, 0x00000002,
    0x0000001a, 0x0004003b, 0x0000001b, 0x0000001c, 0x00000002, 0x00040020,
    0x0000001e, 0x00000002, 0x00000010, 0x0004001c, 0x00000021, 0x00000010,
    0x00000011, 0x0003001e, 0x00000022, 0x00000021, 0x00040020, 0x00000023,
    0x00000002, 0x00000022, 0x0004003b, 0x00000023, 0x00000024, 0x00000002,
    0x0004002b, 0x00000006, 0x0000002a, 0x00000001, 0x0006002c, 0x00000009,
    0x0000002b, 0x00000011, 0x0000002a, 0x0000002a, 0x00050036, 0x00000002,
    0x00000004, 0x00000000, 0x00000003, 0x000200f8, 0x00000005, 0x00050041,
    0x0000000d, 0x0000000e, 0x0000000b, 0x0000000c, 0x0004003d, 0x00000006,
    0x0000000f, 0x0000000e, 0x00060041, 0x0000001e, 0x0000001f, 0x0000001c,
    0x00000017, 0x0000000f, 0x0004003d, 0x00000010, 0x00000020, 0x0000001f,
    0x00060041, 0x0000001e, 0x00000026, 0x00000024, 0x00000017, 0x0000000f,
    0x0004003d, 0x00000010, 0x00000027, 0x00000026, 0x00050081, 0x00000010,
    0x00000028, 0x00000020, 0x00000027, 0x00060041, 0x0000001e, 0x00000029,
    0x00000015, 0x00000017, 0x0000000f, 0x0003003e, 0x00000029, 0x00000028,
    0x000100fd, /* OpReturn */
    0x00010038, /* OpFunctionEnd */
};

static bool create_pipeline(struct vulkan_compute *compute)
{
    const VkShaderModuleCreateInfo shader = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = sizeof(vec_add_spirv), .pCode = vec_add_spirv
    };
    const VkPipelineLayoutCreateInfo layout = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
        .setLayoutCount = 1, .pSetLayouts = &compute->set_layout
    };
    VkDevice device = compute->device;
    if (!CREATE_RESOURCE(compute, CreateShaderModule, &shader, compute->shader) ||
        !CREATE_RESOURCE(compute, CreatePipelineLayout, &layout, compute->pipeline_layout))
        return false;
    const VkComputePipelineCreateInfo pipeline = {
        .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO, .layout = compute->pipeline_layout,
        .basePipelineIndex = -1,
        .stage = {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
            .stage = VK_SHADER_STAGE_COMPUTE_BIT, .module = compute->shader, .pName = "main"}
    };
    return compute->CreateComputePipelines(device, 0, 1, &pipeline, NULL, &compute->pipeline) == VK_SUCCESS;
}

static bool record_dispatch(struct vulkan_compute *compute, uint32_t family)
{
    const VkCommandPoolCreateInfo pool = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, .queueFamilyIndex = family
    };
    VkDevice device = compute->device;
    if (!CREATE_RESOURCE(compute, CreateCommandPool, &pool, compute->command_pool))
        return false;
    const VkCommandBufferAllocateInfo buffer = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = compute->command_pool, .commandBufferCount = 1
    };
    const VkCommandBufferBeginInfo begin = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT
    };
    if (compute->AllocateCommandBuffers(device, &buffer, &compute->cmd) != VK_SUCCESS ||
        compute->BeginCommandBuffer(compute->cmd, &begin) != VK_SUCCESS)
        return false;
    VkCommandBuffer cmd = compute->cmd;
    compute->CmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, compute->pipeline);
    compute->CmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
        compute->pipeline_layout, 0, 1, &compute->set, 0, NULL);
    compute->CmdDispatch(cmd, 1, 1, 1);
    const VkMemoryBarrier barrier = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT, .dstAccessMask = VK_ACCESS_HOST_READ_BIT
    };
    compute->CmdPipelineBarrier(cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
        VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &barrier, 0, NULL, 0, NULL);
    return compute->EndCommandBuffer(cmd) == VK_SUCCESS;
}
#undef CREATE_RESOURCE

static void prepare_vectors(const struct vulkan_compute *compute, float expected[static VECTOR_LENGTH])
{
    float a[VECTOR_LENGTH], b[VECTOR_LENGTH], poison[VECTOR_LENGTH];
    for (int i = 0; i < VECTOR_LENGTH; ++i) {
        a[i] = (float)(i * i - 200) / 4.0f;
        b[i] = (float)(11 - 3 * i) / 8.0f;
        expected[i] = a[i] + b[i];
        poison[i] = -4096.0f;
    }
    unsigned char *mapped = compute->mapped;
    memcpy(mapped, a, sizeof(a));
    memcpy(mapped + compute->stride, b, sizeof(b));
    memcpy(mapped + 2 * compute->stride, poison, sizeof(poison));
}

static bool wait_for_dispatch(struct vulkan_compute *compute)
{
    VkResult result = compute->QueueWaitIdle(compute->queue);
    /* Device loss permits teardown even when the dispatch did not complete. */
    compute->dispatch_may_be_pending = result != VK_SUCCESS && result != VK_ERROR_DEVICE_LOST;
    return result == VK_SUCCESS;
}

static int run_dispatch(struct vulkan_compute *compute, uint64_t *elapsed_us)
{
    float expected[VECTOR_LENGTH];
    prepare_vectors(compute, expected);
    const VkSubmitInfo submit = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &compute->cmd
    };
    int64_t start = clock_now_monotonic_ns();
    if (compute->QueueSubmit(compute->queue, 1, &submit, 0) != VK_SUCCESS ||
        !wait_for_dispatch(compute))
        return ZGPU_PROBE_ERROR;
    int64_t end = clock_now_monotonic_ns();
    if (start <= 0 || end < start)
        return ZGPU_PROBE_ERROR;
    const unsigned char *mapped = compute->mapped;
    if (memcmp(mapped + 2 * compute->stride, expected, sizeof(expected)) != 0)
        return ZGPU_PROBE_MISMATCH;
    *elapsed_us = (uint64_t)(end - start) / 1000;
    return ZGPU_PROBE_OK;
}

static int qualify_device(struct vulkan_probe *probe, size_t index, uint64_t *elapsed_us)
{
    VkPhysicalDevice adapter = probe->adapters[index];
    VkPhysicalDeviceProperties props;
    VkPhysicalDeviceMemoryProperties memory;
    probe->GetPhysicalDeviceProperties(adapter, &props);
    if (!vulkan_1_1(props.apiVersion))
        return ZGPU_PROBE_UNSUPPORTED;
    uint32_t family;
    int status = compute_family(probe, adapter, &family);
    if (status != ZGPU_PROBE_OK)
        return status;
    probe->GetPhysicalDeviceMemoryProperties(adapter, &memory);
    struct vulkan_compute compute = {0};
    status = open_device(probe, adapter, family, &compute);
    if (status == ZGPU_PROBE_OK)
        status = create_buffers(&compute, &memory);
    if (status == ZGPU_PROBE_OK) {
        if (create_descriptors(&compute) && create_pipeline(&compute)) {
            write_descriptors(&compute);
            status = record_dispatch(&compute, family) ? run_dispatch(&compute, elapsed_us) : ZGPU_PROBE_ERROR;
        } else {
            status = ZGPU_PROBE_ERROR;
        }
    }
    close_device(probe, &compute);
    return status;
}

#endif /* Native Vulkan platforms. */

int zgpu_port_probe(struct zgpu_adapter_info *out, size_t cap, size_t *count_out)
{
    if (!count_out)
        return ZGPU_PROBE_INVALID;
    *count_out = 0;
    if (!out || !cap)
        return ZGPU_PROBE_INVALID;
#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
    struct vulkan_probe probe = {0};
    int status = open_probe(&probe);
    if (status == ZGPU_PROBE_OK) {
        size_t limit = cap < probe.count ? cap : probe.count;
        for (size_t i = 0; i < limit; ++i) {
            status = describe_adapter(&probe, probe.adapters[i], &out[i]);
            if (status != ZGPU_PROBE_OK)
                break;
            ++*count_out;
        }
        if (status == ZGPU_PROBE_OK && limit < probe.count)
            status = ZGPU_PROBE_PARTIAL;
    }
    close_probe(&probe);
    return status;
#else
    return ZGPU_PROBE_UNAVAILABLE;
#endif
}

int zgpu_port_qualify_compute(size_t adapter_index, uint64_t *elapsed_us_out)
{
    if (!elapsed_us_out)
        return ZGPU_PROBE_INVALID;
    *elapsed_us_out = 0;
#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
    struct vulkan_probe probe = {0};
    int status = open_probe(&probe);
    if (status == ZGPU_PROBE_OK)
        status = adapter_index < probe.count ? qualify_device(&probe, adapter_index, elapsed_us_out)
            : ZGPU_PROBE_INVALID;
    close_probe(&probe);
    return status;
#else
    (void)adapter_index;
    return ZGPU_PROBE_UNAVAILABLE;
#endif
}
