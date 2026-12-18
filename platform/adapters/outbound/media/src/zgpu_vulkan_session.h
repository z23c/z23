/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Share instance and physical-device state across Vulkan qualification modules.
 */
#ifndef ZGPU_VULKAN_SESSION_H
#define ZGPU_VULKAN_SESSION_H

#include "ports/zgpu_port.h"

#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
#define ZGPU_NATIVE_VULKAN 1
#include "zgpu_vulkan_abi.h"

#define ZGPU_INSTANCE_FUNCTIONS(X) \
    X(EnumeratePhysicalDevices) X(GetPhysicalDeviceProperties) \
    X(GetPhysicalDeviceProperties2) X(GetPhysicalDeviceFeatures2) \
    X(GetPhysicalDeviceQueueFamilyProperties) X(GetPhysicalDeviceMemoryProperties) \
    X(EnumerateDeviceExtensionProperties) X(GetPhysicalDeviceImageFormatProperties) \
    X(CreateDevice) X(GetDeviceProcAddr) X(DestroyDevice)

#define ZGPU_VK_MEMBER(name) PFN_vk##name name;
struct zgpu_vk_session {
    void *library;
    VkInstance instance;
    VkPhysicalDevice physical;
    PFN_vkDestroyInstance DestroyInstance;
    uint32_t api_version;
    VkPhysicalDeviceProperties properties;
    VkPhysicalDeviceMemoryProperties memory;
    VkQueueFamilyProperties families[256];
    uint32_t family_count;
    ZGPU_INSTANCE_FUNCTIONS(ZGPU_VK_MEMBER)
};

int zgpu_vk_session_open(struct zgpu_vk_session *vk, size_t index, uint32_t api_ceiling);
void zgpu_vk_session_close(struct zgpu_vk_session *vk);
bool zgpu_vk_core(const struct zgpu_vk_session *vk, uint32_t version);
bool zgpu_vk_dynamic_rendering(const struct zgpu_vk_session *vk);
uint32_t zgpu_vk_graphics_family(const struct zgpu_vk_session *vk);
#endif

void zgpu_vk_recommend(uint32_t vendor, uint32_t max_workgroup_x,
    struct zgpu_adapter_caps *caps);

#endif
