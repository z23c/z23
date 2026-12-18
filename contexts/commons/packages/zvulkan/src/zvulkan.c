/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvulkan/zvulkan.h"

const char *zvk_status_string(enum zvk_status status)
{
    switch (status) {
    case ZVK_OK: return "ok";
    case ZVK_ERR_INVALID: return "invalid argument";
    case ZVK_ERR_NO_LOADER: return "no Vulkan loader";
    case ZVK_ERR_NO_DEVICE: return "no compatible device";
    case ZVK_ERR_DEVICE_LOST: return "device lost";
    case ZVK_ERR_CAPACITY: return "caller storage capacity exceeded";
    case ZVK_ERR_UNSUPPORTED: return "unsupported Vulkan version";
    case ZVK_ERR_RECOVERY: return "device recovery failed";
    case ZVK_ERR_VULKAN: return "Vulkan call failed";
    case ZVK_ERR_STATE: return "invalid runtime state";
    default: return "unknown status";
    }
}

enum zvk_status zvk_status_from_vk(VkResult result)
{
    if (result == VK_SUCCESS) return ZVK_OK;
    if (result == VK_ERROR_DEVICE_LOST) return ZVK_ERR_DEVICE_LOST;
    if (result == VK_ERROR_INCOMPATIBLE_DRIVER) return ZVK_ERR_NO_DEVICE;
    if (result == VK_NOT_READY || result == VK_TIMEOUT) return ZVK_ERR_STATE;
    return ZVK_ERR_VULKAN;
}
