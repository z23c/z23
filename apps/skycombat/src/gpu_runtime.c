/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 *
 * purpose: hardware GPU adapter selection and adaptive frame-time governor,
 * composing Z23's platform zgpu_port (Vulkan discovery + compute qualification).
 */
#include "sky_combat/gpu_runtime.h"

#include <stdio.h>
#include <string.h>

static bool ascii_contains_ci(const char *haystack, const char *needle)
{
    if (!haystack || !needle || !*needle) return false;
    for (; *haystack; ++haystack) {
        size_t i = 0;
        while (needle[i]) {
            unsigned char c = (unsigned char)haystack[i];
            if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
            if (c != (unsigned char)needle[i]) break;
            ++i;
        }
        if (!needle[i]) return true;
    }
    return false;
}

static bool renderer_is_software(const char *vendor, const char *renderer)
{
    static const char *const markers[] = {
        "llvmpipe", "softpipe", "swrast", "swiftshader", "lavapipe",
        "microsoft basic render", "gdi generic", "mesa offscreen",
        "apple software", "software rasterizer"
    };
    if (!renderer || !*renderer) return true;
    for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); ++i) {
        if (ascii_contains_ci(renderer, markers[i]) ||
            ascii_contains_ci(vendor, markers[i]))
            return true;
    }
    return false;
}

static void copy_name(char dst[64], const char *src)
{
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= 64u) n = 63u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static uint32_t vendor_id_from_text(const char *vendor, const char *renderer)
{
    static const struct { const char *needle; uint32_t pci_id; } rows[] = {
        {"nvidia", 0x10DEu}, {"geforce", 0x10DEu}, {"rtx", 0x10DEu},
        {"amd", 0x1002u}, {"radeon", 0x1002u},
        {"intel", 0x8086u}, {"apple", 0x106Bu},
        {"qualcomm", 0x5143u}, {"adreno", 0x5143u},
        {"arm", 0x13B5u}, {"mali", 0x13B5u}
    };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i) {
        if (ascii_contains_ci(vendor, rows[i].needle) ||
            ascii_contains_ci(renderer, rows[i].needle))
            return rows[i].pci_id;
    }
    return 0u;
}

struct zgpu_adapter_info sky_gpu_adapter_from_gl(const char *vendor,
                                                 const char *renderer)
{
    bool sw = renderer_is_software(vendor, renderer);
    struct zgpu_adapter_info info = {
        .vendor_id = sw ? 0u : vendor_id_from_text(vendor, renderer),
        .device_type = sw ? ZGPU_DEVICE_CPU : ZGPU_DEVICE_DISCRETE,
        .vram_bytes = sw ? 0u : (UINT64_C(512) << 20),
        .supports_compute = false,
        .evidence = ZGPU_EVIDENCE_ENUMERATED
    };
    copy_name(info.device_name, renderer ? renderer : "CPU reference");
    return info;
}

static unsigned device_type_rank(enum zgpu_device_type type)
{
    switch (type) {
    case ZGPU_DEVICE_DISCRETE: return 4u;
    case ZGPU_DEVICE_INTEGRATED: return 3u;
    case ZGPU_DEVICE_VIRTUAL: return 2u;
    case ZGPU_DEVICE_OTHER: return 1u;
    case ZGPU_DEVICE_CPU:
    default: return 0u;
    }
}

static bool adapter_better(const struct zgpu_adapter_info *cand,
                           const struct zgpu_adapter_info *best)
{
    unsigned cr = device_type_rank(cand->device_type);
    unsigned br = device_type_rank(best->device_type);
    if (cr != br) return cr > br;
    if (cand->supports_compute != best->supports_compute)
        return cand->supports_compute;
    if (cand->vram_bytes != best->vram_bytes)
        return cand->vram_bytes > best->vram_bytes;
    return cand->max_workgroup_x > best->max_workgroup_x;
}

static enum sky_gpu_quality_tier initial_tier(const struct sky_gpu_runtime *rt)
{
    if (!rt->hardware_qualified) return SKY_QUALITY_MEDIUM;
    if (rt->adapter.device_type == ZGPU_DEVICE_DISCRETE &&
        rt->adapter.vram_bytes >= (UINT64_C(2) << 30))
        return SKY_QUALITY_ULTRA;
    return SKY_QUALITY_HIGH;
}

bool sky_gpu_runtime_init_with_adapters(struct sky_gpu_runtime *rt,
                                        const struct zgpu_adapter_info *vk_adapters,
                                        size_t vk_count,
                                        const char *gl_vendor,
                                        const char *gl_renderer,
                                        uint32_t target_frame_us)
{
    if (!rt) return false;
    memset(rt, 0, sizeof(*rt));
    rt->target_frame_us = target_frame_us ? target_frame_us : 16667u;
    rt->vulkan_adapter_count = vk_count;

    bool found_vk_hw = false;
    size_t best_idx = 0;
    for (size_t i = 0; vk_adapters && i < vk_count; ++i) {
        if (vk_adapters[i].device_type == ZGPU_DEVICE_CPU) continue;
        if (!found_vk_hw || adapter_better(&vk_adapters[i], &vk_adapters[best_idx])) {
            best_idx = i;
            found_vk_hw = true;
        }
    }

    if (found_vk_hw) {
        rt->backend = SKY_GPU_BACKEND_VULKAN;
        rt->adapter = vk_adapters[best_idx];
        rt->selected_vulkan_index = best_idx;
        rt->hardware_qualified =
            rt->adapter.device_type == ZGPU_DEVICE_DISCRETE ||
            rt->adapter.device_type == ZGPU_DEVICE_INTEGRATED;
    } else if (gl_renderer && *gl_renderer && !renderer_is_software(gl_vendor, gl_renderer)) {
        rt->backend = SKY_GPU_BACKEND_OPENGL;
        rt->adapter = sky_gpu_adapter_from_gl(gl_vendor, gl_renderer);
        rt->hardware_qualified = true;
    } else {
        rt->backend = SKY_GPU_BACKEND_CPU;
        rt->adapter = sky_gpu_adapter_from_gl(gl_vendor, gl_renderer);
        rt->hardware_qualified = false;
    }

    rt->governor.tier = initial_tier(rt);
    rt->initialized = true;
    return true;
}

bool sky_gpu_runtime_init(struct sky_gpu_runtime *rt,
                          const char *gl_vendor, const char *gl_renderer,
                          uint32_t target_frame_us, bool qualify_compute)
{
    if (!rt) return false;
    struct zgpu_adapter_info adapters[SKY_GPU_MAX_PROBED];
    memset(adapters, 0, sizeof(adapters));
    size_t count = 0;
    int status = zgpu_port_probe(adapters, SKY_GPU_MAX_PROBED, &count);
    if (status != ZGPU_PROBE_OK && status != ZGPU_PROBE_PARTIAL) count = 0;

    if (!sky_gpu_runtime_init_with_adapters(rt, adapters, count, gl_vendor,
                                            gl_renderer, target_frame_us))
        return false;

    if (qualify_compute && rt->backend == SKY_GPU_BACKEND_VULKAN &&
        rt->adapter.supports_compute) {
        uint64_t elapsed_us = 0;
        if (zgpu_port_qualify_compute(rt->selected_vulkan_index, &elapsed_us) ==
            ZGPU_PROBE_OK) {
            rt->compute_verified = true;
            rt->compute_qualify_us = elapsed_us;
            rt->adapter.evidence = ZGPU_EVIDENCE_COMPUTE_VERIFIED;
        }
    }
    return true;
}

enum sky_gpu_quality_tier sky_gpu_runtime_record_frame(struct sky_gpu_runtime *rt,
                                                       uint32_t frame_us)
{
    if (!rt || !rt->initialized) return SKY_QUALITY_MEDIUM;
    uint32_t quarter = rt->target_frame_us / 4u;
    uint32_t slow_limit = UINT32_MAX - rt->target_frame_us < quarter
        ? UINT32_MAX : rt->target_frame_us + quarter;
    uint32_t fast_limit = rt->target_frame_us - quarter;
    if (frame_us > slow_limit) {
        rt->governor.fast_streak = 0;
        if (++rt->governor.slow_streak >= 4u) {
            rt->governor.slow_streak = 0;
            if (rt->governor.tier < SKY_QUALITY_LOW)
                rt->governor.tier = (enum sky_gpu_quality_tier)(rt->governor.tier + 1);
        }
    } else if (frame_us < fast_limit) {
        rt->governor.slow_streak = 0;
        if (++rt->governor.fast_streak >= 16u) {
            rt->governor.fast_streak = 0;
            if (rt->governor.tier > SKY_QUALITY_ULTRA)
                rt->governor.tier = (enum sky_gpu_quality_tier)(rt->governor.tier - 1);
        }
    } else {
        rt->governor.slow_streak = 0;
        rt->governor.fast_streak = 0;
    }
    return rt->governor.tier;
}

const char *sky_gpu_backend_name(enum sky_gpu_backend backend)
{
    switch (backend) {
    case SKY_GPU_BACKEND_VULKAN: return "Vulkan";
    case SKY_GPU_BACKEND_OPENGL: return "OpenGL";
    case SKY_GPU_BACKEND_CPU:
    default: return "CPU";
    }
}

const char *sky_gpu_device_type_name(enum zgpu_device_type type)
{
    switch (type) {
    case ZGPU_DEVICE_DISCRETE: return "discrete";
    case ZGPU_DEVICE_INTEGRATED: return "integrated";
    case ZGPU_DEVICE_VIRTUAL: return "virtual";
    case ZGPU_DEVICE_CPU: return "cpu";
    case ZGPU_DEVICE_OTHER:
    default: return "other";
    }
}

const char *sky_gpu_quality_name(enum sky_gpu_quality_tier tier)
{
    switch (tier) {
    case SKY_QUALITY_ULTRA: return "ULTRA";
    case SKY_QUALITY_HIGH: return "HIGH";
    case SKY_QUALITY_MEDIUM: return "MEDIUM";
    case SKY_QUALITY_LOW: return "LOW";
    default: return "UNKNOWN";
    }
}

static bool write_json_escaped(const char *src, char *dst, size_t cap, size_t *used)
{
    if (!src || cap - *used < 2u) return false;
    dst[(*used)++] = '"';
    for (; *src; ++src) {
        unsigned char c = (unsigned char)*src;
        if (c < 0x20u) continue;
        if (c == '"' || c == '\\') {
            if (cap - *used < 3u) return false;
            dst[(*used)++] = '\\';
        } else if (cap - *used < 2u) {
            return false;
        }
        dst[(*used)++] = (char)c;
    }
    dst[(*used)++] = '"';
    return true;
}

bool sky_gpu_runtime_report_json(const struct sky_gpu_runtime *rt,
                                 char *buf, size_t capacity)
{
    if (!rt || !rt->initialized || !buf || capacity < 32u) return false;
    static const char prefix[] = "{\"backend\":\"";
    size_t used = 0;
    const char *bname = sky_gpu_backend_name(rt->backend);
    int head = snprintf(buf, capacity, "%s%s\",\"adapter\":", prefix, bname);
    if (head <= 0 || (size_t)head >= capacity) return false;
    used = (size_t)head;
    if (!write_json_escaped(rt->adapter.device_name, buf, capacity, &used))
        return false;
    int tail = snprintf(buf + used, capacity - used,
        ",\"vendor_id\":\"%04x\",\"device_id\":\"%04x\",\"type\":\"%s\","
        "\"vram_bytes\":%llu,\"max_workgroup_x\":%u,\"supports_compute\":%s,"
        "\"hardware_qualified\":%s,\"compute_verified\":%s,"
        "\"compute_qualify_us\":%llu,\"quality_tier\":\"%s\"}",
        rt->adapter.vendor_id, rt->adapter.device_id,
        sky_gpu_device_type_name(rt->adapter.device_type),
        (unsigned long long)rt->adapter.vram_bytes,
        rt->adapter.max_workgroup_x,
        rt->adapter.supports_compute ? "true" : "false",
        rt->hardware_qualified ? "true" : "false",
        rt->compute_verified ? "true" : "false",
        (unsigned long long)rt->compute_qualify_us,
        sky_gpu_quality_name(rt->governor.tier));
    return tail > 0 && (size_t)tail < capacity - used;
}
