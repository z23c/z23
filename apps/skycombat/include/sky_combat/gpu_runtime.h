/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 *
 * purpose: hardware GPU runtime selector and adaptive quality governor for
 * OpenWorld / Sky Combat, composing platform ports/zgpu_port.h (Vulkan probe +
 * live SPIR-V compute qualification) with active OpenGL context fallback.
 */
#ifndef SKY_COMBAT_GPU_RUNTIME_H
#define SKY_COMBAT_GPU_RUNTIME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "ports/zgpu_port.h"

enum {
    SKY_GPU_MAX_PROBED = 8
};

enum sky_gpu_backend {
    SKY_GPU_BACKEND_CPU = 0,
    SKY_GPU_BACKEND_OPENGL = 1,
    SKY_GPU_BACKEND_VULKAN = 2
};

enum sky_gpu_quality_tier {
    SKY_QUALITY_ULTRA = 0,
    SKY_QUALITY_HIGH = 1,
    SKY_QUALITY_MEDIUM = 2,
    SKY_QUALITY_LOW = 3
};

struct sky_gpu_governor {
    enum sky_gpu_quality_tier tier;
    unsigned slow_streak;
    unsigned fast_streak;
};

struct sky_gpu_runtime {
    enum sky_gpu_backend backend;
    struct zgpu_adapter_info adapter;
    size_t vulkan_adapter_count;
    size_t selected_vulkan_index;
    bool hardware_qualified;
    bool compute_verified;
    uint64_t compute_qualify_us;
    uint32_t target_frame_us;
    struct sky_gpu_governor governor;
    bool initialized;
};

/* Classifies an OpenGL vendor/renderer pair as a fallback zgpu_adapter_info. */
struct zgpu_adapter_info sky_gpu_adapter_from_gl(const char *vendor,
                                                 const char *renderer);

/* Probes local Vulkan hardware via zgpu_port_probe(), qualifies compute on the
 * winning adapter via zgpu_port_qualify_compute() when qualify_compute is true,
 * falls back to active OpenGL hardware or CPU, and initializes the governor. */
bool sky_gpu_runtime_init(struct sky_gpu_runtime *rt,
                          const char *gl_vendor, const char *gl_renderer,
                          uint32_t target_frame_us, bool qualify_compute);

/* Deterministic test/offline initializer over caller-supplied Vulkan adapters
 * and optional GL fallback (never touches host loaders). */
bool sky_gpu_runtime_init_with_adapters(struct sky_gpu_runtime *rt,
                                        const struct zgpu_adapter_info *vk_adapters,
                                        size_t vk_count,
                                        const char *gl_vendor,
                                        const char *gl_renderer,
                                        uint32_t target_frame_us);

/* Updates the adaptive quality governor from one measured frame duration. */
enum sky_gpu_quality_tier sky_gpu_runtime_record_frame(struct sky_gpu_runtime *rt,
                                                       uint32_t frame_us);

const char *sky_gpu_backend_name(enum sky_gpu_backend backend);
const char *sky_gpu_device_type_name(enum zgpu_device_type type);
const char *sky_gpu_quality_name(enum sky_gpu_quality_tier tier);

/* Formats a compact JSON object describing the active adapter, Vulkan compute
 * qualification timing, and adaptive quality tier. */
bool sky_gpu_runtime_report_json(const struct sky_gpu_runtime *rt,
                                 char *buf, size_t capacity);

#endif
