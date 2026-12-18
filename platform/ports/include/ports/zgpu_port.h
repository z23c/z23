/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Define the portable GPU discovery and live qualification contract.
 */
#ifndef ZCL_PORTS_ZGPU_PORT_H
#define ZCL_PORTS_ZGPU_PORT_H

#include <stddef.h>
#include <stdint.h>

enum zgpu_probe_status {
    ZGPU_PROBE_OK = 0,
    ZGPU_PROBE_UNAVAILABLE,
    ZGPU_PROBE_INVALID,
    ZGPU_PROBE_PARTIAL,
    ZGPU_PROBE_UNSUPPORTED,
    ZGPU_PROBE_ERROR,
    ZGPU_PROBE_MISMATCH
};

enum zgpu_evidence {
    ZGPU_EVIDENCE_NONE,
    ZGPU_EVIDENCE_ENUMERATED,
    ZGPU_EVIDENCE_COMPUTE_VERIFIED,
    ZGPU_EVIDENCE_GRAPHICS_VERIFIED
};

enum zgpu_device_type {
    ZGPU_DEVICE_OTHER,
    ZGPU_DEVICE_INTEGRATED,
    ZGPU_DEVICE_DISCRETE,
    ZGPU_DEVICE_VIRTUAL,
    ZGPU_DEVICE_CPU
};

struct zgpu_adapter_info {
    uint32_t vendor_id;
    uint32_t device_id;
    enum zgpu_device_type device_type;
    uint32_t api_version;
    char device_name[64];
    uint64_t vram_bytes; /* Sum of Vulkan device-local heaps, including UMA. */
    uint32_t max_workgroup_x;
    bool supports_compute; /* At least one nonempty compute queue family. */
    enum zgpu_evidence evidence;
};

struct zgpu_adapter_caps {
    bool supports_graphics;
    bool supports_compute;
    bool supports_dynamic_rendering; /* Core Vulkan 1.3 feature. */
    bool supports_timeline_semaphore;
    bool supports_descriptor_indexing; /* Core flag or runtime arrays via EXT. */
    bool supports_mesh_shader; /* VK_EXT_mesh_shader. */
    bool supports_ray_query;
    bool supports_rebar_vram; /* Large host-visible device-local heap on a discrete GPU. */
    uint32_t subgroup_size;
    uint32_t max_push_constant_bytes;
    float timestamp_period_ns; /* Zero if no graphics/compute queue supports timestamps. */
    uint32_t recommended_workgroup_x; /* Zero without compute support. */
    uint32_t recommended_tile_px; /* Square graphics tile edge, zero without graphics. */
};

/* Writes at most cap rows and reports the number written. On PARTIAL the
 * caller can retry with more capacity. NULL arguments and zero cap are invalid.
 * Rows are enumeration evidence and indices follow the current loader order.
 * Discovery fails with ERROR above 256 devices or 256 queue families per device. */
int zgpu_port_probe(struct zgpu_adapter_info *out, size_t cap, size_t *count_out);

/* Re-enumerates using the same loader order. Call with stable ICD configuration.
 * OK is COMPUTE_VERIFIED evidence for this invocation. elapsed_us_out measures
 * host time from submit through queue completion and is zero on failure. */
int zgpu_port_qualify_compute(size_t adapter_index, uint64_t *elapsed_us_out);

/* Uses the probe's adapter order. Clears caps_out on failure. */
int zgpu_port_query_caps(size_t adapter_index, struct zgpu_adapter_caps *caps_out);

/* On OK, writes tightly packed, top-to-bottom RGBA8 and provides
 * GRAPHICS_VERIFIED evidence for this invocation (including software ICDs).
 * All outputs are required and must occupy disjoint storage. Pixels are
 * unchanged on failure. Timing outputs
 * are zero on failure, and gpu_ns_out is zero when timestamps are unavailable.
 * host_us_out measures submit through queue completion. gpu_ns_out measures
 * rendering before the readback copy. */
int zgpu_port_qualify_graphics(size_t adapter_index, uint32_t width, uint32_t height,
    uint8_t *rgba_out, size_t rgba_cap, uint64_t *host_us_out, uint64_t *gpu_ns_out);

#endif
