// SPDX-License-Identifier: Apache-2.0
#ifndef ZQUALWORLDS_H
#define ZQUALWORLDS_H
#include <stddef.h>
#include <stdint.h>

enum zqw_world {
    ZQW_HOUSE, ZQW_SWIM_HALL, ZQW_RAINY_CITY, ZQW_BOWLING,
    ZQW_WILDERNESS, ZQW_AIRPORT, ZQW_WORLD_COUNT
};
enum zqw_fault {
    ZQW_DOORWAY = 1, ZQW_DEPTH = 2, ZQW_REFLECTION = 4, ZQW_LOD = 8,
    ZQW_GHOST = 16, ZQW_SLIDE = 32, ZQW_TUNNEL = 64, ZQW_STALL = 128
};
enum { ZQW_FRAMES = 100, ZQW_OBJECTS = 5 };

struct zqw_object {
    char feature[40];
    double pos[3];
};
struct zqw_resources {
    uint32_t wait_us, ram_mib, vram_mib, p95_us, p99_us;
};
struct zqw_profile {
    char name[32];
    struct zqw_object layout[ZQW_OBJECTS];
    double start[3], end[3], fov_rad;
    struct zqw_resources budget;
};
struct zqw_pose {
    double pos[3], forward[3], up[3], fov_rad;
    double throttle, steer, pitch;
    bool action;
};
struct zqw_frame {
    double before_hdr, after_hdr;
    double near_m, far_m, distance_m, gap_m;
    bool reversed;
    double centroid_px[2], silhouette_error_px;
    bool disoccluded;
    double resolved_hdr, truth_hdr;
    double contact_weight, foot_m[3];
    double dt_s, origin_m[3], velocity_mps[3], box_min_m[3], box_max_m[3];
    bool hit;
    uint32_t wait_us, ram_mib, vram_mib, frame_us;
};
struct zqw_report {
    unsigned faults;
    double seam_hdr, linear_ulps, reversed_ulps, jitter_px, pop_px, leak_hdr, slide_m;
    unsigned missed_contacts;
    struct zqw_resources peak;
    uint64_t digest;
};
bool zqw_describe(enum zqw_world world, struct zqw_profile *out);
bool zqw_camera(enum zqw_world world, uint64_t tick, struct zqw_pose *out);
bool zqw_fixture(enum zqw_world world, struct zqw_frame *frames, size_t count);
bool zqw_evaluate(enum zqw_world world, const struct zqw_frame *frames,
                  size_t count, struct zqw_report *out);
bool zqw_run(enum zqw_world world, struct zqw_report *out);
uint64_t zqw_digest(const struct zqw_report *report);

enum zqw_live_fault {
    ZQW_LIVE_TRAVEL = 1u << 0,
    ZQW_LIVE_PENETRATION = 1u << 1,
    ZQW_LIVE_FOOT_SLIDE = 1u << 2,
    ZQW_LIVE_SEAM = 1u << 3,
    ZQW_LIVE_REFLECTION = 1u << 4,
    ZQW_LIVE_LOD = 1u << 5,
    ZQW_LIVE_FRAME_TIME = 1u << 6,
    ZQW_LIVE_STREAMING = 1u << 7,
    ZQW_LIVE_MISSING_COLLISION = 1u << 8,
    ZQW_LIVE_RAM = 1u << 9,
    ZQW_LIVE_VRAM = 1u << 10
};
enum { ZQW_LIVE_MAX_SAMPLES = 4096, ZQW_PLAYABLE_FRAMES = 256 };

struct zqw_live_sample {
    uint64_t tick;
    double pos[3], velocity_mps[3];
    bool grounded;
    double foot_contact_err_m, collision_penetration_m;
    double doorway_seam_hdr, reflection_leak_hdr, lod_pop_px;
    double cpu_us, gpu_us;
    uint32_t ram_mib, vram_mib;
    double streaming_wait_us;
    uint32_t missing_collision_tiles, resident_instances, visible_instances;
};

struct zqw_live_budget {
    double p95_us, p99_us;
    double max_penetration_m, max_foot_slide_m, max_seam_hdr, max_leak_hdr, max_lod_pop_px;
    double min_travel_m, max_stationary_ratio;
    uint32_t max_ram_mib, max_vram_mib;
    double max_streaming_wait_us;
};

struct zqw_live_report {
    unsigned fault_mask;
    bool passed;
    double cpu_p50_us, cpu_p95_us, cpu_p99_us;
    double gpu_p50_us, gpu_p95_us, gpu_p99_us;
    double p50_us, p95_us, p99_us;
    double total_travel_m, stationary_ratio;
    double worst_penetration_m, worst_foot_slide_m, worst_seam_hdr, worst_leak_hdr, worst_lod_pop_px;
    double peak_streaming_wait_us;
    size_t streaming_stalls;
    uint64_t missing_collision_tiles;
    uint32_t peak_ram_mib, peak_vram_mib, peak_resident_instances, peak_visible_instances;
    uint64_t digest;
};

bool zqw_live_budget_for_world(enum zqw_world world, struct zqw_live_budget *out);
// Evaluate 1 through ZQW_LIVE_MAX_SAMPLES frames in capture order.
// Invalid input returns false and clears a non-null output. Use separate storage.
bool zqw_evaluate_live(enum zqw_world world, const struct zqw_live_sample *samples,
                       size_t count, const struct zqw_live_budget *budget,
                       struct zqw_live_report *out);
// Capture one segment of the continuous reference route into caller-owned storage.
bool zqw_playable_fixture(enum zqw_world world, struct zqw_live_sample *samples, size_t count);
bool zqw_run_playable_world(enum zqw_world world, struct zqw_live_report *out);
#endif
