/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: volunteer mission catalog and multi-mission policy compiler.
 *          Seven canonical engineering campaigns mapped onto the contrib
 *          areas, role-bitmask tiering and exact-10000-bps integer
 *          blending. Pure C23, zero heap, Win32-portable, no store. */
#ifndef ZCL_NATIVE_CONTRIB_MISSION_CATALOG_H
#define ZCL_NATIVE_CONTRIB_MISSION_CATALOG_H

#include "command/native_contrib_schema.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Volunteer roles, one bit each. Tier 0 is pure CPU (zero LLM tokens),
 * tier 1 fast/local LLMs, tier 2 frontier LLMs. */
#define ZCL_CONTRIB_ROLE_VERIFY_ONLY (1u << 0)
#define ZCL_CONTRIB_ROLE_BUILD_VERIFY (1u << 1)
#define ZCL_CONTRIB_ROLE_FUZZ_SHARD (1u << 2)
#define ZCL_CONTRIB_ROLE_TRIAGE (1u << 3)
#define ZCL_CONTRIB_ROLE_BRIEF_ENRICH (1u << 4)
#define ZCL_CONTRIB_ROLE_FIRST_PASS_REVIEW (1u << 5)
#define ZCL_CONTRIB_ROLE_PATCH_MICRO (1u << 6)
#define ZCL_CONTRIB_ROLE_PATCH_S (1u << 7)
#define ZCL_CONTRIB_ROLE_PATCH_M (1u << 8)
#define ZCL_CONTRIB_ROLE_PATCH_L (1u << 9)
#define ZCL_CONTRIB_ROLE_PERF_BENCH (1u << 10)

/* Tier masks and the full role span. */
#define ZCL_CONTRIB_ROLE_MASK_PURE_CPU ((uint32_t)0x0007u)
#define ZCL_CONTRIB_ROLE_MASK_FAST_LLM ((uint32_t)0x0078u)
#define ZCL_CONTRIB_ROLE_MASK_FRONTIER ((uint32_t)0x0780u)
#define ZCL_CONTRIB_ROLE_MASK_ALL ((uint32_t)0x07ffu)

/* Difficulty bits S|M|L are reused from native_contrib_schema.h. */

enum {
    ZCL_CONTRIB_MISSION_AREAS_MAX = 8,
    ZCL_CONTRIB_MISSION_SPEC_MAX = 4
};

/* One weighted area preference inside a mission; weight is basis points. */
struct zcl_contrib_mission_area_weight {
    enum zcl_contrib_area area;
    uint16_t weight_bps;
};

/* One canonical volunteer mission. mission_id is a strict [a-z0-9-] slug,
 * title and summary pure ASCII, and areas sum to exactly 10000 bps. */
struct zcl_contrib_mission_v1 {
    char mission_id[32];
    char title[64];
    char summary[128];
    uint32_t role_mask;
    uint8_t difficulty_mask;
    uint8_t area_count;
    struct zcl_contrib_mission_area_weight areas[ZCL_CONTRIB_MISSION_AREAS_MAX];
};

/* One selected mission. share_bps is percent times 100; 0 on every spec
 * means an equal split computed by the compiler. */
struct zcl_contrib_mission_spec {
    char mission_id[32];
    uint16_t share_bps;
};

/* The compiled multi-mission plan: blended area weights normalized to
 * exactly 10000 bps across non-denied areas, the mission role union
 * intersected with the host capability mask, and the effective shares. */
struct zcl_contrib_compiled_mission_plan {
    uint16_t area_weights_bps[ZCL_CONTRIB_AREA_COUNT];
    uint32_t effective_role_mask;
    uint8_t effective_difficulty_mask;
    size_t mission_count;
    char mission_ids[ZCL_CONTRIB_MISSION_SPEC_MAX][32];
    uint16_t mission_shares_bps[ZCL_CONTRIB_MISSION_SPEC_MAX];
};

/* The canonical missions, in catalog order. */
size_t zcl_contrib_mission_catalog_count(void);
const struct zcl_contrib_mission_v1 *zcl_contrib_mission_catalog_at(size_t idx);

/* Exact-slug lookup; input must be strict [a-z0-9-]{1,31}, NULL when absent. */
const struct zcl_contrib_mission_v1 *zcl_contrib_mission_find(const char *mission_id);

/* Parse "mission" or "mission:60,mission:40": 1..4 unique known missions,
 * percent 1..100 summing to 100 when any is given, else an equal split.
 * Fail-closed short err tokens; *out_count is 0 on failure. */
bool zcl_contrib_mission_parse_spec(const char *spec_csv,
                                    struct zcl_contrib_mission_spec *out,
                                    size_t max_out, size_t *out_count,
                                    char *err, size_t err_cap);

/* Blend mission area weights by share, zero denied areas, renormalize to
 * exactly 10000 bps by largest-remainder rounding (ties to the lowest area
 * index), and intersect the mission role union with host_role_cap_mask.
 * Zero effective roles or all areas denied fails closed; out is zeroed. */
bool zcl_contrib_mission_compile(
    const struct zcl_contrib_mission_spec *specs, size_t spec_count,
    uint32_t host_role_cap_mask,
    const uint8_t denied_areas[ZCL_CONTRIB_AREA_COUNT],
    struct zcl_contrib_compiled_mission_plan *out,
    char *err, size_t err_cap);

/* Resolve one of the five canonical presets ("cpu-only", "night-owl",
 * "light-review", "balanced", "max-frontier") into specs, the host role
 * cap mask and the daily token budget (0 for cpu-only). */
bool zcl_contrib_preset_resolve(const char *preset_name,
                                struct zcl_contrib_mission_spec *specs,
                                size_t max_specs, size_t *spec_count,
                                uint32_t *role_mask_out,
                                uint32_t *max_tokens_day_out,
                                char *err, size_t err_cap);

#endif
