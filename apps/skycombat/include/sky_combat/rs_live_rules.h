/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: versioned ABI v1 for live C23 Redshift flight gameplay rules. */
#ifndef SKY_COMBAT_RS_LIVE_RULES_H
#define SKY_COMBAT_RS_LIVE_RULES_H

#include "game_module_abi.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RS_LIVE_RULES_ABI_V1 1u
#define RS_LIVE_RULES_SYMBOL "rs_live_flight_rules"

enum {
    RS_LIVE_LABEL_CAP = 64u,
};

/* Read-only snapshot passed from the Redshift host into the live C23 module. */
struct rs_live_input {
    uint32_t abi_version;
    uint32_t struct_size;
    uint64_t tick;
    uint64_t generation;
    float time_sec;
    float dt;
    float speed_mps;
    float altitude_m;
    float roll_rad;
    float load_g;
    float throttle;
    bool boosting;
    bool manual;
    bool ring_crossed;
    int32_t ring_index;
    float ring_offset_m;
    float ring_radius_m;
    float ring_center_ratio;
    int32_t current_score;
    int32_t current_combo;
    int32_t rings_cleared;
};

/* Bounded gameplay and visual outputs written by the live C23 module.
 * The host pre-fills safe defaults before calling and clamps all values after. */
struct rs_live_output {
    uint32_t abi_version;
    uint32_t struct_size;

    /* 1. Wingtip trails */
    float trail_rgb[3];
    float trail_intensity;
    float trail_width_scale;
    float trail_always_on;

    /* 2. Ring scoring, combo, and visual burst (applied once per ring crossing) */
    int32_t ring_points;
    int32_t next_combo;
    float ring_burst_intensity;
    float ring_burst_rgb[3];
    char ring_callout[RS_LIVE_LABEL_CAP];

    /* 3. Engine visual effects */
    float exhaust_rgb[3];
    float exhaust_intensity;
    float boost_flame_intensity;

    /* 4. Weather and atmospheric parameters */
    float sun_warmth;
    float haze_scale;
    float cloud_tint_rgb[3];
    float bloom_scale;

    /* 5. Aircraft handling parameters */
    float roll_rate_scale;
    float pitch_rate_scale;
    float thrust_scale;
    float boost_power_scale;

    /* 6. AI and rival behavior parameters */
    float rival_speed_scale;
    float rival_agility_scale;

    /* Short rule label shown on the LIVE C23 developer overlay */
    char rule_name[RS_LIVE_LABEL_CAP];
};

typedef void (*rs_live_flight_rules_fn)(const struct rs_live_input *in,
                                        struct rs_live_output *out);

static inline void rs_live_set_rgb(float dst[3], float r, float g, float b)
{
    dst[0] = r;
    dst[1] = g;
    dst[2] = b;
}

static inline void rs_live_set_text(char dst[RS_LIVE_LABEL_CAP], const char *src)
{
    size_t i = 0;
    if (src) {
        while (i + 1u < RS_LIVE_LABEL_CAP && src[i] != '\0') {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

#if defined(_WIN32)
#define RS_LIVE_DLL_ENTRY_DEF                                                 \
    int zgm_dll_entry(void *hinst, unsigned reason, void *reserved)           \
    {                                                                         \
        (void)hinst;                                                          \
        (void)reason;                                                         \
        (void)reserved;                                                       \
        return 1;                                                             \
    }
#else
#define RS_LIVE_DLL_ENTRY_DEF
#endif

#define RS_LIVE_MODULE_BOILERPLATE()                                          \
    static void zgm_rs_live_bind_image(const unsigned char measured[32],      \
                                       unsigned char digest[32])              \
    {                                                                         \
        for (size_t i = 0; i < 32u; ++i)                                      \
            digest[i] = measured[i];                                          \
    }                                                                         \
    const struct zgm_build_manifest zgm_module_manifest = {                   \
        .abi_version = ZGM_BUILD_ABI_V1,                                      \
        .size = (uint32_t)sizeof(struct zgm_build_manifest),                  \
        .bind_image = zgm_rs_live_bind_image,                                 \
    };                                                                        \
    RS_LIVE_DLL_ENTRY_DEF

#endif /* SKY_COMBAT_RS_LIVE_RULES_H */
