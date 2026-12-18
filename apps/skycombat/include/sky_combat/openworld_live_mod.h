/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: frozen live binary-object hook ABI and 60 Hz hot-link host for z23-openworld. */
#ifndef SKY_COMBAT_OPENWORLD_LIVE_MOD_H
#define SKY_COMBAT_OPENWORLD_LIVE_MOD_H

#include "game_module_abi.h"
#include "sky_combat/rs_live_rules.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define OW_LIVE_ABI_V1 1u
#define OW_LIVE_SYMBOL "ow_live_on_frame"

enum {
    OW_LIVE_BANNER_CAP = 96u,
    OW_LIVE_PATH_CAP = 1024u,
    OW_LIVE_MODULE_NAME_CAP = 64u,
    OW_LIVE_SHA3_HEX_CAP = 65u,
};

/* Caller-owned frame state passed into each live C23 module tick. */
struct ow_live_frame_state {
    uint64_t tick;
    float dt;
    float player_x;
    float player_y;
    float player_z;
    char banner_text[OW_LIVE_BANNER_CAP];
    uint8_t tint_rgb[3];
    float speed_scale;
    float snow_boost;
    uint64_t generation;
};

typedef void (*ow_live_on_frame_fn)(struct ow_live_frame_state *state);

/* Caller-owned live binary-object host (zero hidden globals). */
struct ow_live_host {
    char dir[OW_LIVE_PATH_CAP];
    char module_name[OW_LIVE_MODULE_NAME_CAP];
    char live_path[OW_LIVE_PATH_CAP + OW_LIVE_MODULE_NAME_CAP + 16u];
    char active_path[OW_LIVE_PATH_CAP];
    char shadow_path[OW_LIVE_PATH_CAP];
    char active_sha3[OW_LIVE_SHA3_HEX_CAP];
    uint64_t active_generation;
    uint64_t shadow_seq;
    uint64_t swap_count;
    uint64_t reject_count;
    uint64_t stale_reject_count;
    uint64_t last_validate_us;
    uint64_t last_activate_us;
    bool active;
    bool require_redshift_rules;
    bool enforce_monotonic_gen;
    bool has_stat;
    int64_t last_mtime_sec;
    int64_t last_mtime_nsec;
    uint64_t last_ino;
    uint64_t last_size;
    void *handle;
    ow_live_on_frame_fn on_frame;
    rs_live_flight_rules_fn on_redshift_rules;
    struct ow_live_frame_state last_state;
};

/* Initialize a live-module host pointing at <dir>/<module_name>.live. */
bool ow_live_host_init(struct ow_live_host *host, const char *dir,
                       const char *module_name);

/* Initialize a Redshift live-rules host (RS_LIVE_RULES_ABI_V1 + monotonic gen guard). */
bool ow_live_host_init_redshift(struct ow_live_host *host, const char *dir,
                                const char *module_name);

/* Fill a Redshift live-rules output struct with safe stock defaults. */
void rs_live_output_defaults(struct rs_live_output *out);

/* Fast (<5 us no-op when unchanged) poll of <dir>/<module_name>.live.
 * Returns true iff a newly verified generation was atomically swapped in.
 * Preserves the current active generation untouched if validation fails. */
bool ow_live_host_poll(struct ow_live_host *host);

/* Invoke the active live C23 module hook on frame_state if one is loaded.
 * Sanitizes banner_text and clamps speed_scale / snow_boost on return. */
bool ow_live_host_step(struct ow_live_host *host,
                       struct ow_live_frame_state *frame_state);

/* Invoke the active Redshift live-rules module hook with bounded outputs. */
bool ow_live_host_step_redshift(struct ow_live_host *host,
                                const struct rs_live_input *in,
                                struct rs_live_output *out);

/* Unload any active generation cleanly and zero the host handle state. */
void ow_live_host_shutdown(struct ow_live_host *host);

#endif
