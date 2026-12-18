/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: in-game Live Creator Studio, guided LEARN overlay, and AI live creation bridge for Redshift. */
#ifndef SKY_COMBAT_OPENWORLD_REDSHIFT_STUDIO_H
#define SKY_COMBAT_OPENWORLD_REDSHIFT_STUDIO_H

#include "sky_combat/openworld_redshift.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    RS_STUDIO_UNDO_CAP = 16,
    RS_STUDIO_PATH_CAP = 512,
    RS_STUDIO_PREVIEW_CAP = 4096,
    RS_STUDIO_PAINT_COUNT = 5,
    RS_STUDIO_TRAIL_COUNT = 5,
    RS_STUDIO_TOD_COUNT = 4,
    RS_STUDIO_ROW_COUNT = 18,
    RS_STUDIO_LEARN_STEPS = 4,
};

struct rs_studio_params {
    /* Aircraft paint & materials */
    int paint_preset;
    float paint_rgb[3];
    float metallic;
    float roughness;

    /* Wingtip trails */
    int trail_preset;
    float trail_rgb[3];
    float trail_intensity;
    float trail_always_on;

    /* Weather & clouds */
    float cloud_density;
    float cloud_shadow;
    float haze_scale;

    /* Time of day & sunlight */
    int tod_preset;
    float sun_warmth;

    /* Engine & handling */
    float thrust_scale;
    float roll_scale;
    float pitch_scale;

    /* Ring scoring */
    int ring_base_pts;
    int bullseye_mult;

    /* AI rival behavior */
    float rival_speed_scale;
    float rival_agility_scale;
};

struct rs_studio {
    bool initialized;
    bool open;
    bool overrides_active;
    bool c23_module_active;
    bool dirty;
    bool preview_glsl;

    struct rs_studio_params params;
    struct rs_studio_params undo_stack[RS_STUDIO_UNDO_CAP];
    int undo_head;
    int undo_count;

    int selected_row;
    int scroll_top;
    int dragging_row;
    int last_edit_row;
    float last_edit_age;
    float autosave_timer;
    uint64_t save_count;

    char c23_path[RS_STUDIO_PATH_CAP];
    char glsl_path[RS_STUDIO_PATH_CAP];
    char live_dir[RS_STUDIO_PATH_CAP];
    char state_cfg_path[RS_STUDIO_PATH_CAP];
    char ai_cmd_path[RS_STUDIO_PATH_CAP];
    char ai_receipt_path[RS_STUDIO_PATH_CAP];

    char preview_buf[RS_STUDIO_PREVIEW_CAP];
    char status_msg[128];
    float status_timer;

    /* Guided LEARN mode state */
    bool learn_active;
    bool learn_done[RS_STUDIO_LEARN_STEPS];
    float learn_pulse;
    uint64_t external_look_reloads;
    uint64_t external_c23_reloads;
    int last_rings_cleared;

    /* AI Live Creation Bridge state */
    uint64_t ai_generation;
    uint64_t last_ai_cmd_hash;
    float ai_poll_accum;
    float ai_toast_timer;
    char ai_last_prompt[256];
    char ai_last_summary[256];
    bool ai_last_glsl_ok;
    bool ai_last_c23_ok;
};

/* Initialize Studio paths, default params, and auto-load studio_state.cfg if present. */
void rs_studio_init(struct rs_studio *st, const char *c23_path,
                    const char *glsl_path, const char *live_dir);

/* Show or hide the in-game Live Creator Studio panel. */
void rs_studio_open(struct rs_studio *st, bool open);

/* Start the 4-step guided LEARN interactive overlay and open Studio. */
void rs_studio_start_learn(struct rs_studio *st);

/* Process Studio input, timers, AI command polling, LEARN progress, and live session sync. */
void rs_studio_update(struct rs_studio *st, struct rs_session *s,
                      int width, int height);

/* Apply active Studio parameters directly to the live session (works without a C compiler). */
void rs_studio_apply_to_session(const struct rs_studio *st, struct rs_session *s);

/* Parse and apply a natural-language local creation prompt, saving GLSL, C23, and receipt. */
bool rs_studio_apply_ai_prompt(struct rs_studio *st, const char *prompt);

/* Poll trusted local <live_dir>/ai_command.json for external Z23 CLI agent prompts. */
bool rs_studio_poll_ai_command(struct rs_studio *st);

/* Atomically write world_look.glsl, flight_rules.c, and studio_state.cfg. */
bool rs_studio_save(struct rs_studio *st);

/* Reload saved studio_state.cfg from the local live directory. */
bool rs_studio_load(struct rs_studio *st);

/* Pop the previous state from the 16-entry undo ring stack and re-save. */
bool rs_studio_undo(struct rs_studio *st);

/* Push current state onto undo stack, restore stock defaults, and re-save. */
void rs_studio_reset(struct rs_studio *st);

/* Generate beginner-readable C23 source matching examples/live/flight_rules.c. */
size_t rs_studio_generate_c23(const struct rs_studio_params *p, char *buf, size_t cap);

/* Generate strict GLSL 330 core source matching examples/live/world_look.glsl. */
size_t rs_studio_generate_glsl(const struct rs_studio_params *p, char *buf, size_t cap);

/* Draw Studio panel, guided LEARN overlay, and AI Live Creation Applied toast. */
void rs_studio_draw(const struct rs_studio *st, const struct rs_session *s,
                    int width, int height);

/* Draw the 4-step guided LEARN overlay. */
void rs_studio_draw_learn(const struct rs_studio *st, const struct rs_session *s,
                          int width, int height);

/* Draw the AI Live Creation Applied toast card. */
void rs_studio_draw_ai_toast(const struct rs_studio *st, int width, int height);

#endif /* SKY_COMBAT_OPENWORLD_REDSHIFT_STUDIO_H */
