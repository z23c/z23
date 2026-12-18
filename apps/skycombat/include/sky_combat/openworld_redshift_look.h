/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: main-thread OpenGL 3.3 live GLSL shader & material hot-reload controller for Redshift. */
#ifndef SKY_COMBAT_OPENWORLD_REDSHIFT_LOOK_H
#define SKY_COMBAT_OPENWORLD_REDSHIFT_LOOK_H

#include <stdbool.h>
#include <stdint.h>

struct rs_look_ctrl {
    bool enabled;
    bool initial_load_pending;
    char source_path[512];
    uint64_t generation;
    uint64_t last_mtime;
    uint64_t last_size;
    uint64_t content_hash;
    double compile_ms;
    bool error_active;
    int error_line;
    char error_msg[256];
    uint64_t reload_count;
    uint64_t error_count;
};

/* Resolve world_look.glsl path and initialize file-change tracking state. */
bool rs_look_init(struct rs_look_ctrl *ctrl, const char *override_path);

/* Main-thread frame-boundary poll: recompiles & atomically swaps PBR + Sky GL
 * programs when world_look.glsl changes. Returns true iff new programs swapped. */
bool rs_look_poll_reload(struct rs_look_ctrl *ctrl, unsigned int *pbr_prog,
                         unsigned int *sky_prog);

#endif /* SKY_COMBAT_OPENWORLD_REDSHIFT_LOOK_H */
