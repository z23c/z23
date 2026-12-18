/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef AURORA_DISPLAY_H
#define AURORA_DISPLAY_H
#include "aurora_snapshot.h"

enum aurora_channel {
    AURORA_CH_OVERVIEW, AURORA_CH_ZCLASSIC, AURORA_CH_NETWORK, AURORA_CH_TRAFFIC,
    AURORA_CH_FLEET, AURORA_CH_DEVELOPMENT, AURORA_CH_REVIEW, AURORA_CHANNELS
};

/* One zero-initialized cache per persistent top-left RGBA8 texture.
 * Reinitialize if its pixels are discarded. No allocation or GPU ownership. */
typedef struct {
    unsigned char *pixels;
    int width, height;
    enum aurora_channel channel;
    aurora_snapshot last;
    bool stale;
} aurora_texture;

enum aurora_redraw { AURORA_INVALID = -1, AURORA_CACHED, AURORA_DRAWN };
enum aurora_redraw aurora_display_render(aurora_texture *cache, enum aurora_channel channel,
    const aurora_snapshot *snap, int64_t now_sec, unsigned char *rgba, size_t bytes,
    int width, int height);
#endif
