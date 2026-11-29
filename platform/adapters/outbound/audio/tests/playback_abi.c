/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: compile-only compatibility check for the shared playback ABI. */
#include "audio/playback.h"
#include "audio.h"

static_assert(ZAPP_PLAYBACK_API_VERSION == 1u, "playback API version");
static_assert(_Generic(&zapp_player_open,
    bool (*)(struct zapp_player **, int, char *, size_t): 1, default: 0), "open ABI");
static_assert(_Generic(&zapp_player_rate,
    int (*)(const struct zapp_player *): 1, default: 0), "rate ABI");
static_assert(_Generic(&zapp_player_write,
    bool (*)(struct zapp_player *, const int16_t *, size_t,
             const atomic_bool *, char *, size_t): 1, default: 0), "write ABI");
static_assert(_Generic(&zapp_player_close,
    bool (*)(struct zapp_player *, bool, const atomic_bool *, char *, size_t): 1,
    default: 0), "close ABI");
