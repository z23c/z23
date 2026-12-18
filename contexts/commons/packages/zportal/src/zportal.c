/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Determinism digest and status names.
 */
#include "zprt_internal.h"

#include <string.h>

static uint64_t mix_u32(uint64_t h, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        h = (h ^ ((v >> (8 * i)) & 0xffu)) * UINT64_C(0x100000001b3);
    return h;
}

static uint64_t mix_float(uint64_t h, float f)
{
    uint32_t bits;
    memcpy(&bits, &f, sizeof bits);
    return mix_u32(h, bits);
}

zprt_status zprt_digest(const zprt_room_vis *rooms, uint32_t count,
                        const zprt_result *result, uint64_t *digest_out)
{
    if (!rooms || !result || !digest_out || count > ZPRT_MAX_ITEMS)
        return ZPRT_ERR_ARG;
    uint64_t h = mix_u32(UINT64_C(0xcbf29ce484222325), count);
    for (uint32_t i = 0; i < count; i++) {
        h = mix_u32(h, rooms[i].visible);
        if (!rooms[i].visible)
            continue;
        h = mix_u32(h, rooms[i].depth);
        h = mix_float(h, rooms[i].rect.min_x);
        h = mix_float(h, rooms[i].rect.min_y);
        h = mix_float(h, rooms[i].rect.max_x);
        h = mix_float(h, rooms[i].rect.max_y);
    }
    h = mix_u32(h, result->visible_count);
    h = mix_u32(h, result->portals_tested);
    h = mix_u32(h, result->rounds);
    *digest_out = mix_u32(h, result->truncated);
    return ZPRT_OK;
}

const char *zprt_status_name(zprt_status status)
{
    static const char *const names[] = {
        "ok", "bad-argument", "aliased-buffers", "capacity-full",
        "bad-index", "non-finite", "bad-geometry", "bad-camera"};
    if ((unsigned)status >= sizeof names / sizeof names[0])
        return "unknown";
    return names[status];
}
