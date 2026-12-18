// SPDX-License-Identifier: Apache-2.0
#include "zins_internal.h"

static_assert(sizeof(zins_draw_indirect) == 20);

// Counts become scatter cursors. Empty keys never consume a command.
void zins_compact(const zins_world *w, zins_output *o)
{
    uint32_t base = 0;
    o->draws = 0;
    o->submitted_triangles = 0;
    for (uint32_t k = 0; k < w->meshes * w->materials * 4; ++k) {
        uint32_t count = o->cursor[k];
        if (!count)
            continue;
        zins_geometry g = w->geometry[k / 4 / w->materials * 4 + k % 4];
        o->draw_key[o->draws] = k;
        o->draw[o->draws++] = (zins_draw_indirect){
            g.index_count, count, g.first_index, g.vertex_offset, base
        };
        o->submitted_triangles += (uint64_t)count * (g.index_count / 3);
        o->cursor[k] = base;
        base += count;
    }
    o->visible = base;
    for (uint32_t i = 0; i < base; ++i) {
        struct zins_item item = o->items[i];
        o->ids[o->cursor[item.key]++] = item.id;
    }
}
