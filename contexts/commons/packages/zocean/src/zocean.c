/* SPDX-License-Identifier: Apache-2.0 */
#include "zocean/zocean.h"
#include <string.h>

uint64_t zoc_digest(const zoc_surface *grid, size_t count)
{
    if (!grid || count > SIZE_MAX / sizeof *grid)
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count; ++i) {
        const zoc_surface *s = grid + i;
        double values[] = {s->height, s->dx, s->dz, s->normal.x, s->normal.y,
                           s->normal.z, s->jacobian, s->foam};
        unsigned char bytes[sizeof values];
        memcpy(bytes, values, sizeof bytes);
        for (size_t j = 0; j < sizeof bytes; ++j)
            hash = (hash ^ bytes[j]) * UINT64_C(1099511628211);
    }
    return hash;
}
