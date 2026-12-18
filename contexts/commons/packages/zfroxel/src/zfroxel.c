// SPDX-License-Identifier: Apache-2.0
#include "zfrx_internal.h"
#include <string.h>

bool zfrx_uniform(zfrx_cell medium, double distance, zfrx_ray *out)
{
    if (!out || !valid_cell(medium) || !positive_or_zero(distance)) return false;
    double t = medium.extinction;
    double length = zfrx_effective_length(t, distance);
    zfrx_vec l = scale(medium.source, length);
    if (!rgb(l)) return false;
    *out = (zfrx_ray){l, exp(-t*distance)};
    return true;
}

bool zfrx_compose(zfrx_ray ray, zfrx_vec surface, zfrx_vec *out)
{
    if (!out || !rgb(surface) || !rgb(ray.inscatter) || !unit(ray.transmittance))
        return false;
    zfrx_vec result = add(ray.inscatter, scale(surface, ray.transmittance));
    if (!rgb(result)) return false;
    *out = result;
    return true;
}

static uint64_t mix(uint64_t hash, double component)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    uint64_t bits;
    memcpy(&bits, &component, sizeof bits);
    for (unsigned i = 0; i < 8; ++i) {
        hash ^= bits & 255;
        hash *= UINT64_C(1099511628211);
        bits >>= 8;
    }
    return hash;
}

bool zfrx_digest(const zfrx_cell *cells, size_t count, uint64_t *out)
{
    if (!cells || !out || !count || count > SIZE_MAX/sizeof *cells ||
        overlaps(cells, count*sizeof *cells, out, sizeof *out)) return false;
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count; ++i) {
        zfrx_cell c = cells[i];
        if (!valid_cell(c)) return false;
        h = mix(mix(mix(mix(h, c.source.x), c.source.y), c.source.z), c.extinction);
    }
    *out = h;
    return true;
}
