/* SPDX-License-Identifier: Apache-2.0 */
#include "zlg_internal.h"

static double depth(zlg_view v, size_t k) {
    if (!k)
        return v.near_z;
    if (k == v.nz)
        return v.far_z;
    return v.near_z * pow(v.far_z / v.near_z, (double)k / v.nz);
}
static double edge(size_t i, uint32_t n, double tangent, double z) {
    return ((2.0 * i - n) / n * tangent) * z;
}
static zlg_cell box(zlg_view v, size_t x, size_t y, double a, double b) {
    return (zlg_cell){.lo = {fmin(edge(x, v.nx, v.tan_x, a), edge(x, v.nx, v.tan_x, b)),
                             fmin(edge(y, v.ny, v.tan_y, a), edge(y, v.ny, v.tan_y, b)), a},
                      .hi = {fmax(edge(x + 1, v.nx, v.tan_x, a), edge(x + 1, v.nx, v.tan_x, b)),
                             fmax(edge(y + 1, v.ny, v.tan_y, a), edge(y + 1, v.ny, v.tan_y, b)),
                             b}};
}
static bool valid_view(zlg_view v, size_t cap) {
    return v.nx && v.ny && v.nz && cap / v.nx / v.ny >= v.nz && positive(v.near_z) &&
           positive(v.far_z) && v.near_z < v.far_z && positive(v.tan_x) && positive(v.tan_y) &&
           v.far_z * fmax(v.tan_x, v.tan_y) <= 1e30;
}
bool zlg_build(zlg_grid *g, zlg_view v, zlg_cell *cells, size_t cap, size_t max_lights) {
    if (!g)
        return false;
    *g = (zlg_grid){0};
    if (!cells || !valid_view(v, cap > SIZE_MAX / sizeof *cells ? SIZE_MAX / sizeof *cells : cap) ||
        max_lights > UINT32_MAX)
        return false;
    size_t i = 0;
    double a = v.near_z;
    for (size_t k = 0; k < v.nz; k++) {
        double b = depth(v, k + 1);
        if (b <= a || b > v.far_z)
            return false;
        for (size_t y = 0; y < v.ny; y++)
            for (size_t x = 0; x < v.nx; x++)
                cells[i++] = box(v, x, y, a, b);
        a = b;
    }
    *g = (zlg_grid){.view = v, .cells = cells, .count = i, .max_lights = max_lights};
    return true;
}
static size_t tile(double p, double z, double t, uint32_t n) {
    size_t lo = 0, hi = n;
    while (hi - lo > 1) {
        size_t mid = lo + (hi - lo) / 2;
        if (p < edge(mid, n, t, z))
            hi = mid;
        else
            lo = mid;
    }
    return lo;
}
const zlg_cell *zlg_lookup(const zlg_grid *g, zlg_vec p) {
    if (!g || !g->ready || !valid_vec(p))
        return NULL;
    zlg_view v = g->view;
    if (p.z < v.near_z || p.z > v.far_z || fabs(p.x) > v.tan_x * p.z || fabs(p.y) > v.tan_y * p.z)
        return NULL;
    size_t plane = (size_t)v.nx * v.ny, lo = 0, hi = v.nz;
    while (hi - lo > 1) {
        size_t mid = lo + (hi - lo) / 2;
        if (p.z < g->cells[mid * plane].lo.z)
            hi = mid;
        else
            lo = mid;
    }
    return &g->cells[lo * plane + tile(p.y, p.z, v.tan_y, v.ny) * v.nx +
                     tile(p.x, p.z, v.tan_x, v.nx)];
}
