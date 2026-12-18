// SPDX-License-Identifier: Apache-2.0
#include "zfrx_internal.h"

double zfrx_effective_length(double extinction, double ds)
{
    double tau = extinction*ds;
    if (tau < 1e-5)
        return ds * (1 + tau * (-0.5 + tau/6));
    return -expm1(-tau)/extinction;
}

bool zfrx_integrate(zfrx_grid g, const zfrx_cell *cells, size_t count,
                    size_t x, size_t y, zfrx_ray *out)
{
    if (!out || !cells || !zfrx_layout(g, count) || x >= g.nx || y >= g.ny ||
        overlaps(cells, count*sizeof *cells, out, sizeof *out)) return false;

    double start = g.near_m;
    zfrx_ray ray = {{0,0,0}, 1};
    for (size_t k = 0; k < g.nz; ++k) {
        zfrx_cell c = cells[(k*g.ny+y)*g.nx+x];
        double end = zfrx_depth(g, k+1);
        if (!valid_cell(c) || !(end > start)) return false;
        double ds = end-start;
        double weight = ray.transmittance * zfrx_effective_length(c.extinction, ds);
        ray.inscatter = add(ray.inscatter, scale(c.source, weight));
        ray.transmittance *= exp(-c.extinction*ds);
        start = end;
    }
    if (!rgb(ray.inscatter)) return false;
    *out = ray;
    return true;
}
