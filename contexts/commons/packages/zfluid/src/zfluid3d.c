/* SPDX-License-Identifier: Apache-2.0 */
#include "zfluid/zfluid.h"

#include <math.h>
#include <string.h>

static uint32_t zfl3_index(const zfl_grid3d *g, uint32_t x, uint32_t y,
                           uint32_t z)
{
    return (z * g->height + y) * g->width + x;
}

static int zfl3_valid(const zfl_grid3d *g)
{
    return g != NULL && g->width >= 3u && g->height >= 3u && g->depth >= 3u &&
           g->width <= ZFL3D_MAX && g->height <= ZFL3D_MAX &&
           g->depth <= ZFL3D_MAX;
}

static float zfl3_at(const zfl_grid3d *g, const float *field,
                     int x, int y, int z)
{
    uint32_t i;
    if (x < 0 || y < 0 || z < 0 || x >= (int)g->width ||
        y >= (int)g->height || z >= (int)g->depth)
        return 0.0f;
    i = zfl3_index(g, (uint32_t)x, (uint32_t)y, (uint32_t)z);
    return g->solid[i] ? 0.0f : field[i];
}

static float zfl3_sample(const zfl_grid3d *g, const float *field,
                         float x, float y, float z)
{
    uint32_t x0, y0, z0, x1, y1, z1;
    float tx, ty, tz, c00, c10, c01, c11, c0, c1;
    if (!isfinite(x) || !isfinite(y) || !isfinite(z))
        return 0.0f;
    x = fmaxf(0.0f, fminf(x, (float)(g->width - 1u)));
    y = fmaxf(0.0f, fminf(y, (float)(g->height - 1u)));
    z = fmaxf(0.0f, fminf(z, (float)(g->depth - 1u)));
    x0 = (uint32_t)x;
    y0 = (uint32_t)y;
    z0 = (uint32_t)z;
    x1 = (x0 + 1u < g->width) ? x0 + 1u : x0;
    y1 = (y0 + 1u < g->height) ? y0 + 1u : y0;
    z1 = (z0 + 1u < g->depth) ? z0 + 1u : z0;
    tx = x - (float)x0;
    ty = y - (float)y0;
    tz = z - (float)z0;
    c00 = field[zfl3_index(g, x0, y0, z0)] * (1.0f - tx) +
          field[zfl3_index(g, x1, y0, z0)] * tx;
    c10 = field[zfl3_index(g, x0, y1, z0)] * (1.0f - tx) +
          field[zfl3_index(g, x1, y1, z0)] * tx;
    c01 = field[zfl3_index(g, x0, y0, z1)] * (1.0f - tx) +
          field[zfl3_index(g, x1, y0, z1)] * tx;
    c11 = field[zfl3_index(g, x0, y1, z1)] * (1.0f - tx) +
          field[zfl3_index(g, x1, y1, z1)] * tx;
    c0 = c00 * (1.0f - ty) + c10 * ty;
    c1 = c01 * (1.0f - ty) + c11 * ty;
    return c0 * (1.0f - tz) + c1 * tz;
}

static void zfl3_clear_cell(zfl_grid3d *g, uint32_t i)
{
    g->u[i] = g->v[i] = g->w[i] = 0.0f;
    g->density[i] = g->temperature[i] = g->fuel[i] = 0.0f;
    g->u_next[i] = g->v_next[i] = g->w_next[i] = 0.0f;
    g->density_next[i] = g->temperature_next[i] = g->fuel_next[i] = 0.0f;
    g->pressure[i] = g->divergence[i] = 0.0f;
}

static void zfl3_clear_solids(zfl_grid3d *g)
{
    for (uint32_t i = 0u; i < g->width * g->height * g->depth; ++i)
        if (g->solid[i])
            zfl3_clear_cell(g, i);
}

static void zfl3_curl_at(const zfl_grid3d *g, int x, int y, int z,
                         float *cx, float *cy, float *cz)
{
    *cx = 0.5f * (zfl3_at(g, g->w, x, y + 1, z) -
                  zfl3_at(g, g->w, x, y - 1, z) -
                  zfl3_at(g, g->v, x, y, z + 1) +
                  zfl3_at(g, g->v, x, y, z - 1));
    *cy = 0.5f * (zfl3_at(g, g->u, x, y, z + 1) -
                  zfl3_at(g, g->u, x, y, z - 1) -
                  zfl3_at(g, g->w, x + 1, y, z) +
                  zfl3_at(g, g->w, x - 1, y, z));
    *cz = 0.5f * (zfl3_at(g, g->v, x + 1, y, z) -
                  zfl3_at(g, g->v, x - 1, y, z) -
                  zfl3_at(g, g->u, x, y + 1, z) +
                  zfl3_at(g, g->u, x, y - 1, z));
}

static float zfl3_curl_norm(const zfl_grid3d *g, int x, int y, int z)
{
    float cx, cy, cz;
    zfl3_curl_at(g, x, y, z, &cx, &cy, &cz);
    return sqrtf(cx * cx + cy * cy + cz * cz);
}

int zfl_init3d(zfl_grid3d *g, uint32_t width, uint32_t height, uint32_t depth)
{
    if (g == NULL)
        return ZFL_ERR_ARGS;
    if (width < 3u || height < 3u || depth < 3u || width > ZFL3D_MAX ||
        height > ZFL3D_MAX || depth > ZFL3D_MAX)
        return ZFL_ERR_BOUNDS;
    memset(g, 0, sizeof *g);
    g->width = width;
    g->height = height;
    g->depth = depth;
    g->pressure_iterations = 32u;
    g->buoyancy_alpha = 0.015f;
    g->buoyancy_beta = 0.12f;
    g->vorticity = 1.4f;
    g->density_dissipation = 0.01f;
    g->cooling = 0.008f;
    return ZFL_OK;
}

int zfl_set_solid3d(zfl_grid3d *g, uint32_t x, uint32_t y, uint32_t z,
                    int solid)
{
    uint32_t i;
    if (!zfl3_valid(g))
        return ZFL_ERR_ARGS;
    if (x >= g->width || y >= g->height || z >= g->depth)
        return ZFL_ERR_BOUNDS;
    i = zfl3_index(g, x, y, z);
    g->solid[i] = (solid != 0) ? 1u : 0u;
    zfl3_clear_cell(g, i);
    return ZFL_OK;
}

float zfl_sample_density3d(const zfl_grid3d *g, float x, float y, float z)
{
    return zfl3_valid(g) ? zfl3_sample(g, g->density, x, y, z) : 0.0f;
}

void zfl_sample_velocity3d(const zfl_grid3d *g, float x, float y, float z,
                           float *out_u, float *out_v, float *out_w)
{
    if (out_u == NULL || out_v == NULL || out_w == NULL)
        return;
    if (!zfl3_valid(g)) {
        *out_u = *out_v = *out_w = 0.0f;
        return;
    }
    *out_u = zfl3_sample(g, g->u, x, y, z);
    *out_v = zfl3_sample(g, g->v, x, y, z);
    *out_w = zfl3_sample(g, g->w, x, y, z);
}

static void zfl3_advect_velocity(zfl_grid3d *g, float dt)
{
    for (uint32_t z = 0u; z < g->depth; ++z)
        for (uint32_t y = 0u; y < g->height; ++y)
            for (uint32_t x = 0u; x < g->width; ++x) {
                uint32_t i = zfl3_index(g, x, y, z);
                int ix = (int)x, iy = (int)y, iz = (int)z;
                float px, py, pz, u, v, w, cx, cy, cz, gx, gy, gz;
                float norm, nx, ny, nz, fx, fy, fz, buoyancy;
                if (g->solid[i])
                    continue;
                px = (float)x - dt * g->u[i];
                py = (float)y - dt * g->v[i];
                pz = (float)z - dt * g->w[i];
                u = zfl3_sample(g, g->u, px, py, pz);
                v = zfl3_sample(g, g->v, px, py, pz);
                w = zfl3_sample(g, g->w, px, py, pz);
                zfl3_curl_at(g, ix, iy, iz, &cx, &cy, &cz);
                gx = 0.5f * (zfl3_curl_norm(g, ix + 1, iy, iz) -
                             zfl3_curl_norm(g, ix - 1, iy, iz));
                gy = 0.5f * (zfl3_curl_norm(g, ix, iy + 1, iz) -
                             zfl3_curl_norm(g, ix, iy - 1, iz));
                gz = 0.5f * (zfl3_curl_norm(g, ix, iy, iz + 1) -
                             zfl3_curl_norm(g, ix, iy, iz - 1));
                norm = sqrtf(gx * gx + gy * gy + gz * gz + 1.0e-20f);
                nx = gx / norm;
                ny = gy / norm;
                nz = gz / norm;
                fx = ny * cz - nz * cy;
                fy = nz * cx - nx * cz;
                fz = nx * cy - ny * cx;
                buoyancy = g->buoyancy_alpha * g->density[i] -
                           g->buoyancy_beta *
                               (g->temperature[i] - g->ambient_temperature);
                g->u_next[i] = u + dt * g->vorticity * fx;
                g->v_next[i] = v + dt * (g->vorticity * fy - buoyancy);
                g->w_next[i] = w + dt * g->vorticity * fz;
            }
}

static float zfl3_cell_divergence(const zfl_grid3d *g, uint32_t x, uint32_t y,
                                  uint32_t z)
{
    int ix = (int)x, iy = (int)y, iz = (int)z;
    return zfl3_at(g, g->u, ix + 1, iy, iz) - zfl3_at(g, g->u, ix, iy, iz) +
           zfl3_at(g, g->v, ix, iy + 1, iz) - zfl3_at(g, g->v, ix, iy, iz) +
           zfl3_at(g, g->w, ix, iy, iz + 1) - zfl3_at(g, g->w, ix, iy, iz);
}

/* A missing neighbour mirrors the center pressure, cancelling its
 * contribution to both the sum and the diagonal of the Laplacian. */
static void zfl3_relax(zfl_grid3d *g, uint32_t x, uint32_t y, uint32_t z)
{
    uint32_t i = zfl3_index(g, x, y, z);
    float sum = 0.0f;
    unsigned count = 0u;
    if (g->solid[i])
        return;
    if (x > 0u && !g->solid[i - 1u]) {
        sum += g->pressure[i - 1u];
        ++count;
    }
    if (x + 1u < g->width && !g->solid[i + 1u]) {
        sum += g->pressure[i + 1u];
        ++count;
    }
    if (y > 0u && !g->solid[i - g->width]) {
        sum += g->pressure[i - g->width];
        ++count;
    }
    if (y + 1u < g->height && !g->solid[i + g->width]) {
        sum += g->pressure[i + g->width];
        ++count;
    }
    if (z > 0u && !g->solid[i - g->width * g->height]) {
        sum += g->pressure[i - g->width * g->height];
        ++count;
    }
    if (z + 1u < g->depth && !g->solid[i + g->width * g->height]) {
        sum += g->pressure[i + g->width * g->height];
        ++count;
    }
    if (count != 0u)
        g->pressure[i] += 1.5f *
            ((sum - g->divergence[i]) / (float)count - g->pressure[i]);
}

/* Each component stores the face toward the preceding cell. A zero
 * gradient leaves wall faces at zero during pressure correction. */
static void zfl3_faces(zfl_grid3d *g, uint32_t x, uint32_t y, uint32_t z,
                       int correct)
{
    uint32_t i = zfl3_index(g, x, y, z);
    if (g->solid[i])
        return;
    if (x == 0u || g->solid[i - 1u])
        g->u[i] = 0.0f;
    else if (correct)
        g->u[i] -= g->pressure[i] - g->pressure[i - 1u];
    if (y == 0u || g->solid[i - g->width])
        g->v[i] = 0.0f;
    else if (correct)
        g->v[i] -= g->pressure[i] - g->pressure[i - g->width];
    if (z == 0u || g->solid[i - g->width * g->height])
        g->w[i] = 0.0f;
    else if (correct)
        g->w[i] -= g->pressure[i] - g->pressure[i - g->width * g->height];
}

int zfl_project3d(zfl_grid3d *g)
{
    if (!zfl3_valid(g))
        return ZFL_ERR_BOUNDS;
    if (g->pressure_iterations == 0u)
        return ZFL_ERR_ARGS;
    for (uint32_t z = 0u; z < g->depth; ++z)
        for (uint32_t y = 0u; y < g->height; ++y)
            for (uint32_t x = 0u; x < g->width; ++x) {
                uint32_t i = zfl3_index(g, x, y, z);
                zfl3_faces(g, x, y, z, 0);
                g->divergence[i] = g->solid[i] ? 0.0f :
                                   zfl3_cell_divergence(g, x, y, z);
            }
    memset(g->pressure, 0, sizeof g->pressure);
    for (uint32_t pass = 0u; pass < g->pressure_iterations; ++pass)
        for (uint32_t z = 0u; z < g->depth; ++z)
            for (uint32_t y = 0u; y < g->height; ++y)
                for (uint32_t x = 0u; x < g->width; ++x)
                    zfl3_relax(g, x, y, z);
    for (uint32_t z = 0u; z < g->depth; ++z)
        for (uint32_t y = 0u; y < g->height; ++y)
            for (uint32_t x = 0u; x < g->width; ++x)
                zfl3_faces(g, x, y, z, 1);
    zfl3_clear_solids(g);
    return ZFL_OK;
}

static void zfl3_advect_scalars(zfl_grid3d *g, float dt)
{
    for (uint32_t z = 0u; z < g->depth; ++z)
        for (uint32_t y = 0u; y < g->height; ++y)
            for (uint32_t x = 0u; x < g->width; ++x) {
                uint32_t i = zfl3_index(g, x, y, z);
                float px, py, pz, temperature;
                if (g->solid[i])
                    continue;
                px = (float)x - dt * g->u[i];
                py = (float)y - dt * g->v[i];
                pz = (float)z - dt * g->w[i];
                g->density_next[i] = zfl3_sample(g, g->density, px, py, pz) /
                                     (1.0f + dt * g->density_dissipation);
                temperature = zfl3_sample(g, g->temperature, px, py, pz);
                g->temperature_next[i] = g->ambient_temperature +
                    (temperature - g->ambient_temperature) /
                        (1.0f + dt * g->cooling);
                g->fuel_next[i] = zfl3_sample(g, g->fuel, px, py, pz);
            }
}

static int zfl3_finite_fields(const zfl_grid3d *g)
{
    for (uint32_t i = 0u; i < g->width * g->height * g->depth; ++i)
        if (!isfinite(g->u[i]) || !isfinite(g->v[i]) || !isfinite(g->w[i]) ||
            !isfinite(g->density[i]) || !isfinite(g->temperature[i]) ||
            !isfinite(g->fuel[i]))
            return 0;
    return 1;
}

int zfl_step3d(zfl_grid3d *g, float dt)
{
    if (!zfl3_valid(g))
        return ZFL_ERR_BOUNDS;
    if (!isfinite(dt) || dt <= 0.0f || g->pressure_iterations == 0u ||
        !isfinite(g->density_dissipation) || g->density_dissipation < 0.0f ||
        !isfinite(g->cooling) || g->cooling < 0.0f ||
        !isfinite(g->ambient_temperature) || !isfinite(g->buoyancy_alpha) ||
        !isfinite(g->buoyancy_beta) || !isfinite(g->vorticity) ||
        !zfl3_finite_fields(g))
        return ZFL_ERR_ARGS;
    zfl3_advect_velocity(g, dt);
    memcpy(g->u, g->u_next, sizeof g->u);
    memcpy(g->v, g->v_next, sizeof g->v);
    memcpy(g->w, g->w_next, sizeof g->w);
    if (zfl_project3d(g) != ZFL_OK)
        return ZFL_ERR_ARGS;
    zfl3_advect_scalars(g, dt);
    memcpy(g->density, g->density_next, sizeof g->density);
    memcpy(g->temperature, g->temperature_next, sizeof g->temperature);
    memcpy(g->fuel, g->fuel_next, sizeof g->fuel);
    zfl3_clear_solids(g);
    return ZFL_OK;
}

float zfl_divergence3d(const zfl_grid3d *g)
{
    float sum = 0.0f;
    if (!zfl3_valid(g))
        return 0.0f;
    for (uint32_t z = 0u; z < g->depth; ++z)
        for (uint32_t y = 0u; y < g->height; ++y)
            for (uint32_t x = 0u; x < g->width; ++x) {
                uint32_t i = zfl3_index(g, x, y, z);
                float d = g->solid[i] ? 0.0f : zfl3_cell_divergence(g, x, y, z);
                sum += d * d;
            }
    return sqrtf(sum);
}
