/* SPDX-License-Identifier: Apache-2.0 */
#include "zfluid/zfluid.h"

#include <math.h>
#include <string.h>

static uint32_t zfl2_index(const zfl_grid2d *g, uint32_t x, uint32_t y)
{
    return y * g->width + x;
}

static int zfl2_valid(const zfl_grid2d *g)
{
    return g != NULL && g->width >= 3u && g->height >= 3u &&
           g->width <= ZFL2D_MAX && g->height <= ZFL2D_MAX;
}

static float zfl2_at(const zfl_grid2d *g, const float *field, int x, int y)
{
    uint32_t i;
    if (x < 0 || y < 0 || x >= (int)g->width || y >= (int)g->height)
        return 0.0f;
    i = zfl2_index(g, (uint32_t)x, (uint32_t)y);
    return g->solid[i] ? 0.0f : field[i];
}

static float zfl2_sample(const zfl_grid2d *g, const float *field,
                         float x, float y)
{
    uint32_t x0, y0, x1, y1;
    float tx, ty, a, b;
    if (!isfinite(x) || !isfinite(y))
        return 0.0f;
    x = fmaxf(0.0f, fminf(x, (float)(g->width - 1u)));
    y = fmaxf(0.0f, fminf(y, (float)(g->height - 1u)));
    x0 = (uint32_t)x;
    y0 = (uint32_t)y;
    x1 = (x0 + 1u < g->width) ? x0 + 1u : x0;
    y1 = (y0 + 1u < g->height) ? y0 + 1u : y0;
    tx = x - (float)x0;
    ty = y - (float)y0;
    a = field[zfl2_index(g, x0, y0)] * (1.0f - tx) +
        field[zfl2_index(g, x1, y0)] * tx;
    b = field[zfl2_index(g, x0, y1)] * (1.0f - tx) +
        field[zfl2_index(g, x1, y1)] * tx;
    return a * (1.0f - ty) + b * ty;
}

static void zfl2_clear_cell(zfl_grid2d *g, uint32_t i)
{
    g->u[i] = g->v[i] = 0.0f;
    g->density[i] = g->temperature[i] = g->fuel[i] = 0.0f;
    g->u_next[i] = g->v_next[i] = 0.0f;
    g->density_next[i] = g->temperature_next[i] = g->fuel_next[i] = 0.0f;
    g->pressure[i] = g->divergence[i] = 0.0f;
}

static void zfl2_clear_solids(zfl_grid2d *g)
{
    for (uint32_t i = 0u; i < g->width * g->height; ++i)
        if (g->solid[i])
            zfl2_clear_cell(g, i);
}

static float zfl2_curl_at(const zfl_grid2d *g, int x, int y)
{
    return 0.5f * (zfl2_at(g, g->v, x + 1, y) -
                   zfl2_at(g, g->v, x - 1, y) -
                   zfl2_at(g, g->u, x, y + 1) +
                   zfl2_at(g, g->u, x, y - 1));
}

int zfl_init2d(zfl_grid2d *g, uint32_t width, uint32_t height)
{
    if (g == NULL)
        return ZFL_ERR_ARGS;
    if (width < 3u || height < 3u || width > ZFL2D_MAX ||
        height > ZFL2D_MAX)
        return ZFL_ERR_BOUNDS;
    memset(g, 0, sizeof *g);
    g->width = width;
    g->height = height;
    g->pressure_iterations = 48u;
    g->buoyancy_alpha = 0.015f;
    g->buoyancy_beta = 0.12f;
    g->vorticity = 1.8f;
    g->density_dissipation = 0.01f;
    g->cooling = 0.008f;
    return ZFL_OK;
}

int zfl_set_solid2d(zfl_grid2d *g, uint32_t x, uint32_t y, int solid)
{
    uint32_t i;
    if (!zfl2_valid(g))
        return ZFL_ERR_ARGS;
    if (x >= g->width || y >= g->height)
        return ZFL_ERR_BOUNDS;
    i = zfl2_index(g, x, y);
    g->solid[i] = (solid != 0) ? 1u : 0u;
    zfl2_clear_cell(g, i);
    return ZFL_OK;
}

float zfl_sample_density2d(const zfl_grid2d *g, float x, float y)
{
    return zfl2_valid(g) ? zfl2_sample(g, g->density, x, y) : 0.0f;
}

float zfl_sample_density(const zfl_grid2d *g, float x, float y)
{
    return zfl_sample_density2d(g, x, y);
}

void zfl_sample_velocity2d(const zfl_grid2d *g, float x, float y,
                           float *out_u, float *out_v)
{
    if (out_u == NULL || out_v == NULL)
        return;
    if (!zfl2_valid(g)) {
        *out_u = *out_v = 0.0f;
        return;
    }
    *out_u = zfl2_sample(g, g->u, x, y);
    *out_v = zfl2_sample(g, g->v, x, y);
}

void zfl_sample_velocity(const zfl_grid2d *g, float x, float y,
                         float *out_u, float *out_v)
{
    zfl_sample_velocity2d(g, x, y, out_u, out_v);
}

static void zfl2_advect_velocity(zfl_grid2d *g, float dt)
{
    for (uint32_t y = 0u; y < g->height; ++y) {
        for (uint32_t x = 0u; x < g->width; ++x) {
            uint32_t i = zfl2_index(g, x, y);
            float px, py, u, v, curl, gx, gy, norm, nx, ny, buoyancy;
            if (g->solid[i])
                continue;
            px = (float)x - dt * g->u[i];
            py = (float)y - dt * g->v[i];
            u = zfl2_sample(g, g->u, px, py);
            v = zfl2_sample(g, g->v, px, py);
            curl = zfl2_curl_at(g, (int)x, (int)y);
            gx = 0.5f * (fabsf(zfl2_curl_at(g, (int)x + 1, (int)y)) -
                         fabsf(zfl2_curl_at(g, (int)x - 1, (int)y)));
            gy = 0.5f * (fabsf(zfl2_curl_at(g, (int)x, (int)y + 1)) -
                         fabsf(zfl2_curl_at(g, (int)x, (int)y - 1)));
            norm = sqrtf(gx * gx + gy * gy + 1.0e-20f);
            nx = gx / norm;
            ny = gy / norm;
            buoyancy = g->buoyancy_alpha * g->density[i] -
                       g->buoyancy_beta *
                           (g->temperature[i] - g->ambient_temperature);
            g->u_next[i] = u + dt * g->vorticity * ny * curl;
            g->v_next[i] = v - dt * (g->vorticity * nx * curl + buoyancy);
        }
    }
}

static float zfl2_cell_divergence(const zfl_grid2d *g, uint32_t x, uint32_t y)
{
    int ix = (int)x;
    int iy = (int)y;
    return zfl2_at(g, g->u, ix + 1, iy) - zfl2_at(g, g->u, ix, iy) +
           zfl2_at(g, g->v, ix, iy + 1) - zfl2_at(g, g->v, ix, iy);
}

/* A missing neighbour mirrors the center pressure, cancelling its
 * contribution to both the sum and the diagonal of the Laplacian. */
static void zfl2_relax(zfl_grid2d *g, uint32_t x, uint32_t y)
{
    uint32_t i = zfl2_index(g, x, y);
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
    if (count != 0u)
        g->pressure[i] += 1.8f *
            ((sum - g->divergence[i]) / (float)count - g->pressure[i]);
}

/* Each component stores the face toward the preceding cell. A zero
 * gradient leaves wall faces at zero during pressure correction. */
static void zfl2_faces(zfl_grid2d *g, uint32_t x, uint32_t y,
                       int correct)
{
    uint32_t i = zfl2_index(g, x, y);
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
}

int zfl_project2d(zfl_grid2d *g)
{
    if (!zfl2_valid(g))
        return ZFL_ERR_BOUNDS;
    if (g->pressure_iterations == 0u)
        return ZFL_ERR_ARGS;
    for (uint32_t y = 0u; y < g->height; ++y)
        for (uint32_t x = 0u; x < g->width; ++x) {
            uint32_t i = zfl2_index(g, x, y);
            zfl2_faces(g, x, y, 0);
            g->divergence[i] = g->solid[i] ? 0.0f :
                               zfl2_cell_divergence(g, x, y);
        }
    memset(g->pressure, 0, sizeof g->pressure);
    for (uint32_t pass = 0u; pass < g->pressure_iterations; ++pass)
        for (uint32_t y = 0u; y < g->height; ++y)
            for (uint32_t x = 0u; x < g->width; ++x)
                zfl2_relax(g, x, y);
    for (uint32_t y = 0u; y < g->height; ++y)
        for (uint32_t x = 0u; x < g->width; ++x)
            zfl2_faces(g, x, y, 1);
    zfl2_clear_solids(g);
    return ZFL_OK;
}

static void zfl2_advect_scalars(zfl_grid2d *g, float dt)
{
    for (uint32_t y = 0u; y < g->height; ++y) {
        for (uint32_t x = 0u; x < g->width; ++x) {
            uint32_t i = zfl2_index(g, x, y);
            float px, py, temperature;
            if (g->solid[i])
                continue;
            px = (float)x - dt * g->u[i];
            py = (float)y - dt * g->v[i];
            g->density_next[i] = zfl2_sample(g, g->density, px, py) /
                                 (1.0f + dt * g->density_dissipation);
            temperature = zfl2_sample(g, g->temperature, px, py);
            g->temperature_next[i] = g->ambient_temperature +
                (temperature - g->ambient_temperature) /
                    (1.0f + dt * g->cooling);
            g->fuel_next[i] = zfl2_sample(g, g->fuel, px, py);
        }
    }
}

static int zfl2_finite_fields(const zfl_grid2d *g)
{
    for (uint32_t i = 0u; i < g->width * g->height; ++i)
        if (!isfinite(g->u[i]) || !isfinite(g->v[i]) ||
            !isfinite(g->density[i]) || !isfinite(g->temperature[i]) ||
            !isfinite(g->fuel[i]))
            return 0;
    return 1;
}

int zfl_step2d(zfl_grid2d *g, float dt)
{
    if (!zfl2_valid(g))
        return ZFL_ERR_BOUNDS;
    if (!isfinite(dt) || dt <= 0.0f || g->pressure_iterations == 0u ||
        !isfinite(g->density_dissipation) || g->density_dissipation < 0.0f ||
        !isfinite(g->cooling) || g->cooling < 0.0f ||
        !isfinite(g->ambient_temperature) || !isfinite(g->buoyancy_alpha) ||
        !isfinite(g->buoyancy_beta) || !isfinite(g->vorticity) ||
        !zfl2_finite_fields(g))
        return ZFL_ERR_ARGS;
    zfl2_advect_velocity(g, dt);
    memcpy(g->u, g->u_next, sizeof g->u);
    memcpy(g->v, g->v_next, sizeof g->v);
    if (zfl_project2d(g) != ZFL_OK)
        return ZFL_ERR_ARGS;
    zfl2_advect_scalars(g, dt);
    memcpy(g->density, g->density_next, sizeof g->density);
    memcpy(g->temperature, g->temperature_next, sizeof g->temperature);
    memcpy(g->fuel, g->fuel_next, sizeof g->fuel);
    zfl2_clear_solids(g);
    return ZFL_OK;
}

int zfl_step(zfl_grid2d *g, float dt)
{
    return zfl_step2d(g, dt);
}

float zfl_divergence2d(const zfl_grid2d *g)
{
    float sum = 0.0f;
    if (!zfl2_valid(g))
        return 0.0f;
    for (uint32_t y = 0u; y < g->height; ++y)
        for (uint32_t x = 0u; x < g->width; ++x) {
            uint32_t i = zfl2_index(g, x, y);
            float d = g->solid[i] ? 0.0f : zfl2_cell_divergence(g, x, y);
            sum += d * d;
        }
    return sqrtf(sum);
}

float zfl_peak_curl2d(const zfl_grid2d *g)
{
    float peak = 0.0f;
    if (!zfl2_valid(g))
        return 0.0f;
    for (uint32_t y = 0u; y < g->height; ++y)
        for (uint32_t x = 0u; x < g->width; ++x) {
            uint32_t i = zfl2_index(g, x, y);
            float curl = g->solid[i] ? 0.0f :
                         fabsf(zfl2_curl_at(g, (int)x, (int)y));
            peak = fmaxf(peak, curl);
        }
    return peak;
}
