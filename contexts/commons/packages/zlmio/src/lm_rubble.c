// SPDX-License-Identifier: Apache-2.0
#include "zlmi_internal.h"
#include <math.h>

static uint32_t next_word(uint64_t *state)
{
    uint64_t v = (*state += UINT64_C(0x9e3779b97f4a7c15));
    v = (v ^ (v >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    v = (v ^ (v >> 27)) * UINT64_C(0x94d049bb133111eb);
    return (uint32_t)((v ^ (v >> 31)) >> 32);
}

static float unit(uint64_t *state)
{
    return (next_word(state) >> 8) * 0x1p-24f;
}

static bool usable(const zlmi_zone *z)
{
    if (!z || !isfinite(z->spacing) || z->spacing < 0)
        return false;
    for (unsigned i = 0; i < 3; ++i)
        if (!isfinite(z->lo[i]) || !isfinite(z->hi[i]) ||
            !(z->lo[i] < z->hi[i]) ||
            !(z->lo[i] <= z->impact[i] && z->impact[i] <= z->hi[i]))
            return false;
    return true;
}

static void shape(zlmi_instance *a, uint64_t *state)
{
    static const float dimensions[4][3] = {
        {0.19f, 0.014f, 0.12f}, {0.15f, 0.095f, 0.11f},
        {0.035f, 0.022f, 0.029f}, {0.28f, 0.046f, 0.046f}
    };
    unsigned roll = next_word(state) % 100;
    a->kind = roll < 24 ? ZLMI_BROKEN_TILE : roll < 44 ? ZLMI_CONCRETE_CHUNK :
              roll < 94 ? ZLMI_GRAVEL : ZLMI_PIPE_SCRAP;
    a->weathering_seed = next_word(state);
    float size = 0.45f + unit(state);
    for (unsigned i = 0; i < 3; ++i)
        a->scale[i] = dimensions[a->kind][i] * size * (0.75f + 0.5f*unit(state));
    // Rational parametrization of the unit semicircle.
    double t = 2.0*unit(state) - 1.0;
    double square = t*t;
    a->quat[1] = (float)((1-square)/(1+square));
    a->quat[3] = (float)(2*t/(1+square));
}

static double radius(const zlmi_instance *a)
{
    double x = a->scale[0], z = a->scale[2];
    return 0.500001 * sqrt(x*x + z*z);
}

static bool place(const zlmi_zone *z, zlmi_instance *a, uint64_t *state)
{
    // Rest just above the floor. Bias three of four draws toward the fracture.
    double h = 0.5 * a->scale[1];
    a->pos[1] = nextafterf((float)(z->lo[1]+h), INFINITY);
    if (a->pos[1]-h <= z->lo[1] || a->pos[1]+h >= z->hi[1])
        return false;
    double r = radius(a);
    double weight = next_word(state)%4 ? unit(state) : 1;
    for (unsigned i = 0; i <= 2; i += 2) {
        double low = z->lo[i]+r, high = z->hi[i]-r;
        double target = low + unit(state)*(high-low);
        double center = fmin(high, fmax(low, z->impact[i]));
        double pos = center + weight*(target-center);
        if (pos < low || pos > high)
            return false;
        a->pos[i] = (float)pos;
        if (a->pos[i]-r <= z->lo[i] || a->pos[i]+r >= z->hi[i])
            return false;
    }
    return true;
}

static bool clear_space(const zlmi_instance *a, const zlmi_instance *items,
                        size_t count, double gap)
{
    double r = radius(a) + gap;
    for (size_t i = 0; i < count; ++i) {
        double x = (double)a->pos[0] - items[i].pos[0];
        double z = (double)a->pos[2] - items[i].pos[2];
        double d = r + radius(items+i);
        if (x*x + z*z < d*d)
            return false;
    }
    return true;
}

size_t zlmi_scatter(const zlmi_zone *zone, zlmi_instance *out, size_t count)
{
    if (!out || !usable(zone) || count > SIZE_MAX/sizeof *out)
        return 0;
    uint64_t state = zone->seed;
    size_t n = 0;
    unsigned misses = 0;
    while (n < count && misses < 256) {
        zlmi_instance a = {0};
        shape(&a, &state);
        if (place(zone, &a, &state) && clear_space(&a, out, n, zone->spacing)) {
            out[n++] = a;
            misses = 0;
        } else {
            ++misses;
        }
    }
    return n;
}
