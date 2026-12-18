// SPDX-License-Identifier: Apache-2.0
#include "zrestir/zrestir.h"
#include <math.h>
#include <string.h>

static uint64_t mix(uint64_t x)
{
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

double zrs_random(uint64_t *state)
{
    *state += UINT64_C(0x9e3779b97f4a7c15);
    return (mix(*state) >> 11) * 0x1p-53;
}

static uint64_t fold(uint64_t h, double x)
{
    uint64_t bits;
    static_assert(sizeof bits == sizeof x);
    memcpy(&bits, &x, sizeof bits);
    return mix(h ^ bits);
}

static uint64_t vector_bits(uint64_t h, zrs_vec v)
{
    return fold(fold(fold(h, v.x), v.y), v.z);
}

uint64_t zrs_digest(const zrs_reservoir *r)
{
    uint64_t h = mix(((uint64_t)r->M << 32) | r->y.id);
    h = vector_bits(vector_bits(h, r->y.visible_pos), r->y.sample_pos);
    h = vector_bits(h, r->y.sample_normal);
    return fold(fold(fold(fold(h, r->y.radiance), r->w_sum), r->W), r->target);
}

static bool stream(zrs_reservoir *r, zrs_sample y, double w, uint32_t count, double u)
{
    double sum = r->w_sum + w;
    if (!(w >= 0) || !isfinite(sum) || count > UINT32_MAX - r->M)
        return false;
    r->M += count;
    r->w_sum = sum;
    if (u * sum >= w)
        return false;
    r->y = y;
    return true;
}

void zrs_reservoir_update(zrs_reservoir *r, zrs_sample y, double weight, double u)
{
    stream(r, y, weight, 1, u);
}

void zrs_finish(zrs_reservoir *r, double target)
{
    r->target = target > 0 && isfinite(target) ? target : 0;
    r->W = r->M && r->target ? (r->w_sum / r->M) / r->target : 0;
    if (!isfinite(r->W))
        r->W = 0;
}

static uint32_t history(const zrs_reservoir *r)
{
    return r->M > ZRS_HISTORY ? ZRS_HISTORY : r->M;
}

void zrs_reservoir_merge(zrs_reservoir *r, const zrs_reservoir *src,
                         double target, double u)
{
    uint32_t n = history(src);
    if (!n || !(target >= 0) || !isfinite(target))
        return;
    // Both candidates share the new target. Preserve the receiver's W
    // when changing normalization, and commit only an accepted stream.
    zrs_reservoir merged = *r;
    if (target != r->target)
        merged.w_sum = target * r->W * r->M;
    stream(&merged, src->y, target * src->W * n, n, u);
    if (merged.M != r->M) {
        zrs_finish(&merged, target);
        *r = merged;
    }
}

// Normalize densities before multiplying by counts.
static double balance(double own, uint32_t m, double cross, uint32_t n, double shift)
{
    if (!(own > 0))
        return 0;
    if (!shift)
        return 1;
    double scale = fmax(own, cross);
    double a = (own / scale) * m;
    return a / (a + (cross / scale) * n * shift);
}

// Balance weights partition unity pointwise. The source density at a
// receiver direction is divided by the forward solid-angle determinant.
void zrs_pair(zrs_reservoir *a, const zrs_reservoir *b, zrs_sample shifted,
              double a_at_b, double back, double b_at_a, double jacobian, double u)
{
    uint32_t n = history(b);
    if (!n || a->M > UINT32_MAX - n)
        return;
    if (!a->M) {
        // The only proposal has unit balance weight, independent of u.
        double sum = b_at_a * b->W * jacobian * n;
        if (b->target > 0 && sum > 0 && isfinite(sum)) {
            *a = (zrs_reservoir){.y = shifted, .M = n, .w_sum = sum};
            zrs_finish(a, b_at_a);
        }
        return;
    }
    double ma = balance(a->target, a->M, a_at_b, n, back);
    double mb = balance(b->target, n, b_at_a, a->M, jacobian);
    double wa = ma * a->target * a->W;
    double wb = (mb * b_at_a * b->W) * jacobian;
    double sum = (wa + wb) * (a->M + n);
    if (!isfinite(sum))
        return;
    double target = a->target;
    a->w_sum = wa;
    if (stream(a, shifted, wb, n, u))
        target = b_at_a;
    a->w_sum = sum;
    zrs_finish(a, target);
}
