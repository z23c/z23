/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zr_reservoir_valid(const zrtgi_reservoir *r)
{
    if (r->weight_sum == 0) return r->target == 0;
    return r->count && r->weight_sum > 0 && isfinite(r->weight_sum) &&
           r->target > 0 && zr_bounded(r->target) && zr_sample(&r->sample) &&
           isfinite(r->weight_sum / r->target / r->count);
}

static bool valid_draw(const zrtgi_sample *s, float target, double weight)
{
    if (weight == 0) return target == 0;
    return s && weight > 0 && isfinite(weight) && target > 0 &&
           zr_bounded(target) && zr_sample(s);
}

bool zrtgi_reservoir_update(zrtgi_reservoir *r, const zrtgi_sample *sample,
                            float target, double weight, uint32_t count, float u)
{
    if (!r || !count || count > UINT32_MAX - r->count || !(u >= 0 && u < 1) ||
        !valid_draw(sample, target, weight) || !zr_reservoir_valid(r)) return false;
    double sum = r->weight_sum + weight;
    uint32_t total = r->count + count;
    bool replace = weight > 0 && (double)u * sum < weight;
    float selected_target = replace ? target : r->target;
    if (!isfinite(sum) || (selected_target > 0 &&
        !isfinite(sum / selected_target / total))) return false;
    if (replace) {
        r->sample = *sample;
        r->target = target;
    }
    r->weight_sum = sum;
    r->count = total;
    return true;
}

double zrtgi_reservoir_weight(const zrtgi_reservoir *r)
{
    if (!r || !zr_reservoir_valid(r) || r->weight_sum == 0) return 0;
    return r->weight_sum / r->target / r->count;
}

bool zrtgi_compatible(const zrtgi_surface *a, const zrtgi_surface *b)
{
    if (!a || !b || !zr_surface(a) || !zr_surface(b) || a->depth == 0 || b->depth == 0)
        return false;
    return zr_dot(a->normal, b->normal) >= 0.9f &&
           fabsf(a->depth - b->depth) <= 0.03f * fminf(a->depth, b->depth);
}

float zr_jacobian(const zrtgi_sample *sample, zrtgi_vec3 from, zrtgi_vec3 to)
{
    zrtgi_vec3 a = zr_sub(from, sample->position), b = zr_sub(to, sample->position);
    float aa = zr_dot(a, a), bb = zr_dot(b, b);
    if (aa <= ZRTGI_EPS * ZRTGI_EPS || bb <= ZRTGI_EPS * ZRTGI_EPS) return 0;
    float old_cos = zr_dot(sample->normal, a) / sqrtf(aa);
    float new_cos = zr_dot(sample->normal, b) / sqrtf(bb);
    if (old_cos <= 0.001f || new_cos <= 0.001f) return 0;
    return (new_cos / old_cos) * (aa / bb);
}

float zrtgi_jacobian(const zrtgi_sample *sample, zrtgi_vec3 from, zrtgi_vec3 to)
{
    if (!sample || !zr_sample(sample) || !zr_vector(from) || !zr_vector(to)) return 0;
    float ratio = zr_jacobian(sample, from, to);
    return ratio > 0 ? fminf(8, fmaxf(0.125f, ratio)) : 0;
}

bool zrtgi_reproject(const zrtgi_surface *current, const zrtgi_surface *previous,
                     size_t width, size_t height, size_t pixel, size_t *match)
{
    size_t pixels;
    if (!current || !previous || !match || !zr_size(width, height, &pixels) ||
        pixel >= pixels || !zr_surface(&current[pixel])) return false;
    double x = floor((double)(pixel % width) + current[pixel].motion_x + 0.5);
    double y = floor((double)(pixel / width) + current[pixel].motion_y + 0.5);
    if (x < 0 || x >= (double)width || y < 0 || y >= (double)height) return false;
    size_t i = (size_t)y * width + (size_t)x;
    if (!zrtgi_compatible(&current[pixel], &previous[i])) return false;
    *match = i;
    return true;
}
