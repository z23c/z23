// SPDX-License-Identifier: Apache-2.0
#include "zqw_internal.h"
#include <float.h>
#include <math.h>
#include <string.h>

static_assert(sizeof(double) == sizeof(uint64_t) && DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024);

static const struct zqw_live_budget budgets[ZQW_WORLD_COUNT] = {
    [ZQW_HOUSE]      = {15000, 20000, .02, .025, .10, .05, 1,  15, .25, 4096, 2048, 3000},
    [ZQW_SWIM_HALL]  = {16000, 22000, .02, .025, .10, .05, 1,  25, .25, 6144, 3072, 4000},
    [ZQW_RAINY_CITY] = {16700, 25000, .03, .030, .10, .06, 1, 120, .25, 8192, 4096, 5000},
    [ZQW_BOWLING]    = {14000, 20000, .01, .020, .08, .04, 1,  18, .25, 3072, 1536, 3000},
    [ZQW_WILDERNESS] = {16700, 25000, .04, .040, .10, .06, 2,  65, .25, 8192, 4096, 6000},
    [ZQW_AIRPORT]    = {16700, 25000, .05, .040, .10, .06, 2, 350, .25, 12288, 6144, 7000}
};

bool zqw_live_budget_for_world(enum zqw_world world, struct zqw_live_budget *out)
{
    if (!out) return false;
    *out = (struct zqw_live_budget){0};
    if ((unsigned)world >= ZQW_WORLD_COUNT) return false;
    *out = budgets[world];
    return true;
}

static bool nonnegative(double value)
{
    return isfinite(value) && value >= 0;
}

static bool valid_budget(const struct zqw_live_budget *b)
{
    return nonnegative(b->p95_us) && nonnegative(b->p99_us) &&
           b->p95_us <= b->p99_us && nonnegative(b->max_penetration_m) &&
           nonnegative(b->max_foot_slide_m) && nonnegative(b->max_seam_hdr) &&
           nonnegative(b->max_leak_hdr) && nonnegative(b->max_lod_pop_px) &&
           nonnegative(b->min_travel_m) && nonnegative(b->max_stationary_ratio) &&
           b->max_stationary_ratio <= 1 && nonnegative(b->max_streaming_wait_us);
}

static bool valid_sample(const struct zqw_live_sample *s)
{
    for (size_t k = 0; k < 3; ++k) {
        if (!isfinite(s->pos[k]) || !isfinite(s->velocity_mps[k])) return false;
    }
    return nonnegative(s->foot_contact_err_m) && nonnegative(s->collision_penetration_m) &&
           nonnegative(s->doorway_seam_hdr) && nonnegative(s->reflection_leak_hdr) &&
           nonnegative(s->lod_pop_px) && nonnegative(s->cpu_us) && nonnegative(s->gpu_us) &&
           nonnegative(s->streaming_wait_us) && s->visible_instances <= s->resident_instances;
}

static uint64_t hash_word(uint64_t hash, uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i) {
        hash ^= word & UINT64_C(255);
        hash *= UINT64_C(1099511628211);
        word >>= 8;
    }
    return hash;
}

static uint64_t hash_values(uint64_t hash, const double *values, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        double value = values[i] == 0 ? 0 : values[i];
        uint64_t word;
        memcpy(&word, &value, sizeof word);
        hash = hash_word(hash, word);
    }
    return hash;
}

static uint64_t hash_budget(uint64_t hash, const struct zqw_live_budget *b)
{
    const double values[] = {
        b->p95_us, b->p99_us, b->max_penetration_m, b->max_foot_slide_m,
        b->max_seam_hdr, b->max_leak_hdr, b->max_lod_pop_px, b->min_travel_m,
        b->max_stationary_ratio, b->max_ram_mib, b->max_vram_mib, b->max_streaming_wait_us
    };
    return hash_values(hash, values, sizeof values / sizeof *values);
}

static uint64_t hash_sample(uint64_t hash, const struct zqw_live_sample *s)
{
    const double values[] = {
        s->grounded, s->foot_contact_err_m, s->collision_penetration_m,
        s->doorway_seam_hdr, s->reflection_leak_hdr, s->lod_pop_px,
        s->cpu_us, s->gpu_us, s->ram_mib, s->vram_mib, s->streaming_wait_us,
        s->missing_collision_tiles, s->resident_instances, s->visible_instances
    };
    hash = hash_word(hash, s->tick);
    hash = hash_values(hash, s->pos, 3);
    hash = hash_values(hash, s->velocity_mps, 3);
    return hash_values(hash, values, sizeof values / sizeof *values);
}

static double max_value(double a, double b)
{
    return a > b ? a : b;
}

static uint32_t max_count(uint32_t a, uint32_t b)
{
    return a > b ? a : b;
}

static void measure(const struct zqw_live_sample *s, const struct zqw_live_budget *b,
                    struct zqw_live_report *r)
{
    r->worst_penetration_m = max_value(r->worst_penetration_m, s->collision_penetration_m);
    if (s->grounded)
        r->worst_foot_slide_m = max_value(r->worst_foot_slide_m, s->foot_contact_err_m);
    r->worst_seam_hdr = max_value(r->worst_seam_hdr, s->doorway_seam_hdr);
    r->worst_leak_hdr = max_value(r->worst_leak_hdr, s->reflection_leak_hdr);
    r->worst_lod_pop_px = max_value(r->worst_lod_pop_px, s->lod_pop_px);
    r->peak_streaming_wait_us = max_value(r->peak_streaming_wait_us, s->streaming_wait_us);
    r->streaming_stalls += s->streaming_wait_us > b->max_streaming_wait_us;
    r->missing_collision_tiles += s->missing_collision_tiles;
    r->peak_ram_mib = max_count(r->peak_ram_mib, s->ram_mib);
    r->peak_vram_mib = max_count(r->peak_vram_mib, s->vram_mib);
    r->peak_resident_instances = max_count(r->peak_resident_instances, s->resident_instances);
    r->peak_visible_instances = max_count(r->peak_visible_instances, s->visible_instances);
}

static double distance(const double a[3], const double b[3])
{
    const double x = a[0] - b[0], y = a[1] - b[1], z = a[2] - b[2];
    if (!isfinite(x) || !isfinite(y) || !isfinite(z)) return INFINITY;
    const double horizontal = zqw_length(x, z);
    if (!isfinite(horizontal)) return INFINITY;
    return zqw_length(horizontal, y);
}

// Restore the heap below root using only the caller's array.
static void sift(double *values, size_t size, size_t root)
{
    const double top = values[root];
    while (root < size / 2) {
        size_t child = 2 * root + 1;
        if (child + 1 < size && values[child] < values[child + 1]) ++child;
        if (top >= values[child]) break;
        values[root] = values[child];
        root = child;
    }
    values[root] = top;
}

static void percentiles(double *values, size_t count, double *p50, double *p95, double *p99)
{
    for (size_t i = count / 2; i > 0; --i) sift(values, count, i - 1);
    for (size_t i = count - 1; i > 0; --i) {
        const double top = values[0];
        values[0] = values[i];
        values[i] = top;
        sift(values, i, 0);
    }
    *p50 = values[(50 * count - 1) / 100];
    *p95 = values[(95 * count - 1) / 100];
    *p99 = values[(99 * count - 1) / 100];
}

static void timing(const struct zqw_live_sample *s, size_t count, struct zqw_live_report *r)
{
    double values[ZQW_LIVE_MAX_SAMPLES];
    for (size_t i = 0; i < count; ++i) values[i] = s[i].cpu_us;
    percentiles(values, count, &r->cpu_p50_us, &r->cpu_p95_us, &r->cpu_p99_us);
    for (size_t i = 0; i < count; ++i) values[i] = s[i].gpu_us;
    percentiles(values, count, &r->gpu_p50_us, &r->gpu_p95_us, &r->gpu_p99_us);
    for (size_t i = 0; i < count; ++i) values[i] = max_value(s[i].cpu_us, s[i].gpu_us);
    percentiles(values, count, &r->p50_us, &r->p95_us, &r->p99_us);
}

static unsigned faults(const struct zqw_live_report *r, const struct zqw_live_budget *b)
{
    unsigned mask = 0;
    if (r->total_travel_m < b->min_travel_m || r->stationary_ratio > b->max_stationary_ratio)
        mask |= ZQW_LIVE_TRAVEL;
    if (r->worst_penetration_m > b->max_penetration_m) mask |= ZQW_LIVE_PENETRATION;
    if (r->worst_foot_slide_m > b->max_foot_slide_m) mask |= ZQW_LIVE_FOOT_SLIDE;
    if (r->worst_seam_hdr > b->max_seam_hdr) mask |= ZQW_LIVE_SEAM;
    if (r->worst_leak_hdr > b->max_leak_hdr) mask |= ZQW_LIVE_REFLECTION;
    if (r->worst_lod_pop_px > b->max_lod_pop_px) mask |= ZQW_LIVE_LOD;
    if (r->p95_us > b->p95_us || r->p99_us > b->p99_us) mask |= ZQW_LIVE_FRAME_TIME;
    if (r->streaming_stalls) mask |= ZQW_LIVE_STREAMING;
    if (r->missing_collision_tiles) mask |= ZQW_LIVE_MISSING_COLLISION;
    if (r->peak_ram_mib > b->max_ram_mib) mask |= ZQW_LIVE_RAM;
    if (r->peak_vram_mib > b->max_vram_mib) mask |= ZQW_LIVE_VRAM;
    return mask;
}

static bool accumulate(const struct zqw_live_sample *samples, size_t count,
                       const struct zqw_live_budget *budget, struct zqw_live_report *r)
{
    size_t stationary = 0;
    for (size_t i = 0; i < count; ++i) {
        const struct zqw_live_sample *s = &samples[i];
        if (!valid_sample(s)) return false;
        if (i > 0) {
            double step = distance(s[-1].pos, s->pos);
            r->total_travel_m += step;
            if (!isfinite(r->total_travel_m)) return false;
            stationary += step <= .001;
        }
        measure(s, budget, r);
        r->digest = hash_sample(r->digest, s);
    }
    r->stationary_ratio = count > 1 ? (double)stationary / (double)(count - 1) : 1;
    return true;
}

bool zqw_evaluate_live(enum zqw_world world, const struct zqw_live_sample *samples,
                       size_t count, const struct zqw_live_budget *budget,
                       struct zqw_live_report *out)
{
    if (!out) return false;
    struct zqw_live_report r = {0};
    // Clear only after reading inputs, even on a rejected capture.
    if (samples && budget && (unsigned)world < ZQW_WORLD_COUNT &&
        count > 0 && count <= ZQW_LIVE_MAX_SAMPLES && valid_budget(budget)) {
        r.digest = hash_word(UINT64_C(14695981039346656037), (unsigned)world);
        r.digest = hash_budget(hash_word(r.digest, count), budget);
        if (accumulate(samples, count, budget, &r)) {
            timing(samples, count, &r);
            r.fault_mask = faults(&r, budget);
            r.passed = r.fault_mask == 0;
            *out = r;
            return true;
        }
    }
    memset(out, 0, sizeof *out);
    return false;
}
