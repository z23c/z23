/* SPDX-License-Identifier: Apache-2.0 */
#include "zplaytest/zplaytest.h"
#include <math.h>

/* Copy a preset to set device-specific memory and hitch ceilings. */
const struct zpt_profile zpt_60fps = {
    "60 FPS", 16.667f, 16.667f, 16.667f, 33.334f, 33.334f, 0, UINT64_MAX, UINT64_MAX
};
const struct zpt_profile zpt_120fps = {
    "120 FPS", 8.333f, 8.333f, 8.333f, 16.666f, 16.666f, 0, UINT64_MAX, UINT64_MAX
};

static bool valid_profile(const struct zpt_profile *p)
{
    if (!p || !p->name || !*p->name)
        return false;
    float limits[] = {p->p50_ms, p->p95_ms, p->p99_ms, p->max_ms, p->hitch_threshold_ms};
    for (size_t i = 0; i < sizeof limits / sizeof limits[0]; ++i)
        if (!isfinite(limits[i]) || limits[i] < 0)
            return false;
    return true;
}

static void sift(float *a, uint32_t i, uint32_t n)
{
    float v = a[i];
    while (i < n / 2) {
        uint32_t child = 2 * i + 1;
        if (child + 1 < n && a[child] < a[child + 1])
            ++child;
        if (a[child] <= v)
            break;
        a[i] = a[child];
        i = child;
    }
    a[i] = v;
}

static void sort_frames(float *a, uint32_t n)
{
    for (uint32_t i = n / 2; i; --i)
        sift(a, i - 1, n);
    while (n > 1) {
        float top = a[0];
        a[0] = a[--n];
        a[n] = top;
        sift(a, 0, n);
    }
}

static uint32_t violations(const struct zpt_stats *s, const struct zpt_profile *p)
{
    uint32_t flags = ZPT_PASS;
    if (s->p50_ms > p->p50_ms)
        flags |= ZPT_FAIL_P50;
    if (s->p95_ms > p->p95_ms)
        flags |= ZPT_FAIL_P95;
    if (s->p99_ms > p->p99_ms)
        flags |= ZPT_FAIL_P99;
    if (s->max_ms > p->max_ms)
        flags |= ZPT_FAIL_MAX_FRAME;
    if (s->hitch_count > p->max_hitches)
        flags |= ZPT_FAIL_HITCH_BUDGET;
    if (s->peak_ram_bytes > p->max_ram_bytes)
        flags |= ZPT_FAIL_RAM;
    if (s->peak_vram_bytes > p->max_vram_bytes)
        flags |= ZPT_FAIL_VRAM;
    return flags;
}

uint32_t zpt_budget(const struct zpt_sample *trace, uint32_t n,
                    const struct zpt_profile *p, float *scratch,
                    uint32_t capacity, struct zpt_stats *out)
{
    if (!out)
        return ZPT_FAIL_INVALID;
    *out = (struct zpt_stats){0};
    if (!trace || !n || !valid_profile(p) || !scratch || capacity < n)
        return ZPT_FAIL_INVALID;
    struct zpt_stats s = {0};
    for (uint32_t i = 0; i < n; ++i) {
        const struct zpt_sample *f = &trace[i];
        if (!isfinite(f->frame_ms))
            return ZPT_FAIL_NONFINITE;
        if (f->frame_ms < 0)
            return ZPT_FAIL_INVALID;
        scratch[i] = f->frame_ms;
        if (f->frame_ms > p->hitch_threshold_ms)
            ++s.hitch_count;
        if (f->ram_bytes > s.peak_ram_bytes)
            s.peak_ram_bytes = f->ram_bytes;
        if (f->vram_bytes > s.peak_vram_bytes)
            s.peak_vram_bytes = f->vram_bytes;
    }
    sort_frames(scratch, n);
    s.p50_ms = scratch[zprofile_rank_index(n, 50)];
    s.p95_ms = scratch[zprofile_rank_index(n, 95)];
    s.p99_ms = scratch[zprofile_rank_index(n, 99)];
    s.max_ms = scratch[n - 1];
    *out = s;
    return violations(out, p);
}
