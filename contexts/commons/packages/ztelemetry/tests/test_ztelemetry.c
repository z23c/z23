/* SPDX-License-Identifier: Apache-2.0 */
#include "ztelemetry/ztelemetry.h"
#include <assert.h>
#include <math.h>
#include <string.h>

static void reference(ztlm_ring *r, uint64_t *v, size_t n)
{
    uint64_t sorted[103];
    size_t hitches = 0;
    for (size_t i = 0; i < n; ++i) {
        hitches += v[i] > 20;
        size_t j = i;
        while (j && sorted[j - 1] > v[i]) {
            sorted[j] = sorted[j - 1];
            --j;
        }
        sorted[j] = v[i];
    }
    ztlm_summary s;
    assert(ztlm_summarize(r, 20, &s));
    assert(s.count == n && s.hitches == hitches);
    assert(s.p50 == sorted[(50 * n - 1) / 100]);
    assert(s.p95 == sorted[(95 * n - 1) / 100]);
    assert(s.p99 == sorted[(99 * n - 1) / 100]);
    assert(s.max == sorted[n - 1]);
    assert(s.latest.elapsed_us == v[n - 1]);
}

static void windows(void)
{
    ztlm_frame slots[103];
    ztlm_ring r;
    uint64_t v[320];
    assert(ztlm_init(&r, slots, 103));
    for (size_t i = 0; i < 320; ++i) {
        v[i] = i % 47 == 0 ? UINT64_MAX : i * 37 % 61;
        ztlm_pass p = { .cpu_us = v[i] };
        assert(ztlm_record(&r, &p, 1));
        size_t n = i < 103 ? i + 1 : 103;
        reference(&r, v + i + 1 - n, n);
    }
}

static void frames(void)
{
    ztlm_frame f;
    ztlm_ring r;
    ztlm_summary s;
    ztlm_pass p[] = { { 10, 2, 3, 4, 5, 6 }, { 8, 17, 1, 2, 3, 4 } };
    assert(!ztlm_init(&r, &f, 0));
    assert(ztlm_init(&r, &f, 1));
    assert(!ztlm_summarize(&r, 0, &s));
    assert(!ztlm_record(&r, p, 0));
    assert(!ztlm_record(&r, NULL, 1));
    assert(!ztlm_record(&r, p, ZTLM_MAX_PASSES + 1));
    assert(ztlm_record(&r, p, 2));
    assert(f.bound == ZTLM_GPU && f.elapsed_us == 19);
    assert(f.passes[1].gpu_us == 17 && f.total.cpu_us == 18);
    assert(f.total.draw_calls == 4 && f.total.visible_instances == 6);
    assert(f.total.triangles == 8 && f.total.streaming_wait_us == 10);
    p[1].triangles = UINT64_MAX;
    assert(!ztlm_record(&r, p, 2));
    assert(f.total.triangles == 8);
    assert(ztlm_record(&r, p, 1));
    assert(f.bound == ZTLM_CPU);
    p[0].gpu_us = 10;
    assert(ztlm_record(&r, p, 1));
    assert(f.bound == ZTLM_BALANCED);
}

static void reports(void)
{
    ztlm_frame f;
    ztlm_ring r;
    ztlm_summary s;
    ztlm_pass p = { 1, 2, 3, 4, 5, 6 };
    assert(ztlm_init(&r, &f, 1));
    assert(ztlm_record(&r, &p, 1));
    assert(ztlm_summarize(&r, 2, &s));
    char buf[640];
    size_t n = ztlm_report(&s, NULL, 0);
    assert(n && n < sizeof buf);
    assert(ztlm_report(&s, buf, n + 1) == n);
    assert(strlen(buf) == n && buf[n - 1] == '}');
    assert(strstr(buf, "\"bound\":\"gpu\""));
    assert(!ztlm_report(&s, buf, n) && !buf[0]);
    uint64_t digest = ztlm_digest(&s);
    assert(digest && digest == ztlm_digest(&s));
    s.hitches = 1;
    assert(ztlm_digest(&s) != digest);
    s.latest.bound = (ztlm_bound)99;
    assert(!ztlm_report(&s, buf, sizeof buf));
    assert(!ztlm_digest(&s));
}

static void budgets(void)
{
    ztlm_ledger l = {0};
    ztlm_meter *t = &l.total[ZTLM_VRAM];
    ztlm_meter *c = &l.category[ZTLM_VRAM][ZTLM_TEXTURES];
    t->budget_bytes = 10;
    c->budget_bytes = 8;
    assert(ztlm_add(&l, ZTLM_VRAM, ZTLM_TEXTURES, 9));
    assert(c->breached && !t->breached);
    assert(ztlm_add(&l, ZTLM_VRAM, ZTLM_GEOMETRY, UINT64_MAX - 9));
    assert(t->breached && t->used_bytes == UINT64_MAX);
    assert(!ztlm_add(&l, ZTLM_VRAM, ZTLM_TEXTURES, 1));
    assert(!ztlm_sub(&l, ZTLM_VRAM, ZTLM_TEXTURES, 10));
    assert(c->used_bytes == 9 && t->used_bytes == UINT64_MAX);
    assert(ztlm_sub(&l, ZTLM_VRAM, ZTLM_GEOMETRY, UINT64_MAX - 9));
    assert(ztlm_sub(&l, ZTLM_VRAM, ZTLM_TEXTURES, 1));
    assert(!c->breached && c->peak_bytes == 9 && c->used_bytes == 8);
    assert(!t->breached && t->peak_bytes == UINT64_MAX && t->used_bytes == 8);
    assert(!ztlm_add(&l, ZTLM_POOLS, ZTLM_GEOMETRY, 1));
    assert(!ztlm_sub(&l, ZTLM_RAM, ZTLM_CATEGORIES, 1));
    assert(l.total[ZTLM_RAM].used_bytes == 0);
}

static void clips(void)
{
    ztlm_registry reg;
    ztlm_slot slots[2];
    ztlm_handle skeleton, clip, replacement;
    ztlm_resource sk = { .kind = ZTLM_SKELETON, .joint_count = 12 };
    assert(ztlm_registry_init(&reg, slots, 2));
    assert(ztlm_insert(&reg, &sk, &skeleton));
    ztlm_resource c = { .kind = ZTLM_CLIP, .clip = { 1, 13, skeleton } };
    assert(!ztlm_insert(&reg, &c, &clip));
    c.clip.joint_count = 12;
    c.clip.duration_s = NAN;
    assert(!ztlm_insert(&reg, &c, &clip));
    c.clip.duration_s = 0.25;
    assert(ztlm_insert(&reg, &c, &clip));
    assert(!ztlm_insert(&reg, &sk, &replacement));
    assert(!ztlm_remove(&reg, skeleton));
    assert(ztlm_lookup(&reg, clip)->clip.duration_s == 0.25);
    assert(ztlm_remove(&reg, clip));
    assert(ztlm_remove(&reg, skeleton));
    assert(!ztlm_insert(&reg, &c, &clip));
    assert(ztlm_insert(&reg, &sk, &replacement));
    assert(replacement.index == skeleton.index);
    assert(!ztlm_lookup(&reg, skeleton));
    assert(!ztlm_remove(&reg, skeleton));
    assert(!ztlm_insert(&reg, &c, &clip));
}

static void materials(void)
{
    ztlm_registry reg;
    ztlm_slot slots[2];
    ztlm_handle morph, binding;
    ztlm_resource m = { .kind = ZTLM_MORPH, .target_count = 3 };
    assert(ztlm_registry_init(&reg, slots, 2));
    slots[0].generation = UINT32_MAX;
    assert(ztlm_insert(&reg, &m, &morph));
    ztlm_resource b = { .kind = ZTLM_MATERIAL, .binding = { 7, morph } };
    ztlm_resource c = { .kind = ZTLM_CLIP, .clip = { 1, 3, morph } };
    assert(!ztlm_insert(&reg, &c, &binding));
    assert(ztlm_insert(&reg, &b, &binding));
    assert(!ztlm_remove(&reg, morph));
    assert(ztlm_remove(&reg, binding));
    assert(ztlm_remove(&reg, morph));
    assert(!ztlm_lookup(&reg, morph));
    assert(!ztlm_insert(&reg, &b, &binding));
    assert(ztlm_insert(&reg, &m, &binding));
    assert(binding.index == 1);
}

int main(void)
{
    windows();
    frames();
    reports();
    budgets();
    clips();
    materials();
    return 0;
}
