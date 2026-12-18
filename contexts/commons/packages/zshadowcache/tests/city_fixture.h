/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSC_CITY_FIXTURE_H
#define ZSC_CITY_FIXTURE_H

#include <zshadowcache/zshadowcache.h>
#include <stdio.h>

#define CITY_GOLDEN_DIGEST UINT64_C(0x6d2969d26708c26f)

enum { CITY_SIDE = 16, CITY_LEVELS = 4, CITY_PAGES = 1024, CITY_BUDGET = 16,
       CITY_BUILDINGS = 64, CITY_VEHICLES = 8, CITY_SKYLINE = 16 };

#define CITY_CHECK(test) do {                                                \
    if (!(test)) {                                                          \
        fprintf(stderr, "city fixture line %d: %s\n", __LINE__, #test);        \
        return false;                                                       \
    }                                                                       \
} while (0)

typedef struct {
    zsc_cache cache;
    zrender_frustum view;
    uint64_t digest, static_tiles[CITY_PAGES], dynamic_tiles[CITY_PAGES];
    uint32_t calls, last_priority;
    bool check_order, has_priority;
} city_scene;

static uint64_t city_mix(uint64_t digest, uint32_t word)
{
    for (unsigned i = 0; i < 4; ++i) {
        digest = (digest ^ (uint8_t)word) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return digest;
}

static zsc_aabb city_box(double x, double y, double span, double height)
{
    return (zsc_aabb){{x, y, 0}, {x + span, y + span, height}};
}

static uint32_t city_priority(const city_scene *s, const zsc_job *j)
{
    zvsm_origin o = s->cache.origins[j->level];
    uint32_t x = (uint32_t)(j->x - o.x), y = (uint32_t)(j->y - o.y);
    /* The fixture frustum accepts pages reaching x = 0.25, and fully
     * contains the window along its other axes. */
    return (j->x < 0 ? CITY_PAGES : 0) + (j->level * CITY_SIDE + y) * CITY_SIDE + x;
}

static uint64_t city_tile(const city_scene *s, const zsc_job *j, zsc_state layer)
{
    double w = 1u << j->level;
    double x = j->x * w, y = j->y * w;
    uint64_t tile = 0;
    for (uint32_t i = 0; i < CITY_BUILDINGS + CITY_VEHICLES + CITY_SKYLINE; ++i) {
        const zsc_caster *caster = &s->cache.casters[i];
        const zsc_aabb *b = &caster->current;
        if (caster->active && !caster->proxy_only && caster->layer == (uint32_t)layer &&
            b->min[0] < x + w && b->max[0] > x && b->min[1] < y + w && b->max[1] > y)
            tile = city_mix(tile, i + 1);
    }
    return tile;
}

static bool city_render(void *user, const zsc_job *j)
{
    city_scene *s = user;
    CITY_CHECK(j->physical < CITY_PAGES && ++s->calls <= CITY_BUDGET);
    if (s->check_order) {
        uint32_t priority = city_priority(s, j);
        CITY_CHECK(!s->has_priority || priority > s->last_priority);
        s->last_priority = priority;
        s->has_priority = true;
    }
    if (j->dirty & ZSC_DIRTY_STATIC)
        s->static_tiles[j->physical] = city_tile(s, j, ZSC_DIRTY_STATIC);
    if (j->dirty & ZSC_DIRTY_DYNAMIC)
        s->dynamic_tiles[j->physical] = city_tile(s, j, ZSC_DIRTY_DYNAMIC);

    uint32_t words[] = {j->level, (uint32_t)j->x, (uint32_t)j->y, j->physical, j->dirty,
                        (uint32_t)s->static_tiles[j->physical],
                        (uint32_t)s->dynamic_tiles[j->physical]};
    for (unsigned i = 0; i < sizeof(words) / sizeof(words[0]); ++i)
        s->digest = city_mix(s->digest, words[i]);
    return true;
}

static bool city_frame(city_scene *s)
{
    s->calls = 0;
    CITY_CHECK(zsc_schedule_frame(&s->cache, &s->view, city_render, s));
    zsc_stats stats = s->cache.stats;
    CITY_CHECK(stats.pages_rendered == s->calls && stats.pages_rendered <= CITY_BUDGET);
    CITY_CHECK(stats.pages_reused + stats.pages_rendered + stats.pages_deferred == CITY_PAGES);
    return true;
}

static bool city_drain(city_scene *s)
{
    for (unsigned frame = 0; frame <= CITY_PAGES / CITY_BUDGET; ++frame) {
        CITY_CHECK(city_frame(s));
        if (!s->cache.stats.pages_deferred)
            return true;
        CITY_CHECK(s->calls == CITY_BUDGET);
    }
    return false;
}

static bool city_register(city_scene *s, uint32_t slot, zsc_aabb b, zsc_state layer)
{
    return zsc_invalidate_caster(&s->cache, slot, &b, layer, NULL);
}

static bool city_setup(city_scene *s)
{
    zsc_config cfg = {CITY_LEVELS, CITY_SIDE, 8, CITY_BUDGET, 0.125, 32, {0, 0, 1}};
    CITY_CHECK(zsc_init(&s->cache, &cfg));
    CITY_CHECK(zsc_update_camera(&s->cache, (zvsm_vec){0}));
    zrender_camera cam;
    const float eye[] = {0, 0, 64}, target[] = {0, 0, 0}, up[] = {0, 1, 0};
    CITY_CHECK(zrender_camera_ortho(&cam, 0.25f, 256, -256, 256, 1, 128, eye, target, up));
    CITY_CHECK(zrender_frustum_from_vp(&s->view, cam.view_proj));

    for (uint32_t i = 0; i < CITY_BUILDINGS; ++i) {
        zsc_aabb b = city_box(-7.75 + 2 * (i % 8), -7.75 + 2 * (i / 8), 0.5, 10);
        CITY_CHECK(city_register(s, i, b, ZSC_DIRTY_STATIC));
    }
    for (uint32_t i = 0; i < CITY_VEHICLES; ++i) {
        zsc_aabb b = city_box(i + 0.25, 0.25, 0.25, 1);
        CITY_CHECK(city_register(s, CITY_BUILDINGS + i, b, ZSC_DIRTY_DYNAMIC));
    }
    for (uint32_t i = 0; i < CITY_SKYLINE; ++i) {
        zsc_aabb b = city_box(104 + 2 * i, 16, 1, 20);
        CITY_CHECK(city_register(s, CITY_BUILDINGS + CITY_VEHICLES + i, b, ZSC_DIRTY_STATIC));
    }
    s->check_order = true;
    return city_drain(s);
}

static bool city_jitter(city_scene *s)
{
    for (unsigned i = 0; i < 8; ++i) {
        double x = (i & 1) ? 0.04 : -0.04;
        CITY_CHECK(zsc_update_camera(&s->cache, (zvsm_vec){x, -x, x}));
        CITY_CHECK(city_frame(s));
        CITY_CHECK(s->cache.stats.pages_rendered == 0 && s->cache.stats.cache_hit_ratio == 1.0);
    }
    return true;
}

static bool city_vehicle(city_scene *s)
{
    zsc_aabb moved = city_box(1.25, 0.25, 0.25, 1);
    uint32_t changed, exact = 0;
    CITY_CHECK(zsc_invalidate_caster(&s->cache, CITY_BUILDINGS, &moved, ZSC_DIRTY_DYNAMIC, &changed));
    for (uint32_t level = 0; level < CITY_LEVELS; ++level) {
        for (int32_t y = -8; y < 8; ++y) {
            for (int32_t x = -8; x < 8; ++x) {
                bool expected = y == 0 && (x == 0 || (level == 0 && x == 1));
                uint32_t dirty;
                const zvsm_page *mapping;
                CITY_CHECK(zsc_lookup(&s->cache, level, x, y, &dirty, &mapping) && mapping);
                CITY_CHECK(dirty == (expected ? ZSC_DIRTY_DYNAMIC : ZSC_CLEAN));
                exact += expected;
            }
        }
    }
    CITY_CHECK(changed == exact && changed <= 8);
    CITY_CHECK(city_frame(s) && s->cache.stats.pages_rendered == exact);
    CITY_CHECK(s->cache.stats.cache_hit_ratio > 0.9);
    return true;
}

static bool city_motion(city_scene *s)
{
    for (unsigned i = 1; i <= 24; ++i) {
        CITY_CHECK(zsc_update_camera(&s->cache, (zvsm_vec){i * 0.5, 0, 0}));
        CITY_CHECK(city_frame(s) && s->cache.stats.cache_hit_ratio > 0.8);
    }
    CITY_CHECK(city_drain(s));

    CITY_CHECK(zsc_update_camera(&s->cache, (zvsm_vec){19, -6, 0}));
    for (uint32_t i = 0; i < CITY_VEHICLES; ++i) {
        zsc_aabb b = city_box(12.25 + i, -3.75, 0.25, 1);
        CITY_CHECK(city_register(s, CITY_BUILDINGS + i, b, ZSC_DIRTY_DYNAMIC));
    }
    s->check_order = true;
    s->has_priority = false;
    CITY_CHECK(city_frame(s) && s->cache.stats.pages_deferred > 0);
    CITY_CHECK(city_drain(s));
    CITY_CHECK(city_frame(s) && s->cache.stats.pages_reused == CITY_PAGES);
    return true;
}

static bool city_proxies(city_scene *s)
{
    CITY_CHECK(s->cache.stats.proxy_count == CITY_SKYLINE);
    for (uint32_t i = 0; i < CITY_SKYLINE; ++i) {
        zsc_aabb b;
        uint32_t slot = CITY_BUILDINGS + CITY_VEHICLES + i;
        CITY_CHECK(zsc_proxy(&s->cache, slot, &b) == ZSC_PROXY_ONLY);
        CITY_CHECK(b.min[0] == 104 + 2 * i && b.max[2] == 20);
        s->digest = city_mix(s->digest, (uint32_t)b.min[0]);
    }
    return true;
}

static bool city_run(uint64_t *digest)
{
    city_scene s = {.digest = UINT64_C(14695981039346656037)};
    CITY_CHECK(city_setup(&s));
    s.check_order = false;
    CITY_CHECK(city_jitter(&s) && city_vehicle(&s) && city_motion(&s) && city_proxies(&s));
    *digest = s.digest;
    return true;
}
#endif
