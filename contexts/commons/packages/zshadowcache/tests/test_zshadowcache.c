/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "city_fixture.h"

#include <inttypes.h>
#include <math.h>

static bool accept(void *user, const zsc_job *job)
{
    (void)user;
    (void)job;
    return true;
}

static bool reject(void *user, const zsc_job *job)
{
    *(zsc_job *)user = *job;
    return false;
}

static bool retry(void *user, const zsc_job *job)
{
    const zsc_job *old = user;
    return old->x == job->x && old->y == job->y && old->physical == job->physical &&
           old->dirty == job->dirty && old->level == job->level;
}

static bool test_failure(void)
{
    zsc_cache c;
    zsc_config cfg = {1, 4, 8, 1, 0.125, 32, {0, 0, 1}};
    CITY_CHECK(zsc_init(&c, &cfg) && zsc_update_camera(&c, (zvsm_vec){0}));
    zsc_job failed;
    CITY_CHECK(!zsc_schedule_frame(&c, NULL, reject, &failed));
    CITY_CHECK(c.stats.pages_rendered == 0 && c.stats.pages_deferred == 16);
    CITY_CHECK(zsc_schedule_frame(&c, NULL, retry, &failed));
    CITY_CHECK(c.stats.pages_rendered == 1 && c.stats.pages_deferred == 15);
    return true;
}

static bool test_scroll(void)
{
    zsc_cache c;
    zsc_config cfg = {1, 4, 8, 16, 0.125, 32, {0, 0, 1}};
    CITY_CHECK(zsc_init(&c, &cfg) && zsc_update_camera(&c, (zvsm_vec){0}));
    CITY_CHECK(zsc_schedule_frame(&c, NULL, accept, NULL));
    uint32_t dirty;
    const zvsm_page *anchor;
    CITY_CHECK(zsc_lookup(&c, 0, 0, 0, &dirty, &anchor) && anchor && !dirty);
    uint32_t physical = anchor->physical;
    CITY_CHECK(zsc_update_camera(&c, (zvsm_vec){-1, 1, 0}));
    CITY_CHECK(zsc_lookup(&c, 0, 0, 0, &dirty, &anchor) && anchor && !dirty);
    CITY_CHECK(anchor->physical == physical);
    CITY_CHECK(zsc_schedule_frame(&c, NULL, accept, NULL));
    CITY_CHECK(c.stats.pages_rendered == 7 && c.stats.pages_reused == 9);
    CITY_CHECK(zsc_update_camera(&c, (zvsm_vec){-2147483646.0, 0, 0}));
    CITY_CHECK(zsc_update_camera(&c, (zvsm_vec){2147483646.0, 0, 0}));
    CITY_CHECK(zsc_schedule_frame(&c, NULL, accept, NULL));
    CITY_CHECK(c.stats.pages_rendered == 16);
    return true;
}

static bool test_texel_jitter(void)
{
    zsc_cache c;
    zsc_config cfg = {2, 4, 8, 32, 0.125, 32, {0, 0, 1}};
    CITY_CHECK(zsc_init(&c, &cfg) && zsc_update_camera(&c, (zvsm_vec){0}));
    CITY_CHECK(zsc_schedule_frame(&c, NULL, accept, NULL));
    CITY_CHECK(c.stats.pages_rendered == 32);

    /* Cross a 0.125-unit texel while staying in the same 1-unit page. */
    CITY_CHECK(zsc_update_camera(&c, (zvsm_vec){0.1875, 0, 0}));
    CITY_CHECK(zsc_schedule_frame(&c, NULL, accept, NULL));
    CITY_CHECK(c.stats.pages_rendered == 0 && c.stats.cache_hit_ratio == 1.0);
    return true;
}

static bool test_layer_and_proxy(void)
{
    zsc_cache c;
    zsc_config cfg = {1, 4, 8, 16, 0.125, 32, {0, 0, 1}};
    CITY_CHECK(zsc_init(&c, &cfg) && zsc_update_camera(&c, (zvsm_vec){0}));
    CITY_CHECK(zsc_schedule_frame(&c, NULL, accept, NULL));
    zsc_aabb bounds = city_box(0.25, 0.25, 0.75, 3);
    uint32_t n, dirty;
    const zvsm_page *page;
    CITY_CHECK(zsc_invalidate_caster(&c, 0, &bounds, ZSC_DIRTY_STATIC, &n) && n == 1);
    CITY_CHECK(zsc_lookup(&c, 0, 0, 0, &dirty, &page) && dirty == ZSC_DIRTY_STATIC);
    CITY_CHECK(zsc_lookup(&c, 0, 1, 0, &dirty, &page) && dirty == ZSC_CLEAN);
    CITY_CHECK(zsc_update_camera(&c, (zvsm_vec){10, 0, 0}));
    CITY_CHECK(zsc_schedule_frame(&c, NULL, accept, NULL));
    CITY_CHECK(zsc_proxy(&c, 0, NULL) == ZSC_PROXY_ONLY);
    CITY_CHECK(zsc_update_camera(&c, (zvsm_vec){0, 0, 0}));
    CITY_CHECK(zsc_schedule_frame(&c, NULL, accept, NULL));
    CITY_CHECK(zsc_proxy(&c, 0, NULL) == ZSC_CLEAN);
    CITY_CHECK(zsc_invalidate_caster(&c, 0, NULL, ZSC_DIRTY_STATIC, &n) && n == 1);

    zlg_light light = {.type = ZLG_POINT, .range = 1};
    CITY_CHECK(zsc_local_caster(&light, &bounds));
    light.position.x = 10;
    CITY_CHECK(!zsc_local_caster(&light, &bounds));
    light.type = ZLG_TUBE;
    CITY_CHECK(zsc_local_caster(&light, &bounds));
    return true;
}

static bool test_largest_cascade_proxy_boundary(void)
{
    zsc_cache c;
    zsc_config cfg = {2, 4, 8, 32, 0.125, 32, {0, 0, 1}};
    CITY_CHECK(zsc_init(&c, &cfg) && zsc_update_camera(&c, (zvsm_vec){0}));

    /* The finest window ends at x = 2 and the largest at x = 4. */
    const struct { double x; zsc_state expected; } cases[] = {
        {3, ZSC_CLEAN},
        {nextafter(4, 0), ZSC_CLEAN},
        {4, ZSC_PROXY_ONLY},
        {nextafter(4, INFINITY), ZSC_PROXY_ONLY}
    };
    for (uint32_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        zsc_aabb bounds = city_box(cases[i].x, 0.25, 0.25, 1);
        CITY_CHECK(zsc_invalidate_caster(&c, 0, &bounds, ZSC_DIRTY_STATIC, NULL));
        CITY_CHECK(zsc_schedule_frame(&c, NULL, accept, NULL));
        CITY_CHECK(zsc_proxy(&c, 0, NULL) == cases[i].expected);
    }
    return true;
}

static bool test_page_boundary(void)
{
    zsc_cache c;
    zsc_config cfg = {1, 4, 8, 16, 0.1875, 32, {0, 0, 1}};
    CITY_CHECK(zsc_init(&c, &cfg) && zsc_update_camera(&c, (zvsm_vec){1.5, 0, 0}));
    CITY_CHECK(zsc_schedule_frame(&c, NULL, accept, NULL));
    zsc_aabb bounds = {{1.4, 0.25, 0}, {nextafter(1.5, INFINITY), 0.5, 1}};
    uint32_t n, dirty;
    const zvsm_page *page;
    CITY_CHECK(zsc_invalidate_caster(&c, 0, &bounds, ZSC_DIRTY_DYNAMIC, &n) && n == 2);
    CITY_CHECK(zsc_lookup(&c, 0, 1, 0, &dirty, &page) && dirty == ZSC_DIRTY_DYNAMIC);
    return true;
}

static bool test_disjoint_projection(void)
{
    zsc_cache c;
    zsc_config cfg = {1, 4, 8, 16, 0.125, 32, {1, 0, 0}};
    CITY_CHECK(zsc_init(&c, &cfg) && zsc_update_camera(&c, (zvsm_vec){0}));
    zsc_aabb old = {{0, 0.25, 1.25}, {10, 0.5, 1.75}};
    zsc_aabb next = {{0, 0.25, -1.25}, {10, 0.5, -0.75}};
    CITY_CHECK(zsc_invalidate_caster(&c, 0, &old, ZSC_DIRTY_DYNAMIC, NULL));
    CITY_CHECK(zsc_schedule_frame(&c, NULL, accept, NULL));
    uint32_t n, dirty;
    const zvsm_page *page;
    CITY_CHECK(zsc_invalidate_caster(&c, 0, &next, ZSC_DIRTY_DYNAMIC, &n) && n == 3);
    CITY_CHECK(zsc_lookup(&c, 0, -2, 0, &dirty, &page) && dirty == ZSC_DIRTY_DYNAMIC);
    CITY_CHECK(zsc_lookup(&c, 0, -1, 0, &dirty, &page) && dirty == ZSC_CLEAN);
    CITY_CHECK(zsc_lookup(&c, 0, 1, 0, &dirty, &page) && dirty == ZSC_DIRTY_DYNAMIC);
    return true;
}

int main(void)
{
    uint64_t digest;
    if (!test_failure() || !test_scroll() || !test_texel_jitter() ||
        !test_layer_and_proxy() || !test_largest_cascade_proxy_boundary() ||
        !test_page_boundary() || !test_disjoint_projection() || !city_run(&digest))
        return 1;
    if (digest != CITY_GOLDEN_DIGEST) {
        fprintf(stderr, "city digest %016" PRIx64 " differs from golden %016" PRIx64 "\n",
                digest, CITY_GOLDEN_DIGEST);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
