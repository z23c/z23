/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Invalidation suite, included by test_zbake.c after its CHECK macro.
 */
/* Ten unit cells in a row: target i spans x in [i, i + 0.9]. */
static struct zbk_aabb g_cells[10];
static const struct zbk_dep g_deps[] = {
    {ZBK_SRC_GEOMETRY, 7, {{2.0f, 0, 0}, {2.5f, 1, 1}}},
    {ZBK_SRC_PORTAL, 9, {{8.0f, 0, 0}, {8.5f, 1, 1}}},
};

static struct zbk_tracker tracker(void)
{
    for (int i = 0; i < 10; ++i)
        g_cells[i] = (struct zbk_aabb){{(float)i, 0, 0},
                                       {(float)i + 0.9f, 1, 1}};
    return (struct zbk_tracker){g_deps, 2, g_cells, 10, 1.6f, 1};
}

static unsigned mask_of(const struct zbk_tracker *t,
                        const struct zbk_change *c, size_t n,
                        uint32_t reason)
{
    uint8_t dirty[10];
    struct zbk_inval info;
    unsigned mask = 0;
    size_t count = 0;
    CHECK(zbk_invalidate(t, c, n, dirty, &info) == ZBK_OK);
    for (int i = 0; i < 10; ++i) {
        mask |= (unsigned)dirty[i] << i;
        count += dirty[i];
    }
    CHECK(info.full_reason == reason && info.dirty_count == count);
    return mask;
}

static void test_inval_local(void)
{
    struct zbk_tracker t = tracker();
    struct zbk_change wall = {.kind = ZBK_SRC_GEOMETRY, .id = 7};
    /* [2, 2.5] grows to [0.4, 4.1]: cells 0..4; 3 and 4 are indirect only. */
    CHECK(mask_of(&t, &wall, 1, ZBK_FULL_NONE) == 0x01Fu);
    t.bounce_expand_m = 0.01f;
    CHECK(mask_of(&t, &wall, 1, ZBK_FULL_NONE) == 0x004u);
    t.bounce_expand_m = 1.6f;
    struct zbk_change door = {.kind = ZBK_SRC_PORTAL, .id = 9};
    CHECK(mask_of(&t, &door, 1, ZBK_FULL_NONE) == 0x3C0u);
    const struct zbk_change both[] = {wall, door};
    CHECK(mask_of(&t, both, 2, ZBK_FULL_NONE) == 0x3DFu); /* cell 5 clean */
    wall.has_box = 1; /* the wall moved: old and new places are dirty */
    wall.box = (struct zbk_aabb){{8.0f, 0, 0}, {8.0f, 1, 1}};
    CHECK(mask_of(&t, &wall, 1, ZBK_FULL_NONE) == 0x3DFu);
    CHECK(mask_of(&t, &wall, 0, ZBK_FULL_NONE) == 0u);
}

static void test_inval_full(void)
{
    struct zbk_tracker t = tracker();
    struct zbk_change wall = {.kind = ZBK_SRC_GEOMETRY, .id = 7};
    struct zbk_change sun = {.kind = ZBK_SRC_SUN_SKY};
    struct zbk_change unknown = {.kind = ZBK_SRC_LIGHT, .id = 7};
    const struct zbk_change mixed[] = {wall, sun};
    CHECK(mask_of(&t, &sun, 1, ZBK_FULL_GLOBAL) == 0x3FFu);
    CHECK(mask_of(&t, mixed, 2, ZBK_FULL_GLOBAL) == 0x3FFu);
    CHECK(mask_of(&t, &unknown, 1, ZBK_FULL_UNKNOWN_DEP) == 0x3FFu);
    t.coverage_complete = 0;
    CHECK(mask_of(&t, &wall, 1, ZBK_FULL_INCOMPLETE) == 0x3FFu);
}

static void refuse_inval(const struct zbk_tracker *t,
                         const struct zbk_change *c, enum zbk_status want)
{
    uint8_t dirty[10];
    struct zbk_inval info = {77, 77};
    memset(dirty, 0xAB, sizeof dirty);
    CHECK(zbk_invalidate(t, c, 1, dirty, &info) == want);
    for (int i = 0; i < 10; ++i)
        CHECK(dirty[i] == 0xAB);
    CHECK(info.dirty_count == 77 && info.full_reason == 77);
}

static void test_inval_rejects(void)
{
    struct zbk_change wall = {.kind = ZBK_SRC_GEOMETRY, .id = 7};
    const float bad[] = {0.0f, -1.0f, NAN, INFINITY};
    for (int i = 0; i < 4; ++i) {
        struct zbk_tracker t = tracker();
        t.bounce_expand_m = bad[i];
        refuse_inval(&t, &wall, ZBK_ERR_VALUE);
    }
    struct zbk_tracker t = tracker();
    g_cells[9].max[0] = NAN;
    refuse_inval(&t, &wall, ZBK_ERR_VALUE);
    t = tracker();
    struct zbk_change c = wall;
    c.has_box = 1;
    c.box = (struct zbk_aabb){{3, 0, 0}, {2, 1, 1}};
    refuse_inval(&t, &c, ZBK_ERR_VALUE);
    c = wall;
    c.kind = 99;
    refuse_inval(&t, &c, ZBK_ERR_VALUE);
    struct zbk_inval info;
    CHECK(zbk_invalidate(&t, &wall, 1, (uint8_t *)g_cells, &info) ==
          ZBK_ERR_ALIAS);
}
