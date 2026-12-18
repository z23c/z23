/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Included by tests/test_zcodeline.c after the shared helpers. */

static void test_km(void)
{
    struct zcl_line_rec storage[4];
    struct zcl_km_point pts[4];
    struct zcl_km_point saved[4];
    struct zcl_ledger led;
    uint32_t count = 99;
    memset(storage, 0, sizeof storage);
    zcl_ledger_init(&led, storage, 4);
    add_alive(&led, 1, ZCL_AUTHOR_HUMAN, 1);
    add_alive(&led, 2, ZCL_AUTHOR_HUMAN, 1);
    add_alive(&led, 3, ZCL_AUTHOR_HUMAN, 1);
    add_alive(&led, 4, ZCL_AUTHOR_HUMAN, 1);
    assert(zcl_ledger_retire_line(&led, 1, 1));
    assert(zcl_ledger_retire_line(&led, 2, 11));
    memset(pts, 0x11, sizeof pts);
    assert(zcl_kaplan_meier(&led, 100, ZCL_AUTHOR_HUMAN, pts, 4, &count));
    assert(count == 2);
    assert(pts[0].age == 0);
    assert(pts[0].at_risk == 4);
    assert(pts[0].deaths == 1);
    assert(pts[0].survival == 0.75);
    assert(pts[1].age == 10);
    assert(pts[1].at_risk == 3);
    assert(pts[1].deaths == 1);
    near(pts[1].survival, 0.5);
    count = 99;
    assert(zcl_kaplan_meier(&led, 100, -1, pts, 4, &count));
    assert(count == 2);
    assert(pts[0].survival == 0.75);
    count = 77;
    memset(pts, 0x22, sizeof pts);
    memcpy(saved, pts, sizeof pts);
    assert(!zcl_kaplan_meier(&led, 100, 6, pts, 4, &count));
    assert(count == 77);
    assert(memcmp(pts, saved, sizeof pts) == 0);
    count = 77;
    memset(pts, 0x33, sizeof pts);
    memcpy(saved, pts, sizeof pts);
    assert(!zcl_kaplan_meier(&led, 100, ZCL_AUTHOR_HUMAN, pts, 1, &count));
    assert(count == 77);
    assert(memcmp(pts, saved, sizeof pts) == 0);
    count = 77;
    assert(!zcl_kaplan_meier(NULL, 100, -1, pts, 4, &count));
    assert(!zcl_kaplan_meier(&led, 100, -1, NULL, 4, &count));
    assert(!zcl_kaplan_meier(&led, 100, -1, pts, 4, NULL));
    assert(count == 77);
    count = 5;
    assert(zcl_kaplan_meier(&led, 100, ZCL_AUTHOR_AGENT_1, pts, 4, &count));
    assert(count == 0);
}

static void test_km_edges(void)
{
    struct zcl_line_rec storage[3];
    struct zcl_km_point pts[2];
    struct zcl_km_point saved[2];
    struct zcl_ledger led;
    uint32_t count = 3;
    uint32_t *alias;
    memset(storage, 0, sizeof storage);
    zcl_ledger_init(&led, storage, 3);
    add_alive(&led, 1, ZCL_AUTHOR_HUMAN, 1);
    add_alive(&led, 2, ZCL_AUTHOR_HUMAN, 1);
    assert(zcl_ledger_retire_line(&led, 1, 5));
    assert(zcl_ledger_retire_line(&led, 2, 5));
    assert(zcl_kaplan_meier(&led, 10, -1, pts, 2, &count));
    assert(count == 1);
    assert(pts[0].at_risk == 2);
    assert(pts[0].deaths == 2);
    assert(pts[0].survival == 0.0);
    zcl_ledger_init(&led, storage, 3);
    add_alive(&led, 8, ZCL_AUTHOR_HUMAN, 50);
    count = 4;
    assert(zcl_kaplan_meier(&led, 10, -1, pts, 2, &count));
    assert(count == 0);
    zcl_ledger_init(&led, storage, 3);
    add_alive(&led, 8, ZCL_AUTHOR_HUMAN, 1);
    assert(zcl_ledger_retire_line(&led, 8, 40));
    count = 4;
    assert(zcl_kaplan_meier(&led, 10, -1, pts, 2, &count));
    assert(count == 0);
    storage[0].flags = 9;
    memset(pts, 0x44, sizeof pts);
    memcpy(saved, pts, sizeof pts);
    count = 8;
    assert(!zcl_kaplan_meier(&led, 10, -1, pts, 2, &count));
    assert(count == 8);
    assert(memcmp(pts, saved, sizeof pts) == 0);
    alias = (uint32_t *)pts;
    count = 8;
    assert(!zcl_kaplan_meier(&led, 100, -1, pts, 2, alias));
}
