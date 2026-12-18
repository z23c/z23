/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcell/zcell.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>

#define CHECK(expr)                                                         \
    do {                                                                    \
        if (!(expr)) {                                                      \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #expr);  \
            return 1;                                                       \
        }                                                                   \
    } while (0)

enum { SLOTS = 512 };

static zcell_record records[SLOTS];
static zcell_candidate plan[SLOTS];
static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(int64_t v)
{
    digest = (digest ^ (uint64_t)v) * UINT64_C(1099511628211);
}

static const zcell_config base = {
    .cell_size = 100.0, .active_radius = 100.0, .load_radius = 250.0,
    .unload_radius = 350.0, .prefetch_lead = 600.0, .lookahead_seconds = 4.0,
    .max_budget_bytes = 1u << 20
};

/* One host tick: update, finish unloads, admit the plan, finish loads. */
static int tick(zcell_world *w, zcell_vec3 p, zcell_vec3 v, size_t *loads,
                size_t *unloads)
{
    zcell_update_stats s;
    size_t n = 0;
    CHECK(zcell_update(w, p, v, &s) == ZCELL_OK);
    for (size_t i = 0; i < w->capacity; ++i)
        if (w->records[i].state == ZCELL_EVICTING) {
            CHECK(zcell_transition(w, w->records[i].coord, ZCELL_UNLOADED) ==
                  ZCELL_OK);
            ++*unloads;
        }
    CHECK(zcell_prefetch_plan(w, p, v, plan, SLOTS, &n) == ZCELL_OK);
    for (size_t i = 0; i < n; ++i) {
        CHECK(zcell_admit(w, plan[i].coord, 64) == ZCELL_OK);
        CHECK(zcell_transition(w, plan[i].coord, ZCELL_RESIDENT) == ZCELL_OK);
        ++*loads;
    }
    return 0;
}

static int oscillate(const zcell_config *cfg, size_t *churn)
{
    zcell_world w;
    size_t loads = 0, unloads = 0;
    CHECK(zcell_world_init(&w, cfg, records, SLOTS) == ZCELL_OK);
    for (int i = 0; i < 202; ++i) {
        double side = (i & 1) ? 1.0 : -1.0;
        zcell_vec3 p = {300.0 + side * 5.0, 50.0, 50.0};
        zcell_vec3 v = {side * 1.5, 0.0, 0.0};
        if (i == 2)
            loads = unloads = 0; /* both sides are now warm */
        CHECK(tick(&w, p, v, &loads, &unloads) == 0);
    }
    *churn = loads + unloads;
    return 0;
}

static int test_hysteresis(void)
{
    size_t churn = 1;
    CHECK(oscillate(&base, &churn) == 0);
    CHECK(churn == 0);
    zcell_config thin = base; /* control: without a band, cells thrash */
    thin.unload_radius = thin.load_radius + 0.001;
    CHECK(oscillate(&thin, &churn) == 0);
    CHECK(churn > 0);
    mix((int64_t)churn);
    return 0;
}

static int test_prefetch(void)
{
    zcell_world w;
    size_t n = 0;
    zcell_vec3 p = {50.0, 50.0, 50.0}, east = {150.0, 0.0, 0.0};
    CHECK(zcell_world_init(&w, &base, records, SLOTS) == ZCELL_OK);
    CHECK(zcell_prefetch_plan(&w, p, east, plan, SLOTS, &n) == ZCELL_OK);
    CHECK(n > 0 && n < SLOTS && plan[0].tier == 0);
    int64_t farthest_east = 0, farthest_west = 0;
    int seen_west = 0;
    for (size_t i = 0; i < n; ++i) {
        int64_t x = plan[i].coord.x;
        if (x < 0)
            seen_west = 1;
        CHECK(!(seen_west && x > 0)); /* every east cell precedes west */
        farthest_east = x > farthest_east ? x : farthest_east;
        farthest_west = x < farthest_west ? x : farthest_west;
        mix(x);
        mix(plan[i].coord.y);
        mix(plan[i].coord.z);
    }
    CHECK(seen_west && farthest_east == 8 && farthest_west == -2);
    zcell_candidate few[4];
    CHECK(zcell_prefetch_plan(&w, p, east, few, 4, &n) == ZCELL_OK && n == 4);
    for (size_t i = 0; i < 4; ++i)
        CHECK(few[i].coord.x == plan[i].coord.x &&
              few[i].coord.y == plan[i].coord.y &&
              few[i].coord.z == plan[i].coord.z);
    return 0;
}

static int resident(zcell_world *w, int64_t x)
{
    zcell_coord c = {x, 0, 0};
    CHECK(zcell_admit(w, c, 100) == ZCELL_OK);
    CHECK(zcell_transition(w, c, ZCELL_RESIDENT) == ZCELL_OK);
    return 0;
}

static int state_of(const zcell_world *w, int64_t x)
{
    const zcell_record *r = zcell_find(w, (zcell_coord){x, 0, 0});
    return r ? r->state : ZCELL_UNLOADED;
}

static int fill(zcell_world *w)
{
    zcell_config tight = base;
    tight.max_budget_bytes = 500;
    CHECK(zcell_world_init(w, &tight, records, SLOTS) == ZCELL_OK);
    static const int64_t order[5] = {3, 9, 0, 5, 7};
    for (size_t i = 0; i < 5; ++i)
        CHECK(resident(w, order[i]) == 0);
    CHECK(w->resident_bytes == 500);
    return 0;
}

static int test_eviction_order(void)
{
    zcell_world w;
    zcell_vec3 p = {50.0, 50.0, 50.0};
    size_t n = 9;
    CHECK(fill(&w) == 0);
    CHECK(zcell_admit(&w, (zcell_coord){1, 0, 0}, 100) == ZCELL_ERR_BUDGET);
    CHECK(zcell_pin(&w, (zcell_coord){9, 0, 0}) == ZCELL_OK);
    CHECK(zcell_mark_dirty(&w, (zcell_coord){7, 0, 0}) == ZCELL_OK);
    CHECK(zcell_make_room(&w, p, 100, 0.0, &n) == ZCELL_OK && n == 1);
    CHECK(state_of(&w, 5) == ZCELL_EVICTING);
    CHECK(state_of(&w, 9) == ZCELL_RESIDENT);
    CHECK(state_of(&w, 7) == ZCELL_RESIDENT);
    /* A pending eviction counts, so nothing more is taken. */
    CHECK(zcell_make_room(&w, p, 100, 0.0, &n) == ZCELL_OK && n == 0);
    CHECK(zcell_transition(&w, (zcell_coord){5, 0, 0}, ZCELL_UNLOADED) ==
          ZCELL_OK);
    CHECK(zcell_admit(&w, (zcell_coord){1, 0, 0}, 100) == ZCELL_OK);
    CHECK(zcell_flush(&w, (zcell_coord){7, 0, 0}) == ZCELL_OK);
    CHECK(zcell_unpin(&w, (zcell_coord){9, 0, 0}) == ZCELL_OK);
    CHECK(zcell_make_room(&w, p, 200, 0.0, &n) == ZCELL_OK && n == 2);
    CHECK(state_of(&w, 9) == ZCELL_EVICTING);
    CHECK(state_of(&w, 7) == ZCELL_EVICTING);
    CHECK(state_of(&w, 3) == ZCELL_RESIDENT);
    mix((int64_t)w.resident_bytes);
    return 0;
}

static int test_eviction_guards(void)
{
    zcell_world w;
    zcell_vec3 p = {50.0, 50.0, 50.0};
    size_t n = 9;
    CHECK(fill(&w) == 0);
    /* Nothing farther than the incoming cell: refuse, change nothing. */
    CHECK(zcell_make_room(&w, p, 100, 900.0, &n) == ZCELL_ERR_BUDGET);
    /* The player's own cell is never a victim, even when not yet active. */
    CHECK(zcell_make_room(&w, p, 500, 0.0, &n) == ZCELL_ERR_BUDGET);
    CHECK(n == 9 && state_of(&w, 9) == ZCELL_RESIDENT);
    CHECK(zcell_make_room(&w, p, 501, 0.0, &n) == ZCELL_ERR_BUDGET);
    CHECK(zcell_make_room(&w, p, 400, 0.0, &n) == ZCELL_OK && n == 4);
    CHECK(state_of(&w, 0) == ZCELL_RESIDENT);
    CHECK(zcell_pin(&w, (zcell_coord){9, 0, 0}) == ZCELL_ERR_TRANSITION);
    return 0;
}

static int test_pinned_survives_update(void)
{
    zcell_world w;
    zcell_update_stats s;
    zcell_coord c = {0, 0, 0};
    zcell_vec3 far = {100000.0, 0.0, 0.0}, still = {0.0, 0.0, 0.0};
    CHECK(zcell_world_init(&w, &base, records, SLOTS) == ZCELL_OK);
    CHECK(resident(&w, 0) == 0);
    CHECK(zcell_transition(&w, c, ZCELL_ACTIVE) == ZCELL_OK);
    CHECK(zcell_pin(&w, c) == ZCELL_OK);
    CHECK(zcell_update(&w, far, still, &s) == ZCELL_OK && s.deactivated == 1);
    CHECK(zcell_update(&w, far, still, &s) == ZCELL_OK && s.evicting == 0);
    CHECK(zcell_transition(&w, c, ZCELL_EVICTING) == ZCELL_ERR_PINNED);
    CHECK(zcell_unpin(&w, c) == ZCELL_OK);
    CHECK(zcell_unpin(&w, c) == ZCELL_ERR_ARG);
    CHECK(zcell_mark_dirty(&w, c) == ZCELL_OK);
    CHECK(zcell_transition(&w, c, ZCELL_EVICTING) == ZCELL_ERR_DIRTY);
    CHECK(zcell_flush(&w, c) == ZCELL_OK);
    CHECK(zcell_update(&w, far, still, &s) == ZCELL_OK && s.evicting == 1);
    return 0;
}

static int test_transitions(void)
{
    static const char *const table[ZCELL_STATE_COUNT] = {
        "010000", "001001", "000101", "000010", "000101", "100000"
    };
    for (int a = 0; a < ZCELL_STATE_COUNT; ++a)
        for (int b = 0; b < ZCELL_STATE_COUNT; ++b)
            CHECK(zcell_transition_legal((zcell_state)a, (zcell_state)b) ==
                  (table[a][b] == '1'));
    CHECK(!zcell_transition_legal(ZCELL_STATE_COUNT, ZCELL_UNLOADED));
    zcell_world w;
    zcell_coord c = {1, 2, 3};
    CHECK(zcell_world_init(&w, &base, records, 1) == ZCELL_OK);
    CHECK(zcell_admit(&w, c, 10) == ZCELL_OK);
    CHECK(zcell_admit(&w, c, 10) == ZCELL_ERR_EXISTS);
    CHECK(zcell_admit(&w, (zcell_coord){4, 4, 4}, 10) == ZCELL_ERR_FULL);
    CHECK(zcell_transition(&w, c, ZCELL_ACTIVE) == ZCELL_ERR_TRANSITION);
    CHECK(zcell_mark_dirty(&w, c) == ZCELL_ERR_TRANSITION);
    CHECK(w.resident_bytes == 10);
    return 0;
}

static int test_extremes(void)
{
    zcell_coord c;
    zcell_vec3 back;
    zcell_ring ring;
    zcell_vec3 p = {1.0e7 + 0.25, -1.0e7 - 0.25, -0.0001};
    CHECK(zcell_coord_of(&base, p, &c) == ZCELL_OK);
    CHECK(c.x == 100000 && c.y == -100001 && c.z == -1);
    CHECK(zcell_center_of(&base, c, &back) == ZCELL_OK);
    CHECK(fabs(back.x - p.x) <= 50.0 && fabs(back.y - p.y) <= 50.0);
    CHECK(zcell_classify(&base, c, p, &ring) == ZCELL_OK &&
          ring == ZCELL_RING_ACTIVE);
    CHECK(zcell_coord_of(&base, (zcell_vec3){NAN, 0, 0}, &c) == ZCELL_ERR_ARG);
    CHECK(zcell_coord_of(&base, (zcell_vec3){0, INFINITY, 0}, &c) ==
          ZCELL_ERR_ARG);
    CHECK(zcell_coord_of(&base, (zcell_vec3){1e300, 0, 0}, &c) ==
          ZCELL_ERR_RANGE);
    zcell_world w;
    zcell_update_stats s;
    CHECK(zcell_world_init(&w, &base, records, SLOTS) == ZCELL_OK);
    CHECK(zcell_update(&w, p, (zcell_vec3){NAN, 0, 0}, &s) == ZCELL_ERR_ARG);
    CHECK(zcell_update(&w, p, (zcell_vec3){1e300, 0, 0}, &s) == ZCELL_ERR_ARG);
    CHECK(zcell_admit(&w, (zcell_coord){INT64_MIN, 0, 0}, 1) ==
          ZCELL_ERR_RANGE);
    return 0;
}

static int test_config(void)
{
    zcell_config bad[7];
    for (size_t i = 0; i < 7; ++i)
        bad[i] = base;
    bad[0].unload_radius = bad[0].load_radius;
    bad[1].cell_size = 0.0;
    bad[2].load_radius = NAN;
    bad[3].active_radius = 80.0; /* below the cell half diagonal */
    bad[4].max_budget_bytes = 0;
    bad[5].prefetch_lead = 1.0e9;
    bad[6].unload_radius = INFINITY;
    for (size_t i = 0; i < 7; ++i)
        CHECK(zcell_config_check(&bad[i]) == ZCELL_ERR_CONFIG);
    CHECK(zcell_config_check(&base) == ZCELL_OK);
    CHECK(zcell_config_check(NULL) == ZCELL_ERR_ARG);
    return 0;
}

/* A strictly negative position never lands in cell 0, even when the
 * quotient underflows to -0.0. */
static int test_negative_underflow(void)
{
    zcell_coord c;
    double tiny = -0x1p-1074;
    CHECK(zcell_coord_of(&base, (zcell_vec3){tiny, tiny, tiny}, &c) ==
          ZCELL_OK);
    CHECK(c.x == -1 && c.y == -1 && c.z == -1);
    CHECK(zcell_coord_of(&base, (zcell_vec3){-0.0, 0.0, -0.0}, &c) ==
          ZCELL_OK);
    CHECK(c.x == 0 && c.y == 0 && c.z == 0);
    return 0;
}

/* Squared distances overflow here; the own cell must still be ACTIVE. */
static int test_huge_cell(void)
{
    zcell_config huge = base;
    huge.cell_size = 1e200;
    huge.active_radius = 1e200;
    huge.load_radius = 1.5e200;
    huge.unload_radius = 2e200;
    huge.prefetch_lead = 0.0;
    huge.lookahead_seconds = 0.0;
    zcell_vec3 p = {0.25e200, 0.25e200, 0.25e200};
    zcell_coord home;
    zcell_ring ring = ZCELL_RING_OUTSIDE;
    CHECK(zcell_coord_of(&huge, p, &home) == ZCELL_OK);
    CHECK(zcell_classify(&huge, home, p, &ring) == ZCELL_OK);
    CHECK(ring == ZCELL_RING_ACTIVE);
    zcell_world w;
    zcell_update_stats s;
    CHECK(zcell_world_init(&w, &huge, records, SLOTS) == ZCELL_OK);
    CHECK(zcell_admit(&w, home, 64) == ZCELL_OK);
    CHECK(zcell_transition(&w, home, ZCELL_RESIDENT) == ZCELL_OK);
    CHECK(zcell_update(&w, p, (zcell_vec3){0.0, 0.0, 0.0}, &s) == ZCELL_OK);
    CHECK(s.activated == 1 && s.evicting == 0);
    return 0;
}

/* A four-cell path with overflowing squares still reaches its end cell. */
static int test_huge_path(void)
{
    zcell_config huge = base;
    huge.cell_size = 1e200;
    huge.active_radius = 1e200;
    huge.load_radius = 1.5e200;
    huge.unload_radius = 2e200;
    huge.prefetch_lead = 4e200;
    huge.lookahead_seconds = 4e200;
    zcell_vec3 p = {0.5e200, 0.5e200, 0.5e200}, v = {1.0, 0.0, 0.0};
    zcell_world w;
    size_t n = 0, at_end = 0;
    CHECK(zcell_world_init(&w, &huge, records, SLOTS) == ZCELL_OK);
    CHECK(zcell_prefetch_plan(&w, p, v, plan, SLOTS, &n) == ZCELL_OK);
    CHECK(n > 0 && n < SLOTS);
    for (size_t i = 0; i < n; ++i)
        at_end += plan[i].coord.x == 4 && plan[i].coord.y == 0 &&
                  plan[i].coord.z == 0;
    CHECK(at_end == 1);
    return 0;
}

/* At the edge of the grid the plan holds only admissible cells. */
static int test_prefetch_grid_edge(void)
{
    const int64_t last = (INT64_C(1) << 40) - 1;
    zcell_vec3 p = {((double)last + 0.5) * base.cell_size,
                    (0.5 - (double)last) * base.cell_size, 50.0};
    zcell_world w;
    zcell_coord home;
    size_t n = 0;
    CHECK(zcell_coord_of(&base, p, &home) == ZCELL_OK);
    CHECK(home.x == last && home.y == -last);
    CHECK(zcell_world_init(&w, &base, records, SLOTS) == ZCELL_OK);
    CHECK(zcell_prefetch_plan(&w, p, (zcell_vec3){0.0, 0.0, 0.0}, plan, SLOTS,
                              &n) == ZCELL_OK);
    CHECK(n > 0 && n < SLOTS);
    for (size_t i = 0; i < n; ++i)
        CHECK(zcell_admit(&w, plan[i].coord, 64) == ZCELL_OK);
    return 0;
}

int main(void)
{
    static int (*const tests[])(void) = {
        test_hysteresis, test_prefetch, test_eviction_order,
        test_eviction_guards, test_pinned_survives_update, test_transitions,
        test_extremes, test_config, test_negative_underflow, test_huge_cell,
        test_prefetch_grid_edge, test_huge_path
    };
    for (size_t i = 0; i < sizeof tests / sizeof tests[0]; ++i)
        if (tests[i]())
            return 1;
    printf("zcell ok %016" PRIx64 "\n", digest);
    return 0;
}
