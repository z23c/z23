/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Streaming budget qualification, included by zhlod_stream_checks.h after
 * its city fixture. */
#ifndef ZHLOD_BUDGET_CHECKS_H
#define ZHLOD_BUDGET_CHECKS_H

static uint64_t sky_present(const sky_stream *ss)
{
    uint64_t sum = 0u;
    for (uint32_t id = 0; id < ss->s.resources; ++id)
        if (ss->state[id] != ZHLOD_RES_ABSENT)
            sum += zhlod_stream_bytes(ss->s.tree, id);
    return sum;
}

typedef struct {
    uint32_t loads, evicts, fallback_frames, detail_frames;
} sky_tally;

/* One frame: plan, check the budget, finish the loads, draw. */
static int sky_frame(sky_world *w, sky_stream *ss,
                     const zhlod_stream_request *rq, sky_tally *tally,
                     uint64_t *h)
{
    static zhlod_draw dr[SKY_ITEMS];
    zhlod_stream_plan_out out = { .loads = ss->loads, .evicts = ss->evicts,
                                  .load_cap = SKY_RES, .evict_cap = SKY_RES };
    zhlod_stats st, ideal;

    CHK(zhlod_tree_select(&w->tree, &rq->view, NULL, dr, SKY_ITEMS, &ideal) ==
        ZHLOD_OK);
    CHK(zhlod_stream_plan(&ss->s, rq, &out) == ZHLOD_OK);
    CHK(out.load_count <= rq->max_loads);
    CHK(ss->s.used_bytes <= ss->s.max_vram_bytes);
    CHK(ss->s.used_bytes == sky_present(ss));
    CHK(zhlod_tree_select(&w->tree, &rq->view, ss->state, dr, SKY_ITEMS, &st) ==
        ZHLOD_OK);
    CHK(sky_covered(&w->tree, dr, &st) == 0);
    for (uint32_t i = 0; i < out.load_count; ++i)
        CHK(zhlod_stream_complete(&ss->s, ss->loads[i]) == ZHLOD_OK);
    tally->loads += out.load_count;
    tally->evicts += out.evict_count;
    tally->fallback_frames += st.draw_entries != ideal.draw_entries;
    tally->detail_frames += st.actor_draws > 0u;
    *h = zhlod_digest_draws(*h, &st, dr, st.draw_entries);
    *h = zhlod_fnv1a(*h, ss->loads, out.load_count * sizeof ss->loads[0]);
    *h = zhlod_fnv1a(*h, ss->evicts, out.evict_count * sizeof ss->evicts[0]);
    return 0;
}

static int sky_flight(sky_world *w, sky_stream *ss, uint64_t budget,
                      sky_tally *tally, uint64_t *h)
{
    CHK(sky_build(w, 0.8f) == ZHLOD_OK);
    CHK(zhlod_stream_init(&ss->s, &w->tree, budget, ss->state, ss->pinned,
                          ss->queue, SKY_RES) == ZHLOD_OK);
    for (uint32_t f = 0; f < 80u; ++f) {
        zhlod_stream_request rq = { .view = { .eye = { 0.0f, 0.0f, 30.0f },
                                              .focal_px = 900.0f },
                                    .velocity = { 80.0f, 0.0f, 0.0f },
                                    .lookahead_s = 0.5f, .max_loads = 12u };
        rq.view.eye[0] = -320.0f + (float)f * 8.0f;
        CHK(sky_frame(w, ss, &rq, tally, h) == 0);
    }
    return 0;
}

/* A pinned resident survives a flight to the far side; the unpinned twin
 * (b flew the identical path) drops it.  Then the roots-only floor. */
static int check_pinning(sky_world *w, sky_stream *a, sky_stream *b,
                         uint64_t budget)
{
    static zhlod_draw dr[SKY_ITEMS];
    uint32_t pin = a->s.tree->node_count; /* first resident detail bundle */
    while (pin < a->s.resources && a->state[pin] != ZHLOD_RES_RESIDENT) ++pin;
    CHK(pin < a->s.resources);
    CHK(zhlod_stream_pin(&a->s, pin, 1) == ZHLOD_OK);
    CHK(zhlod_stream_pin(&a->s, a->s.resources, 1) == ZHLOD_E_ARGS);
    CHK(zhlod_stream_complete(&a->s, pin) == ZHLOD_E_STATE);

    zhlod_stream_request rq = { .view = { .eye = { -320.0f, 0.0f, 30.0f },
                                          .focal_px = 900.0f },
                                .max_loads = SKY_RES };
    zhlod_stream_plan_out out = { .loads = a->loads, .evicts = a->evicts };
    static uint8_t saved[SKY_RES];
    memcpy(saved, a->state, sizeof saved);
    CHK(zhlod_stream_plan(&a->s, &rq, &out) == ZHLOD_E_CAPACITY);
    CHK(memcmp(a->state, saved, sizeof saved) == 0);
    out.load_cap = out.evict_cap = SKY_RES;
    CHK(zhlod_stream_plan(&a->s, &rq, &out) == ZHLOD_OK);
    CHK(a->state[pin] == ZHLOD_RES_RESIDENT);
    CHK(a->s.used_bytes <= budget && a->s.used_bytes == sky_present(a));
    out.loads = b->loads;
    out.evicts = b->evicts;
    CHK(zhlod_stream_plan(&b->s, &rq, &out) == ZHLOD_OK);
    CHK(b->state[pin] == ZHLOD_RES_ABSENT);

    a->s.max_vram_bytes = 1u;               /* below the mandatory set */
    CHK(zhlod_stream_plan(&a->s, &rq, &out) == ZHLOD_E_BUDGET);
    CHK(zhlod_stream_init(&a->s, &w->tree, 1u, a->state, a->pinned, a->queue,
                          SKY_RES) == ZHLOD_E_BUDGET);

    /* Roots only: nothing else fits, yet every actor stays covered. */
    const uint64_t roots = (uint64_t)w->tree.level_count[2] * 32000u;
    zhlod_stats st;
    CHK(zhlod_stream_init(&a->s, &w->tree, roots, a->state, a->pinned,
                          a->queue, SKY_RES) == ZHLOD_OK);
    CHK(zhlod_stream_plan(&a->s, &rq, &out) == ZHLOD_OK);
    CHK(out.load_count == 0u && a->s.used_bytes == roots);
    CHK(zhlod_tree_select(&w->tree, &rq.view, a->state, dr, SKY_ITEMS, &st) ==
        ZHLOD_OK);
    CHK(st.total_draws == w->tree.level_count[2]);
    CHK(sky_covered(&w->tree, dr, &st) == 0);
    return 0;
}

/* Two cached sibling blocks at x = 0 and x = 1 seen from x = 4.3 with room
 * for one: the farther x = 0 goes, despite the shared parent. */
static int check_sibling_eviction(void)
{
    static const zhlod_actor items[2] = {
        { .x = 0.0f, .hx = 0.1f, .hy = 0.1f, .hz = 0.1f, .triangles = 1u,
          .draw_calls = 1u },
        { .x = 1.0f, .hx = 0.1f, .hy = 0.1f, .hz = 0.1f, .triangles = 1u,
          .draw_calls = 1u } };
    const zhlod_tree_config cfg = { .block_cell = 1.0f, .district_shift = 1u,
                                    .skyline_shift = 1u,
                                    .enter_px = { 1e9f, 1e9f, 1e9f },
                                    .exit_px = { 1e9f, 1e9f, 1e9f },
                                    .proxy_bytes = { 100u, 100u, 100u },
                                    .bytes_per_triangle = 32u };
    zhlod_tree t;
    zhlod_stream s;
    uint32_t order[2], loads[8], evicts[8];
    zhlod_node nodes[6];
    uint8_t state[8], pinned[8];
    zhlod_stream_entry queue[8];
    zhlod_stream_plan_out out = { .loads = loads, .evicts = evicts,
                                  .load_cap = 8u, .evict_cap = 8u };
    const zhlod_stream_request rq = {
        .view = { .eye = { 4.3f, 0.0f, 0.0f }, .focal_px = 900.0f } };

    CHK(zhlod_tree_build(&t, &cfg, items, 2u, order, nodes, 6u) == ZHLOD_OK);
    CHK(t.level_count[0] == 2u && nodes[0].parent == nodes[1].parent);
    CHK(nodes[0].center[0] == 0.0f && nodes[1].center[0] == 1.0f);
    CHK(zhlod_stream_init(&s, &t, 200u, state, pinned, queue, 8u) == ZHLOD_OK);
    state[0] = state[1] = ZHLOD_RES_RESIDENT;
    CHK(zhlod_stream_plan(&s, &rq, &out) == ZHLOD_OK);
    CHK(out.evict_count == 1u && evicts[0] == 0u);
    CHK(state[0] == ZHLOD_RES_ABSENT && state[1] == ZHLOD_RES_RESIDENT);
    return 0;
}

static int check_stream(uint64_t *h)
{
    CHK(check_sibling_eviction() == 0);
    static sky_world w1, w2;
    static sky_stream a, b;
    const uint64_t budget = 900000u;
    sky_tally t1 = { 0 }, t2 = { 0 };
    uint64_t h1 = FNV_BASIS, h2 = FNV_BASIS;

    CHK(sky_flight(&w1, &a, budget, &t1, &h1) == 0);
    CHK(sky_flight(&w2, &b, budget, &t2, &h2) == 0);
    CHK(h1 == h2 && memcmp(a.state, b.state, sizeof a.state) == 0);
    CHK(t1.loads > 0u && t1.evicts > 0u);
    CHK(t1.fallback_frames > 0u && t1.detail_frames > 0u);
    *h = zhlod_fnv1a(*h, &h1, sizeof h1);
    printf("stream loads=%u evicts=%u used=%u/%u\n", (unsigned)t1.loads,
           (unsigned)t1.evicts, (unsigned)a.s.used_bytes, (unsigned)budget);

    CHK(check_pinning(&w1, &a, &b, budget) == 0);
    return 0;
}

#endif
