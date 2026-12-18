#include "zaoi/zaoi.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

#define DT (1.0 / 60.0)
#define ENTRY (ZAOI_ENTRY_HEADER_BYTES)

/* Static: a scheduler is ~50 KiB, too large to keep on the stack. */
static zaoi_scheduler sched_a, sched_b;
static zaoi_packet pkt_a, pkt_b;

static zaoi_observer observer(double bps, double burst)
{
    return (zaoi_observer){
        .pos = {0.0, 0.0, 0.0},
        .forward = {1.0, 0.0, 0.0},
        .view_radius = 100.0,
        .bytes_per_sec = bps,
        .burst_bytes = burst,
    };
}

static zaoi_entity entity(uint32_t id, double x, double y, double z,
                          uint32_t mask, uint32_t payload)
{
    return (zaoi_entity){
        .id = id,
        .pos = {x, y, z},
        .velocity = {0.0, 0.0, 0.0},
        .interacting = false,
        .dirty_mask = mask,
        .payload_bytes = payload,
    };
}

static bool near_eq(double a, double b)
{
    return a - b < 1e-9 && b - a < 1e-9;
}

static bool contains(const zaoi_packet *p, uint32_t id)
{
    for (size_t i = 0; i < p->count; i++)
        if (p->ids[i] == id) return true;
    return false;
}

static void test_observer_validation(void)
{
    zaoi_observer good = observer(1000.0, 2000.0);
    zaoi_observer bad;

    CHECK(!zaoi_scheduler_init(NULL, &good));
    CHECK(!zaoi_scheduler_init(&sched_a, NULL));

    bad = good; bad.bytes_per_sec = NAN;
    CHECK(!zaoi_scheduler_init(&sched_a, &bad));
    bad = good; bad.bytes_per_sec = 0.0;
    CHECK(!zaoi_scheduler_init(&sched_a, &bad));
    bad = good; bad.burst_bytes = 0.0;
    CHECK(!zaoi_scheduler_init(&sched_a, &bad));
    bad = good; bad.burst_bytes = -1.0;
    CHECK(!zaoi_scheduler_init(&sched_a, &bad));
    bad = good; bad.view_radius = INFINITY;
    CHECK(!zaoi_scheduler_init(&sched_a, &bad));
    bad = good; bad.forward.x = NAN;
    CHECK(!zaoi_scheduler_init(&sched_a, &bad));
    bad = good; bad.pos.z = NAN;
    CHECK(!zaoi_scheduler_init(&sched_a, &bad));

    CHECK(zaoi_scheduler_init(&sched_a, &good));
    CHECK(zaoi_tracked(&sched_a) == 0);

    bad = good; bad.view_radius = 0.0;
    CHECK(!zaoi_scheduler_set_observer(&sched_a, &bad));
    CHECK(!zaoi_scheduler_set_observer(NULL, &good));
    CHECK(near_eq(sched_a.observer.view_radius, 100.0));
}

static void test_upsert_validation(void)
{
    zaoi_entity e = entity(1, 5.0, 0.0, 0.0, 1, 10);
    zaoi_observer good = observer(1000.0, 2000.0);
    CHECK(zaoi_scheduler_init(&sched_a, &good));

    CHECK(!zaoi_upsert(NULL, &e));
    CHECK(!zaoi_upsert(&sched_a, NULL));

    zaoi_entity bad = e; bad.payload_bytes = 0;
    CHECK(!zaoi_upsert(&sched_a, &bad));
    bad = e; bad.pos.x = NAN;
    CHECK(!zaoi_upsert(&sched_a, &bad));
    bad = e; bad.velocity.y = INFINITY;
    CHECK(!zaoi_upsert(&sched_a, &bad));
    CHECK(zaoi_tracked(&sched_a) == 0);

    CHECK(zaoi_upsert(&sched_a, &e));
    CHECK(zaoi_tracked(&sched_a) == 1);
    CHECK(zaoi_upsert(&sched_a, &e));        /* update, not a new slot */
    CHECK(zaoi_tracked(&sched_a) == 1);

    /* Fill to capacity; a full scheduler refuses new ids but still updates. */
    CHECK(zaoi_scheduler_init(&sched_a, &good));
    for (uint32_t id = 1; id <= ZAOI_MAX_ENTITIES; id++) {
        zaoi_entity n = entity(id, 1.0, 0.0, 0.0, 0, 8);
        CHECK(zaoi_upsert(&sched_a, &n));
    }
    CHECK(zaoi_tracked(&sched_a) == ZAOI_MAX_ENTITIES);
    zaoi_entity extra = entity(9999, 1.0, 0.0, 0.0, 0, 8);
    CHECK(!zaoi_upsert(&sched_a, &extra));
    CHECK(zaoi_upsert(&sched_a, &e));        /* id 1 exists: update */

    CHECK(!zaoi_remove(&sched_a, 9999));
    CHECK(zaoi_remove(&sched_a, 1));
    CHECK(zaoi_tracked(&sched_a) == ZAOI_MAX_ENTITIES - 1);
    CHECK(!zaoi_remove(&sched_a, 1));
    CHECK(!zaoi_remove(NULL, 2));
}

static void test_schedule_validation(void)
{
    zaoi_observer good = observer(1000.0, 2000.0);
    CHECK(zaoi_scheduler_init(&sched_a, &good));

    CHECK(!zaoi_schedule_packet(NULL, DT, 100, &pkt_a));
    CHECK(!zaoi_schedule_packet(&sched_a, DT, 100, NULL));
    CHECK(!zaoi_schedule_packet(&sched_a, NAN, 100, &pkt_a));
    CHECK(!zaoi_schedule_packet(&sched_a, INFINITY, 100, &pkt_a));
    CHECK(!zaoi_schedule_packet(&sched_a, -DT, 100, &pkt_a));
    CHECK(!zaoi_schedule_packet(&sched_a, DT, 0, &pkt_a));
    CHECK(zaoi_schedule_packet(&sched_a, 0.0, 100, &pkt_a));
    CHECK(pkt_a.count == 0 && pkt_a.bytes == 0);
}

static void test_tier_classification(void)
{
    zaoi_observer obs = observer(1000.0, 2000.0);
    double rate = -1.0;

    /* Radius 100: HERO <= 10, NEAR <= 35, FAR <= 100, HORIZON beyond. */
    CHECK(zaoi_classify(&obs, &(zaoi_entity){.id = 1, .pos = {5, 0, 0},
          .payload_bytes = 1}, &rate) == ZAOI_TIER_HERO);
    CHECK(near_eq(rate, 60.0 * 1.5));          /* in front: cone boost 1.5x */
    CHECK(zaoi_classify(&obs, &(zaoi_entity){.id = 1, .pos = {20, 0, 0},
          .payload_bytes = 1}, &rate) == ZAOI_TIER_NEAR);
    CHECK(zaoi_classify(&obs, &(zaoi_entity){.id = 1, .pos = {60, 0, 0},
          .payload_bytes = 1}, &rate) == ZAOI_TIER_FAR);
    CHECK(zaoi_classify(&obs, &(zaoi_entity){.id = 1, .pos = {150, 0, 0},
          .payload_bytes = 1}, &rate) == ZAOI_TIER_HORIZON);

    /* Interacting promotes to HERO regardless of distance, and doubles rate. */
    zaoi_entity far_talk = {.id = 2, .pos = {150, 0, 0}, .interacting = true,
                            .payload_bytes = 1};
    CHECK(zaoi_classify(&obs, &far_talk, &rate) == ZAOI_TIER_HERO);
    CHECK(near_eq(rate, 60.0 * 1.5 * 2.0));

    /* Behind the observer: no cone boost. */
    zaoi_entity behind = {.id = 3, .pos = {-60, 0, 0}, .payload_bytes = 1};
    CHECK(zaoi_classify(&obs, &behind, &rate) == ZAOI_TIER_FAR);
    CHECK(near_eq(rate, 2.0));

    /* Speed at the reference (20 units/s) adds 1.5x on top of the cone. */
    zaoi_entity fast = {.id = 4, .pos = {60, 0, 0}, .velocity = {20, 0, 0},
                        .payload_bytes = 1};
    CHECK(zaoi_classify(&obs, &fast, &rate) == ZAOI_TIER_FAR);
    CHECK(near_eq(rate, 2.0 * 1.5 * 1.5));

    CHECK(near_eq(zaoi_tier_hz(ZAOI_TIER_HERO), 60.0));
    CHECK(near_eq(zaoi_tier_hz(ZAOI_TIER_NEAR), 15.0));
    CHECK(near_eq(zaoi_tier_hz(ZAOI_TIER_FAR), 2.0));
    CHECK(near_eq(zaoi_tier_hz(ZAOI_TIER_HORIZON), 0.2));
    CHECK(near_eq(zaoi_tier_hz((zaoi_tier)9), 0.0));
    CHECK(zaoi_classify(NULL, &far_talk, NULL) == ZAOI_TIER_HORIZON);
}

static void test_near_and_interacting_beat_distant(void)
{
    /* Budget fits exactly one entry per tick. */
    zaoi_observer obs = observer(1e9, 1e9);
    CHECK(zaoi_scheduler_init(&sched_a, &obs));
    /* The distant entity has the lower id, so the tie-break favours it. */
    zaoi_entity near = entity(10, 20, 0, 0, 1, 100);
    zaoi_entity distant = entity(5, 150, 0, 0, 1, 100);
    CHECK(zaoi_upsert(&sched_a, &near));
    CHECK(zaoi_upsert(&sched_a, &distant));
    CHECK(zaoi_schedule_packet(&sched_a, DT, ENTRY + 100, &pkt_a));
    CHECK(pkt_a.count == 1 && contains(&pkt_a, 10));
    CHECK(pkt_a.dropped_count == 1);

    /* Interacting distant entity beats a non-interacting near one. The
     * bystander has the lower id, so the tie-break favours it. */
    CHECK(zaoi_scheduler_init(&sched_a, &obs));
    zaoi_entity talker = entity(40, 150, 0, 0, 1, 100);
    talker.interacting = true;
    zaoi_entity bystander = entity(30, 20, 0, 0, 1, 100);
    CHECK(zaoi_upsert(&sched_a, &bystander));
    CHECK(zaoi_upsert(&sched_a, &talker));
    CHECK(zaoi_schedule_packet(&sched_a, DT, ENTRY + 100, &pkt_a));
    CHECK(pkt_a.count == 1 && contains(&pkt_a, 40));
}

static void test_view_cone_boost(void)
{
    zaoi_observer obs = observer(1e9, 1e9);
    CHECK(zaoi_scheduler_init(&sched_a, &obs));
    /* Same tier and distance; only the cone differs. */
    zaoi_entity ahead = entity(2, 30, 0, 0, 1, 100);
    zaoi_entity behind = entity(1, -30, 0, 0, 1, 100);
    double r_ahead = 0.0, r_behind = 0.0;
    CHECK(zaoi_classify(&obs, &ahead, &r_ahead) == ZAOI_TIER_NEAR);
    CHECK(zaoi_classify(&obs, &behind, &r_behind) == ZAOI_TIER_NEAR);
    CHECK(r_ahead > r_behind);

    /* Behind has the lower id, so the tie-break would pick it. Only the cone
     * can make the entity ahead win. */
    CHECK(zaoi_upsert(&sched_a, &behind));
    CHECK(zaoi_upsert(&sched_a, &ahead));
    CHECK(zaoi_schedule_packet(&sched_a, DT, ENTRY + 100, &pkt_a));
    CHECK(pkt_a.count == 1 && contains(&pkt_a, 2));
}

static void test_starvation_free(void)
{
    /* Bandwidth is not the bottleneck; one entry fits per tick. A hero in
     * front is re-dirtied every tick and would otherwise monopolise the
     * single slot. The horizon entity must still get through. */
    zaoi_observer obs = observer(1e9, 1e9);
    CHECK(zaoi_scheduler_init(&sched_a, &obs));
    zaoi_entity horizon = entity(2, -150, 0, 0, 1, 100);
    CHECK(zaoi_upsert(&sched_a, &horizon));

    uint64_t horizon_sent_at = 0;
    size_t hero_sends = 0;
    for (uint64_t tick = 1; tick <= 2000 && horizon_sent_at == 0; tick++) {
        zaoi_entity hero = entity(1, 5, 0, 0, 1, 100);
        CHECK(zaoi_upsert(&sched_a, &hero));
        CHECK(zaoi_schedule_packet(&sched_a, DT, ENTRY + 100, &pkt_a));
        CHECK(pkt_a.count == 1);
        if (contains(&pkt_a, 2)) horizon_sent_at = tick;
        if (contains(&pkt_a, 1)) hero_sends++;
    }
    /* Expected near tick 450: the horizon accrues 0.2/s, the hero 90/s. */
    CHECK(horizon_sent_at != 0 && horizon_sent_at <= 600);
    CHECK(hero_sends > 0);
}

static void test_crowd_byte_budget(void)
{
    /* 500 entities, all dirty every tick, 100-byte payloads (108 on wire).
     * 120 s is long enough for the slowest entity to be sent once: measured
     * worst first-send is ~83 s under this overload. */
    enum { PAYLOAD = 100, ENTRY_COST = ENTRY + PAYLOAD, TICKS = 7200 };
    const double bps = 8192.0, burst = 4096.0;
    const size_t max_packet = 2048;
    zaoi_observer obs = observer(bps, burst);
    CHECK(zaoi_scheduler_init(&sched_a, &obs));

    size_t total_bytes = 0, max_seen = 0, saw_dropped = 0;
    uint32_t sent_once[ZAOI_MAX_ENTITIES] = {0};
    for (int t = 0; t < TICKS; t++) {
        for (uint32_t i = 0; i < ZAOI_MAX_ENTITIES; i++) {
            /* Spread entities from 5 to 500 units, so all tiers are present. */
            zaoi_entity e = entity(i + 1, 5.0 + i, 0.0, 0.0, 1, PAYLOAD);
            CHECK(zaoi_upsert(&sched_a, &e));
        }
        CHECK(zaoi_schedule_packet(&sched_a, DT, max_packet, &pkt_a));
        CHECK(pkt_a.bytes <= max_packet);
        CHECK(pkt_a.bytes == pkt_a.count * ENTRY_COST);
        CHECK(pkt_a.budget_utilization >= 0.0 && pkt_a.budget_utilization <= 1.0);
        CHECK(sched_a.tokens >= 0.0);
        total_bytes += pkt_a.bytes;
        CHECK(total_bytes * 60 <= 4096u * 60 + 8192u * (unsigned)(t + 1));
        if (pkt_a.bytes > max_seen) max_seen = pkt_a.bytes;
        if (pkt_a.dropped_count > 0) saw_dropped++;
        for (size_t k = 0; k < pkt_a.count; k++) {
            CHECK(pkt_a.ids[k] > 0 && pkt_a.ids[k] <= ZAOI_MAX_ENTITIES);
            sent_once[pkt_a.ids[k] - 1]++;
        }
    }

    /* Token bucket: total bytes can never exceed burst + rate * elapsed. */
    double allowance = burst + bps * (TICKS * DT);
    CHECK((double)total_bytes <= allowance + 1e-6);
    CHECK(total_bytes > 0.5 * bps * (TICKS * DT));   /* budget is actually used */
    CHECK(max_seen <= max_packet);
    CHECK(saw_dropped > 0);                          /* overload is visible */

    /* Starvation under overload: every entity is sent at least once. */
    for (uint32_t i = 0; i < ZAOI_MAX_ENTITIES; i++)
        CHECK(sent_once[i] > 0);
}

static void test_determinism_and_tie_break(void)
{
    /* Forward zero: no cone, so the three entities tie on priority. */
    zaoi_observer obs = observer(1e9, 1e9);
    obs.forward = (zaoi_vec3){0.0, 0.0, 0.0};
    CHECK(zaoi_scheduler_init(&sched_a, &obs));
    CHECK(zaoi_scheduler_init(&sched_b, &obs));

    /* Same entities, inserted in different orders. */
    zaoi_entity e7 = entity(7, 0, 30, 0, 1, 50);
    zaoi_entity e3 = entity(3, 0, 0, 30, 1, 50);
    zaoi_entity e5 = entity(5, 30, 0, 0, 1, 50);
    CHECK(zaoi_upsert(&sched_a, &e7));
    CHECK(zaoi_upsert(&sched_a, &e3));
    CHECK(zaoi_upsert(&sched_a, &e5));
    CHECK(zaoi_upsert(&sched_b, &e3));
    CHECK(zaoi_upsert(&sched_b, &e5));
    CHECK(zaoi_upsert(&sched_b, &e7));

    CHECK(zaoi_schedule_packet(&sched_a, DT, 1000, &pkt_a));
    CHECK(zaoi_schedule_packet(&sched_b, DT, 1000, &pkt_b));
    CHECK(pkt_a.count == 3);
    CHECK(pkt_a.ids[0] == 3 && pkt_a.ids[1] == 5 && pkt_a.ids[2] == 7);
    CHECK(memcmp(pkt_a.ids, pkt_b.ids, 3 * sizeof pkt_a.ids[0]) == 0);

    /* Identical inputs give identical packets over many ticks. */
    for (int t = 0; t < 40; t++) {
        uint32_t mask = (uint32_t)(t % 3) + 1;
        zaoi_entity a = entity(3, 0, 0, 30, mask, 50);
        zaoi_entity b = entity(5, 30, 0, 0, mask, 50);
        CHECK(zaoi_upsert(&sched_a, &a));
        CHECK(zaoi_upsert(&sched_b, &a));
        CHECK(zaoi_upsert(&sched_a, &b));
        CHECK(zaoi_upsert(&sched_b, &b));
        CHECK(zaoi_schedule_packet(&sched_a, DT, 120, &pkt_a));
        CHECK(zaoi_schedule_packet(&sched_b, DT, 120, &pkt_b));
        CHECK(pkt_a.count == pkt_b.count && pkt_a.bytes == pkt_b.bytes);
        CHECK(pkt_a.dropped_count == pkt_b.dropped_count);
        CHECK(memcmp(pkt_a.ids, pkt_b.ids, pkt_a.count * sizeof pkt_a.ids[0]) == 0);
        CHECK(memcmp(pkt_a.dirty_masks, pkt_b.dirty_masks,
                     pkt_a.count * sizeof pkt_a.dirty_masks[0]) == 0);
    }
}

static void test_dirty_mask_lifecycle(void)
{
    zaoi_observer obs = observer(1e9, 1e9);
    CHECK(zaoi_scheduler_init(&sched_a, &obs));

    zaoi_entity clean = entity(1, 20, 0, 0, 0, 10);
    CHECK(zaoi_upsert(&sched_a, &clean));
    CHECK(zaoi_schedule_packet(&sched_a, DT, 1000, &pkt_a));
    CHECK(pkt_a.count == 0);                     /* nothing dirty, nothing sent */

    zaoi_entity dirty = entity(1, 20, 0, 0, 0x5, 10);
    CHECK(zaoi_upsert(&sched_a, &dirty));
    CHECK(zaoi_schedule_packet(&sched_a, DT, 1000, &pkt_a));
    CHECK(pkt_a.count == 1 && pkt_a.dirty_masks[0] == 0x5);
    CHECK(pkt_a.bytes == ENTRY + 10);

    /* Sent: the pending mask is cleared, so the next tick is silent. */
    CHECK(zaoi_schedule_packet(&sched_a, DT, 1000, &pkt_a));
    CHECK(pkt_a.count == 0);

    /* NEAR tier is 15 Hz, so the interval is 4 ticks at 60 Hz. The last send
     * was one silent tick ago. Two more silent ticks follow, and the entity
     * is sent on the fourth tick after its last send. */
    dirty.dirty_mask = 0x2;
    CHECK(zaoi_upsert(&sched_a, &dirty));
    for (int tick = 2; tick <= 3; tick++) {
        CHECK(zaoi_schedule_packet(&sched_a, DT, 1000, &pkt_a));
        CHECK(pkt_a.count == 0);
    }
    CHECK(zaoi_schedule_packet(&sched_a, DT, 1000, &pkt_a));
    CHECK(pkt_a.count == 1 && pkt_a.dirty_masks[0] == 0x2);
}

static void test_bucket_and_oversize(void)
{
    /* Token bucket: 100 B/s, burst 100 B, one 100-byte entry (92 + 8). */
    zaoi_observer obs = observer(100.0, 100.0);
    CHECK(zaoi_scheduler_init(&sched_a, &obs));
    zaoi_entity e = entity(1, 20, 0, 0, 1, 92);
    CHECK(zaoi_upsert(&sched_a, &e));

    CHECK(zaoi_schedule_packet(&sched_a, 0.0, 1000, &pkt_a));
    CHECK(pkt_a.count == 1 && pkt_a.bytes == 100);
    CHECK(near_eq(pkt_a.budget_utilization, 1.0));
    CHECK(near_eq(sched_a.tokens, 0.0));

    e.dirty_mask = 1;
    CHECK(zaoi_upsert(&sched_a, &e));
    CHECK(zaoi_schedule_packet(&sched_a, 0.5, 1000, &pkt_a));
    CHECK(pkt_a.count == 0 && pkt_a.dropped_count == 1);  /* 50 tokens: not enough */
    CHECK(zaoi_schedule_packet(&sched_a, 0.5, 1000, &pkt_a));
    CHECK(pkt_a.count == 1);                             /* 100 tokens: enough */

    /* An entity larger than the packet limit is never sent, only deferred. */
    zaoi_observer roomy = observer(1e9, 1e9);
    CHECK(zaoi_scheduler_init(&sched_a, &roomy));
    zaoi_entity huge = entity(9, 20, 0, 0, 1, 5000);
    CHECK(zaoi_upsert(&sched_a, &huge));
    for (int t = 0; t < 3; t++) {
        CHECK(zaoi_schedule_packet(&sched_a, DT, 1000, &pkt_a));
        CHECK(pkt_a.count == 0 && pkt_a.dropped_count == 1);
    }
    CHECK(zaoi_remove(&sched_a, 9));
    CHECK(zaoi_schedule_packet(&sched_a, DT, 1000, &pkt_a));
    CHECK(pkt_a.count == 0 && pkt_a.dropped_count == 0);
}

static void test_wire_cost(void)
{
    zaoi_observer obs = observer(100, 100);
    zaoi_entity huge = entity(1, 1, 0, 0, 1, UINT32_MAX);
    zaoi_entity small = entity(2, 20, 0, 0, 1, 92);
    CHECK(zaoi_scheduler_init(&sched_a, &obs));
    CHECK(zaoi_upsert(&sched_a, &huge));
    CHECK(zaoi_upsert(&sched_a, &small));
    CHECK(zaoi_schedule_packet(&sched_a, DT, SIZE_MAX, &pkt_a));
    CHECK(pkt_a.count == 1 && pkt_a.ids[0] == 2);
    CHECK(pkt_a.bytes == 100 && pkt_a.dropped_count == 1);
}

static void test_mixed_cost_refill(void)
{
    zaoi_observer obs = observer(10, 100);
    zaoi_entity small = entity(1, 1, 0, 0, 1, 2);
    zaoi_entity large = entity(2, -150, 0, 0, 1, 92);
    CHECK(zaoi_scheduler_init(&sched_a, &obs));
    zaoi_entity initial = entity(3, 1, 0, 0, 1, 92);
    CHECK(zaoi_upsert(&sched_a, &initial));
    CHECK(zaoi_schedule_packet(&sched_a, 0, 100, &pkt_a));
    CHECK(pkt_a.bytes == 100);
    CHECK(zaoi_upsert(&sched_a, &large));
    for (int t = 0; t < 500; t++) {
        CHECK(zaoi_upsert(&sched_a, &small));
        CHECK(zaoi_schedule_packet(&sched_a, 1, 100, &pkt_a));
        CHECK(pkt_a.bytes <= 100);
        CHECK(pkt_a.count + pkt_a.dropped_count == 2);
        if (contains(&pkt_a, 2)) {
            CHECK(pkt_a.bytes == 100);
            return;
        }
    }
    CHECK(false);
}

static void test_extreme_inputs(void)
{
    zaoi_observer obs = observer(DBL_MAX, DBL_MAX);
    zaoi_entity e = entity(1, DBL_MAX, 0, 0, 1, 1);
    obs.pos.x = -DBL_MAX;
    obs.forward.x = DBL_MAX;
    obs.view_radius = DBL_MAX;
    double rate;
    CHECK(zaoi_classify(&obs, &e, &rate) == ZAOI_TIER_HORIZON);
    CHECK(near_eq(rate, 0.3));
    obs.pos.x = DBL_MAX;
    obs.view_radius = e.pos.y = DBL_TRUE_MIN;
    CHECK(zaoi_classify(&obs, &e, &rate) == ZAOI_TIER_FAR);
    e.pos.y = 0;
    obs.pos.x = 0;
    obs.view_radius = obs.forward.x = e.pos.x = DBL_MIN;
    CHECK(zaoi_classify(&obs, &e, &rate) == ZAOI_TIER_FAR);
    CHECK(near_eq(rate, 3));
    CHECK(zaoi_scheduler_init(&sched_a, &obs));
    CHECK(zaoi_upsert(&sched_a, &e));
    CHECK(zaoi_schedule_packet(&sched_a, DBL_MAX, 1, &pkt_a));
    CHECK(isfinite(sched_a.slots[0].priority));
    CHECK(isfinite(sched_a.tokens));
    CHECK(zaoi_scheduler_init(&sched_a, &sched_a.observer));
    CHECK(sched_a.tokens == DBL_MAX);
    e.pos.x = NAN;
    CHECK(zaoi_classify(&obs, &e, &rate) == ZAOI_TIER_HORIZON);
    CHECK(rate == 0);
}

int main(void)
{
    test_wire_cost();
    test_mixed_cost_refill();
    test_extreme_inputs();
    test_observer_validation();
    test_upsert_validation();
    test_schedule_validation();
    test_tier_classification();
    test_near_and_interacting_beat_distant();
    test_view_cone_boost();
    test_starvation_free();
    test_crowd_byte_budget();
    test_determinism_and_tie_break();
    test_dirty_mask_lifecycle();
    test_bucket_and_oversize();
    puts("zaoi tests passed");
    return 0;
}
