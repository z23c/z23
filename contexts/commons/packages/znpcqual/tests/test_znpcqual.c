/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znpcqual/znpcqual.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void expect(bool ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "FAIL: %s\n", what);
        ++failures;
    }
}

static void city_tier(uint32_t count, uint64_t golden)
{
    static struct znq_city_agent agents[ZNQ_CITY_MAX_ACTIVE + 1];
    const struct znq_city_cfg cfg = {count, 100000, 4097, 0.125};
    struct znq_city_workspace ws = {agents, count + 1};
    struct znq_city_report first, repeat;
    unsigned char guard[sizeof agents[0]];
    memset(agents, 0xa5, sizeof agents);
    memcpy(guard, &agents[count], sizeof guard);
    assert(znq_run_city_scale(&cfg, &ws, &first));
    assert(memcmp(guard, &agents[count], sizeof guard) == 0);
    memset(agents, 0x5a, count * sizeof agents[0]);
    assert(znq_run_city_scale(&cfg, &ws, &repeat));
    assert(memcmp(guard, &agents[count], sizeof guard) == 0);
    assert(first.passed && repeat.passed && first.fault_flags == 0);
    assert(first.active_agents == count && first.distant_residents == 100000);
    assert(first.total_population == count + 100000u);
    assert(first.conservation_errors == 0 && first.collision_count == 0);
    assert(first.promotions == 16u * count && first.demotions == first.promotions);
    assert(first.schedule_arrivals > count && first.avoidance_maneuvers > 0);
    assert(first.min_separation_m > 0.4 && first.min_separation_m < 1.0);
    assert(first.digest == repeat.digest && first.min_separation_m == repeat.min_separation_m);
    printf("city=%" PRIu32 " fnv1a64=%016" PRIx64 " distance=%.3f arrivals=%" PRIu64
           " avoidance=%" PRIu64 " promotions=%" PRIu64 "\n",
           count, first.digest, first.min_separation_m, first.schedule_arrivals,
           first.avoidance_maneuvers, first.promotions);
    expect(first.digest == golden, "city replay fingerprint");
}

static void reject_city(const struct znq_city_cfg *cfg, struct znq_city_workspace *ws)
{
    struct znq_city_report out;
    const unsigned char zero[sizeof out] = {0};
    memset(&out, 0xa5, sizeof out);
    assert(!znq_run_city_scale(cfg, ws, &out));
    assert(memcmp(&out, zero, sizeof out) == 0);
}

static void city_validation(void)
{
    struct znq_city_agent agent;
    unsigned char guard[sizeof agent];
    memset(&agent, 0xa5, sizeof agent);
    memcpy(guard, &agent, sizeof guard);
    const struct znq_city_cfg valid = {1, 100000, 4097, 0.125};
    struct znq_city_workspace ws = {&agent, 1};
    struct znq_city_workspace short_ws = {&agent, 0}, null_agents = {NULL, 1};
    reject_city(NULL, &ws);
    reject_city(&valid, NULL);
    reject_city(&valid, &null_agents);
    reject_city(&valid, &short_ws);
    assert(!znq_run_city_scale(&valid, &ws, NULL));
    const struct znq_city_cfg invalid[] = {
        {0, 100000, 4097, 0.125}, {1, 100000, 0, 0.125},
        {1, 100000, 4097, NAN}, {1, 100000, 4097, INFINITY},
        {1, 100000, 4097, 0.0}, {1, 100000, 4097, -0.125}
    };
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i)
        reject_city(&invalid[i], &ws);
    assert(memcmp(&agent, guard, sizeof guard) == 0);

    const struct znq_city_cfg short_run = {1, UINT32_MAX, 1, 0.125};
    struct znq_city_report out;
    assert(!znq_run_city_scale(&short_run, &ws, &out));
    assert(!out.passed && out.fault_flags == ZNQ_CITY_COVERAGE);
    assert(out.total_population == (uint64_t)UINT32_MAX + 1);
    assert(out.conservation_errors == 0 && out.collision_count == 0);
}

static void city_sparse_handoff(void)
{
    struct znq_city_agent agents[100];
    struct znq_city_workspace ws = {agents, 100};
    /* Only the already active district has enough statistical residents. */
    const struct znq_city_cfg cfg = {100, 1585, 4097, 0.125};
    struct znq_city_report out;
    assert(!znq_run_city_scale(&cfg, &ws, &out));
    assert(out.fault_flags == ZNQ_CITY_COVERAGE && out.conservation_errors == 0);
    assert(out.promotions == 0 && out.demotions == 0 && out.schedule_arrivals > 0);
}

int main(void)
{
    struct znq_report r, repeat;
    memset(&r, 0xa5, sizeof r);
    expect(!znq_run_suite(NULL), "reject null output");
    if (!znq_run_suite(&r) || !znq_run_suite(&repeat)) {
        fputs("courtyard simulation failed\n", stderr);
        return 1;
    }
    expect(r.paths == 12 && r.longest_path == 12, "bounded obstacle detours");
    expect(r.min_distance > 0.4 && r.min_distance < 0.5, "close, clear crossings");
    expect(r.arrivals == 12 && r.avoidance_ticks >= 12, "avoidance and completion");
    for (unsigned i = ZNQ_PATROL; i <= ZNQ_GOAL; ++i)
        expect(r.entries[i] == 12, "one entry per mode per character");
    expect(r.steps == 2160 && r.running_steps > 0 && r.running_steps < r.steps,
           "three seconds of varied locomotion");
    expect(r.digest == repeat.digest && r.min_distance == repeat.min_distance,
           "independent identical runs");
    expect(r.digest == UINT64_C(0x5dcb490f7b8e50fb), "courtyard replay fingerprint");
    printf("fnv1a64=%016" PRIx64 " distance=%.9f avoidance=%u running=%u\n",
           r.digest, r.min_distance, r.avoidance_ticks, r.running_steps);
    city_tier(100, UINT64_C(0x2963ae7e332abf5d));
    city_tier(500, UINT64_C(0x09f95a497b40af7b));
    city_tier(1000, UINT64_C(0x9c436f8710a6abb5));
    city_validation();
    city_sparse_handoff();
    return failures != 0;
}
