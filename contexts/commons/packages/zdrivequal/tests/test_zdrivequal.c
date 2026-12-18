/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zdrivequal/zdrivequal.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d failed: %s\n", __LINE__, #expr); return false; \
} } while (0)

static bool rejects(uint32_t mask)
{
    struct zdq_report r;
    unsigned char zero[sizeof r] = {0};
    memset(&r, 0xa5, sizeof r);
    CHECK(!zdq_run_suite(mask, &r));
    CHECK(memcmp(&r, zero, sizeof r) == 0);
    return true;
}

static bool selected(uint32_t mask, const struct zdq_report *all)
{
    struct zdq_report r;
    CHECK(zdq_run_suite(mask, &r));
    CHECK(r.passed == mask);
    CHECK(r.peak_speed_mps == ((mask & ZDQ_BRAKING) ? all->peak_speed_mps : 0));
    CHECK(r.stopping_dist_m == ((mask & ZDQ_BRAKING) ? all->stopping_dist_m : 0));
    CHECK(r.slalom_err_m == ((mask & ZDQ_SLALOM) ? all->slalom_err_m : 0));
    CHECK(r.direct_hits == ((mask & ZDQ_OBSTACLE) ? 1u : 0u));
    CHECK(r.avoid_hits == 0);
    CHECK(r.max_cam_lag_m > 0 && r.max_cam_lag_m <= all->max_cam_lag_m);
    CHECK(r.max_cam_jitter_m > 0 && r.max_cam_jitter_m <= all->max_cam_jitter_m);
    CHECK((r.digest == all->digest) == (mask == ZDQ_ALL));
    return true;
}

static bool qualify(void)
{
    struct zdq_report r;
    CHECK(!zdq_qualify_all(NULL));
    CHECK(!zdq_run_suite(ZDQ_CHASE, NULL));
    CHECK(rejects(0));
    CHECK(rejects(ZDQ_ALL + 1));
    CHECK(rejects(UINT32_MAX));
    CHECK(zdq_qualify_all(&r));
    CHECK(r.passed == ZDQ_ALL);
    CHECK(r.peak_speed_mps >= 20 && r.peak_speed_mps < 20.1);
    CHECK(r.stopping_dist_m > 19 && r.stopping_dist_m < 20);
    CHECK(r.slalom_err_m > 0 && r.slalom_err_m < 0.3);
    CHECK(r.direct_hits == 1 && r.avoid_hits == 0);
    CHECK(r.max_cam_lag_m < 1.5 && r.max_cam_jitter_m < 0.025);
    CHECK(r.digest == UINT64_C(0xf7219b48073ee780));
    for (uint32_t mask = 1; mask <= ZDQ_ALL; ++mask)
        CHECK(selected(mask, &r));
    printf("zdrivequal passed, digest=%016" PRIx64 "\n", r.digest);
    return true;
}

static bool terrain_course(void)
{
    struct zdq_terrain_cfg c;
    struct zdq_terrain_report r, repeat;
    zdq_default_terrain_cfg(&c);
    CHECK(c.course_length_m == 1000);
    CHECK(zdq_run_terrain_traversal(&c, &r));
    CHECK(r.passed && r.fault_flags == 0);
    CHECK(r.distance_traveled_m >= 1000 && r.distance_traveled_m < 1005);
    CHECK(r.surface_transitions == 3 && r.elevation_gain_m > 25);
    CHECK(r.airborne_ticks > 0 && r.airborne_ticks * c.dt <= 0.65);
    CHECK(r.peak_vertical_g > 1 && r.peak_vertical_g <= 3.5);
    CHECK(r.max_pitch_rad > 0.10 && r.max_roll_rad > 0 && r.max_roll_rad < 0.65);
    CHECK(r.max_lateral_err_m < 0.75);
    CHECK(r.max_cam_lag_m < 2 && r.max_cam_jitter_m < 0.09);
    CHECK(r.final_stop_speed_mps < 0.25);
    CHECK(zdq_run_terrain_traversal(&c, &repeat) && repeat.digest == r.digest);
    CHECK(r.digest == UINT64_C(0x7ac174dda387adcc));
    printf("terrain traversal passed, digest=%016" PRIx64 "\n", r.digest);
    return true;
}

static bool terrain_fault(struct zdq_terrain_cfg cfg, uint32_t expected)
{
    struct zdq_terrain_report r, repeat;
    CHECK(zdq_run_terrain_traversal(&cfg, &r));
    CHECK(!r.passed && r.fault_flags == expected);
    CHECK(zdq_run_terrain_traversal(&cfg, &repeat));
    CHECK(repeat.fault_flags == r.fault_flags && repeat.digest == r.digest);
    return true;
}

static bool terrain_rejects(const struct zdq_terrain_cfg *cfg)
{
    struct zdq_terrain_report r;
    unsigned char zero[sizeof r] = {0};
    memset(&r, 0xa5, sizeof r);
    CHECK(!zdq_run_terrain_traversal(cfg, &r));
    CHECK(memcmp(&r, zero, sizeof r) == 0);
    return true;
}

static bool terrain_validation(void)
{
    struct zdq_terrain_cfg c;
    zdq_default_terrain_cfg(NULL);
    zdq_default_terrain_cfg(&c);
    assert(!zdq_run_terrain_traversal(&c, NULL));
    CHECK(terrain_rejects(NULL));
    double *fields[] = {&c.course_length_m, &c.target_speed_mps, &c.dt,
                        &c.asphalt_mu, &c.gravel_mu, &c.wet_mu, &c.crest_mu};
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
        *fields[i] = NAN;
        CHECK(terrain_rejects(&c));
        *fields[i] = INFINITY;
        CHECK(terrain_rejects(&c));
        *fields[i] = -1;
        CHECK(terrain_rejects(&c));
        if (i < 3) {
            *fields[i] = 0;
            CHECK(terrain_rejects(&c));
        }
        zdq_default_terrain_cfg(&c);
    }
    return true;
}

static bool terrain(void)
{
    struct zdq_terrain_cfg icy, fast, slow;
    zdq_default_terrain_cfg(&icy);
    fast = icy;
    slow = icy;
    icy.wet_mu = 0.08;
    fast.target_speed_mps = 45;
    slow.target_speed_mps = 5;
    return terrain_course() &&
           terrain_fault(icy, ZDQ_TERRAIN_GRIP | ZDQ_TERRAIN_LINE) &&
           terrain_fault(fast, ZDQ_TERRAIN_GRIP | ZDQ_TERRAIN_CAMERA | ZDQ_TERRAIN_LANDING) &&
           terrain_fault(slow, ZDQ_TERRAIN_LANDING) &&
           terrain_validation();
}

int main(void)
{
    return qualify() && terrain() ? 0 : 1;
}
