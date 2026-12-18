/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zaircraft/zaircraft.h"

#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t fnv_mix(uint64_t h, const void *p, size_t n)
{
    const unsigned char *b = p;
    size_t i;
    for (i = 0; i < n; i++) {
        h ^= b[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static struct zair_quat pitch_up(double theta)
{
    double half = -0.5 * theta;
    struct zair_quat q;
    q.w = cos(half);
    q.x = 0.0;
    q.y = sin(half);
    q.z = 0.0;
    return q;
}

static int transition(const struct zair_params *p)
{
    struct zair_rotor r = {2, 3, 210, 0.1, 5.7};
    struct zair_state s = {.ori.w = 1, .pos_m.z = 100};
    struct zair_hold t = {100, 60, 0, 0, 0};
    struct zair_rotor_load load;
    struct zair_vec3 wind = {};
    for (int i = 0; i <= 4000; ++i) {
        t.nacelle_tilt_rad = 1.5707963267948966 * fmin(1, i / 2500.0);
        if (!zair_vtol_step(p, &r, &s, &t, wind, 0, 0.01, &load))
            return 1;
        if (i % 500 == 0)
            printf("tilt=%.3f altitude=%.3f speed=%.3f pitch=%.4f power=%.1f\n",
                   t.nacelle_tilt_rad, s.pos_m.z, s.vel_mps.x, -2 * asin(s.ori.y), load.power_w);
    }
    return s.vel_mps.x <= 45;
}

int main(void)
{
    struct zair_params p;
    struct zair_state st;
    struct zair_controls c;
    struct zair_aero_out a;
    struct zair_vec3 wind = {0.0, 0.0, 0.0};
    double alpha = 0.0;
    double elev = 0.0;
    double thr = 0.0;
    double rho = 0.0;
    double temp = 0.0;
    uint64_t hash = UINT64_C(14695981039346656037);
    int i;
    if (!zair_default_trainer(&p))
        return 1;
    if (!zair_isa_density(0.0, &rho, &temp))
        return 1;
    if (!zair_solve_level_trim(&p, 1000.0, 40.0, 45.0, &alpha, &elev, &thr))
        return 1;
    memset(&st, 0, sizeof st);
    st.pos_m.z = 1000.0;
    st.vel_mps.x = 45.0;
    st.ori = pitch_up(alpha);
    st.fuel_kg = 40.0;
    c.elevator = elev;
    c.aileron = 0.0;
    c.rudder = 0.0;
    c.throttle = thr;
    for (i = 0; i < 120; i++) {
        if (!zair_step_rk4(&p, &st, &c, wind, 0.0, 1.0 / 60.0))
            return 1;
    }
    if (!zair_eval_aero(&p, &st, &c, wind, 0.0, &a))
        return 1;
    hash = fnv_mix(hash, &st.pos_m, sizeof st.pos_m);
    hash = fnv_mix(hash, &st.vel_mps, sizeof st.vel_mps);
    hash = fnv_mix(hash, &st.ori, sizeof st.ori);
    hash = fnv_mix(hash, &a.cl, sizeof a.cl);
    hash = fnv_mix(hash, &a.thrust_n, sizeof a.thrust_n);
    printf("zaircraft alt=%.3f spd=%.3f alpha=%.5f thr=%.4f digest=%016" PRIx64 "\n",
           st.pos_m.z, a.airspeed_mps, alpha, thr, hash);
    return transition(&p);
}
