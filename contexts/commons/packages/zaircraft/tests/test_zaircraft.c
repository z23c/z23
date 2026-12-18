/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zaircraft/zaircraft.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL %s\n", msg);
        g_fail = 1;
    }
}

static struct zair_quat pitch_up(double theta)
{
    double h = -0.5 * theta;
    struct zair_quat q;
    q.w = cos(h);
    q.x = 0.0;
    q.y = sin(h);
    q.z = 0.0;
    return q;
}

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

static uint64_t digest_state(const struct zair_state *s)
{
    uint64_t h = UINT64_C(14695981039346656037);
    h = fnv_mix(h, &s->pos_m, sizeof s->pos_m);
    h = fnv_mix(h, &s->vel_mps, sizeof s->vel_mps);
    h = fnv_mix(h, &s->ori, sizeof s->ori);
    h = fnv_mix(h, &s->omega_rad_s, sizeof s->omega_rad_s);
    h = fnv_mix(h, &s->fuel_kg, sizeof s->fuel_kg);
    h = fnv_mix(h, &s->sim_time_s, sizeof s->sim_time_s);
    return h;
}

#include "fixed_wing.h"
static void test_reject(void)
{
    struct zair_params p;
    struct zair_state st;
    struct zair_state keep;
    struct zair_controls c = {0.0, 0.0, 0.0, 0.4};
    struct zair_aero_out a;
    struct zair_vec3 wind = {0.0, 0.0, 0.0};
    double alpha = 4.0;
    double elev = 4.0;
    double thr = 4.0;
    zair_default_trainer(&p);
    expect(!zair_default_trainer(NULL), "trainer null");
    expect(!zair_solve_level_trim(&p, 1000.0, 10.0, 40.0, NULL, &elev, &thr), "trim null");
    expect(elev == 0.0 && thr == 0.0, "trim zero");
    p.dry_mass_kg = -5.0;
    expect(!zair_solve_level_trim(&p, 1000.0, 10.0, 40.0, &alpha, &elev, &thr), "neg mass");
    expect(alpha == 0.0 && elev == 0.0 && thr == 0.0, "trim mass zero");
    zair_default_trainer(&p);
    alpha = 4.0;
    elev = 4.0;
    thr = 4.0;
    expect(!zair_solve_level_trim(&p, 1000.0, 40.0, 27.6, &alpha, &elev, &thr), "trim stall speed");
    expect(alpha == 0.0 && elev == 0.0 && thr == 0.0, "trim stall zero");
    alpha = 4.0;
    elev = 4.0;
    thr = 4.0;
    expect(!zair_solve_level_trim(&p, 1000.0, 0.0, 45.0, &alpha, &elev, &thr), "trim dry fuel");
    expect(alpha == 0.0 && elev == 0.0 && thr == 0.0, "trim dry zero");
    zair_default_trainer(&p);
    p.ixx_kgm2 = 0.0;
    memset(&st, 0, sizeof st);
    st.pos_m.z = 100.0;
    st.vel_mps.x = 40.0;
    st.ori.w = 1.0;
    st.fuel_kg = 5.0;
    a.lift_n = 12.0;
    expect(!zair_eval_aero(&p, &st, &c, wind, 0.0, &a), "bad inertia");
    expect(a.lift_n == 0.0 && a.cl == 0.0 && !a.stalled, "aero zero");
    zair_default_trainer(&p);
    c.elevator = 1.2;
    keep = st;
    expect(!zair_step_rk4(&p, &st, &c, wind, 0.0, 0.01), "bad elev");
    expect(memcmp(&st, &keep, sizeof st) == 0, "state held");
    c.elevator = 0.0;
    c.throttle = NAN;
    expect(!zair_step_rk4(&p, &st, &c, wind, 0.0, 0.01), "nan thr");
    expect(memcmp(&st, &keep, sizeof st) == 0, "state held nan");
    c.throttle = 0.2;
    wind.x = NAN;
    expect(!zair_eval_aero(&p, &st, &c, wind, 0.0, &a), "nan wind");
    expect(a.drag_n == 0.0, "wind zero");
    wind.x = 0.0;
    expect(!zair_step_rk4(&p, &st, &c, wind, 0.0, 0.0), "dt0");
    expect(!zair_step_rk4(NULL, &st, &c, wind, 0.0, 0.01), "null p");
}

static void test_digest(void)
{
    struct zair_params p;
    struct zair_state st;
    struct zair_controls c;
    double alpha = 0.0;
    double elev = 0.0;
    double thr = 0.0;
    uint64_t h;
    zair_default_trainer(&p);
    zair_solve_level_trim(&p, 1000.0, 40.0, 45.0, &alpha, &elev, &thr);
    memset(&st, 0, sizeof st);
    st.pos_m.z = 1000.0;
    st.vel_mps.x = 45.0;
    st.ori = pitch_up(alpha);
    st.fuel_kg = 40.0;
    c.elevator = elev;
    c.aileron = 0.0;
    c.rudder = 0.0;
    c.throttle = thr;
    expect(fly(&p, &st, c, 2.0), "digest fly");
    h = digest_state(&st);
    printf("digest=%016" PRIx64 "\n", h);
    expect(h != 0, "digest nonzero");
}

static const struct zair_rotor twin = {2, 2.4, 185, 0.05, 5.7};

static struct zair_rotor_load hover(double altitude, double height)
{
    struct zair_params p;
    zair_default_trainer(&p);
    struct zair_state s = {.ori.w = 1, .pos_m.z = altitude, .vel_mps.z = -0.2,
                           .omega_rad_s = {0.015, -0.01, 0.03}};
    struct zair_hold t = {altitude, 60, 0, 0, 0};
    struct zair_rotor_load load = {};
    double peak = 0;
    for (int i = 0; i < 2000; ++i) {
        if (!zair_vtol_step(&p, &twin, &s, &t, (struct zair_vec3){}, altitude - height, 0.01, &load)) {
            expect(0, "hover integration");
            break;
        }
        peak = fmax(peak, fabs(s.pos_m.z - altitude));
    }
    expect(peak <= 0.15 && fabs(s.vel_mps.z) < 0.001, "altitude recovery");
    expect(fabs(s.omega_rad_s.z) < 0.001 && hypot(s.ori.x, s.ori.y) < 0.001, "attitude recovery");
    printf("hover alt=%.0f h=%.2f peak=%.5f collective=%.5f power=%.2f\n",
           altitude, height, peak, load.collective_rad, load.power_w);
    return load;
}

static void test_rotor(void)
{
    struct zair_rotor_load high = hover(100, 100), low = hover(100, 0.8 * twin.radius_m);
    expect(low.power_w < 0.92 * high.power_w && low.collective_rad < high.collective_rad,
           "low elevation cushion");
    high = hover(2000, 100);
    low = hover(2000, 0.8 * twin.radius_m);
    expect(high.power_w > 0 && low.power_w <= 0.92 * high.power_w, "cushion power");
    expect(low.collective_rad <= 0.92 * high.collective_rad, "cushion collective");
    struct zair_rotor main_disk = {1, 5, 200, 0.08, 5.7};
    struct zair_pitch c = {.collective_rad = 0.14};
    struct zair_vec3 air = {};
    expect(zair_rotor_eval(&main_disk, &c, 1.2, 0, air, &low), "ground clamp");
    expect(low.moment_nm.z < 0, "shaft torque");
    c.tail_trim = 1;
    expect(zair_rotor_eval(&main_disk, &c, 1.2, 2.5, air, &high), "tail trim");
    expect(high.moment_nm.z == 0 && low.thrust_n == high.thrust_n, "balanced and clamped");
    air.z = -high.induced_mps;
    expect(zair_rotor_eval(&main_disk, &c, 1.2, 2.5, air, &low)
           && low.induced_mps > high.induced_mps, "descent inflow");
    c.yaw = 1;
    expect(zair_rotor_eval(&twin, &c, 1.2, 20, air, &low) && low.moment_nm.z > 0,
           "differential yaw");
}

static void test_transition(void)
{
    struct zair_params p;
    zair_default_trainer(&p);
    struct zair_state s = {.ori.w = 1, .pos_m.z = 100};
    struct zair_hold t = {100, 60, 0, 0, 0};
    struct zair_rotor_load load = {};
    struct zair_vec3 wind = {};
    for (int i = 0; i <= 4000; ++i) {
        t.nacelle_tilt_rad = 1.5707963267948966 * fmin(1, i / 2500.0);
        if (!zair_vtol_step(&p, &twin, &s, &t, wind, 0, 0.01, &load)) {
            expect(0, "transition integration");
            return;
        }
        expect(fabs(2 * asin(s.ori.y)) < 0.2 && fabs(s.pos_m.z - 100) < 2, "transition bounds");
        expect(isfinite(load.power_w) && isfinite(s.vel_mps.x), "finite transition");
    }
    struct zair_aero_out a;
    struct zair_controls wing = {};
    expect(zair_eval_aero(&p, &s, &wing, wind, 0, &a), "cruise aero");
    expect(s.vel_mps.x > 45 && a.lift_n > 0.98 * p.dry_mass_kg * 9.80665
           && load.force_n.z < 1, "wing borne");
}

static void test_mach(void)
{
    struct zair_mach m = {};
    expect(zair_mach_eval(0, 0, 0.85, &m) && fabs(m.sound_mps - 340.3) < 0.1, "sound speed");
    struct zair_params base, corrected;
    zair_default_trainer(&base);
    struct zair_state s = {.ori.w = 1};
    struct zair_controls wing = {};
    struct zair_aero_out a = {};
    double subsonic = 0;
    double prev = 0;
    for (int i = 750; i <= 1200; ++i) {
        expect(zair_mach_eval(0, m.sound_mps * i / 1000, 0.85, &m), "Mach evaluation");
        expect(isfinite(m.slope_factor) && m.wave_cd >= prev && m.wave_cd - prev < 0.002,
               "smooth drag rise");
        if (i == 750)
            expect(m.wave_cd < 0.001 && fabs(m.slope_factor - 1 / sqrt(1 - 0.75*0.75)) < 1e-9,
                   "subsonic slope");
        if (i == 1050)
            expect(m.wave_cd > 0.08, "transonic penalty");
        s.vel_mps.x = m.sound_mps * i / 1000;
        expect(zair_mach_params(&base, 0, s.vel_mps.x, 0.85, &corrected)
               && zair_eval_aero(&corrected, &s, &wing, (struct zair_vec3){}, 0, &a), "Mach loads");
        if (i == 750)
            subsonic = a.cd;
        if (i == 1050)
            expect(a.cd > subsonic + 0.08, "total drag rise");
        prev = m.wave_cd;
    }
}

static void test_wind(void)
{
    struct zair_wind w = {.sigma_mps = {1, 2, 3}, .length_m = {30, 20, 10}};
    struct zair_gust a = {.seed = 509}, b = a;
    struct zair_vec3 x = {}, y = {};
    double square[3] = {}, sum[3] = {};
    int n = 100000;
    for (int i = 0; i < n; ++i) {
        expect(zair_wind_step(&w, &a, 100, 50, 0.02, &x), "gust");
        expect(zair_wind_step(&w, &b, 100, 50, 0.02, &y) && !memcmp(&x, &y, sizeof x),
               "repeatable gusts");
        double v[] = {x.x, x.y, x.z};
        for (int j = 0; j < 3; ++j) {
            square[j] += v[j] * v[j];
            sum[j] += v[j];
        }
    }
    for (int j = 0; j < 3; ++j) {
        double rms = sqrt(square[j] / n);
        printf("gust axis=%d rms=%.4f\n", j, rms);
        expect(fabs(rms / (j + 1) - 1) < 0.08 && fabs(sum[j] / n) < 0.15, "gust RMS and mean");
    }
    w.sigma_mps = (struct zair_vec3){};
    w.shear_per_s.y = 0.03;
    w.downdraft_mps = 8;
    w.width_m = 20;
    w.center_m = 100;
    expect(zair_wind_step(&w, &a, 100, 50, 0.02, &x) && x.y == 3 && x.z == -8, "shear and sink");
}

int main(void)
{
    test_isa();
    test_trim_hold();
    test_glide();
    test_stall();
    test_ground();
    test_climb();
    test_reject();
    test_digest();
    test_rotor();
    test_transition();
    test_mach();
    test_wind();
    if (g_fail) {
        fprintf(stderr, "zaircraft tests failed\n");
        return 1;
    }
    printf("zaircraft tests passed\n");
    return 0;
}
