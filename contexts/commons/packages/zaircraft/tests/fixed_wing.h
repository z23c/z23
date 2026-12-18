/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
static void test_isa(void)
{
    double rho = 1.0;
    double temp = 1.0;
    double rho10 = 0.0;
    double t10 = 0.0;
    expect(zair_isa_density(0.0, &rho, &temp), "isa sea");
    expect(fabs(rho - 1.225) < 1e-12, "isa rho0");
    expect(fabs(temp - 288.15) < 1e-12, "isa t0");
    expect(zair_isa_density(10000.0, &rho10, &t10), "isa 10km");
    expect(fabs(rho10 - 0.4135) / 0.4135 < 0.01, "isa rho 10km");
    rho = 9.0;
    temp = 9.0;
    expect(!zair_isa_density(-1.0, &rho, &temp), "isa neg");
    expect(rho == 0.0 && temp == 0.0, "isa neg zero");
    expect(!zair_isa_density(20000.1, &rho, &temp), "isa high");
    expect(!zair_isa_density(NAN, &rho, &temp), "isa nan");
}

static int fly(const struct zair_params *p, struct zair_state *st, struct zair_controls c,
               double seconds)
{
    int n = (int)llround(seconds * 60.0);
    int i;
    struct zair_vec3 wind = {0.0, 0.0, 0.0};
    for (i = 0; i < n; i++) {
        if (!zair_step_rk4(p, st, &c, wind, 0.0, 1.0 / 60.0))
            return 0;
    }
    return 1;
}

static void test_trim_hold(void)
{
    struct zair_params p;
    struct zair_state st;
    struct zair_controls c;
    struct zair_aero_out a;
    double alpha = 0.0;
    double elev = 0.0;
    double thr = 0.0;
    double alt0;
    double spd0;
    struct zair_vec3 wind = {0.0, 0.0, 0.0};
    expect(zair_default_trainer(&p), "trainer");
    expect(p.dry_mass_kg > 1000.0 && p.dry_mass_kg < 1200.0, "trainer mass");
    expect(fabs(p.wing_area_m2 - 16.2) < 1e-12, "trainer area");
    expect(fabs(p.wing_span_m - 11.0) < 1e-12, "trainer span");
    expect(zair_solve_level_trim(&p, 1000.0, 40.0, 45.0, &alpha, &elev, &thr), "trim");
    memset(&st, 0, sizeof st);
    st.pos_m.z = 1000.0;
    st.vel_mps.x = 45.0;
    st.ori = pitch_up(alpha);
    st.fuel_kg = 40.0;
    c.elevator = elev;
    c.aileron = 0.0;
    c.rudder = 0.0;
    c.throttle = thr;
    expect(zair_eval_aero(&p, &st, &c, wind, 0.0, &a), "eval trim");
    expect(!a.stalled, "trim not stalled");
    expect(fabs(a.alpha_rad - alpha) < 1e-6, "trim alpha");
    alt0 = st.pos_m.z;
    spd0 = a.airspeed_mps;
    expect(fly(&p, &st, c, 10.0), "trim fly");
    expect(zair_eval_aero(&p, &st, &c, wind, 0.0, &a), "eval after");
    expect(fabs(st.pos_m.z - alt0) < 2.0, "alt hold");
    expect(fabs(a.airspeed_mps - spd0) < 0.5, "speed hold");
    expect(isfinite(st.pos_m.x) && isfinite(st.pos_m.z), "trim finite");
}

static void test_glide(void)
{
    struct zair_params p;
    struct zair_state st;
    struct zair_controls c;
    struct zair_aero_out a;
    double alpha = 0.08;
    double cl;
    double cd;
    double gamma;
    double theta;
    double rho = 0.0;
    double temp = 0.0;
    double lift;
    double q;
    double speed;
    double x0;
    double z0;
    double ratio;
    double ld;
    struct zair_vec3 wind = {0.0, 0.0, 0.0};
    zair_default_trainer(&p);
    cl = p.cl0 + p.cl_alpha * alpha;
    cd = p.cd0 + p.induced_k * cl * cl;
    gamma = atan(cd / cl);
    theta = alpha - gamma;
    expect(zair_isa_density(1500.0, &rho, &temp), "glide isa");
    lift = p.dry_mass_kg * 9.80665 * cos(gamma);
    q = lift / (p.wing_area_m2 * cl);
    speed = sqrt(2.0 * q / rho);
    memset(&st, 0, sizeof st);
    st.pos_m.z = 1500.0;
    st.vel_mps.x = speed * cos(gamma);
    st.vel_mps.z = -speed * sin(gamma);
    st.ori = pitch_up(theta);
    st.fuel_kg = 0.0;
    c.elevator = -(p.cm0 + p.cm_alpha * alpha) / p.cm_de;
    c.aileron = 0.0;
    c.rudder = 0.0;
    c.throttle = 0.0;
    expect(zair_eval_aero(&p, &st, &c, wind, 0.0, &a), "glide eval");
    expect(a.lift_n > 0.0 && a.drag_n > 0.0, "glide forces");
    ld = a.lift_n / a.drag_n;
    x0 = st.pos_m.x;
    z0 = st.pos_m.z;
    expect(fly(&p, &st, c, 12.0), "glide fly");
    ratio = (st.pos_m.x - x0) / (z0 - st.pos_m.z);
    expect(z0 > st.pos_m.z, "glide descended");
    expect(fabs(ratio - ld) / ld < 0.05, "glide ratio");
}

static double cl_of(const struct zair_params *p, double alpha)
{
    struct zair_state st;
    struct zair_controls c;
    struct zair_aero_out a;
    struct zair_vec3 wind = {0.0, 0.0, 0.0};
    memset(&st, 0, sizeof st);
    memset(&c, 0, sizeof c);
    st.pos_m.z = 1000.0;
    st.vel_mps.x = 40.0;
    st.ori = pitch_up(alpha);
    st.fuel_kg = 10.0;
    if (!zair_eval_aero(p, &st, &c, wind, 0.0, &a))
        return NAN;
    return a.cl;
}

static void test_stall(void)
{
    struct zair_params p;
    struct zair_state st;
    struct zair_controls c;
    struct zair_aero_out a;
    struct zair_vec3 wind = {0.0, 0.0, 0.0};
    double linear;
    int i;
    int saw = 0;
    zair_default_trainer(&p);
    memset(&st, 0, sizeof st);
    st.pos_m.z = 800.0;
    st.vel_mps.x = 15.0;
    st.vel_mps.z = -40.0;
    st.ori.w = 1.0;
    st.fuel_kg = 20.0;
    memset(&c, 0, sizeof c);
    c.throttle = 0.4;
    expect(zair_eval_aero(&p, &st, &c, wind, 0.0, &a), "stall eval");
    linear = p.cl0 + p.cl_alpha * a.alpha_rad;
    expect(a.stalled, "stalled flag");
    expect(a.cl < linear - 0.5, "cl dropped");
    expect(isfinite(a.cl) && isfinite(a.cd) && isfinite(a.lift_n), "stall finite");
    memset(&st, 0, sizeof st);
    st.pos_m.z = 1000.0;
    st.vel_mps.x = 42.0;
    st.ori.w = 1.0;
    st.fuel_kg = 30.0;
    memset(&c, 0, sizeof c);
    c.elevator = -1.0;
    c.throttle = 0.7;
    for (i = 0; i < 180; i++) {
        expect(zair_step_rk4(&p, &st, &c, wind, 0.0, 1.0 / 60.0), "pull step");
        expect(zair_eval_aero(&p, &st, &c, wind, 0.0, &a), "pull eval");
        expect(isfinite(a.cl) && isfinite(st.vel_mps.x) && isfinite(st.pos_m.z), "pull finite");
        if (a.stalled)
            saw = 1;
    }
    expect(saw, "pull stalled");
    {
        double prev = 0.0;
        double a;
        int nstep = 0;
        for (a = p.alpha_stall_rad - 0.02; a <= p.alpha_stall_rad + 0.35; a += 0.01) {
            double cl = cl_of(&p, a);
            expect(isfinite(cl), "stall cl finite");
            if (a <= p.alpha_stall_rad + 1e-12)
                prev = cl;
            else {
                expect(cl <= prev, "stall cl non-increase");
                expect(cl < prev, "stall cl drops");
                prev = cl;
                nstep++;
            }
        }
        expect(nstep > 10, "stall samples");
        prev = cl_of(&p, p.alpha_stall_rad);
        expect(fabs(cl_of(&p, p.alpha_stall_rad + 1e-6) - prev) < 1e-4, "stall continuous");
        expect(cl_of(&p, p.alpha_stall_rad + 1e-4) <= prev, "stall no jump up");
    }
    {
        double prev;
        double a;
        int nstep = 0;
        p.cl_max = 1.0;
        prev = cl_of(&p, p.alpha_stall_rad);
        expect(isfinite(prev), "flat stall finite");
        for (a = p.alpha_stall_rad + 0.05; a <= 1.2 + 1e-9; a += 0.05) {
            double cl = cl_of(&p, a);
            expect(isfinite(cl), "flat cl finite");
            expect(cl < prev, "flat cl strictly falls");
            prev = cl;
            nstep++;
        }
        expect(nstep >= 18, "flat samples");
    }
}

static void test_ground(void)
{
    struct zair_params p;
    struct zair_state hi;
    struct zair_state lo;
    struct zair_controls c = {0.0, 0.0, 0.0, 0.0};
    struct zair_aero_out ah;
    struct zair_aero_out al;
    struct zair_vec3 wind = {0.0, 0.0, 0.0};
    zair_default_trainer(&p);
    memset(&hi, 0, sizeof hi);
    memset(&lo, 0, sizeof lo);
    hi.pos_m.z = 1000.0;
    lo.pos_m.z = 0.4;
    hi.vel_mps.x = 40.0;
    lo.vel_mps.x = 40.0;
    hi.ori.w = 1.0;
    lo.ori.w = 1.0;
    hi.fuel_kg = 10.0;
    lo.fuel_kg = 10.0;
    expect(zair_eval_aero(&p, &hi, &c, wind, 0.0, &ah), "ge hi");
    expect(zair_eval_aero(&p, &lo, &c, wind, 0.0, &al), "ge lo");
    expect(al.cl > ah.cl, "ge lift");
    expect(al.cd < ah.cd, "ge drag");
    expect(lo.pos_m.z - 0.0 < p.wing_span_m, "ge inside span");
    memset(&lo, 0, sizeof lo);
    lo.pos_m.z = 0.0;
    lo.ori.w = 1.0;
    lo.fuel_kg = 10.0;
    expect(zair_step_rk4(&p, &lo, &c, wind, 0.0, 1.0 / 60.0), "sea rest");
    expect(lo.pos_m.z == 0.0, "sea rest z");
    expect(lo.vel_mps.z == 0.0, "sea rest vz");
    memset(&lo, 0, sizeof lo);
    lo.pos_m.z = 0.01;
    lo.vel_mps.x = 25.0;
    lo.vel_mps.z = -3.0;
    lo.ori.w = 1.0;
    lo.fuel_kg = 10.0;
    expect(zair_step_rk4(&p, &lo, &c, wind, 0.0, 0.05), "touchdown");
    expect(lo.pos_m.z >= 0.0, "touch z");
    expect(lo.vel_mps.z >= 0.0, "touch vz");
}

static void test_climb(void)
{
    struct zair_params p;
    struct zair_state st;
    struct zair_controls c;
    double alpha = 0.0;
    double elev = 0.0;
    double thr = 0.0;
    double z0;
    double fuel0;
    double prev;
    int i;
    struct zair_vec3 wind = {0.0, 0.0, 0.0};
    zair_default_trainer(&p);
    expect(zair_solve_level_trim(&p, 600.0, 50.0, 42.0, &alpha, &elev, &thr), "climb trim");
    memset(&st, 0, sizeof st);
    st.pos_m.z = 600.0;
    st.vel_mps.x = 42.0;
    st.ori = pitch_up(alpha);
    st.fuel_kg = 50.0;
    memset(&c, 0, sizeof c);
    c.elevator = elev;
    c.throttle = 1.0;
    z0 = st.pos_m.z;
    fuel0 = st.fuel_kg;
    prev = fuel0;
    for (i = 0; i < 600; i++) {
        expect(zair_step_rk4(&p, &st, &c, wind, 0.0, 1.0 / 60.0), "climb step");
        expect(st.fuel_kg <= prev + 1e-12, "fuel mono");
        expect(st.fuel_kg >= 0.0, "fuel floor");
        prev = st.fuel_kg;
    }
    expect(st.pos_m.z > z0 + 5.0, "climbed");
    expect(st.fuel_kg < fuel0, "burned");
}
