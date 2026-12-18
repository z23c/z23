/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
static double ge_phi(double agl, double span)
{
    double hb;
    double x;
    if (agl >= span)
        return 1.0;
    if (agl <= 0.0)
        return 0.0;
    hb = agl / span;
    x = 16.0 * hb;
    return (x * x) / (1.0 + x * x);
}

static void coeff_cl_cd(const struct zair_params *p, double alpha, double agl,
                        double *cl, double *cd, int *stalled)
{
    double ls = 1.0 + 0.20 * (1.0 - ge_phi(agl, p->wing_span_m));
    double ks = ge_phi(agl, p->wing_span_m);
    double cl_lin = (p->cl0 + p->cl_alpha * alpha) * ls;
    double excess;
    double cl_peak;
    double decay;
    double sign;
    if (fabs(alpha) <= p->alpha_stall_rad) {
        *stalled = 0;
        *cl = cl_lin;
        if (*cl > p->cl_max)
            *cl = p->cl_max;
        if (*cl < -p->cl_max)
            *cl = -p->cl_max;
    } else {
        /* Smooth decay from the exact stall peak. Continuous at excess == 0
         * and strictly monotone in |alpha| for every cl_max > 0. */
        *stalled = 1;
        sign = alpha >= 0.0 ? 1.0 : -1.0;
        cl_peak = (p->cl0 + p->cl_alpha * p->alpha_stall_rad * sign) * ls;
        if (cl_peak > p->cl_max)
            cl_peak = p->cl_max;
        if (cl_peak < -p->cl_max)
            cl_peak = -p->cl_max;
        excess = fabs(alpha) - p->alpha_stall_rad;
        decay = 1.0 / (1.0 + 3.0 * excess);
        *cl = cl_peak * decay;
    }
    *cd = p->cd0 + p->induced_k * ks * (*cl) * (*cl);
    if (*stalled) {
        excess = fabs(alpha) - p->alpha_stall_rad;
        *cd += 1.15 * (1.0 - exp(-excess / 0.22));
    }
    if (*cd < p->cd0)
        *cd = p->cd0;
}

static int isa_values(double h, double *temp, double *rho)
{
    double t_ratio;
    double rho11;
    if (h <= k_h11) {
        *temp = k_t0 - k_lapse * h;
        t_ratio = *temp / k_t0;
        *rho = k_rho0 * pow(t_ratio, k_exp);
    } else {
        *temp = k_t11;
        rho11 = k_rho0 * pow(k_t11 / k_t0, k_exp);
        *rho = rho11 * exp(-k_g * (h - k_h11) / (k_r * k_t11));
    }
    return finite_d(*temp) && finite_d(*rho) && *rho > 0.0;
}

bool zair_isa_density(double altitude_m, double *out_density_kgm3, double *out_temp_k)
{
    double temp = 0.0;
    double rho = 0.0;
    if (out_density_kgm3)
        *out_density_kgm3 = 0.0;
    if (out_temp_k)
        *out_temp_k = 0.0;
    if (!out_density_kgm3 || !out_temp_k)
        return false;
    if (!finite_d(altitude_m) || altitude_m < 0.0 || altitude_m > k_hmax)
        return false;
    if (!isa_values(altitude_m, &temp, &rho))
        return false;
    *out_density_kgm3 = rho;
    *out_temp_k = temp;
    return true;
}

bool zair_default_trainer(struct zair_params *out_params)
{
    struct zair_params p;
    if (!out_params)
        return false;
    p.dry_mass_kg = 1100.0;
    p.ixx_kgm2 = 1285.0;
    p.iyy_kgm2 = 1824.0;
    p.izz_kgm2 = 2666.0;
    p.wing_area_m2 = 16.2;
    p.wing_span_m = 11.0;
    p.mean_chord_m = 16.2 / 11.0;
    p.cl0 = 0.30;
    p.cl_alpha = 4.80;
    p.cl_max = 1.55;
    p.alpha_stall_rad = 0.28;
    p.cd0 = 0.032;
    p.induced_k = 0.054;
    p.cm0 = 0.04;
    p.cm_alpha = -0.85;
    p.cm_q = -11.0;
    p.cm_de = -1.10;
    p.cl_da = 0.18;
    p.cl_p = -0.45;
    p.cn_dr = -0.10;
    p.cn_r = -0.12;
    p.cn_beta = 0.12;
    p.max_thrust_n = 2800.0;
    p.sfc_kg_per_n_s = 2.6e-6;
    *out_params = p;
    return true;
}

static int trim_step(const struct zair_params *p, double qS, double mass, double alt,
                     double *alpha, double *thrust, double *cl_out)
{
    double lift = mass * k_g - (*thrust) * sin(*alpha);
    double cl;
    double cd;
    double drag;
    double ca;
    double ks;
    if (!(lift > 0.0))
        return 0;
    cl = lift / qS;
    ks = ge_phi(alt, p->wing_span_m);
    *alpha = ((cl / (1.0 + 0.20 * (1.0 - ks))) - p->cl0) / p->cl_alpha;
    if (!finite_d(*alpha) || fabs(*alpha) >= p->alpha_stall_rad)
        return 0;
    cd = p->cd0 + p->induced_k * ks * cl * cl;
    drag = qS * cd;
    ca = cos(*alpha);
    if (!(ca > 0.25))
        return 0;
    *thrust = drag / ca;
    *cl_out = cl;
    return finite_d(*thrust) && *thrust >= 0.0;
}

static void trim_clear(double *a, double *e, double *t)
{
    if (a)
        *a = 0.0;
    if (e)
        *e = 0.0;
    if (t)
        *t = 0.0;
}

static int trim_inputs(const struct zair_params *p, double altitude_m, double fuel_kg,
                       double speed, double *mass, double *qS)
{
    double rho = 0.0;
    double temp = 0.0;
    if (!params_ok(p))
        return 0;
    if (!finite_d(altitude_m) || !finite_d(fuel_kg) || fuel_kg < 0.0)
        return 0;
    if (!finite_d(speed) || speed < 12.0)
        return 0;
    if (!zair_isa_density(altitude_m, &rho, &temp))
        return 0;
    *mass = p->dry_mass_kg + fuel_kg;
    *qS = 0.5 * rho * speed * speed * p->wing_area_m2;
    return finite_d(*qS) && *qS > 0.0;
}

static int trim_balanced(const struct zair_params *p, double qS, double mass, double alt,
                         double alpha, double thrust)
{
    double ks = ge_phi(alt, p->wing_span_m);
    double ls = 1.0 + 0.20 * (1.0 - ks);
    double cl = (p->cl0 + p->cl_alpha * alpha) * ls;
    double weight = mass * k_g;
    double lift;
    if (!(fabs(alpha) < p->alpha_stall_rad))
        return 0;
    if (cl > p->cl_max)
        cl = p->cl_max;
    if (cl < -p->cl_max)
        cl = -p->cl_max;
    lift = qS * cl + thrust * sin(alpha);
    if (!(weight > 0.0) || !finite_d(lift))
        return 0;
    return fabs(lift - weight) / weight < 1e-4;
}

static int trim_surface(const struct zair_params *p, double alpha, double thrust,
                        double *elev, double *thr)
{
    double cm = p->cm0 + p->cm_alpha * alpha;
    *elev = -cm / p->cm_de;
    *thr = thrust / p->max_thrust_n;
    if (!finite_d(*elev) || *elev < -1.0 || *elev > 1.0)
        return 0;
    if (!finite_d(*thr) || *thr < 0.0 || *thr > 1.0)
        return 0;
    return 1;
}

bool zair_solve_level_trim(const struct zair_params *p, double altitude_m, double fuel_kg,
                           double target_airspeed_mps, double *out_alpha_rad,
                           double *out_elevator, double *out_throttle)
{
    double mass = 0.0;
    double qS = 0.0;
    double alpha = 0.0;
    double thrust = 0.0;
    double cl = 0.0;
    double elev = 0.0;
    double thr = 0.0;
    int i;
    trim_clear(out_alpha_rad, out_elevator, out_throttle);
    if (!out_alpha_rad || !out_elevator || !out_throttle)
        return false;
    if (!trim_inputs(p, altitude_m, fuel_kg, target_airspeed_mps, &mass, &qS))
        return false;
    for (i = 0; i < 12; i++) {
        if (!trim_step(p, qS, mass, altitude_m, &alpha, &thrust, &cl))
            return false;
    }
    if (!trim_surface(p, alpha, thrust, &elev, &thr))
        return false;
    if (thr > 0.0 && !(fuel_kg > 0.0))
        return false;
    if (!trim_balanced(p, qS, mass, altitude_m, alpha, thrust))
        return false;
    *out_alpha_rad = alpha;
    *out_elevator = elev;
    *out_throttle = thr;
    return true;
}
