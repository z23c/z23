/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpower/zpower.h"

#include <math.h>
#include <string.h>

enum { ZPOW_OCV_N = 9, ZPOW_CELL_MAX = 256 };

static const double zpow_ocv_s[ZPOW_OCV_N] = {
    0.00, 0.05, 0.10, 0.20, 0.40, 0.60, 0.80, 0.90, 1.00
};

static const double zpow_ocv_v[ZPOW_OCV_N] = {
    3.00, 3.45, 3.60, 3.70, 3.80, 3.92, 4.05, 4.12, 4.20
};

static int zpow_finite(double x)
{
    return isfinite(x) != 0;
}

static int zpow_pos(double x)
{
    if (!zpow_finite(x))
        return 0;
    return x > 0.0;
}

static int zpow_nonneg(double x)
{
    if (!zpow_finite(x))
        return 0;
    return x >= 0.0;
}

static int zpow_cell_ocv(double soc, double *v)
{
    int i = 0;

    for (; i < ZPOW_OCV_N - 2; i++) {
        if (soc <= zpow_ocv_s[i + 1])
            break;
    }
    if (!(zpow_ocv_s[i + 1] > zpow_ocv_s[i]))
        return 0;
    {
        double t = (soc - zpow_ocv_s[i]) / (zpow_ocv_s[i + 1] - zpow_ocv_s[i]);
        *v = zpow_ocv_v[i] + t * (zpow_ocv_v[i + 1] - zpow_ocv_v[i]);
    }
    return zpow_finite(*v);
}

static int zpow_cfg_counts(const zpow_batt_cfg *cfg)
{
    if (cfg->cells_s < 1)
        return 0;
    if (cfg->cells_s > ZPOW_CELL_MAX)
        return 0;
    if (cfg->cells_p < 1)
        return 0;
    if (cfg->cells_p > ZPOW_CELL_MAX)
        return 0;
    return 1;
}

static int zpow_cfg_passive(const zpow_batt_cfg *cfg)
{
    if (!zpow_pos(cfg->cell_cap_ah))
        return 0;
    if (!zpow_pos(cfg->r0_ohm))
        return 0;
    if (!zpow_pos(cfg->r1_ohm))
        return 0;
    if (!zpow_pos(cfg->c1_f))
        return 0;
    if (!zpow_pos(cfg->coulomb_eff))
        return 0;
    if (cfg->coulomb_eff > 1.0)
        return 0;
    return 1;
}

static int zpow_cfg_limits(const zpow_batt_cfg *cfg)
{
    if (!zpow_pos(cfg->v_cutoff))
        return 0;
    if (!zpow_pos(cfg->i_max_a))
        return 0;
    if (!zpow_finite(cfg->soc))
        return 0;
    if (cfg->soc < 0.0)
        return 0;
    if (cfg->soc > 1.0)
        return 0;
    if (!zpow_pos(cfg->temp_k))
        return 0;
    if (!zpow_nonneg(cfg->therm_j_per_k))
        return 0;
    return 1;
}

static int zpow_cfg_ok(const zpow_batt_cfg *cfg)
{
    if (cfg == NULL)
        return 0;
    if (!zpow_cfg_counts(cfg))
        return 0;
    if (!zpow_cfg_passive(cfg))
        return 0;
    if (!zpow_cfg_limits(cfg))
        return 0;
    return 1;
}

int zpow_batt_init(zpow_batt *batt, const zpow_batt_cfg *cfg)
{
    zpow_batt next = {0};
    double cell = 0.0;
    double ns;
    double np;

    if (batt == NULL || !zpow_cfg_ok(cfg))
        return ZPOW_ERR;
    if (!zpow_cell_ocv(cfg->soc, &cell))
        return ZPOW_ERR;
    ns = (double)cfg->cells_s;
    np = (double)cfg->cells_p;
    next.cells_s = cfg->cells_s;
    next.cells_p = cfg->cells_p;
    next.cell_cap_ah = cfg->cell_cap_ah;
    next.r0_cell_ohm = cfg->r0_ohm;
    next.r1_cell_ohm = cfg->r1_ohm;
    next.c1_cell_f = cfg->c1_f;
    next.coulomb_eff = cfg->coulomb_eff;
    next.v_cutoff = cfg->v_cutoff;
    next.i_max_a = cfg->i_max_a;
    next.q_c = cfg->cell_cap_ah * np * 3600.0;
    next.r0_ohm = cfg->r0_ohm * ns / np;
    next.r1_ohm = cfg->r1_ohm * ns / np;
    next.c1_f = cfg->c1_f * np / ns;
    next.soc = cfg->soc;
    next.v_ocv = cell * ns;
    next.v_term = next.v_ocv;
    next.temp_k = cfg->temp_k;
    next.therm_j_per_k = cfg->therm_j_per_k;
    if (next.v_term < next.v_cutoff)
        next.uv_trip = 1;
    if (!zpow_pos(next.q_c) || !zpow_pos(next.r0_ohm)
        || !zpow_pos(next.r1_ohm) || !zpow_pos(next.c1_f))
        return ZPOW_ERR;
    next.ready = 1;
    *batt = next;
    return ZPOW_OK;
}

int zpow_batt_ocv(const zpow_batt *batt, double soc, double *v_pack)
{
    double cell = 0.0;

    if (v_pack != NULL)
        *v_pack = 0.0;
    if (batt == NULL)
        return ZPOW_ERR;
    if (!batt->ready)
        return ZPOW_ERR;
    if (!zpow_finite(soc))
        return ZPOW_ERR;
    if (soc < 0.0)
        return ZPOW_ERR;
    if (soc > 1.0)
        return ZPOW_ERR;
    if (!zpow_cell_ocv(soc, &cell))
        return ZPOW_ERR;
    if (v_pack == NULL)
        return ZPOW_ERR;
    *v_pack = cell * (double)batt->cells_s;
    return zpow_finite(*v_pack) ? ZPOW_OK : ZPOW_ERR;
}

static int zpow_rc_step(double v_rc, double i_a, double r1, double c1,
                        double dt, double *v_new)
{
    double tau = r1 * c1;
    double decay;

    if (!zpow_pos(tau) || !zpow_pos(dt))
        return 0;
    decay = exp(-dt / tau);
    if (!zpow_finite(decay))
        return 0;
    *v_new = v_rc * decay + i_a * r1 * (1.0 - decay);
    return zpow_finite(*v_new);
}

static int zpow_project_soc(const zpow_batt *batt, double i_a, double dt,
                            double *soc)
{
    double scale = 1.0;
    double next;

    if (i_a < 0.0)
        scale = batt->coulomb_eff;
    next = batt->soc - (i_a * scale * dt) / batt->q_c;
    if (!zpow_finite(next))
        return 0;
    if (next < 0.0)
        return 0;
    if (next > 1.0)
        return 0;
    *soc = next;
    return 1;
}

static int zpow_step_args(const zpow_batt *batt, double i_a, double dt)
{
    if (batt == NULL)
        return 0;
    if (!batt->ready)
        return 0;
    if (!zpow_finite(i_a))
        return 0;
    if (!zpow_pos(dt))
        return 0;
    return 1;
}

static int zpow_step_store(zpow_batt *batt, zpow_step *st)
{
    double heat = batt->e_heat_j + st->e_heat_j;
    double drawn = batt->e_drawn_j + st->e_drawn_j;

    if (!zpow_finite(heat) || !zpow_finite(drawn) || !zpow_finite(st->de_rc_j))
        return ZPOW_ERR;
    batt->soc = st->soc;
    batt->v_rc = st->v_rc;
    batt->v_ocv = st->v_ocv;
    batt->v_term = st->v_term;
    batt->i_a = st->i_a;
    batt->temp_k = st->temp_k;
    batt->e_heat_j = heat;
    batt->e_drawn_j = drawn;
    if (st->v_term < batt->v_cutoff)
        batt->uv_trip = 1;
    if (fabs(st->i_a) > batt->i_max_a)
        batt->oc_trip = 1;
    st->uv_trip = batt->uv_trip;
    st->oc_trip = batt->oc_trip;
    return ZPOW_OK;
}

int zpow_batt_step(zpow_batt *batt, double i_a, double dt_s,
                   zpow_step *step)
{
    zpow_step st = {.dt_s = dt_s, .i_a = i_a};
    double cell = 0.0;
    double v_pre;
    double p_r1;

    if (step != NULL)
        memset(step, 0, sizeof *step);
    if (!zpow_step_args(batt, i_a, dt_s))
        return ZPOW_ERR;
    if (!zpow_project_soc(batt, i_a, dt_s, &st.soc))
        return ZPOW_ERR;
    v_pre = batt->v_rc;
    if (!zpow_rc_step(v_pre, i_a, batt->r1_ohm, batt->c1_f, dt_s, &st.v_rc))
        return ZPOW_ERR;
    if (!zpow_cell_ocv(st.soc, &cell))
        return ZPOW_ERR;
    st.v_ocv = cell * (double)batt->cells_s;
    st.v_term = st.v_ocv - i_a * batt->r0_ohm - st.v_rc;
    p_r1 = (v_pre * v_pre) / batt->r1_ohm;
    st.p_heat_w = i_a * i_a * batt->r0_ohm + p_r1;
    st.e_heat_j = st.p_heat_w * dt_s;
    st.de_rc_j = (v_pre * i_a - p_r1) * dt_s;
    st.e_drawn_j = batt->v_ocv * i_a * dt_s;
    st.temp_k = batt->temp_k;
    if (batt->therm_j_per_k > 0.0)
        st.temp_k += st.e_heat_j / batt->therm_j_per_k;
    if (!zpow_finite(st.v_term) || !zpow_finite(st.temp_k))
        return ZPOW_ERR;
    if (!zpow_step_store(batt, &st))
        return ZPOW_ERR;
    if (step != NULL)
        *step = st;
    return ZPOW_OK;
}

static int zpow_dcdc_shape(const zpow_dcdc *conv)
{
    if (conv == NULL)
        return 0;
    if (conv->kind != ZPOW_DCDC_BUCK && conv->kind != ZPOW_DCDC_BOOST)
        return 0;
    if (!zpow_pos(conv->v_out))
        return 0;
    if (!zpow_nonneg(conv->p_q_w))
        return 0;
    if (!zpow_nonneg(conv->r_sw_ohm))
        return 0;
    if (!zpow_nonneg(conv->k_sw))
        return 0;
    if (!zpow_pos(conv->i_max_a))
        return 0;
    if (!zpow_nonneg(conv->v_uvlo))
        return 0;
    return 1;
}

static int zpow_dcdc_dropout(const zpow_dcdc *conv, double v_in)
{
    if (conv->kind == ZPOW_DCDC_BUCK && v_in < conv->v_out)
        return 1;
    if (conv->kind == ZPOW_DCDC_BOOST && v_in > conv->v_out)
        return 1;
    return 0;
}

static int zpow_dcdc_currents(const zpow_dcdc *conv, double v_in, double i_out,
                              zpow_dcdc_out *out)
{
    double i_use = i_out;

    out->v_in = v_in;
    out->dropout = zpow_dcdc_dropout(conv, v_in);
    if (v_in < conv->v_uvlo) {
        out->uvlo = 1;
        return ZPOW_OK;
    }
    if (i_use > conv->i_max_a) {
        out->overcurrent = 1;
        i_use = conv->i_max_a;
    }
    out->v_out = conv->v_out;
    out->i_out = i_use;
    out->p_out_w = conv->v_out * i_use;
    out->p_loss_w = conv->p_q_w + i_use * i_use * conv->r_sw_ohm
                    + conv->k_sw * v_in * i_use;
    out->p_in_w = out->p_out_w + out->p_loss_w;
    if (!zpow_nonneg(out->p_in_w))
        return ZPOW_ERR;
    if (out->p_in_w == 0.0) {
        out->eta = 1.0;
        return ZPOW_OK;
    }
    out->i_in = out->p_in_w / v_in;
    out->eta = out->p_out_w / out->p_in_w;
    if (!zpow_finite(out->i_in) || !zpow_finite(out->eta))
        return ZPOW_ERR;
    return ZPOW_OK;
}

int zpow_dcdc_eval(const zpow_dcdc *conv, double v_in, double i_out,
                   zpow_dcdc_out *out)
{
    if (out != NULL)
        memset(out, 0, sizeof *out);
    if (out == NULL)
        return ZPOW_ERR;
    if (!zpow_dcdc_shape(conv))
        return ZPOW_ERR;
    if (!zpow_pos(v_in) || !zpow_nonneg(i_out))
        return ZPOW_ERR;
    if (!zpow_dcdc_currents(conv, v_in, i_out, out)) {
        memset(out, 0, sizeof *out);
        return ZPOW_ERR;
    }
    return ZPOW_OK;
}

static int zpow_load_ok(const zpow_load *ld)
{
    if (ld->priority < 0)
        return 0;
    if (ld->priority > 1000)
        return 0;
    if (!zpow_finite(ld->value))
        return 0;
    if (ld->kind == ZPOW_LOAD_OHM)
        return ld->value > 0.0;
    if (ld->kind == ZPOW_LOAD_WATT)
        return ld->value >= 0.0;
    if (ld->kind == ZPOW_LOAD_AMP)
        return ld->value >= 0.0;
    return 0;
}

static int zpow_load_one(const zpow_load *ld, double v, double *p, double *i)
{
    if (!(v > 0.0))
        return 0;
    if (ld->kind == ZPOW_LOAD_OHM) {
        *i = v / ld->value;
        *p = v * *i;
        return zpow_finite(*p);
    }
    if (ld->kind == ZPOW_LOAD_WATT) {
        *p = ld->value;
        *i = *p / v;
        return zpow_finite(*i);
    }
    if (ld->kind == ZPOW_LOAD_AMP) {
        *i = ld->value;
        *p = v * *i;
        return zpow_finite(*p);
    }
    return 0;
}

static int zpow_loads_sum(const zpow_load *loads, int n, uint16_t mask,
                          double v, double *p, double *i)
{
    double ps = 0.0;
    double is = 0.0;
    int k;

    for (k = 0; k < n; k++) {
        double pk = 0.0;
        double ik = 0.0;

        if (((mask >> k) & 1u) == 0u)
            continue;
        if (!zpow_load_one(&loads[k], v, &pk, &ik))
            return 0;
        ps += pk;
        is += ik;
    }
    if (!zpow_finite(ps) || !zpow_finite(is))
        return 0;
    *p = ps;
    *i = is;
    return 1;
}

static int zpow_solve_vin(double v_oc, double v_rc, double r0, double p_fixed,
                          double k_sw, double i_out, double *v_in, double *i_in)
{
    double v0 = v_oc - v_rc - r0 * k_sw * i_out;
    double disc = v0 * v0 - 4.0 * r0 * p_fixed;
    double vin;
    double iin;

    if (!zpow_finite(disc))
        return 0;
    if (disc < 0.0)
        return 0;
    vin = 0.5 * (v0 + sqrt(disc));
    if (!zpow_pos(vin))
        return 0;
    iin = p_fixed / vin + k_sw * i_out;
    if (!zpow_finite(iin))
        return 0;
    if (iin < 0.0)
        return 0;
    *v_in = vin;
    *i_in = iin;
    return 1;
}

static int zpow_bus_brown(const zpow_batt *batt, const zpow_dcdc *conv,
                          double vin, double iin, double iout, int solved)
{
    if (!solved)
        return 1;
    if (vin < conv->v_uvlo)
        return 1;
    if (iin > batt->i_max_a)
        return 1;
    if (vin < batt->v_cutoff)
        return 1;
    if (zpow_dcdc_dropout(conv, vin))
        return 1;
    if (iout > conv->i_max_a)
        return 1;
    return 0;
}

static int zpow_shed_better(int best, int best_pri, int pri, int k)
{
    if (best < 0)
        return 1;
    if (pri > best_pri)
        return 1;
    if (pri == best_pri && k > best)
        return 1;
    return 0;
}

static int zpow_shed_one(const zpow_load *loads, int n, uint16_t *mask)
{
    int best = -1;
    int best_pri = -1;
    int k;

    for (k = 0; k < n; k++) {
        int pri;

        if (((*mask >> k) & 1u) == 0u)
            continue;
        if (loads[k].priority <= 0)
            continue;
        pri = loads[k].priority;
        if (!zpow_shed_better(best, best_pri, pri, k))
            continue;
        best = k;
        best_pri = pri;
    }
    if (best < 0)
        return 0;
    *mask = (uint16_t)(*mask & (uint16_t) ~(uint16_t)(1u << best));
    return 1;
}

static uint16_t zpow_full_mask(int n)
{
    if (n <= 0)
        return 0;
    if (n >= ZPOW_LOADS_MAX)
        return (uint16_t)0xffffu;
    return (uint16_t)((1u << n) - 1u);
}

static int zpow_bus_args(const zpow_batt *batt, const zpow_dcdc *conv,
                         const zpow_load *loads, int nloads, double dt_s)
{
    int k;

    if (batt == NULL)
        return 0;
    if (!batt->ready)
        return 0;
    if (!zpow_dcdc_shape(conv))
        return 0;
    if (!zpow_pos(dt_s))
        return 0;
    if (nloads < 0)
        return 0;
    if (nloads > ZPOW_LOADS_MAX)
        return 0;
    if (nloads > 0 && loads == NULL)
        return 0;
    for (k = 0; k < nloads; k++) {
        if (!zpow_load_ok(&loads[k]))
            return 0;
    }
    return 1;
}

static int zpow_bus_pick(const zpow_batt *batt, const zpow_dcdc *conv,
                         const zpow_load *loads, int nloads, uint16_t *mask,
                         int *shed, double *vin, double *iin, double *p_loads,
                         double *i_out)
{
    uint16_t m = zpow_full_mask(nloads);
    int sheds = 0;
    int alive = 0;
    double v = 0.0;
    double i = 0.0;
    double p = 0.0;
    double io = 0.0;
    int ntry;

    for (ntry = 0; ntry <= nloads; ntry++) {
        double p_fixed;
        int ok;

        if (!zpow_loads_sum(loads, nloads, m, conv->v_out, &p, &io))
            return 0;
        p_fixed = p + conv->p_q_w + io * io * conv->r_sw_ohm;
        ok = zpow_solve_vin(batt->v_ocv, batt->v_rc, batt->r0_ohm, p_fixed,
                            conv->k_sw, io, &v, &i);
        if (!zpow_bus_brown(batt, conv, v, i, io, ok)) {
            alive = 1;
            break;
        }
        if (!zpow_shed_one(loads, nloads, &m))
            break;
        sheds++;
    }
    *mask = m;
    *shed = sheds;
    *vin = 0.0;
    *iin = 0.0;
    *p_loads = 0.0;
    *i_out = 0.0;
    if (!alive)
        return 1;
    *vin = v;
    *iin = i;
    *p_loads = p;
    *i_out = io;
    return 1;
}

static void zpow_bus_fill_dead(zpow_bus_out *out, const zpow_step *st,
                               int shed)
{
    out->i_batt = st->i_a;
    out->p_heat_w = st->p_heat_w;
    out->e_batt_heat_j = st->e_heat_j;
    out->de_rc_j = st->de_rc_j;
    out->e_batt_drawn_j = st->e_heat_j + st->de_rc_j;
    out->temp_k = st->temp_k;
    out->shed = shed;
    out->uv_trip = 1;
    out->oc_trip = st->oc_trip;
    out->dropout = 1;
    out->uvlo = 1;
}

static void zpow_bus_fill_live(zpow_bus_out *out, const zpow_dcdc *conv,
                               const zpow_step *st, double p_loads,
                               double i_out, double vin, uint16_t mask, int shed)
{
    double p_loss = conv->p_q_w + i_out * i_out * conv->r_sw_ohm
                    + conv->k_sw * vin * i_out;

    out->v_in = vin;
    out->v_out = conv->v_out;
    out->i_batt = st->i_a;
    out->i_out = i_out;
    out->p_loads_w = p_loads;
    out->p_loss_w = p_loss;
    out->p_heat_w = st->p_heat_w;
    out->e_loads_j = p_loads * st->dt_s;
    out->e_dcdc_loss_j = p_loss * st->dt_s;
    out->e_batt_heat_j = st->e_heat_j;
    out->de_rc_j = st->de_rc_j;
    out->e_batt_drawn_j = out->e_loads_j + out->e_dcdc_loss_j;
    out->e_batt_drawn_j += out->e_batt_heat_j;
    out->e_batt_drawn_j += out->de_rc_j;
    out->temp_k = st->temp_k;
    out->served = mask;
    out->shed = shed;
    out->uv_trip = st->uv_trip;
    out->oc_trip = st->oc_trip;
    out->dropout = zpow_dcdc_dropout(conv, vin);
    if (vin < conv->v_uvlo)
        out->uvlo = 1;
}

int zpow_bus_solve(zpow_batt *batt, const zpow_dcdc *conv,
                   const zpow_load *loads, int nloads, double dt_s,
                   zpow_bus_out *out)
{
    uint16_t mask = 0;
    int shed = 0;
    double vin = 0.0;
    double iin = 0.0;
    double p_loads = 0.0;
    double i_out = 0.0;
    zpow_batt next;
    zpow_step st;

    if (out != NULL)
        memset(out, 0, sizeof *out);
    if (out == NULL)
        return ZPOW_ERR;
    if (!zpow_bus_args(batt, conv, loads, nloads, dt_s))
        return ZPOW_ERR;
    if (!zpow_bus_pick(batt, conv, loads, nloads, &mask, &shed, &vin, &iin,
                       &p_loads, &i_out))
        return ZPOW_ERR;
    next = *batt;
    if (!zpow_batt_step(&next, iin, dt_s, &st))
        return ZPOW_ERR;
    if (vin > 0.0) {
        zpow_bus_fill_live(out, conv, &st, p_loads, i_out, vin, mask, shed);
    } else {
        next.uv_trip = 1;
        zpow_bus_fill_dead(out, &st, shed);
    }
    if (!zpow_finite(out->e_batt_drawn_j)) {
        memset(out, 0, sizeof *out);
        return ZPOW_ERR;
    }
    *batt = next;
    return ZPOW_OK;
}

static uint64_t zpow_mix(uint64_t h, uint64_t x)
{
    return (h ^ x) * UINT64_C(1099511628211);
}

static uint64_t zpow_mixd(uint64_t h, double v)
{
    long long q = llround(v * 1.0e9);
    return zpow_mix(h, (uint64_t)q);
}

static void zpow_trace_cfg(zpow_batt_cfg *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->cells_s = 4;
    cfg->cells_p = 2;
    cfg->cell_cap_ah = 2.5;
    cfg->r0_ohm = 0.025;
    cfg->r1_ohm = 0.020;
    cfg->c1_f = 800.0;
    cfg->coulomb_eff = 1.0;
    cfg->v_cutoff = 11.0;
    cfg->i_max_a = 12.0;
    cfg->soc = 1.0;
    cfg->temp_k = 298.15;
    cfg->therm_j_per_k = 80.0;
}

static void zpow_trace_conv(zpow_dcdc *conv)
{
    memset(conv, 0, sizeof *conv);
    conv->kind = ZPOW_DCDC_BUCK;
    conv->v_out = 5.0;
    conv->p_q_w = 0.05;
    conv->r_sw_ohm = 0.03;
    conv->k_sw = 0.004;
    conv->i_max_a = 8.0;
    conv->v_uvlo = 6.0;
}

static void zpow_trace_loads(zpow_load *loads)
{
    memset(loads, 0, sizeof(zpow_load) * 3u);
    loads[0].kind = ZPOW_LOAD_OHM;
    loads[0].priority = 0;
    loads[0].value = 20.0;
    loads[1].kind = ZPOW_LOAD_WATT;
    loads[1].priority = 1;
    loads[1].value = 4.0;
    loads[2].kind = ZPOW_LOAD_AMP;
    loads[2].priority = 2;
    loads[2].value = 0.40;
}

static uint64_t zpow_trace_pack(uint64_t h)
{
    zpow_batt batt;
    zpow_batt_cfg cfg;
    zpow_step st;

    zpow_trace_cfg(&cfg);
    if (!zpow_batt_init(&batt, &cfg))
        return 0;
    if (!zpow_batt_step(&batt, 5.0, 1800.0, &st))
        return 0;
    h = zpow_mixd(h, batt.soc);
    h = zpow_mixd(h, batt.v_term);
    h = zpow_mixd(h, batt.v_rc);
    h = zpow_mixd(h, batt.temp_k);
    h = zpow_mixd(h, st.e_heat_j);
    return h;
}

static uint64_t zpow_trace_bus(uint64_t h)
{
    zpow_batt batt;
    zpow_batt_cfg cfg;
    zpow_dcdc conv;
    zpow_load loads[3];
    int n;

    zpow_trace_cfg(&cfg);
    if (!zpow_batt_init(&batt, &cfg))
        return 0;
    zpow_trace_conv(&conv);
    zpow_trace_loads(loads);
    for (n = 0; n < 600; n++) {
        zpow_bus_out out;

        if (!zpow_bus_solve(&batt, &conv, loads, 3, 1.0, &out))
            return 0;
        h = zpow_mixd(h, out.e_batt_drawn_j);
        h = zpow_mix(h, out.served);
    }
    h = zpow_mixd(h, batt.soc);
    h = zpow_mixd(h, batt.v_term);
    return h;
}

uint64_t zpow_trace_fnv(void)
{
    uint64_t h = UINT64_C(14695981039346656037);

    h = zpow_trace_pack(h);
    if (h == 0)
        return 0;
    return zpow_trace_bus(h);
}
