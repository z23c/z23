/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsurfacegrip_internal.h"

static double ice_weight(double ambient_c, double wetness)
{
    double cold;

    if (ambient_c >= 0.0 || wetness <= 0.0)
        return 0.0;
    cold = -ambient_c / 5.0;
    if (cold > 1.0)
        cold = 1.0;
    return cold * wetness;
}

static double clamp_mu(double mu)
{
    if (mu < 0.0001)
        mu = 0.0001;
    if (mu > 2.5)
        mu = 2.5;
    return mu;
}

static double clamp_slip(double slip)
{
    if (slip < 0.04)
        slip = 0.04;
    if (slip > 0.45)
        slip = 0.45;
    return slip;
}

static void accum(struct zsg_acc *a, int surface, int compound, double w, double wetness)
{
    const struct zsg_row *r = zsg_row_at(surface);
    double mu = r->mu_peak * (1.0 - r->wet_loss * wetness);

    a->mu += w * mu * zsg_compound_scale(compound, surface);
    a->slip += w * r->slip_opt;
    a->c_rr += w * r->c_rr;
    a->sink += w * r->sinkage;
    a->rough += w * r->roughness_m;
    a->lat += w * r->lat_ratio;
}

static double rolling(const struct zsg_request *req, const struct zsg_acc *a, double hydro)
{
    double bulge = 1.0 + 4.5 * a->sink;
    double base = req->normal_load_n * (a->c_rr * bulge + 8.0 * a->rough);
    double spray = hydro * req->water_depth_mm * req->speed_mps * req->speed_mps * 0.012;
    double drag = base + spray;

    if (drag < 0.0)
        drag = 0.0;
    return drag;
}

static void finish(const struct zsg_request *req, const struct zsg_acc *a, struct zsg_grip *out)
{
    double hydro = zsg_hydro_ratio(req->water_depth_mm, req->speed_mps,
                                   req->tread_depth, req->normal_load_n);
    double thermal = zsg_thermal_factor((int)req->tire_compound, req->tire_temp_c);
    double tread = 0.64 + 0.36 * req->tread_depth;
    double mu = a->mu * thermal * tread * (1.0 - 0.90 * hydro);
    double slip = a->slip * zsg_slip_scale((int)req->tire_compound);
    double wet = req->weather_state.wetness;

    slip *= (1.0 + 0.20 * wet) * (1.0 - 0.40 * hydro);
    out->mu_long = clamp_mu(mu);
    out->mu_lat = clamp_mu(mu * a->lat);
    out->rolling_drag_n = rolling(req, a, hydro);
    out->hydroplane_ratio = hydro;
    out->effective_slip_peak = clamp_slip(slip);
    out->new_tire_temp_c = zsg_next_temp(req, hydro, out->mu_long);
}

void zsg_compose(const struct zsg_request *req, struct zsg_grip *out)
{
    struct zsg_acc a = {0};
    double ice_w = ice_weight(req->weather_state.ambient_c, req->weather_state.wetness);
    double keep = 1.0 - ice_w;
    double wet = req->weather_state.wetness;
    double snow = req->weather_state.snow_cover;
    int compound = (int)req->tire_compound;

    accum(&a, (int)req->surface, compound, (1.0 - snow) * keep, wet);
    accum(&a, (int)ZSG_PACKED_SNOW, compound, snow * keep, wet);
    accum(&a, (int)ZSG_ICE, compound, ice_w, wet);
    finish(req, &a, out);
}
