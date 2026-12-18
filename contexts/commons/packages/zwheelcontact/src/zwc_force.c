/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwc_internal.h"
#include "zsuspension/zsuspension.h"
#include "ztire/ztire.h"
#include <math.h>

static double zwc_clamp(double x, double lo, double hi)
{
    return x < lo ? lo : (x > hi ? hi : x);
}

static int wheel_count(const struct zwc_vehicle *v)
{
    int n = 0;
    for (int i = 0; i < ZWC_WHEELS; ++i)
        n += v->wheel[i].grounded ? 1 : 0;
    return n;
}

static double spring_load(const struct zchassis_car *c, const struct zwc_wheel *w)
{
    double comp, rate, force;
    if (!w->grounded) return 0;
    comp = zwc_clamp(w->compression, -c->travel, c->travel);
    rate = zwc_clamp(w->compression_rate, -40, 40);
    force = c->mass * 9.81 / 4 + c->spring * comp + c->damping * rate;
    return force > 0 ? force : 0;
}

static bool measure_corner(const struct zwc_vehicle *v, zs_result *result)
{
    zs_car car = zs_default();
    zs_state state = {0};
    zs_input input = {0};
    car.sprung = fmax(100.0, v->car.mass - 4.0 * car.unsprung);
    car.a = 0.5 * v->car.wheelbase;
    car.b = 0.5 * v->car.wheelbase;
    car.track = v->car.track;
    car.height = v->car.cg_height;
    car.arb[0] = v->car.bar[0];
    car.arb[1] = v->car.bar[1];
    for (int i = 0; i < ZWC_WHEELS; ++i) {
        car.corner[i].spring = v->car.spring;
        car.corner[i].bump = v->car.damping;
        car.corner[i].rebound = v->car.damping;
        car.corner[i].stop_gap = v->car.travel;
        car.corner[i].droop = v->car.travel;
        input.road[i] = zwc_clamp(v->wheel[i].compression, -v->car.travel, v->car.travel);
    }
    return zs_measure(&car, &state, &input, result);
}

static void copy_road(const struct zwc_vehicle *v, struct zchassis_road *road)
{
    for (int i = 0; i < ZWC_WHEELS; ++i) {
        road->compression[i] = zwc_clamp(v->wheel[i].compression, -v->car.travel, v->car.travel);
        road->velocity[i] = zwc_clamp(v->wheel[i].compression_rate, -40, 40);
    }
}

static double tire_mu(const struct zwc_vehicle *v, int index)
{
    struct zchassis_tread tread = {.temperature = 40, .wear = 0};
    struct zchassis_contact contact;
    enum zchassis_surface surface = (enum zchassis_surface)v->wheel[index].surface;
    double load = v->wheel[index].load > 1 ? v->wheel[index].load : 500;
    double mu = 0.2;
    ztire_model model;
    ztire_state state = {0};
    ztire_input input;
    ztire_output out;
    if (zchassis_combined(0.08, 0, load, surface, tread, &contact) && contact.limit_x > 0)
        mu = contact.limit_x / load;
    model = ztire_default();
    input = (ztire_input){
        .kappa = 0.08, .load_n = load, .speed_m_s = v->chassis.vx, .dt_s = 0.002,
        .tread_c = 40, .pressure_kpa = 220, .wet_fraction = surface == ZC_WET ? 1 : 0
    };
    if ((surface == ZC_DRY || surface == ZC_WET) && ztire_run(&model, &state, &input, 1, &out, 1))
        if (out.fx_max > 0) mu = 0.5 * (mu + fmin(mu, out.fx_max / load));
    return zwc_clamp(mu, 0.02, 2);
}

void zwc_write_loads(struct zwc_vehicle *v)
{
    struct zchassis_road road = {0};
    double sus[ZWC_WHEELS] = {0};
    zs_result corner;
    bool sus_ok, corner_ok;
    int n;
    copy_road(v, &road);
    sus_ok = zchassis_suspension_forces(&v->car, &road, v->chassis.ax, v->chassis.ay, 0, sus);
    corner_ok = measure_corner(v, &corner);
    n = wheel_count(v);
    for (int i = 0; i < ZWC_WHEELS; ++i) {
        double sprung = spring_load(&v->car, &v->wheel[i]);
        double corner_n = corner_ok ? fmax(0, corner.normal[i]) : sprung;
        double shared = sus_ok ? sus[i] : sprung;
        v->wheel[i].load = 0;
        if (v->wheel[i].grounded) v->wheel[i].load = n == ZWC_WHEELS ? shared : corner_n;
        v->chassis.load[i] = v->wheel[i].load;
        v->wheel[i].friction = tire_mu(v, i);
    }
}
