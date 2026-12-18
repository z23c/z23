/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsurfacegrip/zsurfacegrip.h"
#include "ztire/ztire.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uint64_t k_golden = UINT64_C(0x9db6166d85a562ed);

static void mix_u64(uint64_t *d, uint64_t x)
{
    int i;
    for (i = 0; i < 8; i++) {
        *d ^= (uint8_t)(x >> (i * 8));
        *d *= UINT64_C(1099511628211);
    }
}

static void mix_d(uint64_t *d, double v)
{
    mix_u64(d, (uint64_t)llround(v * 1000000.0));
}

static struct zsg_request req(enum zsg_surface s, enum zsg_compound c, double tread,
                              double tire, double wet, double snow, double ambient,
                              double water, double speed, double load)
{
    struct zsg_request r;
    r.surface = s;
    r.tire_compound = c;
    r.tread_depth = tread;
    r.tire_temp_c = tire;
    r.weather_state.wetness = wet;
    r.weather_state.snow_cover = snow;
    r.weather_state.ambient_c = ambient;
    r.water_depth_mm = water;
    r.speed_mps = speed;
    r.normal_load_n = load;
    return r;
}

static void take(uint64_t *d, const struct zsg_grip *g)
{
    assert(g->mu_long > 0.0);
    assert(g->mu_long <= 2.5);
    assert(g->mu_lat > 0.0);
    assert(g->mu_lat <= g->mu_long);
    assert(g->hydroplane_ratio >= 0.0);
    assert(g->hydroplane_ratio <= 1.0);
    assert(g->rolling_drag_n >= 0.0);
    assert(isfinite(g->new_tire_temp_c));
    assert(isfinite(g->effective_slip_peak));
    mix_d(d, g->mu_long);
    mix_d(d, g->mu_lat);
    mix_d(d, g->rolling_drag_n);
    mix_d(d, g->hydroplane_ratio);
    mix_d(d, g->effective_slip_peak);
    mix_d(d, g->new_tire_temp_c);
}

static struct zsg_grip run(struct zsg_request r, uint64_t *d)
{
    struct zsg_grip g;
    assert(zsg_evaluate(&r, &g) == ZCONTRACT_OK);
    take(d, &g);
    return g;
}

static void mix_library(uint64_t *d)
{
    enum zsg_surface s;
    for (s = ZSG_DRY_ASPHALT; s < ZSG_SURFACE_COUNT; s++) {
        struct zsg_material m;
        assert(zsg_material_lookup(s, &m) == ZCONTRACT_OK);
        mix_d(d, m.mu_peak);
        mix_d(d, m.mu_slide);
        mix_d(d, m.slip_opt);
        mix_d(d, m.c_rr);
        mix_d(d, m.sinkage);
        mix_d(d, m.roughness_m);
    }
}

static void test_library(void)
{
    struct zsg_material a, b, c, g, m, s, snow, ice, poison, saved;
    memset(&poison, 0x5a, sizeof poison);
    saved = poison;
    assert(zsg_material_lookup(ZSG_DRY_ASPHALT, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zsg_material_lookup((enum zsg_surface)40, &poison) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(&poison, &saved, sizeof poison) == 0);
    assert(zsg_material_lookup(ZSG_DRY_ASPHALT, &a) == ZCONTRACT_OK);
    assert(zsg_material_lookup(ZSG_CONCRETE, &b) == ZCONTRACT_OK);
    assert(zsg_material_lookup(ZSG_COBBLESTONE, &c) == ZCONTRACT_OK);
    assert(zsg_material_lookup(ZSG_GRAVEL, &g) == ZCONTRACT_OK);
    assert(zsg_material_lookup(ZSG_MUD, &m) == ZCONTRACT_OK);
    assert(zsg_material_lookup(ZSG_SAND, &s) == ZCONTRACT_OK);
    assert(zsg_material_lookup(ZSG_PACKED_SNOW, &snow) == ZCONTRACT_OK);
    assert(zsg_material_lookup(ZSG_ICE, &ice) == ZCONTRACT_OK);
    assert(a.mu_peak > b.mu_peak);
    assert(b.mu_peak > c.mu_peak);
    assert(c.roughness_m > a.roughness_m);
    assert(s.c_rr > m.c_rr);
    assert(m.c_rr > snow.c_rr);
    assert(snow.c_rr > a.c_rr);
    assert(s.sinkage > m.sinkage);
    assert(m.sinkage > snow.sinkage);
    assert(snow.mu_peak > ice.mu_peak);
    assert(g.mu_peak > m.mu_peak);
}

static void test_order(uint64_t *d)
{
    struct zsg_grip g[5];
    int i;
    g[0] = run(req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 0, 0, 20, 0, 12, 4000), d);
    g[1] = run(req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 0.35, 0, 16, 0.4, 12, 4000), d);
    g[2] = run(req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 1, 0, 14, 8, 12, 4000), d);
    g[3] = run(req(ZSG_PACKED_SNOW, ZSG_STREET, 1, 70, 0, 0, -5, 0, 12, 4000), d);
    g[4] = run(req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 1, 0, -8, 0.3, 12, 4000), d);
    for (i = 1; i < 5; i++)
        assert(g[i].mu_long < g[i - 1].mu_long);
}

static void test_drag(uint64_t *d)
{
    struct zsg_grip asphalt, snow, mud, sand;
    asphalt = run(req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 0, 0, 20, 0, 8, 4000), d);
    snow = run(req(ZSG_PACKED_SNOW, ZSG_STREET, 1, 70, 0, 0, -5, 0, 8, 4000), d);
    mud = run(req(ZSG_MUD, ZSG_STREET, 1, 70, 0, 0, 12, 0, 8, 4000), d);
    sand = run(req(ZSG_SAND, ZSG_STREET, 1, 70, 0, 0, 25, 0, 8, 4000), d);
    assert(sand.rolling_drag_n > mud.rolling_drag_n);
    assert(mud.rolling_drag_n > snow.rolling_drag_n);
    assert(snow.rolling_drag_n > asphalt.rolling_drag_n);
}

static double hydro(double speed, double tread, uint64_t *d)
{
    return run(req(ZSG_DRY_ASPHALT, ZSG_STREET, tread, 70, 1, 0, 15, 6, speed, 4000), d)
        .hydroplane_ratio;
}

static void test_hydro(uint64_t *d)
{
    double speeds[8] = {10, 15, 20, 25, 30, 35, 40, 45};
    double fresh[8], bald[8];
    int i, fresh_at = -1, bald_at = -1;
    struct zsg_grip dry = run(req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 0, 0, 20, 0, 35, 4000), d);
    assert(dry.hydroplane_ratio == 0.0);
    for (i = 0; i < 8; i++) {
        fresh[i] = hydro(speeds[i], 1.0, d);
        bald[i] = hydro(speeds[i], 0.05, d);
        assert(bald[i] > fresh[i]);
        if (i > 0)
            assert(fresh[i] > fresh[i - 1]);
        if (i > 0)
            assert(bald[i] > bald[i - 1]);
        if (fresh_at < 0)
            if (fresh[i] >= 0.5)
                fresh_at = i;
        if (bald_at < 0)
            if (bald[i] >= 0.5)
                bald_at = i;
    }
    assert(bald_at >= 0);
    assert(fresh_at > bald_at);
}

static void test_depth_tread(uint64_t *d)
{
    double depths[6] = {1, 2, 4, 6, 10, 16};
    double treads[5] = {0.05, 0.2, 0.4, 0.7, 1.0};
    double prev;
    int i;
    prev = run(req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 1, 0, 15, depths[0], 25, 4000), d)
               .hydroplane_ratio;
    for (i = 1; i < 6; i++) {
        double h = run(req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 1, 0, 15, depths[i], 25, 4000), d)
                       .hydroplane_ratio;
        assert(h > prev);
        prev = h;
    }
    prev = run(req(ZSG_DRY_ASPHALT, ZSG_STREET, treads[0], 70, 1, 0, 15, 6, 25, 4000), d)
               .hydroplane_ratio;
    for (i = 1; i < 5; i++) {
        double h = run(req(ZSG_DRY_ASPHALT, ZSG_STREET, treads[i], 70, 1, 0, 15, 6, 25, 4000), d)
                       .hydroplane_ratio;
        assert(h < prev);
        prev = h;
    }
}

static void test_compounds(uint64_t *d)
{
    struct zsg_grip slick, off, winter;
    slick = run(req(ZSG_DRY_ASPHALT, ZSG_SLICK, 1, 85, 0, 0, 30, 0, 14, 4200), d);
    off = run(req(ZSG_DRY_ASPHALT, ZSG_OFFROAD_AT, 1, 85, 0, 0, 30, 0, 14, 4200), d);
    winter = run(req(ZSG_DRY_ASPHALT, ZSG_WINTER_STUDDED, 1, 85, 0, 0, 30, 0, 14, 4200), d);
    assert(slick.mu_long > off.mu_long);
    assert(slick.mu_long > winter.mu_long);
    slick = run(req(ZSG_MUD, ZSG_SLICK, 1, 22, 0.65, 0, 14, 2, 14, 4200), d);
    off = run(req(ZSG_MUD, ZSG_OFFROAD_AT, 1, 22, 0.65, 0, 14, 2, 14, 4200), d);
    winter = run(req(ZSG_MUD, ZSG_WINTER_STUDDED, 1, 22, 0.65, 0, 14, 2, 14, 4200), d);
    assert(off.mu_long > slick.mu_long);
    assert(off.mu_long > winter.mu_long);
    slick = run(req(ZSG_ICE, ZSG_SLICK, 1, -4, 0, 0, -10, 0, 14, 4200), d);
    off = run(req(ZSG_ICE, ZSG_OFFROAD_AT, 1, -4, 0, 0, -10, 0, 14, 4200), d);
    winter = run(req(ZSG_ICE, ZSG_WINTER_STUDDED, 1, -4, 0, 0, -10, 0, 14, 4200), d);
    assert(winter.mu_long > slick.mu_long);
    assert(winter.mu_long > off.mu_long);
    slick = run(req(ZSG_PACKED_SNOW, ZSG_SLICK, 1, -5, 0, 0, -8, 0, 10, 4000), d);
    winter = run(req(ZSG_PACKED_SNOW, ZSG_WINTER_STUDDED, 1, -5, 0, 0, -8, 0, 10, 4000), d);
    assert(winter.mu_long > slick.mu_long);
    slick = run(req(ZSG_GRAVEL, ZSG_SLICK, 1, 25, 0.2, 0, 18, 0, 10, 4000), d);
    off = run(req(ZSG_GRAVEL, ZSG_OFFROAD_AT, 1, 25, 0.2, 0, 18, 0, 10, 4000), d);
    assert(off.mu_long > slick.mu_long);
    slick = run(req(ZSG_MUD, ZSG_SLICK, 1, 25, 0.2, 0, 18, 0, 10, 4000), d);
    off = run(req(ZSG_MUD, ZSG_OFFROAD_AT, 1, 25, 0.2, 0, 18, 0, 10, 4000), d);
    assert(off.mu_long > slick.mu_long);
}

static void test_thermal(uint64_t *d)
{
    struct zsg_grip cold, peak, hot, cool;
    cold = run(req(ZSG_DRY_ASPHALT, ZSG_SLICK, 1, 15, 0, 0, 25, 0, 10, 4000), d);
    peak = run(req(ZSG_DRY_ASPHALT, ZSG_SLICK, 1, 85, 0, 0, 25, 0, 10, 4000), d);
    hot = run(req(ZSG_DRY_ASPHALT, ZSG_SLICK, 1, 140, 0, 0, 25, 0, 10, 4000), d);
    cool = run(req(ZSG_DRY_ASPHALT, ZSG_SLICK, 1, 90, 0, 0, 20, 0, 0, 4000), d);
    assert(cold.mu_long < hot.mu_long);
    assert(hot.mu_long < peak.mu_long);
    assert(cold.new_tire_temp_c > 15.0);
    assert(cool.new_tire_temp_c < 90.0 && cool.new_tire_temp_c >= 20.0);
}

static void poison(struct zsg_grip *g)
{
    g->mu_long = 7.25;
    g->mu_lat = 7.25;
    g->rolling_drag_n = 7.25;
    g->hydroplane_ratio = 7.25;
    g->effective_slip_peak = 7.25;
    g->new_tire_temp_c = 7.25;
}

static int held(const struct zsg_grip *g)
{
    struct zsg_grip p;
    poison(&p);
    return memcmp(g, &p, sizeof p) == 0;
}

static void reject(struct zsg_request r, enum zcontract_err err)
{
    struct zsg_grip g;
    poison(&g);
    assert(zsg_evaluate(&r, &g) == err);
    assert(held(&g));
}

static void test_fail(void)
{
    struct zsg_grip g;
    struct zsg_request r = req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 0, 0, 20, 0, 12, 4000);
    enum zsg_surface surface = ZSG_MUD;
    struct zsg_weather weather;
    double water = 9;
    zwx_surface road;
    poison(&g);
    assert(zsg_evaluate(NULL, &g) == ZCONTRACT_INVALID_ARG);
    assert(held(&g));
    assert(zsg_evaluate(&r, NULL) == ZCONTRACT_INVALID_ARG);
    r.normal_load_n = -0.1;
    reject(r, ZCONTRACT_OUT_OF_RANGE);
    r = req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 0, 0, 20, 0, -2, 4000);
    reject(r, ZCONTRACT_OUT_OF_RANGE);
    r = req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 0, 0, 20, -1, 12, 4000);
    reject(r, ZCONTRACT_OUT_OF_RANGE);
    r = req(ZSG_DRY_ASPHALT, ZSG_STREET, 1.01, 70, 0, 0, 20, 0, 12, 4000);
    reject(r, ZCONTRACT_OUT_OF_RANGE);
    r = req(ZSG_DRY_ASPHALT, ZSG_STREET, -0.01, 70, 0, 0, 20, 0, 12, 4000);
    reject(r, ZCONTRACT_OUT_OF_RANGE);
    r = req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 1.01, 0, 20, 0, 12, 4000);
    reject(r, ZCONTRACT_OUT_OF_RANGE);
    r = req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, NAN, 0, 0, 20, 0, 12, 4000);
    reject(r, ZCONTRACT_OUT_OF_RANGE);
    r = req(ZSG_DRY_ASPHALT, ZSG_STREET, 1, 70, 0, 0, INFINITY, 0, 12, 4000);
    reject(r, ZCONTRACT_OUT_OF_RANGE);
    r = req((enum zsg_surface)40, ZSG_STREET, 1, 70, 0, 0, 20, 0, 12, 4000);
    reject(r, ZCONTRACT_OUT_OF_RANGE);
    r = req(ZSG_ICE, (enum zsg_compound)9, 1, 70, 0, 0, 20, 0, 12, 4000);
    reject(r, ZCONTRACT_OUT_OF_RANGE);
    r = req(ZSG_ICE, ZSG_STREET, 1, 70, 0, 1.5, 20, 0, 12, 4000);
    reject(r, ZCONTRACT_OUT_OF_RANGE);
    memset(&road, 0, sizeof road);
    road.wetness = 0.4;
    road.puddle_depth = 0.25;
    road.snow_depth_m = 0.01;
    road.roughness = 0.5;
    road.grip = 0.8;
    assert(zsg_weather_import(NULL, 5, &weather, &water) == ZCONTRACT_INVALID_ARG);
    assert(water == 9);
    assert(zsg_weather_import(&road, 5, &weather, &water) == ZCONTRACT_OK);
    assert(weather.wetness == 0.4);
    assert(fabs(weather.snow_cover - 0.2) < 1e-12);
    assert(water == 3.0);
    road.wetness = 2;
    assert(zsg_weather_import(&road, 5, &weather, &water) == ZCONTRACT_OUT_OF_RANGE);
    assert(water == 3.0);
    assert(zsg_surface_from_chassis(ZC_GRAVEL, &surface) == ZCONTRACT_OK);
    assert(surface == ZSG_GRAVEL);
    surface = ZSG_MUD;
    assert(zsg_surface_from_chassis((enum zchassis_surface)20, &surface) == ZCONTRACT_INVALID_ARG);
    assert(surface == ZSG_MUD);
    assert(zsg_reference_onset(-1, &water) == ZCONTRACT_OUT_OF_RANGE);
    assert(water == 3.0);
}

static void test_onset(uint64_t *d)
{
    ztire_model model = ztire_default();
    double got = 0;
    double expect = model.hydro_coefficient * sqrt(4000.0 / 24.0);
    assert(zsg_reference_onset(4000, &got) == ZCONTRACT_OK);
    assert(fabs(got - expect) < 1e-12);
    mix_d(d, got);
}

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    mix_library(&digest);
    test_library();
    test_order(&digest);
    test_drag(&digest);
    test_hydro(&digest);
    test_depth_tread(&digest);
    test_compounds(&digest);
    test_thermal(&digest);
    test_fail();
    test_onset(&digest);
    printf("%016" PRIx64 "\n", digest);
    fflush(stdout);
    assert(digest == k_golden);
    return 0;
}
