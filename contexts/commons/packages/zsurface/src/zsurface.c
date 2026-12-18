/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsurface/zsurface.h"

#include <math.h>
#include <string.h>

#define CONTACT(ms, mk, rr, bounce, abrasion, stiffness) \
    .mu_static = ms, .mu_kinetic = mk, .c_rr = rr, .e = bounce, \
    .tire_abrasion = abrasion, .sinkage_stiffness_pa_per_m = stiffness
#define SOUND(lo, mid, hi, volume, loss, pitch) \
    .absorption = {lo, mid, hi}, .footstep_loudness = volume, \
    .transmission_loss_db = loss, .footstep_class = ZSRF_SOUND_##pitch
#define IMPACT(density, resistance, fx) \
    .density_kg_m3 = density, .penetration_resistance_pa = resistance, \
    .impact_fx = ZSRF_FX_##fx
#define WEATHER(pore, pool, dark, mud) \
    .porosity = pore, .puddle_capacity_m = pool, .wet_darkening = dark, \
    .mud_susceptibility = mud

static const zsrf_props archetypes[ZSRF_BUILTIN_COUNT] = {
    [ZSRF_ASPHALT - 1] = {
        CONTACT(.92, .77, .015, .20, .85, 4e8),
        SOUND(.03, .07, .13, .76, 42, SOLID),
        IMPACT(2300, 8e6, DUST), WEATHER(.08, .006, .35, 0),
    },
    [ZSRF_CONCRETE - 1] = {
        CONTACT(.88, .73, .012, .28, .92, 7e8),
        SOUND(.02, .04, .07, .80, 48, SOLID),
        IMPACT(2400, 30e6, CHIPS), WEATHER(.10, .004, .25, 0),
    },
    [ZSRF_GRAVEL - 1] = {
        CONTACT(.66, .53, .055, .15, .76, 8e6),
        SOUND(.08, .18, .36, .85, 20, GRIT),
        IMPACT(1700, 2e6, DUST), WEATHER(.30, .009, .30, .10),
    },
    [ZSRF_DIRT - 1] = {
        CONTACT(.59, .47, .048, .12, .35, 3e6),
        SOUND(.12, .25, .46, .42, 18, SOFT),
        IMPACT(1500, 1e6, DUST), WEATHER(.42, .018, .43, .90),
    },
    [ZSRF_GRASS - 1] = {
        CONTACT(.55, .42, .051, .10, .22, 2e6),
        SOUND(.18, .42, .62, .33, 16, SOFT),
        IMPACT(1200, 6e5, DUST), WEATHER(.50, .012, .28, .65),
    },
    [ZSRF_MUD - 1] = {
        CONTACT(.35, .25, .121, .04, .13, 2e5),
        SOUND(.18, .35, .54, .34, 14, SOFT),
        IMPACT(1650, 2e5, SPLASH), WEATHER(.39, .035, .18, 0),
    },
    [ZSRF_SNOW - 1] = {
        CONTACT(.30, .22, .162, .05, .06, 9e4),
        SOUND(.28, .58, .91, .22, 12, MUTED),
        IMPACT(180, 6e4, DUST), WEATHER(.64, .014, .17, 0),
    },
    [ZSRF_ICE - 1] = {
        CONTACT(.08, .05, .008, .18, .07, 4e7),
        SOUND(.03, .06, .12, .48, 26, SOLID),
        IMPACT(917, 3e6, CHIPS), WEATHER(.01, .005, .09, 0),
    },
    [ZSRF_WOOD - 1] = {
        CONTACT(.62, .49, .022, .34, .25, 9e7),
        SOUND(.10, .14, .22, .64, 25, SOLID),
        IMPACT(650, 12e6, CHIPS), WEATHER(.28, .003, .32, 0),
    },
    [ZSRF_METAL - 1] = {
        CONTACT(.53, .41, .009, .58, .45, 9e8),
        SOUND(.01, .02, .04, .87, 38, RING),
        IMPACT(7800, 250e6, SPARK), WEATHER(.00, .002, .12, 0),
    },
    [ZSRF_GLASS - 1] = {
        CONTACT(.47, .34, .009, .45, .31, 6e8),
        SOUND(.02, .03, .06, .69, 28, RING),
        IMPACT(2500, 65e6, CHIPS), WEATHER(.00, .002, .07, 0),
    },
    [ZSRF_WATER - 1] = {
        CONTACT(.00, .00, .019, .02, .00, 0),
        SOUND(.02, .04, .08, .52, 21, SOFT),
        IMPACT(1000, 0, SPLASH), WEATHER(.00, .00, .00, 0),
    },
    [ZSRF_SAND - 1] = {
        CONTACT(.49, .36, .109, .07, .58, 4e5),
        SOUND(.19, .38, .58, .36, 22, GRIT),
        IMPACT(1600, 3e5, DUST), WEATHER(.46, .010, .37, .12),
    },
    [ZSRF_FOLIAGE - 1] = {
        CONTACT(.42, .31, .061, .09, .09, 1e5),
        SOUND(.16, .47, .75, .44, 8, SOFT),
        IMPACT(300, 8e4, CHIPS), WEATHER(.53, .008, .24, 0),
    },
};

static bool unit(double x)
{
    return isfinite(x) && x >= 0.0 && x <= 1.0;
}

static bool valid_props(const zsrf_props *p)
{
    if (!p || p->mu_kinetic > p->mu_static || !unit(p->e) ||
        !unit(p->porosity) || !unit(p->wet_darkening) ||
        !unit(p->mud_susceptibility) || !unit(p->footstep_loudness) ||
        (unsigned)p->footstep_class > ZSRF_SOUND_RING ||
        (unsigned)p->impact_fx > ZSRF_FX_CHIPS)
        return false;

    for (size_t i = 0; i < ZSRF_BAND_COUNT; ++i)
        if (!unit(p->absorption[i])) return false;

    const double nonnegative[] = {
        p->mu_static, p->mu_kinetic, p->c_rr, p->tire_abrasion,
        p->sinkage_stiffness_pa_per_m, p->transmission_loss_db,
        p->density_kg_m3, p->penetration_resistance_pa, p->puddle_capacity_m
    };
    for (size_t i = 0; i < sizeof(nonnegative) / sizeof(*nonnegative); ++i)
        if (!isfinite(nonnegative[i]) || nonnegative[i] < 0.0) return false;

    return true;
}

enum zcontract_err zsrf_registry_init(zsrf_registry *registry)
{
    if (!registry) return ZCONTRACT_INVALID_ARG;
    *registry = (zsrf_registry){.count = ZSRF_BUILTIN_COUNT};
    for (size_t i = 0; i < ZSRF_BUILTIN_COUNT; ++i)
        registry->entries[i] = (zsrf_entry){(zsrf_id)(i + 1), archetypes[i]};
    return ZCONTRACT_OK;
}

static bool valid_registry(const zsrf_registry *registry)
{
    return registry && registry->count >= ZSRF_BUILTIN_COUNT &&
           registry->count <= ZSRF_CAPACITY;
}

static const zsrf_props *find(const zsrf_registry *registry, zsrf_id id)
{
    if (id <= ZSRF_BUILTIN_COUNT) return &registry->entries[id - 1].props;
    for (size_t i = ZSRF_BUILTIN_COUNT; i < registry->count; ++i)
        if (registry->entries[i].id == id) return &registry->entries[i].props;
    return nullptr;
}

enum zcontract_err zsrf_register(zsrf_registry *registry, zsrf_id id,
                                const zsrf_props *props)
{
    if (!valid_registry(registry) || id == 0 || !valid_props(props) ||
        find(registry, id))
        return ZCONTRACT_INVALID_ARG;
    if (registry->count == ZSRF_CAPACITY) return ZCONTRACT_CAPACITY;

    registry->entries[registry->count] = (zsrf_entry){id, *props};
    ++registry->count;
    return ZCONTRACT_OK;
}

enum zcontract_err zsrf_lookup(const zsrf_registry *registry, zsrf_id id,
                              zsrf_props *out)
{
    if (!valid_registry(registry) || id == 0 || !out) return ZCONTRACT_INVALID_ARG;
    const zsrf_props *props = find(registry, id);
    if (!props) return ZCONTRACT_NOT_FOUND;
    *out = *props;
    return ZCONTRACT_OK;
}

static double blend(double base, double cover, double weight)
{
    if (weight == 0.0) return base;
    if (weight == 1.0) return cover;
    if (weight <= 0.5) return base + (cover - base) * weight;
    return cover + (base - cover) * (1.0 - weight);
}

static void apply_cover(zsrf_props *p, zsrf_id id, double weight)
{
    const zsrf_props *cover = &archetypes[id - 1];
    p->mu_static = blend(p->mu_static, cover->mu_static, weight);
    p->mu_kinetic = blend(p->mu_kinetic, cover->mu_kinetic, weight);
    p->c_rr = blend(p->c_rr, cover->c_rr, weight);
    p->tire_abrasion = blend(p->tire_abrasion, cover->tire_abrasion, weight);
    p->sinkage_stiffness_pa_per_m =
        blend(p->sinkage_stiffness_pa_per_m, cover->sinkage_stiffness_pa_per_m, weight);
    for (size_t i = 0; i < ZSRF_BAND_COUNT; ++i)
        p->absorption[i] = blend(p->absorption[i], cover->absorption[i], weight);
    p->footstep_loudness = blend(p->footstep_loudness, cover->footstep_loudness, weight);
    if (weight >= 0.5) {
        p->footstep_class = cover->footstep_class;
        p->impact_fx = cover->impact_fx;
    }
}

enum zcontract_err zsrf_eval_env(const zsrf_props *props, double wetness,
                                double snow_depth_m, double ice_film, double temp_c,
                                zsrf_props *out_effective)
{
    if (!out_effective || !valid_props(props) || !unit(wetness) || !unit(ice_film) ||
        !isfinite(snow_depth_m) || snow_depth_m < 0.0 || !isfinite(temp_c))
        return ZCONTRACT_INVALID_ARG;

    zsrf_props p = *props;
    double surface_water = wetness * (1.0 - 0.5 * props->porosity);
    double wet_grip = 1.0 - 0.35 * surface_water;
    p.mu_static *= wet_grip;
    p.mu_kinetic *= wet_grip;
    p.wet_darkening *= wetness;
    apply_cover(&p, ZSRF_MUD, wetness * wetness * props->mud_susceptibility);

    double cold = fmin(1.0, fmax(0.0, -temp_c / 10.0));
    double snow_cover = snow_depth_m / (snow_depth_m + 0.08);
    apply_cover(&p, ZSRF_SNOW, snow_cover * (0.75 + 0.25 * cold));
    apply_cover(&p, ZSRF_ICE, ice_film * (2.0 - ice_film));
    p.mu_kinetic = fmin(p.mu_kinetic, p.mu_static);
    *out_effective = p;
    return ZCONTRACT_OK;
}

static double geometric_mean(double a, double b)
{
    if (a == 0.0 || b == 0.0) return 0.0;
    if (a == b) return a;

    /* Separate roots avoid overflowing or underflowing the original product. */
    double upper = fmax(a, b);
    double root_upper = sqrt(upper);
    double root_lower = sqrt(fmin(a, b));
    if (root_upper >= 1.0 && root_lower >= upper / root_upper) return upper;
    return root_lower * root_upper;
}

enum zcontract_err zsrf_contact_pair(const zsrf_props *a, const zsrf_props *b,
                                    zsrf_pair *out_pair)
{
    if (!out_pair || !valid_props(a) || !valid_props(b)) return ZCONTRACT_INVALID_ARG;

    double static_grip = geometric_mean(a->mu_static, b->mu_static);
    double kinetic_grip = fmin(static_grip, geometric_mean(a->mu_kinetic, b->mu_kinetic));
    double restitution = fmax(fabs(a->e), fabs(b->e));
    zsrf_sound_class impact = a->footstep_class > b->footstep_class ?
                              a->footstep_class : b->footstep_class;

    /* Copy the scalar representations into a layout with zeroed padding. */
    unsigned char bytes[sizeof(*out_pair)] = {0};
    memcpy(bytes + offsetof(zsrf_pair, mu_static), &static_grip, sizeof(static_grip));
    memcpy(bytes + offsetof(zsrf_pair, mu_kinetic), &kinetic_grip, sizeof(kinetic_grip));
    memcpy(bytes + offsetof(zsrf_pair, e), &restitution, sizeof(restitution));
    memcpy(bytes + offsetof(zsrf_pair, impact_class), &impact, sizeof(impact));
    memcpy(out_pair, bytes, sizeof(bytes));
    return ZCONTRACT_OK;
}
