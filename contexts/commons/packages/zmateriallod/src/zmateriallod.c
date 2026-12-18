/* SPDX-License-Identifier: Apache-2.0 */
#include "zmateriallod/zmateriallod.h"

#include <math.h>
#include <stddef.h>

const zml_policy zml_default_policy = {{24, 90, 260}, {32, 8, 2}, 0.12};

static bool tier_valid(zml_tier tier)
{
    return tier >= ZML_TIER0_FULL && tier <= ZML_TIER3_IMPOSTOR;
}

static bool nonnegative(double x)
{
    return x >= 0 && isfinite(x);
}

static bool fraction(double x)
{
    return x >= 0 && x <= 1;
}

static bool policy_valid(const zml_policy *p)
{
    if (!p || !(p->hysteresis > 0 && p->hysteresis < 0.5))
        return false;
    for (int i = 0; i < 3; ++i) {
        if (!nonnegative(p->distance_m[i]) || !nonnegative(p->px_per_m[i]) ||
            p->distance_m[i] == 0 || p->px_per_m[i] == 0)
            return false;
        if (i && (p->distance_m[i] <= p->distance_m[i-1] ||
                  p->px_per_m[i] >= p->px_per_m[i-1]))
            return false;
    }
    return true;
}

static double spacing(const zml_policy *p, int i)
{
    double ratio = fmax(p->distance_m[i]/p->distance_m[i+1],
                        p->px_per_m[i+1]/p->px_per_m[i]);
    return (1-ratio)/2;
}

static double half_width(const zml_policy *p, int i)
{
    double width = p->hysteresis;
    if (i > 0)
        width = fmin(width, spacing(p, i-1));
    if (i < 2)
        width = fmin(width, spacing(p, i));
    return width;
}

bool zml_select_tier(const zml_policy *policy, const zml_view *view,
                     zml_tier *state, zml_selection *out)
{
    static const double bias[] = {1.25, 1.0, 0.8, 0.64};
    if (!state || !out || !view || !tier_valid(*state) || !policy_valid(policy) ||
        !nonnegative(view->distance_m) || !nonnegative(view->px_per_m) ||
        view->quality < TIER_LOW_FALLBACK || view->quality > TIER_ULTRA_RT)
        return false;

    zml_selection next = {0};
    for (int i = 0; i < 3; ++i) {
        double distance = view->distance_m/policy->distance_m[i];
        double footprint = view->px_per_m > 0 ? policy->px_per_m[i]/view->px_per_m : 2.5;
        double score = bias[view->quality]*fmax(distance, footprint);
        double width = half_width(policy, i);
        if (score <= 1-width)
            break;
        next.stable = next.coarse = (zml_tier)(i+1);
        if (score >= 1+width) {
            next.fine = next.coarse;
            continue;
        }
        next.stable = *state > (zml_tier)i ? next.coarse : (zml_tier)i;
        next.fine = (zml_tier)i;
        double t = fmin(1, fmax(0, ((score-1)/width+1)/2));
        next.coarse_weight = t*t*(3-2*t);
        break;
    }
    *state = next.stable;
    *out = next;
    return true;
}

static bool material_valid(const zml_material *m)
{
    if (!m || !zmat_pbr_validate(&m->surface.base) ||
        !fraction(m->surface.clearcoat) || !fraction(m->surface.clearcoat_roughness) ||
        (m->surface.clearcoat > 0 && m->surface.clearcoat_roughness < 0.02) ||
        !(fabs(m->surface.anisotropy) <= 1) || !nonnegative(m->detail_normal_var) ||
        !fraction(m->sheen) || !fraction(m->subsurface))
        return false;
    return fraction(m->scatter_color[0]) && fraction(m->scatter_color[1]) &&
           fraction(m->scatter_color[2]);
}

typedef struct { double face, grazing; } response;

static double mix(double a, double b, double t)
{
    return a + (b-a)*t;
}

static double layer(double base, double upper)
{
    return mix(base, 1, upper);
}

/* Approximate single-scatter loss at normal incidence and broadened
 * Fresnel at grazing. Each response interpolates with (1-cosine)^5. */
static response specular(double roughness, double f0)
{
    double alpha = roughness*roughness;
    double face = f0*(1-0.65*alpha*alpha);
    double edge = f0/(f0+0.04)*(1-0.5*alpha);
    return (response){face, layer(face, edge)};
}

static double dielectric_f0(const zmat_pbr *p)
{
    return 0.16*p->reflectance*p->reflectance;
}

static response channel_response(const zml_material *m, int c)
{
    const zmat_pbr *p = &m->surface.base;
    double albedo = p->base_color[c];
    double f0 = mix(dielectric_f0(p), albedo, p->metallic);
    double roughness = fmin(1, p->roughness*(1+0.15*fabs(m->surface.anisotropy)));
    response spec = specular(roughness, f0);
    double diffuse = albedo*(1-p->metallic);
    double scatter = m->subsurface*(1-p->metallic);
    response coat = specular(m->surface.clearcoat_roughness, 0.04);
    double face = mix(layer(diffuse, spec.face), m->scatter_color[c], scatter);
    double grazing = mix(layer(diffuse, spec.grazing), m->scatter_color[c], scatter);
    face = layer(face, m->surface.clearcoat*coat.face);
    grazing = layer(grazing, m->surface.clearcoat*coat.grazing);
    return (response){layer(face, 0.04*m->sheen), layer(grazing, 0.35*m->sheen)};
}

/* Integral of (1-mu)^5 against 2*mu on [0,1] is 1/21. */
static double mean(response r)
{
    return mix(r.face, r.grazing, 1.0/21);
}

static double mean_base(const zmat_pbr *p, response coat, double albedo)
{
    double f0 = mix(dielectric_f0(p), albedo, p->metallic);
    response spec = specular(p->roughness, f0);
    double diffuse = albedo*(1-p->metallic);
    return mean((response){
        layer(layer(diffuse, spec.face), coat.face),
        layer(layer(diffuse, spec.grazing), coat.grazing)
    });
}

static double fit_albedo(const zmat_pbr *p, response coat, double target)
{
    double low = 0, high = 1;
    for (int i = 0; i < 26; ++i) {
        double mid = (low+high)/2;
        if (mean_base(p, coat, mid) < target)
            low = mid;
        else
            high = mid;
    }
    double floor = mean_base(p, coat, low), ceiling = mean_base(p, coat, high);
    double t = ceiling > floor ? (target-floor)/(ceiling-floor) : 0;
    return mix(low, high, fmin(1, fmax(0, t)));
}

/* The RGB fit is monotonic in albedo. Keep the neutral dielectric term below
 * the darkest channel's budget and reserve enough range for the brightest. */
static void fit_base(zml_material *m, const double target[3])
{
    zmat_pbr *p = &m->surface.base;
    response coat = specular(m->surface.clearcoat_roughness, 0.04);
    coat.face *= m->surface.clearcoat;
    coat.grazing *= m->surface.clearcoat;
    double min_target = fmin(target[0], fmin(target[1], target[2]));
    double max_target = fmax(target[0], fmax(target[1], target[2]));
    /* face <= F0 and grazing <= 26*F0, with grazing mean weight 1/21. */
    double f0_limit = fmax(0, min_target-mean(coat))*21/46;
    double f0 = fmin(dielectric_f0(p), f0_limit);
    p->reflectance = (float)sqrt(f0/0.16);
    response dielectric = specular(p->roughness, dielectric_f0(p));
    double white_spec = mean((response){layer(dielectric.face, coat.face),
                                        layer(dielectric.grazing, coat.grazing)});
    p->metallic = (float)fmin(p->metallic, (1-max_target)/(1-white_spec));
    for (int c = 0; c < 3; ++c)
        p->base_color[c] = (float)fit_albedo(p, coat, target[c]);
}

static double broaden(const zml_material *m, zml_tier tier)
{
    const zmat_surface *s = &m->surface;
    double r = s->base.roughness;
    double variance = fmin(1, m->detail_normal_var);
    /* Model full sheen as about 0.35 roughness (0.35^2 ~= 0.12), and
     * use half the coat roughness (squared to give the 0.25 weight). */
    if (tier == ZML_TIER2_FAST)
        variance += 0.12*m->sheen + 0.25*s->clearcoat*
                    s->clearcoat_roughness*s->clearcoat_roughness;
    return sqrt(fmin(1, r*r+variance));
}

static void simplify_lobes(zml_variant *v)
{
    zml_material *m = &v->material;
    zmat_pbr *p = &m->surface.base;
    double target[3];
    for (int c = 0; c < 3; ++c)
        target[c] = mean(channel_response(m, c));

    double highlight = layer(0.04*m->surface.clearcoat, 0.04*m->sheen);
    p->roughness = (float)broaden(m, v->tier);
    m->surface.anisotropy = m->detail_normal_var = m->subsurface = m->sheen = 0;
    if (v->tier >= ZML_TIER2_FAST)
        m->surface.clearcoat = p->normal_scale = 0;

    if (v->tier == ZML_TIER3_IMPOSTOR) {
        double neutral = fmin(target[0], fmin(target[1], target[2]));
        v->impostor_fresnel = fmin(neutral, dielectric_f0(p));
        for (int c = 0; c < 3; ++c)
            p->base_color[c] = (float)(target[c]-v->impostor_fresnel);
        p->roughness = 1;
        p->metallic = p->reflectance = p->ao_strength = 0;
        return;
    }

    if (v->tier == ZML_TIER2_FAST) {
        double f0 = dielectric_f0(p);
        /* Put the removed neutral highlights into the single lobe first. */
        f0 = layer(f0, highlight);
        p->reflectance = (float)sqrt(fmin(0.16, f0)/0.16);
    }
    fit_base(m, target);
}

static const struct {
    unsigned features;
    int alu_ops, tex_samples;
} shaders[] = {
    {ZML_NORMAL_MAP | ZML_CLEARCOAT | ZML_SUBSURFACE | ZML_ANISOTROPY |
     ZML_DETAIL_MAP | ZML_PARALLAX | ZML_AO_MAP, 120, 9},
    {ZML_NORMAL_MAP | ZML_CLEARCOAT | ZML_AO_MAP, 70, 4},
    {ZML_AO_MAP, 38, 2},
    {0, 12, 1}
};

bool zml_simplify(const zml_material *material, zml_tier tier, zml_variant *out)
{
    if (!out || !tier_valid(tier) || !material_valid(material))
        return false;
    const zml_variant full = {
        .material = *material, .tier = ZML_TIER0_FULL,
        .features = shaders[ZML_TIER0_FULL].features,
        .alu_ops = shaders[ZML_TIER0_FULL].alu_ops,
        .tex_samples = shaders[ZML_TIER0_FULL].tex_samples
    };
    zml_variant next = full;
    if (tier != ZML_TIER0_FULL) {
        next.tier = tier;
        next.features = shaders[tier].features;
        next.alu_ops = shaders[tier].alu_ops;
        next.tex_samples = shaders[tier].tex_samples;
        simplify_lobes(&next);
        zml_drift drift;
        if (!zml_energy_drift(&full, &next, &drift) || !(drift.relative <= 0.05))
            return false;
    }
    *out = next;
    return true;
}

static bool variant_valid(const zml_variant *v)
{
    return v && tier_valid(v->tier) && material_valid(&v->material) &&
           v->features == shaders[v->tier].features &&
           v->alu_ops == shaders[v->tier].alu_ops && v->tex_samples == shaders[v->tier].tex_samples &&
           fraction(v->impostor_fresnel);
}

static double directional(const zml_variant *v, int channel, double grazing)
{
    if (v->tier == ZML_TIER3_IMPOSTOR)
        return fmin(1, v->material.surface.base.base_color[channel]+v->impostor_fresnel);
    response r = channel_response(&v->material, channel);
    return mix(r.face, r.grazing, grazing);
}

bool zml_directional_reflectance(const zml_variant *variant, double cosine, double rgb[3])
{
    if (!rgb || !variant_valid(variant) || !fraction(cosine))
        return false;
    double x = 1-cosine;
    double grazing = x*x*x*x*x;
    for (int c = 0; c < 3; ++c)
        rgb[c] = directional(variant, c, grazing);
    return true;
}

static double integrate(const zml_variant *v)
{
    static const double luminance[] = {0.2126, 0.7152, 0.0722};
    /* Four-point quadrature is exact for the degree-six integrand. */
    static const double cosine[] = {0.0694318442, 0.3300094782, 0.6699905218, 0.9305681558};
    static const double weight[] = {0.1739274226, 0.3260725774, 0.3260725774, 0.1739274226};
    double integral = 0;
    for (int i = 0; i < 4; ++i) {
        double x = 1-cosine[i];
        for (int c = 0; c < 3; ++c)
            integral += 2*cosine[i]*weight[i]*luminance[c]*directional(v, c, x*x*x*x*x);
    }
    return integral;
}

bool zml_energy_drift(const zml_variant *before, const zml_variant *after, zml_drift *out)
{
    if (!out || !variant_valid(before) || !variant_valid(after))
        return false;
    zml_drift drift = {.before = integrate(before), .after = integrate(after)};
    drift.absolute = fabs(drift.after-drift.before);
    drift.relative = drift.before > 0 ? drift.absolute/drift.before : drift.absolute;
    *out = drift;
    return true;
}
