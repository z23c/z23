/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

double zpt_transmittance(double tau)
{
    return tau >= 0 ? exp(-tau) : 0;
}

double zpt_phase_hg(double cosine, double g)
{
    if (!(fabs(cosine) <= 1 && fabs(g) < 0.95))
        return 0;
    double d = 1 + g * g - 2 * g * cosine;
    return (1 - g * g) / (4 * acos(-1.0) * d * sqrt(d));
}

static bool nonnegative(double x)
{
    return x >= 0 && isfinite(x);
}

static bool valid_fog(const struct zpt_fog *f, double height, double slope)
{
    return f && nonnegative(f->extinction) && nonnegative(f->falloff) &&
           f->albedo >= 0 && f->albedo <= 1 && isfinite(height) && fabs(slope) <= 1;
}

bool zpt_march(const struct zpt_fog *fog, double height, double slope,
               double distance, double cosine, uint32_t steps,
               zpt_field light, void *context, struct zpt_volume *out)
{
    if (!out || !steps || !nonnegative(distance) || !valid_fog(fog, height, slope))
        return false;
    double phase = zpt_phase_hg(cosine, fog->g);
    if (!phase)
        return false;
    double ds = distance / steps;
    /* Integrate extinction exactly from the denser endpoint of each cell. */
    double k = fog->falloff * fabs(slope) * ds;
    if (fog->extinction == 0 || distance == 0) {
        *out = (struct zpt_volume){1, 0};
        return true;
    }
    double base = log(fog->extinction) + log(distance) - log(steps);
    if (k > 0)
        base += log(-expm1(-k)) - log(k);
    double tau = 0, sum = 0;
    for (uint32_t i = 0; i < steps; ++i) {
        double h = height + slope * ((i + (slope < 0)) * ds);
        double dt = exp(base - fog->falloff * h);
        double source = light ? light((i + 0.5) * ds, context) : 0;
        if (!nonnegative(source) || isnan(dt))
            return false;
        sum += zpt_transmittance(tau) * -expm1(-dt) * fog->albedo * phase * source;
        tau += dt;
    }
    if (!isfinite(sum) || !isfinite(base))
        return false;
    *out = (struct zpt_volume){zpt_transmittance(tau), sum};
    return true;
}

static bool valid_tracking(enum zpt_tracking mode, double distance, double majorant)
{
    /* The product is the expected event count; the negated test also rejects
       non-finite products (including 0 * infinity). */
    return nonnegative(distance) && nonnegative(majorant) &&
           majorant * distance <= ZPT_MAX_TRACK_DEPTH &&
           (mode == ZPT_RATIO || mode == ZPT_DELTA);
}

bool zpt_track(enum zpt_tracking mode, double distance, double majorant,
               zpt_field extinction, void *context, uint64_t *state,
               struct zpt_track_result *out)
{
    if (!out || !state || !extinction || !valid_tracking(mode, distance, majorant))
        return false;
    double s = 0, weight = 1;
    for (uint32_t event = 0; majorant > 0 && s < distance; ++event) {
        if (event == ZPT_MAX_TRACK_EVENTS)
            return false;
        double u = uniform(state);
        if (u == 0)
            continue;
        double next = s - log1p(-u) / majorant;
        /* A tiny positive step can round away; still make progress. */
        if (next <= s)
            next = nextafter(s, INFINITY);
        if (next >= distance)
            break;
        s = next;
        double p = extinction(s, context) / majorant;
        if (!(p >= 0 && p <= 1))
            return false;
        if (mode == ZPT_RATIO)
            weight *= 1 - p;
        else if (uniform(state) < p) {
            *out = (struct zpt_track_result){0, s};
            return true;
        }
    }
    *out = (struct zpt_track_result){weight, distance};
    return true;
}
