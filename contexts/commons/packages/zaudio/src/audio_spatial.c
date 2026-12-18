/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: listener-relative geometry, interaural cues and distance law. */

#include "zaudio/zaudio.h"
#include "zaudio_internal.h"

#include <float.h>
#include <math.h>

#define ZAUD_ILD_DEPTH 0.5
#define ZAUD_SHADOW_HZ 1500.0
#define ZAUD_HALF_PI 1.5707963267948966

static bool valid_model(const zaud_distance *m)
{
    if (!m || !isfinite(m->ref_dist) || !isfinite(m->max_dist) ||
        !isfinite(m->rolloff))
        return false;
    return m->ref_dist > 0.0f && m->max_dist >= m->ref_dist &&
           m->rolloff >= 0.0f;
}

static double rolloff_gain(const zaud_distance *m, double distance)
{
    double d = fmin(fmax(distance, (double)m->ref_dist), (double)m->max_dist);
    return (double)m->ref_dist /
           ((double)m->ref_dist +
            (double)m->rolloff * (d - (double)m->ref_dist));
}

/* lateral is in [-1, 1], positive toward the right ear. */
static void interaural(double lateral, double gain, uint32_t rate,
                       zaud_spatial *out)
{
    double theta = asin(lateral);
    double side = fabs(lateral);
    double open = 1.0 - exp(-4.0 * ZAUD_HALF_PI * ZAUD_SHADOW_HZ / rate);
    float far_gain = (float)(gain * (1.0 - ZAUD_ILD_DEPTH * side));
    float far_alpha = (float)(1.0 - side * (1.0 - open));
    /* theta + sin(theta): the path around a spherical head to the far ear. */
    out->itd_seconds = (float)(ZAUD_HEAD_RADIUS / ZAUD_SPEED_OF_SOUND *
                               (theta + lateral));
    out->gain_left = lateral > 0.0 ? far_gain : (float)gain;
    out->gain_right = lateral < 0.0 ? far_gain : (float)gain;
    out->alpha_left = lateral > 0.0 ? far_alpha : 1.0f;
    out->alpha_right = lateral < 0.0 ? far_alpha : 1.0f;
}

bool zaud_spatialize(const zaud_listener *listener, zaud_vec3 source,
                     const zaud_distance *model, uint32_t sample_rate_hz,
                     zaud_spatial *out)
{
    zaud_basis basis;
    if (!out || !valid_rate(sample_rate_hz) || !valid_model(model) ||
        !zaud_listener_basis(listener, &basis) || !zaud_finite3(source))
        return false;
    zaud_d3 delta = zaud_delta(listener->position, source);
    /* hypot scales internally; a distance no float can hold fails closed. */
    double distance = hypot(hypot(delta.x, delta.y), delta.z);
    if (!isfinite(distance) || distance > FLT_MAX)
        return false;
    double side = zaud_dot(delta, basis.right);
    double ahead = zaud_dot(delta, basis.forward);
    double above = zaud_dot(delta, basis.up);
    double lateral = distance > 1.0e-9 ? side / distance : 0.0;
    lateral = fmin(fmax(lateral, -1.0), 1.0);
    out->azimuth = (float)atan2(side, ahead);
    out->elevation = (float)atan2(above, hypot(side, ahead));
    out->distance = (float)distance;
    interaural(lateral, rolloff_gain(model, distance), sample_rate_hz, out);
    return true;
}

size_t zaud_itd_ring_size(uint32_t sample_rate_hz)
{
    if (!valid_rate(sample_rate_hz))
        return 0;
    double max_itd = ZAUD_HEAD_RADIUS / ZAUD_SPEED_OF_SOUND *
                     (ZAUD_HALF_PI + 1.0);
    return (size_t)ceil(max_itd * sample_rate_hz) + 2u;
}
