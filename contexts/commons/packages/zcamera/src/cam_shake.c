/* SPDX-License-Identifier: Apache-2.0 */
#include "zcam_internal.h"

static bool usable(const struct zcam_shake *s)
{
    return s && s->trauma >= 0 && s->trauma <= 1 && s->phase >= 0 && s->phase < 65536;
}

bool zcam_add_trauma(struct zcam_shake *state, double amount)
{
    if (!usable(state) || !isfinite(amount) || amount < 0) return false;
    state->trauma = fmin(1,state->trauma+amount);
    return true;
}

static double gradient(uint64_t seed, unsigned cell, unsigned channel)
{
    uint64_t x = seed + ((cell & 65535u) + 65536u*channel)*UINT64_C(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30))*UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27))*UINT64_C(0x94d049bb133111eb);
    return (double)(x >> 40)*0x1p-23 - 1;
}

static double sample(const struct zcam_shake *s, unsigned channel)
{
    double phase = s->phase + channel*.137;
    unsigned i = (unsigned)phase;
    double t = phase-i, w = t*t*t*(10+t*(-15+6*t));
    double a = gradient(s->seed,i,channel)*t;
    double b = gradient(s->seed,i+1,channel)*(t-1);
    /* Each 1D gradient sample is bounded by 1/2. Scale for a unit ball. */
    return ((1-w)*a+w*b)*(2/sqrt(3.0));
}

bool zcam_shake_step(struct zcam_shake *state, double dt, double decay,
                     double frequency, double max_offset, double max_angle,
                     struct zcam_motion *out)
{
    if (!out) return false;
    *out = (struct zcam_motion){0};
    if (!usable(state) || !zcam_positive(dt) || !zcam_positive(decay)
        || !zcam_positive(frequency) || !isfinite(dt*frequency)
        || !isfinite(max_offset) || max_offset < 0
        || !isfinite(max_angle) || max_angle < 0) return false;
    state->phase = fmod(state->phase+fmod(dt*frequency,65536),65536);
    state->trauma = fmax(0,state->trauma-decay*dt);
    if (state->trauma < 32*DBL_EPSILON) state->trauma = 0;
    double power = state->trauma*state->trauma;
    if (power == 0) return true;
    for (unsigned i = 0; i < 3; ++i) {
        out->offset[i] = sample(state,i)*power*max_offset;
        out->angles[i] = sample(state,i+3)*power*max_angle;
    }
    return true;
}
