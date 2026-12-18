// SPDX-License-Identifier: Apache-2.0
#include "zgpl_internal.h"
#include <math.h>

// Load and deviation are in thousandths of the frame budget.
enum { LOAD_MAX = 65535, DEV_MAX = 255, STEP_LOAD = 150, CALM_FRAMES = 3 };

static zgpl_quality make_quality(unsigned scale, unsigned cooldown, bool hot)
{
    unsigned tier = scale >= 90 ? 3 : scale >= 75 ? 2 : scale >= 60 ? 1 : 0;
    return (zgpl_quality){.percent = scale, .cooldown = cooldown, .shadow = tier,
                          .volumetric = tier, .lod_bias = 3 - tier, .hot = hot};
}

zgpl_quality zgpl_full(void)
{
    return make_quality(100, 0, false);
}

bool zgpl_valid_quality(const zgpl_quality *q)
{
    if (!q || q->percent < 50 || q->percent > 100 || q->cooldown > 2)
        return false;
    if (q->percent % 5 || (q->hot && q->percent > 65))
        return false;
    if (q->load > LOAD_MAX || q->deviation > DEV_MAX || q->calm > CALM_FRAMES)
        return false;
    zgpl_quality expected = make_quality(q->percent, 0, q->hot);
    return q->shadow == expected.shadow && q->volumetric == expected.volumetric &&
           q->lod_bias == expected.lod_bias;
}

// EMA with alpha 1/4. The first sample and large steps replace the history,
// so a spike is answered at once and only jitter is smoothed.
static void filter(zgpl_quality *q, double gpu, double budget)
{
    double ratio = gpu / budget * 1000 + .5;
    unsigned sample = ratio < (double)LOAD_MAX ? (unsigned)ratio : LOAD_MAX;
    unsigned error = sample > q->load ? sample - q->load : q->load - sample;
    if (!q->load || error > STEP_LOAD) {
        q->load = sample;
        q->deviation = 0;
        return;
    }
    q->load = (3 * q->load + sample + 2) / 4;
    unsigned deviation = (3 * q->deviation + error + 2) / 4;
    q->deviation = deviation < DEV_MAX ? deviation : DEV_MAX;
}

// Predicted load at another scale, assuming pixel cost follows area.
static unsigned rescale(unsigned load, unsigned from, unsigned to)
{
    uint64_t area = (uint64_t)from * from;
    uint64_t result = ((uint64_t)load * to * to + area / 2) / area;
    return result < LOAD_MAX ? (unsigned)result : LOAD_MAX;
}

// The next step up must fit under 99% of budget with six mean deviations to spare.
static bool headroom(const zgpl_quality *q)
{
    return q->percent < 100 &&
           rescale(q->load, q->percent, q->percent + 5) + 6 * q->deviation < 990;
}

static unsigned adjust(const zgpl_quality *q)
{
    if (q->load > 1000) {
        unsigned drop = q->load > 1500 ? 20 : q->load > 1150 ? 15 : 5;
        return q->percent < 50 + drop ? 50 : q->percent - drop;
    }
    return q->calm == CALM_FRAMES ? q->percent + 5 : q->percent;
}

static bool valid_sample(double gpu, double budget, double pressure)
{
    return isfinite(gpu) && gpu >= 0 && isfinite(budget) && budget > 0 &&
           isfinite(pressure) && pressure >= 0 && pressure <= 1;
}

bool zgpl_step(zgpl_quality *q, double gpu_ms, double budget_ms, double pressure)
{
    if (!zgpl_valid_quality(q) || !valid_sample(gpu_ms, budget_ms, pressure))
        return false;
    bool hot = pressure > .85 || (q->hot && pressure >= .70);
    zgpl_quality next = *q;
    filter(&next, gpu_ms, budget_ms);
    next.calm = !headroom(&next) ? 0 : next.calm < CALM_FRAMES ? next.calm + 1 : CALM_FRAMES;
    unsigned scale = q->cooldown ? q->percent : adjust(&next);
    if (hot && scale > 65)
        scale = 65;
    unsigned wait = q->cooldown ? q->cooldown - 1 : 0;
    zgpl_quality result = make_quality(scale, scale == q->percent ? wait : 2, hot);
    result.load = rescale(next.load, q->percent, scale);
    result.deviation = next.deviation;
    result.calm = scale == q->percent ? next.calm : 0;
    *q = result;
    return true;
}
