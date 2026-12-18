/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* Signed distance is 1-Lipschitz. The speed bound covers every point of a
 * moving link, so each advance certifies the whole interval up to the next pose. */
static double advance(double t, double end, double gap, double speed)
{
    if (gap <= CONTACT_EPS_M) return t;
    return fmin(end, t + .9 * gap / speed);
}

static bool surface_stop(const struct hand_surface *s, const struct hand_path *path,
                         vec shift, double *stop)
{
    double t = 0;
    for (unsigned i = 0; i < 256; ++i) {
        struct hand_chain chain;
        hand_fk(path, t, &chain);
        double gap = hand_surface_gap(s, path, &chain, shift);
        if (!isfinite(gap) || gap < 0) return false;
        double next = path->speed > 0 ? advance(t, 1, gap, path->speed) : t;
        if (next == t) break;
        t = next;
    }
    *stop = t;
    return true;
}

static double self_stop(const struct hand_path paths[ZHANDIK_DIGITS],
                        const double end[ZHANDIK_DIGITS], double weight)
{
    double speed = 0, t = 0;
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i)
        speed = fmax(speed, paths[i].speed * end[i]);
    for (unsigned step = 0; step < 256; ++step) {
        struct hand_chain chains[ZHANDIK_DIGITS];
        for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i)
            hand_fk(&paths[i], t * end[i], &chains[i]);
        double gap = hand_self_gap(paths, chains);
        if (!isfinite(gap) || gap < 0) return -1;
        double next = speed > 0 ? advance(t, weight, gap, 2 * speed) : t;
        if (next == t) break;
        t = next;
    }
    return t;
}

bool hand_sweep(const struct hand_surface *s, const struct hand_path paths[ZHANDIK_DIGITS],
                vec shift, double weight, double stop[ZHANDIK_DIGITS])
{
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i)
        if (!surface_stop(s, &paths[i], shift, &stop[i])) return false;
    double t = self_stop(paths, stop, weight);
    if (t < 0) return false;
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i) stop[i] *= t;
    return true;
}
