/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bound interactive 60 Hz simulation catch-up per rendered frame. */
#ifndef SKY_COMBAT_RENDER_PACING_H
#define SKY_COMBAT_RENDER_PACING_H
#include <math.h>

struct sky_render_pacing { double accumulated; };

static inline unsigned sky_render_pacing_advance(struct sky_render_pacing *p, double elapsed)
{
    const double step = 1.0 / 60.0;
    if (!isfinite(elapsed) || elapsed < 0.0) elapsed = 0.0;
    if (elapsed > 0.1) elapsed = 0.1;
    p->accumulated += elapsed;
    unsigned ticks = 0;
    while (p->accumulated >= step && ticks < 6) {
        p->accumulated -= step;
        ++ticks;
    }
    return ticks;
}
#endif
