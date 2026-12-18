// SPDX-License-Identifier: Apache-2.0
#include "zqw_internal.h"
#include <float.h>
#include <math.h>
#include <string.h>

static_assert(sizeof(float) == 4 && FLT_MANT_DIG == 24 && FLT_MAX_EXP == 128);

// Spacing toward increasing distance, including a step down at powers of two.
static double spacing(double depth, bool reversed)
{
    float z = (float)depth;
    uint32_t bits;
    memcpy(&bits, &z, sizeof bits);
    if (z == 0) return FLT_TRUE_MIN;
    bits = reversed ? bits - 1 : bits + 1;
    float next;
    memcpy(&next, &bits, sizeof next);
    return fabs((double)next - z);
}

static bool depth_check(const struct zqw_frame *f, struct zqw_report *r)
{
    double n = f->near_m, d = f->distance_m, g = f->gap_m, far = f->far_m;
    if (!(n >= 1e-6 && n <= d && d < far && far <= 1e9 &&
          g >= 0 && g <= far - d)) return false;
    double span = far - n;
    double linear = g / span / spacing((d - n) / span, false);
    double z = n * (far - d) / (d * span);
    double rev = (n * far / span) * (g / d) / (d + g) / spacing(z, true);
    if (linear < r->linear_ulps) r->linear_ulps = linear;
    if (rev < r->reversed_ulps) r->reversed_ulps = rev;
    if ((f->reversed ? rev : linear) < 1) r->faults |= ZQW_DEPTH;
    return true;
}

static bool radiance(double v)
{
    return zqw_bounded(v) && v >= 0;
}

static bool valid(const struct zqw_frame *f)
{
    return radiance(f->before_hdr) && radiance(f->after_hdr) &&
           radiance(f->resolved_hdr) && radiance(f->truth_hdr) &&
           zqw_bounded(f->centroid_px[0]) && zqw_bounded(f->centroid_px[1]) &&
           radiance(f->silhouette_error_px);
}

static double acceleration(const struct zqw_frame *f, int axis)
{
    return f->centroid_px[axis] - 2*f[-1].centroid_px[axis] + f[-2].centroid_px[axis];
}

bool zqw_render(const struct zqw_frame *frames, struct zqw_report *r)
{
    r->linear_ulps = r->reversed_ulps = DBL_MAX;
    for (int i = 0; i < ZQW_FRAMES; ++i) {
        const struct zqw_frame *f = frames + i;
        if (!valid(f) || !depth_check(f, r)) return false;
        double seam = fabs(f->after_hdr - f->before_hdr);
        double leak = fabs(f->resolved_hdr - f->truth_hdr);
        if (seam > r->seam_hdr) r->seam_hdr = seam;
        if (f->disoccluded && leak > r->leak_hdr) r->leak_hdr = leak;
        if (i > 0) {
            double pop = fabs(f->silhouette_error_px - f[-1].silhouette_error_px);
            if (pop > r->pop_px) r->pop_px = pop;
        }
        if (i > 1) {
            double jitter = zqw_length(acceleration(f, 0), acceleration(f, 1));
            if (jitter > r->jitter_px) r->jitter_px = jitter;
        }
    }
    if (r->seam_hdr > 0.1) r->faults |= ZQW_DOORWAY;
    if (r->jitter_px > 0.5) r->faults |= ZQW_REFLECTION;
    if (r->pop_px > 1) r->faults |= ZQW_LOD;
    if (r->leak_hdr > 0.05) r->faults |= ZQW_GHOST;
    return true;
}
