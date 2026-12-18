/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSS_INTERNAL_H
#define ZSS_INTERNAL_H

#include "zskinshade/zskinshade.h"
#include <math.h>

#define ZSS_PI 3.14159265358979323846
#define ZSS_LOBES 3

extern const double zss_sigma[ZSS_LOBES];
extern const double zss_mass[ZSS_LOBES];

static inline bool zss_in(double x, double lo, double hi)
{
    return x >= lo && x <= hi;
}

static inline bool zss_distance(double x)
{
    return isfinite(x) && x >= 0;
}

static inline double zss_square(double x) { return x * x; }

bool zss_profile_valid(const zss_profile *profile);
bool zss_skin_valid(const zss_skin *skin);
zrc_vec3 zss_albedo(const zss_skin *skin);
zrc_vec3 zss_beer(const zss_profile *profile, double thickness_m);
double zss_f(double cosine);
double zss_f_bound(double cosine);
double zss_body_budget(double view_cosine, double light_cosine);
double zss_oil_weight(const zss_skin *skin);
zrc_vec3 zss_scatter(const zss_profile *profile, double cosine, double curvature,
                    double penumbra, bool interface_loss);

#endif
