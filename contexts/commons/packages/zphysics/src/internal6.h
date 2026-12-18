/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPHYSICS_INTERNAL6_H
#define ZPHYSICS_INTERNAL6_H
#include "zphysics/zphysics.h"
#include <math.h>
typedef struct zphys_body6 Body6;
typedef struct zphys_world World;
typedef struct zphys_manifold Patch;
typedef struct zphys_point Point;
static inline bool fixed(const Body6 *b) { return b->is_static || b->inv_mass <= 0; }

static inline double inner(const double a[3], const double b[3])
{
    return a[0]*b[0]+a[1]*b[1]+a[2]*b[2];
}
static inline void cross(const double a[3], const double b[3], double out[3])
{
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        out[i] = a[j]*b[k]-a[k]*b[j];
    }
}
void zp_bounds(Body6 *b, struct zphys_bounds *out);
void zp_tensor(const Body6 *b, bool inverse, double out[3][3]);
void zp_contacts(World *w);
void zp_islands(World *w);
void zp_sleep(World *w, double dt);
#endif
