// SPDX-License-Identifier: Apache-2.0
#include "zsmp_internal.h"

bool zsmp_disk(double u, double v, zsmp_vec2 *p)
{
    if (!p || !unit(u) || !unit(v)) return false;
    double x = 2*u - 1, y = 2*v - 1;
    double r = 0, angle = 0;
    if (fabs(x) > fabs(y)) {
        r = x;
        angle = zsmp_pi/4 * (y/x);
    } else if (y != 0) {
        r = y;
        angle = zsmp_pi/2 - zsmp_pi/4 * (x/y);
    }
    *p = (zsmp_vec2){r*cos(angle), r*sin(angle)};
    return true;
}

static double height(double x, double y)
{
    return sqrt(fmax(0, 1 - x*x - y*y));
}

bool zsmp_cosine(double u, double v, zsmp_vec3 *w, double *pdf)
{
    zsmp_vec2 p;
    if (!w || !pdf || !zsmp_disk(u, v, &p)) return false;
    double z = height(p.x, p.y);
    *w = (zsmp_vec3){p.x, p.y, z};
    *pdf = z / zsmp_pi;
    return true;
}

static bool normalize(zsmp_vec3 *w)
{
    double len = hypot(hypot(w->x, w->y), w->z);
    if (!isfinite(len) || !(len > 0)) return false;
    *w = (zsmp_vec3){w->x/len, w->y/len, w->z/len};
    return true;
}

// Project the visible hemisphere onto the disk perpendicular to v.
// t and v cross t span the disk. Compress its lower half by v.z.
static zsmp_vec3 visible(zsmp_vec3 v, double u, double w)
{
    double len = hypot(v.x, v.y);
    double tx = len > 0 ? -v.y/len : 1;
    double ty = len > 0 ? v.x/len : 0;
    double r = sqrt(u), phi = 2*zsmp_pi*w;
    double x = r*cos(phi), y = r*sin(phi);
    double s = (1 + v.z)/2;
    y = (1-s)*height(x, 0) + s*y;
    double z = height(x, y);
    return (zsmp_vec3){x*tx - y*v.z*ty + z*v.x,
                       x*ty + y*v.z*tx + z*v.y,
                       fmax(0, y*len + z*v.z)};
}

bool zsmp_ggx_vndf(zsmp_vec3 ve, double ax, double ay, double u, double v,
                   zsmp_vec3 *h, double *pdf)
{
    if (!h || !pdf || !unit(u) || !unit(v) || !(ve.z > 0)) return false;
    if (!(ax > 0 && ay > 0) || !isfinite(ax + ay) || !normalize(&ve)) return false;
    zsmp_vec3 view = {ax*ve.x, ay*ve.y, ve.z};
    if (!normalize(&view)) return false;
    zsmp_vec3 n = visible(view, u, v);
    zsmp_vec3 m = {ax*n.x, ay*n.y, n.z};
    if (!normalize(&m)) return false;

    // D(m) * G1(ve) * dot(ve,m) / ve.z, with ve.z cancelled.
    double a = m.x/ax, b = m.y/ay;
    double q = a*a + b*b + m.z*m.z;
    double dot = ve.x*m.x + ve.y*m.y + ve.z*m.z;
    double g = 2 / (ve.z + hypot(ve.z, hypot(ax*ve.x, ay*ve.y)));
    double density = dot*g / (zsmp_pi*ax*ay*q*q);
    if (!(density > 0) || !isfinite(density)) return false;
    *h = m;
    *pdf = density;
    return true;
}
