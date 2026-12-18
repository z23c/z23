/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlightprobe/zlightprobe.h"
#include <float.h>
#include <math.h>
#include <string.h>

static const double pi = 3.14159265358979323846;

static bool finite3(zlp_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static double length(zlp_vec v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

static bool unit(zlp_vec *v)
{
    if (!finite3(*v)) return false;
    double m = fmax(fabs(v->x), fmax(fabs(v->y), fabs(v->z)));
    if (m == 0) return false;
    zlp_vec a = {v->x/m, v->y/m, v->z/m};
    double r = length(a);
    *v = (zlp_vec){a.x/r, a.y/r, a.z/r};
    return true;
}

static bool valid(const zlp_sh *s)
{
    if (!s) return false;
    for (int i = 0; i < 9; ++i)
        for (int k = 0; k < 3; ++k)
            if (!isfinite(s->c[i][k])) return false;
    return true;
}

static bool publish(zlp_sh *out, const zlp_sh *s)
{
    if (!out || !valid(s)) return false;
    *out = *s;
    return true;
}

bool zlp_basis(zlp_vec d, double out[9])
{
    if (!out || !unit(&d)) return false;
    double x = d.x, y = d.y, z = d.z;
    double a = sqrt(3/(4*pi)), b = sqrt(15/(4*pi));
    double basis[9] = {
        sqrt(1/(4*pi)), a*y, a*z, a*x, b*x*y, b*y*z,
        sqrt(5/(16*pi))*(3*z*z-1), b*x*z, 0.5*b*(x*x-y*y)
    };
    memcpy(out, basis, sizeof basis);
    return true;
}

bool zlp_eval(const zlp_sh *light, zlp_vec d, double rgb[3])
{
    double basis[9], result[3] = {};
    if (!rgb || !valid(light) || !zlp_basis(d, basis)) return false;
    for (int k = 0; k < 3; ++k) {
        for (int i = 0; i < 9; ++i)
            result[k] += light->c[i][k]*basis[i];
        if (!isfinite(result[k])) return false;
    }
    memcpy(rgb, result, sizeof result);
    return true;
}

bool zlp_project(zlp_sh *sum, zlp_vec d, const double rgb[3], double weight)
{
    double basis[9];
    if (!rgb || !valid(sum) || !isfinite(weight) || weight < 0) return false;
    if (!zlp_basis(d, basis)) return false;
    zlp_sh result = *sum;
    for (int i = 0; i < 9; ++i)
        for (int k = 0; k < 3; ++k)
            result.c[i][k] += basis[i]*weight*rgb[k];
    return publish(sum, &result);
}

/* Triangle with right angle at (u,v,1) and signed edge length h. */
static double triangle(double u, double v, double h)
{
    double aa = 1+u*u+v*v, ab = aa+u*h, ac = aa+v*h;
    double a = sqrt(aa), b = sqrt(ab+(u+h)*h), c = sqrt(ac+(v+h)*h);
    double bc = aa+(u+v)*h;
    return 2*atan2(h*h, a*b*c+ab*c+ac*b+bc*a);
}

bool zlp_texel(zlp_sh *sum, unsigned face, unsigned x, unsigned y, unsigned size,
               const double rgb[3])
{
    if (face >= 6 || x >= size || y >= size) return false;
    double step = 2.0/size, u = x*step-1, v = y*step-1;
    double w = triangle(u,v,step) + triangle(u+step,v+step,-step);
    u += step/2;
    v += step/2;
    zlp_vec dirs[] = {{1,-v,-u}, {-1,-v,u}, {u,1,v}, {u,-1,-v}, {u,-v,1}, {-u,-v,-1}};
    return w > 0 && zlp_project(sum, dirs[face], rgb, w);
}

bool zlp_irradiance(const zlp_sh *light, zlp_sh *out)
{
    if (!valid(light)) return false;
    zlp_sh result = *light;
    for (int i = 0; i < 9; ++i) {
        double scale = i == 0 ? pi : i < 4 ? 2*pi/3 : pi/4;
        for (int k = 0; k < 3; ++k)
            result.c[i][k] *= scale;
    }
    return publish(out, &result);
}

/* The addition theorem bounds each band's excursion in every direction. */
bool zlp_dering(const zlp_sh *light, zlp_sh *out)
{
    if (!valid(light)) return false;
    zlp_sh result = *light;
    for (int k = 0; k < 3; ++k) {
        double dc = light->c[0][k], bound = 0;
        if (dc < 0) return false;
        for (int i = 1; i < 9; ++i) {
            double hann = i < 4 ? 0.75 : 0.25;
            result.c[i][k] *= hann;
            bound = hypot(bound, result.c[i][k]);
        }
        bound *= sqrt(8.0);
        if (!isfinite(bound)) return false;
        double scale = bound > dc*(1-32*DBL_EPSILON) ? dc*(1-32*DBL_EPSILON)/bound : 1;
        for (int i = 1; i < 9; ++i)
            result.c[i][k] *= scale;
    }
    return publish(out, &result);
}

static void turn(double *x, double *y, double c, double s)
{
    double t = c*(*x) - s*(*y);
    *y = s*(*x) + c*(*y);
    *x = t;
}

static void spin_z(double b[9], double angle)
{
    double c = cos(angle), s = sin(angle);
    turn(&b[3], &b[1], c, s);
    turn(&b[7], &b[5], c, s);
    turn(&b[8], &b[4], c*c-s*s, 2*s*c);
}

/* Substitute the rotated x,z into the five real quadratic harmonics. */
static void spin_y(double b[9], double angle)
{
    double c = cos(angle), s = sin(angle), t = sqrt(3.0);
    turn(&b[2], &b[3], c, s);
    turn(&b[5], &b[4], c, s);
    double a = b[6], v = b[7], d = b[8];
    b[6] = (1-1.5*s*s)*a - t*s*c*v + 0.5*t*s*s*d;
    b[7] = t*s*c*a + (c*c-s*s)*v - s*c*d;
    b[8] = 0.5*t*s*s*a + s*c*v + (1-0.5*s*s)*d;
}

static bool proper(const double r[3][3])
{
    for (int i = 0; i < 3; ++i)
        for (int j = i; j < 3; ++j) {
            double dot = 0;
            for (int k = 0; k < 3; ++k)
                dot += r[i][k]*r[j][k];
            if (!(fabs(dot-(i == j)) < 1e-12)) return false;
        }
    double det = 0;
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        det += r[0][i]*(r[1][j]*r[2][k]-r[1][k]*r[2][j]);
    }
    return det > 0;
}

bool zlp_rotate(const zlp_sh *light, const zlp_rotation *rotation, zlp_sh *out)
{
    if (!rotation || !valid(light) || !proper(rotation->m)) return false;
    const double (*r)[3] = rotation->m;
    double s = hypot(r[0][2], r[1][2]);
    double beta = atan2(s, r[2][2]);
    double alpha = atan2(r[1][2], r[0][2]);
    /* Recover the sum or difference from the well-conditioned planar block. */
    if (s == 0) alpha = 0;
    double gamma = r[2][2] >= 0
        ? atan2(r[1][0]-r[0][1], r[0][0]+r[1][1]) - alpha
        : alpha - atan2(-r[1][0]-r[0][1], r[1][1]-r[0][0]);
    zlp_sh result;
    for (int k = 0; k < 3; ++k) {
        double b[9];
        for (int i = 0; i < 9; ++i) b[i] = light->c[i][k];
        spin_z(b, gamma);
        spin_y(b, beta);
        spin_z(b, alpha);
        for (int i = 0; i < 9; ++i) result.c[i][k] = b[i];
    }
    return publish(out, &result);
}

static bool inside(double p, double extent)
{
    return isfinite(extent) && extent > 0 && p >= 0 && p <= extent;
}

static double visibility(const zlp_probe *probe, zlp_vec d, zlp_vec n)
{
    double mean = probe->mean, var = probe->variance;
    if (!isfinite(mean) || !isfinite(var) || mean < 0 || var < 0) return -1;
    double distance = length(d);
    if (!isfinite(distance)) return -1;
    if (distance == 0) return 1;
    if (!unit(&d)) return -1;
    double facing = fmax(0, d.x*n.x + d.y*n.y + d.z*n.z);
    if (distance <= mean) return facing;
    if (var == 0) return 0;
    double sigma = sqrt(var), ratio = sigma/hypot(sigma, distance-mean);
    return facing*ratio*ratio;
}

bool zlp_blend(const zlp_probe cell[8], zlp_vec extent, zlp_vec p,
               zlp_vec n, zlp_sh *out)
{
    if (!cell || !out || !unit(&n)) return false;
    if (!inside(p.x, extent.x) || !inside(p.y, extent.y) || !inside(p.z, extent.z))
        return false;
    double x = p.x/extent.x, y = p.y/extent.y, z = p.z/extent.z;
    double wx[] = {1-x,x}, wy[] = {1-y,y}, wz[] = {1-z,z};
    double total = 0, weights[8];
    for (int i = 0; i < 8; ++i) {
        int ix = i&1, iy = (i>>1)&1, iz = i>>2;
        zlp_vec d = {ix*extent.x-p.x, iy*extent.y-p.y, iz*extent.z-p.z};
        double v = visibility(&cell[i], d, n);
        if (v < 0 || !valid(&cell[i].light)) return false;
        weights[i] = v*wx[ix]*wy[iy]*wz[iz];
        total += weights[i];
    }
    if (total == 0) return false;
    zlp_sh result = {};
    for (int i = 0; i < 8; ++i)
        for (int j = 0; j < 9; ++j)
            for (int k = 0; k < 3; ++k)
                result.c[j][k] += weights[i]/total*cell[i].light.c[j][k];
    return publish(out, &result);
}
