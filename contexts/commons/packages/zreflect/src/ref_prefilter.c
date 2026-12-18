// SPDX-License-Identifier: Apache-2.0
#include "zref_internal.h"
#include <limits.h>

static double fold(double x, double y)
{
    return copysign(1-fabs(y), x == 0 ? 1 : x);
}

static zref_vec direction(int i, int j, int n)
{
    double x = (2.0*i+1)/n-1, y = (2.0*j+1)/n-1;
    double z = 1-fabs(x)-fabs(y);
    if (z < 0) return zr_normal((zref_vec){fold(x,y),fold(y,x),z});
    return zr_normal((zref_vec){x,y,z});
}

// Crossing an octahedron seam reverses the coordinate along the edge.
static zref_vec texel(const zref_vec *map, int n, int x, int y)
{
    if (x < 0 || x >= n) {
        x = x < 0 ? 0 : n-1;
        y = n-1-y;
    }
    if (y < 0 || y >= n) {
        y = y < 0 ? 0 : n-1;
        x = n-1-x;
    }
    return map[(size_t)y*n+x];
}

static zref_vec mix(zref_vec a, zref_vec b, double t)
{
    return zr_add(a,zr_mul(zr_sub(b,a),t));
}

static zref_vec lookup(const zref_vec *map, int n, zref_vec d)
{
    double sum = fabs(d.x)+fabs(d.y)+fabs(d.z);
    double x = d.x/sum, y = d.y/sum;
    double u = ((d.z < 0 ? fold(x,y) : x)+1)*.5*n-.5;
    double v = ((d.z < 0 ? fold(y,x) : y)+1)*.5*n-.5;
    int i = (int)floor(u), j = (int)floor(v);
    zref_vec a = mix(texel(map,n,i,j),texel(map,n,i+1,j),u-i);
    zref_vec b = mix(texel(map,n,i,j+1),texel(map,n,i+1,j+1),u-i);
    return mix(a,b,v-j);
}

static zref_vec convolve(const zref_vec *map, int n, zref_vec normal,
                         double r, unsigned samples)
{
    zref_vec up = fabs(normal.z) < .99 ? (zref_vec){0,0,1} : (zref_vec){1,0,0};
    zref_vec t = zr_normal(zr_cross(up,normal)), b = zr_cross(normal,t);
    zref_vec mean = {0};
    double weight = 0;
    for (unsigned i = 0; i < samples; ++i) {
        double u = (double)i/samples, phi = zr_angle(i);
        // tan^2(theta_h) = alpha^2 u/(1-u), theta_l = 2 theta_h.
        double q = r*r*r*r*u/(1-u);
        double z = (1-q)/(1+q);
        if (z <= 0) break;
        double s = 2*sqrt(q)/(1+q);
        zref_vec tangent = zr_add(zr_mul(t,cos(phi)),zr_mul(b,sin(phi)));
        zref_vec l = zr_add(zr_mul(normal,z),zr_mul(tangent,s));
        weight += z;
        mean = mix(mean,lookup(map,n,l),z/weight);
    }
    return mean;
}

static bool layout(size_t n, const double *r, size_t levels, size_t capacity,
                   size_t *total)
{
    if (!r || !levels || !n || n > INT_MAX || n > SIZE_MAX/sizeof(zref_vec)/n ||
        (n & (n-1))) return false;
    *total = 0;
    for (size_t k = 0; k < levels; ++k, n /= 2) {
        if (!n || !zr_unit(r[k]) || (k && r[k] < r[k-1]) || n*n > capacity)
            return false;
        capacity -= n*n;
        *total += n*n;
    }
    return *total <= SIZE_MAX/sizeof(zref_vec);
}

static bool radiance(const zref_vec *map, size_t pixels)
{
    for (size_t i = 0; i < pixels; ++i)
        if (!zr_finite(map[i]) || map[i].x < 0 || map[i].y < 0 || map[i].z < 0)
            return false;
    return true;
}

bool zref_prefilter(const zref_vec *map, size_t side, const double *r,
                    size_t levels, unsigned samples, zref_vec *out, size_t capacity)
{
    size_t total;
    if (!map || !out || !samples || !layout(side,r,levels,capacity,&total))
        return false;
    size_t bytes = total*sizeof(*out);
    if (zr_overlap(map,side*side*sizeof(*map),out,bytes) ||
        zr_overlap(r,levels*sizeof(*r),out,bytes)) return false;
    if (!radiance(map,side*side)) return false;
    int n = (int)side;
    for (size_t k = 0; k < levels; ++k, n /= 2)
        for (int j = 0; j < n; ++j)
            for (int i = 0; i < n; ++i)
                *out++ = !k && !r[k] ? map[(size_t)j*n+i] :
                    convolve(map,(int)side,direction(i,j,n),r[k],samples);
    return true;
}
