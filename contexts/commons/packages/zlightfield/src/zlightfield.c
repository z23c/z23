/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "math3.h"

bool zl_encode(zl_vec d, zl_uv *uv)
{
    if (!uv || !unit(&d)) return false;
    double r = hypot(d.x,d.y)/sqrt(1+fabs(d.z));
    double y = r ? r*(2/ZL_PI)*atan2(fabs(d.y),fabs(d.x)) : 0;
    double x = r-y;
    if (d.z < 0) {
        x = 1-y;
        y = 1-(r-y);
    }
    *uv = (zl_uv){0.5+0.5*copysign(x,d.x), 0.5+0.5*copysign(y,d.y)};
    return true;
}

bool zl_decode(zl_uv uv, zl_vec *d)
{
    double x = 2*uv.u-1, y = 2*uv.v-1;
    if (!d || !(fabs(x)<=1 && fabs(y)<=1)) return false;
    double h = 1-fabs(x)-fabs(y), r = 1-fabs(h);
    double phi = r ? ZL_PI/4*(1+(fabs(y)-fabs(x))/r) : 0;
    double s = r*sqrt(2-r*r);
    *d = (zl_vec){copysign(s*cos(phi),x), copysign(s*sin(phi),y),
                  copysign(1-r*r,h)};
    return true;
}

typedef struct { uintptr_t start; size_t size; } span;

static bool separate(const zl_volume *v, const zl_volume *out, size_t total)
{
    span a[] = {{(uintptr_t)out,sizeof *out},
                {(uintptr_t)v->centers,v->count*sizeof(zl_vec)},
                {(uintptr_t)v->atlas,total*sizeof(zl_texel)},
                {(uintptr_t)v->minimum,total/16*sizeof(double)}};
    for (unsigned i=0; i<4; ++i) {
        if (a[i].size > UINTPTR_MAX-a[i].start) return false;
        for (unsigned j=0; j<i; ++j)
            if (a[i].start < a[j].start+a[j].size &&
                a[j].start < a[i].start+a[i].size) return false;
    }
    return true;
}

static bool valid(zl_texel t)
{
    return t.depth > 0 && t.depth <= 1e30 && bounded(t.rgb) &&
           t.rgb.x>=0 && t.rgb.y>=0 && t.rgb.z>=0 &&
           fabs(dot(t.normal,t.normal)-1)<1e-10;
}

bool zl_build(zl_volume *out, const zl_vec *centers, size_t count, size_t n,
              const zl_texel *atlas, size_t texels, double *minimum, size_t capacity)
{
    zl_volume v = {centers,atlas,minimum,count,n};
    if (!out || !ready(&v)) return false;
    size_t total = count*n*n;
    if (texels<total || capacity<total/16 || !separate(&v,out,total)) return false;
    for (size_t i=0; i<count; ++i)
        if (!bounded(centers[i])) return false;
    for (size_t i=0; i<total; ++i)
        if (!valid(atlas[i])) return false;
    for (size_t i=0; i<total; ++i) {
        size_t k = (i/n/4)*(n/4)+i%n/4;
        if ((i/n%4==0 && i%4==0) || atlas[i].depth < minimum[k])
            minimum[k] = atlas[i].depth;
    }
    *out = v;
    return true;
}

zl_vec zl_sample(const zl_volume *v, size_t probe, zl_vec d)
{
    zl_uv uv;
    zl_vec sum = {0};
    if (!ready(v) || probe>=v->count || !zl_encode(d,&uv)) return sum;
    int n = (int)v->side;
    double x = uv.u*n-0.5, y = uv.v*n-0.5;
    int a = (int)floor(x), b = (int)floor(y);
    x -= a;
    y -= b;
    for (int j=0; j<2; ++j)
        for (int i=0; i<2; ++i) {
            size_t k = probe*n*n+wrapped(a+i,b+j,n);
            sum = add(sum,mul(v->atlas[k].rgb,(i?x:1-x)*(j?y:1-y)));
        }
    return sum;
}
