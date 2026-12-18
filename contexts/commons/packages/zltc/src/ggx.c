/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "math3.h"

enum { rings=16, sectors=32, samples=rings*sectors };
typedef struct { double x, y, weight; } sample;

/* Warp a uniform disk to the projected visible normal distribution. */
static vec normal(vec stretched, double alpha, double radius, double phi)
{
    double x = radius*cos(phi), y = radius*sin(phi);
    double blend = (1+stretched.z)/2;
    y = (1-blend)*sqrt(1-x*x)+blend*y;
    double z = sqrt(fmax(0,1-x*x-y*y));
    vec h = {alpha*(stretched.x*z-stretched.z*y), alpha*x,
             fmax(0,stretched.z*z+stretched.x*y)};
    return mul(h,1/length(h));
}

static double gather(sample *points, vec view, double alpha, double f0, double f90)
{
    vec n = {alpha*view.x,0,view.z};
    n = mul(n,1/length(n));
    double energy = 0;
    for (int i=0; i<samples; ++i) {
        double r = sqrt(((i/sectors)+0.5)/rings);
        vec h = normal(n,alpha,r,2*pi*((i%sectors)+0.5)/sectors);
        double vh = fmin(1,dot(view,h));
        vec l = add(mul(h,2*vh),mul(view,-1));
        if (l.z <= 1e-12) continue;
        double g = 2*l.z/(l.z+hypot(l.z,alpha*hypot(l.x,l.y)));
        double t = 1-vh;
        energy += g*(f0+(f90-f0)*t*t*t*t*t);
        points[i] = (sample){l.x/l.z,l.y/l.z,g};
    }
    return fmin(1,energy/samples);
}

/* The cosine slope density is proportional to (1 + r^2)^-2.
   Iterate its weighted likelihood equations for location and scales. */
static void fit(const sample *points, double *center, double *sx, double *sy)
{
    double total=0, sum=0, mean=0, xx=0, yy=0;
    for (int i=0; i<samples; ++i) {
        double dx = points[i].x-*center, dy = points[i].y;
        double x = dx / *sx, y = dy / *sy;
        double w = points[i].weight/(1+x*x+y*y);
        total += points[i].weight;
        sum += w;
        mean += w*dx;
        xx += w*dx*dx;
        yy += w*dy*dy;
    }
    *center += mean/sum;
    *sx = sqrt(4*xx/total);
    *sy = sqrt(4*yy/total);
}

static bool unit(double x)
{
    return x>=0 && x<=1;
}

bool zltc_ggx(zltc_lobe *out, double alpha, double theta, double f0, double f90)
{
    if (!out || !unit(alpha) || alpha<1e-6 || !(theta>=0 && theta<=pi/2) ||
        !unit(f0) || !unit(f90)) return false;
    vec view = {sin(theta),0,cos(theta)};
    sample points[samples] = {};
    double energy = gather(points,view,alpha,f0,f90);
    double width = hypot(view.z,alpha);
    double center = -view.x/width;
    double sx = 2*alpha/(width*width), sy = 2*alpha/width;
    for (int i=0; i<16; ++i) fit(points,&center,&sx,&sy);
    *out = (zltc_lobe){.inverse={{1/sx,0,-center/sx},{0,1/sy,0},{0,0,1}},
                       .amplitude=energy};
    return true;
}
