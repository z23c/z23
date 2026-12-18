/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zpinphys/zpinphys.h"
#include <math.h>

static bool overlaps(const zp_station *p, size_t n, const zp_solid *s)
{
    uintptr_t a = (uintptr_t)p, b = (uintptr_t)s;
    return a <= b ? b-a < n*sizeof *p : a-b < sizeof *s;
}

/* Integral of r(t)^2 z(t)^k on the unit interval, k = 0,1,2.
   Each product with i right endpoints has weight 1/((d+1) choose(d,i)). */
static double moment(zp_station a, zp_station b, unsigned k)
{
    static const double divisor[3][5] = {{3,6,3},{4,12,12,4},{5,20,30,20,5}};
    double r[] = {a.radius*a.radius, 2*a.radius*b.radius, b.radius*b.radius};
    double z[] = {1,0,0};
    if (k == 1) { z[0]=a.z; z[1]=b.z; }
    if (k == 2) { z[0]=a.z*a.z; z[1]=2*a.z*b.z; z[2]=b.z*b.z; }
    double sum = 0;
    for (unsigned i=0; i<3; ++i)
        for (unsigned j=0; j<=k; ++j)
            sum += r[i]*z[j]/divisor[k][i+j];
    return sum;
}

static bool station_ok(zp_station a)
{
    return a.z>=0 && a.z<=1e6 && a.radius>=0 && a.radius<=1e6;
}

static bool profile_ok(const zp_station *p, size_t n, double rho, const zp_solid *out)
{
    if (!p || !out || n<2 || n>ZP_CAPACITY || overlaps(p,n,out)) return false;
    return rho>0 && rho<=1e12 && p[0].z==0 && station_ok(p[0]);
}

bool zp_integrate(const zp_station *p, size_t n, double rho, zp_solid *out)
{
    if (!profile_ok(p,n,rho,out)) return false;
    zp_solid s = {.base=p[0].radius};
    for (size_t i=1; i<n; ++i) {
        zp_station a=p[i-1], b=p[i];
        if (!station_ok(b) || b.z<=a.z) return false;
        double scale=acos(-1.0)*rho*(b.z-a.z);
        s.mass += scale*moment(a,b,0);
        s.cm += scale*moment(a,b,1);
        a.z=a.radius;
        b.z=b.radius;
        s.axial += 0.5*scale*moment(a,b,2);
    }
    if (!(s.mass>0 && s.axial>0)) return false;
    s.cm /= s.mass;
    s.transverse=s.axial/2;
    for (size_t i=1; i<n; ++i) {
        zp_station a=p[i-1], b=p[i];
        a.z-=s.cm;
        b.z-=s.cm;
        s.transverse += acos(-1.0)*rho*(b.z-a.z)*moment(a,b,2);
    }
    if (!(s.cm>0 && isfinite(s.transverse))) return false;
    *out=s;
    return true;
}

bool zp_tenpin(zp_solid *out)
{
    zp_station p[] = {
        {0,2.031},{.75,2.828},{2.25,3.906},{3.375,4.510},{4.5,4.766},
        {5.875,4.563},{7.25,3.703},{8.625,2.472},{9.375,1.965},
        {10,1.797},{10.875,1.870},{11.75,2.094},{12.625,2.406},
        {13.5,2.547},{14.25,2.23},{14.8,1.32},{15,0}
    };
    size_t n=sizeof p/sizeof *p;
    for (size_t i=0; i<n; ++i) {
        p[i].z*=.0254;
        p[i].radius*=.0127;
    }
    zp_solid unit;
    return zp_integrate(p,n,1,&unit) && zp_integrate(p,n,1.587573295/unit.mass,out);
}

double zp_critical(zp_solid s)
{
    return atan2(s.base,s.cm);
}

/* Join adjacent diagonals and directly shadowed pins. Horizontal neighbors
   need their common front pin to connect them. */
zp_score zp_classify(unsigned mask, unsigned delivery)
{
    static const unsigned links[10] = {
        2|4|16, 1|8|16|128, 1|16|32|256, 2|64|128, 1|2|4|128|256,
        4|256|512, 8, 2|8|16, 4|16|32, 32
    };
    if (mask>ZP_ALL || delivery<1 || delivery>2) return ZP_INVALID;
    if (!mask) return delivery==1 ? ZP_STRIKE : ZP_SPARE;
    if (delivery==2 || (mask&1)) return ZP_OPEN;
    static const unsigned behind[]={2|4,8|16,16|32,64|128,128|256,256|512};
    for (unsigned i=0; i<6; ++i)
        if (!(mask&(1u<<i)) && (mask&behind[i])==behind[i]) return ZP_SPLIT;
    unsigned group=mask & (0u-mask), old;
    do {
        old=group;
        for (unsigned i=0; i<10; ++i)
            if (group & (1u<<i)) group |= links[i]&mask;
    } while (group!=old);
    return group==mask ? ZP_OPEN : ZP_SPLIT;
}
