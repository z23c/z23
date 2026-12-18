/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmagnet/zmagnet.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.14159265358979323846;
static const zm_vec zero = {0}, z = {0,0,1};
static uint64_t digest = UINT64_C(14695981039346656037);

static void sample(double x)
{
    uint64_t n = (uint64_t)llround(x*1e8);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)n)*UINT64_C(1099511628211);
        n >>= 8;
    }
}

static void fields(void)
{
    zm_vec b;
    assert(zm_coil(2,0,3,z,&b));
    assert(fabs(b.z/(2e-7*pi*12/pow(5,1.5))-1) < 1e-11);
    assert(b.x == 0 && b.y == 0);
    assert(zm_coil(2,4,3,zero,&b));
    assert(fabs(b.z/(6e-7*pi/sqrt(8))-1) < 1e-11);
    sample(b.z*1e6);
    zm_segment wire = {{0,0,-1e5},{0,0,1e5},3,0};
    assert(zm_filament(&wire,1,1,(zm_vec){2,0,0},&b));
    assert(fabs(b.y/3e-7-1) < 1e-6);
    assert(!zm_filament(&wire,1,1,zero,&b));
    wire.core = 2;
    assert(zm_filament(&wire,1,1,(zm_vec){2,0,0},&b));
    assert(fabs(b.y/1.5e-7-1) < 1e-6);
    sample(b.y*1e6);
}

/* Integrate unit rings directly to check both elliptic components. */
static void off_axis(double rho, double length)
{
    const int rings = length ? 512 : 1;
    double bx = 0, bz = 0;
    for (int j = 0; j < rings; ++j) {
        double h = 0.7+length*((j+0.5)/rings-0.5);
        for (int i = 0; i < 128; ++i) {
            double c = cos(2*pi*i/128);
            double d = 1+rho*rho-2*rho*c+h*h;
            double w = 2*pi/(128*rings*d*sqrt(d));
            bx += h*c*w;
            bz += (1-rho*c)*w;
        }
    }
    zm_vec b;
    assert(zm_coil(1,length,1e7,(zm_vec){rho,0,0.7},&b));
    double tol = length ? 2e-6 : 1e-11;
    assert(fabs(b.x-bx) < tol && fabs(b.z-bz) < tol && b.y == 0);
    sample(b.x);
    sample(b.z);
}

static void coil_limits(void)
{
    zm_vec b, ref;
    assert(zm_coil(1,1e-20,1,z,&b));
    assert(fabs(b.z/(pi*1e-7/sqrt(2))-1) < 1e-12);
    assert(zm_coil(1,1,1,(zm_vec){0,0,1e8},&b));
    assert(fabs(b.z/(2e-31*pi)-1) < 1e-12);
    assert(zm_coil(1,1e6,1,(zm_vec){1,0,1e8},&b));
    double far = 2e-31*pi/pow(1-0.005*0.005,2);
    assert(fabs(b.z/far-1) < 1e-12 && b.x > 0);
    zm_vec point = {0.5,0,1};
    assert(zm_coil(1,1e-20,1,point,&b));
    assert(zm_coil(1,0,1,point,&ref));
    assert(fabs(b.x/ref.x-1) < 1e-12 && fabs(b.z/ref.z-1) < 1e-12);
}

static void pairs(void)
{
    zm_vec f, g, t;
    zm_vec x = {1,0,0}, minus = {0,0,-1};
    assert(zm_pair(z,z,z,&f,&t));
    assert(fabs(f.z/6e-7+1) < 1e-11);
    assert(zm_pair(z,z,minus,&g,&t));
    assert(fabs(f.z+g.z) < 1e-11);
    assert(zm_pair(z,z,x,&f,&t));
    assert(fabs(f.x/3e-7-1) < 1e-11);
    assert(zm_pair(z,z,(zm_vec){-1,0,0},&g,&t));
    assert(fabs(f.x+g.x) < 1e-11);
    assert(zm_pair(z,minus,x,&f,&t) && f.x < 0);
    assert(zm_pair(z,x,z,&f,&t));
    assert(fabs(t.y/2e-7+1) < 1e-11);
    sample(t.y*1e7);
}

static void orbit(double dt, int steps)
{
    zm_particle p = {{0,1,0},{1,0,0}};
    for (int i = 0; i < steps; ++i) {
        assert(zm_boris(&p,2,2,dt,zero,z));
        zm_vec v = p.velocity, r = p.position;
        assert(fabs(v.x*v.x+v.y*v.y-1) < 1e-12);
        assert(fabs(hypot(r.x,r.y)-1) < 1e-12);
    }
    sample(p.position.x);
}

static void drift(void)
{
    zm_particle p = {0};
    for (int i = 0; i < 400; ++i)
        assert(zm_boris(&p,-1,1,1,(zm_vec){3,0,0},(zm_vec){0,0,2}));
    assert(fabs(p.position.y/400+1.5) < 1e-10);
    assert(fabs(p.position.x/400) < 1e-10);
    sample(p.position.y);
}

static void braking(void)
{
    zm_vec v = {2,-4,3}, f;
    assert(zm_eddy(v,(zm_vec){0,0,2},3,4,0.5,&f));
    assert(f.x == -48 && f.y == 96 && f.z == 0);
    for (int i = 0; i < 100; ++i) {
        double old = v.x*v.x+v.y*v.y;
        assert(zm_brake(&v,z,3,4,0.5,2,0.01));
        assert(v.x*v.x+v.y*v.y < old && v.x >= 0 && v.y <= 0 && v.z == 3);
    }
    assert(fabs(v.x-2*exp(-3)) < 1e-13);
    sample(v.x);
    assert(zm_brake(&v,z,3,4,0.5,2,1e6));
    assert(v.x == 0 && v.y == 0 && v.z == 3);
}

static void guards(void)
{
    zm_segment s = {{0,0,0},{1,0,0},1,0};
    zm_vec b = z;
    zm_particle p = {zero,z};
    assert(!zm_filament(NULL,1,1,z,&b));
    assert(!zm_filament(&s,2,1,z,&b));
    assert(!zm_filament(&s,1,SIZE_MAX,z,&b));
    assert(!zm_filament(&s,1,1,z,&s.first));
    assert(!zm_pair(z,z,z,&b,&b));
    assert(!zm_dipole(z,zero,&b));
    assert(!zm_dipole(z,z,NULL));
    assert(!zm_coil(1,0,1,(zm_vec){1,0,0},&b));
    assert(!zm_coil(NAN,0,1,z,&b));
    assert(!zm_boris(NULL,1,1,1,z,z));
    assert(!zm_boris(&p,DBL_MAX,1,4,z,z));
    assert(!zm_brake(&b,z,1,NAN,1,1,1));
    assert(!zm_eddy(z,z,DBL_MAX,2,1,&b));
    assert(b.z == 1 && p.position.z == 0 && p.velocity.z == 1);
}

int main(void)
{
    fields();
    coil_limits();
    off_axis(0.001,0);
    off_axis(0.5,0);
    off_axis(1.5,0);
    off_axis(0.5,0.4);
    off_axis(1,0.4);
    off_axis(1.5,0.4);
    pairs();
    orbit(0.1,10000);
    orbit(2,50000);
    orbit(0.5,140000);
    drift();
    braking();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
