/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbeamfem/zbeamfem.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void check(double got, double want, double tol)
{
    assert(isfinite(got) && fabs(got - want) < tol);
    uint64_t v = (uint64_t)llround(got * 1e8);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)v) * UINT64_C(1099511628211);
        v >>= 8;
    }
}

static zb_member beam(void)
{
    return (zb_member){.b=1, .E=2e8, .G=8e7, .A=0.01, .J=3e-5,
                       .Iy=2e-5, .Iz=4e-5, .cy=0.1, .cz=0.05,
                       .K=1, .yield=1e6};
}

static void cantilever(void)
{
    double L = 4, P = 120, u[216];
    zb_node n[] = {{.restraints=ZB_FIXED}, {.xyz={L}, .load={0,-P}}};
    zb_member m = beam();
    zb_result r;
    assert(zb_solve(n, 2, &m, 1, u, 216, &r, 1) == ZB_OK);
    check(u[7], -P*L*L*L/(3*m.E*m.Iz), 1e-10);
    check(u[11], -P*L*L/(2*m.E*m.Iz), 1e-10);
    check(r.end[5], P*L, 1e-10);
    check(r.end[1], P, 1e-10);
    check(r.end[11], 0, 1e-10);
    double s = P*L*m.cy/m.Iz;
    check(r.normal, s, 1e-8);
    check(r.mises, hypot(s, sqrt(3)*P/m.A), 1e-8);
    assert(r.yielded && !r.buckled);
}

static void simple_span(void)
{
    double L = 8, P = 100, u[432];
    zb_node n[] = {{.restraints=ZB_PIN|ZB_RX},
                   {.xyz={L/2}, .load={0,0,-P}},
                   {.xyz={L}, .restraints=ZB_Y|ZB_Z}};
    zb_member m[] = {beam(), beam()};
    m[1].a = 1;
    m[1].b = 2;
    zb_result r[2];
    assert(zb_workspace(3) == 432);
    assert(zb_solve(n, 3, m, 2, u, 432, r, 2) == ZB_OK);
    check(u[8], -P*L*L*L/(48*m->E*m->Iy), 1e-9);
    check(r[0].end[4], 0, 1e-10);
    check(r[1].end[10], 0, 1e-10);
    check(fabs(r[0].end[10]), P*L/4, 1e-10);
}

static void column(void)
{
    double L = 5, P = 2000, u[216];
    zb_node n[] = {{.restraints=ZB_FIXED}, {.xyz={0,0,L}, .load={0,0,P}}};
    zb_member m = beam();
    zb_result r;
    assert(zb_solve(n, 2, &m, 1, u, 216, &r, 1) == ZB_OK);
    check(u[8], P*L/(m.E*m.A), 1e-11);
    check(r.axial, P, 1e-10);
    assert(!r.buckled && !r.yielded);
    n[1].load[2] = -P;
    assert(zb_solve(n, 2, &m, 1, u, 216, &r, 1) == ZB_OK);
    check(u[8], -P*L/(m.E*m.A), 1e-11);
    double pi = acos(-1);
    check(r.critical, pi*pi*m.E*m.Iy/(L*L), 1e-10);
    check(r.buckling_ratio, P/r.critical, 1e-11);
    assert(r.buckled && !r.yielded);
    m.K = 0.5;
    assert(zb_solve(n, 2, &m, 1, u, 216, &r, 1) == ZB_OK);
    assert(!r.buckled);
}

static void oblique(void)
{
    double u[216];
    zb_node n[] = {{.restraints=ZB_FIXED},
                   {.xyz={3,4,0}, .load={60,80,0,6,8}}};
    zb_member m = beam();
    zb_result r;
    assert(zb_solve(n, 2, &m, 1, u, 216, &r, 1) == ZB_OK);
    check(r.axial, 100, 1e-9);
    check(r.end[9], 10, 1e-10);
    check(u[6], 60*5/(m.E*m.A), 1e-11);
    check(u[10], 8*5/(m.G*m.J), 1e-11);
    m.local_y[0] = 3;
    m.local_y[1] = 4;
    assert(zb_solve(n, 2, &m, 1, u, 216, &r, 1) == ZB_INVALID);
}

static void progressive(void)
{
    double u[216];
    zb_node n[] = {{.restraints=ZB_FIXED},
                   {.xyz={2}, .load={100}, .restraints=ZB_FIXED ^ ZB_X}};
    zb_member m[] = {beam(), beam()};
    m[0].truss = m[1].truss = true;
    m[0].yield = 4000;
    m[1].yield = 8000;
    zb_result r[2];
    assert(zb_solve(n, 2, m, 2, u, 216, r, 2) == ZB_OK);
    assert(r[0].yielded && !r[1].yielded);
    check(r[1].axial, 50, 1e-11);
    m[0].removed = true;
    assert(zb_solve(n, 2, m, 2, u, 216, r, 2) == ZB_OK);
    assert(!r[0].yielded && r[1].yielded);
    check(r[1].axial, 100, 1e-11);
    n[1].load[0] = 1e-170;
    assert(zb_solve(n, 2, m, 2, u, 216, r, 2) == ZB_OK);
    check(u[6]*1e176, 1, 1e-11);
    m[1].removed = true;
    assert(zb_solve(n, 2, m, 2, u, 216, r, 2) == ZB_SINGULAR);
}

static void guards(void)
{
    double u[216];
    zb_node n[] = {{.restraints=0}, {.xyz={1,2,3}}};
    zb_member m = beam();
    zb_result r;
    assert(zb_solve(n, 2, &m, 1, u, 216, &r, 1) == ZB_SINGULAR);
    for (int i = 0; i < 12; ++i) assert(isfinite(u[i]));
    n[0].restraints = ZB_PIN;
    n[1].load[1] = 1;
    assert(zb_solve(n, 2, &m, 1, u, 216, &r, 1) == ZB_SINGULAR);
    n[0].restraints = ZB_FIXED;
    assert(!zb_workspace(SIZE_MAX));
    assert(zb_solve(NULL, 2, &m, 1, u, 216, &r, 1) == ZB_INVALID);
    assert(zb_solve(n, 2, NULL, 1, u, 216, &r, 1) == ZB_INVALID);
    assert(zb_solve(n, 2, &m, 1, NULL, 216, &r, 1) == ZB_INVALID);
    assert(zb_solve(n, 2, &m, 1, u, 216, NULL, 1) == ZB_INVALID);
    assert(zb_solve(n, 2, &m, 1, u, 215, &r, 1) == ZB_INVALID);
    assert(zb_solve(n, 2, &m, 1, u, 216, &r, 0) == ZB_INVALID);
    assert(zb_solve(n, 2, &m, 1, u, 216, (zb_result *)(u+1), 1) == ZB_INVALID);
    assert(zb_solve(n, 2, &m, SIZE_MAX, u, 216, &r, SIZE_MAX) == ZB_INVALID);
    n[1].load[0] = NAN;
    assert(zb_solve(n, 2, &m, 1, u, 216, &r, 1) == ZB_INVALID);
    n[1].load[0] = 0;
    m.E = NAN;
    assert(zb_solve(n, 2, &m, 1, u, 216, &r, 1) == ZB_INVALID);
    m.E = DBL_MAX;
    m.A = 2;
    assert(zb_solve(n, 2, &m, 1, u, 216, &r, 1) == ZB_RANGE);
}

int main(void)
{
    cantilever();
    simple_span();
    column();
    oblique();
    progressive();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
