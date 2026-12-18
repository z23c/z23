/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zimpulse/zimpulse.h"
#include <inttypes.h>
#include <stdio.h>

#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <math.h>
#include <string.h>

typedef zi_vec V;
typedef zi_body B;
typedef zi_constraint C;
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t word = (uint64_t)llround(x*1e7);
    for (int i=0; i<8; ++i) {
        digest = (digest ^ (word & 255))*UINT64_C(1099511628211);
        word >>= 8;
    }
}

static V add(V a, V b)
{
    return (V){a.x+b.x,a.y+b.y,a.z+b.z};
}

static V mul(V a, double k)
{
    return (V){a.x*k,a.y*k,a.z*k};
}

static V cross(V a, V b)
{
    return (V){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}

static double square(V v)
{
    return v.x*v.x+v.y*v.y+v.z*v.z;
}

static void near(V a, V b)
{
    assert(square(add(a,mul(b,-1))) < 1e-22);
}

static V momentum(B b)
{
    return mul(b.velocity,1/b.inv_mass);
}

static V angular(B b)
{
    return add(cross(b.position,momentum(b)),mul(b.spin,1/b.inv_inertia.x));
}

static double energy(B b)
{
    return 0.5*(square(b.velocity)/b.inv_mass+square(b.spin)/b.inv_inertia.x);
}

static void collision(V n, V ra, V rb)
{
    B b[] = {
        {.inv_mass=0.5,.inv_inertia={2,2,2},.position=mul(ra,-1),.velocity=mul(n,3)},
        {.inv_mass=0.2,.inv_inertia={1,1,1},.position=mul(rb,-1),.velocity=mul(n,-2)}
    };
    C c = {.b=1,.axis=n,.arm_a=ra,.arm_b=rb,.restitution=1,.threshold=0.1};
    zi_system s = {b,2,2,&c,1,1,0.01,10,false,0};
    V p = add(momentum(b[0]),momentum(b[1]));
    V l = add(angular(b[0]),angular(b[1]));
    double e = energy(b[0])+energy(b[1]);
    assert(zi_solve(&s));
    assert(c.lambda[0] > 0);
    near(p,add(momentum(b[0]),momentum(b[1])));
    near(l,add(angular(b[0]),angular(b[1])));
    assert(fabs(energy(b[0])+energy(b[1])-e) < 1e-11);
    record(c.lambda[0]);
    s.warm = true;
    assert(zi_solve(&s));
    assert(c.lambda[0] == 0);
}

static void split(void)
{
    B b[2] = {[1]={.inv_mass=1,.inv_inertia={1,1,1},.velocity={0,-0.01,0}}};
    C c = {.b=1,.axis={0,1,0},.depth=0.1,.erp=1,.threshold=0.1,.restitution=1};
    zi_system s = {b,2,2,&c,1,1,0.01,5,false,0};
    assert(zi_solve(&s));
    assert(b[1].velocity.y == 0 && b[1].push.y == 10);
    c.arm_b.x = 1;
    assert(zi_solve(&s));
    assert(b[1].push.y == 5 && b[1].turn.z == 5);
    assert(square(b[1].spin)+square(b[1].velocity) == 0);
    record(c.correction);
}

static void stack(void)
{
    B b[6] = {0};
    C c[5] = {0};
    zi_system s = {b,6,6,c,5,5,1.0/60,12,true,0};
    for (size_t i=0; i<5; ++i) {
        b[i+1] = (B){.inv_mass=0.5,.inv_inertia={3,3,3},.position={0,i+0.49,0}};
        c[i] = (C){.a=i,.b=i+1,.axis={0,1,0},.erp=0.5,.arm_b={0,-0.5,0},
                   .arm_a={0,i ? 0.5 : 0,0},.threshold=0.3,.restitution=1};
    }
    for (int t=0; t<150; ++t) {
        for (int i=1; i<=5; ++i) {
            b[i].velocity.y -= 9.81*s.dt;
            double base = i==1 ? 0.5 : b[i-1].position.y+1;
            c[i-1].depth = fmax(0,base-b[i].position.y);
        }
        assert(zi_solve(&s));
        for (int i=1; i<=5; ++i)
            b[i].position.y += s.dt*(b[i].velocity.y+b[i].push.y);
    }
    assert(fabs(c[0].lambda[0]/s.dt-5*2*9.81) < 1e-4);
    for (int i=1; i<=5; ++i) {
        assert(fabs(b[i].velocity.y) < 1e-10);
        assert(fabs(b[i].position.y-(i-0.5)) < 1e-8);
        b[i].velocity.y -= 9.81*s.dt;
        c[i-1].depth = 0;
    }
    record(c[0].lambda[0]/s.dt);
    B copy[6];
    memcpy(copy,b,sizeof b);
    assert(zi_solve(&s));
    double warm = s.residual;
    memcpy(b,copy,sizeof b);
    s.warm = false;
    assert(zi_solve(&s));
    assert(s.residual > 5*warm);
    record(s.residual);
}

static void incline(double theta, double yaw)
{
    double sn = sin(theta), cs = cos(theta), mu = 0.5;
    V n = {sn*cos(yaw),cs,sn*sin(yaw)}, down = {cs*cos(yaw),-sn,cs*sin(yaw)};
    B b[2] = {[1]={.inv_mass=1,.velocity={0,-0.0981,0}}};
    C c = {.b=1,.axis=n,.friction=mu};
    zi_system s = {b,2,2,&c,1,1,0.01,1,false,0};
    assert(zi_solve(&s));
    near(mul(b[1].velocity,1/s.dt),mul(down,9.81*fmax(0,sn-mu*cs)));
    assert(hypot(c.lambda[1],c.lambda[2]) <= mu*c.lambda[0]+1e-15);
    record(b[1].velocity.z);
}

static void off_center(void)
{
    V n = {2.0/3,-1.0/3,2.0/3};
    B b[2] = {[1]={.inv_mass=1,.inv_inertia={1,2,4},.velocity={1,2,0}}};
    b[1].velocity = add(b[1].velocity,mul(n,-3));
    C c = {.b=1,.axis=n,.arm_b=mul(n,-1),.friction=1};
    zi_system s = {b,2,2,&c,1,1,0.01,100,false,0};
    assert(zi_solve(&s));
    near(add(b[1].velocity,cross(b[1].spin,c.arm_b)),(V){0});
    assert(square(b[1].spin) > 0.1);
    record(b[1].spin.x);
}

static void pendulum(void)
{
    double angle = 0.6;
    B b[2] = {[1]={.inv_mass=1,.inv_inertia={1,1,1},.position={sin(angle),-cos(angle),0}}};
    B fixed = b[0];
    C c = {.b=1,.kind=ZI_BALL,.erp=0.8};
    zi_system s = {b,2,2,&c,1,1,0.0002,20,true,0};
    for (int i=0; i<10000; ++i) {
        c.arm_b = (V){-sin(angle),cos(angle),0};
        b[1].velocity.y -= 9.81*s.dt;
        assert(zi_solve(&s));
        angle += b[1].spin.z*s.dt;
        b[1].position = add(b[1].position,mul(b[1].velocity,s.dt));
        V gap = add(b[1].position,(V){-sin(angle),cos(angle),0});
        assert(square(gap) < 1e-12);
    }
    assert(angle < 0);
    assert(memcmp(&fixed,b,sizeof fixed) == 0);
    record(angle);
}

static void motors(void)
{
    B b[2] = {[1]={.inv_mass=1,.inv_inertia={1,1,1},.spin={1,2,0}}};
    C c = {.b=1,.kind=ZI_HINGE,.axis={0,0,1},.speed=4,.effort=10};
    zi_system s = {b,2,2,&c,1,1,0.01,8,false,0};
    assert(zi_solve(&s));
    near(b[1].spin,(V){0,0,0.1});
    c.kind = ZI_SLIDER;
    c.speed = -5;
    b[1].velocity.x = 2;
    assert(zi_solve(&s));
    near(b[1].spin,(V){0});
    near(b[1].velocity,(V){0,0,-0.1});
    c.kind = ZI_BALL;
    c.erp = 0.5;
    c.cfm = 1;
    b[1].position.x = 0.02;
    assert(zi_solve(&s));
    assert(fabs(b[1].velocity.x+0.5) < 1e-14);
    record(c.lambda[0]);
}

static void guards(void)
{
    B b[2] = {[1]={.inv_mass=1}};
    C c = {.b=1,.axis={0,1,0}};
    zi_system s = {b,2,2,&c,1,1,0.01,1,false,0};
    assert(!zi_solve(NULL));
    s.count = 2;
    assert(!zi_solve(&s));
    s.count = 1;
    s.capacity = SIZE_MAX;
    assert(!zi_solve(&s));
    s.capacity = 1;
    s.constraints = NULL;
    assert(!zi_solve(&s));
    s.constraints = (C *)(void *)b;
    assert(!zi_solve(&s));
    s.constraints = &c;
    c.b = 0;
    assert(!zi_solve(&s));
    c.b = 1;
    c.friction = NAN;
    assert(!zi_solve(&s));
    c.friction = 0;
    b[1].velocity.x = DBL_MAX;
    assert(!zi_solve(&s));
    b[1].velocity.x = 0;
    s.dt = DBL_MIN;
    assert(!zi_solve(&s));
}

int main(void)
{
    collision((V){1,0,0},(V){1,0,0},(V){-1,0,0});
    collision((V){2.0/3,-1.0/3,2.0/3},(V){1,2,3},(V){-2,1,0});
    split();
    stack();
    for (int i=0; i<37; ++i) {
        incline(0.25,i*0.731);
        incline(0.85,i*0.731);
    }
    off_center();
    pendulum();
    motors();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
