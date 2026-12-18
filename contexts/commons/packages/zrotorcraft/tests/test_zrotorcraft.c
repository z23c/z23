// SPDX-License-Identifier: Apache-2.0
#include <zrotorcraft/zrotorcraft.h>
#include <assert.h>
#include <math.h>
#include <stdio.h>

static void momentum(void)
{
    zrot_model m = zrot_reference();
    double t = m.mass*9.80665, h = 20*m.radius;
    double vh = sqrt(t/(2*m.rho*acos(-1.0)*m.radius*m.radius));
    zrot_flow hover, cruise, climb;
    assert(zrot_inflow(&m,t,0,0,h,&hover));
    assert(fabs(hover.induced_velocity-vh) < 1e-9);
    assert(fabs(hover.induced_power-t*vh) < 1e-6);
    assert(hover.profile_power > 0);
    assert(zrot_inflow(&m,t,25,0,h,&cruise));
    assert(cruise.induced_power < hover.induced_power);
    assert(zrot_inflow(&m,t,13,3,h,&climb));
    double v = climb.induced_velocity;
    assert(fabs(v*hypot(13,3+v) - vh*vh) < 1e-10);
}

static void descent(void)
{
    zrot_model m = zrot_reference();
    zrot_state s = {.quat = {1}, .pos = {0,0,20*m.radius}, .vel = {0,0,-40}};
    zrot_control c = {.collective = 0.12};
    zrot_load l;
    assert(zrot_forces(&m,&s,&c,&l));
    double v = l.flow.induced_velocity, tip = m.radius*m.omega;
    double gain = m.rho*acos(-1.0)*m.radius*m.radius*tip*tip*m.solidity*m.lift_slope/6;
    assert(v > 40);
    assert(fabs(l.thrust - gain*(c.collective - 1.5*(v-40)/tip)) < 1e-6);
    zrot_flow flow;
    assert(zrot_inflow(&m,l.thrust,0,-40,s.pos[2],&flow));
    assert(fabs(flow.induced_velocity-v) < 1e-9);
}

static void ground(void)
{
    zrot_model m = zrot_reference();
    zrot_state s = {.quat = {1}, .pos = {0,0,20*m.radius}};
    zrot_control c = {.collective = 0.12};
    zrot_load free_air, near, contact;
    assert(zrot_forces(&m,&s,&c,&free_air));
    s.pos[2] = m.radius;
    assert(zrot_forces(&m,&s,&c,&near));
    assert(fabs(near.thrust/free_air.thrust - 16.0/15) < 1e-9);
    s.pos[2] = 0;
    assert(zrot_forces(&m,&s,&c,&contact));
    assert(fabs(contact.thrust/free_air.thrust - 4.0/3) < 1e-9);
    s.pos[2] = -1;
    assert(!zrot_forces(&m,&s,&c,&contact));
    assert(fabs(contact.torque*m.omega -
        (contact.flow.induced_power+contact.flow.profile_power)) < 1e-6);
}

static zrot_state fly(zrot_model m, zrot_state s, zrot_control c, int count)
{
    for (int i = 0; i < count; ++i) {
        zrot_state next;
        assert(zrot_step(&m,&s,&c,1.0/60,&next));
        s = next;
    }
    return s;
}

static void flight(zrot_model m, double h)
{
    zrot_trim t;
    assert(zrot_hover_trim(&m,h,&t));
    zrot_state start = {.pos = {0,0,h},
        .quat = {cos(t.roll_trim/2),sin(t.roll_trim/2),0,0}};
    zrot_state s = fly(m,start,t.control,300);
    assert(fabs(s.pos[2]-h) < 1e-3);
    assert(fabs(s.omega[2]) < 1e-4);
    assert(hypot(s.pos[0],s.pos[1]) < 1e-6);
    uint64_t a,b;
    zrot_state repeat = fly(m,start,t.control,300);
    assert(zrot_digest(&s,&a) && zrot_digest(&repeat,&b) && a == b);
    t.control.cyclic_pitch = 0.06;
    zrot_state forward = fly(m,s,t.control,60);
    assert(forward.vel[0] > 0.5 && forward.omega[1] > 0);
    t.control.cyclic_pitch = 0;
    t.control.cyclic_roll = 0.05;
    zrot_state bank = fly(m,s,t.control,30);
    assert(bank.vel[1] < 0 && bank.omega[0] > 0);
    t.control.cyclic_roll = 0;
    t.control.pedal = 0;
    assert(fly(m,s,t.control,6).omega[2] > 0);
}

static void invalid(void)
{
    zrot_model m = zrot_reference();
    zrot_state s = {.quat = {1}}, next = {.pos = {42}};
    zrot_control c = {0};
    zrot_trim trim;
    zrot_flow flow;
    uint64_t digest;
    assert(zrot_digest(&s,&digest) && digest == UINT64_C(0x13206528cb9545f8));
    assert(!zrot_step(&m,&s,&c,0.01,&s));
    assert(!zrot_step(&m,&s,&c,NAN,&next));
    assert(!zrot_inflow(&m,1,INFINITY,0,0,&flow));
    assert(!zrot_hover_trim(&m,1,(zrot_trim *)(void *)&m));
    c.pedal = NAN;
    assert(!zrot_step(&m,&s,&c,0.01,&next));
    assert(next.pos[0] == 42);
    s.vel[1] = INFINITY;
    assert(!zrot_digest(&s,&digest));
    double *fields[] = {&m.mass,&m.radius,&m.rho,&m.omega};
    for (int i = 0; i < 4; ++i) {
        *fields[i] = 0;
        assert(!zrot_hover_trim(&m,10,&trim));
        *fields[i] = -1;
        assert(!zrot_hover_trim(&m,10,&trim));
        m = zrot_reference();
    }
    m.tail_limit = 1;
    assert(!zrot_hover_trim(&m,10,&trim));
}

int main(void)
{
    momentum();
    descent();
    ground();
    zrot_model m = zrot_reference();
    flight(m,4*m.radius);
    m.mass = 1350;
    m.rho = 1.04;
    flight(m,m.radius);
    invalid();
    puts("zrotorcraft qualification passed");
    return 0;
}
