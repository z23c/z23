// SPDX-License-Identifier: Apache-2.0
#include "zrot_internal.h"

double zr_gain(const zrot_model *m)
{
    double tip = m->radius*m->omega;
    return m->rho*ZROT_PI*m->radius*m->radius*tip*tip*m->solidity*m->lift_slope/6;
}

static bool controls(const zrot_control *c)
{
    return c && c->collective >= 0 && c->collective <= 0.5 &&
           fabs(c->cyclic_pitch) <= 0.5 && fabs(c->cyclic_roll) <= 0.5 &&
           fabs(c->pedal) <= 1;
}

// Uniform untwisted blade elements integrated over span and azimuth.
// Intersect blade thrust with momentum thrust before applying ground gain.
static bool disk(const zrot_model *m, double pitch, double planar, double axial,
                 double height, zrot_load *load)
{
    double tip = m->omega*m->radius;
    double mu = planar/tip;
    double gain = zr_gain(m);
    double intercept = gain*(pitch*(1 + 1.5*mu*mu) - 1.5*axial/tip);
    double slope = gain*1.5/tip;
    double scale = 2*m->rho*ZROT_PI*m->radius*m->radius;
    if (!isfinite(intercept) || !(slope > 0) || !isfinite(slope)) return false;
    double lo = 0, hi = fmax(0, intercept/slope);
    // Above the last momentum minimum the residual is strictly increasing.
    double d = axial*axial - 8*planar*planar;
    if (axial < 0 && d > 0) {
        lo = (-3*axial + sqrt(d))/4;
        if (scale*lo*hypot(planar, axial+lo) > intercept - slope*lo) return false;
    }
    for (int i = 0; i < 60; ++i) {
        double v = (lo + hi)*0.5;
        if (scale*v*hypot(planar, axial+v) < intercept - slope*v) lo = v;
        else hi = v;
    }
    double thrust = scale*lo*hypot(planar, axial+lo);
    if (!zr_flow(m, thrust, planar, lo, height, &load->flow)) return false;
    load->thrust = thrust*load->flow.ground_factor;
    double power = load->flow.profile_power + load->flow.induced_power + thrust*axial;
    load->torque = power/m->omega;
    return isfinite(load->torque) && isfinite(load->thrust);
}

static bool loads(const zrot_model *m, const zrot_state *s,
                  const zrot_control *c, zrot_load *l)
{
    double v[3], p = c->cyclic_pitch, r = c->cyclic_roll;
    double n[] = {sin(p)*cos(r), -sin(r), cos(p)*cos(r)};
    zr_rotate(s->quat, s->vel, -1, v);
    double axial = v[0]*n[0] + v[1]*n[1] + v[2]*n[2];
    double planar = hypot(hypot(v[0]-axial*n[0], v[1]-axial*n[1]), v[2]-axial*n[2]);
    if (!disk(m, c->collective, planar, axial, s->pos[2], l)) return false;
    double drag = 0.5*m->rho*m->drag_area*hypot(planar, axial);
    for (int i = 0; i < 3; ++i) l->force[i] = l->thrust*n[i] - drag*v[i];
    l->tail_thrust = c->pedal*m->tail_limit;
    l->force[1] += l->tail_thrust;
    l->moment[0] = m->hub_stiffness*r;
    l->moment[1] = m->hub_stiffness*p;
    l->moment[2] = l->torque - m->tail_arm*l->tail_thrust;
    return zr_finite(l->force,3) && zr_finite(l->moment,3);
}

bool zrot_forces(const zrot_model *m, const zrot_state *s,
                 const zrot_control *c, zrot_load *out)
{
    if (!out || !zr_model(m) || !zr_state(s) || !controls(c) ||
        OVERLAP(m,out) || OVERLAP(s,out) || OVERLAP(c,out)) return false;
    zrot_load l;
    if (!loads(m,s,c,&l)) return false;
    *out = l;
    return true;
}
