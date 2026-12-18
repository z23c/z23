// SPDX-License-Identifier: Apache-2.0
#include "zrot_internal.h"

bool zrot_hover_trim(const zrot_model *m, double height, zrot_trim *out)
{
    if (!out || !zr_model(m) || OVERLAP(m,out) ||
        !isfinite(height) || height < 0) return false;
    double weight = m->mass*ZROT_G;
    double factor = zr_ground(m->radius, height);
    double lo = 0, hi = weight/factor, tail = 0, t = 0;
    zrot_flow f;
    // The banked resultant supports weight. Tail thrust cancels shaft torque.
    for (int i = 0; i < 64; ++i) {
        t = (lo+hi)*0.5;
        if (!zrot_inflow(m,t,0,0,height,&f)) return false;
        tail = (f.induced_power+f.profile_power)/(m->omega*m->tail_arm);
        if (hypot(t*factor,tail) < weight) lo = t;
        else hi = t;
    }
    double pitch = t/zr_gain(m) + 1.5*f.induced_velocity/(m->radius*m->omega);
    double pedal = tail/m->tail_limit;
    if (!(pitch > 0 && pitch <= 0.5 && pedal <= 1) ||
        fabs(hypot(t*factor,tail) - weight) > 1e-12*weight) return false;
    *out = (zrot_trim){{pitch,0,0,pedal}, atan2(tail,t*factor)};
    return true;
}

static bool normalize(zrot_state *s);

static bool rates(const zrot_model *m, const zrot_state *s,
                  const zrot_control *c, zrot_state *d)
{
    zrot_load l;
    zrot_state unit = *s;
    if (!normalize(&unit) || !zrot_forces(m,&unit,c,&l)) return false;
    const double *q = s->quat, *w = s->omega, *a = m->inertia;
    zr_rotate(unit.quat,l.force,1,d->vel);
    d->quat[0] = -0.5*(q[1]*w[0] + q[2]*w[1] + q[3]*w[2]);
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        d->pos[i] = s->vel[i];
        d->vel[i] /= m->mass;
        d->omega[i] = (l.moment[i] + (a[j]-a[k])*w[j]*w[k])/a[i];
        d->quat[i+1] = 0.5*(q[0]*w[i] + q[j+1]*w[k] - q[k+1]*w[j]);
    }
    d->vel[2] -= ZROT_G;
    return true;
}

static void add(zrot_state *s, const zrot_state *d, double h)
{
    for (int i = 0; i < 3; ++i) {
        s->pos[i] += h*d->pos[i];
        s->vel[i] += h*d->vel[i];
        s->omega[i] += h*d->omega[i];
    }
    for (int i = 0; i < 4; ++i) s->quat[i] += h*d->quat[i];
}

static bool normalize(zrot_state *s)
{
    double *q = s->quat;
    double norm = hypot(hypot(q[0],q[1]),hypot(q[2],q[3]));
    if (!(norm > 0) || !isfinite(norm)) return false;
    for (int i = 0; i < 4; ++i) q[i] /= norm;
    return s->pos[2] >= 0 && zr_state(s);
}

bool zrot_step(const zrot_model *m, const zrot_state *s,
               const zrot_control *c, double dt, zrot_state *out)
{
    if (!out || !m || !zr_state(s) || !c || !isfinite(dt) || dt <= 0 ||
        OVERLAP(m,out) || OVERLAP(s,out) || OVERLAP(c,out)) return false;
    const double stage[] = {0.5,0.5,1,0}, weight[] = {1,2,2,1};
    zrot_state point = *s, result = *s, d;
    for (int i = 0; i < 4; ++i) {
        if (!rates(m,&point,c,&d)) return false;
        add(&result,&d,dt*weight[i]/6);
        point = *s;
        add(&point,&d,dt*stage[i]);
    }
    if (!normalize(&result)) return false;
    *out = result;
    return true;
}
