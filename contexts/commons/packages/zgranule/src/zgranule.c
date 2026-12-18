/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgranule/zgranule.h"
#include <math.h>
#include <stdint.h>

typedef zg_vec V;
static V add(V a, V b) { return (V){a.x+b.x, a.y+b.y, a.z+b.z}; }
static V mul(V a, double s) { return (V){a.x*s, a.y*s, a.z*s}; }
static V sub(V a, V b) { return add(a, mul(b, -1)); }
static double dot(V a, V b) { return a.x*b.x + a.y*b.y + a.z*b.z; }
static double norm(V v) { return sqrt(dot(v,v)); }
static V cross(V a, V b)
{
    return (V){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}
static V tangent(V v, V n) { return sub(v, mul(n, dot(v,n))); }
static bool bounded(V v) { return dot(v,v) <= 1e24; }
static bool positive(double x) { return x >= 1e-12 && x <= 1e12; }

double zg_hertz(double young, double radius, double overlap)
{
    if (!positive(young) || !(radius >= 5e-13 && radius <= 1e12) || !(overlap >= 0 && overlap <= 1e12))
        return NAN;
    return (4.0/3.0)*young*sqrt(radius*overlap)*overlap;
}

static bool valid_material(zg_material m)
{
    return positive(m.young) && positive(m.shear) &&
           m.restitution > 0 && m.restitution <= 1 &&
           m.kinetic >= 0 && m.kinetic <= m.friction && m.friction <= 1e6 &&
           m.rolling >= 0 && m.rolling <= 1e6;
}

static bool valid_grain(zg_grain g)
{
    return positive(g.radius) && positive(g.mass) && bounded(g.position) &&
           bounded(g.velocity) && bounded(g.spin);
}

static bool valid_history(const zg_world *w)
{
    for (unsigned k = 0; k < w->contacts; ++k) {
        zg_contact c = w->history[k];
        if (c.a >= w->count || !bounded(c.displacement)) return false;
        if (c.b < w->count && c.b < c.a) continue;
        if (c.b < ZG_GRAINS || c.b >= ZG_GRAINS+w->planes) return false;
    }
    return true;
}

static bool valid(const zg_world *w)
{
    if (w->count > ZG_GRAINS || w->planes > ZG_PLANES || w->contacts > ZG_CONTACTS)
        return false;
    if (!bounded(w->gravity) || !valid_material(w->material)) return false;
    for (unsigned i = 0; i < w->planes; ++i) {
        zg_plane p = w->plane[i];
        if (!(fabs(norm(p.normal)-1) <= 1e-12 && fabs(p.offset) <= 1e12)) return false;
    }
    for (unsigned i = 0; i < w->count; ++i)
        if (!valid_grain(w->grain[i])) return false;
    return valid_history(w);
}

/* In the coordinates (overlap^(5/4), normal speed), separation at zero
   load gives log(1/e) = 2 zeta acos(zeta) / sqrt(1-zeta^2). */
static double damping(double e)
{
    if (e == 1) return 0;
    double lo = 0, hi = 1, target = -log(e);
    if (target > 2) hi = exp(target/2);
    for (int i = 0; i < 60; ++i) {
        double z = (lo+hi)/2;
        double loss = 2;
        if (z < 1) loss = 2*z*acos(z)/sqrt(1-z*z);
        if (z > 1) loss = 2*acosh(z)/sqrt(1-1/z/z);
        if (loss < target) lo = z;
        else hi = z;
    }
    return (lo+hi)/2;
}

enum { BUCKETS = 257 };
typedef struct {
    const zg_contact *old;
    zg_world *w;
    V force[ZG_GRAINS], torque[ZG_GRAINS];
    double half, advance, zeta;
    int first[ZG_GRAINS], next[ZG_CONTACTS];
} pass;

static zg_contact memory(const pass *s, unsigned a, unsigned b)
{
    for (int k = s->first[a]; k >= 0; k = s->next[k])
        if (s->old[k].b == b) return s->old[k];
    return (zg_contact){0};
}

typedef struct {
    unsigned a, b;
    V n, slip, spin;
    double load, radius, mass, stiffness, inertia;
} contact;

/* At a sticking wall contact solve the no-slip constraint with I = 2mr²/5.
   Limit the opposing moment to the impulse that brings rolling to rest. */
static bool rolling_plane(pass *s, contact c, V *force, V *moment, bool *sliding)
{
    if (c.b < ZG_GRAINS || norm(c.slip) > 1e-10) return false;
    zg_material m = s->w->material;
    V v = tangent(s->w->grain[c.a].velocity, c.n);
    V weight = tangent(mul(s->w->gravity,c.mass), c.n);
    V brake = sub(mul(v,-1.4*c.mass/s->half),weight);
    double cap = m.rolling*c.load;
    if (norm(brake) > cap) brake = mul(brake,cap/norm(brake));
    V shear = mul(sub(brake,mul(weight,0.4)),1/1.4);
    if (norm(shear) > m.friction*c.load) {
        if (norm(v) > 1e-10 || m.rolling < m.kinetic || norm(weight) == 0) return false;
        shear = mul(weight,-m.kinetic*c.load/norm(weight));
        brake = shear;
        *sliding = true;
    }
    *force = shear;
    *moment = mul(cross(c.n,brake),c.radius);
    return true;
}

static bool resolve(pass *s, contact c)
{
    zg_world *w = s->w;
    if (w->contacts == ZG_CONTACTS) return false;
    zg_material m = w->material;
    zg_contact old = memory(s,c.a,c.b);
    bool sliding = old.sliding && norm(c.slip) > 1e-10;
    V u = tangent(old.displacement,c.n);
    u = add(u,mul(c.slip,s->advance));
    double drag = 2*s->zeta*sqrt(c.mass*c.stiffness);
    V f = sub(mul(u,-c.stiffness),mul(c.slip,drag));
    V moment = {0};
    if (m.rolling > 0 && norm(u) < 1e-18 && rolling_plane(s,c,&f,&moment,&sliding)) {
        u = (V){0};
    } else {
        if (sliding || norm(f) > m.friction*c.load) {
            sliding = true;
            V dir = norm(c.slip) > 0 ? mul(c.slip,-1) : f;
            f = mul(dir,m.kinetic*c.load/norm(dir));
            u = mul(add(f,mul(c.slip,drag)),-1/c.stiffness);
        }
        if (c.b >= ZG_GRAINS) {
            V drive = mul(cross(c.n,f),-c.radius*s->half/c.inertia);
            c.spin = add(c.spin,drive);
        }
        double speed = norm(c.spin);
        double limit = c.inertia*speed/s->half;
        double torque = fmin(limit,m.rolling*c.radius*c.load);
        if (speed > 0) moment = mul(c.spin,-torque/speed);
    }
    if (!bounded(u) || !isfinite(norm(f))) return false;
    w->history[w->contacts++] = (zg_contact){c.a,c.b,u,sliding};
    V total = add(f,mul(c.n,c.load)), arm = cross(c.n,f);
    s->force[c.a] = add(s->force[c.a],total);
    s->torque[c.a] = add(s->torque[c.a],sub(moment,mul(arm,w->grain[c.a].radius)));
    if (c.b < ZG_GRAINS) {
        s->force[c.b] = sub(s->force[c.b],total);
        s->torque[c.b] = sub(s->torque[c.b],add(moment,mul(arm,w->grain[c.b].radius)));
    }
    return true;
}

static bool interact(pass *s, unsigned i, unsigned j, V n, double overlap)
{
    if (overlap <= 0) return true;
    zg_material m = s->w->material;
    zg_grain a = s->w->grain[i];
    double r = a.radius, mass = a.mass;
    double inertia = 0.4*mass*r*r;
    V spin = a.spin, v = sub(a.velocity,mul(cross(spin,n),r));
    if (j < ZG_GRAINS) {
        zg_grain b = s->w->grain[j];
        inertia = 1/(1/inertia + 2.5/b.mass/b.radius/b.radius);
        r = r*b.radius/(r+b.radius);
        mass = mass*b.mass/(mass+b.mass);
        spin = sub(spin,b.spin);
        v = sub(v,add(b.velocity,mul(cross(b.spin,n),b.radius)));
    }
    double patch = sqrt(r*overlap);
    double elastic = zg_hertz(m.young,r,overlap);
    double drag = 2*s->zeta*sqrt((5.0/3.0)*mass*m.young*patch);
    double load = elastic-drag*dot(v,n);
    if (!isfinite(load)) return false;
    if (load <= 0) return true;
    return resolve(s,(contact){i,j,n,tangent(v,n),tangent(spin,n),
                               load,r,mass,8*m.shear*patch,inertia});
}

typedef struct { int x,y,z; } cell;
static unsigned hash(cell p)
{
    return ((unsigned)p.x*73856093u ^ (unsigned)p.y*19349663u ^
            (unsigned)p.z*83492791u) % BUCKETS;
}

static bool neighbors(pass *s, unsigned i, cell *cells, int *heads, int *links)
{
    zg_grain a = s->w->grain[i];
    for (int k = 0; k < 27; ++k) {
        cell p = {cells[i].x+k%3-1,cells[i].y+k/3%3-1,cells[i].z+k/9-1};
        for (int j = heads[hash(p)]; j >= 0; j = links[j]) {
            cell q = cells[j];
            if (p.x != q.x || p.y != q.y || p.z != q.z) continue;
            zg_grain b = s->w->grain[j];
            V d = sub(a.position,b.position);
            double length = norm(d);
            if (!(length > 0)) return false;
            if (!interact(s,i,(unsigned)j,mul(d,1/length),a.radius+b.radius-length))
                return false;
        }
    }
    return true;
}

static bool forces(pass *s)
{
    zg_world *w = s->w;
    w->contacts = 0;
    int heads[BUCKETS], links[ZG_GRAINS];
    cell cells[ZG_GRAINS];
    double width = 0;
    for (unsigned i = 0; i < w->count; ++i)
        width = fmax(width,2*w->grain[i].radius);
    for (int i = 0; i < BUCKETS; ++i) heads[i] = -1;
    for (unsigned i = 0; i < w->count; ++i) {
        zg_grain a = w->grain[i];
        s->force[i] = mul(w->gravity,a.mass);
        s->torque[i] = (V){0};
        V p = mul(a.position,1/width);
        if (!(norm(p) < 2e9)) return false;
        cells[i] = (cell){(int)floor(p.x),(int)floor(p.y),(int)floor(p.z)};
        if (!neighbors(s,i,cells,heads,links)) return false;
        unsigned h = hash(cells[i]);
        links[i] = heads[h];
        heads[h] = (int)i;
        for (unsigned j = 0; j < w->planes; ++j) {
            zg_plane b = w->plane[j];
            double depth = a.radius+b.offset-dot(a.position,b.normal);
            if (!interact(s,i,ZG_GRAINS+j,b.normal,depth)) return false;
        }
    }
    return true;
}

static bool kick(pass *s, double drift)
{
    if (!forces(s)) return false;
    for (unsigned i = 0; i < s->w->count; ++i) {
        zg_grain *a = &s->w->grain[i];
        double h = s->half/a->mass;
        a->velocity = add(a->velocity,mul(s->force[i],h));
        a->spin = add(a->spin,mul(s->torque[i],2.5*h/a->radius/a->radius));
        a->position = add(a->position,mul(a->velocity,drift));
        if (!valid_grain(*a)) return false;
    }
    return true;
}

static void index_history(pass *s, const zg_contact *history, unsigned count)
{
    s->old = history;
    for (unsigned i = 0; i < s->w->count; ++i) s->first[i] = -1;
    for (unsigned k = 0; k < count; ++k) {
        unsigned i = history[k].a;
        s->next[k] = s->first[i];
        s->first[i] = (int)k;
    }
}

bool zg_step(const zg_world *input, zg_world *output, double dt)
{
    if (!input || !output || !(dt >= 1e-15 && dt <= 1e6)) return false;
    uintptr_t a = (uintptr_t)input, b = (uintptr_t)output;
    if ((a > b ? a-b : b-a) < sizeof *input || !valid(input)) return false;
    pass s = {.w=output, .half=dt/2, .zeta=damping(input->material.restitution)};
    output->material = input->material;
    output->gravity = input->gravity;
    output->count = input->count;
    output->planes = input->planes;
    for (unsigned i = 0; i < input->count; ++i) output->grain[i] = input->grain[i];
    for (unsigned i = 0; i < input->planes; ++i) output->plane[i] = input->plane[i];
    index_history(&s,input->history,input->contacts);
    if (!kick(&s,dt)) return false;
    zg_contact mid[ZG_CONTACTS];
    for (unsigned k = 0; k < output->contacts; ++k) mid[k] = output->history[k];
    index_history(&s,mid,output->contacts);
    s.advance = dt;
    return kick(&s,0);
}
