// SPDX-License-Identifier: Apache-2.0
#include "zfem_internal.h"

static bool predict(zfem_work *w, zfem_node n, zfem_options o)
{
    if (!valid(n.position) || !valid(n.velocity) || !isfinite(n.mass) || n.mass <= 0)
        return false;
    vec v = scale(add(n.velocity, scale(o.gravity,o.dt)), 1/(1+o.damping*o.dt));
    w->start = n.position;
    w->predicted = add(n.position, scale(v,o.dt));
    return valid(w->predicted);
}

static vec unit(vec x, vec fallback)
{
    double length = sqrt(dot(x,x));
    return length > 1e-12 ? scale(x,1/length) : fallback;
}

// Complete a right-handed material frame even when all columns vanish.
static mat frame(mat f)
{
    vec x = unit(f.col[0], (vec){1,0,0});
    vec axis = fabs(x.y) < 0.8 ? (vec){0,1,0} : (vec){0,0,1};
    vec normal = unit(cross(x,axis), (vec){0,0,1});
    vec z = unit(cross(x,f.col[1]), normal);
    return (mat){{x,cross(z,x),z}};
}

// Reflecting an isotropic shape can leave both XPBD gradients collinear.
// Project onto an oriented rest shape about the current center of mass.
// Shift the velocity reference too, so repair adds no ballistic impulse.
static bool recover(const zfem_tet *t, const zfem_node *nodes, zfem_work *w,
                    zfem_pair *p, double floor_z, unsigned remaining)
{
    vec x[4], offset[4] = {0};
    for (int i = 0; i < 4; ++i)
        x[i] = w[t->id[i]].predicted;
    mat f = fem_gradient(t,x);
    double j = dot(f.col[0],cross(f.col[1],f.col[2]));
    if (!isfinite(j))
        return false;
    if (j > 0 && !p->repairing)
        return true;
    mat r = frame(f);
    vec origin = {0};
    double mass = 0, low = 0;
    for (int i = 0; i < 4; ++i) {
        if (i)
            offset[i] = mul(r,t->edges.col[i-1]);
        low = fmin(low,offset[i].z);
        double m = nodes[t->id[i]].mass;
        mass += m;
        origin = add(origin,scale(sub(x[i],offset[i]),m));
    }
    origin = scale(origin,1/mass);
    origin.z = fmax(origin.z,floor_z-low);
    for (int i = 0; i < 4; ++i) {
        zfem_work *v = &w[t->id[i]];
        vec target = add(origin,offset[i]);
        vec dx = scale(sub(target,x[i]),1.0/remaining);
        v->predicted = remaining == 1 ? target : add(x[i],dx);
        v->start = add(v->start,sub(v->predicted,x[i]));
        if (!valid(v->start) || !valid(v->predicted))
            return false;
    }
    *p = (zfem_pair){.repairing = remaining > 1, .repairs = p->repairs + 1};
    return true;
}

static void contact(zfem_work *w, zfem_options o)
{
    double depth = o.floor_z - w->predicted.z;
    if (depth <= 0)
        return;
    vec slip = sub(w->predicted,w->start);
    slip.z = 0;
    double len = sqrt(dot(slip,slip));
    if (len > 0)
        w->predicted = sub(w->predicted,scale(slip,fmin(1,o.friction*depth/len)));
    w->predicted.z = o.floor_z;
}

static bool configuration(zfem_options o, moduli *k)
{
    return o.dt > 0 && isfinite(o.dt) && o.iterations && valid(o.gravity)
        && isfinite(o.floor_z) && o.friction >= 0 && isfinite(o.friction)
        && o.damping >= 0 && isfinite(o.damping) && fem_moduli(o.material,k);
}

static bool oriented(const zfem_tet *t, const zfem_work *w)
{
    vec x[4];
    for (int i = 0; i < 4; ++i)
        x[i] = w[t->id[i]].predicted;
    mat f = fem_gradient(t,x);
    double j = dot(f.col[0],cross(f.col[1],f.col[2]));
    return j > 0 && isfinite(j);
}

static bool initialize(const zfem_tet *tets, size_t elements, size_t count, zfem_pair *pairs)
{
    for (size_t e = 0; e < elements; ++e) {
        if (!(tets[e].volume > 0))
            return false;
        for (int i = 0; i < 4; ++i)
            if (tets[e].id[i] >= count)
                return false;
        pairs[e] = (zfem_pair){0};
    }
    return true;
}

static bool commit(zfem_node *nodes, size_t count, const zfem_tet *tets,
                   size_t elements, zfem_work *w, double dt)
{
    for (size_t e = 0; e < elements; ++e)
        if (!oriented(&tets[e],w))
            return false;
    for (size_t i = 0; i < count; ++i) {
        w[i].start = scale(sub(w[i].predicted,w[i].start),1/dt);
        if (!valid(w[i].start))
            return false;
    }
    for (size_t i = 0; i < count; ++i)
        nodes[i] = (zfem_node){w[i].predicted,w[i].start,nodes[i].mass};
    return true;
}

static bool sweep(const zfem_node *nodes, const zfem_tet *tets, size_t elements,
                  zfem_options o, zfem_work *w, zfem_pair *pairs, moduli k,
                  unsigned remaining)
{
    for (size_t e = 0; e < elements; ++e) {
        if (!recover(&tets[e],nodes,w,&pairs[e],o.floor_z,remaining))
            return false;
        if (!pairs[e].repairing && !fem_project(&tets[e],nodes,w,&pairs[e],k,o.dt))
            return false;
    }
    return true;
}

bool zfem_step(zfem_node *nodes, size_t count, const zfem_tet *tets,
               size_t elements, zfem_options o, zfem_work *w, zfem_pair *pairs)
{
    moduli k;
    if (!nodes || !w || !tets || !pairs || !elements || !configuration(o,&k))
        return false;
    if (!initialize(tets,elements,count,pairs))
        return false;
    for (size_t i = 0; i < count; ++i)
        if (!predict(&w[i],nodes[i],o))
            return false;
    for (unsigned pass = 0; pass < o.iterations; ++pass) {
        if (!sweep(nodes,tets,elements,o,w,pairs,k,o.iterations-pass))
            return false;
        for (size_t i = 0; i < count; ++i)
            contact(&w[i],o);
    }
    return commit(nodes,count,tets,elements,w,o.dt);
}
