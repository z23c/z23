// SPDX-License-Identifier: Apache-2.0
#include "zfem_internal.h"

typedef struct {
    vec d[4], h[4];
    double weight[4];
} gradients;

static double gram(const gradients *g, const vec a[4], const vec b[4])
{
    double sum = 0;
    for (int i = 0; i < 4; ++i)
        sum += g->weight[i]*dot(a[i], b[i]);
    return sum;
}

// Bound the mass-weighted shear tangent at rest. The map from nodal
// motion to F has squared operator norm at most this trace, and the
// symmetric strain term has factor two. Regularize increments only.
static double curvature(const zfem_tet *t, const gradients *g, double shear)
{
    mat identity = {{{1,0,0},{0,1,0},{0,0,1}}};
    vec shape[4];
    fem_nodal(t,identity,1,shape);
    return 1 + 2*shear*gram(g,shape,shape);
}

// Shift the total multipliers by (-shear*norm, shear). The residual
// then contains shear*(cof(F)-F), exactly zero at identity. Subtract
// the actual accumulated nodal impulse, since gradients rotate between
// sweeps. Eliminate the dev row and form the Schur pivot as squares.
static void solve(gradients *g, zfem_pair *p, double norm, double j,
                  double shear, double bulk, double damping, vec dx[4])
{
    vec r[4], residual[4];
    for (int i = 0; i < 4; ++i) {
        r[i] = sub(scale(sub(g->h[i],g->d[i]),shear),p->impulse[i]);
        g->d[i] = scale(g->d[i],1/norm);
        g->weight[i] /= damping;
    }
    double alpha = 1/shear;
    double a = gram(g,g->d,g->d) + alpha;
    double b = gram(g,g->d,g->h);
    double ratio = b/a;
    for (int i = 0; i < 4; ++i)
        residual[i] = sub(g->h[i],scale(g->d[i],ratio));
    double s = gram(g,residual,residual) + ratio*ratio*alpha;
    double dh = -bulk*(j-1 + gram(g,residual,r))/(1 + bulk*s);
    double dd = (-gram(g,g->d,r)-b*dh)/a;
    p->dev = dd - shear*norm;
    p->hydro = dh + shear;
    for (int i = 0; i < 4; ++i) {
        vec force = add(r[i],add(scale(g->d[i],dd),scale(g->h[i],dh)));
        vec delta = scale(force,1/damping);
        p->impulse[i] = add(p->impulse[i],delta);
        dx[i] = scale(force,g->weight[i]);
    }
}

bool fem_project(const zfem_tet *t, const zfem_node *nodes, zfem_work *w,
                 zfem_pair *pair, moduli k, double dt)
{
    vec x[4], dx[4];
    gradients g;
    for (int i = 0; i < 4; ++i) {
        x[i] = w[t->id[i]].predicted;
        g.weight[i] = 1/nodes[t->id[i]].mass;
    }
    mat f = fem_gradient(t,x), c = fem_cofactor(f);
    double norm = sqrt(fem_norm2(f));
    double j = dot(f.col[0], c.col[0]);
    if (!(norm > 0) || !isfinite(j))
        return false;
    fem_nodal(t,f,1,g.d);
    fem_nodal(t,c,1,g.h);
    double scale_dt = t->volume*dt*dt;
    double shear = k.mu*scale_dt;
    solve(&g,pair,norm,j,shear,k.lambda*scale_dt,curvature(t,&g,shear),dx);
    for (int i = 0; i < 4; ++i) {
        vec next = add(x[i],dx[i]);
        if (!valid(next))
            return false;
        w[t->id[i]].predicted = next;
    }
    return isfinite(pair->dev) && isfinite(pair->hydro);
}
