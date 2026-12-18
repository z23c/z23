/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct {
    const void *ptr;
    size_t count, width;
} Buffer;

static bool separate(const Buffer b[6])
{
    for (int i=0; i<6; ++i) {
        if (!b[i].count) continue;
        uintptr_t start=(uintptr_t)b[i].ptr;
        if (!start || b[i].count>PTRDIFF_MAX/b[i].width) return false;
        size_t bytes=b[i].count*b[i].width;
        if (start>UINTPTR_MAX-bytes) return false;
        for (int j=0; j<i; ++j) {
            uintptr_t other=(uintptr_t)b[j].ptr;
            if (b[j].count && start<other+b[j].count*b[j].width
                && other<start+bytes) return false;
        }
    }
    return true;
}

static bool layout(const zcf_mesh *m, double *out)
{
    if (!m || !m->n) return false;
    Buffer b[]={
        {m,1,sizeof *m}, {m->nodes,m->n,sizeof *m->nodes},
        {m->work,m->n,sizeof *m->work}, {m->faces,m->nf,sizeof *m->faces},
        {m->hinges,m->nh,sizeof *m->hinges}, {out,out!=NULL,sizeof *out}
    };
    return separate(b);
}

static bool projector(const zcf_node *n)
{
    const V *s=n->S;
    if (s[0].y!=s[1].x || s[0].z!=s[2].x || s[1].z!=s[2].y) return false;
    for (int i=0; i<3; ++i) {
        V error=sub(project(n,s[i]),s[i]);
        if (!(norm(error)<=1e-12)) return false;
    }
    return true;
}

static bool initialize(const zcf_mesh *m, zcf_step step, double *energy)
{
    if (!layout(m,energy)) return false;
    for (size_t i=0; i<m->n; ++i) {
        const zcf_node *n=&m->nodes[i];
        if (!valid(n->x) || !valid(n->v) || !projector(n)
            || !(n->mass>0 && isfinite(n->mass))) return false;
        m->work[i]=(zcf_work){.diagonal=n->mass};
    }
    Assembly a={.m=m,.step=step};
    if (!zcf_assemble(&a)) return false;
    for (size_t i=0; i<m->n; ++i) {
        const zcf_work *w=&m->work[i];
        if (!valid(w->force) || !isfinite(w->diagonal)) return false;
    }
    if (energy) *energy=a.energy;
    return true;
}

bool zclothfem_energy(const zcf_mesh *mesh, double *energy)
{
    return energy && initialize(mesh,(zcf_step){0},energy);
}

/* Residual for the change of velocity. The complementary subspace
   retains the prescribed component of the incoming velocity. */
static double residual(zcf_mesh *m, zcf_step step)
{
    double rho=0;
    for (size_t i=0; i<m->n; ++i) {
        zcf_work *w=&m->work[i];
        const zcf_node *n=&m->nodes[i];
        V f=add(w->force,mul(step.gravity,n->mass));
        w->r=project(n,add(w->r,mul(f,step.dt)));
        w->p=w->z=mul(w->r,1/w->diagonal);
        rho+=dot(w->r,w->z);
    }
    return rho;
}

static double product(zcf_mesh *m, zcf_step step)
{
    for (size_t i=0; i<m->n; ++i)
        m->work[i].ap=mul(m->work[i].p,m->nodes[i].mass);
    Assembly a={.m=m,.step=step,.product=true};
    if (!zcf_assemble(&a)) return NAN;
    double sum=0;
    for (size_t i=0; i<m->n; ++i) {
        zcf_work *w=&m->work[i];
        w->ap=project(&m->nodes[i],w->ap);
        sum+=dot(w->p,w->ap);
    }
    return sum;
}

static double advance(zcf_mesh *m, double alpha)
{
    double rho=0;
    for (size_t i=0; i<m->n; ++i) {
        zcf_work *w=&m->work[i];
        w->dv=add(w->dv,mul(w->p,alpha));
        w->r=project(&m->nodes[i],sub(w->r,mul(w->ap,alpha)));
        w->z=mul(w->r,1/w->diagonal);
        rho+=dot(w->r,w->z);
    }
    return rho;
}

static bool solve(zcf_mesh *m, zcf_step step)
{
    double rho=residual(m,step);
    if (!isfinite(rho)) return false;
    double target=rho*1e-20;
    for (size_t j=0; rho>target && j<step.iterations; ++j) {
        double pap=product(m,step);
        if (!(pap>0 && isfinite(pap))) return false;
        double next=advance(m,rho/pap);
        if (!isfinite(next)) return false;
        for (size_t i=0; i<m->n; ++i) {
            zcf_work *w=&m->work[i];
            w->p=add(w->z,mul(w->p,next/rho));
        }
        rho=next;
    }
    return rho<=target;
}

bool zclothfem_step(zcf_mesh *m, zcf_step step)
{
    if (!(step.dt>0 && isfinite(step.dt*step.dt)) || !step.iterations
        || !(step.drag>=0 && isfinite(step.drag))
        || !valid(step.gravity) || !valid(step.wind)) return false;
    if (!initialize(m,step,NULL) || !solve(m,step)) return false;
    for (size_t i=0; i<m->n; ++i) {
        zcf_work *w=&m->work[i];
        const zcf_node *n=&m->nodes[i];
        w->z=add(n->v,project(n,w->dv));
        w->p=add(n->x,mul(w->z,step.dt));
        if (!valid(w->p) || !valid(w->z)) return false;
    }
    for (size_t i=0; i<m->n; ++i) {
        m->nodes[i].v=m->work[i].z;
        m->nodes[i].x=m->work[i].p;
    }
    return true;
}
