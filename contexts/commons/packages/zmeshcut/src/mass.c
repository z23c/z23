/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct {
    double volume, first[3], second[3][3];
} moments;

/* Integrate barycentric monomials over (0,a,b,c). */
static void integrate(moments *m, zm_vec a, zm_vec b, zm_vec c)
{
    double w=dot(a,cross(b,c))/6;
    double x[]={a.x,a.y,a.z}, y[]={b.x,b.y,b.z}, z[]={c.x,c.y,c.z};
    double sum[]={a.x+b.x+c.x,a.y+b.y+c.y,a.z+b.z+c.z};
    m->volume+=w;
    for (int i=0;i<3;i++) {
        m->first[i]+=w*sum[i]/4;
        for (int j=0;j<3;j++) {
            double q=sum[i]*sum[j]+x[i]*x[j]+y[i]*y[j]+z[i]*z[j];
            m->second[i][j]+=w*q/20;
        }
    }
}

static zm_status finish(moments *m, zm_vec origin, zm_mass *out)
{
    double w=m->volume;
    if (!isfinite(w)) return ZM_RANGE;
    if (w<=0) return ZM_TOPOLOGY;
    double t[3], trace=0;
    for (int i=0;i<3;i++) t[i]=m->first[i]/w;
    zm_vec center={origin.x+t[0],origin.y+t[1],origin.z+t[2]};
    if (!valid(center)) return ZM_RANGE;
    for (int i=0;i<3;i++) {
        for (int j=0;j<3;j++) m->second[i][j]-=w*(t[i]*t[j]);
        trace+=m->second[i][i];
    }
    zm_mass result={.volume=w,.center=center};
    for (int i=0;i<3;i++) {
        for (int j=0;j<3;j++) {
            double f=(i==j ? trace : 0)-m->second[i][j];
            if (!isfinite(f)) return ZM_RANGE;
            result.inertia[i][j]=f;
        }
    }
    *out=result;
    return ZM_OK;
}

static bool paired(const zm_triangle *f, size_t count, zm_vec a, zm_vec b)
{
    size_t forward=0, reverse=0;
    for (size_t i=0;i<count;i++) {
        for (int j=0;j<3;j++) {
            zm_vec x=f[i].v[j].p, y=f[i].v[(j+1)%3].p;
            forward+=same(a,x) && same(b,y);
            reverse+=same(a,y) && same(b,x);
        }
    }
    return forward==1 && reverse==1;
}

static zm_status topology(const zm_triangle *f, size_t count)
{
    for (size_t i=0;i<count;i++) {
        const zm_vertex *v=f[i].v;
        zm_vec n=cross(sub(v[1].p,v[0].p),sub(v[2].p,v[0].p));
        if (!valid(n)) return ZM_RANGE;
        if (same(n,(zm_vec){0})) return ZM_TOPOLOGY;
        for (int j=0;j<3;j++)
            if (!paired(f,count,v[j].p,v[(j+1)%3].p)) return ZM_TOPOLOGY;
    }
    return ZM_OK;
}

zm_status zm_measure(const zm_triangle *faces, size_t count, zm_mass *mass)
{
    span s[]={{faces,count,sizeof *faces},{mass,1,sizeof *mass}};
    if (!separate(s,2)) return ZM_INVALID;
    if (!count) {
        *mass=(zm_mass){0};
        return ZM_OK;
    }
    zm_vec origin=faces[0].v[0].p;
    moments m={0};
    for (size_t i=0;i<count;i++) {
        const zm_vertex *v=faces[i].v;
        for (int j=0;j<3;j++) if (!vertex_ok(v[j])) return ZM_INVALID;
        integrate(&m,sub(v[0].p,origin),sub(v[1].p,origin),sub(v[2].p,origin));
    }
    zm_status r=topology(faces,count);
    return r ? r : finish(&m,origin,mass);
}
