/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static zm_vec unit(zm_vec a)
{
    double m=fmax(fabs(a.x),fmax(fabs(a.y),fabs(a.z)));
    zm_vec t={a.x/m,a.y/m,a.z/m};
    return scale(t,1/sqrt(dot(t,t)));
}

static zm_status segment(cut *c, zm_vec a, zm_vec b)
{
    for (size_t i=0;i<c->len;i++) {
        zm_edge e=c->edges[i];
        if (same(e.a,b) && same(e.b,a)) {
            c->edges[i]=c->edges[--c->len];
            return ZM_OK;
        }
    }
    if (c->len==c->limit) return ZM_CAPACITY;
    c->edges[c->len++]=(zm_edge){.a=a,.b=b};
    return ZM_OK;
}

static double mix(double a, double b, double t)
{
    return a==b ? a : a*(1-t)+b*t;
}

static zm_vec blend(zm_vec a, zm_vec b, double t)
{
    return (zm_vec){mix(a.x,b.x,t),mix(a.y,b.y,t),mix(a.z,b.z,t)};
}

/* Always start at the positive endpoint, even on the opposite face. */
static zm_vertex intersection(zm_vertex a, zm_vertex b, double x, double y)
{
    if (x<0) return intersection(b,a,y,x);
    double m=fmax(x,-y);
    double t=(x/m)/(x/m-y/m);
    return (zm_vertex){blend(a.p,b.p,t),blend(a.normal,b.normal,t),
                       mix(a.u,b.u,t),mix(a.v,b.v,t)};
}

typedef struct {
    zm_vertex v[4];
    bool on[4];
    size_t count;
} polygon;

static polygon clip(const zm_vertex *v, const double *s, int side)
{
    polygon p={0};
    for (int i=0;i<3;i++) {
        int j=(i+1)%3;
        if (side*s[i]>=0) {
            p.on[p.count]=s[i]==0;
            p.v[p.count++]=v[i];
        }
        if ((s[i]>0 && s[j]<0) || (s[i]<0 && s[j]>0)) {
            p.on[p.count]=true;
            p.v[p.count++]=intersection(v[i],v[j],s[i],s[j]);
        }
    }
    return p;
}

static zm_status emit(cut *c, zm_mesh *out, polygon p)
{
    if (p.count<3) return ZM_OK;
    if (p.count-2>out->capacity-out->count) return ZM_CAPACITY;
    for (size_t i=0;i<p.count;i++) {
        size_t j=(i+1)%p.count;
        if (!vertex_ok(p.v[i]) || same(p.v[i].p,p.v[j].p)) return ZM_RANGE;
        if (out==c->neg && p.on[i] && p.on[j]) {
            zm_status r=segment(c,p.v[j].p,p.v[i].p);
            if (r) return r;
        }
    }
    for (size_t i=2;i<p.count;i++)
        out->faces[out->count++]=(zm_triangle){{p.v[0],p.v[i-1],p.v[i]}};
    return ZM_OK;
}

static zm_status slice(cut *c, const zm_vertex *v, zm_vec n, double d)
{
    double s[3];
    for (int i=0;i<3;i++) {
        if (!vertex_ok(v[i])) return ZM_INVALID;
        s[i]=dot(v[i].p,n)-d;
        if (!isfinite(s[i])) return ZM_RANGE;
    }
    if (!s[0] && !s[1] && !s[2]) {
        zm_vec normal=cross(sub(v[1].p,v[0].p),sub(v[2].p,v[0].p));
        double facing=dot(normal,c->n);
        if (!isfinite(facing) || !facing) return ZM_RANGE;
        return emit(c,facing>0 ? c->neg : c->pos,clip(v,s,1));
    }
    zm_status r=emit(c,c->pos,clip(v,s,1));
    return r ? r : emit(c,c->neg,clip(v,s,-1));
}

static bool buffers(const zm_triangle *f, size_t count, zm_mesh *p, zm_mesh *q,
                    zm_edge *work, size_t slots)
{
    span s[]={{p,1,sizeof *p},{q,1,sizeof *q},{f,count,sizeof *f},
              {work,slots,sizeof *work},{0},{0}};
    if (!separate(s,4)) return false;
    s[4]=(span){p->faces,p->capacity,sizeof *f};
    s[5]=(span){q->faces,q->capacity,sizeof *f};
    return separate(s,6);
}

zm_status zm_split(const zm_triangle *faces, size_t count, zm_vec n, double d,
                   zm_mesh *positive, zm_mesh *negative, zm_edge *work, size_t slots)
{
    if (!buffers(faces,count,positive,negative,work,slots)) return ZM_INVALID;
    if (!valid(n) || !isfinite(d) || same(n,(zm_vec){0})) return ZM_INVALID;
    zm_mesh p={.faces=positive->faces,.capacity=positive->capacity};
    zm_mesh q={.faces=negative->faces,.capacity=negative->capacity};
    cut c={.pos=&p,.neg=&q,.edges=work,.limit=slots,.n=unit(n)};
    zm_vec axis=fabs(c.n.x)<0.8 ? (zm_vec){1,0,0} : (zm_vec){0,1,0};
    c.u=unit(cross(axis,c.n));
    c.v=cross(c.n,c.u);
    for (size_t i=0;i<count;i++) {
        zm_status r=slice(&c,faces[i].v,n,d);
        if (r) return r;
    }
    zm_status r=zm_close(&c);
    if (!r) r=zm_measure(p.faces,p.count,&p.mass);
    if (!r) r=zm_measure(q.faces,q.count,&q.mass);
    if (r) return r;
    *positive=p;
    *negative=q;
    return ZM_OK;
}
