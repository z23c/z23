/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zshellfem/zshellfem.h"
#include <math.h>
#include <string.h>

typedef zsf_vec V;
typedef struct { const void *ptr; size_t count, width; } Buffer;
typedef struct {
    const zsf_shell *s;
    V *force;
    zsf_result out;
    double scale, rigidity;
} Assembly;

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

static bool layout(const zsf_shell *s, V *f, size_t cap, zsf_result *r)
{
    if (!s || !s->count || cap<s->count || !(s->face_count || s->hinge_count))
        return false;
    Buffer b[]={
        {s,1,sizeof *s}, {s->nodes,s->count,sizeof *s->nodes},
        {s->faces,s->face_count,sizeof *s->faces},
        {s->hinges,s->hinge_count,sizeof *s->hinges},
        {f,cap,sizeof *f}, {r,1,sizeof *r}
    };
    return separate(b);
}

static V add(V a,V b) { return (V){a.x+b.x,a.y+b.y,a.z+b.z}; }
static V mul(V a,double k) { return (V){a.x*k,a.y*k,a.z*k}; }
static V sub(V a,V b) { return add(a,mul(b,-1)); }
static double dot(V a,V b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static V cross(V a,V b)
{
    return (V){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}
static double norm(V v) { return sqrt(dot(v,v)); }
static bool valid(V v) { return isfinite(v.x)&&isfinite(v.y)&&isfinite(v.z); }
static bool positive(double x) { return x>0 && isfinite(x); }

static uint64_t word(uint64_t h,uint64_t x)
{
    for (int j=0;j<8;j++) {
        h=(h^(x&255))*UINT64_C(1099511628211);
        x>>=8;
    }
    return h;
}

static uint64_t real(uint64_t h,double x)
{
    static_assert(sizeof(double)==sizeof(uint64_t));
    uint64_t bits;
    memcpy(&bits,&x,sizeof bits);
    return word(h,x==0 ? 0 : bits);
}

static uint64_t vector(uint64_t h,V v)
{
    return real(real(real(h,v.x),v.y),v.z);
}

static bool prepare(Assembly *a)
{
    const zsf_shell *s=a->s;
    double t=s->thickness, nu=s->poisson;
    if (!positive(t) || !positive(s->young) || !(nu>-1 && nu<0.5)
        || !positive(s->yield_angle)) return false;
    a->scale=t*s->young/(1-nu*nu);
    a->rigidity=a->scale*t*t/12;
    if (!positive(a->scale) || !positive(a->rigidity)) return false;
    uint64_t h=word(UINT64_C(14695981039346656037),s->count);
    h=word(word(h,s->face_count),s->hinge_count);
    h=real(real(real(real(h,t),s->young),nu),s->yield_angle);
    for (size_t i=0;i<s->count;i++) {
        zsf_node n=s->nodes[i];
        if (!valid(n.reference) || !valid(n.position)) return false;
        h=vector(vector(h,n.reference),n.position);
        a->force[i]=(V){0};
    }
    a->out.digest=h;
    return true;
}

static bool gather(Assembly *a,const size_t *idx,int count,V *r,V *x)
{
    for (int j=0;j<count;j++) {
        if (idx[j]>=a->s->count) return false;
        for (int k=0;k<j;k++) if (idx[j]==idx[k]) return false;
        r[j]=a->s->nodes[idx[j]].reference;
        x[j]=a->s->nodes[idx[j]].position;
        a->out.digest=word(a->out.digest,idx[j]);
    }
    return true;
}

/* F is expressed in an orthonormal chart aligned with reference edge 01.
   Differentiate Green strain through F using first Piola stress F S. */
static bool membrane(Assembly *a,const size_t i[3])
{
    V r[3],x[3];
    if (!gather(a,i,3,r,x)) return false;
    V u=sub(r[1],r[0]),v=sub(r[2],r[0]);
    V p=sub(x[1],x[0]),q=sub(x[2],x[0]);
    double l=norm(u), area2=norm(cross(u,v));
    if (!positive(l) || !positive(area2) || !positive(norm(cross(p,q))))
        return false;
    double shear=dot(u,v)/l/l, height=area2/l;
    if (!positive(height)) return false;
    V f=mul(p,1/l),g=mul(sub(q,mul(p,shear)),1/height);
    double xx=(dot(f,f)-1)/2, yy=(dot(g,g)-1)/2, xy=dot(f,g)/2;
    double nu=a->s->poisson, w=area2*0.5*a->scale;
    double sx=w*(xx+nu*yy), sy=w*(yy+nu*xx), tau=w*(1-nu)*xy;
    a->out.membrane+=0.5*(xx*sx+yy*sy+2*xy*tau);
    V dq=mul(add(mul(f,tau),mul(g,sy)),1/height);
    V dp=sub(mul(add(mul(f,sx),mul(g,tau)),1/l),mul(dq,shear));
    a->force[i[0]]=add(a->force[i[0]],add(dp,dq));
    a->force[i[1]]=sub(a->force[i[1]],dp);
    a->force[i[2]]=sub(a->force[i[2]],dq);
    return positive(w) && isfinite(a->out.membrane);
}

static double weight(const V r[4])
{
    V e=sub(r[1],r[0]);
    double b=norm(cross(e,sub(r[2],r[0])));
    double c=norm(cross(e,sub(r[3],r[0])));
    if (!positive(b) || !positive(c)) return 0;
    return 2*dot(e,e)/(b+c);
}

static bool dihedral(const V x[4],V g[4],double *theta)
{
    V e=sub(x[1],x[0]), p=sub(x[2],x[0]), q=sub(x[3],x[0]);
    V n=cross(e,p), m=cross(q,e);
    double len=norm(e), b=norm(n), c=norm(m);
    if (!positive(len) || !positive(b) || !positive(c)) return false;
    n=mul(n,1/b);
    m=mul(m,1/c);
    *theta=atan2(dot(mul(e,1/len),cross(n,m)),dot(n,m));
    g[2]=mul(n,-len/b);
    g[3]=mul(m,-len/c);
    g[1]=mul(add(mul(g[2],dot(p,e)),mul(g[3],dot(q,e))),-1/dot(e,e));
    g[0]=mul(add(g[1],add(g[2],g[3])),-1);
    return isfinite(*theta);
}

static bool bending(Assembly *a,zsf_hinge *h,bool plastic,bool write)
{
    V r[4],x[4],g[4];
    double theta;
    if (!gather(a,h->i,4,r,x) || !dihedral(x,g,&theta)) return false;
    double k=a->rigidity*weight(r), rest=h->rest_angle, loss=h->dissipated;
    if (!positive(k) || !(loss>=0) || !isfinite(rest)) return false;
    const double turn=6.283185307179586;
    double d=remainder(theta-rest,turn), y=a->s->yield_angle;
    if (plastic && fabs(d)>y) {
        double residual=copysign(y,d);
        rest=remainder(theta-residual,turn);
        loss+=2*(k*y)*(fabs(d)-y);
        d=residual;
    }
    if (write) {
        h->rest_angle=rest;
        h->dissipated=loss;
        return true;
    }
    a->out.digest=real(real(a->out.digest,rest),loss);
    a->out.bending+=k*d*d;
    a->out.dissipated+=loss;
    for (int j=0;j<4;j++) {
        V *f=&a->force[h->i[j]];
        *f=sub(*f,mul(g[j],2*(k*d)));
    }
    return true;
}

bool zshellfem_eval(const zsf_shell *s,bool commit,V *forces,size_t cap,zsf_result *out)
{
    if (!layout(s,forces,cap,out)) return false;
    Assembly a={.s=s,.force=forces};
    if (!prepare(&a)) return false;
    for (size_t i=0;i<s->face_count;i++)
        if (!membrane(&a,s->faces[i].i)) return false;
    for (size_t i=0;i<s->hinge_count;i++)
        if (!bending(&a,&s->hinges[i],commit,false)) return false;
    a.out.elastic=a.out.membrane+a.out.bending;
    a.out.total=a.out.elastic+a.out.dissipated;
    if (!isfinite(a.out.total)) return false;
    for (size_t i=0;i<s->count;i++)
        if (!valid(forces[i])) return false;
    *out=a.out;
    /* Replay the validated independent projections only after assembly succeeds. */
    if (commit)
        for (size_t i=0;i<s->hinge_count;i++)
            bending(&a,&s->hinges[i],true,true);
    return true;
}
