/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zradtransfer/zradtransfer.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

typedef zr_vec V;
typedef struct { V v[6]; int n; } polygon;
static V sub(V a, V b) { return (V){a.x-b.x,a.y-b.y,a.z-b.z}; }
static V mul(V a, double x) { return (V){a.x*x,a.y*x,a.z*x}; }
static double dot(V a, V b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static V cross(V a, V b)
{
    return (V){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}
static double norm(V a) { return sqrt(dot(a,a)); }

static bool overlap(const void *a, size_t m, const void *b, size_t n)
{
    uintptr_t x=(uintptr_t)a, y=(uintptr_t)b;
    return x>UINTPTR_MAX-m || y>UINTPTR_MAX-n || (x<=y ? y-x<m : x-y<n);
}

static bool layout(zr_scene s, zr_report *r)
{
    size_t n=s.n;
    if (!n || n>SIZE_MAX/sizeof(zr_patch) || n>SIZE_MAX/sizeof(double)/n)
        return false;
    if (!s.patch || !s.state || !s.f || s.states<n || s.factors<n*n)
        return false;
    const void *p[]={s.patch,s.state,s.f,r};
    size_t bytes[]={n*sizeof(zr_patch),n*sizeof(zr_state),n*n*sizeof(double),sizeof *r};
    for (int i=0;i<(r ? 4 : 3);i++)
        for (int j=0;j<i;j++)
            if (overlap(p[i],bytes[i],p[j],bytes[j])) return false;
    return true;
}

static bool material(const zr_patch *p)
{
    for (int c=0;c<3;c++)
        if (!(p->rho[c]>=0 && p->rho[c]<1.0 && p->emission[c]>=0 &&
              isfinite(p->emission[c]))) return false;
    return true;
}

static V normal(const zr_patch *p)
{
    V a=cross(sub(p->v[1],p->v[0]),sub(p->v[2],p->v[0]));
    double length=norm(a);
    return length>1e-60 ? mul(a,1/length) : (V){0};
}

static double area(const zr_patch *p)
{
    if (p->count!=3 && p->count!=4) return 0;
    size_t n=p->count;
    for (size_t i=0;i<n;i++)
        if (!(hypot(hypot(p->v[i].x,p->v[i].y),p->v[i].z)<=1e60)) return 0;
    V h=normal(p);
    double sum=0;
    for (size_t i=0;i<n;i++) {
        V a=sub(p->v[(i+1)%n],p->v[i]), b=sub(p->v[(i+2)%n],p->v[i]);
        if (!(dot(h,cross(a,b))>1e-60)) return 0;
        V d=sub(p->v[i],p->v[0]);
        if (fabs(dot(h,d))>1e-12*norm(d)) return 0;
        sum+=dot(h,cross(d,a));
    }
    return sum/2;
}

/* Keep the part of p in front of q. */
static polygon front(const zr_patch *p, const zr_patch *q)
{
    polygon out={0};
    bool positive=false;
    V h=normal(q);
    for (size_t i=0;i<p->count;i++) {
        V a=p->v[i], b=p->v[(i+1)%p->count];
        V u=sub(a,q->v[0]), v=sub(b,q->v[0]);
        double x=dot(h,u), y=dot(h,v);
        if (fabs(x)<=32*DBL_EPSILON*norm(u)) x=0;
        if (fabs(y)<=32*DBL_EPSILON*norm(v)) y=0;
        if (x>0) positive=true;
        if (x>=0) out.v[out.n++]=a;
        if (x*y<0) out.v[out.n++]=sub(a,mul(sub(a,b),x/(x-y)));
    }
    return positive ? out : (polygon){0};
}

/* Primitive of log(sqrt(x*x+h*h)) along a straight edge. */
static double primitive(double x, double h)
{
    if (!x) return 0;
    return x*(log(hypot(x,h))-1)+h*atan2(x,h);
}

static double line(V d, V edge)
{
    double len=norm(edge);
    V u=mul(edge,1/len);
    double x=dot(d,u), h=norm(cross(d,u));
    return (primitive(x+len,h)-primitive(x,h))/len;
}

static double rule(V delta, V u, V v)
{
    static const double node[]={.09501250983763744,.2816035507792589,
        .4580167776572274,.6178762444026438,.755404408355003,
        .8656312023878318,.9445750230732326,.9894009349916499};
    static const double weight[]={.1894506104550685,.1826034150449236,
        .16915651939500254,.14959598881657673,.12462897125553387,
        .09515851168249278,.06225352393864789,.027152459411754095};
    double sum=0;
    for (int k=0;k<8;k++)
        for (int sign=-1;sign<=1;sign+=2) {
            double t=(1+sign*node[k])/2;
            sum+=weight[k]*line(sub(delta,mul(u,t)),v);
        }
    return sum/2;
}

/* Bound subdivision depth for nearly coincident edges. */
static double refine(V delta, V u, V v, double coarse, int depth)
{
    V half=mul(u,.5), next=sub(delta,half);
    double a=rule(delta,half,v), b=rule(next,half,v);
    double fine=(a+b)/2;
    if (depth==16 || fabs(fine-coarse)<ldexp(2e-13,depth)) return fine;
    return .5*(refine(delta,half,v,a,depth+1)+refine(next,half,v,b,depth+1));
}

/* Split a common corner's parameter square along its diagonal.
   The radial logarithm integrates to -1/4 on each half. */
static double kernel(V a, V b, V c, V d)
{
    V u=sub(b,a), v=sub(d,c);
    if (!norm(sub(b,c)) || !norm(sub(b,d))) { a=b; u=mul(u,-1); }
    if (!norm(sub(a,d))) { c=d; v=mul(v,-1); }
    if (!norm(sub(a,c)))
        return (line(mul(u,-1),v)+line(mul(v,-1),u)-1)/2;

    V delta=sub(c,a);
    return refine(delta,u,v,rule(delta,u,v),0);
}

static double exchange(const zr_patch *p, const zr_patch *q)
{
    polygon x=front(p,q), y=front(q,p);
    if (x.n<3 || y.n<3) return 0;
    double sum=0;
    for (int i=0;i<x.n;i++)
        for (int j=0;j<y.n;j++) {
            V a=x.v[i], b=x.v[(i+1)%x.n], c=y.v[j], d=y.v[(j+1)%y.n];
            double w=dot(sub(b,a),sub(d,c));
            if (w) sum+=w*kernel(a,b,c,d);
        }
    return sum/6.28318530717958647693;
}

static double rowsum(zr_scene s, size_t i)
{
    double sum=0;
    for (size_t j=0;j<s.n;j++) sum+=s.f[i*s.n+j];
    return sum;
}

zr_status zr_build(zr_scene s, zr_visible visible, void *context)
{
    if (!layout(s,NULL)) return ZR_INVALID;
    for (size_t i=0;i<s.n;i++) {
        double a=area(s.patch+i);
        if (!(a>0) || !material(s.patch+i)) return ZR_INVALID;
        s.state[i]=(zr_state){.area=a};
    }
    for (size_t i=0;i<s.n;i++) {
        s.f[i*s.n+i]=0;
        for (size_t j=0;j<i;j++) {
            double e=0;
            if (!visible || visible(j,i,context)) e=exchange(s.patch+j,s.patch+i);
            if (!isfinite(e)) return ZR_RANGE;
            e=fmax(0,fmin(e,fmin(s.state[i].area,s.state[j].area)));
            s.f[i*s.n+j]=e/s.state[i].area;
            s.f[j*s.n+i]=e/s.state[j].area;
        }
    }
    /* Scale both directions together. Later rows can only reduce earlier ones. */
    for (size_t i=0;i<s.n;i++) {
        double sum=rowsum(s,i);
        if (sum<=1) continue;
        double scale=(1-2*s.n*DBL_EPSILON)/sum;
        for (size_t j=0;j<s.n;j++) {
            s.f[i*s.n+j]*=scale;
            s.f[j*s.n+i]*=scale;
        }
    }
    return ZR_OK;
}

static bool valid_row(zr_scene s, size_t i)
{
    double a=s.state[i].area;
    if (!(a>0) || a!=area(s.patch+i) || !material(s.patch+i)) return false;
    if (s.f[i*s.n+i]!=0 || rowsum(s,i)>1) return false;
    for (size_t j=0;j<s.n;j++) {
        double f=s.f[i*s.n+j];
        if (!(f>=0 && f<=1)) return false;
        double x=a*f, y=s.state[j].area*s.f[j*s.n+i];
        if (fabs(x-y)>16*DBL_EPSILON*fmax(x,y)) return false;
    }
    return true;
}

static double incident(zr_scene s, size_t i, int c)
{
    double h=0;
    for (size_t j=0;j<s.n;j++) h+=s.f[i*s.n+j]*s.state[j].b[c];
    return h;
}

static bool balance(zr_scene s, zr_report *r, bool sweep)
{
    r->residual=0;
    for (size_t i=0;i<s.n;i++)
        for (int c=0;c<3;c++) {
            const zr_patch *p=s.patch+i;
            double b=p->emission[c]+p->rho[c]*incident(s,i,c);
            if (!isfinite(b) || !isfinite(s.state[i].b[c])) return false;
            double delta=b-s.state[i].b[c];
            r->residual=fmax(r->residual,fabs(delta));
            if (sweep) s.state[i].b[c]=b;
        }
    return true;
}

static bool shoot(zr_scene s, zr_report *r)
{
    size_t k=0;
    double best=-1;
    for (size_t i=0;i<s.n;i++) {
        double power=0;
        for (int c=0;c<3;c++) power+=s.state[i].area*s.state[i].unshot[c];
        if (!isfinite(power)) return false;
        if (power>best) { k=i; best=power; }
    }
    if (!r->steps) r->first_shot=k;
    for (int c=0;c<3;c++) {
        double u=s.state[k].unshot[c];
        s.state[k].unshot[c]=0;
        for (size_t i=0;i<s.n;i++) {
            double add=s.patch[i].rho[c]*s.f[i*s.n+k]*u;
            s.state[i].b[c]+=add;
            s.state[i].unshot[c]+=add;
        }
    }
    return true;
}

static bool totals(zr_scene s, zr_report *r, zr_method method)
{
    for (int c=0;c<3;c++) {
        double loss=0, outstanding=0;
        for (size_t i=0;i<s.n;i++) {
            const zr_patch *p=s.patch+i;
            zr_state *v=s.state+i;
            double a=v->area, row=rowsum(s,i);
            r->emitted[c]+=a*p->emission[c];
            r->absorbed[c]+=a*(1-p->rho[c])*incident(s,i,c);
            r->escaped[c]+=a*(1-row)*v->b[c];
            loss+=a*(1-row*p->rho[c]);
            outstanding+=a*row*v->unshot[c];
        }
        if (method==ZR_SHOOT && loss>0) r->ambient[c]=outstanding/loss;
        if (!isfinite(r->ambient[c]) || !isfinite(r->emitted[c]) ||
            !isfinite(r->absorbed[c]) || !isfinite(r->escaped[c])) return false;
    }
    return true;
}

static void initialize(zr_scene s, zr_method method, zr_report *r)
{
    *r=(zr_report){.first_shot=SIZE_MAX};
    for (size_t i=0;i<s.n;i++)
        for (int c=0;c<3;c++) {
            double e=s.patch[i].emission[c];
            s.state[i].b[c]=e;
            s.state[i].unshot[c]=method==ZR_SHOOT ? e : 0;
        }
}

static bool valid_solve(zr_scene s, zr_method method, double tolerance, zr_report *r)
{
    if (!r || !layout(s,r) || (method!=ZR_SWEEP && method!=ZR_SHOOT))
        return false;
    if (!(tolerance>=0 && isfinite(tolerance))) return false;
    for (size_t i=0;i<s.n;i++)
        if (!valid_row(s,i)) return false;
    return true;
}

zr_status zr_solve(zr_scene s, zr_method method, size_t limit,
                   double tolerance, zr_report *r)
{
    if (!valid_solve(s,method,tolerance,r)) return ZR_INVALID;
    initialize(s,method,r);
    for (;;) {
        if (!balance(s,r,false)) return ZR_RANGE;
        if (r->residual<=tolerance || r->steps==limit) break;
        if (!(method==ZR_SHOOT ? shoot(s,r) : balance(s,r,true))) return ZR_RANGE;
        r->steps++;
    }
    if (!totals(s,r,method)) return ZR_RANGE;
    return r->residual<=tolerance ? ZR_OK : ZR_LIMIT;
}
