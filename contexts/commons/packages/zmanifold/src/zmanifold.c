/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmanifold/zmanifold.h"
#include <math.h>
#include <string.h>

static zm_vec add(zm_vec a, zm_vec b) { return (zm_vec){a.x+b.x, a.y+b.y, a.z+b.z}; }

static zm_vec mul(zm_vec a, double s) { return (zm_vec){a.x*s, a.y*s, a.z*s}; }

static zm_vec sub(zm_vec a, zm_vec b) { return add(a, mul(b, -1)); }

static double dot(zm_vec a, zm_vec b) { return a.x*b.x + a.y*b.y + a.z*b.z; }

static zm_vec cross(zm_vec a, zm_vec b) { return (zm_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x}; }

static double norm2(zm_vec a) { return dot(a,a); }

static bool bounded(zm_vec p) { return fabs(p.x)<=1e30 && fabs(p.y)<=1e30 && fabs(p.z)<=1e30; }

static bool unit(zm_vec v) { return bounded(v) && fabs(norm2(v)-1)<1e-12; }

static bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x=(uintptr_t)a, y=(uintptr_t)b;
    return x<y ? y-x<n : x-y<m;
}

zm_pose zm_identity(void)
{
    return (zm_pose){{0,0,0},{1,0,0},{0,1,0},{0,0,1}};
}

static bool rigid(zm_pose p)
{
    return bounded(p.origin) && unit(p.x) && unit(p.y) && unit(p.z)
        && fabs(dot(p.x,p.y))<1e-12 && norm2(sub(cross(p.x,p.y),p.z))<1e-24;
}

static zm_vec rotate(zm_pose p, zm_vec v) { return add(add(mul(p.x,v.x), mul(p.y,v.y)), mul(p.z,v.z)); }

static zm_vec inverse(zm_pose p, zm_vec v) { return (zm_vec){dot(v,p.x), dot(v,p.y), dot(v,p.z)}; }

static bool valid(const zm_contact *c)
{
    return bounded(c->a) && bounded(c->b) && unit(c->normal) && unit(c->local_normal)
        && fabs(c->depth)<=1e31 && isfinite(c->impulse)
        && isfinite(c->tangent[0]) && isfinite(c->tangent[1]);
}

static bool contacts(const zm_contact *p, size_t n)
{
    for (size_t i=0; i<n; ++i)
        if (!valid(p+i)) return false;
    return true;
}

static bool good(const zm_patch *p) { return p && p->count<=4 && contacts(p->point,p->count); }

/* Each corner carries the label of its incoming edge through successive cuts. */
typedef struct { zm_vec p; unsigned edge; } corner;
typedef struct { size_t n; corner v[ZM_LIMIT+1]; } polygon;

static zm_vec side(const zm_face *f, size_t i, zm_vec n)
{
    return cross(n,sub(f->vertex[(i+1)%f->count],f->vertex[i]));
}

static bool convex(const zm_face *f, zm_vec n, double scale)
{
    for (size_t i=0; i<f->count; ++i) {
        zm_vec s=side(f,i,n);
        if (!(norm2(s)>0)) return false;
        double tol=1e-12*scale*sqrt(norm2(s));
        for (size_t j=0; j<f->count; ++j) {
            if (i!=j && norm2(sub(f->vertex[j],f->vertex[i]))==0) return false;
            if (dot(s,sub(f->vertex[j],f->vertex[i])) < -tol) return false;
        }
    }
    return true;
}

static bool face_normal(const zm_face *f, zm_vec *n)
{
    if (!f || f->count<3 || f->count>ZM_FACE) return false;
    for (size_t i=0; i<f->count; ++i)
        if (!bounded(f->vertex[i])) return false;
    zm_vec sum={0}, base=f->vertex[0];
    double size=0;
    for (size_t i=1; i<f->count; ++i) {
        zm_vec d=sub(f->vertex[i],base);
        size=fmax(size,norm2(d));
        sum=add(sum,cross(sub(f->vertex[i-1],base),d));
    }
    double length=sqrt(norm2(sum));
    if (!(length>0)) return false;
    *n=mul(sum,1/length);
    if (!unit(*n)) return false;
    for (size_t i=1; i<f->count; ++i)
        if (fabs(dot(*n,sub(f->vertex[i],base)))>1e-12*sqrt(size)) return false;
    return convex(f,*n,sqrt(size));
}

static bool push(polygon *p, corner c)
{
    if (p->n && norm2(sub(p->v[p->n-1].p,c.p))==0) return true;
    if (p->n>=ZM_LIMIT+1) return false;
    p->v[p->n++]=c;
    return true;
}

static bool cut(polygon *p, zm_vec base, zm_vec inward, unsigned label)
{
    polygon next={0};
    corner prev=p->v[p->n-1];
    double a=dot(sub(prev.p,base),inward);
    for (size_t i=0; i<p->n; ++i) {
        corner cur=p->v[i];
        double b=dot(sub(cur.p,base),inward);
        if ((a<0)!=(b<0)) {
            zm_vec hit=b==0 ? cur.p : add(prev.p,mul(sub(cur.p,prev.p),a/(a-b)));
            if (!push(&next,(corner){hit,a<0 ? label : cur.edge})) return false;
        }
        if (b>=0 && !push(&next,cur)) return false;
        prev=cur;
        a=b;
    }
    if (next.n>1 && norm2(sub(next.v[0].p,next.v[next.n-1].p))==0) {
        next.n--;
        next.v[0].edge=next.v[next.n].edge;
    }
    *p=next;
    return p->n<=ZM_LIMIT;
}

static uint64_t feature(const polygon *p, size_t i)
{
    /* A segment has the same unordered edge pair at both ends. */
    unsigned x=p->v[i].edge, y=p->v[(i+1)%p->n].edge;
    if (p->n==2) return ((uint64_t)x<<32)|y;
    return x<y ? ((uint64_t)x<<32)|y : ((uint64_t)y<<32)|x;
}

static int emit(const polygon *p, zm_vec base, zm_vec n, zm_pose a, zm_pose b,
                zm_contact *out, size_t cap)
{
    zm_contact result[ZM_LIMIT];
    size_t count=0;
    for (size_t i=0; i<p->n; ++i) {
        zm_vec q=p->v[i].p;
        double depth=dot(sub(base,q),n);
        if (depth<0) continue;
        if (count==cap) return -1;
        zm_vec local=inverse(b,add(sub(a.origin,b.origin),rotate(a,q)));
        zm_contact c={.a=add(q,mul(n,depth)),.b=local,.normal=rotate(a,n),
                      .local_normal=n,.depth=depth,.feature=feature(p,i)};
        if (!valid(&c)) return -1;
        result[count++]=c;
    }
    memcpy(out,result,count*sizeof *out);
    return (int)count;
}

int zm_clip(const zm_face *ref, zm_pose a, const zm_face *inc, zm_pose b,
            zm_contact *out, size_t cap)
{
    zm_vec n, other;
    if (!out || cap>ZM_LIMIT || !rigid(a) || !rigid(b)
        || !face_normal(ref,&n) || !face_normal(inc,&other)) return -1;
    if (overlaps(ref,sizeof *ref,out,cap*sizeof *out)
        || overlaps(inc,sizeof *inc,out,cap*sizeof *out)) return -1;
    polygon p={.n=inc->count};
    for (size_t i=0; i<p.n; ++i) {
        zm_vec q=add(sub(b.origin,a.origin),rotate(b,inc->vertex[i]));
        p.v[i]=(corner){inverse(a,q),ZM_FACE+1+(unsigned)i};
    }
    for (size_t i=0; i<ref->count && p.n; ++i)
        if (!cut(&p,ref->vertex[i],side(ref,i,n),1+(unsigned)i)) return -1;
    return emit(&p,ref->vertex[0],n,a,b,out,cap);
}

static double triangle(zm_vec a, zm_vec b, zm_vec c, zm_vec n)
{
    return dot(cross(sub(b,a),sub(c,a)),n);
}

/* The hull is the largest union of two triangles on opposite sides of a diagonal. */
static double area4(zm_vec a, zm_vec b, zm_vec c, zm_vec d, zm_vec n)
{
    double t=triangle(a,b,c,n), u=triangle(a,b,d,n);
    double v=triangle(a,c,d,n), w=t-u+v;
    double best=fmax(fmax(fabs(t),fabs(u)),fmax(fabs(v),fabs(w)));
    return fmax(best,fmax(fabs(t-u),fmax(fabs(t+v),fabs(u-v))))/2;
}

static double score(const zm_patch *p, zm_vec d)
{
    zm_vec a=p->point[0].a, n=p->point[0].local_normal;
    if (p->count==1) {
        zm_vec v=sub(d,a);
        return norm2(v);
    }
    zm_vec b=p->point[1].a;
    if (p->count==2) return triangle(a,b,d,n);
    return area4(a,b,p->point[2].a,d,n);
}

static void improve(zm_patch *p, const zm_contact *v, size_t count, size_t first)
{
    zm_contact root=v[first];
    double best=area4(root.a,p->point[1].a,p->point[2].a,p->point[3].a,root.local_normal);
    for (size_t i=0; i<count; ++i)
        for (size_t j=i+1; j<count; ++j)
            for (size_t k=j+1; k<count; ++k) {
                if (first==i || first==j || first==k) continue;
                double s=area4(root.a,v[i].a,v[j].a,v[k].a,root.local_normal);
                if (s>best) {
                    best=s;
                    *p=(zm_patch){4,{root,v[i],v[j],v[k]}};
                }
            }
}

bool zm_reduce(zm_patch *out, const zm_contact *v, size_t count)
{
    if (!out || !v || count>ZM_LIMIT || overlaps(out,sizeof *out,v,count*sizeof *v)
        || !contacts(v,count)) return false;
    zm_patch p={0};
    bool used[ZM_LIMIT]={false};
    size_t first=0;
    while (p.count<count && p.count<4) {
        size_t pick=0;
        double best=-INFINITY;
        for (size_t i=0; i<count; ++i) {
            if (used[i]) continue;
            double s=p.count ? score(&p,v[i].a) : v[i].depth;
            if (s>best) {
                best=s;
                pick=i;
            }
        }
        if (!p.count) first=pick;
        used[pick]=true;
        p.point[p.count++]=v[pick];
    }
    if (count>4) improve(&p,v,count,first);
    *out=p;
    return true;
}

bool zm_measure(const zm_patch *p, zm_stats *out)
{
    if (!good(p) || !out || overlaps(p,sizeof *p,out,sizeof *out)) return false;
    zm_stats s={0};
    for (size_t i=0; i<p->count; ++i) {
        zm_vec a=p->point[i].a;
        s.centroid=add(s.centroid,mul(a,1.0/p->count));
        for (size_t j=0; j<i; ++j)
            s.span=fmax(s.span,norm2(sub(a,p->point[j].a)));
    }
    s.span=sqrt(s.span);
    if (p->count>=3) {
        const zm_contact *v=p->point;
        s.area=area4(v[0].a,v[1].a,v[2].a,v[p->count-1].a,v[0].local_normal);
    }
    *out=s;
    return true;
}

bool zm_refresh(zm_patch *p, zm_pose a, zm_pose b, double limit)
{
    if (!good(p) || !rigid(a) || !rigid(b) || !(limit>=0 && limit<=1e30)) return false;
    zm_patch next={0};
    for (size_t i=0; i<p->count; ++i) {
        zm_contact c=p->point[i];
        zm_vec delta=add(sub(b.origin,a.origin),sub(rotate(b,c.b),rotate(a,c.a)));
        c.normal=rotate(a,c.local_normal);
        c.depth=-dot(delta,c.normal);
        if (!valid(&c)) return false;
        if (c.depth>=-limit && norm2(add(delta,mul(c.normal,c.depth)))<=limit*limit)
            next.point[next.count++]=c;
    }
    *p=next;
    return true;
}

static double distance2(const zm_contact *x, const zm_contact *y)
{
    return fmax(norm2(sub(x->a,y->a)),norm2(sub(x->b,y->b)));
}

static int nearest(const zm_contact *c, const zm_patch *old, unsigned used,
                   bool exact, double radius)
{
    double best=INFINITY;
    int pick=-1;
    for (size_t j=0; j<old->count; ++j) {
        const zm_contact *o=old->point+j;
        if ((used>>j)&1u || dot(c->normal,o->normal)<=0) continue;
        double d=distance2(c,o);
        bool match=exact ? c->feature && c->feature==o->feature : d<=radius*radius;
        if (match && d<best) {
            best=d;
            pick=(int)j;
        }
    }
    return pick;
}

bool zm_match(zm_patch *p, const zm_patch *old, double radius)
{
    if (!good(p) || !good(old) || overlaps(p,sizeof *p,old,sizeof *old)
        || !(radius>=0 && radius<=1e30)) return false;
    unsigned used=0, done=0;
    for (int pass=0; pass<2; ++pass)
        for (size_t i=0; i<p->count; ++i) {
            if ((done>>i)&1u) continue;
            zm_contact *c=p->point+i;
            int j=nearest(c,old,used,pass==0,radius);
            if (j<0) continue;
            used|=1u<<j;
            done|=1u<<i;
            c->impulse=old->point[j].impulse;
            memcpy(c->tangent,old->point[j].tangent,sizeof c->tangent);
        }
    return true;
}

static uint64_t mix(uint64_t h, uint64_t bits)
{
    for (int i=0; i<8; ++i) {
        h=(h^(bits&255))*UINT64_C(1099511628211);
        bits>>=8;
    }
    return h;
}

uint64_t zm_digest(const zm_patch *p)
{
    if (!good(p)) return 0;
    uint64_t h=mix(UINT64_C(14695981039346656037),p->count);
    for (size_t i=0; i<p->count; ++i) {
        zm_contact c=p->point[i];
        double values[]={c.a.x,c.a.y,c.a.z,c.b.x,c.b.y,c.b.z,
            c.normal.x,c.normal.y,c.normal.z,c.local_normal.x,c.local_normal.y,
            c.local_normal.z,c.depth,c.impulse,c.tangent[0],c.tangent[1]};
        h=mix(h,c.feature);
        for (size_t j=0; j<sizeof values/sizeof *values; ++j) {
            uint64_t bits=0;
            static_assert(sizeof bits==sizeof(double));
            if (values[j]!=0) memcpy(&bits,values+j,sizeof bits);
            h=mix(h,bits);
        }
    }
    return h;
}
