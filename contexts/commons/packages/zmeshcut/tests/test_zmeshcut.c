/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmeshcut/zmeshcut.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static zm_triangle f[64], a[256], b[256];
static zm_edge work[128];
static zm_mesh p={.faces=a,.capacity=256}, q={.faces=b,.capacity=256};
static uint64_t digest=UINT64_C(14695981039346656037);
static const zm_vec square[]={{0,0,0},{1,0,0},{1,1,0},{0,1,0}};
static const zm_vec ell[]={{0,0,0},{2,0,0},{2,1,0},{1,1,0},{1,2,0},{0,2,0}};
static const zm_vec up={0,0,1};

static void near(double x, double y)
{
    if (!(fabs(x-y)<1e-9)) fprintf(stderr,"%.17g %.17g\n",x,y);
    assert(fabs(x-y)<1e-9);
}

static void sample(double x)
{
    digest=(digest^(uint64_t)llround(1e7*x))*UINT64_C(1099511628211);
}

static zm_vertex vertex(zm_vec x)
{
    return (zm_vertex){x,{1-x.z,x.z,0},x.x,x.z};
}

static size_t prism(const zm_vec *base, int n)
{
    zm_vertex lo[8], hi[8];
    size_t k=0;
    for (int i=0;i<n;i++) {
        lo[i]=vertex(base[i]);
        hi[i]=vertex((zm_vec){base[i].x,base[i].y,1});
    }
    for (int i=0;i<n;i++) {
        int j=(i+1)%n;
        f[k++]=(zm_triangle){{lo[i],lo[j],hi[j]}};
        f[k++]=(zm_triangle){{lo[i],hi[j],hi[i]}};
    }
    for (int i=2;i<n;i++) {
        f[k++]=(zm_triangle){{lo[0],lo[i],lo[i-1]}};
        f[k++]=(zm_triangle){{hi[0],hi[i-1],hi[i]}};
    }
    return k;
}

static bool equal(zm_vec x, zm_vec y)
{
    return x.x==y.x && x.y==y.y && x.z==y.z;
}

static void paired(const zm_mesh *m, zm_vec x, zm_vec y)
{
    int reverse=0;
    assert(!equal(x,y));
    for (size_t i=0;i<m->count;i++) {
        const zm_vertex *v=m->faces[i].v;
        for (int j=0;j<3;j++)
            reverse+=equal(v[j].p,y) && equal(v[(j+1)%3].p,x);
    }
    assert(reverse==1);
}

static zm_vec sub(zm_vec x, zm_vec y)
{
    return (zm_vec){x.x-y.x,x.y-y.y,x.z-y.z};
}

static double dot(zm_vec x, zm_vec y)
{
    return x.x*y.x+x.y*y.y+x.z*y.z;
}

static double cap(const zm_vertex *v, zm_vec n, double d, int sign)
{
    zm_vec x=sub(v[1].p,v[0].p), y=sub(v[2].p,v[0].p);
    zm_vec face={x.y*y.z-x.z*y.y,x.z*y.x-x.x*y.z,x.x*y.y-x.y*y.x};
    double length=sqrt(dot(face,face)), norm=sqrt(dot(n,n));
    assert(length>0);
    near(sign*dot(face,n)/(length*norm),1);
    for (int j=0;j<3;j++) {
        near(dot(v[j].p,n),d);
        near(dot(v[j].normal,v[j].normal),1);
        near(sign*dot(v[j].normal,n)/norm,1);
    }
    double du=v[1].u-v[0].u, dv=v[1].v-v[0].v;
    near(du*du+dv*dv,dot(x,x));
    return length/2;
}

static double inspect(const zm_mesh *m, zm_vec n, double d, int sign)
{
    double area=0;
    for (size_t i=0;i<m->count;i++) {
        const zm_vertex *v=m->faces[i].v;
        for (int j=0;j<3;j++) {
            zm_vec x=v[j].p;
            paired(m,x,v[(j+1)%3].p);
            assert(sign*(dot(x,n)-d)>=-1e-9);
            sample(x.x);
            sample(x.y);
            sample(x.z);
            if (i<m->count-m->cap_count) {
                near(v[j].u,x.x);
                near(v[j].v,x.z);
                near(v[j].normal.x,1-x.z);
                near(v[j].normal.y,x.z);
            }
        }
        if (i>=m->count-m->cap_count) area+=cap(v,n,d,-sign);
    }
    sample(m->mass.volume);
    return area;
}

static double shifted(zm_mass m, zm_vec center, int i, int j)
{
    zm_vec t=sub(m.center,center);
    double x[]={t.x,t.y,t.z};
    return m.inertia[i][j]+m.volume*((i==j ? dot(t,t) : 0)-x[i]*x[j]);
}

static double check(size_t k, zm_vec n, double d, double volume)
{
    zm_mass m;
    assert(zm_measure(f,k,&m)==ZM_OK);
    near(m.volume,volume);
    zm_status r0=zm_split(f,k,n,d,&p,&q,work,128);
    if (r0) fprintf(stderr,"status %d n %.17g %.17g %.17g\n",r0,n.x,n.y,n.z);
    assert(r0==ZM_OK);
    double area=inspect(&p,n,d,1);
    near(area,inspect(&q,n,d,-1));
    near(p.mass.volume+q.mass.volume,volume);
    zm_vec x=p.mass.center, y=q.mass.center;
    double r=p.mass.volume/volume;
    near(r*x.x+(1-r)*y.x,m.center.x);
    near(r*x.y+(1-r)*y.y,m.center.y);
    near(r*x.z+(1-r)*y.z,m.center.z);
    for (int i=0;i<3;i++)
        for (int j=0;j<3;j++) {
            near(shifted(p.mass,m.center,i,j)+shifted(q.mass,m.center,i,j),m.inertia[i][j]);
            sample(p.mass.inertia[i][j]);
        }
    return area;
}

static void cube(void)
{
    size_t k=prism(square,4);
    near(check(k,up,0.25,1),1);
    near(q.mass.volume,0.25);
    near(q.mass.center.z,0.125);
    near(p.mass.center.z,0.625);
    near(q.mass.inertia[0][0],0.25*1.0625/12);
    near(q.mass.inertia[2][2],0.25/6);
    near(q.mass.inertia[1][2],0);
    check(k,(zm_vec){2,-3,4},1.75,1);
    near(check(k,(zm_vec){1,1,0},1,1),sqrt(2));
    near(check(k,(zm_vec){1,1,1},1,1),sqrt(3)/2);
    near(q.mass.volume,1.0/6);
    near(q.mass.inertia[0][1],1.0/480);
    near(check(k,up,2,1),0);
    assert(!p.count && q.count==k && !memcmp(f,b,k*sizeof *f));
    near(check(k,up,0,1),0);
    assert(!q.count && p.count==k);
}

static bool separated(const zm_vertex *u, const zm_vertex *v)
{
    for (int i=0;i<3;i++) {
        zm_vec x=u[i].p, edge=sub(u[(i+1)%3].p,x);
        double highest=-INFINITY;
        for (int j=0;j<3;j++) {
            zm_vec t=sub(v[j].p,x);
            highest=fmax(highest,edge.x*t.y-edge.y*t.x);
        }
        if (highest<=0) return true;
    }
    return false;
}

static void concave(void)
{
    size_t k=prism(ell,6);
    near(check(k,up,0.375,3),3);
    near(q.mass.volume,1.125);
    for (size_t i=q.count-q.cap_count;i<q.count;i++) {
        zm_vertex *v=b[i].v;
        double x=v[0].p.x+v[1].p.x+v[2].p.x;
        double y=v[0].p.y+v[1].p.y+v[2].p.y;
        assert(x<=3 || y<=3);
        for (size_t j=i+1;j<q.count;j++)
            assert(separated(v,b[j].v) || separated(b[j].v,v));
    }
    for (int i=1;i<100;i++) check(k,(zm_vec){sin(i),cos(i*7),sin(i*3)},0.23,3);
    check(k,(zm_vec){1,1,0},2.5,3);
    near(p.mass.volume,0.25);
    near(check(k,(zm_vec){1,0,0},1,3),1);
}

static void cavity(void)
{
    size_t k=prism(square,4);
    for (size_t i=0;i<k;i++)
        for (int j=0;j<3;j++) {
            zm_vec x=f[i].v[2-j].p;
            f[k+i].v[j]=vertex((zm_vec){0.25+x.x/2,0.25+x.y/2,0.25+x.z/2});
        }
    near(check(2*k,up,0.5,0.875),0.75);
}

static void guards(void)
{
    size_t k=prism(square,4);
    zm_mesh small={.faces=a,.capacity=1};
    assert(zm_split(f,k-1,up,2,&p,&q,work,128)==ZM_TOPOLOGY);
    assert(zm_split(f,k,up,0.5,&small,&q,work,128)==ZM_CAPACITY);
    assert(zm_split(f,k,up,0.5,&p,&q,work,1)==ZM_CAPACITY);
    assert(zm_split(NULL,k,up,0,&p,&q,work,128)==ZM_INVALID);
    assert(zm_split(f,k,up,0,NULL,&q,work,128)==ZM_INVALID);
    assert(zm_split(f,k,up,0,&p,&p,work,128)==ZM_INVALID);
    small.faces=b+1;
    assert(zm_split(f,k,up,0,&small,&q,work,128)==ZM_INVALID);
    assert(zm_split(f,SIZE_MAX,up,0,&p,&q,work,128)==ZM_INVALID);
    assert(zm_split(f,k,up,NAN,&p,&q,work,128)==ZM_INVALID);
    assert(zm_split(f,k,(zm_vec){0},0,&p,&q,work,128)==ZM_INVALID);
    f[0].v[0].p.x=DBL_MAX;
    assert(zm_split(f,k,(zm_vec){2,0,0},0,&p,&q,work,128)==ZM_RANGE);
    f[0].v[0].u=NAN;
    assert(zm_split(f,k,up,0,&p,&q,work,128)==ZM_INVALID);
}

int main(void)
{
    cube();
    for (int i=1;i<300;i++) check(12,(zm_vec){sin(i),cos(i*7),sin(i*3)},0.23,1);
    concave();
    cavity();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
