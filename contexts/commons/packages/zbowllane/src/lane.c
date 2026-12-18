/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static bool finite_vector(V v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool finite_body(const Body *b)
{
    for (int i=0;i<3;i++)
        if (!finite_vector(row(b->rotation,i)) || !finite_vector(row(b->inverse,i))) return false;
    return isfinite(b->mass) && finite_vector(b->p) && finite_vector(b->v) &&
           finite_vector(b->momentum) && finite_vector(b->w);
}

bool zb_oil(zb_lane *l,zb_pattern pattern,double length,double film)
{
    if (!l || !(length>=0 && length<=ZB_LENGTH && film>=0 && film<=1) ||
        (pattern!=ZB_SPORT && pattern!=ZB_HOUSE)) return false;
    for (int i=0;i<ZB_ROWS;i++)
        for (int j=0;j<ZB_BOARDS;j++) {
            double f=i*ZB_LENGTH/ZB_ROWS<length ? film : 0;
            if (pattern==ZB_HOUSE && fabs((double)j-19)>10) f*=.15;
            l->film[i][j]=f;
        }
    return true;
}

static int board(double y)
{
    return (int)fmin(ZB_BOARDS-1,(y/ZB_WIDTH+.5)*ZB_BOARDS);
}

static int segment(double x)
{
    return (int)fmin(ZB_ROWS-1,x*ZB_ROWS/ZB_LENGTH);
}

static bool inside(double x,double y)
{
    return x>=0 && x<=ZB_LENGTH && fabs(y)<=ZB_WIDTH/2;
}

double zb_mu(const zb_lane *l,double x,double y)
{
    if (!l || !inside(x,y)) return NAN;
    double f=l->film[segment(x)][board(y)];
    return f>=0 && f<=1 ? .22-.18*f : NAN;
}

static M turn(M r,V w,double dt)
{
    w=transpose(r,w);
    double a=norm(w)*dt;
    V n=unit(w);
    double c=cos(a),s=sin(a);
    for (int i=0;i<3;i++) {
        V v=row(r,i);
        V t=add(add(mul(v,c),mul(cross(v,n),s)),mul(n,dot(v,n)*(1-c)));
        r.a[i][0]=t.x;
        r.a[i][1]=t.y;
        r.a[i][2]=t.z;
    }
    return r;
}

/* Midpoint orientation with angular momentum held fixed in world space. */
void zb_move(Body *b,double dt)
{
    M start=b->rotation;
    b->rotation=turn(start,b->w,.5*dt);
    b->rotation=turn(start,spin(b,b->momentum),dt);
    b->w=spin(b,b->momentum);
    b->p=add(b->p,mul(b->v,dt));
}

static V center(const Body *b,const zb_ball *m)
{
    return sub(b->p,apply(b->rotation,m->com));
}

static V contact(const Body *b,const zb_ball *m)
{
    return sub(mul(UP,-m->radius),apply(b->rotation,m->com));
}

static double exchange(zb_lane *l,V p,V normal,double oil[72])
{
    int k=(int)fmax(0,fmin(71,(normal.z+1)*36));
    double *cell=&l->film[segment(p.x)][board(p.y)];
    double mu=.22-.18*(*cell);
    double transfer=.003*(*cell-oil[k]);
    oil[k]+=transfer;
    *cell-=transfer;
    return mu;
}

/* Solve for sticking, then limit the tangential impulse to the friction cone. */
static void support(Body *b,V r,double mu)
{
    V v=speed(b,r);
    if (v.z>=0) return;
    V x=response(b,r,(V){1,0,0}), y=response(b,r,(V){0,1,0}), z=response(b,r,UP);
    M k={{{x.x,x.y,x.z},{y.x,y.y,y.z},{z.x,z.y,z.z}}}, inv;
    if (!zb_inverse(k,&inv)) return;
    V j=apply(inv,mul(v,-1));
    if (hypot(j.x,j.y)>mu*j.z) {
        V n=sub(UP,mul(unit((V){v.x,v.y,0}),mu));
        double den=dot(z,n);
        /* Painleve case: sliding would require a tensile normal impulse. */
        if (!(den>1e-12)) {
            n=UP;
            den=dot(z,n);
            if (!(den>1e-12)) return;
        }
        j=mul(n,-v.z/den);
    }
    if (!(j.z>=0) || !finite_vector(j)) return;
    push(b,r,j);
}

static double advance(Body *b,const zb_ball *m,zb_lane *l,double oil[72])
{
    const double dt=.001;
    V p=center(b,m);
    b->v.z-=9.81*dt;
    double mu=zb_mu(l,p.x,p.y);
    if (p.z+speed(b,contact(b,m)).z*dt<=m->radius+1e-9) {
        mu=exchange(l,p,transpose(b->rotation,UP),oil);
        support(b,contact(b,m),mu);
    }

    Body start=*b;
    zb_move(b,dt);
    double x=center(b,m).x;
    if (x>=ZB_LENGTH) {
        *b=start;
        zb_move(b,dt*(ZB_LENGTH-p.x)/(x-p.x));
        b->p.x=ZB_LENGTH+apply(b->rotation,m->com).x;
    }
    b->p.z+=fmax(0,m->radius-center(b,m).z);
    return mu;
}

static uint64_t mix(uint64_t h,double value)
{
    uint64_t word=(uint64_t)llround(value*1e6);
    for (int i=0;i<8;i++) {
        h=(h^(word&255))*UINT64_C(1099511628211);
        word>>=8;
    }
    return h;
}

static bool valid_model(const zb_ball *m,M *inverse)
{
    if (!(m->radius>=.08 && m->radius<=.13 && m->mass>=1 && m->mass<=12 &&
          norm(m->com)<m->radius*.6)) return false;
    M a=m->inertia;
    for (int i=0;i<3;i++)
        for (int j=0;j<3;j++)
            if (!(fabs(a.a[i][j])<=.3 && a.a[i][j]==a.a[j][i])) return false;
    if (!zb_inverse(a,inverse)) return false;
    for (int i=0;i<3;i++) if (norm(row(*inverse,i))>2000) return false;
    return true;
}

static bool valid_shot(const zb_launch *s,const zb_lane *l,const zb_ball *m)
{
    if (!(inside(s->position.x,s->position.y) && s->position.z>=m->radius &&
          s->position.z<=1 && norm(s->omega)<=150 && norm(s->velocity)<=20 &&
          s->velocity.x>=1)) return false;
    for (int i=0;i<ZB_ROWS;i++)
        for (int j=0;j<ZB_BOARDS;j++)
            if (!(l->film[i][j]>=0 && l->film[i][j]<=1)) return false;
    return true;
}

static bool separate(const zb_ball *m,zb_lane *l,const zb_launch *s,
                     zb_sample *a,size_t cap,zb_result *r)
{
    if (cap==0 || cap>SIZE_MAX/sizeof(*a)) return false;
    const void *p[]={m,l,s,a,r};
    size_t size[]={sizeof(*m),sizeof(*l),sizeof(*s),cap*sizeof(*a),sizeof(*r)};
    for (int i=0;i<5;i++) {
        uintptr_t x=(uintptr_t)p[i];
        if (!x || x>UINTPTR_MAX-size[i]) return false;
        for (int j=0;j<i;j++) {
            uintptr_t y=(uintptr_t)p[j];
            if (x<y+size[j] && y<x+size[i]) return false;
        }
    }
    return true;
}

static bool record(zb_result *r,zb_sample *a,const Body *b,const zb_ball *m,
                   V initial,double mu,const double oil[72])
{
    V p=center(b,m), axis=unit(transpose(b->rotation,b->w));
    double load=0;
    for (int i=0;i<72;i++) load+=oil[i];
    double flare=atan2(norm(cross(axis,initial)),dot(axis,initial));
    V slip=speed(b,contact(b,m));
    double sliding=hypot(slip.x,slip.y);
    /* Scaled coordinates must also fit llround's signed range. */
    if (!(fabs(p.x)*1e6<0x1p63 && fabs(p.y)*1e6<0x1p63 && fabs(p.z)*1e6<0x1p63) ||
        !finite_vector(axis) || !isfinite(sliding) || !isfinite(mu) ||
        !isfinite(flare) || !isfinite(load)) return false;
    a[r->count++]=(zb_sample){p,b->v,b->w,axis,sliding,mu,flare,load};
    r->digest=mix(mix(mix(r->digest,p.x),p.y),p.z);
    return true;
}

static bool finish(zb_result *r,const Body *b,V p,Body *entry,const zb_ball *m)
{
    r->angle=atan2(b->v.y,b->v.x)*180/PI;
    r->entry_y=p.y;
    if (p.x>=ZB_LENGTH-1e-12 && fabs(p.y)<=ZB_WIDTH/2) zb_rack(entry,m,r);
    r->digest=mix(r->digest,r->fallen);
    return isfinite(r->angle) && isfinite(r->entry_y) && isfinite(r->exit_angle);
}

bool zb_throw(const zb_ball *m,zb_lane *l,const zb_launch *s,
              zb_sample *a,size_t cap,zb_result *out)
{
    if (!separate(m,l,s,a,cap,out)) return false;
    Body b={.rotation=IDENTITY,.mass=m->mass,.p=add(s->position,m->com),
            .v=s->velocity,.w=s->omega};
    if (!valid_model(m,&b.inverse) || !valid_shot(s,l,m)) return false;
    b.momentum=apply(m->inertia,b.w);
    zb_lane working=*l;
    double oil[72]={0};
    zb_result r={.digest=UINT64_C(14695981039346656037)};
    V initial=unit(b.w);
    double mu=zb_mu(l,s->position.x,s->position.y);
    Body entry=b;
    bool ready=false;
    enum { steps=10000, stride=10 };
    zb_sample samples[steps/stride+1];
    for (int i=0;i<=steps;i++) {
        if (!finite_body(&b)) return false;
        V p=center(&b,m);
        bool end=!inside(p.x,p.y) || p.x>=ZB_LENGTH-1e-12;
        if (!ready && p.x>=ZB_LENGTH-.20) {
            ready=true;
            entry=b;
        }
        if (i%stride==0 || end) {
            if (r.count==cap || !record(&r,samples,&b,m,initial,mu,oil)) return false;
        }
        if (end) {
            if (!finish(&r,&b,p,&entry,m)) return false;
            memcpy(a,samples,r.count*sizeof(*a));
            *out=r;
            *l=working;
            return true;
        }
        mu=advance(&b,m,&working,oil);
    }
    return false;
}
