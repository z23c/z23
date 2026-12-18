/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

enum { PARTS=5 };
typedef struct { V center; double radius; } Sphere;
typedef struct {
    Body body;
    Sphere shape[PARTS];
    int count;
} Piece;

static void pin(Piece *p,int row_index,int col)
{
    double x=ZB_LENGTH+.3048*sqrt(.75)*row_index;
    double y=.3048*(col-.5*row_index);
    p->body=(Body){.mass=1.55,.p={x,y,.149},.rotation=IDENTITY,
                   .inverse={{{1/.016,0,0},{0,1/.016,0},{0,0,1/.0027}}}};
    p->count=PARTS;
}

static void shape(Piece *p,const zb_ball *m)
{
    Body *b=&p->body;
    if (p->count==1) {
        p->shape[0]=(Sphere){sub(b->p,apply(b->rotation,m->com)),m->radius};
        return;
    }
    const double height[]={.05,.115,.18,.252,.333};
    const double radius[]={.045,.0605,.048,.028,.046};
    V axis=apply(b->rotation,UP);
    for (int i=0;i<PARTS;i++)
        p->shape[i]=(Sphere){add(b->p,mul(axis,height[i]-.149)),radius[i]};
}

static void impact(Body *a,Body *b,V at,V n)
{
    V u=sub(at,a->p),v=sub(at,b->p);
    V relative=sub(speed(b,v),speed(a,u));
    double approach=-dot(relative,n);
    if (approach<=0) return;
    double k=dot(n,add(response(a,u,n),response(b,v,n)));
    double magnitude=1.55*approach/k;
    V t=unit(add(relative,mul(n,approach)));
    double drag=dot(relative,t)/fmax(1e-10,dot(t,add(response(a,u,t),response(b,v,t))));
    V j=sub(mul(n,magnitude),mul(t,fmin(.16*magnitude,drag)));
    push(a,u,mul(j,-1));
    push(b,v,j);
}

static void collide(Piece *a,Piece *b)
{
    V delta=sub(b->body.p,a->body.p);
    if (dot(delta,delta)>.5*.5) return;
    double depth=0;
    V normal={0}, point={0};
    for (int i=0;i<a->count;i++)
        for (int j=0;j<b->count;j++) {
            Sphere s=a->shape[i], t=b->shape[j];
            V d=sub(t.center,s.center);
            double overlap=s.radius+t.radius-norm(d);
            if (overlap>depth) {
                depth=overlap;
                normal=unit(d);
                point=add(s.center,mul(normal,s.radius-.5*overlap));
            }
        }
    if (depth>0) impact(&a->body,&b->body,point,normal);
}

static V bottom(const Piece *p)
{
    const Body *b=&p->body;
    V low=sub(p->shape[0].center,mul(UP,p->shape[0].radius));
    if (p->count==1) return low;
    V axis=apply(b->rotation,UP);
    V rim=unit(sub(UP,mul(axis,axis.z)));
    V base=sub(sub(b->p,mul(axis,.149)),mul(rim,.026));
    if (base.z<low.z) low=base;
    for (int i=1;i<PARTS;i++) {
        V q=sub(p->shape[i].center,mul(UP,p->shape[i].radius));
        if (q.z<low.z) low=q;
    }
    return low;
}

static void floor_contact(Piece *p)
{
    Body *b=&p->body;
    V low=bottom(p), r=sub(low,b->p);
    if (low.z>0 || fabs(low.y)>.58 || low.x>ZB_LENGTH+1.05) return;
    b->p.z-=low.z;
    V v=speed(b,r);
    if (v.z>=0) return;
    double j=-v.z/response(b,r,UP).z;
    push(b,r,mul(UP,j));
    v=speed(b,r);
    V t=unit((V){v.x,v.y,0});
    double drag=dot(t,v)/fmax(1e-10,dot(t,response(b,r,t)));
    push(b,r,mul(t,-fmin(.32*j,drag)));
}

void zb_rack(Body *ball,const zb_ball *m,zb_result *out)
{
    Piece rack[11]={0};
    rack[0]=(Piece){.body=*ball,.count=1};
    int k=1;
    for (int i=0;i<4;i++)
        for (int j=0;j<=i;j++) pin(&rack[k++],i,j);
    bool down[11]={0};
    unsigned count=0;
    for (int step=0;step<1200;step++) {
        for (int i=0;i<=10;i++) {
            Body *b=&rack[i].body;
            b->v.z-=.00981;
            shape(&rack[i],m);
            floor_contact(&rack[i]);
        }
        for (int i=0;i<10;i++)
            for (int j=i+1;j<=10;j++) collide(&rack[i],&rack[j]);
        for (int i=0;i<=10;i++) {
            Body *b=&rack[i].body;
            zb_move(b,.001);
            if (i && !down[i] && (b->rotation.a[2][2]<.7071 || b->p.z<.05)) {
                down[i]=true;
                count++;
                out->mask|=1u<<(i-1);
            }
        }
    }
    out->fallen=count;
    V v=rack[0].body.v;
    out->exit_angle=atan2(v.y,v.x)*180/PI;
}
