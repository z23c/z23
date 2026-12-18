/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static const vec up={0,0,1};
static const double gravity=9.80665;

static bool valid_body(const body *b)
{
    return b->mass>=.01 && b->mass<=100 && b->axial>1e-6 && b->axial<10 &&
        b->transverse>1e-6 && b->transverse<10 &&
        fabs(norm(b->axis)-1)<1e-8 && fabs(norm(b->meridian)-1)<1e-8 &&
        fabs(dot(b->axis,b->meridian))<1e-8 && norm(b->position)<1e5 &&
        norm(b->velocity)<500 && norm(b->angular_momentum)<1000 && norm(omega(b))<5000;
}

static bool audit_ok(zp_audit a)
{
    return a.linear_error>=0 && a.angular_error>=0 && a.energy_gain>=0 &&
        isfinite(a.linear_error+a.angular_error+a.energy_gain) &&
        fabs(a.dissipated)<1e20 && a.ball_hits<UINT64_MAX-65536 &&
        a.pin_hits<UINT64_MAX-65536 && a.wall_hits<UINT64_MAX-65536;
}

static bool valid(const zp_deck *d)
{
    if (!d || !audit_ok(d->audit) || !(d->time>=0 && d->time<1000)) return false;
    zp_solid s;
    if (!zp_tenpin(&s) || s.mass!=d->pin.mass || s.cm!=d->pin.cm ||
        s.axial!=d->pin.axial || s.transverse!=d->pin.transverse || s.base!=d->pin.base)
        return false;
    for (unsigned i=0; i<=ZP_BALL; ++i)
        if (!valid_body(d->body+i)) return false;
    return true;
}

bool zp_setup(zp_deck *d, double spacing, double mass, double offset, vec v)
{
    if (!d || spacing!=ZP_SPACING || !(fabs(offset)<=WALL-BALL_RADIUS)) return false;
    zp_deck next={0};
    if (!zp_tenpin(&next.pin)) return false;
    zp_solid s=next.pin;
    unsigned i=0;
    for (int row=0; row<4; ++row)
        for (int col=0; col<=row; ++col) {
            vec p={spacing*(col-.5*row),spacing*sqrt(.75)*row,s.cm};
            next.body[i++]=(body){p,{0,0,0},up,{1,0,0},{0,0,0},s.mass,s.axial,s.transverse,false};
        }
    double inertia=.4*mass*BALL_RADIUS*BALL_RADIUS;
    next.body[ZP_BALL]=(body){{offset,-.6,BALL_RADIUS},v,up,{1,0,0},{0,0,0},
                             mass,inertia,inertia,false};
    if (!valid(&next)) return false;
    *d=next;
    return true;
}

bool zp_impulse(zp_deck *d, unsigned index, vec arm, vec j)
{
    if (!valid(d) || index>ZP_BALL || !(norm(arm)<=1 && norm(j)<1000)) return false;
    body b=d->body[index];
    kick(&b,arm,j);
    if (!valid_body(&b)) return false;
    d->body[index]=b;
    return true;
}

vec zp_rotate(vec x, vec n, double angle)
{
    double c=cos(angle);
    return add(add(mul(x,c),mul(cross(n,x),sin(angle))),mul(n,(1-c)*dot(n,x)));
}

/* Torque-free symmetric top. Precess about fixed world momentum and
   advance the material meridian by the residual spin about the axis. */
void zp_drift(body *b, double h)
{
    b->position=add(b->position,mul(b->velocity,h));
    vec l=b->angular_momentum;
    double size=norm(l);
    if (size<1e-15 || h==0) return;
    vec n=mul(l,1/size);
    double spin=h*dot(l,b->axis)*(1/b->axial-1/b->transverse);
    vec m=zp_rotate(b->meridian,b->axis,spin);
    b->axis=zp_rotate(b->axis,n,h*size/b->transverse);
    b->meridian=zp_rotate(m,n,h*size/b->transverse);
}

static void upright(body *b)
{
    b->axis=up;
    b->meridian.z=0;
    b->meridian=mul(b->meridian,1/norm(b->meridian));
    b->angular_momentum.x=0;
    b->angular_momentum.y=0;
}

static void rim(body *b, zp_solid s, double h, vec previous)
{
    vec tilt=cross(up,b->axis);
    double sine=norm(tilt);
    double lever=s.base*b->axis.z-s.cm*sine;
    if (lever<=0) b->fallen=true;
    if (sine<1e-13 || dot(tilt,cross(up,previous))<0) {
        upright(b);
        b->position.z=s.cm;
        b->velocity.z=0;
        return;
    }
    vec pivot=mul(tilt,1/sine);
    double inertia=b->transverse+b->mass*(s.cm*s.cm+s.base*s.base);
    double accel=-gravity*b->mass*lever/inertia;
    b->angular_momentum=add(b->angular_momentum,mul(pivot,h*b->transverse*accel));
    b->position.z=s.cm*b->axis.z+s.base*sine;
    b->velocity.z=lever*dot(omega(b),pivot);
}

static void support(body *b, zp_solid s, double h, vec previous)
{
    double sine=norm(cross(up,b->axis));
    double z=s.cm*b->axis.z+s.base*sine;
    if (b->axis.z<cos(zp_critical(s))) b->fallen=true;
    bool on_rim=b->axis.z>.45 && z>=zp_floor(b,s.cm);
    if (!on_rim) z=zp_floor(b,s.cm);
    if (b->position.z>z+1e-6) return;
    if (on_rim) rim(b,s,h,previous);
    else {
        b->position.z=z;
        b->velocity.z=fmax(0,-.18*b->velocity.z);
        b->angular_momentum=mul(b->angular_momentum,exp(-5*h));
    }
    double speed=hypot(b->velocity.x,b->velocity.y);
    double factor=speed>0 ? fmax(0,1-.22*gravity*h/speed) : 0;
    b->velocity.x*=factor;
    b->velocity.y*=factor;
}

static bool advance(zp_deck *d, double h)
{
    body previous[10];
    for (int i=0; i<10; ++i) previous[i]=d->body[i];
    for (int i=0; i<=ZP_BALL; ++i) d->body[i].velocity.z-=gravity*h;
    if (!zp_contacts(d,h)) return false;
    for (int i=0; i<10; ++i)
        if (!zp_rock(d->body+i,previous+i,d->pin,h))
            support(d->body+i,d->pin,h,previous[i].axis);
    body *ball=d->body+ZP_BALL;
    if (ball->position.z<BALL_RADIUS) {
        ball->position.z=BALL_RADIUS;
        ball->velocity.z=fmax(0,ball->velocity.z);
    }
    return true;
}

bool zp_step(zp_deck *d, double dt)
{
    if (!valid(d) || !(dt>=1e-8 && dt<=.1) || d->time+dt==d->time) return false;
    zp_deck next=*d;
    unsigned n=(unsigned)ceil(dt/.0005);
    for (unsigned i=0; i<n; ++i) if (!advance(&next,dt/n)) return false;
    next.time+=dt;
    if (!valid(&next)) return false;
    *d=next;
    return true;
}

unsigned zp_standing(const zp_deck *d)
{
    if (!d) return 0;
    unsigned mask=0;
    for (unsigned i=0; i<10; ++i)
        if (!d->body[i].fallen) mask|=1u<<i;
    return mask;
}

static uint64_t mix(uint64_t h, double x)
{
    uint64_t bits=0;
    static_assert(sizeof x==sizeof bits);
    memcpy(&bits,&x,sizeof bits);
    return (h^bits)*UINT64_C(1099511628211);
}

static uint64_t vector_hash(uint64_t h, vec v)
{
    return mix(mix(mix(h,v.x),v.y),v.z);
}

uint64_t zp_digest(const zp_deck *d)
{
    if (!valid(d)) return 0;
    uint64_t h=mix(UINT64_C(14695981039346656037),d->time);
    for (int i=0; i<=ZP_BALL; ++i) {
        const body *b=d->body+i;
        h=vector_hash(vector_hash(h,b->position),b->velocity);
        h=vector_hash(vector_hash(h,b->axis),b->meridian);
        h=vector_hash(h,b->angular_momentum);
        h=mix(mix(mix(h,b->mass),b->axial),b->transverse);
    }
    zp_audit a=d->audit;
    h=mix(mix(mix(mix(h,a.linear_error),a.angular_error),a.energy_gain),a.dissipated);
    h=mix(h^a.ball_hits,0);
    h=mix(h^a.pin_hits,0);
    return mix(h^a.wall_hits,0)^zp_standing(d);
}
