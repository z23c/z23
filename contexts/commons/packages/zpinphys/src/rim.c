/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static const vec up={0,0,1};

static double elevation(zp_solid p, double a)
{
    return p.cm*cos(a)+p.base*sin(a);
}

static double offset(zp_solid p, double a)
{
    return p.cm*sin(a)-p.base*cos(a);
}

/* Midpoint speed and secant of gravitational potential. The sinc
   factor avoids subtracting nearly equal elevations. */
static double evolve(zp_solid p, double angle, double rate, double h, double inertia)
{
    double delta=h*rate;
    for (int i=0; i<5; ++i) {
        double half=.5*delta;
        double sinc=half==0 ? 1 : sin(half)/half;
        double torque=p.mass*9.80665*offset(p,angle+half)*sinc;
        delta=h*(rate+.5*h*torque/inertia);
    }
    return delta;
}

/* Project planar motion onto a stationary edge, conserving angular
   momentum there. Skew slides and fresh contacts use spatial support. */
bool zp_rock(body *b, const body *old, zp_solid p, double h)
{
    vec tilt=cross(up,old->axis);
    double angle=atan2(norm(tilt),old->axis.z);
    if (angle>.65 || fabs(old->position.z-elevation(p,angle))>1e-10) return false;
    if (norm(sub(old->angular_momentum,b->angular_momentum))>1e-12) return false;
    if (angle==0)
        tilt=add(old->angular_momentum,mul(cross(up,old->velocity),p.cm*p.mass));
    if (norm(tilt)<1e-14) return false;
    vec pivot=mul(tilt,1/norm(tilt)), forward=cross(pivot,up);
    if (norm(cross(pivot,old->angular_momentum))>1e-12 ||
        fabs(dot(pivot,old->velocity))>1e-12) return false;
    double x=offset(p,angle), z=elevation(p,angle);
    double inertia=p.transverse+p.mass*(x*x+z*z);
    double rate=(dot(pivot,old->angular_momentum)+
        p.mass*(z*dot(forward,old->velocity)-x*old->velocity.z))/inertia;
    if (old->velocity.z> -x*rate+1e-9) return false;
    double delta=evolve(p,angle,rate,h,inertia);
    rate=2*delta/h-rate;
    double a=angle+delta;
    if (a<=0) { a=0; rate=0; }
    if (a>zp_critical(p)) b->fallen=true;
    b->axis=add(mul(up,cos(a)),mul(forward,sin(a)));
    b->meridian=zp_rotate(old->meridian,pivot,a-angle);
    b->position=add(old->position,mul(forward,offset(p,a)-x));
    b->position.z=elevation(p,a);
    b->velocity=add(mul(forward,rate*b->position.z),mul(up,-rate*offset(p,a)));
    b->angular_momentum=mul(pivot,rate*p.transverse);
    return true;
}
