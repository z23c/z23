/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zfftsea/zfftsea.h"
#include <math.h>

typedef struct {
    sea_vec axis[3], force, torque, omega;
    double width[3], volume, submerged;
    int up;
} integration;

static sea_vec add(sea_vec a, sea_vec b)
{
    return (sea_vec){a.x+b.x,a.y+b.y,a.z+b.z};
}

static sea_vec times(sea_vec a, double t)
{
    return (sea_vec){a.x*t,a.y*t,a.z*t};
}

static sea_vec cross(sea_vec a, sea_vec b)
{
    return (sea_vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}

static double dot(sea_vec a, sea_vec b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

static bool finite_vec(sea_vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static bool normalize(double q[4])
{
    double norm=hypot(hypot(q[0],q[1]),hypot(q[2],q[3]));
    if (!isfinite(norm) || norm==0) return false;
    for (int i=0;i<4;++i) q[i]/=norm;
    return true;
}

static sea_vec rotate(const double q[4], sea_vec v)
{
    sea_vec u={q[1],q[2],q[3]};
    sea_vec t=times(cross(u,v),2);
    return add(add(v,times(t,q[0])),cross(u,t));
}

static bool valid(sea_box b, double dt)
{
    double params[]={b.size.x,b.size.y,b.size.z,b.density,b.water_density,b.gravity,dt};
    for (size_t i=0;i<sizeof params/sizeof *params;++i)
        if (!(params[i]>0) || !isfinite(params[i])) return false;
    return isfinite(b.drag) && b.drag>=0 && isfinite(b.added_mass)
        && b.added_mass>=0 && b.divisions>0 && b.divisions<=256;
}

static bool water_at(sea_water w, sea_vec p, sea_point *s)
{
    if (!w.points) return !w.n && !w.count && w.length==0;
    double x=p.x, y=p.y;
    for (int i=0;i<24;++i) {
        sea_point candidate;
        if (!sea_sample(w.points,w.count,w.n,w.length,x,y,&candidate)) return false;
        double dx=p.x-x-candidate.displacement.x;
        double dy=p.y-y-candidate.displacement.y;
        double error=hypot(dx,dy);
        if (error<=1e-8*(w.length/(double)w.n)) {
            *s=candidate;
            return true;
        }
        x+=dx;
        y+=dy;
    }
    return false;
}

static bool column(integration *r, const sea_body *body, sea_box b,
                   sea_water water, sea_vec offset)
{
    sea_point s={0};
    sea_vec center=add(body->position,offset);
    if (!water_at(water,center,&s)) return false;
    sea_vec axis=r->axis[r->up];
    double h=r->width[r->up];
    double depth=(s.displacement.z-center.z)/fabs(axis.z)+h/2;
    if (depth<=0) return true;
    depth=fmin(h,depth);
    double volume=r->volume*(depth/h)/(b.divisions*b.divisions);
    r->submerged+=volume;
    double mass=b.water_density*volume;
    sea_vec lever=add(offset,times(axis,copysign((h-depth)/2,-axis.z)));
    sea_vec velocity=add(body->velocity,cross(r->omega,lever));
    sea_vec relative=add(s.velocity,times(velocity,-1));
    sea_vec force=times(relative,mass*b.drag);
    force.z+=mass*b.gravity;
    r->force=add(r->force,force);
    r->torque=add(r->torque,cross(lever,force));
    return true;
}

static bool integrate(integration *r, const sea_body *body, sea_box b, sea_water water)
{
    r->axis[0]=rotate(body->q,(sea_vec){1,0,0});
    r->axis[1]=rotate(body->q,(sea_vec){0,1,0});
    r->axis[2]=rotate(body->q,(sea_vec){0,0,1});
    r->omega=rotate(body->q,body->spin);
    for (int i=1;i<3;++i)
        if (fabs(r->axis[i].z)>fabs(r->axis[r->up].z)) r->up=i;
    int a=(r->up+1)%3, d=(r->up+2)%3;
    for (unsigned i=0;i<b.divisions;++i) {
        double x=((i+0.5)/b.divisions-0.5)*r->width[a];
        for (unsigned j=0;j<b.divisions;++j) {
            double y=((j+0.5)/b.divisions-0.5)*r->width[d];
            sea_vec offset=add(times(r->axis[a],x),times(r->axis[d],y));
            if (!column(r,body,b,water,offset)) return false;
        }
    }
    return true;
}

static bool advance(sea_body *s, const integration *r, sea_box b, double dt)
{
    double mass=r->volume*b.density;
    double effective=mass+b.added_mass*b.water_density*r->submerged;
    if (!isfinite(effective) || mass<=0) return false;
    sea_vec force=r->force;
    force.z-=mass*b.gravity;
    s->velocity=add(s->velocity,times(force,dt/effective));
    s->position=add(s->position,times(s->velocity,dt));

    double x=b.size.x*b.size.x, y=b.size.y*b.size.y, z=b.size.z*b.size.z;
    sea_vec inertia=times((sea_vec){y+z,x+z,x+y},effective/12);
    if (!finite_vec(inertia) || fmin(inertia.x,fmin(inertia.y,inertia.z))<=0) return false;
    sea_vec w=s->spin, momentum={w.x*inertia.x,w.y*inertia.y,w.z*inertia.z};
    sea_vec torque={dot(r->torque,r->axis[0]),dot(r->torque,r->axis[1]),
                    dot(r->torque,r->axis[2])};
    sea_vec net=add(torque,cross(momentum,w));
    sea_vec alpha={net.x/inertia.x,net.y/inertia.y,net.z/inertia.z};
    s->spin=add(w,times(alpha,dt));
    sea_vec half=times(s->spin,dt/2), u={s->q[1],s->q[2],s->q[3]};
    sea_vec next=add(u,add(times(half,s->q[0]),cross(u,half)));
    s->q[0]-=dot(u,half);
    s->q[1]=next.x;
    s->q[2]=next.y;
    s->q[3]=next.z;
    return normalize(s->q) && finite_vec(s->position) && finite_vec(s->velocity)
        && finite_vec(s->spin);
}

bool sea_step(sea_body *body, sea_box b, sea_water water, double dt)
{
    if (!body || !valid(b,dt)) return false;
    if (water.points) {
        uintptr_t a=(uintptr_t)body, p=(uintptr_t)water.points;
        if (water.count>SIZE_MAX/sizeof(sea_point)) return false;
        if (a<p ? p-a<sizeof *body : a-p<water.count*sizeof(sea_point)) return false;
    }
    sea_body next=*body;
    if (!finite_vec(next.position) || !finite_vec(next.velocity) ||
        !finite_vec(next.spin) || !normalize(next.q)) return false;
    integration r={.width={b.size.x,b.size.y,b.size.z},.volume=b.size.x*b.size.y*b.size.z};
    if (!integrate(&r,&next,b,water) || !advance(&next,&r,b,dt)) return false;
    *body=next;
    return true;
}
