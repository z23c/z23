/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmagnet/zmagnet.h"
#include <math.h>
#include <stdint.h>

static const double pi = 3.14159265358979323846;
static const double coupling = 1e-7;

static bool valid(zm_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool put(zm_vec *out, zm_vec v)
{
    if (!out || !valid(v)) return false;
    *out = v;
    return true;
}

static zm_vec add(zm_vec a, zm_vec b)
{
    return (zm_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static zm_vec scale(zm_vec a, double s)
{
    return (zm_vec){a.x*s, a.y*s, a.z*s};
}

static double dot(zm_vec a, zm_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zm_vec cross(zm_vec a, zm_vec b)
{
    return (zm_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static bool unit(zm_vec v, zm_vec *n, double *inverse)
{
    double d = sqrt(dot(v,v));
    if (!(d > 0) || !isfinite(d)) return false;
    *inverse = 1/d;
    *n = scale(v,*inverse);
    return valid(*n);
}

bool zm_dipole(zm_vec moment, zm_vec r, zm_vec *field)
{
    zm_vec n;
    double u;
    if (!unit(r,&n,&u)) return false;
    zm_vec b = add(scale(n,3*dot(moment,n)), scale(moment,-1));
    return put(field,scale(b,coupling*u*u*u));
}

bool zm_pair(zm_vec a, zm_vec b, zm_vec r, zm_vec *force, zm_vec *torque)
{
    zm_vec n, field;
    double u;
    if (!force || !torque || force == torque || !unit(r,&n,&u) ||
        !zm_dipole(a,r,&field)) return false;
    double x = dot(a,n), y = dot(b,n);
    zm_vec f = add(add(scale(a,y),scale(b,x)),scale(n,dot(a,b)-5*x*y));
    f = scale(f,3*coupling*u*u*u*u);
    zm_vec t = cross(b,field);
    if (!valid(f) || !valid(t)) return false;
    *force = f;
    *torque = t;
    return true;
}

static bool segment(zm_segment s, zm_vec p, zm_vec *sum)
{
    zm_vec n;
    double inv;
    if (!unit(add(s.last,scale(s.first,-1)),&n,&inv) ||
        !(s.core >= 0) || !isfinite(s.core)) return false;
    zm_vec r = add(p,scale(s.first,-1));
    zm_vec normal = cross(n,r);
    double h2 = dot(normal,normal)+s.core*s.core;
    double x = dot(n,r), y = dot(n,add(p,scale(s.last,-1)));
    double a = sqrt(x*x+h2), b = sqrt(y*y+h2);
    if (!isfinite(a+b) || a*b == 0) return false;
    double weight;
    if (x*y > 0) {
        /* Rationalize the endpoint difference beyond either end. */
        double den = inv*a*b*(x*b+y*a);
        if (!isfinite(den) || den == 0) return false;
        weight = (x+y)/den;
    } else {
        if (h2 == 0) return false;
        weight = (x/a-y/b)/h2;
    }
    return put(sum,add(*sum,scale(normal,coupling*s.current*weight)));
}

bool zm_filament(const zm_segment *segments, size_t count, size_t capacity,
                 zm_vec point, zm_vec *field)
{
    if (!segments || !field || !count || count > capacity ||
        capacity > SIZE_MAX/sizeof *segments || !valid(point)) return false;
    uintptr_t a = (uintptr_t)segments, b = (uintptr_t)field;
    if (b >= a ? b-a < capacity*sizeof *segments : a-b < sizeof *field) return false;
    zm_vec sum = {0};
    for (size_t i = 0; i < count; ++i)
        if (!segment(segments[i],point,&sum)) return false;
    return put(field,sum);
}

/* Complete elliptic integral with complementary modulus k and
   numerator c cos²(t) + s sin²(t), evaluated by duplication. */
static double cel(double k, double p, double c, double s)
{
    double m = 1, e = k;
    p = sqrt(p);
    s /= p;
    for (int i = 0; i < 32; ++i) {
        double old = c, prev = m;
        c += s/p;
        double g = e/p;
        s = 2*(s+old*g);
        p += g;
        m += k;
        if (fabs(prev-k) <= 1e-10*prev)
            return pi/2*(s+c*m)/(m*(m+p));
        k = 2*sqrt(e);
        e = k*m;
    }
    return NAN;
}

/* Binomial expansion of the angular average and first cosine moment
   when the elliptic terms nearly cancel. */
static zm_vec series(double a, double rho, double z)
{
    double d = hypot(hypot(a,rho),z);
    double t = 2*(a/d)*(rho/d);
    double even = 1, mean = 1, moment = 0;
    for (int i = 0; i < 6; ++i) {
        double odd = even*t*(2*i+1.5)/(2*i+2);
        moment += odd;
        even = odd*t*(2*i+2.5)/(2*i+2);
        mean += even;
    }
    double f = pi/2*(a/d)/d/d;
    return (zm_vec){f*z*moment,0,f*(a*mean-rho*moment)};
}

static zm_vec loop(double a, double rho, double z)
{
    double d = hypot(a+rho,z), k = hypot(a-rho,z)/d;
    if (!(k > 0) || !isfinite(d)) return (zm_vec){NAN,0,0};
    if (k > 0.99) return series(a,rho,z);
    double factor = a/d/d/d;
    double radial = z*cel(k,1,1/(k*k),-1);
    double axial = cel(k,1,(a-rho)/(k*k),a+rho);
    return (zm_vec){factor*radial,0,factor*axial};
}

static zm_vec end_field(double a, double rho, double z)
{
    double d = hypot(a+rho,z), k = hypot(a-rho,z)/d;
    double g = (a-rho)/(a+rho);
    if (!(k > 0) || !isfinite(d)) return (zm_vec){NAN,0,0};
    double radial = a/d*cel(k,1,1,-1);
    double axial = a/(a+rho)*(z/d) *(g == 0 ? cel(k,1,1,1) : cel(k,g*g,1,g));
    return (zm_vec){radial,0,axial};
}

static double axis(double a, double length, double z)
{
    double hi = fabs(z)+length/2, lo = fabs(z)-length/2;
    double u = hypot(a,hi), v = hypot(a,lo);
    if (length == 0) return pi/2*(a/u)*(a/u)/u;
    if (lo <= 0) return pi/2*(hi/u-lo/v)/length;
    /* Rationalized endpoint difference, with length divided out. */
    return pi/2*(a/u)*(a/v)*(hi/u+lo/u)/(hi*(v/u)+lo);
}

/* Near the axis, expand each end in rho using the axial derivatives.
   Return the radial field and the correction to the axial field. */
static zm_vec near_end(double a, double rho, double z)
{
    double d = hypot(a,z), w = z/d, t = rho/d;
    double c = pi/2*(a/d)*(a/d)*t;
    return (zm_vec){c*(-0.5+3*t*t*(5*w*w-1)/16),0,c*0.75*t*w};
}

static zm_vec sheet(double a, double length, double rho, double z)
{
    double hi = z+length/2, lo = z-length/2;
    if ((rho < a || fabs(z) > length/2) && rho <= 1e-4*hypot(a,fabs(z)-length/2)) {
        zm_vec b = add(near_end(a,rho,hi),scale(near_end(a,rho,lo),-1));
        b = scale(b,1/length);
        b.z += axis(a,length,z);
        return b;
    }
    return scale(add(end_field(a,rho,hi),scale(end_field(a,rho,lo),-1)),1/length);
}

bool zm_coil(double a, double length, double current, zm_vec r, zm_vec *field)
{
    if (!(a > 0) || !(length >= 0) || !isfinite(a+length) || !valid(r)) return false;
    double rho = hypot(r.x,r.y);
    double factor = 4*coupling*current;
    zm_vec b;
    if (rho == 0) return put(field,(zm_vec){0,0,factor*axis(a,length,r.z)});
    if (length == 0) {
        b = loop(a,rho,r.z);
    } else if (length <= 1e-4*hypot(a-rho,r.z)) {
        /* Match the second axial moment. The remaining terms start
           at fourth order in length over distance to the ring. */
        double h = length/sqrt(12);
        b = scale(add(loop(a,rho,r.z+h),loop(a,rho,r.z-h)),0.5);
    } else {
        if (rho == a && fabs(r.z) <= length/2) return false;
        b = sheet(a,length,rho,r.z);
    }
    zm_vec direction = rho ? (zm_vec){r.x/rho,r.y/rho,0} : (zm_vec){0};
    return put(field,scale(add(scale(direction,b.x),(zm_vec){0,0,b.z}),factor));
}

bool zm_boris(zm_particle *p, double charge, double mass, double dt,
              zm_vec electric, zm_vec magnetic)
{
    if (!p || !(mass > 0) || !isfinite(mass) || !isfinite(dt)) return false;
    double h = 0.5*dt*(charge/mass);
    zm_vec kick = scale(electric,h), t = scale(magnetic,h);
    double den = 1+dot(t,t);
    if (!isfinite(den)) return false;
    zm_vec v = add(p->velocity,kick);
    zm_vec prime = add(v,cross(v,t));
    zm_vec rotated = add(v,scale(cross(prime,t),2/den));
    zm_vec next = add(rotated,kick);
    zm_vec pos = add(p->position,scale(add(p->velocity,next),0.5*dt));
    if (!valid(next) || !valid(pos)) return false;
    *p = (zm_particle){pos,next};
    return true;
}

static bool drag(zm_vec b, double area, double sigma, double thickness,
                 double *rate, zm_vec *n)
{
    if (!(area >= 0) || !(sigma >= 0) || !(thickness >= 0)) return false;
    double b2 = dot(b,b);
    *rate = b2*area*sigma*thickness;
    if (!isfinite(*rate)) return false;
    *n = b2 ? scale(b,1/sqrt(b2)) : (zm_vec){0};
    return true;
}

bool zm_eddy(zm_vec v, zm_vec b, double area, double sigma, double thickness,
             zm_vec *force)
{
    double rate;
    zm_vec n;
    if (!drag(b,area,sigma,thickness,&rate,&n)) return false;
    return put(force,scale(cross(n,cross(n,v)),rate));
}

bool zm_brake(zm_vec *v, zm_vec b, double area, double sigma, double thickness,
              double mass, double dt)
{
    double rate;
    zm_vec n;
    if (!v || !(mass > 0) || !isfinite(mass) || !(dt >= 0) ||
        !drag(b,area,sigma,thickness,&rate,&n)) return false;
    double x = rate*dt/mass;
    if (!isfinite(x)) return false;
    if (x == 0) return valid(*v);
    double keep = exp(-x);
    zm_vec parallel = scale(n,dot(n,*v));
    return put(v,add(scale(*v,keep),scale(parallel,1-keep)));
}
