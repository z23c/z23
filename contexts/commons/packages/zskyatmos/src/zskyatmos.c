/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskyatmos/zskyatmos.h"
#include <math.h>
#include <stdint.h>

static const double radius = 6360, top = 6460, pi = 3.141592653589793;
enum { ready = 0x534b59 };
typedef struct { double start, length; bool ground; } chord;
typedef struct { zsky_rgb extinction, scattering, phase; } medium;

static double square(double x) { return x*x; }

static double horizon(double r)
{
    return -sqrt((r-radius)*(r+radius))/r;
}

static chord clip(double r, double mu, double limit)
{
    double b = r*mu, d = b*b + (top-r)*(top+r);
    if (d <= 0) return (chord){0};
    double start = fmax(0, -b-sqrt(d)), end = -b+sqrt(d);
    bool hit = mu < horizon(r);
    if (hit) {
        double h = (r-radius)*(r+radius);
        end = h/(-b+sqrt(fmax(0, b*b-h)));
    }
    return (chord){start, fmax(0, fmin(end, limit)-start), hit && end <= limit};
}

static double radial(double r, double mu, double t)
{
    return fmax(radius, sqrt(r*r + t*(2*r*mu+t)));
}

static medium sample(double r, double cosine)
{
    static const double blue[] = {0.005802, 0.013558, 0.033100};
    static const double ozone[] = {0.000650, 0.001881, 0.000085};
    double h = r-radius, air = exp(-h/8), dust = exp(-h/1.2);
    double band = fmax(0, 1-fabs(h-25)/15);
    double ray = 3*(1+cosine*cosine)/(16*pi);
    double g = 0.8, mie = (1-g*g)/(4*pi*pow(1+g*g-2*g*cosine, 1.5));
    medium m;
    for (int i=0; i<3; ++i) {
        double a = air*blue[i], s = dust*0.003996;
        m.scattering.c[i] = a+s;
        m.extinction.c[i] = a+dust*0.004440+band*ozone[i];
        m.phase.c[i] = a*ray+s*mie;
    }
    return m;
}

/* Two Gauss points per interval, with shorter intervals on steep paths. */
static zsky_rgb attenuation(double r, double mu, chord path)
{
    zsky_rgb depth = {0};
    int n = 128+(int)(path.length/4);
    double step = path.length/n;
    for (int k=0; k<n; ++k) {
        for (int sign=-1; sign<=1; sign+=2) {
            double t = path.start+(k+0.5+sign*0.2886751345948129)*step;
            medium m = sample(radial(r,mu,t),0);
            for (int i=0; i<3; ++i) depth.c[i] += m.extinction.c[i]*step/2;
        }
    }
    for (int i=0; i<3; ++i) depth.c[i] = exp(-depth.c[i]);
    return depth;
}

static double bound(double u)
{
    return fmin(1,fmax(0,u));
}

static zsky_rgb lerp(zsky_rgb a, zsky_rgb b, double f)
{
    for (int i=0; i<3; ++i) a.c[i] += f*(b.c[i]-a.c[i]);
    return a;
}

static zsky_rgb lookup(const zsky_rgb *a, const zsky_rgb *b, double x, int last, double f)
{
    int j = (int)fmin(x,last-1);
    return lerp(lerp(a[j],a[j+1],x-j),lerp(b[j],b[j+1],x-j),f);
}

static zsky_rgb sunlight(const zsky_tables *table, double r, double mu)
{
    double edge = horizon(r);
    if (r >= top && mu >= 0) return (zsky_rgb){{1,1,1}};
    if (mu < edge) return (zsky_rgb){0};
    double y = 64*sqrt(bound((r-radius)/100));
    double x = 128*sqrt(bound((mu-edge)/(1-edge)));
    int i = (int)fmin(63,y);
    return lookup(table->trans[i],table->trans[i+1],x,128,y-i);
}

static zsky_rgb diffuse(const zsky_tables *table, double r, double mu)
{
    double y = 24*sqrt(bound((r-radius)/100));
    double x = 20+20*copysign(sqrt(bound(fabs(mu))),mu);
    int i = (int)fmin(23,y);
    return lookup(table->psi[i],table->psi[i+1],x,40,y-i);
}

typedef struct { zsky_rgb light, through, feedback; } integral;

static integral march(const zsky_tables *table, double r, double mu, double sun,
                      double angle, chord path, int count, bool multiple)
{
    integral v = {.through={{1,1,1}}};
    if (path.length == 0) return v;
    double step = path.length/count;
    for (int k=0; k<count; ++k) {
        double t = path.start+(k+0.5)*step;
        double p = radial(r,mu,t), local = (r*sun+t*angle)/p;
        zsky_rgb direct = sunlight(table,p,local);
        zsky_rgb ambient = multiple ? diffuse(table,p,local) : (zsky_rgb){0};
        medium m = sample(p,angle);
        for (int i=0; i<3; ++i) {
            double tau = step*m.extinction.c[i];
            double w = v.through.c[i]*(-expm1(-tau))/m.extinction.c[i];
            v.light.c[i] += w*(direct.c[i]*m.phase.c[i]+ambient.c[i]*m.scattering.c[i]);
            v.feedback.c[i] += w*m.scattering.c[i];
            v.through.c[i] *= exp(-tau);
        }
    }
    return v;
}

/* Average incident single scattering and the response to unit isotropic light. */
static zsky_rgb series(const zsky_tables *table, double r, double sun)
{
    zsky_rgb second = {0}, feedback = {0};
    for (int k=0; k<32; ++k) {
        double mu = (k+0.5)/16-1;
        double angle = mu*sun+sqrt((1-mu*mu)*(1-sun*sun))*cos(k*2.399963229728653);
        chord path = clip(r,mu,3000);
        integral v = march(table,r,mu,sun,angle,path,48,false);
        for (int i=0; i<3; ++i) {
            second.c[i] += v.light.c[i]/32;
            feedback.c[i] += v.feedback.c[i]/32;
        }
    }
    for (int i=0; i<3; ++i) second.c[i] /= 1-feedback.c[i];
    return second;
}

bool zsky_build(zsky_tables *table, size_t bytes)
{
    if (!table || bytes < sizeof *table) return false;
    table->ready = 0;
    for (int i=0; i<=64; ++i) {
        double r = radius+100*square(i/64.0), edge = horizon(r);
        for (int j=0; j<=128; ++j) {
            double mu = edge+(1-edge)*square(j/128.0);
            table->trans[i][j] = attenuation(r,mu,clip(r,mu,3000));
        }
    }
    for (int i=0; i<=24; ++i) {
        double r = radius+100*square(i/24.0);
        for (int j=-20; j<=20; ++j)
            table->psi[i][20+j] = series(table,r,copysign(square(j/20.0),j));
    }
    table->ready = ready;
    return true;
}

static bool valid(double altitude, double mu)
{
    return altitude >= 0 && altitude <= 1e8 && fabs(mu) <= 1;
}

static bool separate(const zsky_tables *table, const void *out, size_t size)
{
    uintptr_t a = (uintptr_t)table, b = (uintptr_t)out;
    return table && out && table->ready == ready &&
           (a <= b ? b-a >= sizeof *table : a-b >= size);
}

bool zsky_sun(const zsky_tables *table, double altitude, double mu, zsky_rgb *out)
{
    if (!valid(altitude,mu) || !separate(table,out,sizeof *out)) return false;
    double r = radius+altitude/1000;
    if (r <= top) *out = sunlight(table,r,mu);
    else {
        chord path = clip(r,mu,2e5);
        *out = path.ground ? (zsky_rgb){0} : attenuation(r,mu,path);
    }
    return true;
}

bool zsky_segment(double altitude, double mu, double distance, zsky_rgb *out)
{
    if (!out || !valid(altitude,mu) || !(distance >= 0 && distance <= 2e8)) return false;
    double r = radius+altitude/1000;
    *out = attenuation(r,mu,clip(r,mu,distance/1000));
    return true;
}

static bool normalize(zsky_vec *v)
{
    double n = hypot(hypot(v->x,v->y),v->z);
    if (!isfinite(n) || n < 1e-150) return false;
    v->x /= n;
    v->y /= n;
    v->z /= n;
    return true;
}

bool zsky_view(const zsky_tables *table, double altitude, zsky_vec view,
               zsky_vec sun, double distance, bool multiple, zsky_result *out)
{
    if (!separate(table,out,sizeof *out) || !valid(altitude,0) ||
        !(distance >= 0 && distance <= 2e8) || !normalize(&view) || !normalize(&sun))
        return false;
    double r = radius+altitude/1000;
    double angle = view.x*sun.x+view.y*sun.y+view.z*sun.z;
    chord path = clip(r,view.z,distance/1000);
    integral v = march(table,r,view.z,sun.z,angle,path,256,multiple);
    *out = (zsky_result){v.light,v.through,path.length*1000,path.ground};
    return true;
}
