/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcp_internal.h"
#include <float.h>
#include <math.h>

typedef zcarpaint_vec vec;
typedef zcarpaint_rgb rgb;
typedef zcarpaint_material material;
static const double pi = 3.14159265358979323846;

static bool valid(const material *p)
{
    return zcp_unit(p->color.r) && zcp_unit(p->color.g) && zcp_unit(p->color.b)
        && zcp_unit(p->metallic) && zcp_unit(p->flake_weight) && zcp_unit(p->flake_spread)
        && zcp_unit(p->clearcoat) && zcp_unit(p->roughness) && zcp_unit(p->coat_roughness)
        && zcp_unit(p->flake_roughness) && p->coat_ior >= 1 && p->coat_ior <= 3;
}

static bool optical_depth(double s, double d)
{
    return s >= 0 && isfinite(s) && d >= 0 && isfinite(d)
        && (d <= 1 || s <= DBL_MAX / d);
}

bool zcp_valid_depth(rgb s, double thickness)
{
    return optical_depth(s.r,thickness) && optical_depth(s.g,thickness)
        && optical_depth(s.b,thickness);
}

static double dot(vec a, vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

bool zcp_normalize(vec *v)
{
    if (!isfinite(v->x) || !isfinite(v->y) || !isfinite(v->z) || v->z <= 0)
        return false;
    double m = fmax(v->z, fmax(fabs(v->x), fabs(v->y)));
    vec a = {v->x/m, v->y/m, v->z/m};
    double len = sqrt(dot(a, a));
    *v = (vec){a.x/len, a.y/len, a.z/len};
    return v->z > 0;
}


static vec flake(const material *p)
{
    uint64_t bits = zcp_hash(p->seed);
    double phi = 2*pi*(bits >> 32)*0x1p-32;
    double radius = p->flake_spread * sqrt((uint32_t)bits * 0x1p-32);
    vec n = {radius*cos(phi), radius*sin(phi), 1};
    zcp_normalize(&n);
    return n;
}

static double square(double x)
{
    return x*x;
}

/* Smith G1 divided by the projected cosine, with the tilted frame
   restricted to the projected area available on the surface. */
static double visibility(double local, double surface, double a2)
{
    double area = local < surface ? local/surface : 1;
    return 2*area/(local + sqrt(a2 + (1-a2)*local*local));
}

static double ggx(vec i, vec o, vec h, vec n, double roughness)
{
    double ci = dot(i,n), co = dot(o,n);
    if (ci <= 0 || co <= 0)
        return 0;
    double a2 = square(fmax(0.01, roughness));
    double nh = fmin(1, dot(n,h));
    double d = a2/(pi*square((1-nh*nh) + a2*nh*nh));
    return d*0.25*(visibility(ci,i.z,a2)*visibility(co,o.z,a2));
}

static vec halfway(vec i, vec o)
{
    vec h = {i.x+o.x, i.y+o.y, i.z+o.z};
    zcp_normalize(&h);
    return h;
}

static double pigment(double c, double diffuse, double metal, double edge)
{
    return c*diffuse + (c + (1-c)*edge)*metal;
}

static rgb base(const material *p, vec i, vec o)
{
    vec h = halfway(i,o);
    double x = 1 - fmin(1, 0.5*(dot(i,h)+dot(o,h)));
    double edge = square(square(x))*x;
    double w = p->flake_weight;
    double broad = ggx(i,o,h,(vec){0,0,1},p->roughness);
    double spark = ggx(i,o,h,flake(p),p->flake_roughness);
    double diffuse = (1-w)*(1-p->metallic)/pi;
    double metal = (1-w)*p->metallic*broad + w*spark;
    return (rgb){pigment(p->color.r,diffuse,metal,edge),
                 pigment(p->color.g,diffuse,metal,edge),
                 pigment(p->color.b,diffuse,metal,edge)};
}

static vec refract(vec v, double eta)
{
    if (eta == 1)
        return v;
    return (vec){v.x/eta, v.y/eta, sqrt((eta-1)*(eta+1)+v.z*v.z)/eta};
}

static double fresnel(double c, double t, double eta)
{
    if (eta == 1)
        return 0;
    double s = (c-eta*t)/(c+eta*t);
    double p = (eta*c-t)/(eta*c+t);
    return 0.5*(s*s+p*p);
}

static double absorb(double sigma, double thickness, double path)
{
    double tau = sigma*thickness;
    return tau > 750/path ? 0 : exp(-tau*path);
}

static rgb coated(const material *p, vec i, vec o)
{
    double eta = p->coat_ior;
    vec a = refract(i,eta), b = refract(o,eta);
    double fi = fresnel(i.z,a.z,eta), fo = fresnel(o.z,b.z,eta);
    double top = fmin(fi,fo)*ggx(i,o,halfway(i,o),(vec){0,0,1},p->coat_roughness);
    double through = (1-fi)*(1-fo)/(eta*eta);
    double path = 1/a.z + 1/b.z;
    rgb c = base(p,a,b), s = p->sigma_a;
    return (rgb){top + through*c.r*absorb(s.r,p->thickness,path),
                 top + through*c.g*absorb(s.g,p->thickness,path),
                 top + through*c.b*absorb(s.b,p->thickness,path)};
}

bool zcarpaint_eval(const material *p, vec i, vec o, rgb *out)
{
    if (!p || !out || !valid(p) || !zcp_normalize(&i) || !zcp_normalize(&o))
        return false;
    if (!zcp_valid_depth(p->sigma_a,p->thickness))
        return false;
    rgb c = base(p,i,o);
    double w = p->clearcoat;
    if (w > 0) {
        if (fmin(i.z,o.z) < 4*DBL_MIN)
            return false;
        rgb d = coated(p,i,o);
        c = (rgb){(1-w)*c.r+w*d.r, (1-w)*c.g+w*d.g, (1-w)*c.b+w*d.b};
    }
    *out = c;
    return true;
}

static double coat_fresnel(double eta, double mu)
{
    if (eta == 1)
        return 0;
    double f0 = square((eta-1)/(eta+1));
    double edge = 1-mu;
    return f0 + (1-f0)*square(square(edge))*edge;
}

bool zcp_clearcoat_fresnel(double eta, double mu, double *out)
{
    if (!out || !(eta >= 1 && eta <= 3) || !zcp_unit(mu))
        return false;
    *out = coat_fresnel(eta,mu);
    return true;
}

static rgb blend(rgb a, rgb b, double w)
{
    return (rgb){(1-w)*a.r+w*b.r, (1-w)*a.g+w*b.g, (1-w)*a.b+w*b.b};
}

static rgb spatial_base(const zcp_material *p, const zcp_flake *flake,
                        vec i, vec o, rgb color)
{
    const vec up = {0,0,1};
    vec h = halfway(i,o);
    double x = 1-fmin(1,0.5*(dot(i,h)+dot(o,h)));
    double edge = square(square(x))*x;
    double resolved = p->flake_weight*flake->attenuation*flake->coverage;
    /* The radial coverage kernel has unit-cell integral pi/48. */
    double filtered = p->flake_weight*(1-flake->attenuation)*(pi/48);
    double remaining = 1-resolved-filtered;
    double broad = ggx(i,o,h,up,p->roughness);
    double spark = ggx(i,o,h,flake->normal,p->flake_roughness);
    double mean_alpha = fmin(1,hypot(p->flake_roughness,0.5*p->flake_spread));
    double mean = ggx(i,o,h,up,mean_alpha);
    double diffuse = remaining*(1-p->metallic)/pi;
    double metal = remaining*p->metallic*broad + resolved*spark + filtered*mean;
    return (rgb){pigment(color.r,diffuse,metal,edge),
                 pigment(color.g,diffuse,metal,edge),
                 pigment(color.b,diffuse,metal,edge)};
}

static vec peel_normal(const zcp_material *p, const zcp_surface *s)
{
    double u = 2*pi*fmod(s->u,1);
    double v = 2*pi*fmod(s->v,1);
    double radius = 8*fmin(s->footprint,1e12);
    double slope = p->orange_peel/(1+radius*radius);
    /* Two crossed ripple frequencies give low frequency, smooth slope variation. */
    return zcp_slope_normal(slope*sin(7*u+3*v)*cos(2*v),
                            slope*sin(3*u-5*v)*cos(2*u));
}

static rgb spatial_coat(const zcp_material *p, const zcp_surface *s,
                        const zcp_flake *flake, rgb color)
{
    vec i = s->wi, o = s->wo;
    double eta = p->coat_ior;
    double fi = coat_fresnel(eta,i.z), fo = coat_fresnel(eta,o.z);
    double top = fmin(fi,fo)*ggx(i,o,halfway(i,o),peel_normal(p,s),p->coat_roughness);
    double through = (1-fi)*(1-fo)/(eta*eta);
    vec a = refract(i,eta), b = refract(o,eta);
    double path = 1/a.z + 1/b.z;
    rgb basecoat = spatial_base(p,flake,a,b,color), sigma = p->sigma_a;
    return (rgb){top + through*basecoat.r*absorb(sigma.r,p->thickness,path),
                 top + through*basecoat.g*absorb(sigma.g,p->thickness,path),
                 top + through*basecoat.b*absorb(sigma.b,p->thickness,path)};
}

rgb zcp_layers(const zcp_material *p, const zcp_surface *s, const zcp_flake *flake)
{
    /* A symmetric angular term gives view-dependent flop with a reciprocal BRDF. */
    double x = 1-sqrt(s->wi.z*s->wo.z);
    rgb color = blend(p->color_facing,p->color_grazing,x*x*(3-2*x));
    if (p->clearcoat == 0)
        return spatial_base(p,flake,s->wi,s->wo,color);
    rgb coated_color = spatial_coat(p,s,flake,color);
    if (p->clearcoat == 1)
        return coated_color;
    return blend(spatial_base(p,flake,s->wi,s->wo,color),coated_color,p->clearcoat);
}
