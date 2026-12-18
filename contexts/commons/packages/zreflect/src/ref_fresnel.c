// SPDX-License-Identifier: Apache-2.0
#include "zref_internal.h"

static double square(double x) { return x*x; }

static bool reflectance(double value, double *out)
{
    if (!isfinite(value)) return false;
    *out = fmin(1, fmax(0, value));
    return true;
}

bool zref_dielectric(double c, double a, double b, double *out)
{
    if (!out || !zr_unit(c) || !isfinite(a) || !isfinite(b) || a <= 0 || b <= 0)
        return false;
    if (a == b) return reflectance(0, out);
    double ratio = fmin(a,b)/fmax(a,b);
    if (a > b) { a = 1; b = ratio; }
    else { b = 1; a = ratio; }
    double s = a*sqrt((1-c)*(1+c));
    if (s >= b || !ratio) return reflectance(1, out);
    double t = sqrt(1-square(s/b));
    double rs = (a*c-b*t)/(a*c+b*t);
    double rp = (b*c-a*t)/(b*c+a*t);
    return reflectance(.5*(rs*rs+rp*rp), out);
}

bool zref_conductor(double c, double eta, double k, double *out)
{
    if (!out || !zr_unit(c) || !isfinite(eta) || !isfinite(k) || eta <= 0 || k < 0)
        return false;
    if (!k) return zref_dielectric(c, 1, eta, out);
    if (c == 0) return reflectance(1, out);
    // Divide both polarization ratios by the squared index scale.
    double m = fmax(1,fmax(eta,k)), s2 = (1-c)*(1+c);
    double e = eta/m, t = k/m, u = e*e-t*t-s2/m/m;
    double h = hypot(u,2*e*t);
    double root = sqrt(.5*(h+u));
    double v = 2*c*root/m;
    double rs = (h+square(c/m)-v)/(h+square(c/m)+v);
    // At grazing incidence both p terms can otherwise underflow together.
    double d = fmax(c,1/m), x = c/d, y = s2*((1/m)/d);
    double p = x*x*h+y*y, vp = 2*x*y*root;
    return reflectance(.5*rs*(1+(p-vp)/(p+vp)), out);
}

bool zref_metallic(double c, double base, double metal, double r, double *out)
{
    if (!out || !zr_unit(c) || !zr_unit(base) || !zr_unit(metal) || !zr_unit(r))
        return false;
    double f0 = .04*(1-metal)+base*metal;
    return reflectance(f0+(fmax(1-r,f0)-f0)*zr_pow5(1-c), out);
}

// Sample the projected disk of visible normals in stretched view space.
static zref_vec visible(zref_vec v, double alpha, double u, double phi)
{
    double x = sqrt(u)*cos(phi), y = sqrt(u)*sin(phi);
    double s = .5*(1+v.z);
    y = (1-s)*sqrt(fmax(0,1-x*x))+s*y;
    double z = sqrt(fmax(0,1-x*x-y*y));
    return zr_normal((zref_vec){alpha*(z*v.x-y*v.z), alpha*x,
                                fmax(0,z*v.z+y*v.x)});
}

bool zref_brdf(double c, double r, unsigned samples, zref_pair *out)
{
    if (!out || !samples || !zr_unit(c) || !zr_unit(r)) return false;
    if (r*r == 0) {
        double f = zr_pow5(1-c);
        *out = (zref_pair){1-f,f};
        return true;
    }
    double a = r*r;
    zref_vec v = {sqrt(1-c*c),0,c};
    zref_vec stretched = zr_normal((zref_vec){a*v.x,0,c});
    double scale = 0, bias = 0;
    for (unsigned i = 0; i < samples; ++i) {
        zref_vec h = visible(stretched,a,(i+.5)/samples,zr_angle(i));
        double vh = zr_dot(v,h), l = 2*vh*h.z-c;
        if (!isfinite(l)) return false;
        if (l <= 0) continue;
        // The view masking factor cancels the visible-normal density.
        double g = 2*l/(l+hypot(a,sqrt(1-a*a)*l));
        double f = zr_pow5(1-fmin(1,vh));
        scale += g*(1-f);
        bias += g*f;
    }
    *out = (zref_pair){scale/samples,bias/samples};
    return true;
}

bool zref_lut(size_t w, size_t h, unsigned samples, zref_pair *out, size_t capacity)
{
    if (!out || !samples || w < 2 || h < 2 || w > capacity/h ||
        w*h > SIZE_MAX/sizeof(*out)) return false;
    for (size_t y = 0; y < h; ++y)
        for (size_t x = 0; x < w; ++x)
            if (!zref_brdf((double)x/(w-1), (double)y/(h-1), samples, out+y*w+x))
                return false;
    return true;
}
