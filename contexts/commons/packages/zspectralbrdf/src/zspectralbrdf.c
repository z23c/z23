/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspectralbrdf/zspectralbrdf.h"
#include "cie.h"
#include <math.h>

static bool visible(double nm)
{
    return nm >= 380 && nm <= 780;
}

static double channel(double nm, int k)
{
    double t = nm - 380;
    int i = (int)t;
    if (i == 400) return cie[i][k];
    return cie[i][k] + (t - i) * (cie[i+1][k] - cie[i][k]);
}

bool zsb_observer(double nm, zsb_vec *xyz)
{
    if (!xyz || !visible(nm)) return false;
    *xyz = (zsb_vec){channel(nm, 0), channel(nm, 1), channel(nm, 2)};
    return true;
}

double zsb_d65(double nm)
{
    return visible(nm) ? channel(nm, 3) / 10567.053172823271 : NAN;
}

double zsb_planck(double nm, double kelvin)
{
    if (!(nm > 0 && kelvin > 0 && isfinite(nm) && isfinite(kelvin))) return NAN;
    const double h = 6.62607015e-34, c = 299792458, k = 1.380649e-23;
    double log_x = log(h*c/k*1e9) - log(nm) - log(kelvin);
    double x = exp(log_x);
    double log_b = log(2*h*c*c*1e36) - 5*log(nm)
                 - (log_x < -36 ? log_x : x > 50 ? x : log(expm1(x)));
    double b = exp(log_b);
    return isfinite(b) ? b : NAN;
}

static bool finite3(zsb_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static double width(int i)
{
    return i == 0 || i == 400 ? 0.5 : 1;
}

static void accumulate(zsb_vec *sum, zsb_vec v, double scale)
{
    sum->x += scale*v.x;
    sum->y += scale*v.y;
    sum->z += scale*v.z;
}

bool zsb_xyz(const double *power, size_t count, zsb_vec *xyz)
{
    if (!power || !xyz || count < ZSB_COUNT) return false;
    zsb_vec sum = {0};
    for (int i = 0; i < ZSB_COUNT; ++i) {
        zsb_vec v = {cie[i][0], cie[i][1], cie[i][2]};
        accumulate(&sum, v, width(i)*power[i]);
    }
    if (!finite3(sum)) return false;
    *xyz = sum;
    return true;
}

zsb_vec zsb_srgb(zsb_vec v)
{
    return (zsb_vec){
         3.240969941904522*v.x - 1.537383177570094*v.y - 0.498610760293003*v.z,
        -0.969243636280880*v.x + 1.875967501507720*v.y + 0.041555057407176*v.z,
         0.055630079696994*v.x - 0.203976958888977*v.y + 1.056971514242878*v.z};
}

zsb_vec zsb_rec2020(zsb_vec v)
{
    return (zsb_vec){
         1.716651187971268*v.x - 0.355670783776392*v.y - 0.253366281373660*v.z,
        -0.666684351832489*v.x + 1.616481236634939*v.y + 0.015768545813911*v.z,
         0.017639857445311*v.x - 0.042770613257809*v.y + 0.942103121235474*v.z};
}

bool zsb_hero(double u, const double pdf[4], zsb_packet *packet)
{
    if (!packet || !pdf || !(u >= 0 && u < 1)) return false;
    zsb_packet p;
    double max_pdf = 0, total = 0;
    for (int i = 0; i < 4; ++i) {
        if (!(pdf[i] >= 0 && isfinite(pdf[i]))) return false;
        max_pdf = fmax(max_pdf, pdf[i]);
    }
    if (max_pdf == 0) return false;
    for (int i = 0; i < 4; ++i) {
        double t = 400*u + 100*i;
        p.nm[i] = 380 + (t >= 400 ? t - 400 : t);
        p.weight[i] = pdf[i]/max_pdf;
        total += p.weight[i];
    }
    for (int i = 0; i < 4; ++i) p.weight[i] /= total;
    *packet = p;
    return true;
}

bool zsb_estimate(const zsb_packet *packet, const double power[4], zsb_vec *xyz)
{
    if (!packet || !power || !xyz) return false;
    zsb_vec sum = {0};
    double total = 0;
    for (int i = 0; i < 4; ++i) {
        zsb_vec v;
        double w = packet->weight[i];
        if (!(w >= 0 && w <= 1) || !zsb_observer(packet->nm[i], &v)) return false;
        accumulate(&sum, v, 400*w*power[i]);
        total += w;
    }
    if (!finite3(sum) || fabs(total-1) > 1e-14) return false;
    *xyz = sum;
    return true;
}

static double sigmoid(double p)
{
    return 0.5 + 0.5*(p/hypot(1, p));
}

double zsb_eval(zsb_curve curve, double nm)
{
    if (!visible(nm)) return NAN;
    double t = (nm-580)/100;
    double p = (curve.a*t + curve.b)*t + curve.c;
    return isfinite(p) ? sigmoid(p) : NAN;
}

static double dot(zsb_vec a, zsb_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zsb_vec cross(zsb_vec a, zsb_vec b)
{
    return (zsb_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

/* Integrate the residual and its three derivative columns together. */
static double residual(zsb_curve curve, zsb_vec target, zsb_curve *step)
{
    zsb_vec err = {-target.x, -target.y, -target.z};
    zsb_vec a = {0}, b = {0}, c = {0};
    for (int i = 0; i < ZSB_COUNT; ++i) {
        double t = (i-200)/100.0;
        double p = (curve.a*t + curve.b)*t + curve.c;
        double h = hypot(1, p);
        double w = width(i)*zsb_d65(i+380);
        zsb_vec v = zsb_srgb((zsb_vec){cie[i][0], cie[i][1], cie[i][2]});
        accumulate(&err, v, w*(0.5 + 0.5*(p/h)));
        double d = w*0.5/(h*h*h);
        accumulate(&a, v, d*t*t);
        accumulate(&b, v, d*t);
        accumulate(&c, v, d);
    }
    if (step) {
        double det = dot(a, cross(b,c));
        if (det == 0) return INFINITY;
        *step = (zsb_curve){dot(err,cross(b,c))/det, dot(err,cross(c,a))/det,
                            dot(err,cross(a,b))/det};
    }
    return dot(err, err);
}

static bool unit(double x)
{
    return x >= 0 && x <= 1;
}

static double inverse_sigmoid(double x)
{
    if (x == 0) return -1e10;
    if (x == 1) return 1e10;
    return (x-0.5)/sqrt(x*(1-x));
}

bool zsb_fit(zsb_vec rgb, zsb_curve *curve)
{
    if (!curve || !unit(rgb.x) || !unit(rgb.y) || !unit(rgb.z)) return false;
    zsb_curve current = {0};
    if (rgb.x == rgb.y && rgb.y == rgb.z) {
        current.c = inverse_sigmoid(rgb.x);
        *curve = current;
        return true;
    }
    /* Linear RGB of a perfect diffuser on this finite D65 grid. */
    rgb.x *= 1.000112362822223;
    rgb.y *= 1.0000161413596622;
    rgb.z *= 0.99950913731606073;
    for (int iter = 0; iter < 40; ++iter) {
        zsb_curve step;
        double error = residual(current, rgb, &step);
        if (!isfinite(error)) return false;
        if (error < 1e-18 || (iter >= 20 && error < 1e-8)) {
            *curve = current;
            return true;
        }
        for (double scale = 1; scale >= 0x1p-16; scale *= 0.5) {
            zsb_curve next = {current.a-scale*step.a, current.b-scale*step.b,
                              current.c-scale*step.c};
            if (residual(next, rgb, NULL) < error) {
                current = next;
                break;
            }
        }
    }
    return false;
}
