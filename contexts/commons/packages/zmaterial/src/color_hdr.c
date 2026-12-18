/* SPDX-License-Identifier: Apache-2.0 */
#include "zmaterial/zmaterial.h"
#include <math.h>

/* Primary matrices scaled to D65 (x=0.3127, y=0.3290). */
static const double xyz[3][3][3] = {
    {{0.412390799266,0.357584339384,0.180480788402},
     {0.212639005872,0.715168678768,0.072192315361},
     {0.019330818716,0.119194779795,0.950532152250}},
    {{0.486570948648,0.265667693169,0.198217285234},
     {0.228974564070,0.691738521837,0.079286914094},
     {0,0.045113381859,1.043944368901}},
    {{0.636958048301,0.144616903586,0.168880975164},
     {0.262700212011,0.677998071519,0.059301716470},
     {0,0.028072693049,1.060985057711}}
};

static const double rgb[3][3][3] = {
    {{3.240969941905,-1.537383177570,-0.498610760293},
     {-0.969243636281,1.875967501508,0.041555057407},
     {0.055630079697,-0.203976958889,1.056971514243}},
    {{2.493496911941,-0.931383617919,-0.402710784451},
     {-0.829488969562,1.762664060318,0.023624685842},
     {0.035845830244,-0.076172389268,0.956884524008}},
    {{1.716651187971,-0.355670783776,-0.253366281374},
     {-0.666684351832,1.616481236635,0.015768545814},
     {0.017639857445,-0.042770613258,0.942103121235}}
};

static double dot(const double a[3], const double b[3])
{
    return a[0]*b[0]+a[1]*b[1]+a[2]*b[2];
}

bool zmat_convert_rgb(zmat_gamut from, zmat_gamut to, const double in[3], double out[3])
{
    if (!in || !out || (unsigned)from > ZMAT_REC2020 || (unsigned)to > ZMAT_REC2020)
        return false;
    double tmp[3];
    for (int i = 0; i < 3; ++i)
        tmp[i] = dot(xyz[from][i],in);
    for (int i = 0; i < 3; ++i)
        out[i] = dot(rgb[to][i],tmp);
    return true;
}

static double unit(double x)
{
    return fmin(1, fmax(0,x));
}

double zmat_srgb_encode(double x)
{
    x = unit(x);
    return x <= 0.0031308 ? 12.92*x : 1.055*pow(x,1/2.4)-0.055;
}

double zmat_srgb_decode(double x)
{
    x = unit(x);
    return x <= 0.04045 ? x/12.92 : pow((x+0.055)/1.055,2.4);
}

static const double m1 = 2610.0/16384, m2 = 2523.0/32;
static const double c1 = 3424.0/4096, c2 = 2413.0/128, c3 = 2392.0/128;

double zmat_pq_encode(double x)
{
    double y = pow(unit(x),m1);
    return pow((c1+c2*y)/(1+c3*y),m2);
}

double zmat_pq_decode(double x)
{
    double y = pow(unit(x),1/m2);
    return pow(fmax(0,y-c1)/(c2-c3*y),1/m1);
}

static double bounded(double y)
{
    return fmin(y,0x1.fffffffffffffp-1);
}

double zmat_tonemap_aces(double x)
{
    /* Filmic rational fit normalized by its asymptote. Evaluate the
     * reciprocal polynomial for highlights to avoid overflow. */
    if (!(x > 0))
        return 0;
    if (x < 1)
        return (2.43/2.51)*x*(2.51*x+0.03)/(x*(2.43*x+0.59)+0.14);
    double t = 1/x;
    return bounded((1+0.03/2.51*t)/(1+t*(0.59+0.14*t)/2.43));
}

double zmat_tonemap_agx(double x)
{
    /* Log exposure sigmoid with middle gray anchored at 0.18. */
    if (!(x > 0))
        return 0;
    return bounded(1/(1+exp(log(0.82/0.18)-1.25*(log(x)-log(0.18)))));
}

void zmat_tonemap_agx_rgb(const double in[3], double out[3])
{
    double mapped[3];
    for (int i = 0; i < 3; ++i)
        mapped[i] = zmat_tonemap_agx(in[i]);
    double gray = dot(xyz[0][1],mapped);
    double peak = fmax(mapped[0],fmax(mapped[1],mapped[2]));
    double t = unit((peak-0.75)*4);
    for (int i = 0; i < 3; ++i)
        out[i] = mapped[i]+t*t*(3-2*t)*(gray-mapped[i]);
}

bool zmat_histogram_add(zmat_histogram *h, double luminance)
{
    if (!h || !isfinite(luminance) || luminance <= 0)
        return false;
    int bin = (int)fmin(255,fmax(0,8*(log2(luminance)+16)));
    if (h->bins[bin] == UINT32_MAX)
        return false;
    ++h->bins[bin];
    return true;
}

static bool valid(const zmat_exposure *e)
{
    return e && isfinite(e->ev) && isfinite(e->min_ev) && isfinite(e->max_ev) &&
           e->min_ev <= e->max_ev && isfinite(e->speed_up) && e->speed_up >= 0 &&
           isfinite(e->speed_down) && e->speed_down >= 0;
}

bool zmat_exposure_adapt(zmat_exposure *e, const zmat_histogram *h, double seconds)
{
    if (!valid(e) || !h || !isfinite(seconds) || seconds < 0)
        return false;
    double sum = 0, count = 0;
    for (int i = 0; i < ZMAT_BINS; ++i) {
        sum += h->bins[i]*((i+0.5)/8-16);
        count += h->bins[i];
    }
    e->ev = fmin(e->max_ev,fmax(e->min_ev,e->ev));
    if (count > 0) {
        double goal = fmin(e->max_ev,fmax(e->min_ev,log2(0.18)-sum/count));
        double rate = goal > e->ev ? e->speed_up : e->speed_down;
        e->ev += (goal-e->ev)*-expm1(-rate*seconds);
    }
    return true;
}
