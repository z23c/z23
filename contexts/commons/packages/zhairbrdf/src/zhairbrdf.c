/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhairbrdf/zhairbrdf.h"
#include <math.h>
#include <float.h>

static const double pi = 3.14159265358979323846;

static bool between(double x, double lo, double hi)
{
    return x >= lo && x <= hi;
}

bool zhair_melanin(double eu, double pheo, zhair_rgb *sigma)
{
    if (!sigma || !between(eu, 0, DBL_MAX) || !between(pheo, 0, DBL_MAX)) return false;
    if (eu > DBL_MAX / 1.37 || pheo > (DBL_MAX - eu * 1.37) / 1.05) return false;
    const double e[] = {0.419, 0.697, 1.37}, p[] = {0.187, 0.4, 1.05};
    zhair_rgb a;
    for (int i = 0; i < 3; ++i) {
        a.c[i] = eu * e[i] + pheo * p[i];
        if (!isfinite(a.c[i])) return false;
    }
    *sigma = a;
    return true;
}

bool zhair_albedo(zhair_rgb albedo, double b, zhair_rgb *sigma)
{
    if (!sigma || !between(b, 0, 1)) return false;
    double d = 5.969 + b*(-0.215 + b*(2.532 + b*(-10.73 + b*(5.574 + b*0.245))));
    for (int i = 0; i < 3; ++i) {
        if (!(albedo.c[i] > 0 && albedo.c[i] <= 1)) return false;
        double t = log(albedo.c[i]) / d;
        albedo.c[i] = t*t;
    }
    *sigma = albedo;
    return true;
}

double zhair_i0e(double x)
{
    x = fabs(x);
    if (!isfinite(x)) return NAN;
    double sum = 1, term = 1;
    for (int k = 1; k <= 96; ++k) {
        double odd = 2*k - 1;
        term *= x < 32 ? x*x/(4*k*k) : odd*odd/(8*k)/x;
        sum += term;
        if (term <= DBL_EPSILON*sum) break;
    }
    return x < 32 ? exp(-x)*sum : sum / sqrt(2*pi) / sqrt(x);
}

static double cosine(double x)
{
    return sqrt((1-x)*(1+x));
}

double zhair_m(double x, double y, double v)
{
    if (!between(x,-1,1) || !between(y,-1,1) || !between(v,DBL_MIN,DBL_MAX)) return NAN;
    double a = cosine(x), b = cosine(y);
    double d = (x+y)*(x+y) + (a-b)*(a-b);
    double norm = v*(-expm1(-2/v));
    return exp(-0.5*d/v)*zhair_i0e(a*b/v)/norm;
}

double zhair_logistic(double phi, double s)
{
    if (!isfinite(phi) || !between(s, DBL_MIN, DBL_MAX)) return NAN;
    double e = exp(-fabs(remainder(phi,2*pi))/s);
    return e/((1+e)*(1+e))/(s*tanh((pi/2)/s));
}

typedef struct {
    double x, shifted[4], f, length, gamma;
} ray;

static ray optics(const zhair_model *m, double x)
{
    double eta = m->params.eta, h = m->params.h;
    double c = cosine(x)*cosine(h);
    double ct = sqrt(1-(1-c*c)/(eta*eta));
    double rs = (c-eta*ct)/(c+eta*ct), rp = (eta*c-ct)/(eta*c+ct);
    double t = sqrt(eta*eta-x*x);
    ray r = {.x=x, .f=(rs*rs+rp*rp)/2, .gamma=asin(h*cosine(x)/t)};
    r.length = 2*cos(r.gamma)*eta/t;
    for (int p = 0; p < 4; ++p)
        r.shifted[p] = sin(asin(x)-m->tilt[p]);
    return r;
}

static void weights(double f, double t, double a[4])
{
    a[0] = f;
    a[1] = (1-f)*(1-f)*t;
    a[2] = a[1]*f*t;
    a[3] = f*t < 1 ? a[2]*f*t/(1-f*t) : 0;
}

static double transmission(double sigma, double length)
{
    return sigma > 745/length ? 0 : exp(-sigma*length);
}

bool zhair_attenuation(const zhair_model *m, double x, zhair_rgb out[4])
{
    if (!m || !out || !between(x,-1,1)) return false;
    ray r = optics(m,x);
    zhair_rgb a[4];
    for (int k = 0; k < 3; ++k) {
        double w[4];
        weights(r.f,transmission(m->params.sigma.c[k],r.length),w);
        for (int p = 0; p < 4; ++p) a[p].c[k] = w[p];
    }
    for (int p = 0; p < 4; ++p) out[p] = a[p];
    return true;
}

static double kernel(const zhair_model *m, ray i, ray o, int p)
{
    return sqrt(zhair_m(i.shifted[p],o.x,m->variance[p])) *
           sqrt(zhair_m(o.shifted[p],i.x,m->variance[p]));
}

static ray quadrature_ray(const zhair_model *m, int j, double *weight)
{
    double u = pi*(j/(double)ZHAIR_N-0.5);
    double theta = (pi/2)*sin(u);
    *weight = (pi/2)*cos(u)*cos(theta)*pi/(3*ZHAIR_N)*(j%2 ? 4 : 2);
    return optics(m,sin(theta));
}

/* Symmetric diagonal scaling of the clear fiber in d(sin theta). */
static bool normalize(zhair_model *m)
{
    enum { n = ZHAIR_N };
    double *d = m->balance;
    for (int j = 0; j <= n; ++j) d[j] = 1;
    for (int iter = 0; iter < 2000; ++iter) {
        double partial[n+1] = {}, row[n+1], error = 0;
        for (int j = 0; j <= n; ++j) {
            double wj, sum = partial[j];
            ray r = quadrature_ray(m,j,&wj);
            /* Earlier columns already contributed with their updated scales. */
            for (int k = j; k <= n; ++k) {
                double wk, a[4], value = 0;
                ray s = quadrature_ray(m,k,&wk);
                weights((r.f+s.f)/2,1,a);
                for (int p = 0; p < 4; ++p) value += a[p]*kernel(m,r,s,p);
                row[k] = value;
                sum += value*wk*d[k];
            }
            double mass = d[j]*sum;
            if (!isfinite(mass) || mass <= 0) return false;
            double residual = fabs(mass-1);
            if (residual > error) error = residual;
            d[j] *= pow(mass,-1.65);
            if (!isfinite(d[j]) || d[j] <= 0) return false;
            /* Reuse the symmetric row as column j for all later sums. */
            for (int k = j+1; k <= n; ++k) partial[k] += row[k]*wj*d[j];
        }
        if (error < 1e-10) {
            for (int j = 0; j <= n; ++j) d[j] = log(d[j]);
            return true;
        }
    }
    return false;
}

bool zhair_init(zhair_model *m, zhair_params a)
{
    if (!m || !between(a.h,-1,1) || !between(a.eta,1.01,3) ||
        !between(a.alpha,-0.12,0.12) || !between(a.beta_m,0.12,1) ||
        !between(a.beta_n,0.01,1)) return false;
    for (int k = 0; k < 3; ++k)
        if (!between(a.sigma.c[k],0,DBL_MAX)) return false;
    double b = a.beta_m, c = a.beta_n;
    double t = 0.726*b + 0.812*b*b + 3.7*pow(b,20);
    double v = t*t;
    zhair_model candidate = {.params=a, .variance={v,v/4,4*v,4*v},
        .tilt={-2*a.alpha,a.alpha,4*a.alpha,0},
        .scale=sqrt(pi/8)*(0.265*c + 1.194*c*c + 5.372*pow(c,22))};
    if (!normalize(&candidate)) return false;
    *m = candidate;
    return true;
}

static double balance(const zhair_model *m, double x)
{
    double t = ZHAIR_N*(asin(2*asin(x)/pi)/pi+0.5);
    int j = (int)fmax(0,fmin(ZHAIR_N-3,floor(t)-1));
    const double *d = m->balance+j;
    t -= j;
    return exp((-d[0]*(t-1)*(t-2)*(t-3) + 3*d[1]*t*(t-2)*(t-3)
            -3*d[2]*t*(t-1)*(t-3) + d[3]*t*(t-1)*(t-2))/6);
}

static double center(const zhair_model *m, ray i, ray o, int p)
{
    return p*(pi+(i.gamma+o.gamma))-2*asin(m->params.h);
}

static bool valid(zhair_dir w)
{
    return between(w.sine,-1,1) && between(w.phi,-pi,pi);
}

bool zhair_eval(const zhair_model *m, zhair_dir wi, zhair_dir wo, zhair_result *out)
{
    if (!m || !out || !valid(wi) || !valid(wo)) return false;
    ray i = optics(m,wi.sine), o = optics(m,wo.sine);
    double proposal[4], shape[4], phi = wo.phi-wi.phi;
    double d = balance(m,i.x)*balance(m,o.x);
    weights(i.f,1,proposal);
    zhair_result z = {0};
    for (int p = 0; p < 4; ++p) {
        double c = center(m,i,o,p);
        double n = p == 3 ? 1/(2*pi) :
            (zhair_logistic(phi-c,m->scale)+zhair_logistic(phi+c,m->scale))/2;
        shape[p] = d*kernel(m,i,o,p)*n;
        z.pdf += proposal[p]*zhair_m(i.shifted[p],o.x,m->variance[p])*n;
    }
    for (int k = 0; k < 3; ++k) {
        double a[4];
        weights((i.f+o.f)/2,transmission(m->params.sigma.c[k],(i.length+o.length)/2),a);
        for (int p = 0; p < 4; ++p) z.value.c[k] += a[p]*shape[p];
    }
    *out = z;
    return true;
}

bool zhair_draw(const zhair_model *m, zhair_dir wi, const double u[4], zhair_sample *out)
{
    if (!m || !u || !out || !valid(wi)) return false;
    for (int k = 0; k < 4; ++k)
        if (!(u[k] >= 0 && u[k] < 1)) return false;
    ray i = optics(m,wi.sine);
    double a[4], q = u[0];
    weights(i.f,1,a);
    int p = 0;
    while (p < 3 && q >= a[p]) q -= a[p++];
    double v = m->variance[p], x = i.shifted[p];
    double c = 1+v*log1p(u[1]*expm1(-2/v));
    c = fmax(-1,fmin(1,c));
    double y = -c*x+cosine(c)*cosine(x)*cos(2*pi*u[2]);
    y = fmax(-1,fmin(1,y));
    double phi = (2*u[3]-1)*pi;
    if (p != 3) {
        double t = fmod(2*u[3],1);
        double edge = exp(-pi/m->scale);
        /* A rounded zero tail cannot yield a usable importance weight. */
        if (t == 0 && edge == 0) t = 0.5;
        double offset = m->scale*log((t+(1-t)*edge)/((1-t)+t*edge));
        phi = (u[3]<0.5 ? -1 : 1)*center(m,i,optics(m,y),p)+offset;
    }
    zhair_sample sample = {.p=p,.wo={y,remainder(wi.phi+phi,2*pi)}};
    if (!zhair_eval(m,wi,sample.wo,&sample.result)) return false;
    *out = sample;
    return true;
}
