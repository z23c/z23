/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zltc/zltc.h"
#include <inttypes.h>
#include <math.h>
#include <float.h>
#include <stdio.h>

typedef zltc_vec vec;
static const double pi = 3.14159265358979323846;
static const vec square[] = {{-1,-1,2},{-1,1,2},{1,1,2},{1,-1,2}};
static const vec window[] = {{1,-1,-1},{1,-1,1},{1,1,1},{1,1,-1}};
static const vec ring[] = {{-1,-1,0},{-1,1,0},{1,1,0},{1,-1,0}};
static uint64_t digest = UINT64_C(14695981039346656037);

static void check(double value, double expected, double tolerance)
{
    assert(fabs(value-expected)<tolerance);
    digest = (digest^(uint64_t)llround(value*1e9))*UINT64_C(1099511628211);
}

/* Density per steradian times the solid angle of a differential patch. */
static double patch(const zltc_lobe *l, vec p, double projected)
{
    if (p.z <= 0) return 0;
    const double (*m)[3] = l->inverse;
    double d = sqrt(p.x*p.x+p.y*p.y+p.z*p.z);
    double x = (m[0][0]*p.x+m[0][2]*p.z)/d;
    double y = m[1][1]*p.y/d, z = p.z/d;
    double q = x*x+y*y+z*z;
    double density = l->amplitude*m[0][0]*m[1][1]*z/(pi*q*q);
    return density*projected/(d*d*d);
}

static double rectangle(const zltc_lobe *l, bool upright)
{
    enum { n=1024 };
    double sum=0;
    for (int i=0; i<n; ++i) {
        double u = (2*i+1.0)/n-1;
        for (int j=0; j<n; ++j) {
            double v = (2*j+1.0)/n-1;
            vec p = upright ? (vec){1,u,v} : (vec){u,v,2};
            sum += patch(l,p,upright ? 1 : 2);
        }
    }
    return 4*sum/(n*n);
}

static uint32_t state = 1234567;
static double uniform(void)
{
    state ^= state<<13;
    state ^= state>>17;
    state ^= state<<5;
    return (state+0.5)/4294967296.;
}

/* Uniform projected disk samples give a cosine hemisphere exactly. */
static double monte_carlo(bool upright)
{
    enum { n=400000 };
    int hits=0;
    for (int i=0; i<n; ++i) {
        double r = sqrt(uniform()), phi = 2*pi*uniform();
        double x = r*cos(phi), y = r*sin(phi), z = sqrt(1-r*r);
        if (upright) hits += x>0 && fabs(y)<=x && z<=x;
        else hits += 2*fabs(x)<=z && 2*fabs(y)<=z;
    }
    return (double)hits/n;
}

static void diffuse_tests(void)
{
    zltc_lobe l = zltc_diffuse();
    check(zltc_polygon(&l,ring,4,ZLTC_FRONT),1,1e-10);
    double q = 1/sqrt(5);
    double panel = zltc_polygon(&l,square,4,ZLTC_FRONT);
    check(panel,4*q*atan(q)/pi,1e-10);
    check(monte_carlo(false),panel,0.003);
    double w = zltc_polygon(&l,window,4,ZLTC_FRONT);
    check(w,rectangle(&l,true),1e-5);
    check(monte_carlo(true),w,0.003);
    vec poly[ZLTC_MAX];
    for (int i=0; i<ZLTC_MAX; ++i) {
        double t = 2*pi*i/ZLTC_MAX;
        poly[i] = (vec){cos(t),sin(t),0};
    }
    check(zltc_polygon(&l,poly,ZLTC_MAX,ZLTC_BOTH),1,1e-10);
    assert(zltc_polygon(&l,poly,ZLTC_MAX,ZLTC_FRONT)==0);
    check(zltc_polygon(&l,(vec[]){{1,0,0},{0,1,0},{0,0,1}},3,ZLTC_BOTH),0.25,1e-12);
}

static void specular_tests(void)
{
    zltc_lobe l, a, b;
    assert(zltc_ggx(&l,0.35,0.6,0.6,0.9));
    assert(zltc_ggx(&a,0.35,0.6,1,0));
    assert(zltc_ggx(&b,0.35,0.6,0,1));
    check(l.amplitude,0.6*a.amplitude+0.9*b.amplitude,1e-12);
    assert(l.inverse[0][2]>0 && a.amplitude+b.amplitude<=1);
    check(zltc_polygon(&l,square,4,ZLTC_FRONT),rectangle(&l,false),1e-6);
    check(zltc_polygon(&l,window,4,ZLTC_FRONT),rectangle(&l,true),1e-6);
    check(zltc_polygon(&l,ring,4,ZLTC_FRONT),l.amplitude,1e-10);
    assert(zltc_ggx(&l,1,0,1,1));
    check(l.amplitude,1-log(2),0.001);
    for (int i=0; i<=10; ++i) {
        assert(zltc_ggx(&l,fmax(1e-6,i/10.),pi*(10-i)/20,1,1));
        double e = zltc_polygon(&l,ring,4,ZLTC_FRONT);
        assert(e>0 && e<=1);
    }
}

/* Ellipse with center (1,0.3,h) and axes (0,0.8,0), (0.2,0,1). */
static double ellipse(const zltc_lobe *l, double h)
{
    enum { n=512, m=2048 };
    double sum = 0;
    for (int j=0; j<m; ++j) {
        double angle = (j+0.5)*2*pi/m;
        double x = cos(angle), y = sin(angle);
        for (int i=0; i<n; ++i) {
            double r = (i+0.5)/n;
            vec p = {1+0.2*r*y,0.3+0.8*r*x,h+r*y};
            sum += r*patch(l,p,0.8*(1-0.2*h));
        }
    }
    return sum*2*pi/(m*n);
}

static void disk_tests(void)
{
    zltc_lobe l = zltc_diffuse();
    vec c = {0,0,2}, u = {1,0,0}, v = {0,1,0};
    check(zltc_disk(&l,c,v,u,ZLTC_FRONT),0.2,1e-12);
    assert(zltc_disk(&l,c,u,v,ZLTC_FRONT)==0);
    check(zltc_disk(&l,c,u,(vec){0,2,0},ZLTC_BOTH),1/sqrt(10),1e-12);
    assert(zltc_disk(NULL,c,u,v,ZLTC_BOTH)==0);
    assert(zltc_disk(&l,(vec){NAN,0,2},u,v,ZLTC_BOTH)==0);
    assert(zltc_disk(&l,(vec){0,0,DBL_MAX},u,v,ZLTC_BOTH)==0);
    assert(zltc_disk(&l,c,u,u,ZLTC_BOTH)==0);
    assert(zltc_disk(&l,(vec){0,0,-1},u,v,ZLTC_BOTH)==0);
    u = (vec){0,0.8,0};
    v = (vec){0.2,0,1};
    for (int i=0; i<2; ++i) {
        for (int j=-1; j<=2; ++j) {
            double h = 0.6*j;
            check(zltc_disk(&l,(vec){1,0.3,h},u,v,ZLTC_BOTH),ellipse(&l,h),1e-6);
        }
        assert(zltc_ggx(&l,0.45,0.4,1,1));
    }
}

static void guards(void)
{
    zltc_lobe l = zltc_diffuse();
    vec line[] = {{1,1,1},{2,2,1},{3,3,1}};
    vec low[] = {{1,0,-1},{0,1,-1},{0,0,-1}};
    vec outside[] = {{1,0,0},{2,1,0},{2,-1,0}};
    assert(zltc_polygon(&l,outside,3,ZLTC_BOTH)==0);
    vec point[] = {{1,1,1},{1,1,1},{1,1,1}};
    assert(zltc_polygon(&l,point,3,ZLTC_BOTH)==0);
    assert(zltc_polygon(&l,line,3,ZLTC_BOTH)==0);
    assert(zltc_polygon(&l,low,3,ZLTC_BOTH)==0);
    assert(zltc_polygon(&l,NULL,3,ZLTC_BOTH)==0);
    assert(zltc_polygon(NULL,square,4,ZLTC_BOTH)==0);
    assert(zltc_polygon(&l,square,SIZE_MAX,ZLTC_BOTH)==0);
    assert(zltc_polygon(&l,square,2,ZLTC_BOTH)==0);
    assert(zltc_polygon(&l,(const vec *)&l,3,ZLTC_BOTH)==0);
    line[0].x = NAN;
    assert(zltc_polygon(&l,line,3,ZLTC_BOTH)==0);
    line[0].x = DBL_MAX;
    assert(zltc_polygon(&l,line,3,ZLTC_BOTH)==0);
}

static void lobe_guards(void)
{
    zltc_lobe l = zltc_diffuse();
    assert(!zltc_ggx(NULL,1,0,1,1));
    assert(!zltc_ggx(&l,0,0,1,1));
    assert(!zltc_ggx(&l,1,NAN,1,1));
    assert(!zltc_ggx(&l,1,0,INFINITY,1));
    l.inverse[0][0] = NAN;
    assert(zltc_polygon(&l,square,4,ZLTC_FRONT)==0);
}



static double masking(double cosine, double a2)
{
    return 2*cosine/(cosine+sqrt(a2+(1-a2)*cosine*cosine));
}

/* Direct integration of D G F / (4 cos(view)) over a horizontal panel. */
static double ggx_panel(double alpha, double theta, double f0, double offset)
{
    enum { n=512 };
    double a2=alpha*alpha, vx=sin(theta), vz=cos(theta);
    double sum=0;
    for (int i=0; i<n; ++i) {
        double x = offset+(2*i+1.0)/n-1;
        for (int j=0; j<n; ++j) {
            double y = (2*j+1.0)/n-1;
            double d = sqrt(x*x+y*y+4);
            double lz = 2/d;
            double vh = sqrt((1+vx*x/d+vz*lz)/2);
            double hz = (vz+lz)/(2*vh);
            double q = 1+(a2-1)*hz*hz;
            double fresnel = f0+(1-f0)*pow(1-vh,5);
            sum += a2/(pi*q*q)*masking(lz,a2)*fresnel*lz/(d*d);
        }
    }
    return sum*masking(vz,a2)/(vz*n*n);
}

static void fit_tests(void)
{
    const double cases[][4] = {{0.15,0,1,0},{0.35,0.6,1,-1},
                                {0.8,0.4,1,0},{0.18,1.3,0.04,-4}};
    for (size_t i=0; i<sizeof cases/sizeof cases[0]; ++i) {
        const double *p = cases[i];
        zltc_lobe l;
        assert(zltc_ggx(&l,p[0],p[1],p[2],1));
        vec panel[4];
        for (int j=0; j<4; ++j) {
            panel[j] = square[j];
            panel[j].x += p[3];
        }
        double expected = ggx_panel(p[0],p[1],p[2],p[3]);
        double value = zltc_polygon(&l,panel,4,ZLTC_FRONT);
        check(value,expected,0.01);
    }
}

int main(void)
{
    diffuse_tests();
    specular_tests();
    disk_tests();
    fit_tests();
    guards();
    lobe_guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
