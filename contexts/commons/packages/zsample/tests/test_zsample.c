// SPDX-License-Identifier: Apache-2.0
#include <zsample/zsample.h>
#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>

static const double pi = 0x1.921fb54442d18p1;

static double sample(uint32_t i, unsigned d)
{
    return zsmp_sobol_owen(i, d, 42);
}

static double random_unit(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x * 0x1p-32;
}

static void convergence(void)
{
    double mc = 0, qmc = 0;
    uint32_t state = 42;
    bool seen[32][32] = {0};
    for (unsigned i = 0; i < 1024; i++) {
        double x = sample(i, 0), y = sample(i, 1);
        assert(x >= 0 && x < 1 && y >= 0 && y < 1);
        bool *cell = &seen[(int)(32*x)][(int)(32*y)];
        assert(!*cell);
        *cell = true;
        qmc += sin(pi*x)*sin(pi*y);
        double a = random_unit(&state);
        double b = random_unit(&state);
        mc += sin(pi*a)*sin(pi*b);
    }
    double qe = fabs(qmc/1024 - 4/(pi*pi)), me = fabs(mc/1024 - 4/(pi*pi));
    printf("absolute error qmc %.9g mc %.9g\n", qe, me);
    assert(me > 0 && 10*qe <= me);
}

// Cancel dimension seed spacing to compare permutations of known binary
// direction numerators against the first coordinate (reversed index).
static void directions(void)
{
    static const unsigned reversed[3][5] = {
        {1, 3, 5, 15, 17},
        {1, 3, 6, 9, 23},
        {1, 3, 4, 10, 31}
    };
    for (unsigned d = 1; d <= 3; d++) {
        uint32_t seed = 42u - d * 0x9e3779b9u;
        for (unsigned i = 0; i < 5; i++)
            assert(zsmp_sobol_owen(1u << i, d, seed) == sample(reversed[d-1][i], 0));
    }
}

static void sequences(void)
{
    assert(zsmp_digest() == UINT64_C(0x3dbf3e7d88c812b8));
    assert(isnan(sample(0, 4)) && isnan(zsmp_halton(1, 4)));
    assert(zsmp_halton(2, 0) == 0.25 && zsmp_halton(2, 1) == 2.0/3);
    assert(zsmp_halton(1, 2) == 0.2 && zsmp_halton(1, 3) == 1.0/7);
    zsmp_vec2 r = zsmp_r2(1);
    assert(fabs(r.x - 0.2548776662466927) < 1e-15);
    assert(fabs(r.y - 0.0698402909980533) < 1e-15);
    for (unsigned d = 0; d < 4; d++) {
        bool seen[1024] = {0};
        for (unsigned i = 0; i < 1024; i++) {
            unsigned j = (unsigned)(1024*sample(i, d));
            assert(j < 1024 && !seen[j]);
            seen[j] = true;
            r = zsmp_r2(UINT32_MAX-i);
            assert(r.x >= 0 && r.x < 1 && r.y >= 0 && r.y < 1);
        }
    }
}

static double masking(double mu, double a)
{
    return 2*mu / (mu + sqrt(mu*mu + a*a*(1-mu*mu)));
}

// Independent midpoint quadrature in slope polar coordinates.
// tan(theta_h) = a tan(t) gives D(h) cos(theta_h) dOmega
// = sin(2t) dt dphi/(2 pi). Integrate both visible mass and energy.
static double reference(double mu, double a)
{
    enum { n = 1024 };
    double mass = 0, energy = 0, vx = sqrt(1-mu*mu);
    for (int i = 0; i < n; i++) {
        double t = (i+0.5)*pi/(2*n), slope = a*tan(t);
        double base = sin(2*t)*pi/(2*n*n)*masking(mu, a)/mu;
        for (int j = 0; j < n; j++) {
            double proj = mu + vx*slope*cos((j+0.5)*pi/n);
            if (proj <= 0) continue;
            mass += base*proj;
            double lz = 2*proj/(1+slope*slope) - mu;
            if (lz > 0) energy += base*proj*masking(lz, a);
        }
    }
    assert(fabs(mass - 1) < 0.0001);
    return energy;
}

static void reflectance(double mu, double a)
{
    zsmp_vec3 view = {sqrt(1-mu*mu), 0, mu};
    double sum = 0;
    for (unsigned i = 0; i < 4096; i++) {
        zsmp_vec3 h;
        double pdf;
        assert(zsmp_ggx_vndf(view, a, a, sample(i, 0), sample(i, 1), &h, &pdf));
        double dot = view.x*h.x + mu*h.z;
        assert(dot > 0 && h.z >= 0 && pdf > 0 && isfinite(pdf));
        assert(fabs(h.x*h.x+h.y*h.y+h.z*h.z-1) < 1e-14);
        double q = 1 + (a*a-1)*h.z*h.z;
        double d = a*a/(pi*q*q);
        assert(fabs(pdf/(d*masking(mu,a)*dot/mu)-1) < 1e-10);
        double lz = 2*dot*h.z - mu;
        if (lz <= 0) continue;
        double f = d*masking(mu,a)*masking(lz,a)/(4*mu*lz);
        sum += f*lz/(pdf/(4*dot));
    }
    double ref = reference(mu, a);
    printf("mu %.3f alpha %.3f energy %.8f reference %.8f\n", mu, a, sum/4096, ref);
    assert(fabs(sum/4096-ref) < 0.002);
}

static void samplers(void)
{
    zsmp_vec2 p;
    zsmp_vec3 w, view = {0, 0, 1};
    double pdf, z = 0;
    assert(zsmp_disk(0.5, 0.5, &p) && p.x == 0 && p.y == 0);
    for (unsigned i = 0; i < 4096; i++) {
        double u = sample(i, 2), v = sample(i, 3);
        assert(zsmp_cosine(u, v, &w, &pdf));
        assert(pdf == w.z/pi && fabs(w.x*w.x+w.y*w.y+w.z*w.z-1) < 1e-14);
        z += w.z;
        assert(zsmp_ggx_vndf(view, 0.2, 0.6, u, v, &w, &pdf));
        double q = w.x*w.x/0.04 + w.y*w.y/0.36 + w.z*w.z;
        assert(fabs(pdf*pi*0.12*q*q-w.z) < 1e-13);
    }
    assert(fabs(z/4096-2.0/3) < 0.002);
    assert(!zsmp_disk(-0.1, 0, &p) && !zsmp_cosine(0, NAN, &w, &pdf));
    assert(!zsmp_ggx_vndf(view, 1, 1, 1, 0, &w, &pdf));
    assert(!zsmp_ggx_vndf(view, 0, 1, 0, 0, &w, &pdf));
    assert(!zsmp_ggx_vndf(view, 1, NAN, 0, 0, &w, &pdf));
    assert(!zsmp_ggx_vndf((zsmp_vec3){0}, 1, 1, 0, 0, &w, &pdf));
    view.x = NAN;
    assert(!zsmp_ggx_vndf(view, 1, 1, 0, 0, &w, &pdf));
}

static void distribution(void)
{
    double w[64], total = 0, mass[64] = {0}, worst = 0;
    size_t scratch[64], counts[64] = {0};
    zsmp_bin table[64];
    for (int i = 0; i < 64; i++) {
        w[i] = pow(1000, i/63.0);
        total += w[i];
    }
    assert(zsmp_alias_build(w, 64, table, scratch));
    for (int i = 0; i < 64; i++) {
        mass[i] += table[i].cutoff/64;
        mass[table[i].alias] += (1-table[i].cutoff)/64;
    }
    for (unsigned i = 0; i < 100000; i++) {
        size_t j = zsmp_alias_sample(table, 64, sample(i, 0));
        assert(j < 64);
        counts[j]++;
    }
    for (int i = 0; i < 64; i++) {
        assert(fabs(mass[i]-w[i]/total) < 1e-14);
        worst = fmax(worst, fabs(counts[i]/100000.0-w[i]/total));
    }
    printf("maximum probability error %.9g\n", worst);
    assert(worst < 0.005);
    assert(zsmp_alias_sample(table, 64, 1) == SIZE_MAX);
    assert(zsmp_alias_sample(table, 64, NAN) == SIZE_MAX);
    w[0] = -1;
    assert(!zsmp_alias_build(w, 64, table, scratch));
    w[0] = NAN;
    assert(!zsmp_alias_build(w, 64, table, scratch));
    w[0] = 0;
    assert(!zsmp_alias_build(w, 1, table, scratch));
    w[1] = w[2] = DBL_MAX;
    assert(zsmp_alias_build(w, 3, table, scratch));
    assert(zsmp_alias_sample(table, 3, 0) != 0);
}

static void mis(void)
{
    double a[] = {0, DBL_TRUE_MIN, 1, 2, DBL_MAX/2, DBL_MAX};
    for (int i = 0; i < 6; i++) {
        for (int j = 0; j < 6; j++) {
            double x = a[i], y = a[j];
            assert(zsmp_mis_balance(x,y) + zsmp_mis_balance(y,x) == 1);
            assert(zsmp_mis_power2(x,y) + zsmp_mis_power2(y,x) == 1);
        }
    }
    assert(zsmp_mis_balance(1,2) == 1.0/3);
    assert(zsmp_mis_power2(1,2) == 0.2);
    assert(isnan(zsmp_mis_balance(-1,2)) && isnan(zsmp_mis_power2(NAN,1)));
}

int main(void)
{
    directions();
    sequences();
    convergence();
    reflectance(0.05, 0.02);
    reflectance(1, 0.5);
    reflectance(0.4, 0.7);
    samplers();
    distribution();
    mis();
    return 0;
}
