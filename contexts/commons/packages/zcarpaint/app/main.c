/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcarpaint/zcarpaint.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const double pi = 3.14159265358979323846;

static void record(uint64_t *hash, uint32_t word)
{
    for (unsigned shift = 0; shift < 32; shift += 8) {
        *hash ^= (word >> shift) & UINT32_C(255);
        *hash *= UINT64_C(1099511628211);
    }
}

static zcarpaint_vec direction(double z, double angle)
{
    double r = sqrt(1-z*z);
    return (zcarpaint_vec){r*cos(angle),r*sin(angle),z};
}

static bool furnace(const zcp_material *p, zcp_surface s, uint64_t *hash)
{
    enum { rows = 64, cols = 128 };
    zcarpaint_rgb sum = {0};
    for (int j = 0; j < rows; ++j) {
        double z = (j+0.5)/rows, area = z*2*pi/(rows*cols);
        for (int k = 0; k < cols; ++k) {
            s.wo = direction(z,2*pi*(k+0.5)/cols);
            zcp_surface reverse = {s.wo,s.wi,s.u,s.v,s.footprint};
            zcarpaint_rgb a, b;
            if (!zcp_eval_surface(p,&s,&a) || !zcp_eval_surface(p,&reverse,&b))
                return false;
            if (fabs(a.r-b.r) > 1e-10 || fabs(a.g-b.g) > 1e-10 || fabs(a.b-b.b) > 1e-10)
                return false;
            sum.r += area*a.r;
            sum.g += area*a.g;
            sum.b += area*a.b;
        }
    }
    if (!(sum.r >= 0 && sum.r <= 1 && sum.g >= 0 && sum.g <= 1 && sum.b >= 0 && sum.b <= 1))
        return false;
    record(hash,(uint32_t)lround(sum.r*1e6));
    record(hash,(uint32_t)lround(sum.g*1e6));
    record(hash,(uint32_t)lround(sum.b*1e6));
    return true;
}

static double sparkle_variance(zcp_material p, double footprint)
{
    enum { count = 256 };
    double mean = 0, residual = 0;
    p.clearcoat = 0; /* Isolate flake variation from the separate orange-peel signal. */
    for (int k = 0; k < count; ++k) {
        zcp_surface s = {{0,0,1},{0,0,1},k*0.731,k*0.983,footprint};
        zcarpaint_rgb f;
        if (!zcp_eval_surface(&p,&s,&f))
            return NAN;
        double value = f.r+f.g+f.b;
        double delta = value-mean;
        mean += delta/(k+1);
        residual += delta*(value-mean);
    }
    return residual/count;
}

static bool verify(const zcp_material *p, uint64_t *hash)
{
    zcp_ubo ubo;
    if (!zcp_pack_ubo(p,&ubo))
        return false;
    uint32_t words[sizeof ubo/sizeof(uint32_t)];
    memcpy(words,&ubo,sizeof words);
    for (size_t k = 0; k < sizeof words/sizeof *words; ++k)
        record(hash,words[k]);
    double near = sparkle_variance(*p,0), far = sparkle_variance(*p,16/p->flake_scale);
    if (!(near > 0 && far >= 0 && far < near/1000))
        return false;
    for (int k = 0; k <= 8; ++k) {
        double mu = 1-k*0.124;
        zcp_surface s = {direction(mu,0.27),{0,0,1},0.37,-0.21,k%2/p->flake_scale};
        if (!furnace(p,s,hash))
            return false;
    }
    return true;
}

int main(void)
{
    static const char *const names[] = {
        "CANDY_RED", "MIDNIGHT_METALLIC_BLUE", "PEARL_WHITE",
        "MATTE_GRAPHITE", "CHAMELEON_TEAL_VIOLET"
    };
    uint64_t hash = UINT64_C(14695981039346656037);
    for (int id = 0; id < ZCP_PRESET_COUNT; ++id) {
        zcp_material p;
        if (!zcp_get_preset(id,&p) || !verify(&p,&hash)) {
            fprintf(stderr,"%s material verification failed\n",names[id]);
            return 1;
        }
        printf("%s passed\n",names[id]);
    }
    printf("FNV1a %016" PRIx64 "\n",hash);
    return 0;
}
