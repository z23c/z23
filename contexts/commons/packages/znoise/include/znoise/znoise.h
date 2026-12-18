/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZNOISE_H
#define ZNOISE_H

#include <stdint.h>

enum zns_fractal {
    ZNS_FRACTAL_FBM = 0,
    ZNS_FRACTAL_RIDGED = 1,
    ZNS_FRACTAL_BILLOW = 2
};

struct zns_fbm_cfg {
    uint64_t seed;
    uint32_t octaves; /* 1..12 */
    float frequency;
    float lacunarity;
    float gain;
    enum zns_fractal mode;
};

struct zns_worley {
    float f1;
    float f2;
    uint32_t cell_id;
};

bool zns_perlin2(uint64_t seed, double x, double y, float *out_val);
bool zns_perlin3(uint64_t seed, double x, double y, double z, float *out_val);
bool zns_worley2(uint64_t seed, double x, double y, struct zns_worley *out);
bool zns_fbm2(const struct zns_fbm_cfg *cfg, double x, double y, float *out_val);
bool zns_domain_warp2(const struct zns_fbm_cfg *cfg, double x, double y,
                      float warp_amp, float *out_val);
/* Row-major, up to 65536 samples. */
bool zns_fill_grid2(const struct zns_fbm_cfg *cfg, double ox, double oz,
                    double step, uint32_t w, uint32_t h, float *out_grid);

#endif
