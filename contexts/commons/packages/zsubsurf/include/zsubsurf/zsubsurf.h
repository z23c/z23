/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSUBSURF_H
#define ZSUBSURF_H

typedef struct { double c[3]; } zs_rgb;
typedef struct {
    double radius, pdf;
} zs_sample;

extern const zs_rgb zs_dermis_mm, zs_epidermis_mm;

bool zs_diffusion(double radius, const zs_rgb *albedo, const zs_rgb *d, zs_rgb *rd);
bool zs_cdf(double radius, double d, double *cdf);
bool zs_pdf(double radius, double d, double *pdf);
bool zs_sample_radius(double u, double d, zs_sample *sample);

typedef struct {
    double tilt, beta_m, beta_n, offset, eumelanin, pheomelanin;
} zs_fiber;

typedef struct {
    double longitudinal[3], azimuthal[3];
    zs_rgb attenuation[3], lobe[3], total;
} zs_scattering;

bool zs_hair(const zs_fiber *fiber, double theta_i, double theta_o,
             double phi, zs_scattering *out);

typedef struct {
    double narrow, broad, transmission;
} zs_skin_response;

bool zs_skin(double cos_i, double cos_h, double f0, double mix,
             double narrow_width, double broad_width, zs_skin_response *out);

bool zs_skin_brdf(double ci, double co, double ch, double f0, double mix,
                  double narrow, double broad, zs_skin_response *out);

#endif
