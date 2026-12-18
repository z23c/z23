/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPECTRAL_H
#define ZSPECTRAL_H

typedef enum { ZS_CROWN, ZS_FLINT, ZS_DIAMOND } zs_material;
typedef enum { ZS_XYZ, ZS_SRGB, ZS_REC2020 } zs_space;

/* Wavelengths and thickness in nm. Scalar errors return NaN.
 * Array operations support in-place use and leave outputs intact on failure. */
double zs_planck(double nm, double kelvin);
double zs_sellmeier(double nm, zs_material glass);
double zs_cauchy(double nm, zs_material glass);
double zs_film(double nm, double thickness, double film, double substrate, double cosine);
bool zs_cie(double nm, double xyz[3]);
bool zs_convert(zs_space from, zs_space to, const double input[3], double output[3]);

/* First lane is the hero. The fourth color component carries radiant power. */
bool zs_sample(double u, double nm[4]);
bool zs_encode(const double nm[4], const double density[4], zs_space space, double color[4]);
bool zs_decode(const double nm[4], const double color[4], zs_space space, double density[4]);

#endif
