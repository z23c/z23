/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMICROFACET_H
#define ZMICROFACET_H

typedef struct { double x, y, z; } zm_vec;
typedef struct { double ax, ay; } zm_ggx;
enum { ZM_BINS = 256 };
typedef struct {
    double alpha, average;
    double e[ZM_BINS + 1];
} zm_table;

double zm_d(zm_ggx a, zm_vec h);
double zm_d_iso(double alpha, zm_vec h);
double zm_g2(zm_ggx a, zm_vec wo, zm_vec wi);
double zm_schlick(double cosine, double f0);
double zm_conductor(double cosine, double eta, double k);
double zm_single(zm_ggx a, zm_vec wo, zm_vec wi, double f0);
double zm_pdf(zm_ggx a, zm_vec wo, zm_vec h);
bool zm_sample(zm_ggx a, zm_vec wo, double u, double v, zm_vec *h);
double zm_balance(double a, double b);
double zm_power(double a, double b);

bool zm_prepare(zm_table *table, double alpha);
double zm_albedo(const zm_table *table, double mu);
double zm_ms(const zm_table *table, double mo, double mi, double f_avg);
double zm_layer(const zm_table *table, zm_vec wo, zm_vec wi, double f0,
                double coat, double sheen);

#endif
