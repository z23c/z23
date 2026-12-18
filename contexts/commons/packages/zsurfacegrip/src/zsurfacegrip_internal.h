/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSURFACEGRIP_INTERNAL_H
#define ZSURFACEGRIP_INTERNAL_H

#include "zsurfacegrip/zsurfacegrip.h"

struct zsg_row {
    double mu_peak;
    double mu_slide;
    double slip_opt;
    double c_rr;
    double sinkage;
    double roughness_m;
    double wet_loss;
    double lat_ratio;
};

struct zsg_therm {
    double opt_c;
    double width_c;
    double floor_g;
};

struct zsg_acc {
    double mu;
    double slip;
    double c_rr;
    double sink;
    double rough;
    double lat;
};

const struct zsg_row *zsg_row_at(int surface);
double zsg_compound_scale(int compound, int surface);
double zsg_slip_scale(int compound);
const struct zsg_therm *zsg_therm_at(int compound);

bool zsg_request_ok(const struct zsg_request *req);
bool zsg_grip_sane(const struct zsg_grip *grip);

double zsg_hydro_ratio(double water_mm, double speed, double tread, double load_n);
double zsg_thermal_factor(int compound, double temp_c);
double zsg_next_temp(const struct zsg_request *req, double hydro, double mu);

void zsg_compose(const struct zsg_request *req, struct zsg_grip *out);

#endif
