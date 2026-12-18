// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zmechqual/zmechqual.h"

#include "zcad/zcad.h"
#include "zcalibrate/zcalibrate.h"
#include "zmaterialdb/zmaterialdb.h"
#include "zmechanism/zmechanism.h"
#include "zmesher/zmesher.h"
#include "zmotor/zmotor.h"

#include <math.h>
#include <string.h>

enum { ticks = 401, samples = 21 };
static const double length_m = 0.06;
static const zmec_gear_stage gear = {16, 64, 0.92, 0};

typedef struct {
    double torque[samples], angle[samples];
} readings;

// Map the actual extrusion vertices into two CCW loops, independent of face order.
static bool corners(double side, zmsh_point3 hex[8])
{
    struct zcad_param_table params = {0};
    if (!zcad_param_add(&params, "side", side, 0.002, 0.020))
        return false;
    double a = params.entries[0].value;
    struct zcad_xy profile[] = {{0, 0}, {a, 0}, {a, a}, {0, a}};
    struct zcad_mesh mesh;
    if (!zcad_extrude_profile(profile, 4, length_m, &mesh) || mesh.count != 12)
        return false;
    unsigned seen = 0;
    for (size_t i = 0; i < mesh.count; ++i) {
        const struct zcad_triangle *t = &mesh.triangles[i];
        struct zcad_vec vertices[] = {t->v0, t->v1, t->v2};
        for (size_t j = 0; j < 3; ++j) {
            struct zcad_vec v = vertices[j];
            unsigned k = (v.y > 0 ? 3u : 0u) ^ (v.x > 0 ? 1u : 0u);
            if (v.z > 0)
                k += 4;
            hex[k] = (zmsh_point3){v.x, v.y, v.z};
            seen |= 1u << k;
        }
    }
    return seen == 255;
}

static bool discretize(double side, zmq_report *r)
{
    zmsh_point3 h[8];
    zmsh_tet cells[6];
    if (!corners(side, h) || zmsh_hex_to_tets(h, 8, cells, 6) != 6)
        return false;
    r->min_radius_ratio = 1;
    for (size_t i = 0; i < 6; ++i) {
        const size_t *v = cells[i].v;
        zmsh_tet_metrics q;
        if (!zmsh_tet_quality(h[v[0]], h[v[1]], h[v[2]], h[v[3]], &q))
            return false;
        if (!(q.radius_ratio > 0.05 && q.min_dihedral_rad > 0.02))
            return false;
        r->min_radius_ratio = fmin(r->min_radius_ratio, q.radius_ratio);
        r->volume_m3 += q.signed_volume_m3;
    }
    return fabs(r->volume_m3 - length_m * side * side) < 1e-15;
}

static bool calibrate(const double truth[samples], double gain, double bias, zmq_error *e)
{
    double raw[samples], x[samples / 2 + 1], y[samples / 2 + 1];
    for (size_t i = 0; i < samples; ++i) {
        raw[i] = gain * truth[i] + bias;
        if (i % 2 == 0) {
            x[i / 2] = raw[i];
            y[i / 2] = truth[i];
        }
    }
    zcal_fit fit;
    zcal_data data = {samples / 2 + 1, x, y, NULL};
    if (!zcal_rom_poly_fit(data, 1, &fit) || !fit.converged)
        return false;
    for (size_t i = 1; i < samples; i += 2) {
        zcal_point p;
        if (!zcal_rom_poly_eval(&fit, raw[i], &p) || p.extrapolated || !isfinite(p.value))
            return false;
        e->raw_max = fmax(e->raw_max, fabs(raw[i] - truth[i]));
        e->compensated_max = fmax(e->compensated_max, fabs(p.value - truth[i]));
    }
    return e->compensated_max < e->raw_max && e->compensated_max < 1e-9;
}

static bool tick(const struct zmot_params *p, struct zmot_state *s, double inertia,
                 zmec_train *train, zmq_report *r)
{
    // Hold the speed-dependent output brake torque fixed during each 1 ms step.
    double load = 0.04 * train->speed_rad_s / (train->ratio * train->eta);
    struct zmot_state before = *s;
    if (!zmot_step(p, s, 12, load, 0.001) ||
        !zmec_gear_train_eval(&gear, 1, s->omega_rad_s, load, inertia, train))
        return false;
    double power = train->speed_rad_s * train->torque_nm;
    double work = train->torque_nm * (s->theta_rad - before.theta_rad) / train->ratio;
    double shaft = s->mechanical_output_j - before.mechanical_output_j;
    double input = s->electrical_input_j - before.electrical_input_j;
    if (!(power >= 0 && power <= 12 * s->current_a && work >= 0 &&
          work <= shaft && shaft <= input && fabs(work - shaft * train->eta) < 1e-12))
        return false;
    r->delivered_j += work;
    r->angle_rad = s->theta_rad / train->ratio;
    r->peak_torque_nm = fmax(r->peak_torque_nm, fabs(train->torque_nm));
    return r->peak_torque_nm <= 3;
}

static bool drive(double side, zmq_report *r, readings *trace)
{
    double inertia = r->mass_kg * (length_m * length_m / 3 + side * side / 12);
    zmec_train train;
    if (!zmec_gear_train_eval(&gear, 1, 0, 0, inertia, &train))
        return false;
    struct zmot_params p = {
        .model = ZMOT_DC, .R_ohm = 0.8, .L_h = 0.02, .kt_nm_per_a = 0.05,
        .ke_v_per_rad_s = 0.05, .inertia_kg_m2 = 0.002 + train.reflected_kg_m2,
        .viscous_b_nm_s = 0.0001, .max_current_a = 20, .max_voltage_v = 24,
        .thermal_cap_j_per_k = 150, .thermal_res_k_per_w = 2.5, .ambient_k = 293.15,
        .tempco_copper_per_k = 0.00393, .max_winding_k = 400
    };
    struct zmot_state start;
    if (!zmot_init(&p, &start))
        return false;
    struct zmot_state s = start;
    for (size_t i = 0; i < ticks; ++i) {
        if (!tick(&p, &s, inertia, &train, r))
            return false;
        if (i % 20 == 0) {
            trace->torque[i / 20] = train.torque_nm;
            trace->angle[i / 20] = r->angle_rad;
        }
    }
    struct zmot_energy_audit audit;
    if (!zmot_energy_audit(&p, &start, &s, &audit) || !audit.balanced)
        return false;
    r->electrical_j = audit.electrical_input_j;
    r->shaft_j = audit.mechanical_output_j;
    return r->delivered_j > 0 && r->delivered_j <= r->shaft_j && r->shaft_j <= r->electrical_j;
}

static uint64_t digest(const zmq_report *r)
{
    const double fields[] = {
        r->volume_m3, r->min_radius_ratio, r->mass_kg, r->electrical_j,
        r->shaft_j, r->delivered_j, r->angle_rad, r->peak_torque_nm,
        r->peak_stress_pa, r->peak_strain, r->yield_margin,
        r->torque_nm.raw_max, r->torque_nm.compensated_max,
        r->angle_error_rad.raw_max, r->angle_error_rad.compensated_max
    };
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
        if (!(fields[i] >= 0 && fields[i] < 1e9))
            return 0;
        uint64_t n = (uint64_t)(fields[i] * 1e9 + 0.5);
        for (unsigned j = 0; j < 8; ++j) {
            hash ^= n & 255;
            hash *= UINT64_C(1099511628211);
            n >>= 8;
        }
    }
    return hash;
}

bool zmq_qualify(double side, zmq_report *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    zmq_report r = {0};
    if (!(side >= 0.002 && side <= 0.020) || !discretize(side, &r))
        return false;
    const zmdb_material *alloy = zmdb_lookup_by_id(NULL, ZMDB_ALUMINUM_6061_T6);
    if (!alloy || !(alloy->youngs_modulus_pa > 0))
        return false;
    r.mass_kg = r.volume_m3 * alloy->density_kg_m3;
    readings trace;
    if (!drive(side, &r, &trace) || !(r.peak_torque_nm > 0))
        return false;
    r.peak_stress_pa = 6 * r.peak_torque_nm / (side * side * side);
    r.peak_strain = r.peak_stress_pa / alloy->youngs_modulus_pa;
    r.yield_margin = alloy->yield_strength_pa / r.peak_stress_pa - 1;
    if (!(r.yield_margin >= 1) ||
        !calibrate(trace.torque, 1.04, 0.03, &r.torque_nm) ||
        !calibrate(trace.angle, 0.97, -0.02, &r.angle_error_rad))
        return false;
    r.digest = digest(&r);
    if (!r.digest)
        return false;
    *out = r;
    return true;
}

uint64_t zmq_qualify_all(zmq_report *out)
{
    return zmq_qualify(0.012, out) ? out->digest : 0;
}
