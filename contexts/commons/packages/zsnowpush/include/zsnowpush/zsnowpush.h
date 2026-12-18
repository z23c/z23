/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZSNOWPUSH_H
#define ZSNOWPUSH_H

#include <stddef.h>
#include <stdint.h>

#include "zcontract/zcontract.h"
#include "zmpmsnow/zmpmsnow.h"
#include "zplow/zplow.h"
#include "zsnowfield/zsnowfield.h"

enum {
    ZSNP_MPM_SIDE = 8,
    ZSNP_MPM_GRID = ZSNP_MPM_SIDE * ZSNP_MPM_SIDE,
    ZSNP_MPM_PARTICLES = 16
};

struct zsnp_config {
    double max_carry_kg;         /* Max moldboard carry mass before full spill (kg) */
    double cast_offset_m;        /* Lateral cast offset beyond trailing wing tip (m) */
    double cast_spread_m;        /* Windrow plume spread width (m) */
    double min_repose_deg;       /* Dry fresh powder angle of repose (deg) */
    double max_repose_deg;       /* Wet compacted curb bank angle of repose (deg) */
    uint32_t repose_iterations;  /* Local avalanche relaxation iterations per step */
    uint32_t repose_margin_cells;/* Margin around blade AABB for relaxation */
    double shear_strength_pa;    /* Base snowpack shear cutting strength (Pa) */
    double snow_friction_mu;     /* Snow-on-steel moldboard sliding friction */
    double compaction_gain;      /* Compaction added to displaced windrow snow [0, 1] */
    bool enable_mpm_kernel;      /* Run near-blade zmpmsnow plastic shear kernel */
};

struct zsnp_reaction {
    double drag_n;               /* Positive resistive drag opposing vehicle +X (N) */
    double side_n;               /* Lateral snow force on blade (+Y left, N) */
    double lift_n;               /* Upward wedge lift force on blade (N) */
    double yaw_nm;               /* Induced yaw torque on blade about hitch (Nm) */
    double cop_offset_m;         /* Lateral center-of-pressure offset (+left, m) */
    double swept_mass_kg;        /* Snow mass cut from road cells this step (kg) */
    double cast_mass_kg;         /* Snow mass deposited into windrow/export this step (kg) */
    double avalanche_mass_kg;    /* Snow mass relaxed downslope this step (kg) */
    double cleared_area_m2;      /* Newly exposed road cell area this step (m^2) */
    double mpm_hardening;        /* Effective zmpmsnow plastic hardening factor */
};

struct zsnp_solver {
    double carry_mass_kg;        /* In-flight snow currently carried on moldboard (kg) */
    double carry_density_kg_m3;  /* Bulk density of carried snow (kg/m^3) */
    double carry_temp_c;         /* Temperature of carried snow (C) */
    double carry_liquid;         /* Liquid fraction of carried snow [0, 1] */
    double carry_compaction;     /* Compaction of carried snow [0, 1] */
    double total_swept_mass_kg;
    double total_cast_mass_kg;
    double total_avalanche_kg;
    double total_cleared_area_m2;
    double mpm_hardening;
    double mpm_compaction_boost;
    zmp_config mpm_cfg;
    zmp_particle mpm_particles[ZSNP_MPM_PARTICLES];
    zmp_node mpm_grid[ZSNP_MPM_GRID];
};

/* Default configuration for municipal snow displacement and windrow formation. */
struct zsnp_config zsnp_default_config(void);

/* Validate displacement solver configuration. */
enum zcontract_err zsnp_validate_config(const struct zsnp_config *cfg);

/* Initialize caller-owned solver and near-blade zmpmsnow shear kernel. */
enum zcontract_err zsnp_init(const struct zsnp_config *cfg,
                             struct zsnp_solver *solver);

/* Step snow displacement, windrow casting, MPM shear, and avalanche relaxation. */
enum zcontract_err zsnp_step(const struct zsnp_config *cfg,
                             const struct zplw_state *plow,
                             double forward_speed_m_s,
                             double dt_s,
                             struct zsnf_field *field,
                             struct zsnp_solver *solver,
                             struct zsnp_reaction *out_reaction);

/* Deposit remaining moldboard carry mass onto the field (or export at boundary). */
enum zcontract_err zsnp_flush_carry(const struct zsnp_config *cfg,
                                    const struct zplw_state *plow,
                                    struct zsnf_field *field,
                                    struct zsnp_solver *solver);

/* Run conservative angle-of-repose relaxation on a rectangular grid sub-region. */
enum zcontract_err zsnp_relax_region(const struct zsnp_config *cfg,
                                     struct zsnf_field *field,
                                     uint32_t x0, uint32_t y0,
                                     uint32_t x1, uint32_t y1,
                                     double *out_moved_kg);

/* Convert reaction into zplow snow resistance input struct. */
struct zplw_snow_resistance zsnp_to_plow_resistance(const struct zsnp_reaction *r);

/* Combined mass conservation error: |(field_mass + carry_mass) - expected| (kg). */
double zsnp_conservation_error_kg(const struct zsnf_field *field,
                                  const struct zsnp_solver *solver);

/* Deterministic FNV-1a replay digest of solver state via zcontract. */
uint64_t zsnp_digest(const struct zsnp_solver *solver);

#endif
