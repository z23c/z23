/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZVFX_INTERNAL_H
#define ZVFX_INTERNAL_H

#include "zvfxgraph/zvfxgraph.h"

#define ZVFX_MAGIC UINT32_C(0x5a564658)

struct zvfx_span { const void *base; size_t bytes; };

struct zvfx_plan {
    uint32_t births, survivors;
    struct zvfx_step_stats stats;
};

bool zvfx_finite_n(const double *values, size_t count);
bool zvfx_unit_interval(double value);
bool zvfx_color_ok(const double color[4]);
double zvfx_length(const double v[3]);
void zvfx_normalize(double v[3]);
bool zvfx_overlap(struct zvfx_span a, struct zvfx_span b);
enum zvfx_err zvfx_extra_disjoint(const struct zvfx_graph *graph,
                                  const void *extra, size_t bytes);
enum zvfx_err zvfx_node_check(const struct zvfx_node *node);
enum zvfx_err zvfx_graph_check(const struct zvfx_graph *graph);
enum zvfx_err zvfx_particle_check(const struct zvfx_particle *particle);

uint64_t zvfx_splitmix(uint64_t *state);
double zvfx_random_unit(uint64_t *state);
enum zvfx_err zvfx_birth_plan(const struct zvfx_node *node, double dt,
                              uint32_t *count, double *next_fraction);
enum zvfx_err zvfx_count_births(const struct zvfx_graph *graph, double dt,
                                uint32_t *out_count);
void zvfx_spawn_one(const struct zvfx_node *node, uint64_t *rng,
                    uint64_t particle_id, struct zvfx_particle *out);
void zvfx_emit_all(struct zvfx_graph *graph, double dt);

enum zvfx_err zvfx_apply_forces(const struct zvfx_graph *graph, double dt,
                                struct zvfx_particle *particle);
enum zvfx_err zvfx_simulate(const struct zvfx_graph *graph, double dt,
                            struct zvfx_particle *particle, bool *alive,
                            uint32_t *collisions);
void zvfx_color_particles(struct zvfx_graph *graph);

#endif
