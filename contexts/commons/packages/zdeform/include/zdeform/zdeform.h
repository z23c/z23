/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDEFORM_H
#define ZDEFORM_H

#include <stddef.h>

enum { ZDEF_MAX_SUBSTEPS = 128, ZDEF_ITERATIONS = 12 };

struct zdef_particle {
    double pos[3], prev_pos[3], vel[3], inv_mass;
    /* Private scratch, zero between calls. */
    double x[3], old[3], v[3], normal;
};

struct zdef_constraint {
    size_t index[4];
    unsigned arity;
    double rest, compliance, max_strain;
    bool broken;
    /* Private substep state. */
    double lambda;
    bool fractured;
};

struct zdef_world {
    struct zdef_particle *particles;
    struct zdef_constraint *constraints;
    size_t particle_count, capacity, count, broken_count;
    double gravity[3], damping;
    bool ground;
    double ground_y, friction;
};

/* Borrow initialized particles and disjoint constraint storage. Returns false
 * with a zero world on error. Other failures preserve the existing state. */
bool zdef_init(struct zdef_world *w, struct zdef_particle *particles, size_t n,
               struct zdef_constraint *constraints, size_t capacity);
/* Zero max_strain disables fracture. Rest length is in metres. */
bool zdef_add_distance(struct zdef_world *w, size_t a, size_t b,
                       double rest, double compliance, double max_strain);
/* Capture signed rest volume in the supplied vertex order. */
bool zdef_add_tet_volume(struct zdef_world *w, size_t a, size_t b,
                         size_t c, size_t d, double compliance);
bool zdef_set_ground(struct zdef_world *w, double y, double friction);
bool zdef_step(struct zdef_world *w, double dt, unsigned substeps);

#endif
