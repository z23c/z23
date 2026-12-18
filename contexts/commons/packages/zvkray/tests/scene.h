/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZVKR_TEST_SCENE_H
#define ZVKR_TEST_SCENE_H

#include <zvkray/zvkray.h>

enum { CELLS = 6, VERTICES = 4 * CELLS, TRIANGLES = 2 * CELLS, INSTANCES = 5 };

struct scene {
    float xyz[VERTICES * 3];
    uint32_t indices[TRIANGLES * 3];
    struct zvkr_blas blas;
    struct zvkr_bvh_node blas_nodes[2 * TRIANGLES];
    uint32_t primitives[TRIANGLES], blas_scratch[TRIANGLES];
    struct zvkr_instance instances[INSTANCES];
    struct zvkr_instance_cache cache[INSTANCES];
    struct zvkr_tlas tlas;
    struct zvkr_bvh_node tlas_nodes[2 * INSTANCES];
    uint32_t order[INSTANCES], tlas_scratch[INSTANCES];
};

void prepare_scene(struct scene *s);
enum zcontract_err build_blas(struct scene *s);
enum zcontract_err build_tlas(struct scene *s);
void parity(struct scene *s);

#endif
