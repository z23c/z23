/* Copyright 2026 Rhett Creighton. */
#ifndef ZBDPT_H
#define ZBDPT_H
#include <stddef.h>
#include <stdint.h>

enum { ZB_DEPTH = 32, ZB_FACES = 64 };
typedef struct { double x, y, z; } zb_vec;
typedef struct {
    zb_vec origin, u, v;
    double rho, emission;
    bool triangle, mirror;
} zb_face;
typedef struct {
    size_t count, camera, depth;
    zb_face face[ZB_FACES];
} zb_scene;
typedef struct { zb_vec point; size_t face; } zb_vertex;
typedef struct { size_t count; zb_vertex vertex[ZB_DEPTH]; } zb_path;
typedef struct {
    zb_path light, camera;
    double bdpt, pt;
} zb_sample;

/* Entry i gives the density of vertex i from its left and right,
   respectively. The two outer entries include endpoint selection. */
typedef struct { double forward, reverse; bool delta; } zb_pdf;
bool zb_weights(const zb_pdf *pdf, size_t count, double *weights);
bool zb_trace(const zb_scene *scene, uint64_t *state, zb_sample *sample);
#endif
