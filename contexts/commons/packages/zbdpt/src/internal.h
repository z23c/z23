/* Copyright 2026 Rhett Creighton. */
#ifndef ZB_INTERNAL_H
#define ZB_INTERNAL_H
#include "zbdpt/zbdpt.h"
#include <math.h>
#define ZB_PI 3.14159265358979323846
typedef zb_vec vec;
typedef struct {
    const zb_scene *scene;
    vec normal[ZB_FACES];
    double area[ZB_FACES], luminous;
} geometry;

static inline bool overlaps(const void *a, size_t m, const void *b, size_t n)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < m : x - y < n;
}

static inline vec scale(vec v, double k)
{
    return (vec){v.x*k, v.y*k, v.z*k};
}

static inline vec add(vec a, vec b)
{
    return (vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline vec sub(vec a, vec b)
{
    return add(a, scale(b, -1));
}

static inline double dot(vec a, vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

bool zb_prepare(geometry *g, const zb_scene *scene);
void zb_walk(const geometry *g, uint64_t *state, bool light, zb_path *path);
bool zb_visible(const geometry *g, zb_vertex a, zb_vertex b);
#endif
