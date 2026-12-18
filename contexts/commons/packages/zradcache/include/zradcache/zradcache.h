#ifndef ZRADCACHE_H
#define ZRADCACHE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    float position[3], normal[3], distance;
} zradcache_point;

typedef struct {
    int32_t xyz[3];
    unsigned octant, lod;
} zradcache_key;

typedef struct {
    zradcache_key key;
    double lobes[8], sh[4], variance;
    uint64_t touched;
    uint32_t samples;
} zradcache_cell;

typedef struct {
    zradcache_cell *cells;
    size_t capacity;
    float spacing;
    unsigned levels;
    uint64_t clock, max_age;
    size_t last_probes; /* Slots examined by the most recent valid lookup. */
} zradcache;

typedef struct {
    bool hit;
    double irradiance, priority;
    zradcache_cell cell;
} zradcache_result;

/* Storage remains exclusive to the cache. Zero age disables expiration. */
bool zradcache_init(zradcache *cache, zradcache_cell *cells, size_t capacity,
                    float spacing, unsigned levels, uint64_t max_age);
bool zradcache_update(zradcache *cache, zradcache_point point, const float lobes[8]);
zradcache_result zradcache_read(zradcache *cache, zradcache_point point, float area);
double zradcache_box_flux(float side, float radiance);

#endif
