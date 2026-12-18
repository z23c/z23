/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSURFEL_H
#define ZSURFEL_H

#include <stdint.h>

typedef struct { double v[3]; } zsr_vec;
typedef struct {
    zsr_vec pos, unit_normal, albedo, direct_radiance;
    double radius;
} zsr_disk;

typedef struct {
    zsr_disk disk;
    zsr_vec indirect_irradiance, variance;
    double weight_sum;
    uint64_t age;
    uint32_t next;
    bool active;
} zsr_surfel;

typedef struct {
    zsr_surfel *slots;
    uint32_t *heads;
    uint32_t capacity, buckets, count;
    uint64_t clock;
    double cell_size;
} zsr_grid;

typedef bool (*zsr_occluded)(zsr_vec receiver, zsr_vec emitter, void *context);

bool zsr_init(zsr_grid *grid, zsr_surfel *slots, uint32_t capacity,
              uint32_t *heads, uint32_t buckets, double cell_size);
/* Returns the new or refreshed slot, or UINT32_MAX on invalid input. */
uint32_t zsr_place(zsr_grid *grid, zsr_disk disk, double view_distance,
                   double threshold);
bool zsr_coverage(const zsr_grid *grid, zsr_vec pos, zsr_vec normal, double *out);
bool zsr_set_direct(zsr_grid *grid, uint32_t index, zsr_vec radiance);
/* Invalid arguments give -1. Coincident or back-facing disks give zero. */
double zsr_form_factor(zsr_vec pos, zsr_vec normal, zsr_disk emitter);
bool zsr_gather(zsr_grid *grid, double alpha, zsr_occluded occluded, void *context);
bool zsr_query(const zsr_grid *grid, zsr_vec pos, zsr_vec normal, zsr_vec *out);
bool zsr_invalidate_aabb(zsr_grid *grid, zsr_vec lower, zsr_vec upper);
uint64_t zsr_digest(const zsr_grid *grid);
bool zsr_reference(void);

#endif
