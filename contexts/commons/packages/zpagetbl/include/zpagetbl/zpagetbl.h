// SPDX-License-Identifier: Apache-2.0
#ifndef ZPAGETBL_H
#define ZPAGETBL_H
#include <stddef.h>
#include <stdint.h>

typedef enum {
  ZPT_OK,
  ZPT_ERR_INVALID,
  ZPT_ERR_CAPACITY,
  ZPT_ERR_STALE,
  ZPT_ERR_PINNED,
  ZPT_ERR_OVERFLOW,
  ZPT_ERR_MISSING,
  ZPT_ERR_DUPLICATE
} zpt_status;
enum {
  ZPT_RESIDENT = 1,
  ZPT_STREAMING = 2,
  ZPT_PINNED = 4,
  ZPT_DIRTY = 8,
  ZPT_ACTIVE = 1
};

typedef struct {
  uint32_t mesh_id, page_idx;
} zpt_key;
typedef struct {
  size_t slot;
  uint64_t generation;
} zpt_handle;
typedef struct {
  zpt_key key;
  uint64_t byte_size;
  unsigned flags;
} zpt_page;
// The bucket belongs to the hash index independently of the physical slot.
typedef struct {
  zpt_page page;
  uint64_t generation;
  size_t bucket;
} zpt_slot;
typedef struct {
  zpt_slot *slots;
  size_t cap, count;
  uint64_t resident_bytes, pinned_bytes;
} zpt_table;

zpt_status zpt_init(zpt_table *table, zpt_slot *slots, size_t cap);
// Replacing a binding invalidates its handle. Each key has at most one slot.
zpt_status zpt_bind(zpt_table *table, size_t slot, zpt_page page,
                    zpt_handle *out);
zpt_status zpt_lookup(const zpt_table *table, zpt_key key, zpt_handle *out);
zpt_status zpt_resolve(const zpt_table *table, zpt_handle handle,
                       zpt_page *out);
zpt_status zpt_set_flags(zpt_table *table, zpt_handle handle, unsigned flags);
zpt_status zpt_evict(zpt_table *table, zpt_handle handle);

typedef struct {
  float pos[3];
} zpt_point;
typedef struct {
  uint32_t probe_id;
  zpt_point center;
  float radius;
  unsigned flags;
} zpt_probe;
typedef struct {
  double dist2;
  uint32_t probe_id;
} zpt_hit;
typedef struct {
  zpt_probe *nodes;
  size_t cap, count;
  float max_radius;
} zpt_index;

// Build rearranges the first count elements of storage in place.
zpt_status zpt_probe_build(zpt_index *index, zpt_probe *storage, size_t cap,
                           size_t count);
// Both queries write at most capacity hits in (dist2, probe_id) order.
// Insufficient output space fails without returning a partial result.
zpt_status zpt_probe_knn(const zpt_index *index, zpt_point center, size_t k,
                         zpt_hit *hits, size_t capacity, size_t *written);
zpt_status zpt_probe_radius(const zpt_index *index, zpt_point center,
                            float radius, zpt_hit *hits, size_t capacity,
                            size_t *written);
zpt_status zpt_digest(const zpt_table *table, const zpt_index *index,
                      uint64_t *out);
#endif
