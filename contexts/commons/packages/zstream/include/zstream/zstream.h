// SPDX-License-Identifier: Apache-2.0
#ifndef ZSTREAM_H
#define ZSTREAM_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

enum { ZSTR_SLOTS = 64, ZSTR_PAGES = 256, ZSTR_LEASES = 512 };

typedef struct {
  uint64_t max_resident_bytes, max_upload_bytes_per_frame;
  unsigned max_ops_per_frame;
} zstr_limits;

typedef struct {
  float pos[3], vel[3], lookahead_s;
} zstr_camera;

typedef enum {
  ZSTR_UNLOADED,
  ZSTR_QUEUED,
  ZSTR_UPLOADING,
  ZSTR_RESIDENT,
  ZSTR_EVICTING
} zstr_state;

typedef struct {
  float center[3], radius;
  uint64_t byte_size;
  unsigned lod_level;
} zstr_bounds;

typedef struct {
  zstr_bounds bounds;
  zstr_state state;
  bool pinned;
  unsigned borrows;
  uint64_t operation;
} zstr_page;

typedef struct {
  uint64_t rev;
  const void *data;
  size_t size;
  uint8_t content_hash[32];
  unsigned borrows;
} zstr_revision;

typedef struct {
  zstr_revision active, prev, staged;
  bool probation;
} zstr_slot;

typedef struct zstr_world zstr_world;
typedef struct {
  const zstr_world *owner;
  uint64_t ticket, rev;
  unsigned index, id;
  bool page;
  const void *data;
  size_t size;
} zstr_borrow;

typedef struct {
  const zstr_world *owner;
  uint64_t operation, bytes;
  unsigned page_id;
  bool evict;
} zstr_command;

typedef struct {
  uint64_t frames, reserved_bytes, resident_bytes, upload_bytes;
  uint64_t hitches, evictions, rollbacks, reclaimed;
} zstr_stats;

typedef struct {
  zstr_command commands[ZSTR_PAGES];
  const void *released[ZSTR_SLOTS];
  unsigned count;
  zstr_stats stats;
} zstr_frame;

// Initialize once at a stable address. Fields are private during operation.
struct zstr_world {
  atomic_bool busy;
  zstr_limits limits;
  zstr_stats stats;
  uint64_t serial;
  zstr_slot slots[ZSTR_SLOTS];
  zstr_page pages[ZSTR_PAGES];
  zstr_borrow leases[ZSTR_LEASES];
};

bool zstr_init(zstr_world *, zstr_limits);
bool zstr_stage_revision(zstr_world *, unsigned slot, uint64_t rev,
                         const void *data, size_t size,
                         const uint8_t expected[32]);
bool zstr_commit_swap(zstr_world *, unsigned slot);
bool zstr_rollback(zstr_world *, unsigned slot);
bool zstr_borrow_begin(zstr_world *, unsigned slot, zstr_borrow *);
bool zstr_page_begin(zstr_world *, unsigned page, zstr_borrow *);
bool zstr_borrow_end(zstr_world *, zstr_borrow);
bool zstr_register_page(zstr_world *, unsigned page, zstr_bounds);
bool zstr_pin(zstr_world *, unsigned page, bool pinned);
bool zstr_complete(zstr_world *, zstr_command, bool success);
// One bit per faulted slot during the preceding frame.
bool zstr_tick(zstr_world *, zstr_camera, uint64_t faults, zstr_frame *);
uint64_t zstr_digest(zstr_world *);

#endif
