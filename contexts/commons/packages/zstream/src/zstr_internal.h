// SPDX-License-Identifier: Apache-2.0
#ifndef ZSTR_INTERNAL_H
#define ZSTR_INTERNAL_H

#include "zstream/zstream.h"
#include <string.h>

static inline void zstr_lock(zstr_world *w) {
  while (atomic_exchange_explicit(&w->busy, true, memory_order_acquire)) {
  }
}

static inline bool zstr_unlock(zstr_world *w, bool result) {
  atomic_store_explicit(&w->busy, false, memory_order_release);
  return result;
}

static inline bool overlaps(const void *a, size_t n, const void *b, size_t m) {
  uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
  return x <= y ? y - x < n : x - y < m;
}

bool zstr_external(const zstr_world *, const void *, size_t);
void zstr_hash(const uint8_t *, size_t, uint8_t out[32]);
void zstr_finish_frame(zstr_world *, uint64_t faults, zstr_frame *);
void zstr_schedule(zstr_world *, zstr_camera, zstr_frame *);

#endif
