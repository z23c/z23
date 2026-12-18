// SPDX-License-Identifier: Apache-2.0
#include "zstr_internal.h"
#include <math.h>

bool zstr_init(zstr_world *w, zstr_limits limits) {
  if (!w || !limits.max_resident_bytes || !limits.max_upload_bytes_per_frame ||
      !limits.max_ops_per_frame)
    return false;
  *w = (zstr_world){.limits = limits};
  atomic_store(&w->busy, false);
  return true;
}

bool zstr_tick(zstr_world *w, zstr_camera cam, uint64_t faults,
               zstr_frame *out) {
  if (!w || !isfinite(cam.lookahead_s) || cam.lookahead_s < 0)
    return false;
  for (unsigned j = 0; j < 3; j++)
    if (!isfinite(cam.pos[j]) || !isfinite(cam.vel[j]))
      return false;
  zstr_lock(w);
  if (!zstr_external(w, out, sizeof *out))
    return zstr_unlock(w, false);
  *out = (zstr_frame){};
  w->stats.frames++;
  w->stats.upload_bytes = 0;
  zstr_finish_frame(w, faults, out);
  zstr_schedule(w, cam, out);
  out->stats = w->stats;
  return zstr_unlock(w, true);
}

// Non-cryptographic replay checksum. Omit addresses, lock state and padding.
static uint64_t mix(uint64_t h, uint64_t value) {
  return (h ^ value) * UINT64_C(1099511628211);
}

static uint32_t bits(float f) {
  static_assert(sizeof f == sizeof(uint32_t));
  uint32_t u;
  memcpy(&u, &f, sizeof u);
  return u;
}

static uint64_t revision_hash(uint64_t h, const zstr_revision *r) {
  h = mix(mix(mix(h, r->rev), r->size), r->borrows);
  for (unsigned i = 0; i < 32; i++)
    h = mix(h, r->content_hash[i]);
  return h;
}

static uint64_t page_hash(uint64_t h, const zstr_page *p) {
  for (unsigned i = 0; i < 3; i++)
    h = mix(h, bits(p->bounds.center[i]));
  h = mix(mix(h, bits(p->bounds.radius)), p->bounds.byte_size);
  h = mix(mix(h, p->bounds.lod_level), p->state);
  return mix(mix(mix(h, p->pinned), p->borrows), p->operation);
}

uint64_t zstr_digest(zstr_world *w) {
  if (!w)
    return 0;
  zstr_lock(w);
  zstr_stats t = w->stats;
  uint64_t fields[] = {w->limits.max_resident_bytes,
                       w->limits.max_upload_bytes_per_frame,
                       w->limits.max_ops_per_frame,
                       w->serial,
                       t.frames,
                       t.reserved_bytes,
                       t.resident_bytes,
                       t.upload_bytes,
                       t.hitches,
                       t.evictions,
                       t.rollbacks,
                       t.reclaimed};
  uint64_t h = UINT64_C(14695981039346656037);
  for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++)
    h = mix(h, fields[i]);
  for (unsigned i = 0; i < ZSTR_SLOTS; i++) {
    const zstr_slot *s = &w->slots[i];
    h = revision_hash(h, &s->active);
    h = revision_hash(h, &s->prev);
    h = revision_hash(h, &s->staged);
    h = mix(h, s->probation);
  }
  for (unsigned i = 0; i < ZSTR_PAGES; i++)
    h = page_hash(h, &w->pages[i]);
  for (unsigned i = 0; i < ZSTR_LEASES; i++) {
    const zstr_borrow *b = &w->leases[i];
    h = mix(mix(mix(mix(h, b->ticket), b->rev), b->page), b->id);
  }
  zstr_unlock(w, true);
  return h;
}
