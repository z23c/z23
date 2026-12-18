// SPDX-License-Identifier: Apache-2.0
#include "zpt_internal.h"
#include <float.h>
#include <limits.h>
#include <string.h>

static_assert(CHAR_BIT == 8 && sizeof(float) == 4 && FLT_MANT_DIG == 24 &&
              DBL_MANT_DIG == 53);

bool zpt_disjoint(zpt_span a, zpt_span b) {
  uintptr_t x = (uintptr_t)a.ptr, y = (uintptr_t)b.ptr;
  if (!x || !y || a.bytes > UINTPTR_MAX - x || b.bytes > UINTPTR_MAX - y)
    return false;
  return x + a.bytes <= y || y + b.bytes <= x;
}
bool zpt_table_output(const zpt_table *t, zpt_span out) {
  return t && t->cap && t->cap <= SIZE_MAX / sizeof(zpt_slot) &&
         t->count <= t->cap && zpt_disjoint((zpt_span){t, sizeof(*t)}, out) &&
         zpt_disjoint((zpt_span){t->slots, t->cap * sizeof(zpt_slot)}, out);
}
bool zpt_index_output(const zpt_index *idx, zpt_span out) {
  return idx && idx->cap && idx->cap <= SIZE_MAX / sizeof(zpt_probe) &&
         idx->count <= idx->cap &&
         zpt_disjoint((zpt_span){idx, sizeof(*idx)}, out) &&
         zpt_disjoint((zpt_span){idx->nodes, idx->cap * sizeof(zpt_probe)},
                      out);
}
// Non-cryptographic fingerprint, low byte first, independent of struct padding.
static uint64_t mix(uint64_t h, uint64_t v) {
  for (unsigned i = 0; i < 8; i++) {
    h = (h ^ (v & 255)) * UINT64_C(1099511628211);
    v >>= 8;
  }
  return h;
}
static uint32_t bits(float f) {
  uint32_t v;
  memcpy(&v, &f, sizeof(v));
  return v;
}
zpt_status zpt_digest(const zpt_table *t, const zpt_index *idx, uint64_t *out) {
  zpt_span dst = {out, sizeof(*out)};
  if (!zpt_table_output(t, dst) || !zpt_index_output(idx, dst))
    return ZPT_ERR_INVALID;
  if (!zpt_table_output(t, (zpt_span){idx, sizeof(*idx)}) ||
      !zpt_table_output(t,
                        (zpt_span){idx->nodes, idx->cap * sizeof(zpt_probe)}))
    return ZPT_ERR_INVALID;
  uint64_t h = mix(UINT64_C(14695981039346656037), t->cap);
  h = mix(mix(mix(h, t->count), t->resident_bytes), t->pinned_bytes);
  for (size_t i = 0; i < t->cap; i++) {
    zpt_page p = t->slots[i].page;
    h = mix(h, t->slots[i].generation);
    h = mix(mix(h, p.key.mesh_id), p.key.page_idx);
    h = mix(mix(h, p.byte_size), p.flags);
  }
  h = mix(mix(h, idx->cap), idx->count);
  for (size_t i = 0; i < idx->count; i++) {
    zpt_probe p = idx->nodes[i];
    h = mix(h, p.probe_id);
    for (unsigned j = 0; j < 3; j++)
      h = mix(h, bits(p.center.pos[j]));
    h = mix(mix(h, bits(p.radius)), p.flags);
  }
  *out = h;
  return ZPT_OK;
}
