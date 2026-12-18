// SPDX-License-Identifier: Apache-2.0
#include "zpt_internal.h"

zpt_status zpt_init(zpt_table *t, zpt_slot *slots, size_t cap) {
  if (!cap)
    return ZPT_ERR_CAPACITY;
  if (cap > SIZE_MAX / sizeof(*slots))
    return ZPT_ERR_OVERFLOW;
  if (!zpt_disjoint((zpt_span){t, sizeof(*t)},
                    (zpt_span){slots, cap * sizeof(*slots)}))
    return ZPT_ERR_INVALID;
  for (size_t i = 0; i < cap; i++)
    slots[i] = (zpt_slot){0};
  *t = (zpt_table){.slots = slots, .cap = cap};
  return ZPT_OK;
}

// Zero terminates a chain, SIZE_MAX marks a deletion, other values are slot+1.
static size_t bucket(const zpt_table *t, zpt_key key, bool insert) {
  uint64_t hash = ((uint64_t)key.mesh_id << 32) | key.page_idx;
  hash = (hash ^ (hash >> 33)) * UINT64_C(0xff51afd7ed558ccd);
  size_t start = (hash ^ (hash >> 33)) % t->cap;
  for (size_t i = 0; i < t->cap; i++) {
    size_t b = (start + i) % t->cap;
    size_t v = t->slots[b].bucket;
    if (!v || (insert && v == SIZE_MAX))
      return b;
    if (v == SIZE_MAX)
      continue;
    zpt_key current = t->slots[v - 1].page.key;
    if (current.mesh_id == key.mesh_id && current.page_idx == key.page_idx)
      return b;
  }
  return SIZE_MAX;
}
static size_t find_key(const zpt_table *t, zpt_key key) {
  size_t b = bucket(t, key, false);
  return b == SIZE_MAX || !t->slots[b].bucket ? SIZE_MAX : b;
}
zpt_status zpt_lookup(const zpt_table *t, zpt_key key, zpt_handle *out) {
  if (!zpt_table_output(t, (zpt_span){out, sizeof(*out)}))
    return ZPT_ERR_INVALID;
  size_t b = find_key(t, key);
  if (b == SIZE_MAX)
    return ZPT_ERR_MISSING;
  size_t slot = t->slots[b].bucket - 1;
  *out = (zpt_handle){slot, t->slots[slot].generation};
  return ZPT_OK;
}
static bool live(const zpt_table *t, zpt_handle h) {
  return t && t->slots && h.slot < t->cap && t->slots[h.slot].page.byte_size &&
         t->slots[h.slot].generation == h.generation;
}
zpt_status zpt_resolve(const zpt_table *t, zpt_handle h, zpt_page *out) {
  if (!zpt_table_output(t, (zpt_span){out, sizeof(*out)}))
    return ZPT_ERR_INVALID;
  if (!live(t, h))
    return ZPT_ERR_STALE;
  *out = t->slots[h.slot].page;
  return ZPT_OK;
}
static uint64_t bytes(zpt_page p, unsigned flag) {
  return p.flags & flag ? p.byte_size : 0;
}
static zpt_status account(zpt_table *t, zpt_page old, zpt_page next) {
  if (next.flags & ~15u)
    return ZPT_ERR_INVALID;
  if ((next.flags & ZPT_PINNED) && !(next.flags & ZPT_RESIDENT))
    return ZPT_ERR_INVALID;
  uint64_t base = t->resident_bytes - bytes(old, ZPT_RESIDENT);
  if (bytes(next, ZPT_RESIDENT) > UINT64_MAX - base)
    return ZPT_ERR_OVERFLOW;
  t->resident_bytes = base + bytes(next, ZPT_RESIDENT);
  t->pinned_bytes =
      t->pinned_bytes - bytes(old, ZPT_PINNED) + bytes(next, ZPT_PINNED);
  return ZPT_OK;
}
zpt_status zpt_set_flags(zpt_table *t, zpt_handle h, unsigned flags) {
  if (!live(t, h))
    return ZPT_ERR_STALE;
  zpt_page *p = &t->slots[h.slot].page, next = *p;
  next.flags = flags;
  zpt_status s = account(t, *p, next);
  if (s == ZPT_OK)
    *p = next;
  return s;
}
static zpt_status replace(zpt_table *t, size_t slot, zpt_page p) {
  zpt_slot *s = &t->slots[slot];
  if (s->page.flags & ZPT_PINNED)
    return ZPT_ERR_PINNED;
  if (s->generation == UINT64_MAX)
    return ZPT_ERR_OVERFLOW;
  zpt_status result = account(t, s->page, p);
  if (result != ZPT_OK)
    return result;
  if (s->page.byte_size) {
    t->slots[find_key(t, s->page.key)].bucket = SIZE_MAX;
    t->count--;
  }
  s->page = p;
  s->generation++;
  if (p.byte_size) {
    t->slots[bucket(t, p.key, true)].bucket = slot + 1;
    t->count++;
  }
  return ZPT_OK;
}
zpt_status zpt_bind(zpt_table *t, size_t slot, zpt_page p, zpt_handle *out) {
  if (!zpt_table_output(t, (zpt_span){out, sizeof(*out)}) || !p.byte_size)
    return ZPT_ERR_INVALID;
  if (slot >= t->cap)
    return ZPT_ERR_CAPACITY;
  size_t b = find_key(t, p.key);
  if (b != SIZE_MAX && t->slots[b].bucket != slot + 1)
    return ZPT_ERR_DUPLICATE;
  zpt_status result = replace(t, slot, p);
  if (result == ZPT_OK)
    *out = (zpt_handle){slot, t->slots[slot].generation};
  return result;
}
zpt_status zpt_evict(zpt_table *t, zpt_handle h) {
  if (!live(t, h))
    return ZPT_ERR_STALE;
  return replace(t, h.slot, (zpt_page){0});
}
