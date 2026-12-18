/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrd_internal.h"

#include <string.h>

static zrd_status snap_hash(const zrd_snap *s, const uint8_t *state) {
  uint64_t fnv = zrd_fnv64(state, s->state_len);
  uint64_t sha = zrd_sha3_64(state, s->state_len);
  if (fnv != s->fnv || sha != s->sha3)
    return ZRD_FORMAT;
  return ZRD_OK;
}

static zrd_status snap_copy(zrd_snap *s, const uint8_t *state, uint8_t *store,
                            size_t *used, size_t store_cap) {
  if (!s->state_len) {
    s->state = NULL;
    return ZRD_OK;
  }
  if (!store)
    return ZRD_ARG;
  if (*used > store_cap || s->state_len > store_cap - *used)
    return ZRD_BOUND;
  memcpy(store + *used, state, s->state_len);
  s->state = store + *used;
  *used += s->state_len;
  return ZRD_OK;
}

static zrd_status snap_head(const uint8_t **p, const uint8_t *end, zrd_snap *s,
                            const uint8_t **state) {
  const uint8_t *q = *p;
  if ((size_t)(end - q) < 28)
    return ZRD_TRUNC;
  s->tick = zrd_ld_u32(q);
  s->subsys_mask = zrd_ld_u32(q + 4);
  s->state_len = zrd_ld_u16(q + 8);
  s->pad = zrd_ld_u16(q + 10);
  s->fnv = zrd_ld_u64(q + 12);
  s->sha3 = zrd_ld_u64(q + 20);
  if (s->pad != 0 || (s->subsys_mask >> ZRD_SUBSYS) != 0u)
    return ZRD_FORMAT;
  if (s->state_len > ZRD_STATE_MAX)
    return ZRD_BOUND;
  *p = q + 28;
  if ((size_t)(end - *p) < s->state_len)
    return ZRD_TRUNC;
  *state = *p;
  *p += s->state_len;
  return ZRD_OK;
}

zrd_status zrd_snap_next(const uint8_t **p, const uint8_t *end, zrd_snap *s,
                         uint8_t *store, size_t *used, size_t store_cap) {
  const uint8_t *state = NULL;
  zrd_status st = snap_head(p, end, s, &state);
  if (st)
    return st;
  st = snap_hash(s, state);
  if (st)
    return st;
  if (!store)
    s->state = s->state_len ? state : NULL;
  if (!store)
    return ZRD_OK;
  return snap_copy(s, state, store, used, store_cap);
}

static zrd_status snap_guard(const uint8_t *src, size_t len, const zrd_hdr *h,
                             zrd_snap *out, uint8_t *store, size_t store_cap) {
  size_t out_len = (size_t)h->nsnap * sizeof *out;
  if (h->nsnap && !out)
    return ZRD_ARG;
  if (zrd_overlap(src, len, out, out_len))
    return ZRD_ALIAS;
  if (zrd_overlap(src, len, store, store_cap) ||
      zrd_overlap(out, out_len, store, store_cap))
    return ZRD_ALIAS;
  return ZRD_OK;
}

zrd_status zrd_decode_snaps(const uint8_t *src, size_t len, zrd_snap *out,
                            uint32_t cap, uint32_t *nout, uint8_t *store,
                            size_t store_cap) {
  zrd_hdr h;
  const uint8_t *p, *end;
  size_t used = 0;
  uint32_t i, prev = 0;
  zrd_status st;
  if (!nout)
    return ZRD_ARG;
  st = zrd_parse(src, len, &h);
  if (st)
    return st;
  if (h.nsnap > cap)
    return ZRD_BOUND;
  st = snap_guard(src, len, &h, out, store, store_cap);
  if (st)
    return st;
  p = src + h.snap_off;
  end = src + h.obs_off;
  for (i = 0; i < h.nsnap; i++) {
    st = zrd_snap_next(&p, end, &out[i], store, &used, store_cap);
    if (st)
      return st;
    if (!store && out[i].state_len)
      return ZRD_ARG;
    if (i && out[i].tick <= prev)
      return ZRD_ORDER;
    prev = out[i].tick;
  }
  if (p != end)
    return ZRD_FORMAT;
  *nout = h.nsnap;
  return ZRD_OK;
}

void zrd_obs_load(const uint8_t *rec, zrd_obs *o) {
  uint32_t i;
  o->tick = zrd_ld_u32(rec);
  o->subsys_mask = zrd_ld_u32(rec + 4);
  o->cum = zrd_ld_u64(rec + 8);
  for (i = 0; i < ZRD_SUBSYS; i++)
    o->hash[i] = zrd_ld_u32(rec + 16 + i * 4);
}

static int obs_bits(const zrd_obs *o) {
  uint32_t i;
  if ((o->subsys_mask >> ZRD_SUBSYS) != 0u)
    return 0;
  for (i = 0; i < ZRD_SUBSYS; i++) {
    if (((o->subsys_mask >> i) & 1u) == 0 && o->hash[i] != 0)
      return 0;
  }
  return 1;
}

static zrd_status obs_one(const zrd_obs *o, uint32_t i, uint32_t prev_tick,
                          uint64_t *prev_cum) {
  uint64_t want;
  if (i && o->tick <= prev_tick)
    return ZRD_ORDER;
  if (!obs_bits(o))
    return ZRD_FORMAT;
  want = zrd_obs_cum(*prev_cum, o->tick, o->subsys_mask, o->hash);
  if (want != o->cum)
    return ZRD_FORMAT;
  *prev_cum = o->cum;
  return ZRD_OK;
}

zrd_status zrd_obs_rows(const zrd_obs *rows, uint32_t n) {
  uint64_t prev = zrd_fnv64(NULL, 0);
  uint32_t prev_tick = 0;
  for (uint32_t i = 0; i < n; i++) {
    zrd_status st = obs_one(&rows[i], i, prev_tick, &prev);
    if (st)
      return st;
    prev_tick = rows[i].tick;
  }
  return ZRD_OK;
}

zrd_status zrd_obs_check(const uint8_t *base, uint32_t n) {
  uint64_t prev = zrd_fnv64(NULL, 0);
  uint32_t i, prev_tick = 0;
  for (i = 0; i < n; i++) {
    zrd_obs o;
    zrd_status st;
    zrd_obs_load(base + (size_t)i * ZRD_OBS_STRIDE, &o);
    st = obs_one(&o, i, prev_tick, &prev);
    if (st)
      return st;
    prev_tick = o.tick;
  }
  return ZRD_OK;
}

zrd_status zrd_decode_obs(const uint8_t *src, size_t len, zrd_obs *out,
                          uint32_t cap, uint32_t *nout) {
  zrd_hdr h;
  zrd_status st;
  uint32_t i;
  if (!nout)
    return ZRD_ARG;
  st = zrd_parse(src, len, &h);
  if (st)
    return st;
  st = zrd_obs_check(src + h.obs_off, h.nobs);
  if (st)
    return st;
  if (h.nobs > cap)
    return ZRD_BOUND;
  if (h.nobs && !out)
    return ZRD_ARG;
  if (h.nobs && zrd_overlap(src, len, out, (size_t)h.nobs * sizeof *out))
    return ZRD_ALIAS;
  for (i = 0; i < h.nobs; i++)
    zrd_obs_load(src + h.obs_off + (size_t)i * ZRD_OBS_STRIDE, &out[i]);
  *nout = h.nobs;
  return ZRD_OK;
}
