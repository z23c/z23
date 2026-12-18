/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrd_internal.h"

static zrd_status match_tick(zrd_icur *c, uint32_t tick, uint32_t *index) {
  for (;;) {
    zrd_input in;
    int got = 0;
    zrd_status st = zrd_in_next(c, &in, &got);
    if (st)
      return st;
    if (!got)
      return ZRD_FORMAT;
    if (in.tick > tick)
      return ZRD_FORMAT;
    if (in.tick == tick)
      return ZRD_OK;
    (*index)++;
  }
}

static zrd_status drain_in(zrd_icur *c) {
  for (;;) {
    zrd_input in;
    int got = 0;
    zrd_status st = zrd_in_next(c, &in, &got);
    if (st)
      return st;
    if (!got)
      return ZRD_OK;
  }
}

static zrd_status inputs_done(const zrd_icur *c, uint32_t want) {
  if (c->p != c->end)
    return ZRD_FORMAT;
  if (c->emitted != want)
    return c->emitted < want ? ZRD_TRUNC : ZRD_FORMAT;
  return ZRD_OK;
}

static zrd_status index_args(const uint8_t *src, size_t len, const zrd_hdr *h,
                             zrd_index *idx) {
  if (h->nsnap && !idx)
    return ZRD_ARG;
  if (h->nsnap && zrd_overlap(src, len, idx, (size_t)h->nsnap * sizeof *idx))
    return ZRD_ALIAS;
  return ZRD_OK;
}

static zrd_status index_one(const uint8_t *src, zrd_icur *cur, const uint8_t **sp,
                            const uint8_t *send, uint32_t *index, zrd_index *slot) {
  zrd_snap snap;
  size_t used = 0;
  const uint8_t *at = *sp;
  zrd_status st = zrd_snap_next(sp, send, &snap, NULL, &used, 0);
  if (st)
    return st;
  st = match_tick(cur, snap.tick, index);
  if (st)
    return st;
  slot->tick = snap.tick;
  slot->offset = (uint32_t)(at - src);
  slot->input_index = *index;
  (*index)++;
  return ZRD_OK;
}

zrd_status zrd_index_build(const uint8_t *src, size_t len, zrd_index *idx,
                           uint32_t cap, uint32_t *nout) {
  zrd_hdr h;
  zrd_icur cur;
  const uint8_t *sp, *send;
  uint32_t si = 0, index = 0;
  zrd_status st;
  if (!nout)
    return ZRD_ARG;
  st = zrd_parse(src, len, &h);
  if (st)
    return st;
  if (h.nsnap > cap)
    return ZRD_BOUND;
  st = index_args(src, len, &h, idx);
  if (st)
    return st;
  st = zrd_in_open(src, &h, &cur);
  if (st)
    return st;
  sp = src + h.snap_off;
  send = src + h.obs_off;
  while (si < h.nsnap) {
    st = index_one(src, &cur, &sp, send, &index, &idx[si]);
    if (st)
      return st;
    si++;
  }
  if (sp != send)
    return ZRD_FORMAT;
  st = drain_in(&cur);
  if (st)
    return st;
  st = inputs_done(&cur, h.nin);
  if (st)
    return st;
  *nout = h.nsnap;
  return ZRD_OK;
}

static uint32_t upper_tick(const zrd_index *idx, uint32_t n, uint32_t tick,
                           uint32_t *probes) {
  uint32_t lo = 0, hi = n;
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1);
    (*probes)++;
    if (idx[mid].tick <= tick)
      lo = mid + 1;
    else
      hi = mid;
  }
  return lo;
}

static zrd_status find_input(const zrd_input *in, uint32_t nin, uint32_t target,
                             uint32_t *at, uint32_t *probes) {
  uint32_t lo = 0, hi = nin;
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1);
    (*probes)++;
    if (in[mid].tick < target)
      lo = mid + 1;
    else
      hi = mid;
  }
  if (lo == nin || in[lo].tick != target)
    return ZRD_RANGE;
  *at = lo;
  return ZRD_OK;
}

static void fill_hit(const zrd_index *idx, uint32_t up, uint32_t at,
                     zrd_seek_hit *hit) {
  if (up > 0) {
    hit->has_ckpt = 1;
    hit->ckpt_index = up - 1;
    hit->ckpt_tick = idx[up - 1].tick;
    hit->delta_lo = idx[up - 1].input_index + 1u;
  } else {
    hit->has_ckpt = 0;
    hit->ckpt_index = 0;
    hit->ckpt_tick = 0;
    hit->delta_lo = 0;
  }
  hit->delta_hi = at + 1u;
  hit->delta_count = hit->delta_hi - hit->delta_lo;
}

zrd_status zrd_seek(const zrd_index *idx, uint32_t nidx, const zrd_input *in,
                    uint32_t nin, uint32_t target, zrd_seek_hit *hit,
                    uint32_t *probes) {
  uint32_t local = 0, at = 0, up;
  uint32_t *pr = probes ? probes : &local;
  zrd_status st;
  if (!hit)
    return ZRD_ARG;
  if ((nidx && !idx) || (nin && !in))
    return ZRD_ARG;
  *pr = 0;
  st = find_input(in, nin, target, &at, pr);
  if (st)
    return st;
  up = upper_tick(idx, nidx, target, pr);
  if (up > 0 && idx[up - 1].input_index == UINT32_MAX)
    return ZRD_BOUND;
  fill_hit(idx, up, at, hit);
  if (hit->delta_lo > hit->delta_hi)
    return ZRD_FORMAT;
  return ZRD_OK;
}
