/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrd_internal.h"

#include <string.h>

static zrd_status hdr_fields(const uint8_t *s, size_t len, zrd_hdr *h) {
  if (len < ZRD_HDR + 4)
    return ZRD_TRUNC;
  if (s[0] != 'Z' || s[1] != 'R' || s[2] != 'D' || s[3] != '1')
    return ZRD_FORMAT;
  if (zrd_ld_u16(s + 4) != ZRD_VERSION || zrd_ld_u16(s + 6) != ZRD_HDR)
    return ZRD_FORMAT;
  if (zrd_ld_u16(s + 24) != ZRD_FRAME || zrd_ld_u16(s + 26) != ZRD_SUBSYS)
    return ZRD_FORMAT;
  h->period = zrd_ld_u32(s + 8);
  h->nin = zrd_ld_u32(s + 12);
  h->nsnap = zrd_ld_u32(s + 16);
  h->nobs = zrd_ld_u32(s + 20);
  h->in_off = zrd_ld_u32(s + 28);
  h->snap_off = zrd_ld_u32(s + 32);
  h->obs_off = zrd_ld_u32(s + 36);
  h->end = zrd_ld_u32(s + 40);
  return ZRD_OK;
}

static zrd_status hdr_bounds(const uint8_t *s, size_t len, const zrd_hdr *h) {
  if (zrd_crc32(s, 44) != zrd_ld_u32(s + 44))
    return ZRD_CRC;
  if (h->in_off != ZRD_HDR)
    return ZRD_FORMAT;
  if (h->snap_off < h->in_off || h->obs_off < h->snap_off || h->end < h->obs_off)
    return ZRD_FORMAT;
  if (h->end > len || h->end > UINT32_MAX - 4)
    return ZRD_TRUNC;
  return ZRD_OK;
}

static zrd_status hdr_tail(const uint8_t *s, size_t len, const zrd_hdr *h) {
  uint32_t span, need;
  if ((size_t)h->end + 4 != len)
    return len < (size_t)h->end + 4 ? ZRD_TRUNC : ZRD_FORMAT;
  if (zrd_crc32(s, h->end) != zrd_ld_u32(s + h->end))
    return ZRD_CRC;
  if (h->nobs > UINT32_MAX / ZRD_OBS_STRIDE)
    return ZRD_FORMAT;
  need = h->nobs * ZRD_OBS_STRIDE;
  span = h->end - h->obs_off;
  if (span < need)
    return ZRD_TRUNC;
  if (span != need)
    return ZRD_FORMAT;
  return ZRD_OK;
}

zrd_status zrd_parse(const uint8_t *src, size_t len, zrd_hdr *h) {
  zrd_status st;
  if (!src || !h)
    return ZRD_ARG;
  st = hdr_fields(src, len, h);
  if (st)
    return st;
  st = hdr_bounds(src, len, h);
  if (st)
    return st;
  return hdr_tail(src, len, h);
}

static zrd_status pull(zrd_icur *c, uint8_t *dst, size_t k) {
  if ((size_t)(c->end - c->p) < k)
    return ZRD_TRUNC;
  memcpy(dst, c->p, k);
  c->p += k;
  return ZRD_OK;
}

static zrd_status note_tick(zrd_icur *c, uint32_t tick) {
  if (c->emitted && tick <= c->last_tick)
    return ZRD_ORDER;
  c->last_tick = tick;
  c->emitted++;
  return ZRD_OK;
}

static zrd_status emit_cur(zrd_icur *c, zrd_input *out, int *got) {
  zrd_status st = note_tick(c, c->tick);
  if (st)
    return st;
  out->tick = c->tick;
  memcpy(out->bytes, c->cur, ZRD_FRAME);
  memcpy(c->prev, c->cur, ZRD_FRAME);
  c->have_prev = 1;
  c->tick++;
  c->left--;
  *got = 1;
  return ZRD_OK;
}

static zrd_status take_raw(zrd_icur *c, zrd_input *out, int *got) {
  uint8_t tb[4];
  zrd_status st = pull(c, tb, 4);
  if (st)
    return st;
  st = pull(c, c->cur, ZRD_FRAME);
  if (st)
    return st;
  c->tick = zrd_ld_u32(tb);
  c->left = 1;
  return emit_cur(c, out, got);
}

static zrd_status take_rle(zrd_icur *c, zrd_input *out, int *got) {
  uint8_t tb[4], cb[2];
  uint32_t count;
  zrd_status st = pull(c, tb, 4);
  if (st)
    return st;
  st = pull(c, cb, 2);
  if (st)
    return st;
  st = pull(c, c->cur, ZRD_FRAME);
  if (st)
    return st;
  count = zrd_ld_u16(cb);
  if (count < 2)
    return ZRD_FORMAT;
  c->tick = zrd_ld_u32(tb);
  if (c->tick > UINT32_MAX - (count - 1u))
    return ZRD_BOUND;
  c->left = count;
  return emit_cur(c, out, got);
}

static zrd_status apply_delta(zrd_icur *c, uint16_t mask) {
  uint32_t i;
  if (!c->have_prev)
    return ZRD_FORMAT;
  memcpy(c->cur, c->prev, ZRD_FRAME);
  for (i = 0; i < ZRD_FRAME; i++) {
    uint8_t v;
    zrd_status st;
    if ((mask & (uint16_t)(1u << i)) == 0)
      continue;
    st = pull(c, &v, 1);
    if (st)
      return st;
    c->cur[i] = v;
  }
  return ZRD_OK;
}

static zrd_status take_delta(zrd_icur *c, zrd_input *out, int *got) {
  uint8_t tb[4], mb[2];
  zrd_status st = pull(c, tb, 4);
  if (st)
    return st;
  st = pull(c, mb, 2);
  if (st)
    return st;
  st = apply_delta(c, zrd_ld_u16(mb));
  if (st)
    return st;
  c->tick = zrd_ld_u32(tb);
  c->left = 1;
  return emit_cur(c, out, got);
}

static zrd_status take_tag(zrd_icur *c, zrd_input *out, int *got) {
  uint8_t tag;
  zrd_status st = pull(c, &tag, 1);
  if (st)
    return st;
  if (tag == 1)
    return take_raw(c, out, got);
  if (tag == 2)
    return take_rle(c, out, got);
  if (tag == 3)
    return take_delta(c, out, got);
  return ZRD_FORMAT;
}

zrd_status zrd_in_open(const uint8_t *src, const zrd_hdr *h, zrd_icur *c) {
  memset(c, 0, sizeof *c);
  c->p = src + h->in_off;
  c->end = src + h->snap_off;
  return ZRD_OK;
}

zrd_status zrd_in_next(zrd_icur *c, zrd_input *out, int *got) {
  *got = 0;
  if (c->left)
    return emit_cur(c, out, got);
  if (c->p == c->end)
    return ZRD_OK;
  return take_tag(c, out, got);
}

static zrd_status finish_count(const zrd_icur *c, uint32_t want) {
  if (c->emitted != want)
    return c->emitted < want ? ZRD_TRUNC : ZRD_FORMAT;
  if (c->left != 0 || c->p != c->end)
    return ZRD_FORMAT;
  return ZRD_OK;
}

zrd_status zrd_decode_inputs(const uint8_t *src, size_t len, zrd_input *out,
                             uint32_t cap, uint32_t *nout) {
  zrd_hdr h;
  zrd_icur cur;
  zrd_status st;
  uint32_t i;
  if (!nout)
    return ZRD_ARG;
  st = zrd_parse(src, len, &h);
  if (st)
    return st;
  if (h.nin > cap)
    return ZRD_BOUND;
  if (h.nin && !out)
    return ZRD_ARG;
  if (h.nin && zrd_overlap(src, len, out, (size_t)h.nin * sizeof *out))
    return ZRD_ALIAS;
  st = zrd_in_open(src, &h, &cur);
  if (st)
    return st;
  for (i = 0; i < h.nin; i++) {
    int got = 0;
    st = zrd_in_next(&cur, &out[i], &got);
    if (st)
      return st;
    if (!got)
      return ZRD_TRUNC;
  }
  *nout = h.nin;
  return finish_count(&cur, h.nin);
}
