/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrd_internal.h"

#include <string.h>

static zrd_status need(size_t cap, size_t n, size_t add) {
  if (n > cap || add > cap - n)
    return ZRD_BOUND;
  return ZRD_OK;
}

static zrd_status put(uint8_t *dst, size_t cap, size_t *n, const void *p,
                      size_t k) {
  zrd_status st = need(cap, *n, k);
  if (st)
    return st;
  memcpy(dst + *n, p, k);
  *n += k;
  return ZRD_OK;
}

static zrd_status check_inputs(const zrd_input *in, uint32_t nin) {
  uint32_t i;
  for (i = 1; i < nin; i++) {
    if (in[i].tick <= in[i - 1].tick)
      return ZRD_ORDER;
  }
  return ZRD_OK;
}

static zrd_status check_snaps(const zrd_snap *sn, uint32_t nsnaps,
                              const zrd_input *in, uint32_t nin) {
  uint32_t i, j = 0;
  for (i = 0; i < nsnaps; i++) {
    if (i && sn[i].tick <= sn[i - 1].tick)
      return ZRD_ORDER;
    if ((sn[i].subsys_mask >> ZRD_SUBSYS) != 0u)
      return ZRD_FORMAT;
    if (sn[i].state_len > ZRD_STATE_MAX)
      return ZRD_BOUND;
    if (sn[i].state_len && !sn[i].state)
      return ZRD_ARG;
    while (j < nin && in[j].tick < sn[i].tick)
      j++;
    if (j == nin || in[j].tick != sn[i].tick)
      return ZRD_FORMAT;
  }
  return ZRD_OK;
}

static uint32_t run_len(const zrd_input *in, uint32_t i, uint32_t nin) {
  uint32_t j = i + 1;
  while (j < nin && (j - i) <= UINT32_MAX - in[i].tick &&
         in[j].tick == in[i].tick + (j - i) &&
         memcmp(in[j].bytes, in[i].bytes, ZRD_FRAME) == 0)
    j++;
  return j - i;
}

static zrd_status emit_raw(uint8_t *dst, size_t cap, size_t *n,
                           const zrd_input *in) {
  uint8_t tag = 1;
  uint8_t tb[4];
  zrd_status st = put(dst, cap, n, &tag, 1);
  if (st)
    return st;
  zrd_st_u32(tb, in->tick);
  st = put(dst, cap, n, tb, 4);
  if (st)
    return st;
  return put(dst, cap, n, in->bytes, ZRD_FRAME);
}

static zrd_status emit_rle(uint8_t *dst, size_t cap, size_t *n,
                           const zrd_input *in, uint32_t count) {
  uint8_t tag = 2;
  uint8_t tb[4], cb[2];
  zrd_status st = put(dst, cap, n, &tag, 1);
  if (st)
    return st;
  zrd_st_u32(tb, in->tick);
  st = put(dst, cap, n, tb, 4);
  if (st)
    return st;
  zrd_st_u16(cb, (uint16_t)count);
  st = put(dst, cap, n, cb, 2);
  if (st)
    return st;
  return put(dst, cap, n, in->bytes, ZRD_FRAME);
}

static zrd_status emit_delta(uint8_t *dst, size_t cap, size_t *n,
                             const zrd_input *in, const uint8_t prev[ZRD_FRAME]) {
  uint8_t ch[ZRD_FRAME];
  uint8_t tag = 3, tb[4], mb[2];
  uint16_t mask = 0;
  uint32_t i, nc = 0;
  zrd_status st;
  for (i = 0; i < ZRD_FRAME; i++) {
    if (in->bytes[i] == prev[i])
      continue;
    mask = (uint16_t)(mask | (uint16_t)(1u << i));
    ch[nc++] = in->bytes[i];
  }
  if (nc > 8)
    return emit_raw(dst, cap, n, in);
  st = put(dst, cap, n, &tag, 1);
  if (st)
    return st;
  zrd_st_u32(tb, in->tick);
  st = put(dst, cap, n, tb, 4);
  if (st)
    return st;
  zrd_st_u16(mb, mask);
  st = put(dst, cap, n, mb, 2);
  if (st)
    return st;
  return put(dst, cap, n, ch, nc);
}

static zrd_status emit_inputs(uint8_t *dst, size_t cap, size_t *n,
                              const zrd_input *in, uint32_t nin) {
  uint8_t prev[ZRD_FRAME];
  uint32_t i = 0;
  int have = 0;
  while (i < nin) {
    uint32_t count = run_len(in, i, nin);
    zrd_status st;
    if (count > 65535u)
      count = 65535u;
    if (count >= 2)
      st = emit_rle(dst, cap, n, &in[i], count);
    else if (have)
      st = emit_delta(dst, cap, n, &in[i], prev);
    else
      st = emit_raw(dst, cap, n, &in[i]);
    if (st)
      return st;
    memcpy(prev, in[i].bytes, ZRD_FRAME);
    have = 1;
    i += count;
  }
  return ZRD_OK;
}

static zrd_status emit_one_snap(uint8_t *dst, size_t cap, size_t *n,
                                const zrd_snap *s) {
  uint8_t head[28];
  uint64_t fnv = zrd_fnv64(s->state, s->state_len);
  uint64_t sha = zrd_sha3_64(s->state, s->state_len);
  zrd_status st;
  zrd_st_u32(head, s->tick);
  zrd_st_u32(head + 4, s->subsys_mask);
  zrd_st_u16(head + 8, s->state_len);
  zrd_st_u16(head + 10, 0);
  zrd_st_u64(head + 12, fnv);
  zrd_st_u64(head + 20, sha);
  st = put(dst, cap, n, head, 28);
  if (st)
    return st;
  if (!s->state_len)
    return ZRD_OK;
  return put(dst, cap, n, s->state, s->state_len);
}

static zrd_status emit_snaps(uint8_t *dst, size_t cap, size_t *n,
                             const zrd_snap *sn, uint32_t nsnaps) {
  uint32_t i;
  for (i = 0; i < nsnaps; i++) {
    zrd_status st = emit_one_snap(dst, cap, n, &sn[i]);
    if (st)
      return st;
  }
  return ZRD_OK;
}

static zrd_status emit_obs(uint8_t *dst, size_t cap, size_t *n,
                           const zrd_obs *obs, uint32_t nobs) {
  uint32_t i, k;
  for (i = 0; i < nobs; i++) {
    uint8_t rec[ZRD_OBS_STRIDE];
    zrd_status st;
    zrd_st_u32(rec, obs[i].tick);
    zrd_st_u32(rec + 4, obs[i].subsys_mask);
    zrd_st_u64(rec + 8, obs[i].cum);
    for (k = 0; k < ZRD_SUBSYS; k++)
      zrd_st_u32(rec + 16 + k * 4, obs[i].hash[k]);
    st = put(dst, cap, n, rec, sizeof rec);
    if (st)
      return st;
  }
  return ZRD_OK;
}

static void write_header(uint8_t *dst, uint32_t period, uint32_t nin,
                         uint32_t nsnaps, uint32_t nobs, uint32_t snap_off,
                         uint32_t obs_off, uint32_t end) {
  memset(dst, 0, ZRD_HDR);
  dst[0] = 'Z';
  dst[1] = 'R';
  dst[2] = 'D';
  dst[3] = '1';
  zrd_st_u16(dst + 4, (uint16_t)ZRD_VERSION);
  zrd_st_u16(dst + 6, (uint16_t)ZRD_HDR);
  zrd_st_u32(dst + 8, period);
  zrd_st_u32(dst + 12, nin);
  zrd_st_u32(dst + 16, nsnaps);
  zrd_st_u32(dst + 20, nobs);
  zrd_st_u16(dst + 24, (uint16_t)ZRD_FRAME);
  zrd_st_u16(dst + 26, (uint16_t)ZRD_SUBSYS);
  zrd_st_u32(dst + 28, ZRD_HDR);
  zrd_st_u32(dst + 32, snap_off);
  zrd_st_u32(dst + 36, obs_off);
  zrd_st_u32(dst + 40, end);
  zrd_st_u32(dst + 44, zrd_crc32(dst, 44));
}

static zrd_status alias_args(uint8_t *dst, size_t cap, const zrd_input *in,
                             uint32_t nin, const zrd_snap *sn, uint32_t nsnaps,
                             const zrd_obs *obs, uint32_t nobs) {
  uint32_t i;
  if (nin && zrd_overlap(dst, cap, in, nin * sizeof *in))
    return ZRD_ALIAS;
  if (nsnaps && zrd_overlap(dst, cap, sn, nsnaps * sizeof *sn))
    return ZRD_ALIAS;
  if (nobs && zrd_overlap(dst, cap, obs, nobs * sizeof *obs))
    return ZRD_ALIAS;
  for (i = 0; i < nsnaps; i++) {
    if (sn[i].state_len &&
        zrd_overlap(dst, cap, sn[i].state, sn[i].state_len))
      return ZRD_ALIAS;
  }
  return ZRD_OK;
}

static int bad_span(uint32_t n, size_t elem) {
  return elem == 0 || n > SIZE_MAX / elem;
}

static zrd_status present(const zrd_input *in, uint32_t nin,
                          const zrd_snap *snaps, uint32_t nsnaps,
                          const zrd_obs *obs, uint32_t nobs) {
  if (nin && !in)
    return ZRD_ARG;
  if (nsnaps && !snaps)
    return ZRD_ARG;
  if (nobs && !obs)
    return ZRD_ARG;
  return ZRD_OK;
}

static zrd_status spans(uint32_t nin, uint32_t nsnaps, uint32_t nobs) {
  if (nin && bad_span(nin, sizeof(zrd_input)))
    return ZRD_BOUND;
  if (nsnaps && bad_span(nsnaps, sizeof(zrd_snap)))
    return ZRD_BOUND;
  if (nobs && bad_span(nobs, sizeof(zrd_obs)))
    return ZRD_BOUND;
  return ZRD_OK;
}

static zrd_status validate(uint8_t *dst, size_t cap, const zrd_input *in,
                           uint32_t nin, const zrd_snap *snaps, uint32_t nsnaps,
                           const zrd_obs *obs, uint32_t nobs) {
  zrd_status st = present(in, nin, snaps, nsnaps, obs, nobs);
  if (st)
    return st;
  st = spans(nin, nsnaps, nobs);
  if (st)
    return st;
  if (!dst)
    return ZRD_ARG;
  st = alias_args(dst, cap, in, nin, snaps, nsnaps, obs, nobs);
  if (st)
    return st;
  st = check_inputs(in, nin);
  if (st)
    return st;
  st = check_snaps(snaps, nsnaps, in, nin);
  if (st)
    return st;
  return zrd_obs_rows(obs, nobs);
}

static zrd_status emit_body(uint8_t *dst, size_t cap, const zrd_input *in,
                            uint32_t nin, const zrd_snap *snaps, uint32_t nsnaps,
                            const zrd_obs *obs, uint32_t nobs, size_t *n,
                            size_t *snap_off, size_t *obs_off) {
  zrd_status st;
  if (cap < ZRD_HDR + 4)
    return ZRD_BOUND;
  *n = ZRD_HDR;
  st = emit_inputs(dst, cap, n, in, nin);
  if (st)
    return st;
  *snap_off = *n;
  st = emit_snaps(dst, cap, n, snaps, nsnaps);
  if (st)
    return st;
  *obs_off = *n;
  st = emit_obs(dst, cap, n, obs, nobs);
  if (st)
    return st;
  if (*n > UINT32_MAX || need(cap, *n, 4))
    return ZRD_BOUND;
  return ZRD_OK;
}

zrd_status zrd_encode(uint8_t *dst, size_t cap, size_t *out_len,
                      const zrd_input *in, uint32_t nin, const zrd_snap *snaps,
                      uint32_t nsnaps, const zrd_obs *obs, uint32_t nobs,
                      uint32_t period) {
  size_t n = 0, snap_off = 0, obs_off = 0;
  uint8_t crc[4];
  zrd_status st = validate(dst, cap, in, nin, snaps, nsnaps, obs, nobs);
  if (st || !out_len)
    return st ? st : ZRD_ARG;
  st = emit_body(dst, cap, in, nin, snaps, nsnaps, obs, nobs, &n, &snap_off,
                 &obs_off);
  if (st)
    return st;
  write_header(dst, period, nin, nsnaps, nobs, (uint32_t)snap_off,
               (uint32_t)obs_off, (uint32_t)n);
  zrd_st_u32(crc, zrd_crc32(dst, n));
  memcpy(dst + n, crc, 4);
  *out_len = n + 4;
  return ZRD_OK;
}
