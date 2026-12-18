/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zreplaydiff/zreplaydiff.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#undef NDEBUG
#include <assert.h>

enum { NLONG = 1000, NSEEK = 256, NCK = 32 };

static zrd_input g_in[NLONG];
static zrd_input g_out[NSEEK];
static zrd_obs g_a[NLONG];
static zrd_obs g_b[NLONG];
static uint8_t g_log[65536];
static uint8_t g_logb[65536];
static uint8_t g_state[NCK][4];
static zrd_snap g_sn[NCK];
static zrd_index g_idx[NCK];
static uint8_t g_store[256];

static uint32_t ld32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static void st32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

static uint32_t floor_log2(uint32_t n) {
  uint32_t b = 0;
  while (n > 1) {
    n >>= 1;
    b++;
  }
  return b;
}

static void mix_frame(zrd_input *in, uint32_t i) {
  uint32_t k = i % 6u, g = i / 6u, b;
  *in = (zrd_input){.tick = i};
  if (k <= 3) {
    in->bytes[0] = (uint8_t)(g + (k == 3));
    in->bytes[1] = 0x10;
    return;
  }
  for (b = 0; b < ZRD_FRAME; b++)
    in->bytes[b] = (uint8_t)(0x40u + g + b + k);
}

static uint32_t build_snaps(uint32_t limit) {
  uint32_t k = 0;
  for (uint32_t t = 8; t < limit && k < NCK; t += 8) {
    memcpy(g_state[k], (uint8_t[]){(uint8_t)t, 2, 3, 4}, 4);
    g_sn[k] = (zrd_snap){.tick = t, .subsys_mask = 1u, .state_len = 4,
                         .state = g_state[k]};
    k++;
  }
  return k;
}

static void chain_obs(zrd_obs *o, uint32_t n, uint32_t at, uint32_t bit) {
  uint64_t prev = zrd_fnv64(NULL, 0);
  uint32_t i;
  memset(o, 0, (size_t)n * sizeof *o);
  for (i = 0; i < n; i++) {
    o[i].tick = i;
    o[i].subsys_mask = 0xffu;
    o[i].hash[0] = 1u;
    if (i == at && bit < ZRD_SUBSYS)
      o[i].hash[bit] ^= 0xA5u;
    o[i].cum = zrd_obs_cum(prev, o[i].tick, o[i].subsys_mask, o[i].hash);
    prev = o[i].cum;
  }
}

static void test_pins(void) {
  const uint8_t a[] = {'a'};
  assert(zrd_fnv64(NULL, 0) == UINT64_C(14695981039346656037));
  assert(zrd_fnv64("", 0) == zrd_fnv64(NULL, 0));
  assert(zrd_sha3_64(NULL, 0) == UINT64_C(0x66d71ebff8c6ffa7));
  assert(zrd_sha3_64("", 0) == UINT64_C(0x66d71ebff8c6ffa7));
  assert(zrd_crc32(NULL, 0) == 0);
  assert(zrd_crc32("", 0) == 0);
  assert(zrd_crc32(a, 1) == 0xe8b7be43u);
  assert(strcmp(zrd_status_name(ZRD_OK), "ok") == 0);
  assert(strcmp(zrd_status_name(ZRD_CRC), "crc") == 0);
  assert(strcmp(zrd_status_name(ZRD_ALIAS), "alias") == 0);
  assert(strcmp(zrd_status_name((zrd_status)99), "status") == 0);
}

static void cmp_inputs(const zrd_input *a, const zrd_input *b, uint32_t n) {
  uint32_t i;
  for (i = 0; i < n; i++) {
    assert(a[i].tick == b[i].tick);
    assert(memcmp(a[i].bytes, b[i].bytes, ZRD_FRAME) == 0);
  }
}

static void test_roundtrip(uint64_t *dig) {
  uint32_t nin = 40, ns, nout = 0, nsn = 0, nob = 0, i;
  zrd_obs obs[8], obso[8];
  zrd_snap dec[8];
  uint8_t again[8192];
  size_t len = 0, len2 = 0;
  for (i = 0; i < nin; i++)
    mix_frame(&g_in[i], i);
  ns = build_snaps(nin);
  chain_obs(obs, 4, 99, 0);
  assert(zrd_encode(g_log, sizeof g_log, &len, g_in, nin, g_sn, ns, obs, 4, 8) ==
         ZRD_OK);
  assert(zrd_encode(again, sizeof again, &len2, g_in, nin, g_sn, ns, obs, 4, 8) ==
         ZRD_OK);
  assert(len == len2 && memcmp(g_log, again, len) == 0);
  assert(zrd_decode_inputs(g_log, len, g_out, NSEEK, &nout) == ZRD_OK);
  assert(nout == nin);
  cmp_inputs(g_in, g_out, nin);
  assert(zrd_decode_snaps(g_log, len, dec, 8, &nsn, g_store, sizeof g_store) ==
         ZRD_OK);
  assert(nsn == ns);
  assert(zrd_decode_snaps(g_log, len, dec, 8, &nsn, (uint8_t *)dec, sizeof dec) ==
         ZRD_ALIAS);
  for (i = 0; i < ns; i++) {
    assert(dec[i].tick == g_sn[i].tick);
    assert(dec[i].pad == 0 && dec[i].state_len == 4);
    assert(memcmp(dec[i].state, g_state[i], 4) == 0);
    assert(dec[i].fnv == zrd_fnv64(g_state[i], 4));
    assert(dec[i].sha3 == zrd_sha3_64(g_state[i], 4));
  }
  assert(zrd_decode_obs(g_log, len, obso, 8, &nob) == ZRD_OK);
  assert(nob == 4);
  for (i = 0; i < 4; i++) {
    assert(obso[i].tick == obs[i].tick && obso[i].cum == obs[i].cum);
    assert(memcmp(obso[i].hash, obs[i].hash, sizeof obs[i].hash) == 0);
  }
  *dig = zrd_digest(g_log, len);
  assert(*dig == zrd_fnv64(g_log, len));
}

static void expect_seek(uint32_t nidx, uint32_t nin, uint32_t target) {
  zrd_seek_hit hit;
  uint32_t probes = 0, i, pred = 0, bound;
  int have = 0;
  assert(zrd_seek(g_idx, nidx, g_in, nin, target, &hit, &probes) == ZRD_OK);
  bound = floor_log2(nin) + floor_log2(nidx) + 2u;
  assert(probes <= bound && probes < nin);
  for (i = 0; i < nidx; i++) {
    if (g_idx[i].tick <= target) {
      have = 1;
      pred = i;
    }
  }
  assert(hit.has_ckpt == have);
  if (have) {
    assert(hit.ckpt_index == pred && hit.ckpt_tick == g_idx[pred].tick);
    assert(hit.delta_lo == g_idx[pred].input_index + 1u);
  } else {
    assert(hit.delta_lo == 0 && hit.ckpt_tick == 0);
  }
  assert(hit.delta_hi == target + 1u);
  assert(hit.delta_count == hit.delta_hi - hit.delta_lo);
  for (i = hit.delta_lo; i < hit.delta_hi; i++) {
    assert(g_in[i].tick == i && g_out[i].tick == i);
    assert(memcmp(g_in[i].bytes, g_out[i].bytes, ZRD_FRAME) == 0);
  }
}

static void test_seek(void) {
  uint32_t nin = NSEEK, ns, nout = 0, nidx = 0, i;
  zrd_obs obs[1];
  zrd_seek_hit hit;
  size_t len = 0;
  for (i = 0; i < nin; i++)
    mix_frame(&g_in[i], i);
  ns = build_snaps(nin);
  chain_obs(obs, 1, 99, 0);
  assert(zrd_encode(g_log, sizeof g_log, &len, g_in, nin, g_sn, ns, obs, 1, 8) ==
         ZRD_OK);
  assert(zrd_decode_inputs(g_log, len, g_out, NSEEK, &nout) == ZRD_OK);
  assert(nout == nin);
  cmp_inputs(g_in, g_out, nin);
  assert(zrd_index_build(g_log, len, g_idx, NCK, &nidx) == ZRD_OK);
  assert(nidx == ns && nidx >= 16);
  for (i = 0; i < nidx; i++) {
    assert(g_idx[i].tick == g_sn[i].tick);
    assert(g_idx[i].input_index == g_sn[i].tick);
    assert(g_idx[i].offset >= ZRD_HDR);
  }
  expect_seek(nidx, nin, 3);
  expect_seek(nidx, nin, 8);
  expect_seek(nidx, nin, 20);
  expect_seek(nidx, nin, 255);
  assert(zrd_seek(g_idx, nidx, g_in, nin, 1000, &hit, NULL) == ZRD_RANGE);
}

static void one_bisect(uint32_t at, uint32_t bit) {
  zrd_diverge d;
  uint32_t probes = 0;
  chain_obs(g_a, NLONG, NLONG, 0);
  chain_obs(g_b, NLONG, at, bit);
  assert(zrd_bisect(g_a, NLONG, g_b, NLONG, &d, &probes) == ZRD_OK);
  assert(d.found == 1 && d.tick == at);
  assert(d.subsys_mask == (1u << bit));
  assert(probes >= 1u && probes <= floor_log2(NLONG) + 1u && probes < NLONG);
}

static void test_bisect(uint64_t *mix) {
  zrd_diverge d;
  uint32_t probes = 0, i;
  size_t la = 0, lb = 0;
  const uint32_t cases[][2] = {{0, 1}, {1, 2}, {7, 3}, {64, 4}, {500, 5}, {999, 7}};
  for (i = 0; i < sizeof cases / sizeof cases[0]; i++)
    one_bisect(cases[i][0], cases[i][1]);
  chain_obs(g_a, NLONG, NLONG, 0);
  chain_obs(g_b, NLONG, NLONG, 0);
  assert(zrd_bisect(g_a, NLONG, g_b, NLONG, &d, &probes) == ZRD_OK);
  assert(d.found == 0 && d.tick == 0 && d.subsys_mask == 0);
  assert(probes <= floor_log2(NLONG) + 1u);
  chain_obs(g_a, 3, 99, 0);
  chain_obs(g_b, 2, 99, 0);
  assert(zrd_bisect(g_a, 3, g_b, 2, &d, &probes) == ZRD_OK);
  assert(d.found == 1 && d.tick == 2 && d.subsys_mask == g_a[2].subsys_mask);
  for (i = 0; i < NLONG; i++)
    g_in[i] = (zrd_input){.tick = i, .bytes = {7}};
  chain_obs(g_a, NLONG, NLONG, 0);
  chain_obs(g_b, NLONG, 500, 5);
  assert(zrd_encode(g_log, sizeof g_log, &la, g_in, NLONG, NULL, 0, g_a, NLONG,
                    8) == ZRD_OK);
  assert(zrd_encode(g_logb, sizeof g_logb, &lb, g_in, NLONG, NULL, 0, g_b, NLONG,
                    8) == ZRD_OK);
  assert(zrd_bisect_logs(g_log, la, g_logb, lb, &d, &probes) == ZRD_OK);
  assert(d.found == 1 && d.tick == 500 && d.subsys_mask == (1u << 5));
  assert(probes <= floor_log2(NLONG) + 1u && probes < NLONG);
  assert(zrd_bisect_logs(g_log, la, g_log, la, &d, &probes) == ZRD_ALIAS);
  *mix = zrd_digest(g_log, la) ^ zrd_digest(g_logb, lb);
}

static void reseal(uint8_t *buf) {
  uint32_t end = ld32(buf + 40);
  st32(buf + end, zrd_crc32(buf, end));
}

static void test_empty_snap(void) {
  zrd_input in = {.tick = 3};
  zrd_snap sn = {.tick = 3}, out;
  uint32_t nout = 0;
  size_t len = 0;
  assert(zrd_encode(g_log, sizeof g_log, &len, &in, 1, &sn, 1, NULL, 0, 1) ==
         ZRD_OK);
  assert(zrd_decode_snaps(g_log, len, &out, 1, &nout, NULL, 0) == ZRD_OK);
  assert(nout == 1 && out.state == NULL && out.state_len == 0 && out.pad == 0);
  assert(out.fnv == zrd_fnv64(NULL, 0));
  assert(out.sha3 == zrd_sha3_64("", 0));
  st32(g_log + ld32(g_log + 32) + 4, 0x100u);
  reseal(g_log);
  assert(zrd_decode_snaps(g_log, len, &out, 1, &nout, NULL, 0) == ZRD_FORMAT);
  sn.subsys_mask = 0x100u;
  assert(zrd_encode(g_log, sizeof g_log, &len, &in, 1, &sn, 1, NULL, 0, 1) ==
         ZRD_FORMAT);
}

static void test_reject(void) {
  zrd_input in[2] = {{.tick = 1}, {0}};
  uint32_t nout = 0;
  size_t len = 0;
  memset(in[0].bytes, 0x11, ZRD_FRAME);
  memset(in[1].bytes, 0x22, ZRD_FRAME);
  assert(zrd_encode(g_log, sizeof g_log, &len, in, 2, NULL, 0, NULL, 0, 1) ==
         ZRD_ORDER);
  in[1].tick = 11;
  in[0].tick = 10;
  assert(zrd_encode(g_log, sizeof g_log, &len, in, 2, NULL, 0, NULL, 0, 1) ==
         ZRD_OK);
  assert(g_log[48] == 1 && g_log[69] == 1 && ld32(g_log + 70) == 11u);
  assert(zrd_decode_inputs(g_log, 20, g_out, 8, &nout) == ZRD_TRUNC);
  assert(zrd_decode_inputs(g_log, len - 1, g_out, 8, &nout) == ZRD_TRUNC);
  assert(zrd_decode_inputs(g_log, len + 1, g_out, 8, &nout) == ZRD_FORMAT);
  g_log[80] ^= 0xff;
  assert(zrd_decode_inputs(g_log, len, g_out, 8, &nout) == ZRD_CRC);
  g_log[80] ^= 0xff;
  st32(g_log + 70, 4u);
  reseal(g_log);
  assert(zrd_decode_inputs(g_log, len, g_out, 8, &nout) == ZRD_ORDER);
  assert(zrd_encode(g_log, sizeof g_log, &len, in, 2, NULL, 0, NULL, 0, 1) ==
         ZRD_OK);
  g_log[0] = 'X';
  assert(zrd_decode_inputs(g_log, len, g_out, 8, &nout) == ZRD_FORMAT);
  assert(zrd_encode(g_log, sizeof g_log, &len, in, 2, NULL, 0, NULL, 0, 1) ==
         ZRD_OK);
  g_log[48] = 9;
  reseal(g_log);
  assert(zrd_decode_inputs(g_log, len, g_out, 8, &nout) == ZRD_FORMAT);
  assert(zrd_encode(g_log, 8, &len, in, 1, NULL, 0, NULL, 0, 1) == ZRD_BOUND);
  assert(zrd_encode(NULL, 64, &len, in, 1, NULL, 0, NULL, 0, 1) == ZRD_ARG);
  assert(zrd_encode(g_log, 64, NULL, in, 1, NULL, 0, NULL, 0, 1) == ZRD_ARG);
  assert(zrd_decode_inputs(NULL, 0, g_out, 8, &nout) == ZRD_ARG);
  assert(zrd_decode_inputs(g_log, len, g_out, 8, NULL) == ZRD_ARG);
  assert(zrd_bisect(g_a, 0, g_b, 0, NULL, NULL) == ZRD_ARG);
  assert(zrd_seek(g_idx, 1, g_in, 1, 0, NULL, NULL) == ZRD_ARG);

  assert(zrd_encode(g_log, sizeof g_log, &len, in, 1, NULL, 0, NULL, 0, 1) ==
         ZRD_OK);
  assert(zrd_decode_inputs(g_log, len, (zrd_input *)(g_log + 8), 4, &nout) ==
         ZRD_ALIAS);
  in[0].tick = 0;
  assert(zrd_encode(g_log, sizeof g_log, &len, (zrd_input *)(g_log + 16), 1, NULL,
                    0, NULL, 0, 1) == ZRD_ALIAS);
}

static void test_malformed(uint32_t mask, uint32_t hash) {
  zrd_input run[3] = {{0}, {.tick = 1}, {.tick = 2}};
  zrd_obs o = {0};
  zrd_diverge d;
  uint32_t n;
  size_t len;
  o.cum = zrd_obs_cum(zrd_fnv64(NULL, 0), 0, 0, o.hash);
  assert(zrd_encode(g_log, sizeof g_log, &len, run, 3, NULL, 0, &o, 1, 1) == ZRD_OK);
  memcpy(g_logb, g_log, len);
  uint8_t *rec = g_log + ld32(g_log + 36);
  o.subsys_mask = mask;
  o.hash[0] = hash;
  o.cum = zrd_obs_cum(zrd_fnv64(NULL, 0), 0, o.subsys_mask, o.hash);
  st32(rec + 4, mask);
  st32(rec + 16, hash);
  st32(rec + 8, (uint32_t)o.cum);
  st32(rec + 12, (uint32_t)(o.cum >> 32));
  reseal(g_log);
  assert(zrd_decode_obs(g_log, len, g_a, 1, &n) == ZRD_FORMAT);
  assert(zrd_bisect_logs(g_log, len, g_logb, len, &d, NULL) == ZRD_FORMAT);
  assert(zrd_bisect(&o, 1, NULL, 0, &d, NULL) == ZRD_FORMAT);
  assert(g_logb[48] == 2 && g_logb[53] == 3 && g_logb[54] == 0);
  st32(g_logb + 12, 1);
  st32(g_logb + 44, zrd_crc32(g_logb, 44));
  reseal(g_logb);
  assert(zrd_decode_inputs(g_logb, len, g_out, 1, &n) == ZRD_FORMAT);
  assert(zrd_index_build(g_logb, len, g_idx, NCK, &n) == ZRD_FORMAT);
  assert(zrd_encode(g_log, sizeof g_log, &len, run, 3, NULL, 0, &o, 1, 1) ==
         ZRD_FORMAT);
}

#include "test_bisect.h"

int main(void) {
  uint64_t dig = 0, mix = 0;
  test_pins();
  test_roundtrip(&dig);
  test_seek();
  test_bisect(&mix);
  test_empty_snap();
  test_reject();
  test_malformed(0x100u, 0);
  test_malformed(0, 1);
  zrd_test_bisect_acceptance();
  printf("%016" PRIx64 "\n", dig ^ mix);
  return 0;
}
