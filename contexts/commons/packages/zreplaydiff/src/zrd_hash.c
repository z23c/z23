/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrd_internal.h"

#include <string.h>

void zrd_st_u16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
}

void zrd_st_u32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

void zrd_st_u64(uint8_t *p, uint64_t v) {
  uint32_t i;
  for (i = 0; i < 8; i++)
    p[i] = (uint8_t)(v >> (8 * i));
}

uint16_t zrd_ld_u16(const uint8_t *p) {
  return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

uint32_t zrd_ld_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

uint64_t zrd_ld_u64(const uint8_t *p) {
  uint64_t v = 0;
  uint32_t i;
  for (i = 0; i < 8; i++)
    v |= (uint64_t)p[i] << (8 * i);
  return v;
}

uint64_t zrd_fnv64(const void *data, size_t n) {
  const uint8_t *p = data;
  uint64_t h = UINT64_C(14695981039346656037);
  size_t i;
  if (!p)
    return h;
  for (i = 0; i < n; i++) {
    h ^= p[i];
    h *= UINT64_C(1099511628211);
  }
  return h;
}

uint32_t zrd_crc32(const void *data, size_t n) {
  const uint8_t *p = data;
  uint32_t c = 0xffffffffu;
  size_t i;
  int b;
  if (!p)
    n = 0;
  for (i = 0; i < n; i++) {
    c ^= p[i];
    for (b = 0; b < 8; b++)
      c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1u)));
  }
  return ~c;
}

uint64_t zrd_obs_cum(uint64_t prev, uint32_t tick, uint32_t mask,
                     const uint32_t *hash) {
  uint8_t b[40];
  uint64_t h = prev;
  uint32_t i;
  zrd_st_u32(b, tick);
  zrd_st_u32(b + 4, mask);
  for (i = 0; i < ZRD_SUBSYS; i++)
    zrd_st_u32(b + 8 + i * 4, hash ? hash[i] : 0);
  for (i = 0; i < 40; i++) {
    h ^= b[i];
    h *= UINT64_C(1099511628211);
  }
  return h;
}

static void keccak_f(uint64_t st[25]) {
  static const uint64_t rc[24] = {
      UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
      UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
      UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
      UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
      UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
      UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
      UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
      UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
      UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
      UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
      UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
      UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)};
  static const int rotc[24] = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
                               27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44};
  static const int piln[24] = {10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
                               15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1};
  int r, i, j;
  for (r = 0; r < 24; r++) {
    uint64_t bc[5], t;
    for (i = 0; i < 5; i++)
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    for (i = 0; i < 5; i++) {
      t = bc[(i + 4) % 5] ^ ((bc[(i + 1) % 5] << 1) | (bc[(i + 1) % 5] >> 63));
      for (j = 0; j < 25; j += 5)
        st[j + i] ^= t;
    }
    t = st[1];
    for (i = 0; i < 24; i++) {
      j = piln[i];
      bc[0] = st[j];
      st[j] = (t << rotc[i]) | (t >> (64 - rotc[i]));
      t = bc[0];
    }
    for (j = 0; j < 25; j += 5) {
      uint64_t b[5];
      for (i = 0; i < 5; i++)
        b[i] = st[j + i];
      for (i = 0; i < 5; i++)
        st[j + i] = b[i] ^ ((~b[(i + 1) % 5]) & b[(i + 2) % 5]);
    }
    st[0] ^= rc[r];
  }
}

static void xor_in(uint64_t st[25], const uint8_t *p, size_t n) {
  size_t i;
  for (i = 0; i < n; i++)
    st[i / 8] ^= (uint64_t)p[i] << (8 * (i % 8));
}

uint64_t zrd_sha3_64(const void *data, size_t n) {
  const uint8_t *p = data;
  uint64_t st[25];
  uint8_t blk[136];
  if (!p)
    n = 0;
  memset(st, 0, sizeof st);
  while (n >= sizeof blk) {
    xor_in(st, p, sizeof blk);
    keccak_f(st);
    p += sizeof blk;
    n -= sizeof blk;
  }
  memset(blk, 0, sizeof blk);
  if (n)
    memcpy(blk, p, n);
  blk[n] ^= 0x06;
  blk[135] ^= 0x80;
  xor_in(st, blk, sizeof blk);
  keccak_f(st);
  return st[0];
}
