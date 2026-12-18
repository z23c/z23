// SPDX-License-Identifier: Apache-2.0
#include "zstr_internal.h"

static uint64_t rotate(uint64_t v, unsigned k) {
  return (v << k) | (v >> (64 - k));
}

static void round_step(uint64_t a[25], uint64_t rc) {
  static const unsigned shifts[24] = {1,  3,  6,  10, 15, 21, 28, 36,
                                      45, 55, 2,  14, 27, 41, 56, 8,
                                      25, 43, 62, 18, 39, 61, 20, 44};
  uint64_t c[5];
  for (unsigned x = 0; x < 5; x++)
    c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
  for (unsigned i = 0; i < 25; i++)
    a[i] ^= c[(i + 4) % 5] ^ rotate(c[(i + 1) % 5], 1);

  unsigned x = 1, y = 0;
  uint64_t carry = a[1];
  for (unsigned i = 0; i < 24; i++) {
    unsigned next = (2 * x + 3 * y) % 5;
    x = y;
    y = next;
    uint64_t tmp = a[x + 5 * y];
    a[x + 5 * y] = rotate(carry, shifts[i]);
    carry = tmp;
  }
  for (unsigned row = 0; row < 25; row += 5) {
    memcpy(c, a + row, sizeof c);
    for (unsigned j = 0; j < 5; j++)
      a[row + j] = c[j] ^ (~c[(j + 1) % 5] & c[(j + 2) % 5]);
  }
  a[0] ^= rc;
}

static void permute(uint64_t a[25]) {
  uint8_t lfsr = 1;
  for (unsigned i = 0; i < 24; i++) {
    uint64_t rc = 0;
    for (unsigned j = 0; j < 7; j++) {
      rc ^= (uint64_t)(lfsr & 1) << ((1u << j) - 1);
      lfsr = (uint8_t)((lfsr << 1) ^ ((lfsr & 128) ? 0x71 : 0));
    }
    round_step(a, rc);
  }
}

// SHA3-256, 1088-bit rate. Lane encoding is independent of host byte order.
void zstr_hash(const uint8_t *p, size_t n, uint8_t out[32]) {
  uint64_t a[25] = {};
  unsigned i = 0;
  while (n--) {
    a[i / 8] ^= (uint64_t)*p++ << (8 * (i % 8));
    if (++i == 136) {
      permute(a);
      i = 0;
    }
  }
  a[i / 8] ^= UINT64_C(6) << (8 * (i % 8));
  a[16] ^= UINT64_C(1) << 63;
  permute(a);
  for (i = 0; i < 32; i++)
    out[i] = (uint8_t)(a[i / 8] >> (8 * (i % 8)));
}
