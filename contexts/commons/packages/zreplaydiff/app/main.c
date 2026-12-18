/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zreplaydiff/zreplaydiff.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void arm_obs(zrd_obs *o, uint32_t n) {
  uint64_t prev = zrd_fnv64(NULL, 0);
  uint32_t i;
  for (i = 0; i < n; i++) {
    memset(&o[i], 0, sizeof o[i]);
    o[i].tick = i;
    o[i].subsys_mask = 1u;
    o[i].hash[0] = 3u + i;
    o[i].cum = zrd_obs_cum(prev, o[i].tick, o[i].subsys_mask, o[i].hash);
    prev = o[i].cum;
  }
}

static int demo(void) {
  zrd_input in[4];
  zrd_obs a[4], b[4];
  zrd_snap sn;
  zrd_index idx[1];
  zrd_seek_hit hit;
  zrd_diverge div;
  uint8_t state[4] = {9, 8, 7, 6};
  uint8_t buf[1024], other[1024];
  size_t n = 0, m = 0;
  uint32_t nidx = 0, probes = 0, i, k;
  uint64_t prev;
  memset(in, 0, sizeof in);
  for (i = 0; i < 4; i++) {
    in[i].tick = i;
    in[i].bytes[0] = 1;
  }
  in[3].bytes[0] = 2;
  in[3].bytes[1] = 3;
  memset(&sn, 0, sizeof sn);
  sn.tick = 0;
  sn.state_len = 4;
  sn.state = state;
  sn.subsys_mask = 1u;
  arm_obs(a, 4);
  arm_obs(b, 4);
  b[2].hash[0] ^= 9u;
  prev = b[1].cum;
  for (k = 2; k < 4; k++) {
    b[k].cum = zrd_obs_cum(prev, b[k].tick, b[k].subsys_mask, b[k].hash);
    prev = b[k].cum;
  }
  if (zrd_encode(buf, sizeof buf, &n, in, 4, &sn, 1, a, 4, 4) != ZRD_OK)
    return 1;
  if (zrd_encode(other, sizeof other, &m, in, 4, &sn, 1, b, 4, 4) != ZRD_OK)
    return 1;
  if (zrd_index_build(buf, n, idx, 1, &nidx) != ZRD_OK || nidx != 1)
    return 1;
  if (zrd_seek(idx, nidx, in, 4, 3, &hit, &probes) != ZRD_OK || hit.delta_hi != 4)
    return 1;
  if (zrd_bisect_logs(buf, n, other, m, &div, &probes) != ZRD_OK || div.tick != 2)
    return 1;
  printf("%016" PRIx64 "\n", zrd_digest(buf, n) ^ div.subsys_mask);
  return 0;
}

int main(void) { return demo(); }
