/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZREPLAYDIFF_H
#define ZREPLAYDIFF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum zrd_status {
  ZRD_OK = 0,
  ZRD_ARG = 1,
  ZRD_BOUND = 2,
  ZRD_TRUNC = 3,
  ZRD_ORDER = 4,
  ZRD_CRC = 5,
  ZRD_ALIAS = 6,
  ZRD_FORMAT = 7,
  ZRD_RANGE = 8
} zrd_status;

enum {
  ZRD_FRAME = 16,
  ZRD_SUBSYS = 8,
  ZRD_STATE_MAX = 256,
  ZRD_HDR = 48,
  ZRD_OBS_STRIDE = 48,
  ZRD_VERSION = 1
};

typedef struct zrd_input {
  uint32_t tick;
  uint8_t bytes[ZRD_FRAME];
} zrd_input;

typedef struct zrd_snap {
  uint32_t tick;
  uint32_t subsys_mask;
  uint16_t state_len;
  uint16_t pad;
  uint64_t fnv;
  uint64_t sha3;
  const uint8_t *state;
} zrd_snap;

typedef struct zrd_obs {
  uint32_t tick;
  uint32_t subsys_mask;
  uint64_t cum;
  uint32_t hash[ZRD_SUBSYS];
} zrd_obs;

typedef struct zrd_index {
  uint32_t tick;
  uint32_t offset;
  uint32_t input_index;
} zrd_index;

typedef struct zrd_seek_hit {
  uint32_t ckpt_tick;
  uint32_t ckpt_index;
  uint32_t delta_lo;
  uint32_t delta_hi;
  uint32_t delta_count;
  int has_ckpt;
} zrd_seek_hit;

typedef struct zrd_diverge {
  uint32_t tick;
  uint32_t subsys_mask;
  int found;
} zrd_diverge;

typedef struct zrd_bisect_report {
  uint32_t probes_used;
  uint32_t first_tick;
  uint64_t ref_hash;
  uint64_t cand_hash;
  uint32_t changed_subsys_mask;
  uint32_t first_subsys_index;
  bool diverged;
  bool length_mismatch;
} zrd_bisect_report;

typedef struct zrd_window {
  uint32_t ckpt_tick;
  uint32_t ckpt_index;
  uint32_t replay_ticks_needed;
  int has_ckpt;
} zrd_window;

typedef zrd_window zrd_replay_window;

uint64_t zrd_fnv64(const void *data, size_t n);
uint64_t zrd_sha3_64(const void *data, size_t n);
uint32_t zrd_crc32(const void *data, size_t n);
uint64_t zrd_obs_cum(uint64_t prev, uint32_t tick, uint32_t mask,
                     const uint32_t *hash);
uint64_t zrd_digest(const void *data, size_t n);

zrd_status zrd_encode(uint8_t *dst, size_t cap, size_t *out_len,
                      const zrd_input *in, uint32_t nin,
                      const zrd_snap *snaps, uint32_t nsnaps,
                      const zrd_obs *obs, uint32_t nobs, uint32_t period);

zrd_status zrd_decode_inputs(const uint8_t *src, size_t len, zrd_input *out,
                             uint32_t cap, uint32_t *nout);

zrd_status zrd_decode_snaps(const uint8_t *src, size_t len, zrd_snap *out,
                            uint32_t cap, uint32_t *nout, uint8_t *store,
                            size_t store_cap);

zrd_status zrd_decode_obs(const uint8_t *src, size_t len, zrd_obs *out,
                          uint32_t cap, uint32_t *nout);

zrd_status zrd_index_build(const uint8_t *src, size_t len, zrd_index *idx,
                           uint32_t cap, uint32_t *nout);

zrd_status zrd_seek(const zrd_index *idx, uint32_t nidx, const zrd_input *in,
                    uint32_t nin, uint32_t target, zrd_seek_hit *hit,
                    uint32_t *probes);

zrd_status zrd_bisect(const zrd_obs *a, uint32_t na, const zrd_obs *b,
                      uint32_t nb, zrd_diverge *out, uint32_t *probes);

zrd_status zrd_bisect_logs(const uint8_t *a, size_t alen, const uint8_t *b,
                           size_t blen, zrd_diverge *out, uint32_t *probes);

zrd_status zrd_verify_obs_chain(const zrd_obs *obs, uint32_t count);

zrd_status zrd_bisect_obs(const zrd_obs *ref, uint32_t ref_count,
                          const zrd_obs *cand, uint32_t cand_count,
                          zrd_bisect_report *out);

zrd_status zrd_divergence_window(const zrd_bisect_report *report,
                                 const zrd_snap *snaps, uint32_t snap_count,
                                 zrd_window *out);

const char *zrd_status_name(zrd_status st);

#endif
