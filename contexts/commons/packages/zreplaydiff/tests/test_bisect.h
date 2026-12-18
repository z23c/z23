/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRD_TEST_BISECT_H
#define ZRD_TEST_BISECT_H

enum { ZRD_TEST_N = 4096, ZRD_TEST_SNAPS = 17 };

static zrd_obs zrd_test_ref[ZRD_TEST_N];
static zrd_obs zrd_test_cand[ZRD_TEST_N];
static zrd_snap zrd_test_snaps[ZRD_TEST_SNAPS];
static uint8_t zrd_test_state[4] = {1, 2, 3, 4};

static void zrd_test_stream(zrd_obs *rows, uint32_t n, uint32_t at,
                            uint32_t changed) {
  uint64_t prev = zrd_fnv64(NULL, 0);
  memset(rows, 0, (size_t)n * sizeof *rows);
  for (uint32_t i = 0; i < n; i++) {
    rows[i].tick = i;
    rows[i].subsys_mask = 0xffu;
    for (uint32_t s = 0; s < ZRD_SUBSYS; s++)
      rows[i].hash[s] = (i + 1u) * 17u + s * 31u + 3u;
    if (i == at) {
      for (uint32_t s = 0; s < ZRD_SUBSYS; s++) {
        if (changed & (1u << s))
          rows[i].hash[s] ^= 1u;
      }
    }
    rows[i].cum = zrd_obs_cum(prev, rows[i].tick, rows[i].subsys_mask,
                              rows[i].hash);
    prev = rows[i].cum;
  }
}

static void zrd_test_check_window(const zrd_bisect_report *report) {
  zrd_window window;
  for (uint32_t i = 0; i < ZRD_TEST_SNAPS; i++) {
    zrd_test_snaps[i] = (zrd_snap){.tick = i * 256u,
                                   .subsys_mask = 0xffu,
                                   .state_len = 4,
                                   .state = zrd_test_state,
                                   .fnv = zrd_fnv64(zrd_test_state, 4),
                                   .sha3 = zrd_sha3_64(zrd_test_state, 4)};
  }
  assert(zrd_divergence_window(report, zrd_test_snaps, ZRD_TEST_SNAPS,
                               &window) == ZRD_OK);
  assert(window.has_ckpt == 1);
  assert(window.ckpt_tick == 2560u);
  assert(window.ckpt_index == 10u);
  assert(window.replay_ticks_needed == 171u);
}

static uint32_t zrd_test_first_bit(uint32_t mask) {
  for (uint32_t i = 0; i < ZRD_SUBSYS; i++) {
    if (mask & (1u << i))
      return i;
  }
  return ZRD_SUBSYS;
}

static void zrd_test_expect_hit(uint32_t at, uint32_t mask) {
  zrd_bisect_report report;
  zrd_test_stream(zrd_test_ref, ZRD_TEST_N, ZRD_TEST_N, 0);
  zrd_test_stream(zrd_test_cand, ZRD_TEST_N, at, mask);
  assert(zrd_bisect_obs(zrd_test_ref, ZRD_TEST_N, zrd_test_cand, ZRD_TEST_N,
                        &report) == ZRD_OK);
  assert(report.diverged && !report.length_mismatch);
  assert(report.first_tick == at);
  assert(report.changed_subsys_mask == mask);
  assert(report.first_subsys_index == zrd_test_first_bit(mask));
  assert(report.ref_hash == zrd_test_ref[at].cum);
  assert(report.cand_hash == zrd_test_cand[at].cum);
  assert(report.probes_used <= 14u);
  if (at == 2731u)
    zrd_test_check_window(&report);
}

static void zrd_test_expect_same(void) {
  zrd_bisect_report report;
  zrd_test_stream(zrd_test_ref, ZRD_TEST_N, ZRD_TEST_N, 0);
  zrd_test_stream(zrd_test_cand, ZRD_TEST_N, ZRD_TEST_N, 0);
  assert(zrd_verify_obs_chain(zrd_test_ref, ZRD_TEST_N) == ZRD_OK);
  assert(zrd_verify_obs_chain(zrd_test_cand, ZRD_TEST_N) == ZRD_OK);
  assert(zrd_bisect_obs(zrd_test_ref, ZRD_TEST_N, zrd_test_cand, ZRD_TEST_N,
                        &report) == ZRD_OK);
  assert(!report.diverged && !report.length_mismatch);
  assert(report.first_tick == 0 && report.changed_subsys_mask == 0);
  assert(report.first_subsys_index == ZRD_SUBSYS);
  assert(report.probes_used <= 14u);
}

static void zrd_test_expect_length(void) {
  zrd_bisect_report report;
  zrd_test_stream(zrd_test_ref, ZRD_TEST_N, ZRD_TEST_N, 0);
  zrd_test_stream(zrd_test_cand, 4090, ZRD_TEST_N, 0);
  assert(zrd_bisect_obs(zrd_test_ref, ZRD_TEST_N, zrd_test_cand, 4090,
                        &report) == ZRD_OK);
  assert(report.diverged && report.length_mismatch);
  assert(report.first_tick == 4090u && report.probes_used <= 14u);
  assert(report.ref_hash == zrd_test_ref[4090].cum && report.cand_hash == 0);
  assert(zrd_bisect_obs(zrd_test_cand, 4090, zrd_test_ref, ZRD_TEST_N,
                        &report) == ZRD_OK);
  assert(report.diverged && report.length_mismatch);
  assert(report.first_tick == 4090u && report.probes_used <= 14u);
  assert(report.ref_hash == 0 && report.cand_hash == zrd_test_ref[4090].cum);
}

static void zrd_test_corruption(void) {
  zrd_obs a[5], b[5];
  zrd_bisect_report report;
  zrd_test_stream(a, 5, 5, 0);
  memcpy(b, a, sizeof a);
  b[2].hash[3] ^= 1u;
  assert(zrd_bisect_obs(a, 5, b, 5, &report) == ZRD_OK);
  assert(report.diverged && report.first_tick == 2u);
  assert(report.changed_subsys_mask == (1u << 3));
  assert(report.ref_hash == report.cand_hash);
  assert(zrd_verify_obs_chain(b, 5) == ZRD_FORMAT);
  memcpy(b, a, sizeof a);
  for (uint32_t i = 2; i < 5; i++)
    b[i].tick++;
  assert(zrd_bisect_obs(a, 5, b, 5, &report) == ZRD_OK);
  assert(report.diverged && report.first_tick == 2u);
  assert(report.changed_subsys_mask == 0);
}

static void zrd_test_fail_closed(void) {
  zrd_obs a[4], b[4], saved[4];
  zrd_bisect_report report, before;
  zrd_test_stream(a, 4, 4, 0);
  zrd_test_stream(b, 4, 4, 0);
  memset(&report, 0xa5, sizeof report);
  before = report;
  assert(zrd_bisect_obs(NULL, 1, b, 4, &report) == ZRD_ARG);
  assert(memcmp(&report, &before, sizeof report) == 0);
  assert(zrd_bisect_obs(a, 4, NULL, 1, &report) == ZRD_ARG);
  assert(memcmp(&report, &before, sizeof report) == 0);
  assert(zrd_bisect_obs(a, 4, b, 4, NULL) == ZRD_ARG);
  memcpy(saved, a, sizeof a);
  assert(zrd_bisect_obs(a, 4, b, 4,
                        (zrd_bisect_report *)(void *)a) == ZRD_ALIAS);
  assert(memcmp(saved, a, sizeof a) == 0);
  memcpy(b, a, sizeof a);
  b[1].tick = b[2].tick;
  b[2].tick = a[1].tick;
  assert(zrd_bisect_obs(a, 4, b, 4, &report) == ZRD_ORDER);
  assert(memcmp(&report, &before, sizeof report) == 0);
  memcpy(b, a, sizeof a);
  b[1].tick = b[0].tick;
  assert(zrd_bisect_obs(a, 4, b, 4, &report) == ZRD_ORDER);
  assert(memcmp(&report, &before, sizeof report) == 0);
  assert(zrd_verify_obs_chain(NULL, 1) == ZRD_ARG);
  assert(zrd_verify_obs_chain(NULL, 0) == ZRD_OK);
}

static void zrd_test_window_fail_closed(const zrd_bisect_report *report) {
  zrd_window window, before;
  memset(&window, 0xa5, sizeof window);
  before = window;
  assert(zrd_divergence_window(NULL, zrd_test_snaps, ZRD_TEST_SNAPS,
                               &window) == ZRD_ARG);
  assert(memcmp(&window, &before, sizeof window) == 0);
  assert(zrd_divergence_window(report, NULL, 1, &window) == ZRD_ARG);
  assert(memcmp(&window, &before, sizeof window) == 0);
  assert(zrd_divergence_window(report, zrd_test_snaps, ZRD_TEST_SNAPS,
                               (zrd_window *)(void *)report) == ZRD_ALIAS);
  assert(memcmp(&window, &before, sizeof window) == 0);
}

static void zrd_test_put32(uint8_t *dst, size_t *used, uint32_t value) {
  for (uint32_t i = 0; i < 4; i++)
    dst[(*used)++] = (uint8_t)(value >> (8u * i));
}

static void zrd_test_put64(uint8_t *dst, size_t *used, uint64_t value) {
  for (uint32_t i = 0; i < 8; i++)
    dst[(*used)++] = (uint8_t)(value >> (8u * i));
}

static void zrd_test_digest_report(uint8_t *dst, size_t *used,
                                   const zrd_bisect_report *report) {
  zrd_test_put32(dst, used, report->probes_used);
  zrd_test_put32(dst, used, report->first_tick);
  zrd_test_put64(dst, used, report->ref_hash);
  zrd_test_put64(dst, used, report->cand_hash);
  zrd_test_put32(dst, used, report->changed_subsys_mask);
  zrd_test_put32(dst, used, report->first_subsys_index);
  dst[(*used)++] = (uint8_t)report->diverged;
  dst[(*used)++] = (uint8_t)report->length_mismatch;
}

static uint64_t zrd_test_digest(void) {
  uint8_t bytes[6 * 34];
  size_t used = 0;
  zrd_bisect_report report;
  zrd_test_stream(zrd_test_ref, ZRD_TEST_N, ZRD_TEST_N, 0);
  zrd_test_stream(zrd_test_cand, ZRD_TEST_N, ZRD_TEST_N, 0);
  assert(zrd_bisect_obs(zrd_test_ref, ZRD_TEST_N, zrd_test_cand, ZRD_TEST_N,
                        &report) == ZRD_OK);
  zrd_test_digest_report(bytes, &used, &report);
  zrd_test_stream(zrd_test_cand, ZRD_TEST_N, 2731, (1u << 1) | (1u << 4));
  assert(zrd_bisect_obs(zrd_test_ref, ZRD_TEST_N, zrd_test_cand, ZRD_TEST_N,
                        &report) == ZRD_OK);
  zrd_test_digest_report(bytes, &used, &report);
  zrd_test_stream(zrd_test_cand, ZRD_TEST_N, 0, 1u);
  assert(zrd_bisect_obs(zrd_test_ref, ZRD_TEST_N, zrd_test_cand, ZRD_TEST_N,
                        &report) == ZRD_OK);
  zrd_test_digest_report(bytes, &used, &report);
  zrd_test_stream(zrd_test_cand, ZRD_TEST_N, 4095, 1u << 7);
  assert(zrd_bisect_obs(zrd_test_ref, ZRD_TEST_N, zrd_test_cand, ZRD_TEST_N,
                        &report) == ZRD_OK);
  zrd_test_digest_report(bytes, &used, &report);
  assert(zrd_bisect_obs(zrd_test_ref, ZRD_TEST_N, zrd_test_cand, 4090,
                        &report) == ZRD_OK);
  zrd_test_digest_report(bytes, &used, &report);
  zrd_test_stream(zrd_test_cand, 5, 5, 0);
  zrd_test_cand[2].hash[3] ^= 1u;
  assert(zrd_bisect_obs(zrd_test_ref, 5, zrd_test_cand, 5, &report) == ZRD_OK);
  zrd_test_digest_report(bytes, &used, &report);
  assert(used == sizeof bytes);
  return zrd_fnv64(bytes, used);
}

static void zrd_test_bisect_acceptance(void) {
  zrd_test_expect_same();
  zrd_test_expect_hit(2731, (1u << 1) | (1u << 4));
  zrd_test_expect_hit(0, 1u);
  zrd_test_expect_hit(4095, 1u << 7);
  zrd_test_expect_length();
  zrd_test_corruption();
  zrd_test_fail_closed();
  zrd_test_window_fail_closed(&(zrd_bisect_report){.diverged = true,
                                                   .first_tick = 2731});
  assert(zrd_test_digest() == UINT64_C(0x59fee0a36f40909f));
}

#endif
