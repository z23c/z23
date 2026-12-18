/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrd_internal.h"

#include <string.h>

static uint32_t first_cum(const zrd_obs *a, const zrd_obs *b, uint32_t n,
                          uint32_t *probes) {
  uint32_t lo = 0, hi = n;
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1);
    (*probes)++;
    if (a[mid].cum == b[mid].cum)
      lo = mid + 1;
    else
      hi = mid;
  }
  return lo;
}

static uint32_t mask_of(const zrd_obs *a, const zrd_obs *b) {
  uint32_t i, bit = 1u, diff = 0;
  for (i = 0; i < ZRD_SUBSYS; i++) {
    uint32_t ma = (a->subsys_mask >> i) & 1u;
    uint32_t mb = (b->subsys_mask >> i) & 1u;
    if (ma != mb || a->hash[i] != b->hash[i])
      diff |= bit;
    bit <<= 1;
  }
  return diff;
}

static void set_hit(zrd_diverge *out, uint32_t tick, uint32_t mask) {
  out->found = 1;
  out->tick = tick;
  out->subsys_mask = mask;
}

static void set_same(zrd_diverge *out) {
  out->found = 0;
  out->tick = 0;
  out->subsys_mask = 0;
}

static void from_index(const zrd_obs *a, uint32_t na, const zrd_obs *b,
                       uint32_t nb, uint32_t at, zrd_diverge *out) {
  uint32_t n = na < nb ? na : nb;
  if (at < n) {
    uint32_t tick = a[at].tick;
    if (b[at].tick < tick)
      tick = b[at].tick;
    set_hit(out, tick, mask_of(&a[at], &b[at]));
    return;
  }
  if (na == nb) {
    set_same(out);
    return;
  }
  set_hit(out, na > nb ? a[n].tick : b[n].tick,
          na > nb ? a[n].subsys_mask : b[n].subsys_mask);
}

zrd_status zrd_bisect(const zrd_obs *a, uint32_t na, const zrd_obs *b,
                      uint32_t nb, zrd_diverge *out, uint32_t *probes) {
  uint32_t local = 0;
  uint32_t *pr = probes ? probes : &local;
  uint32_t n, at;
  zrd_status st;
  if (!out)
    return ZRD_ARG;
  if ((na && !a) || (nb && !b))
    return ZRD_ARG;
  st = zrd_obs_rows(a, na);
  if (st)
    return st;
  st = zrd_obs_rows(b, nb);
  if (st)
    return st;
  *pr = 0;
  n = na < nb ? na : nb;
  at = first_cum(a, b, n, pr);
  from_index(a, na, b, nb, at, out);
  return ZRD_OK;
}

static uint64_t cum_at(const uint8_t *base, uint32_t i) {
  return zrd_ld_u64(base + (size_t)i * ZRD_OBS_STRIDE + 8);
}

static uint32_t first_raw(const uint8_t *a, const uint8_t *b, uint32_t n,
                          uint32_t *probes) {
  uint32_t lo = 0, hi = n;
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1);
    (*probes)++;
    if (cum_at(a, mid) == cum_at(b, mid))
      lo = mid + 1;
    else
      hi = mid;
  }
  return lo;
}

static zrd_status logs_ready(const uint8_t *a, size_t alen, const uint8_t *b,
                             size_t blen, zrd_hdr *ha, zrd_hdr *hb) {
  zrd_status st;
  if (!a || !b)
    return ZRD_ARG;
  if (zrd_overlap(a, alen, b, blen))
    return ZRD_ALIAS;
  st = zrd_parse(a, alen, ha);
  if (st)
    return st;
  st = zrd_parse(b, blen, hb);
  if (st)
    return st;
  st = zrd_obs_check(a + ha->obs_off, ha->nobs);
  if (st)
    return st;
  return zrd_obs_check(b + hb->obs_off, hb->nobs);
}

zrd_status zrd_bisect_logs(const uint8_t *a, size_t alen, const uint8_t *b,
                           size_t blen, zrd_diverge *out, uint32_t *probes) {
  zrd_hdr ha, hb;
  zrd_obs oa, ob;
  uint32_t local = 0, n, at;
  uint32_t *pr = probes ? probes : &local;
  zrd_status st = logs_ready(a, alen, b, blen, &ha, &hb);
  if (!out)
    return ZRD_ARG;
  if (st)
    return st;
  *pr = 0;
  n = ha.nobs < hb.nobs ? ha.nobs : hb.nobs;
  at = first_raw(a + ha.obs_off, b + hb.obs_off, n, pr);
  if (at < n) {
    zrd_obs_load(a + ha.obs_off + (size_t)at * ZRD_OBS_STRIDE, &oa);
    zrd_obs_load(b + hb.obs_off + (size_t)at * ZRD_OBS_STRIDE, &ob);
    from_index(&oa, 1, &ob, 1, 0, out);
    return ZRD_OK;
  }
  if (ha.nobs == hb.nobs) {
    set_same(out);
    return ZRD_OK;
  }
  if (ha.nobs > hb.nobs)
    zrd_obs_load(a + ha.obs_off + (size_t)n * ZRD_OBS_STRIDE, &oa);
  else
    zrd_obs_load(b + hb.obs_off + (size_t)n * ZRD_OBS_STRIDE, &oa);
  set_hit(out, oa.tick, oa.subsys_mask);
  return ZRD_OK;
}

static uint32_t obs_diff_mask(const zrd_obs *a, const zrd_obs *b) {
  uint32_t mask = 0;
  for (uint32_t i = 0; i < ZRD_SUBSYS; i++) {
    if (a->hash[i] != b->hash[i])
      mask |= 1u << i;
  }
  return mask;
}

static uint32_t obs_first_bit(uint32_t mask) {
  for (uint32_t i = 0; i < ZRD_SUBSYS; i++) {
    if (mask & (1u << i))
      return i;
  }
  return ZRD_SUBSYS;
}

static int obs_prefix_same(const zrd_obs *a, const zrd_obs *b,
                           uint32_t lo, uint32_t mid) {
  size_t bytes = (size_t)(mid - lo + 1u) * sizeof *a;
  return a[mid].cum == b[mid].cum && memcmp(a + lo, b + lo, bytes) == 0;
}

static zrd_status obs_order_at(const zrd_obs *rows, uint32_t n, uint32_t at) {
  if (at >= n)
    return ZRD_ARG;
  if (at && rows[at].tick <= rows[at - 1].tick)
    return ZRD_ORDER;
  if (at + 1 < n && rows[at + 1].tick <= rows[at].tick)
    return ZRD_ORDER;
  return ZRD_OK;
}

static zrd_status obs_order_ends(const zrd_obs *rows, uint32_t n) {
  zrd_status st;
  if (!n)
    return ZRD_OK;
  st = obs_order_at(rows, n, 0);
  if (st)
    return st;
  if (n > 1)
    return obs_order_at(rows, n, n - 1);
  return ZRD_OK;
}

static zrd_status obs_chain_at(const zrd_obs *rows, uint32_t n, uint32_t at) {
  uint64_t prev;
  uint64_t want;
  zrd_status st = obs_order_at(rows, n, at);
  if (st)
    return st;
  prev = at ? rows[at - 1].cum : zrd_fnv64(NULL, 0);
  want = zrd_obs_cum(prev, rows[at].tick, rows[at].subsys_mask,
                     rows[at].hash);
  return want == rows[at].cum ? ZRD_OK : ZRD_FORMAT;
}

static zrd_status obs_hit_check(const zrd_obs *a, const zrd_obs *b,
                                uint32_t n, uint32_t at) {
  zrd_status st = obs_order_at(a, n, at);
  if (st) return st;
  st = obs_order_at(b, n, at);
  if (st) return st;
  if (a[at].tick != b[at].tick ||
      (a[at].cum == b[at].cum && obs_diff_mask(&a[at], &b[at])))
    return ZRD_OK;
  st = obs_chain_at(a, n, at);
  if (st) return st;
  return obs_chain_at(b, n, at);
}

static void obs_report_hit(zrd_bisect_report *out, const zrd_obs *a,
                           const zrd_obs *b, uint32_t at) {
  uint32_t tick = a[at].tick < b[at].tick ? a[at].tick : b[at].tick;
  out->diverged = true;
  out->first_tick = tick;
  out->ref_hash = a[at].cum;
  out->cand_hash = b[at].cum;
  out->changed_subsys_mask = obs_diff_mask(&a[at], &b[at]);
  out->first_subsys_index = obs_first_bit(out->changed_subsys_mask);
}

static void obs_report_length(zrd_bisect_report *out, const zrd_obs *rows,
                              uint32_t at, int reference) {
  out->diverged = true;
  out->first_tick = rows[at].tick;
  if (reference)
    out->ref_hash = rows[at].cum;
  else
    out->cand_hash = rows[at].cum;
}

static zrd_status obs_bisect_args(const zrd_obs *ref, uint32_t nr,
                                  const zrd_obs *cand, uint32_t nc,
                                  const zrd_bisect_report *out) {
  if (!out || (nr && !ref) || (nc && !cand))
    return ZRD_ARG;
  if (nr && zrd_overlap(ref, (size_t)nr * sizeof *ref, out, sizeof *out))
    return ZRD_ALIAS;
  if (nc && zrd_overlap(cand, (size_t)nc * sizeof *cand, out, sizeof *out))
    return ZRD_ALIAS;
  return ZRD_OK;
}

zrd_status zrd_verify_obs_chain(const zrd_obs *obs, uint32_t count) {
  if (count && !obs)
    return ZRD_ARG;
  return zrd_obs_rows(obs, count);
}

static zrd_status obs_search(const zrd_obs *ref, const zrd_obs *cand,
                             uint32_t n, uint32_t *at,
                             zrd_bisect_report *out) {
  uint32_t lo = 0, hi = n;
  zrd_status st = obs_order_ends(ref, n);
  if (st) return st;
  st = obs_order_ends(cand, n);
  if (st) return st;
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1);
    out->probes_used++;
    st = obs_order_at(ref, n, mid);
    if (st) return st;
    st = obs_order_at(cand, n, mid);
    if (st) return st;
    if (obs_prefix_same(ref, cand, lo, mid)) {
      st = obs_chain_at(ref, n, mid); if (st) return st;
      st = obs_chain_at(cand, n, mid); if (st) return st;
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  *at = lo;
  return ZRD_OK;
}

static zrd_status obs_result(const zrd_obs *ref, uint32_t nr,
                             const zrd_obs *cand, uint32_t nc, uint32_t n,
                             uint32_t at, zrd_bisect_report *out) {
  zrd_status st;
  if (at < n) {
    out->probes_used++;
    st = obs_hit_check(ref, cand, n, at);
    if (st)
      return st;
    obs_report_hit(out, ref, cand, at);
    return ZRD_OK;
  }
  if (nr != nc) {
    const zrd_obs *extra = nr > nc ? ref : cand;
    uint32_t extra_n = nr > nc ? nr : nc;
    out->probes_used++;
    st = obs_chain_at(extra, extra_n, n);
    if (st)
      return st;
    obs_report_length(out, extra, n, nr > nc);
    return ZRD_OK;
  }
  if (!n) return ZRD_OK;
  out->probes_used++;
  st = obs_chain_at(ref, n, n - 1);
  if (st)
    return st;
  st = obs_chain_at(cand, n, n - 1);
  if (st)
    return st;
  out->ref_hash = ref[n - 1].cum;
  out->cand_hash = cand[n - 1].cum;
  return ZRD_OK;
}

zrd_status zrd_bisect_obs(const zrd_obs *ref, uint32_t ref_count,
                          const zrd_obs *cand, uint32_t cand_count,
                          zrd_bisect_report *out) {
  zrd_bisect_report tmp = {.first_subsys_index = ZRD_SUBSYS};
  uint32_t n = ref_count < cand_count ? ref_count : cand_count;
  uint32_t at = 0;
  zrd_status st = obs_bisect_args(ref, ref_count, cand, cand_count, out);
  if (st)
    return st;
  tmp.length_mismatch = ref_count != cand_count;
  st = obs_search(ref, cand, n, &at, &tmp);
  if (st)
    return st;
  st = obs_result(ref, ref_count, cand, cand_count, n, at, &tmp);
  if (st)
    return st;
  *out = tmp;
  return ZRD_OK;
}

zrd_status zrd_divergence_window(const zrd_bisect_report *report,
                                 const zrd_snap *snaps, uint32_t snap_count,
                                 zrd_window *out) {
  zrd_window tmp = {0};
  uint32_t lo = 0, hi = snap_count;
  if (!report || !out || (snap_count && !snaps))
    return ZRD_ARG;
  if (zrd_overlap(report, sizeof *report, out, sizeof *out) ||
      (snap_count && zrd_overlap(snaps, (size_t)snap_count * sizeof *snaps,
                                 out, sizeof *out)))
    return ZRD_ALIAS;
  if (!report->diverged)
    return ZRD_RANGE;
  for (uint32_t i = 1; i < snap_count; i++) {
    if (snaps[i].tick <= snaps[i - 1].tick)
      return ZRD_ORDER;
  }
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1);
    if (snaps[mid].tick <= report->first_tick)
      lo = mid + 1;
    else
      hi = mid;
  }
  if (lo) {
    tmp.has_ckpt = 1;
    tmp.ckpt_index = lo - 1;
    tmp.ckpt_tick = snaps[lo - 1].tick;
    tmp.replay_ticks_needed = report->first_tick - tmp.ckpt_tick;
  } else {
    tmp.replay_ticks_needed = report->first_tick;
  }
  *out = tmp;
  return ZRD_OK;
}
