/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Physics-aware P2P C23 factory scheduler, signed worker telemetry
 *          beacons, Straus batch verification, and bounded straggler hedging. */

#include "vcs/zcode_physics_dispatch.h"

#include "zcode_factory_internal.h"

#include "base/bytes.h"
#include "codec/cursor.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"

#include <string.h>

static const uint8_t k_beacon_magic[4] = {'Z', 'C', 'W', 'B'};
static const char k_beacon_sig_domain[] = "zcl.zcode.worker_telemetry.v1";
static const char k_hrw_tie_domain[] = "zcl.zcode.physics_hrw.v1";

static bool zcpd_pubkey_strong(const uint8_t key[32])
{
    return zcl_bytes_any_set(key, 32u) && zcode_factory_pubkey_strong(key);
}

static bool zcpd_beacon_fields_valid(
    const struct vcs_zcode_worker_beacon_v1 *b)
{
    if (!b || b->version != VCS_ZCODE_WORKER_BEACON_VERSION)
        return false;
    if ((b->transport_flags & ~VCS_ZCODE_PHYS_TRANSPORT_MASK) != 0u)
        return false;
    if (b->thermal_throttle_pct > 100u)
        return false;
    if (!zcpd_pubkey_strong(b->worker_ed25519_pub) ||
        !zcl_bytes_any_set(b->noise_peer_fp, 32u))
        return false;
    if (b->observed_unix <= 0 || b->expires_unix <= b->observed_unix)
        return false;
    if (b->total_cpu_cores == 0u || b->free_cpu_cores > b->total_cpu_cores ||
        b->reserved_p0_cores > b->total_cpu_cores)
        return false;
    return b->p95_tu_us >= b->p50_tu_us;
}

static bool zcpd_write_header(struct zcl_codec_writer *w,
                              const struct vcs_zcode_worker_beacon_v1 *b)
{
    return zcl_codec_write_bytes(w, k_beacon_magic, 4u) &&
           zcl_codec_write_u16le(w, b->version) &&
           zcl_codec_write_u8(w, b->transport_flags) &&
           zcl_codec_write_u8(w, b->thermal_throttle_pct) &&
           zcl_codec_write_bytes(w, b->worker_ed25519_pub, 32u) &&
           zcl_codec_write_bytes(w, b->noise_peer_fp, 32u) &&
           zcl_codec_write_bytes(w, b->epoch_cache_root, 32u);
}

static bool zcpd_write_metrics(struct zcl_codec_writer *w,
                               const struct vcs_zcode_worker_beacon_v1 *b)
{
    return zcl_codec_write_i64le(w, b->observed_unix) &&
           zcl_codec_write_i64le(w, b->expires_unix) &&
           zcl_codec_write_u16le(w, b->total_cpu_cores) &&
           zcl_codec_write_u16le(w, b->free_cpu_cores) &&
           zcl_codec_write_u16le(w, b->in_flight_jobs) &&
           zcl_codec_write_u16le(w, b->reserved_p0_cores) &&
           zcl_codec_write_u32le(w, b->avail_ram_mib) &&
           zcl_codec_write_u32le(w, b->rtt_us) &&
           zcl_codec_write_u32le(w, b->bandwidth_kbps) &&
           zcl_codec_write_u32le(w, b->p50_tu_us) &&
           zcl_codec_write_u32le(w, b->p95_tu_us);
}

static bool zcpd_write_body(const struct vcs_zcode_worker_beacon_v1 *b,
                            uint8_t out[VCS_ZCODE_WORKER_BEACON_BODY_BYTES])
{
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out, VCS_ZCODE_WORKER_BEACON_BODY_BYTES);
    bool ok = zcpd_write_header(&w, b) && zcpd_write_metrics(&w, b);
    size_t written = 0;
    return ok && zcl_codec_writer_finish(&w, &written) &&
           written == VCS_ZCODE_WORKER_BEACON_BODY_BYTES;
}

static void zcpd_body_digest(
    const uint8_t body[VCS_ZCODE_WORKER_BEACON_BODY_BYTES],
    uint8_t digest_out[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)k_beacon_sig_domain,
                   sizeof(k_beacon_sig_domain) - 1u);
    sha3_256_write(&ctx, body, VCS_ZCODE_WORKER_BEACON_BODY_BYTES);
    sha3_256_finalize(&ctx, digest_out);
}

bool vcs_zcode_worker_beacon_seal(
    struct vcs_zcode_worker_beacon_v1 *beacon,
    const uint8_t secret[32], const uint8_t pubkey[32],
    uint8_t wire_out[VCS_ZCODE_WORKER_BEACON_WIRE_BYTES])
{
    if (!beacon || !secret || !pubkey || !zcl_bytes_any_set(pubkey, 32u))
        return false;
    beacon->version = VCS_ZCODE_WORKER_BEACON_VERSION;
    memcpy(beacon->worker_ed25519_pub, pubkey, 32u);
    if (!zcpd_beacon_fields_valid(beacon))
        return false;
    uint8_t body[VCS_ZCODE_WORKER_BEACON_BODY_BYTES];
    if (!zcpd_write_body(beacon, body))
        return false;
    uint8_t digest[32];
    zcpd_body_digest(body, digest);
    ed25519_sign(beacon->signature, digest, sizeof(digest), secret, pubkey);
    if (wire_out) {
        memcpy(wire_out, body, VCS_ZCODE_WORKER_BEACON_BODY_BYTES);
        memcpy(wire_out + VCS_ZCODE_WORKER_BEACON_BODY_BYTES,
               beacon->signature, 64u);
    }
    return true;
}

static bool zcpd_read_metrics(struct zcl_codec_reader *r,
                              struct vcs_zcode_worker_beacon_v1 *out)
{
    return zcl_codec_read_i64le(r, &out->observed_unix) &&
           zcl_codec_read_i64le(r, &out->expires_unix) &&
           zcl_codec_read_u16le(r, &out->total_cpu_cores) &&
           zcl_codec_read_u16le(r, &out->free_cpu_cores) &&
           zcl_codec_read_u16le(r, &out->in_flight_jobs) &&
           zcl_codec_read_u16le(r, &out->reserved_p0_cores) &&
           zcl_codec_read_u32le(r, &out->avail_ram_mib) &&
           zcl_codec_read_u32le(r, &out->rtt_us) &&
           zcl_codec_read_u32le(r, &out->bandwidth_kbps) &&
           zcl_codec_read_u32le(r, &out->p50_tu_us) &&
           zcl_codec_read_u32le(r, &out->p95_tu_us) &&
           zcl_codec_read_bytes(r, out->signature, 64u);
}

bool vcs_zcode_worker_beacon_parse(const uint8_t *wire, size_t wire_len,
                                   struct vcs_zcode_worker_beacon_v1 *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    if (!wire || wire_len != VCS_ZCODE_WORKER_BEACON_WIRE_BYTES)
        return false;
    struct zcl_codec_reader r;
    zcl_codec_reader_init(&r, wire, wire_len);
    uint8_t magic[4];
    bool ok = zcl_codec_read_bytes(&r, magic, 4u) &&
              memcmp(magic, k_beacon_magic, 4u) == 0 &&
              zcl_codec_read_u16le(&r, &out->version) &&
              zcl_codec_read_u8(&r, &out->transport_flags) &&
              zcl_codec_read_u8(&r, &out->thermal_throttle_pct) &&
              zcl_codec_read_bytes(&r, out->worker_ed25519_pub, 32u) &&
              zcl_codec_read_bytes(&r, out->noise_peer_fp, 32u) &&
              zcl_codec_read_bytes(&r, out->epoch_cache_root, 32u) &&
              zcpd_read_metrics(&r, out) &&
              zcl_codec_reader_finish(&r);
    if (!ok || !zcpd_beacon_fields_valid(out)) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    return true;
}

static bool zcpd_beacon_fresh(const struct vcs_zcode_worker_beacon_v1 *b,
                              int64_t now_unix)
{
    if (now_unix <= 0)
        return false;
    return now_unix >= b->observed_unix && now_unix <= b->expires_unix;
}

bool vcs_zcode_worker_beacon_verify(
    const struct vcs_zcode_worker_beacon_v1 *beacon, int64_t now_unix)
{
    if (!zcpd_beacon_fields_valid(beacon) || !zcpd_beacon_fresh(beacon, now_unix))
        return false;
    uint8_t body[VCS_ZCODE_WORKER_BEACON_BODY_BYTES];
    if (!zcpd_write_body(beacon, body))
        return false;
    uint8_t digest[32];
    zcpd_body_digest(body, digest);
    return ed25519_verify(beacon->signature, digest, sizeof(digest),
                          beacon->worker_ed25519_pub);
}

static bool zcpd_verify_batch_inner(
    const struct vcs_zcode_worker_beacon_v1 *beacons, size_t count,
    bool check_expiry, int64_t now_unix)
{
    if (count == 0u)
        return true;
    if (!beacons || count > VCS_ZCODE_PHYSICS_MAX_BATCH)
        return false;
    uint8_t digests[VCS_ZCODE_PHYSICS_MAX_BATCH][32];
    const uint8_t *msg_ptrs[VCS_ZCODE_PHYSICS_MAX_BATCH];
    size_t msg_lens[VCS_ZCODE_PHYSICS_MAX_BATCH];
    const uint8_t *sig_ptrs[VCS_ZCODE_PHYSICS_MAX_BATCH];
    const uint8_t *pk_ptrs[VCS_ZCODE_PHYSICS_MAX_BATCH];
    for (size_t i = 0; i < count; i++) {
        uint8_t body[VCS_ZCODE_WORKER_BEACON_BODY_BYTES];
        if (!zcpd_beacon_fields_valid(&beacons[i]) ||
            (check_expiry && !zcpd_beacon_fresh(&beacons[i], now_unix)) ||
            !zcpd_write_body(&beacons[i], body))
            return false;
        zcpd_body_digest(body, digests[i]);
        msg_ptrs[i] = digests[i];
        msg_lens[i] = 32u;
        sig_ptrs[i] = beacons[i].signature;
        pk_ptrs[i] = beacons[i].worker_ed25519_pub;
    }
    return ed25519_verify_batch(msg_ptrs, msg_lens, sig_ptrs, pk_ptrs, count);
}

bool vcs_zcode_worker_beacon_verify_batch(
    const struct vcs_zcode_worker_beacon_v1 *beacons, size_t count,
    int64_t now_unix)
{
    return zcpd_verify_batch_inner(beacons, count, true, now_unix);
}

bool vcs_zcode_beacon_equivocation_build(
    const uint8_t wire_a[VCS_ZCODE_WORKER_BEACON_WIRE_BYTES],
    const uint8_t wire_b[VCS_ZCODE_WORKER_BEACON_WIRE_BYTES],
    struct vcs_zcode_beacon_equivocation_v1 *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    if (!wire_a || !wire_b)
        return false;
    struct vcs_zcode_worker_beacon_v1 ba, bb;
    if (!vcs_zcode_worker_beacon_parse(
            wire_a, VCS_ZCODE_WORKER_BEACON_WIRE_BYTES, &ba) ||
        !vcs_zcode_worker_beacon_parse(
            wire_b, VCS_ZCODE_WORKER_BEACON_WIRE_BYTES, &bb))
        return false;
    if (memcmp(ba.worker_ed25519_pub, bb.worker_ed25519_pub, 32u) != 0 ||
        ba.observed_unix != bb.observed_unix ||
        memcmp(wire_a, wire_b, VCS_ZCODE_WORKER_BEACON_BODY_BYTES) == 0)
        return false;
    struct vcs_zcode_worker_beacon_v1 pair[2] = {ba, bb};
    if (!zcpd_verify_batch_inner(pair, 2u, false, 0))
        return false;
    memcpy(out->worker_ed25519_pub, ba.worker_ed25519_pub, 32u);
    out->observed_unix = ba.observed_unix;
    if (memcmp(wire_a, wire_b, VCS_ZCODE_WORKER_BEACON_BODY_BYTES) < 0) {
        memcpy(out->wire_a, wire_a, VCS_ZCODE_WORKER_BEACON_WIRE_BYTES);
        memcpy(out->wire_b, wire_b, VCS_ZCODE_WORKER_BEACON_WIRE_BYTES);
    } else {
        memcpy(out->wire_a, wire_b, VCS_ZCODE_WORKER_BEACON_WIRE_BYTES);
        memcpy(out->wire_b, wire_a, VCS_ZCODE_WORKER_BEACON_WIRE_BYTES);
    }
    return true;
}

bool vcs_zcode_beacon_equivocation_verify(
    const struct vcs_zcode_beacon_equivocation_v1 *witness)
{
    if (!witness)
        return false;
    struct vcs_zcode_beacon_equivocation_v1 rebuilt;
    if (!vcs_zcode_beacon_equivocation_build(witness->wire_a, witness->wire_b,
                                             &rebuilt))
        return false;
    return memcmp(rebuilt.worker_ed25519_pub, witness->worker_ed25519_pub,
                  32u) == 0 &&
           rebuilt.observed_unix == witness->observed_unix;
}

static uint16_t zcpd_usable_cores(const struct vcs_zcode_worker_beacon_v1 *b)
{
    uint16_t min_p0 = (b->total_cpu_cores >= 16u) ? 4u : 1u;
    uint16_t reserve = b->reserved_p0_cores > min_p0
        ? b->reserved_p0_cores : min_p0;
    if (b->free_cpu_cores <= reserve)
        return 0u;
    return (uint16_t)(b->free_cpu_cores - reserve);
}

static uint64_t zcpd_sat_add(uint64_t a, uint64_t b)
{
    return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

/* Beacon thermal, quarantine, and equivocation. Remote workers also need a
 * fresh Noise XXhfs signature. Local CPU fallback uses require_crypto=false. */
static bool zcpd_worker_trust_ok(
    const struct vcs_zcode_physics_worker_state *worker, int64_t now_unix,
    bool require_crypto)
{
    if (!worker || worker->equivocated ||
        worker->stall_strikes >= VCS_ZCODE_PHYSICS_QUARANTINE_STRIKES)
        return false;
    const struct vcs_zcode_worker_beacon_v1 *b = &worker->beacon;
    if (b->thermal_throttle_pct >= VCS_ZCODE_PHYSICS_MAX_THERMAL_PCT)
        return false;
    if (!require_crypto)
        return true;
    return (b->transport_flags & VCS_ZCODE_PHYS_NOISE_XXHFS) != 0u &&
           vcs_zcode_worker_beacon_verify(b, now_unix);
}

static bool zcpd_worker_ram_ok(const struct vcs_zcode_worker_beacon_v1 *b,
                               uint32_t required_ram_mib)
{
    uint64_t ram_need = (uint64_t)required_ram_mib +
                        VCS_ZCODE_PHYSICS_MIN_RAM_HEADROOM_MIB;
    return (uint64_t)b->avail_ram_mib >= ram_need;
}

static bool zcpd_worker_core_fields_ok(const struct vcs_zcode_worker_beacon_v1 *b)
{
    return b->total_cpu_cores != 0u &&
           b->free_cpu_cores <= b->total_cpu_cores &&
           b->reserved_p0_cores <= b->total_cpu_cores;
}

/* P0 reserve, RAM headroom, and beacon thermal. Crypto is separate. */
static uint16_t zcpd_worker_capacity_cores(
    const struct vcs_zcode_physics_worker_state *worker,
    uint32_t required_ram_mib)
{
    if (!zcpd_worker_trust_ok(worker, 0, false))
        return 0u;
    const struct vcs_zcode_worker_beacon_v1 *b = &worker->beacon;
    if (!zcpd_worker_core_fields_ok(b) ||
        !zcpd_worker_ram_ok(b, required_ram_mib))
        return 0u;
    return zcpd_usable_cores(b);
}

static uint16_t zcpd_worker_admitted_cores(
    const struct vcs_zcode_physics_worker_state *worker,
    const struct vcs_zcode_physics_job *job, int64_t now_unix)
{
    if (!job || !zcpd_worker_trust_ok(worker, now_unix, true))
        return 0u;
    uint16_t usable = zcpd_worker_capacity_cores(worker, job->required_ram_mib);
    return usable;
}

static void zcpd_fill_physics_cost(
    const struct vcs_zcode_physics_worker_state *worker,
    const struct vcs_zcode_physics_job *job, uint16_t usable,
    struct vcs_zcode_physics_decision *out)
{
    const struct vcs_zcode_worker_beacon_v1 *b = &worker->beacon;
    bool warm = zcl_bytes_any_set(job->epoch_cache_root, 32u) &&
                memcmp(b->epoch_cache_root, job->epoch_cache_root, 32u) == 0;
    uint64_t eff_bytes = warm ? (job->transfer_bytes / 4u) : job->transfer_bytes;
    uint64_t bw_kbps = b->bandwidth_kbps > 0u ? (uint64_t)b->bandwidth_kbps : 64u;
    uint64_t xfer_us = (eff_bytes <= (UINT64_MAX / 8000u))
        ? ((eff_bytes * 8000u) / bw_kbps) : UINT64_MAX;
    uint64_t p50 = b->p50_tu_us > 0u ? (uint64_t)b->p50_tu_us : 50000u;
    uint64_t queue_us = ((uint64_t)b->in_flight_jobs * p50) / (uint64_t)usable;
    uint64_t eff_cpu = warm ? (job->est_cpu_us / 2u) : job->est_cpu_us;
    uint64_t thermal_scale = (uint64_t)(100u - b->thermal_throttle_pct);
    uint64_t exec_us = (eff_cpu <= (UINT64_MAX / 100u))
        ? ((eff_cpu * 100u) / thermal_scale) : UINT64_MAX;
    bool direct = (b->transport_flags & VCS_ZCODE_PHYS_DIRECT_NO_TOR) != 0u;
    uint64_t total = zcpd_sat_add((uint64_t)b->rtt_us, xfer_us);
    total = zcpd_sat_add(total, queue_us);
    total = zcpd_sat_add(total, exec_us);
    if (!direct)
        total = zcpd_sat_add(total, 250000u);
    total = zcpd_sat_add(total, (uint64_t)worker->stall_strikes * 500000u);
    out->predicted_completion_us = total;
    out->transfer_us = xfer_us;
    out->queue_wait_us = queue_us;
    out->exec_us = exec_us;
    out->warm_cache_hit = warm;
    out->direct_noise_no_tor = direct;
}

bool vcs_zcode_physics_estimate_worker(
    const struct vcs_zcode_physics_worker_state *worker,
    const struct vcs_zcode_physics_job *job,
    int64_t now_unix,
    struct vcs_zcode_physics_decision *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    uint16_t usable = zcpd_worker_admitted_cores(worker, job, now_unix);
    if (usable == 0u)
        return false;
    zcpd_fill_physics_cost(worker, job, usable, out);
    return true;
}

static void zcpd_hrw_digest(const uint8_t action_root[32],
                            const uint8_t worker_pub[32],
                            uint8_t digest_out[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)k_hrw_tie_domain,
                   sizeof(k_hrw_tie_domain) - 1u);
    sha3_256_write(&ctx, action_root, 32u);
    sha3_256_write(&ctx, worker_pub, 32u);
    sha3_256_finalize(&ctx, digest_out);
}

static bool zcpd_decision_better(const struct vcs_zcode_physics_decision *cand,
                                 const uint8_t cand_hrw[32],
                                 const struct vcs_zcode_physics_decision *best,
                                 const uint8_t best_hrw[32])
{
    if (cand->predicted_completion_us != best->predicted_completion_us)
        return cand->predicted_completion_us < best->predicted_completion_us;
    return memcmp(cand_hrw, best_hrw, 32u) < 0;
}

static bool zcpd_select_inputs_ok(
    const struct vcs_zcode_physics_worker_state *workers, size_t worker_count,
    const struct vcs_zcode_physics_job *job,
    const struct vcs_zcode_physics_decision *out)
{
    return workers && worker_count > 0u && job && out &&
           zcl_bytes_any_set(job->action_root, 32u);
}

enum vcs_zcode_physics_refusal vcs_zcode_physics_select_worker(
    const struct vcs_zcode_physics_worker_state *workers, size_t worker_count,
    const struct vcs_zcode_physics_job *job, int64_t now_unix,
    const uint8_t *exclude_worker_pub,
    struct vcs_zcode_physics_decision *out)
{
    if (out)
        memset(out, 0, sizeof(*out));
    if (!zcpd_select_inputs_ok(workers, worker_count, job, out))
        return VCS_ZCODE_PHYS_BAD_INPUT;
    bool saw_encrypted = false;
    bool have_best = false;
    struct vcs_zcode_physics_decision best = {0};
    uint8_t best_hrw[32] = {0};
    for (size_t i = 0; i < worker_count; i++) {
        const uint8_t *pub = workers[i].beacon.worker_ed25519_pub;
        if (exclude_worker_pub && memcmp(pub, exclude_worker_pub, 32u) == 0)
            continue;
        if ((workers[i].beacon.transport_flags & VCS_ZCODE_PHYS_NOISE_XXHFS) != 0u)
            saw_encrypted = true;
        struct vcs_zcode_physics_decision cand;
        if (!vcs_zcode_physics_estimate_worker(&workers[i], job, now_unix, &cand))
            continue;
        cand.worker_index = i;
        uint8_t cand_hrw[32];
        zcpd_hrw_digest(job->action_root, pub, cand_hrw);
        if (!have_best || zcpd_decision_better(&cand, cand_hrw, &best, best_hrw)) {
            best = cand;
            memcpy(best_hrw, cand_hrw, 32u);
            have_best = true;
        }
    }
    if (!have_best)
        return saw_encrypted ? VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED
                             : VCS_ZCODE_PHYS_NO_ENCRYPTED_WORKER;
    *out = best;
    return VCS_ZCODE_PHYS_OK;
}

static uint64_t zcpd_gpu_sat_mul(uint64_t a, uint64_t b)
{
    return (b != 0u && a > UINT64_MAX / b) ? UINT64_MAX : a * b;
}

/* Portable 64x64->128 product. Avoids __int128 so -pedantic stays clean. */
static void zcpd_mul_u64(uint64_t a, uint64_t b, uint64_t *hi, uint64_t *lo)
{
    const uint64_t a_lo = (uint32_t)a, a_hi = a >> 32;
    const uint64_t b_lo = (uint32_t)b, b_hi = b >> 32;
    /* Fold one carry at a time so each cross product fits in 64 bits. */
    const uint64_t first = a_hi * b_lo + ((a_lo * b_lo) >> 32);
    const uint64_t second = a_lo * b_hi + (uint32_t)first;
    *lo = a * b;
    *hi = a_hi * b_hi + (first >> 32) + (second >> 32);
}

/* Quotient of (hi:lo) / div when it fits in 64 bits. False if div == 0 or
 * the quotient needs more than 64 bits. */
static bool zcpd_u128_quot_rem(uint64_t hi, uint64_t lo, uint64_t div,
                               uint64_t *quot, uint64_t *rem)
{
    if (div == 0u || hi >= div)
        return false;
    uint64_t q = 0u;
    uint64_t r = hi;
    for (int bit = 63; bit >= 0; bit--) {
        uint64_t top = r >> 63;
        r = (r << 1) | ((lo >> (unsigned)bit) & 1u);
        q <<= 1;
        if (top != 0u || r >= div) {
            r -= div;
            q |= 1u;
        }
    }
    *quot = q;
    *rem = r;
    return true;
}

static uint64_t zcpd_u128_div(uint64_t hi, uint64_t lo, uint64_t div, bool ceil)
{
    uint64_t quot = 0u;
    uint64_t rem = 0u;
    if (!zcpd_u128_quot_rem(hi, lo, div, &quot, &rem))
        return UINT64_MAX;
    if (ceil && rem != 0u)
        return quot == UINT64_MAX ? UINT64_MAX : quot + 1u;
    return quot;
}

static bool zcpd_u128_mul_u64(uint64_t hi, uint64_t lo, uint64_t m,
                              uint64_t *ohi, uint64_t *olo)
{
    uint64_t plo_hi = 0u;
    uint64_t plo_lo = 0u;
    uint64_t phi_hi = 0u;
    uint64_t phi_lo = 0u;
    zcpd_mul_u64(lo, m, &plo_hi, &plo_lo);
    zcpd_mul_u64(hi, m, &phi_hi, &phi_lo);
    if (phi_hi != 0u || phi_lo > UINT64_MAX - plo_hi)
        return false;
    *olo = plo_lo;
    *ohi = phi_lo + plo_hi;
    return true;
}

static uint64_t zcpd_gpu_mul_div(uint64_t value, uint64_t multiplier,
                                 uint64_t divisor)
{
    uint64_t hi = 0u;
    uint64_t lo = 0u;
    if (divisor == 0u)
        return UINT64_MAX;
    zcpd_mul_u64(value, multiplier, &hi, &lo);
    return zcpd_u128_div(hi, lo, divisor, false);
}

static bool zcpd_gpu_worker_admitted(
    const struct vcs_zcode_gpu_worker_profile *worker, int64_t now_unix)
{
    if (worker->is_local_host)
        return true;
    return zcpd_worker_trust_ok(&worker->base, now_unix, true);
}

static bool zcpd_gpu_eligible(const struct vcs_zcode_gpu_worker_profile *worker,
                              const struct vcs_zcode_gpu_job_profile *job)
{
    const uint32_t hardware_mask = VCS_ZCODE_GPU_VULKAN | VCS_ZCODE_GPU_METAL |
                                   VCS_ZCODE_GPU_D3D12 | VCS_ZCODE_GPU_GLES;
    if (!worker->gpu_hardware_qualified || worker->gpu_gflops_fp32 == 0u ||
        worker->avail_vram_bytes < job->required_vram_bytes ||
        worker->gpu_thermal_pct >= 85u)
        return false;
    if ((worker->gpu_backend_mask & hardware_mask) == 0u)
        return false;
    return (worker->gpu_backend_mask & job->required_backend_mask) ==
           job->required_backend_mask;
}

static void zcpd_gpu_transfer_sum(const struct vcs_zcode_gpu_job_profile *job,
                                  uint64_t *hi, uint64_t *lo)
{
    *lo = job->input_bytes + job->output_bytes;
    *hi = (*lo < job->input_bytes) ? 1u : 0u;
}

static uint64_t zcpd_gpu_net_transfer_us(
    const struct vcs_zcode_gpu_worker_profile *worker,
    const struct vcs_zcode_gpu_job_profile *job)
{
    if (worker->is_local_host)
        return 0u;
    uint64_t bandwidth = worker->base.beacon.bandwidth_kbps > 0u
        ? (uint64_t)worker->base.beacon.bandwidth_kbps : 64u;
    uint64_t sum_hi = 0u;
    uint64_t sum_lo = 0u;
    uint64_t prod_hi = 0u;
    uint64_t prod_lo = 0u;
    zcpd_gpu_transfer_sum(job, &sum_hi, &sum_lo);
    uint64_t transfer_us = UINT64_MAX;
    if (zcpd_u128_mul_u64(sum_hi, sum_lo, 8000u, &prod_hi, &prod_lo))
        transfer_us = zcpd_u128_div(prod_hi, prod_lo, bandwidth, false);
    return zcpd_sat_add((uint64_t)worker->base.beacon.rtt_us, transfer_us);
}

static uint64_t zcpd_gpu_pcie_transfer_us(
    const struct vcs_zcode_gpu_worker_profile *worker,
    const struct vcs_zcode_gpu_job_profile *job)
{
    uint64_t bandwidth = worker->pcie_bandwidth_mbps > 0u
        ? (uint64_t)worker->pcie_bandwidth_mbps : 4000u;
    uint64_t sum_hi = 0u;
    uint64_t sum_lo = 0u;
    zcpd_gpu_transfer_sum(job, &sum_hi, &sum_lo);
    return zcpd_u128_div(sum_hi, sum_lo, bandwidth, true);
}

static uint64_t zcpd_gpu_compute_us(
    const struct vcs_zcode_gpu_worker_profile *worker,
    const struct vcs_zcode_gpu_job_profile *job)
{
    uint64_t compute = zcpd_gpu_mul_div(job->work_mflops, 1000u,
                                        worker->gpu_gflops_fp32);
    if (worker->gpu_thermal_pct <= 60u)
        return compute;
    uint64_t thermal_scale = 100u + (uint32_t)worker->gpu_thermal_pct - 60u;
    return zcpd_gpu_mul_div(compute, thermal_scale, 100u);
}

static void zcpd_gpu_total(struct vcs_zcode_gpu_decision *decision)
{
    uint64_t total = zcpd_sat_add(decision->net_transfer_us,
                                  decision->pcie_transfer_us);
    total = zcpd_sat_add(total, decision->compute_us);
    total = zcpd_sat_add(total, decision->queue_wait_us);
    decision->predicted_total_us = total;
}

static void zcpd_gpu_estimate(const struct vcs_zcode_gpu_worker_profile *worker,
                              const struct vcs_zcode_gpu_job_profile *job,
                              size_t worker_index,
                              struct vcs_zcode_gpu_decision *out)
{
    out->worker_index = worker_index;
    out->selected_gpu = true;
    out->net_transfer_us = zcpd_gpu_net_transfer_us(worker, job);
    out->pcie_transfer_us = zcpd_gpu_pcie_transfer_us(worker, job);
    out->compute_us = zcpd_gpu_compute_us(worker, job);
    out->queue_wait_us = zcpd_gpu_sat_mul(worker->gpu_in_flight_jobs,
                                          out->compute_us);
    zcpd_gpu_total(out);
}

/* CPU fallback admission and exec/queue come from the physics helpers.
 * Remote workers take the full Noise admission; local workers still pay
 * the P0-core, RAM-headroom, and beacon-thermal checks. */
static bool zcpd_gpu_cpu_estimate(
    const struct vcs_zcode_gpu_worker_profile *worker,
    const struct vcs_zcode_gpu_job_profile *job, int64_t now_unix,
    size_t worker_index, struct vcs_zcode_gpu_decision *out)
{
    uint16_t usable = worker->is_local_host
        ? zcpd_worker_capacity_cores(&worker->base, job->required_ram_mib)
        : 0u;
    if (!worker->is_local_host) {
        struct vcs_zcode_physics_job gate = {0};
        gate.required_ram_mib = job->required_ram_mib;
        gate.est_cpu_us = job->est_cpu_us;
        usable = zcpd_worker_admitted_cores(&worker->base, &gate, now_unix);
    }
    if (usable == 0u)
        return false;
    struct vcs_zcode_physics_job scored = {0};
    scored.required_ram_mib = job->required_ram_mib;
    scored.est_cpu_us = job->est_cpu_us;
    struct vcs_zcode_physics_decision phys = {0};
    zcpd_fill_physics_cost(&worker->base, &scored, usable, &phys);
    memset(out, 0, sizeof(*out));
    out->worker_index = worker_index;
    out->compute_us = phys.exec_us;
    out->queue_wait_us = phys.queue_wait_us;
    out->net_transfer_us = zcpd_gpu_net_transfer_us(worker, job);
    zcpd_gpu_total(out);
    return true;
}

static bool zcpd_gpu_decision_better(
    const struct vcs_zcode_gpu_decision *candidate,
    const struct vcs_zcode_gpu_decision *best, bool have_best)
{
    return !have_best || candidate->predicted_total_us < best->predicted_total_us;
}

static void zcpd_gpu_consider_worker(
    const struct vcs_zcode_gpu_worker_profile *worker,
    const struct vcs_zcode_gpu_job_profile *job, size_t worker_index,
    int64_t now_unix, struct vcs_zcode_gpu_decision *best, bool *have_best)
{
    if (!zcpd_gpu_worker_admitted(worker, now_unix))
        return;
    struct vcs_zcode_gpu_decision candidate = {0};
    if (job->allow_cpu_fallback &&
        zcpd_gpu_cpu_estimate(worker, job, now_unix, worker_index, &candidate) &&
        zcpd_gpu_decision_better(&candidate, best, *have_best)) {
        *best = candidate;
        *have_best = true;
    }
    if (!zcpd_gpu_eligible(worker, job))
        return;
    memset(&candidate, 0, sizeof(candidate));
    zcpd_gpu_estimate(worker, job, worker_index, &candidate);
    if (zcpd_gpu_decision_better(&candidate, best, *have_best)) {
        *best = candidate;
        *have_best = true;
    }
}

enum vcs_zcode_physics_refusal vcs_zcode_physics_select_gpu_worker(
    const struct vcs_zcode_gpu_worker_profile *workers, size_t worker_count,
    const struct vcs_zcode_gpu_job_profile *job, int64_t now_unix,
    struct vcs_zcode_gpu_decision *out)
{
    if (!workers || worker_count == 0u || !job || !out)
        return VCS_ZCODE_PHYS_BAD_INPUT;
    bool saw_secure_worker = false;
    bool have_best = false;
    struct vcs_zcode_gpu_decision best = {0};
    for (size_t i = 0; i < worker_count; i++) {
        const struct vcs_zcode_gpu_worker_profile *worker = &workers[i];
        if (worker->is_local_host ||
            (worker->base.beacon.transport_flags & VCS_ZCODE_PHYS_NOISE_XXHFS) != 0u)
            saw_secure_worker = true;
        zcpd_gpu_consider_worker(worker, job, i, now_unix, &best, &have_best);
    }
    if (!have_best)
        return saw_secure_worker ? VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED
                                 : VCS_ZCODE_PHYS_NO_ENCRYPTED_WORKER;
    *out = best;
    return VCS_ZCODE_PHYS_OK;
}

static uint64_t zcpd_hedge_threshold_us(
    const struct vcs_zcode_worker_beacon_v1 *primary,
    const struct vcs_zcode_physics_job *job)
{
    uint64_t p50 = primary->p50_tu_us > 0u ? (uint64_t)primary->p50_tu_us : 50000u;
    uint64_t p95 = primary->p95_tu_us > p50 ? (uint64_t)primary->p95_tu_us : p50 * 2u;
    if (job->critical_path_slack_us == 0u)
        return p95;
    uint64_t two_p50 = p50 * 2u;
    return p95 > two_p50 ? p95 : two_p50;
}

enum vcs_zcode_physics_refusal vcs_zcode_physics_plan_hedge(
    const struct vcs_zcode_physics_worker_state *workers, size_t worker_count,
    size_t primary_index, const struct vcs_zcode_physics_job *job,
    int64_t now_unix, uint64_t elapsed_us,
    uint32_t active_hedges, uint32_t max_hedges,
    struct vcs_zcode_physics_decision *secondary_out)
{
    if (secondary_out)
        memset(secondary_out, 0, sizeof(*secondary_out));
    if (!workers || worker_count == 0u || primary_index >= worker_count ||
        !job || !secondary_out)
        return VCS_ZCODE_PHYS_BAD_INPUT;
    if (max_hedges == 0u || active_hedges >= max_hedges)
        return VCS_ZCODE_PHYS_HEDGE_BUDGET_FULL;
    uint64_t threshold = zcpd_hedge_threshold_us(&workers[primary_index].beacon,
                                                 job);
    if (elapsed_us < threshold)
        return VCS_ZCODE_PHYS_HEDGE_NOT_DUE;
    struct vcs_zcode_physics_decision sec;
    enum vcs_zcode_physics_refusal sel = vcs_zcode_physics_select_worker(
        workers, worker_count, job, now_unix,
        workers[primary_index].beacon.worker_ed25519_pub, &sec);
    if (sel != VCS_ZCODE_PHYS_OK)
        return VCS_ZCODE_PHYS_NO_SECONDARY_WORKER;
    if (job->remaining_deadline_us > 0u &&
        sec.predicted_completion_us >= job->remaining_deadline_us)
        return VCS_ZCODE_PHYS_NO_SECONDARY_WORKER;
    *secondary_out = sec;
    return VCS_ZCODE_PHYS_OK;
}

void vcs_zcode_physics_ewma_update(struct vcs_zcode_physics_ewma *ewma,
                                   uint32_t sample_us)
{
    if (!ewma)
        return;
    if (ewma->samples == 0u) {
        ewma->p50_us = sample_us;
        ewma->mad_us = sample_us / 8u;
        ewma->samples = 1u;
        return;
    }
    uint32_t diff = sample_us > ewma->p50_us
        ? (sample_us - ewma->p50_us) : (ewma->p50_us - sample_us);
    ewma->p50_us = (uint32_t)(((uint64_t)ewma->p50_us * 7u +
                               (uint64_t)sample_us + 4u) / 8u);
    ewma->mad_us = (uint32_t)(((uint64_t)ewma->mad_us * 7u +
                               (uint64_t)diff + 4u) / 8u);
    if (ewma->samples < UINT32_MAX)
        ewma->samples++;
}

uint32_t vcs_zcode_physics_ewma_p95_us(
    const struct vcs_zcode_physics_ewma *ewma)
{
    if (!ewma)
        return 0u;
    uint64_t est = (uint64_t)ewma->p50_us + (uint64_t)ewma->mad_us * 2u;
    return est > UINT32_MAX ? UINT32_MAX : (uint32_t)est;
}
