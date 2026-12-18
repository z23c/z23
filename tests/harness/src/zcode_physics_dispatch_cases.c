/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Adversarial tests for physics-aware P2P C23 factory scheduling,
 *          Ed25519 Straus batch beacon verification, and straggler hedging. */

#include "test/test_core.h"

#include "crypto/ed25519.h"
#include "vcs/zcode_physics_dispatch.h"

#include <string.h>

static void zcpd_test_keypair(uint8_t tag, uint8_t pub[32], uint8_t sec[32])
{
    uint8_t seed[32];
    for (size_t i = 0; i < 32u; i++)
        seed[i] = (uint8_t)(tag * 37u + (uint8_t)i * 11u + 3u);
    ed25519_keypair(pub, sec, seed);
}

static struct vcs_zcode_physics_worker_state zcpd_make_worker(
    uint8_t tag, uint8_t flags, uint16_t total_cores, uint16_t free_cores,
    uint32_t avail_ram_mib, uint32_t rtt_us, uint32_t bw_kbps,
    const uint8_t epoch_root[32], int64_t now,
    uint8_t wire_out[VCS_ZCODE_WORKER_BEACON_WIRE_BYTES])
{
    struct vcs_zcode_physics_worker_state st;
    memset(&st, 0, sizeof(st));
    uint8_t pub[32], sec[32];
    zcpd_test_keypair(tag, pub, sec);
    st.beacon.version = VCS_ZCODE_WORKER_BEACON_VERSION;
    st.beacon.transport_flags = flags;
    st.beacon.thermal_throttle_pct = 0u;
    memset(st.beacon.noise_peer_fp, (int)(0x40u + tag), 32u);
    if (epoch_root)
        memcpy(st.beacon.epoch_cache_root, epoch_root, 32u);
    st.beacon.observed_unix = now - 5;
    st.beacon.expires_unix = now + 120;
    st.beacon.total_cpu_cores = total_cores;
    st.beacon.free_cpu_cores = free_cores;
    st.beacon.in_flight_jobs = 0u;
    st.beacon.reserved_p0_cores = total_cores >= 16u ? 4u : 1u;
    st.beacon.avail_ram_mib = avail_ram_mib;
    st.beacon.rtt_us = rtt_us;
    st.beacon.bandwidth_kbps = bw_kbps;
    st.beacon.p50_tu_us = 100000u;
    st.beacon.p95_tu_us = 220000u;
    (void)vcs_zcode_worker_beacon_seal(&st.beacon, sec, pub, wire_out);
    return st;
}

static struct vcs_zcode_gpu_worker_profile zcpd_make_gpu_worker(
    uint8_t tag, bool local, int64_t now)
{
    struct vcs_zcode_gpu_worker_profile worker;
    memset(&worker, 0, sizeof(worker));
    worker.base = zcpd_make_worker(
        tag, (uint8_t)(VCS_ZCODE_PHYS_NOISE_XXHFS |
                       VCS_ZCODE_PHYS_DIRECT_NO_TOR),
        32u, 24u, 32768u, 1000u, 1000000u, NULL, now, NULL);
    worker.gpu_backend_mask = VCS_ZCODE_GPU_VULKAN;
    worker.gpu_hardware_qualified = true;
    worker.is_local_host = local;
    worker.avail_vram_bytes = UINT64_C(8) * 1024u * 1024u * 1024u;
    worker.gpu_gflops_fp32 = 20000u;
    worker.pcie_bandwidth_mbps = 4000u;
    return worker;
}

static int zcpd_case_beacons_batch_and_equivocation(void)
{
    int failures = 0;
    TEST_CASE("zcode_physics: signed beacons, Straus batch verify, equivocation witness") {
        const int64_t now = 1796202000;
        uint8_t epoch_a[32];
        memset(epoch_a, 0xAA, sizeof(epoch_a));
        struct vcs_zcode_worker_beacon_v1 batch[4];
        uint8_t wires[4][VCS_ZCODE_WORKER_BEACON_WIRE_BYTES];
        for (size_t i = 0; i < 4u; i++) {
            (void)zcpd_make_worker(
                (uint8_t)(i + 1u),
                (uint8_t)(VCS_ZCODE_PHYS_NOISE_XXHFS |
                          VCS_ZCODE_PHYS_DIRECT_NO_TOR),
                32u, 24u, 32768u, 800u, 1000000u, epoch_a, now, wires[i]);
            ASSERT(vcs_zcode_worker_beacon_parse(
                wires[i], VCS_ZCODE_WORKER_BEACON_WIRE_BYTES, &batch[i]));
            ASSERT(vcs_zcode_worker_beacon_verify(&batch[i], now));
            ASSERT_EQ(batch[i].total_cpu_cores, 32u);
            ASSERT_EQ(batch[i].free_cpu_cores, 24u);
        }
        ASSERT(vcs_zcode_worker_beacon_verify_batch(batch, 4u, now));

        /* Tamper 1 field -> both single and Straus batch verify must refuse. */
        batch[2].free_cpu_cores = 23u;
        ASSERT(!vcs_zcode_worker_beacon_verify(&batch[2], now));
        ASSERT(!vcs_zcode_worker_beacon_verify_batch(batch, 4u, now));
        batch[2].free_cpu_cores = 24u;
        ASSERT(vcs_zcode_worker_beacon_verify_batch(batch, 4u, now));

        /* Expiry enforcement at now > expires_unix and fail-closed now <= 0. */
        ASSERT(!vcs_zcode_worker_beacon_verify(&batch[0], now + 121));
        ASSERT(!vcs_zcode_worker_beacon_verify_batch(batch, 4u, now + 121));
        ASSERT(!vcs_zcode_worker_beacon_verify(&batch[0], 0));
        ASSERT(!vcs_zcode_worker_beacon_verify(&batch[0], -1));
        ASSERT(!vcs_zcode_worker_beacon_verify_batch(batch, 4u, 0));

        /* Small-order Ed25519 identity pubkey (01 00..00) with R=identity, S=0
         * must be rejected by both single and Straus batch verification. */
        struct vcs_zcode_worker_beacon_v1 forged = batch[0];
        memset(forged.worker_ed25519_pub, 0, 32u);
        forged.worker_ed25519_pub[0] = 0x01u;
        memset(forged.signature, 0, 64u);
        forged.signature[0] = 0x01u;
        ASSERT(!vcs_zcode_worker_beacon_verify(&forged, now));
        ASSERT(!vcs_zcode_worker_beacon_verify_batch(&forged, 1u, now));

        /* Equivocation: same worker signs two conflicting beacons at same ts. */
        uint8_t wire_conf[VCS_ZCODE_WORKER_BEACON_WIRE_BYTES];
        uint8_t pub1[32], sec1[32];
        zcpd_test_keypair(1u, pub1, sec1);
        struct vcs_zcode_worker_beacon_v1 alt = batch[0];
        alt.free_cpu_cores = 2u;
        ASSERT(vcs_zcode_worker_beacon_seal(&alt, sec1, pub1, wire_conf));

        struct vcs_zcode_beacon_equivocation_v1 w_ab, w_ba;
        ASSERT(vcs_zcode_beacon_equivocation_build(wires[0], wire_conf, &w_ab));
        ASSERT(vcs_zcode_beacon_equivocation_build(wire_conf, wires[0], &w_ba));
        ASSERT(memcmp(&w_ab, &w_ba, sizeof(w_ab)) == 0);
        ASSERT(vcs_zcode_beacon_equivocation_verify(&w_ab));

        /* Identical beacons or forged wire cannot form an equivocation witness. */
        ASSERT(!vcs_zcode_beacon_equivocation_build(wires[0], wires[0], &w_ab));
        wire_conf[10] ^= 0x01u;
        ASSERT(!vcs_zcode_beacon_equivocation_build(wires[0], wire_conf, &w_ab));
    } TEST_END
    return failures;
}

static int zcpd_case_physics_cost_security_and_hrw(void)
{
    int failures = 0;
    TEST_CASE("zcode_physics: fail-closed Noise XXhfs, BDP/warm-cache, P0 guard, HRW") {
        const int64_t now = 1796202000;
        uint8_t epoch_hot[32], epoch_cold[32];
        memset(epoch_hot, 0x55, sizeof(epoch_hot));
        memset(epoch_cold, 0x99, sizeof(epoch_cold));

        struct vcs_zcode_physics_job job;
        memset(&job, 0, sizeof(job));
        memset(job.action_root, 0x33, sizeof(job.action_root));
        memcpy(job.epoch_cache_root, epoch_hot, sizeof(epoch_hot));
        job.transfer_bytes = 8u * 1024u * 1024u;
        job.est_cpu_us = 300000u;
        job.required_ram_mib = 2048u;

        /* 1. Plaintext worker ONLY -> fail-closed NO_ENCRYPTED_WORKER! */
        struct vcs_zcode_physics_worker_state plain_only = zcpd_make_worker(
            10u, 0u, 64u, 60u, 65536u, 100u, 10000000u, epoch_hot, now, NULL);
        struct vcs_zcode_physics_decision dec;
        ASSERT_EQ(vcs_zcode_physics_select_worker(&plain_only, 1u, &job, now,
                                                  NULL, &dec),
                  VCS_ZCODE_PHYS_NO_ENCRYPTED_WORKER);

        /* 2. Fleet mix: plaintext fast, Tor Noise, Direct cold Noise, Direct
         * warm Noise, P0-starved Noise, throttled Noise, quarantined Noise. */
        struct vcs_zcode_physics_worker_state fleet[7];
        fleet[0] = plain_only;
        fleet[1] = zcpd_make_worker(11u, VCS_ZCODE_PHYS_NOISE_XXHFS,
                                    32u, 24u, 32768u, 150000u, 50000u,
                                    epoch_hot, now, NULL);
        fleet[2] = zcpd_make_worker(
            12u, (uint8_t)(VCS_ZCODE_PHYS_NOISE_XXHFS |
                           VCS_ZCODE_PHYS_DIRECT_NO_TOR),
            32u, 24u, 32768u, 1000u, 500000u, epoch_cold, now, NULL);
        fleet[3] = zcpd_make_worker(
            13u, (uint8_t)(VCS_ZCODE_PHYS_NOISE_XXHFS |
                           VCS_ZCODE_PHYS_DIRECT_NO_TOR),
            32u, 24u, 32768u, 1000u, 500000u, epoch_hot, now, NULL);
        /* P0 RAM floor violated (2500 < 2048 + 1024). */
        fleet[4] = zcpd_make_worker(
            14u, (uint8_t)(VCS_ZCODE_PHYS_NOISE_XXHFS |
                           VCS_ZCODE_PHYS_DIRECT_NO_TOR),
            32u, 24u, 2500u, 200u, 10000000u, epoch_hot, now, NULL);
        /* Thermally throttled (85% >= 80% cap). */
        fleet[5] = zcpd_make_worker(
            15u, (uint8_t)(VCS_ZCODE_PHYS_NOISE_XXHFS |
                           VCS_ZCODE_PHYS_DIRECT_NO_TOR),
            32u, 24u, 32768u, 200u, 10000000u, epoch_hot, now, NULL);
        uint8_t p15[32], s15[32];
        zcpd_test_keypair(15u, p15, s15);
        fleet[5].beacon.thermal_throttle_pct = 85u;
        ASSERT(vcs_zcode_worker_beacon_seal(&fleet[5].beacon, s15, p15, NULL));
        /* Quarantined Byzantine worker (3 stall strikes). */
        fleet[6] = zcpd_make_worker(
            16u, (uint8_t)(VCS_ZCODE_PHYS_NOISE_XXHFS |
                           VCS_ZCODE_PHYS_DIRECT_NO_TOR),
            32u, 24u, 32768u, 200u, 10000000u, epoch_hot, now, NULL);
        fleet[6].stall_strikes = VCS_ZCODE_PHYSICS_QUARANTINE_STRIKES;

        ASSERT_EQ(vcs_zcode_physics_select_worker(fleet, 7u, &job, now,
                                                  NULL, &dec),
                  VCS_ZCODE_PHYS_OK);
        ASSERT_EQ(dec.worker_index, 3u);
        ASSERT(dec.warm_cache_hit);
        ASSERT(dec.direct_noise_no_tor);

        /* P0 core reserve strictly protected: 32 total, 4 free, 4 reserved ->
         * 0 build cores usable (never consumes P0 headroom). */
        struct vcs_zcode_physics_worker_state p0_tight = zcpd_make_worker(
            17u, (uint8_t)(VCS_ZCODE_PHYS_NOISE_XXHFS |
                           VCS_ZCODE_PHYS_DIRECT_NO_TOR),
            32u, 4u, 32768u, 200u, 10000000u, epoch_hot, now, NULL);
        ASSERT_EQ(vcs_zcode_physics_select_worker(&p0_tight, 1u, &job, now,
                                                  NULL, &dec),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);

        /* Overflow saturation: huge est_cpu_us saturates to UINT64_MAX and
         * never underestimates cost to sneak past a hedge deadline. */
        struct vcs_zcode_physics_job huge = job;
        huge.est_cpu_us = UINT64_MAX;
        huge.epoch_cache_root[0] ^= 0xFFu;
        ASSERT(vcs_zcode_physics_estimate_worker(&fleet[3], &huge, now, &dec));
        ASSERT_EQ(dec.predicted_completion_us, UINT64_MAX);

        /* P0-starved / throttled / quarantined individually report exhausted. */
        ASSERT_EQ(vcs_zcode_physics_select_worker(&fleet[4], 3u, &job, now,
                                                  NULL, &dec),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);

        /* 3. Deterministic HRW tie-breaking eliminates index-0 herding and is
         * order-invariant when the worker array is reversed. */
        struct vcs_zcode_physics_worker_state twins[2];
        twins[0] = zcpd_make_worker(
            21u, (uint8_t)(VCS_ZCODE_PHYS_NOISE_XXHFS |
                           VCS_ZCODE_PHYS_DIRECT_NO_TOR),
            32u, 20u, 32768u, 1000u, 1000000u, epoch_hot, now, NULL);
        twins[1] = zcpd_make_worker(
            22u, (uint8_t)(VCS_ZCODE_PHYS_NOISE_XXHFS |
                           VCS_ZCODE_PHYS_DIRECT_NO_TOR),
            32u, 20u, 32768u, 1000u, 1000000u, epoch_hot, now, NULL);
        struct vcs_zcode_physics_worker_state twins_rev[2] = {twins[1], twins[0]};
        unsigned hits0 = 0u, hits1 = 0u;
        for (unsigned k = 0; k < 32u; k++) {
            job.action_root[0] = (uint8_t)(k + 1u);
            struct vcs_zcode_physics_decision d1, d2;
            ASSERT_EQ(vcs_zcode_physics_select_worker(twins, 2u, &job, now,
                                                      NULL, &d1),
                      VCS_ZCODE_PHYS_OK);
            ASSERT_EQ(vcs_zcode_physics_select_worker(twins_rev, 2u, &job, now,
                                                      NULL, &d2),
                      VCS_ZCODE_PHYS_OK);
            ASSERT(memcmp(twins[d1.worker_index].beacon.worker_ed25519_pub,
                          twins_rev[d2.worker_index].beacon.worker_ed25519_pub,
                          32u) == 0);
            if (d1.worker_index == 0u) hits0++; else hits1++;
        }
        ASSERT(hits0 > 0u && hits1 > 0u);
    } TEST_END
    return failures;
}

static int zcpd_case_straggler_hedge_and_ewma(void)
{
    int failures = 0;
    TEST_CASE("zcode_physics: integer EWMA/p95 and bounded straggler hedge dispatch") {
        const int64_t now = 1796202000;
        struct vcs_zcode_physics_ewma ewma;
        memset(&ewma, 0, sizeof(ewma));
        vcs_zcode_physics_ewma_update(&ewma, 100000u);
        ASSERT_EQ(ewma.p50_us, 100000u);
        ASSERT_EQ(vcs_zcode_physics_ewma_p95_us(&ewma), 125000u);
        for (int i = 0; i < 8; i++)
            vcs_zcode_physics_ewma_update(&ewma, 200000u);
        ASSERT(ewma.p50_us > 150000u);
        ASSERT(vcs_zcode_physics_ewma_p95_us(&ewma) > ewma.p50_us);

        uint8_t epoch_hot[32];
        memset(epoch_hot, 0x77, sizeof(epoch_hot));
        struct vcs_zcode_physics_worker_state pool[3];
        pool[0] = zcpd_make_worker(
            31u, (uint8_t)(VCS_ZCODE_PHYS_NOISE_XXHFS |
                           VCS_ZCODE_PHYS_DIRECT_NO_TOR),
            32u, 24u, 32768u, 1000u, 1000000u, epoch_hot, now, NULL);
        pool[1] = zcpd_make_worker(
            32u, (uint8_t)(VCS_ZCODE_PHYS_NOISE_XXHFS |
                           VCS_ZCODE_PHYS_DIRECT_NO_TOR),
            32u, 24u, 32768u, 1500u, 1000000u, epoch_hot, now, NULL);
        pool[2] = zcpd_make_worker(33u, 0u, 64u, 60u, 65536u, 100u, 10000000u,
                                   epoch_hot, now, NULL);

        struct vcs_zcode_physics_job job;
        memset(&job, 0, sizeof(job));
        memset(job.action_root, 0x44, sizeof(job.action_root));
        memcpy(job.epoch_cache_root, epoch_hot, sizeof(epoch_hot));
        job.transfer_bytes = 512u * 1024u;
        job.est_cpu_us = 100000u;
        job.required_ram_mib = 1024u;
        job.critical_path_slack_us = 0u;
        job.remaining_deadline_us = 500000u;

        struct vcs_zcode_physics_decision sec;
        /* Before p95 threshold (220ms) -> not due yet. */
        ASSERT_EQ(vcs_zcode_physics_plan_hedge(pool, 3u, 0u, &job, now,
                                               150000u, 0u, 2u, &sec),
                  VCS_ZCODE_PHYS_HEDGE_NOT_DUE);
        /* Budget full -> refused to prevent retry storms. */
        ASSERT_EQ(vcs_zcode_physics_plan_hedge(pool, 3u, 0u, &job, now,
                                               250000u, 2u, 2u, &sec),
                  VCS_ZCODE_PHYS_HEDGE_BUDGET_FULL);
        /* Past p95 with budget -> selects distinct encrypted secondary (idx 1),
         * never primary (0) and never plaintext (2). */
        ASSERT_EQ(vcs_zcode_physics_plan_hedge(pool, 3u, 0u, &job, now,
                                               250000u, 0u, 2u, &sec),
                  VCS_ZCODE_PHYS_OK);
        ASSERT_EQ(sec.worker_index, 1u);
        ASSERT(sec.direct_noise_no_tor);

        /* Tight deadline that secondary cannot beat -> NO_SECONDARY_WORKER
         * and prior decision output is cleared. */
        job.remaining_deadline_us = 1000u;
        sec.worker_index = 99u;
        sec.predicted_completion_us = 777u;
        ASSERT_EQ(vcs_zcode_physics_plan_hedge(pool, 3u, 0u, &job, now,
                                               250000u, 0u, 2u, &sec),
                  VCS_ZCODE_PHYS_NO_SECONDARY_WORKER);
        ASSERT_EQ(sec.worker_index, 0u);
        ASSERT_EQ(sec.predicted_completion_us, 0u);
    } TEST_END
    return failures;
}

static void zcpd_poison_decision(struct vcs_zcode_gpu_decision *decision)
{
    memset(decision, 0xA5, sizeof(*decision));
}

static int zcpd_decision_untouched(const struct vcs_zcode_gpu_decision *decision)
{
    struct vcs_zcode_gpu_decision sentinel;
    zcpd_poison_decision(&sentinel);
    return memcmp(decision, &sentinel, sizeof(sentinel)) == 0;
}

static int zcpd_case_gpu_fail_closed_security(void)
{
    int failures = 0;
    TEST_CASE("zcode_physics: GPU qualification and remote trust fail closed") {
        const int64_t now = 1796202000;
        struct vcs_zcode_gpu_job_profile job;
        memset(&job, 0, sizeof(job));
        job.required_vram_bytes = 1024u;
        job.work_mflops = 1000u;
        job.est_cpu_us = 50000u;
        job.required_backend_mask = VCS_ZCODE_GPU_VULKAN;
        struct vcs_zcode_gpu_decision decision;
        ASSERT_EQ(VCS_ZCODE_WORKER_BEACON_WIRE_BYTES, 212u);

        struct vcs_zcode_gpu_worker_profile plain =
            zcpd_make_gpu_worker(41u, false, now);
        plain.base.beacon.transport_flags = VCS_ZCODE_PHYS_DIRECT_NO_TOR;
        uint8_t pub[32], sec[32];
        zcpd_test_keypair(41u, pub, sec);
        ASSERT(vcs_zcode_worker_beacon_seal(&plain.base.beacon, sec, pub, NULL));
        zcpd_poison_decision(&decision);
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&plain, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_NO_ENCRYPTED_WORKER);
        ASSERT(zcpd_decision_untouched(&decision));

        struct vcs_zcode_gpu_worker_profile unqualified =
            zcpd_make_gpu_worker(42u, false, now);
        unqualified.gpu_hardware_qualified = false;
        zcpd_poison_decision(&decision);
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&unqualified, 1u, &job,
                                                      now, &decision),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);
        ASSERT(zcpd_decision_untouched(&decision));

        struct vcs_zcode_gpu_worker_profile insufficient =
            zcpd_make_gpu_worker(43u, false, now);
        insufficient.avail_vram_bytes = job.required_vram_bytes - 1u;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&insufficient, 1u, &job,
                                                      now, &decision),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);
        ASSERT(zcpd_decision_untouched(&decision));

        struct vcs_zcode_gpu_worker_profile hot =
            zcpd_make_gpu_worker(44u, false, now);
        hot.gpu_thermal_pct = 85u;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&hot, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);
        ASSERT(zcpd_decision_untouched(&decision));

        struct vcs_zcode_gpu_worker_profile expired =
            zcpd_make_gpu_worker(45u, false, now);
        expired.base.beacon.expires_unix = now - 1;
        zcpd_test_keypair(45u, pub, sec);
        ASSERT(vcs_zcode_worker_beacon_seal(&expired.base.beacon, sec, pub, NULL));
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&expired, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);
        ASSERT(zcpd_decision_untouched(&decision));

        struct vcs_zcode_gpu_worker_profile equivocated =
            zcpd_make_gpu_worker(46u, false, now);
        equivocated.base.equivocated = true;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&equivocated, 1u, &job,
                                                      now, &decision),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);
        ASSERT(zcpd_decision_untouched(&decision));

        struct vcs_zcode_gpu_worker_profile quarantined =
            zcpd_make_gpu_worker(47u, false, now);
        quarantined.base.stall_strikes = VCS_ZCODE_PHYSICS_QUARANTINE_STRIKES;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&quarantined, 1u, &job,
                                                      now, &decision),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);
        ASSERT(zcpd_decision_untouched(&decision));

        struct vcs_zcode_gpu_worker_profile forged =
            zcpd_make_gpu_worker(48u, false, now);
        forged.base.beacon.rtt_us--;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&forged, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);
        ASSERT(zcpd_decision_untouched(&decision));

        struct vcs_zcode_gpu_worker_profile wrong_backend =
            zcpd_make_gpu_worker(49u, false, now);
        wrong_backend.gpu_backend_mask = VCS_ZCODE_GPU_METAL;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&wrong_backend, 1u, &job,
                                                      now, &decision),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);
        ASSERT(zcpd_decision_untouched(&decision));

        struct vcs_zcode_gpu_worker_profile candidates[2];
        candidates[0] = zcpd_make_gpu_worker(50u, true, now);
        candidates[0].gpu_hardware_qualified = false;
        candidates[0].gpu_backend_mask = VCS_ZCODE_GPU_NONE;
        candidates[0].gpu_gflops_fp32 = 0u;
        candidates[1] = plain;
        job.allow_cpu_fallback = true;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(candidates, 2u, &job,
                                                      now, &decision),
                  VCS_ZCODE_PHYS_OK);
        ASSERT_EQ(decision.worker_index, 0u);
        ASSERT(!decision.selected_gpu);
    } TEST_END
    return failures;
}

static int zcpd_case_gpu_locality_and_remote_acceleration(void)
{
    int failures = 0;
    TEST_CASE("zcode_physics: WAN locality and remote GPU acceleration") {
        const int64_t now = 1796202000;
        struct vcs_zcode_gpu_worker_profile workers[2];
        workers[0] = zcpd_make_gpu_worker(60u, true, now);
        workers[0].gpu_hardware_qualified = false;
        workers[0].gpu_backend_mask = VCS_ZCODE_GPU_NONE;
        workers[0].gpu_gflops_fp32 = 0u;
        workers[1] = zcpd_make_gpu_worker(61u, false, now);
        workers[1].base.beacon.rtt_us = 100000u;
        workers[1].base.beacon.bandwidth_kbps = 10000u;
        uint8_t pub[32], sec[32];
        zcpd_test_keypair(61u, pub, sec);
        ASSERT(vcs_zcode_worker_beacon_seal(&workers[1].base.beacon,
                                            sec, pub, NULL));
        ASSERT(vcs_zcode_worker_beacon_verify(&workers[1].base.beacon, now));

        struct vcs_zcode_gpu_job_profile job;
        memset(&job, 0, sizeof(job));
        job.input_bytes = 100000000u;
        job.required_vram_bytes = 1024u;
        job.work_mflops = 100u;
        job.est_cpu_us = 50000u;
        job.required_backend_mask = VCS_ZCODE_GPU_VULKAN;
        job.allow_cpu_fallback = true;
        struct vcs_zcode_gpu_decision decision;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(workers, 2u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_OK);
        ASSERT_EQ(decision.worker_index, 0u);
        ASSERT(!decision.selected_gpu);
        ASSERT_EQ(decision.net_transfer_us, 0u);
        ASSERT_EQ(decision.pcie_transfer_us, 0u);
        ASSERT_EQ(decision.compute_us, 50000u);

        workers[1].base.beacon.rtt_us = 1000u;
        workers[1].base.beacon.bandwidth_kbps = 1000000u;
        ASSERT(vcs_zcode_worker_beacon_seal(&workers[1].base.beacon,
                                            sec, pub, NULL));
        job.input_bytes = 1024u;
        job.work_mflops = 100000000u;
        job.est_cpu_us = 10000000u;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(workers, 2u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_OK);
        ASSERT_EQ(decision.worker_index, 1u);
        ASSERT(decision.selected_gpu);
        ASSERT_EQ(decision.net_transfer_us, 1008u);
        ASSERT_EQ(decision.pcie_transfer_us, 1u);
        ASSERT_EQ(decision.compute_us, 5000000u);
        ASSERT_EQ(decision.predicted_total_us, 5001009u);
    } TEST_END
    return failures;
}

static int zcpd_case_gpu_accounting_tie_and_overflow(void)
{
    int failures = 0;
    TEST_CASE("zcode_physics: GPU accounting, deterministic ties, saturation") {
        const int64_t now = 1796202000;
        struct vcs_zcode_gpu_worker_profile worker =
            zcpd_make_gpu_worker(70u, true, now);
        worker.gpu_gflops_fp32 = 1000u;
        worker.gpu_thermal_pct = 70u;
        worker.gpu_in_flight_jobs = 2u;
        struct vcs_zcode_gpu_job_profile job;
        memset(&job, 0, sizeof(job));
        job.input_bytes = 4000u;
        job.output_bytes = 4000u;
        job.work_mflops = 2000u;
        job.est_cpu_us = 1u;
        job.required_backend_mask = VCS_ZCODE_GPU_VULKAN;
        struct vcs_zcode_gpu_decision decision;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&worker, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_OK);
        ASSERT(decision.selected_gpu);
        ASSERT_EQ(decision.net_transfer_us, 0u);
        ASSERT_EQ(decision.pcie_transfer_us, 2u);
        ASSERT_EQ(decision.compute_us, 2200u);
        ASSERT_EQ(decision.queue_wait_us, 4400u);
        ASSERT_EQ(decision.predicted_total_us, 6602u);

        struct vcs_zcode_gpu_worker_profile twins[2];
        twins[0] = zcpd_make_gpu_worker(71u, true, now);
        twins[1] = zcpd_make_gpu_worker(72u, true, now);
        memset(&job, 0, sizeof(job));
        job.work_mflops = 100u;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(twins, 2u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_OK);
        ASSERT_EQ(decision.worker_index, 0u);
        ASSERT(decision.selected_gpu);

        worker = zcpd_make_gpu_worker(73u, true, now);
        worker.avail_vram_bytes = UINT64_MAX;
        worker.gpu_gflops_fp32 = 1u;
        worker.pcie_bandwidth_mbps = 0u;
        worker.gpu_thermal_pct = 70u;
        worker.gpu_in_flight_jobs = UINT16_MAX;
        job.input_bytes = UINT64_MAX;
        job.output_bytes = UINT64_MAX;
        job.required_vram_bytes = UINT64_MAX;
        job.work_mflops = UINT64_MAX;
        job.est_cpu_us = UINT64_MAX;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&worker, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_OK);
        ASSERT(decision.selected_gpu);
        ASSERT_EQ(decision.net_transfer_us, 0u);
        /* ceil((2^64-1 + 2^64-1) / 4000) == 9223372036854776, not the
         * saturated 64-bit sum divided by 4000. */
        ASSERT_EQ(decision.pcie_transfer_us, UINT64_C(9223372036854776));
        ASSERT_EQ(decision.compute_us, UINT64_MAX);
        ASSERT_EQ(decision.queue_wait_us, UINT64_MAX);
        ASSERT_EQ(decision.predicted_total_us, UINT64_MAX);
    } TEST_END
    return failures;
}

static void zcpd_reseal_gpu(struct vcs_zcode_gpu_worker_profile *worker,
                            uint8_t tag)
{
    uint8_t pub[32], sec[32];
    zcpd_test_keypair(tag, pub, sec);
    (void)vcs_zcode_worker_beacon_seal(&worker->base.beacon, sec, pub, NULL);
}

static int zcpd_case_gpu_cpu_admission_and_extremes(void)
{
    int failures = 0;
    TEST_CASE("zcode_physics: CPU fallback admission, zero throughput, wide transfer") {
        const int64_t now = 1796202000;
        struct vcs_zcode_gpu_job_profile job;
        memset(&job, 0, sizeof(job));
        job.required_vram_bytes = 1024u;
        job.work_mflops = 1000u;
        job.est_cpu_us = 50000u;
        job.required_ram_mib = 2048u;
        job.required_backend_mask = VCS_ZCODE_GPU_VULKAN;
        job.allow_cpu_fallback = true;
        struct vcs_zcode_gpu_decision decision;
        struct vcs_zcode_gpu_decision poisoned;

        /* Qualified matching backend with zero throughput cannot divide. */
        struct vcs_zcode_gpu_worker_profile zero_gpu =
            zcpd_make_gpu_worker(80u, false, now);
        zero_gpu.gpu_gflops_fp32 = 0u;
        job.allow_cpu_fallback = false;
        zcpd_poison_decision(&decision);
        poisoned = decision;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&zero_gpu, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);
        ASSERT(memcmp(&decision, &poisoned, sizeof(decision)) == 0);

        /* Remote 0 kbps uses the shared 64 kbps floor, summed before divide. */
        struct vcs_zcode_gpu_worker_profile quiet =
            zcpd_make_gpu_worker(81u, false, now);
        quiet.base.beacon.bandwidth_kbps = 0u;
        quiet.base.beacon.rtt_us = 1000u;
        zcpd_reseal_gpu(&quiet, 81u);
        job.allow_cpu_fallback = false;
        job.input_bytes = 64u;
        job.output_bytes = 0u;
        job.work_mflops = 1000u;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&quiet, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_OK);
        ASSERT(decision.selected_gpu);
        ASSERT_EQ(decision.net_transfer_us, 9000u);
        ASSERT_EQ(decision.pcie_transfer_us, 1u);
        ASSERT_EQ(decision.compute_us, 50u);

        job.input_bytes = 0u;
        job.output_bytes = 0u;
        job.allow_cpu_fallback = true;
        struct vcs_zcode_gpu_worker_profile hot =
            zcpd_make_gpu_worker(82u, true, now);
        hot.gpu_hardware_qualified = false;
        hot.gpu_backend_mask = VCS_ZCODE_GPU_NONE;
        hot.gpu_gflops_fp32 = 0u;
        hot.base.beacon.thermal_throttle_pct = 85u;
        zcpd_poison_decision(&decision);
        poisoned = decision;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&hot, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);
        ASSERT(memcmp(&decision, &poisoned, sizeof(decision)) == 0);

        struct vcs_zcode_gpu_worker_profile low_ram =
            zcpd_make_gpu_worker(83u, true, now);
        low_ram.gpu_hardware_qualified = false;
        low_ram.gpu_backend_mask = VCS_ZCODE_GPU_NONE;
        low_ram.gpu_gflops_fp32 = 0u;
        low_ram.base.beacon.avail_ram_mib = 3000u;
        zcpd_poison_decision(&decision);
        poisoned = decision;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&low_ram, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);
        ASSERT(memcmp(&decision, &poisoned, sizeof(decision)) == 0);

        struct vcs_zcode_gpu_worker_profile p0 =
            zcpd_make_gpu_worker(84u, true, now);
        p0.gpu_hardware_qualified = false;
        p0.gpu_backend_mask = VCS_ZCODE_GPU_NONE;
        p0.gpu_gflops_fp32 = 0u;
        p0.base.beacon.free_cpu_cores = 4u;
        zcpd_poison_decision(&decision);
        poisoned = decision;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&p0, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED);
        ASSERT(memcmp(&decision, &poisoned, sizeof(decision)) == 0);

        struct vcs_zcode_gpu_worker_profile plaintext =
            zcpd_make_gpu_worker(85u, false, now);
        plaintext.base.beacon.transport_flags = 0u;
        zcpd_reseal_gpu(&plaintext, 85u);
        plaintext.gpu_hardware_qualified = false;
        plaintext.gpu_gflops_fp32 = 0u;
        zcpd_poison_decision(&decision);
        poisoned = decision;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(&plaintext, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_NO_ENCRYPTED_WORKER);
        ASSERT(memcmp(&decision, &poisoned, sizeof(decision)) == 0);

        zcpd_poison_decision(&decision);
        poisoned = decision;
        ASSERT_EQ(vcs_zcode_physics_select_gpu_worker(NULL, 1u, &job, now,
                                                      &decision),
                  VCS_ZCODE_PHYS_BAD_INPUT);
        ASSERT(memcmp(&decision, &poisoned, sizeof(decision)) == 0);
    } TEST_END
    return failures;
}

int test_zcode_physics_dispatch_cases(void)
{
    int failures = 0;
    failures += zcpd_case_beacons_batch_and_equivocation();
    failures += zcpd_case_physics_cost_security_and_hrw();
    failures += zcpd_case_straggler_hedge_and_ewma();
    failures += zcpd_case_gpu_fail_closed_security();
    failures += zcpd_case_gpu_locality_and_remote_acceleration();
    failures += zcpd_case_gpu_accounting_tie_and_overflow();
    failures += zcpd_case_gpu_cpu_admission_and_extremes();
    return failures;
}
