/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: configuration and result types for the network performance lab. */
#ifndef Z23_NET_PERF_LAB_H
#define Z23_NET_PERF_LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

enum {
    NET_LAB_KIB = 1024,
    NET_LAB_MIB = 1024 * NET_LAB_KIB,
    NET_LAB_PPM = 1000000,
    NET_LAB_CRYPTO_ROWS = 5,
    NET_LAB_AEAD_PAYLOADS = 4,
    NET_LAB_AEAD_SUITES = 5,
    NET_LAB_AEAD_ROWS = NET_LAB_AEAD_PAYLOADS * NET_LAB_AEAD_SUITES,
    NET_LAB_BDP_SCENARIOS = 4,
};

enum net_lab_scheduler {
    NET_LAB_FRAME_RR,
    NET_LAB_BYTE_DRR,
    NET_LAB_BYTE_DRR_CODEL,
    NET_LAB_SCHEDULERS,
};

enum net_lab_window_policy {
    NET_LAB_FIXED_256K,
    NET_LAB_STEP_2M_4M,
    NET_LAB_BDP_AUTOTUNE,
    NET_LAB_WINDOW_POLICIES,
};

struct net_lab_crypto_row {
    unsigned payload_bytes;
    unsigned records_per_frame;
    unsigned overhead_bytes_per_frame;
    unsigned verified_iterations;
    double mib_per_second;
    double ns_per_byte;
    double cycles_per_byte;
    bool cycles_available;
};

struct net_lab_aead_rate {
    double mib_s;
    double cycles_per_byte; /* Zero when no invariant TSC is available. */
};

struct net_lab_aead_row {
    const char *suite;
    const char *security_margin;
    const char *keccak_backend; /* Widest available SIMD backend. */
    const char *keccak_execution_backend; /* Backend used by the timed record API. */
    unsigned rounds;
    unsigned payload_bytes;
    unsigned records_per_payload;
    unsigned wire_overhead_bytes;
    struct net_lab_aead_rate seal, open;
};

struct net_lab_sched_config {
    unsigned bandwidth_mbps;
    unsigned rtt_us;
    unsigned jitter_us;
    unsigned loss_ppm;
    unsigned duration_us;
    unsigned latency_warmup_us; /* Exclude earlier arrivals from latency percentiles only. */
};

/* Simulator result fields use exact integer units. Zero time_to_90_us
 * indicates the threshold was never reached. */
struct net_lab_sched_row {
    uint64_t utilization_ppm;
    uint64_t bulk_jain_ppm;
    uint64_t interactive_p50_us;
    uint64_t interactive_p95_us;
    uint64_t interactive_p99_us;
    uint64_t rpc_p95_us;
    uint64_t rpc_p99_us;
    uint64_t peak_queue_bytes;
    uint64_t peak_sender_backlog_bytes;
    uint64_t peak_total_backlog_bytes;
    uint64_t offered_bytes;
    uint64_t delivered_bytes;
    uint64_t retransmitted_bytes;
    uint64_t codel_signals;
};

struct net_lab_bdp_row {
    uint64_t utilization_ppm;
    uint64_t time_to_90_us;
    uint64_t peak_reserved_bytes;
    uint64_t post_idle_reserved_bytes;
    uint64_t active_leases;
};

struct net_lab_bdp_scenario {
    const char *name;
    unsigned bandwidth_mbps;
    unsigned rtt_us;
    unsigned streams;
};

extern const struct net_lab_bdp_scenario net_lab_bdp_scenarios[NET_LAB_BDP_SCENARIOS];

bool net_lab_crypto(unsigned iterations, bool measure,
                    struct net_lab_crypto_row rows[NET_LAB_CRYPTO_ROWS]);
bool net_lab_aead(unsigned iterations, bool measure,
                  struct net_lab_aead_row rows[NET_LAB_AEAD_ROWS]);
void net_lab_aead_json(FILE *stream, const struct net_lab_aead_row rows[NET_LAB_AEAD_ROWS]);
struct net_lab_sched_config net_lab_sched_defaults(bool quick);
bool net_lab_schedule(uint64_t seed, const struct net_lab_sched_config *config,
                      struct net_lab_sched_row rows[NET_LAB_SCHEDULERS]);
bool net_lab_bdp(struct net_lab_bdp_row rows[NET_LAB_BDP_SCENARIOS][NET_LAB_WINDOW_POLICIES]);

static inline uint64_t net_lab_min(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

#endif
