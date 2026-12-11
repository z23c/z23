/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: simulate receiver window policies with the production mesh buffer budget. */
#include "net_perf_lab.h"

#include "services/mesh_buffer_budget.h"

enum {
    INITIAL_WINDOW = 128 * NET_LAB_KIB,
    FIXED_WINDOW = 256 * NET_LAB_KIB,
    STEP_WINDOW = 2 * NET_LAB_MIB,
    MAX_STREAMS = 64,
    BURST_ROUNDS = 12,
    STEADY_ROUNDS = 4,
};

const struct net_lab_bdp_scenario net_lab_bdp_scenarios[NET_LAB_BDP_SCENARIOS] = {
    {"lan_10g_0.5ms", 10000, 500, 1},
    {"wan_1g_30ms", 1000, 30000, 1},
    {"relay_500m_80ms", 500, 80000, 1},
    {"idle_64_streams", 10000, 30000, MAX_STREAMS},
};

struct receiver {
    struct mesh_buffer_budget budget;
    struct mesh_buffer_lease leases[MAX_STREAMS];
    unsigned streams;
};

static bool set_window(struct receiver *receiver, unsigned stream, size_t target)
{
    struct mesh_buffer_lease *lease = &receiver->leases[stream];
    size_t current = lease->reserved_bytes;
    if (target < current)
        return mesh_buffer_budget_release(&receiver->budget, lease, current - target).ok;
    if (target == current)
        return true;

    /* Multiple paired streams share each modeled peer's 16 MiB budget. */
    unsigned peer = 1 + stream / 4;
    size_t granted;
    struct zcl_result result = mesh_buffer_budget_reserve(&receiver->budget, lease,
        peer, MESH_BUFFER_CLASS_BULK, MESH_BUFFER_TIER_PAIRED, 1, target - current, &granted);
    return result.ok || result.code == MESH_BUFFER_BUDGET_CAPACITY;
}

static size_t next_window(enum net_lab_window_policy policy, uint64_t delivered,
                          size_t reserved, size_t fair_share)
{
    switch (policy) {
    case NET_LAB_FIXED_256K:
        return FIXED_WINDOW;
    case NET_LAB_STEP_2M_4M:
        if (delivered >= reserved && reserved < STEP_WINDOW)
            return STEP_WINDOW;
        if (delivered >= reserved && reserved == STEP_WINDOW)
            return MESH_BUFFER_BUDGET_PAIRED_STREAM_MAX;
        return reserved;
    case NET_LAB_BDP_AUTOTUNE:
        /* Delivery rate = ACKed bytes / RTT. All active rounds here span
         * measured min RTT, so 2 * rate * min RTT is exactly 2 * delivered.
         * Keep a probe window even when one ACK round yields no delivery. */
        if (delivered < INITIAL_WINDOW / 2u)
            return (size_t)net_lab_min(INITIAL_WINDOW, fair_share);
        return (size_t)net_lab_min(2 * delivered, fair_share);
    default:
        return 0;
    }
}

/* All streams become backlogged together and share identical RTT. Distribute
 * each ACK round's bottleneck allowance fairly across eligible streams. If
 * some windows run out, redistribute unused credit before the round ends. */
static uint64_t ack_round(const struct receiver *receiver, uint64_t allowance,
                          uint64_t delivered[MAX_STREAMS])
{
    uint64_t remaining = allowance;
    while (remaining) {
        unsigned eligible = 0;
        for (unsigned i = 0; i < receiver->streams; i++)
            eligible += delivered[i] < receiver->leases[i].reserved_bytes;
        if (!eligible)
            break;
        uint64_t share = remaining / eligible;
        uint64_t extra = remaining % eligible;
        for (unsigned i = 0; i < receiver->streams; i++) {
            uint64_t room = receiver->leases[i].reserved_bytes - delivered[i];
            if (!room)
                continue;
            uint64_t bytes = net_lab_min(room, share + (extra > 0));
            extra -= extra > 0;
            delivered[i] += bytes;
            remaining -= bytes;
        }
    }
    return allowance - remaining;
}

static bool grow_windows(struct receiver *receiver, enum net_lab_window_policy policy,
                         const uint64_t delivered[MAX_STREAMS])
{
    uint64_t node_share = MESH_BUFFER_BUDGET_BULK_DEFAULT / receiver->streams;
    unsigned peer_streams = receiver->streams < 4 ? receiver->streams : 4;
    uint64_t peer_share = MESH_BUFFER_BUDGET_PAIRED_PEER_MAX / peer_streams;
    size_t fair_share = (size_t)net_lab_min(node_share, net_lab_min(peer_share,
                                           MESH_BUFFER_BUDGET_PAIRED_STREAM_MAX));
    for (unsigned i = 0; i < receiver->streams; i++) {
        size_t reserved = receiver->leases[i].reserved_bytes;
        if (!set_window(receiver, i, next_window(policy, delivered[i], reserved, fair_share)))
            return false;
    }
    return true;
}

static bool run_burst(struct receiver *receiver, const struct net_lab_bdp_scenario *scenario,
                      enum net_lab_window_policy policy, struct net_lab_bdp_row *row)
{
    uint64_t allowance = (uint64_t)scenario->bandwidth_mbps * scenario->rtt_us / 8;
    uint64_t steady_bytes = 0;
    for (unsigned round = 1; round <= BURST_ROUNDS; round++) {
        uint64_t acked[MAX_STREAMS] = {0};
        uint64_t delivered = ack_round(receiver, allowance, acked);
        if (!row->time_to_90_us && delivered * 10 >= allowance * 9)
            row->time_to_90_us = (uint64_t)round * scenario->rtt_us;
        if (round > BURST_ROUNDS - STEADY_ROUNDS)
            steady_bytes += delivered;
        if (round < BURST_ROUNDS && !grow_windows(receiver, policy, acked))
            return false;
    }
    row->utilization_ppm = steady_bytes * NET_LAB_PPM / (allowance * STEADY_ROUNDS);
    return true;
}

static bool run_idle(struct receiver *receiver, enum net_lab_window_policy policy,
                     struct net_lab_bdp_row *row)
{
    /* No ACKs for three RTTs at the end of the burst. The tuned receiver
     * expires its delivery-rate sample and trims receive credit. */
    if (policy == NET_LAB_BDP_AUTOTUNE) {
        for (unsigned i = 0; i < receiver->streams; i++)
            if (!set_window(receiver, i, INITIAL_WINDOW))
                return false;
    }

    struct mesh_buffer_budget_stats stats;
    if (!mesh_buffer_budget_stats(&receiver->budget, &stats).ok)
        return false;
    row->peak_reserved_bytes = stats.bulk_high_water_bytes;
    row->post_idle_reserved_bytes = stats.bulk_reserved_bytes;
    return true;
}

static bool cleanup(struct receiver *receiver, struct net_lab_bdp_row *row)
{
    bool ok = true;
    for (unsigned i = 0; i < receiver->streams; i++) {
        if (!mesh_buffer_budget_release_all(&receiver->budget, &receiver->leases[i]).ok)
            ok = false;
    }
    struct mesh_buffer_budget_stats stats;
    if (mesh_buffer_budget_stats(&receiver->budget, &stats).ok) {
        row->active_leases = stats.active_leases;
        ok = ok && !stats.active_leases && !stats.bulk_reserved_bytes;
    } else {
        ok = false;
    }
    mesh_buffer_budget_destroy(&receiver->budget);
    return ok;
}

static bool run_scenario(const struct net_lab_bdp_scenario *scenario,
                         enum net_lab_window_policy policy, struct net_lab_bdp_row *row)
{
    struct receiver receiver = {.streams = scenario->streams};
    if (!mesh_buffer_budget_init(&receiver.budget, NULL).ok)
        return false;
    bool initialized = true;
    size_t initial = policy == NET_LAB_FIXED_256K ? FIXED_WINDOW : INITIAL_WINDOW;
    for (unsigned i = 0; i < receiver.streams && initialized; i++)
        initialized = set_window(&receiver, i, initial)
                      && receiver.leases[i].reserved_bytes == initial;
    bool ok = initialized && run_burst(&receiver, scenario, policy, row)
                          && run_idle(&receiver, policy, row);
    return cleanup(&receiver, row) && ok;
}

bool net_lab_bdp(struct net_lab_bdp_row rows[NET_LAB_BDP_SCENARIOS][NET_LAB_WINDOW_POLICIES])
{
    for (unsigned s = 0; s < NET_LAB_BDP_SCENARIOS; s++) {
        for (unsigned p = 0; p < NET_LAB_WINDOW_POLICIES; p++) {
            rows[s][p] = (struct net_lab_bdp_row){0};
            if (!run_scenario(&net_lab_bdp_scenarios[s], (enum net_lab_window_policy)p, &rows[s][p]))
                return false;
        }
    }
    return true;
}
