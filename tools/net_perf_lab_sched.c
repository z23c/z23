/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: simulate packet scheduling policies on a shared seeded traffic trace. */
#include "net_perf_lab.h"

#include <stdlib.h>

enum {
    BULK_LARGE, BULK_SMALL, INTERACTIVE, RPC, FLOW_COUNT,
    BULK_CLASS = 0, PRIORITY_CLASS = 1,
    INTERACTIVE_PERIOD_US = 2000,
    RPC_PERIOD_US = 5000,
    MAX_DURATION_US = 2000000,
    CODEL_TARGET_US = 1000,
    CODEL_INTERVAL_US = 100000,
};

struct flow {
    uint64_t period_us;
    uint64_t first_arrival_us;
    uint64_t offered;
    uint64_t completed;
    uint64_t pending_bytes;
    uint64_t queued_bytes;
    uint64_t delivered_in_window;
    uint64_t last_delivery_us;
    uint64_t retry_at_us;
    unsigned frame_bytes;
    unsigned remaining_bytes;
    unsigned deficit;
    bool retrying;
};

struct traffic_class {
    unsigned cursor;
    bool visit_started;
};

struct scheduler {
    struct flow flows[FLOW_COUNT];
    struct traffic_class classes[2];
    struct net_lab_sched_row result;
    uint64_t now_us;
    uint64_t busy_in_window_us;
    uint64_t codel_signal_due_us;
    uint64_t codel_count;
    uint64_t interactive_latency[MAX_DURATION_US / INTERACTIVE_PERIOD_US];
    uint64_t rpc_latency[MAX_DURATION_US / RPC_PERIOD_US];
    unsigned rr_class;
    unsigned rr_frames;
};

struct net_lab_sched_config net_lab_sched_defaults(bool quick)
{
    return (struct net_lab_sched_config){
        .bandwidth_mbps = 100, .rtt_us = 20000, .jitter_us = 200, .loss_ppm = 1000,
        .duration_us = quick ? 600000u : MAX_DURATION_US,
    };
}

/* SplitMix64 finalizer. Indexing by flow and frame keeps the impairment
 * trace identical when algorithms change transmission order. */
static uint64_t sample(uint64_t seed, unsigned flow, uint64_t frame)
{
    uint64_t bits = seed + (frame * FLOW_COUNT + flow + 1) * UINT64_C(0x9e3779b97f4a7c15);
    bits = (bits ^ (bits >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    bits = (bits ^ (bits >> 27)) * UINT64_C(0x94d049bb133111eb);
    return bits ^ (bits >> 31);
}

static uint64_t ceil_div(uint64_t numerator, unsigned denominator)
{
    return (numerator + denominator - 1) / denominator;
}

static void init_flows(struct scheduler *sim, uint64_t seed, unsigned bandwidth)
{
    const unsigned bytes[FLOW_COUNT] = {65536, 4096, 256, 1024};
    const uint64_t periods[FLOW_COUNT] = {
        ceil_div(bytes[BULK_LARGE] * 32u, bandwidth * 3u),
        ceil_div(bytes[BULK_SMALL] * 32u, bandwidth * 3u),
        INTERACTIVE_PERIOD_US, RPC_PERIOD_US,
    };
    for (unsigned i = 0; i < FLOW_COUNT; i++) {
        sim->flows[i].frame_bytes = bytes[i];
        sim->flows[i].period_us = periods[i];
        sim->flows[i].first_arrival_us = sample(seed, i, 0) % periods[i];
    }
    sim->rr_class = PRIORITY_CLASS;
}

static uint64_t arrival(const struct flow *flow, uint64_t index)
{
    return flow->first_arrival_us + index * flow->period_us;
}

static void offer_arrivals(struct scheduler *sim, unsigned duration_us)
{
    uint64_t through = net_lab_min(sim->now_us, duration_us - 1u);
    for (unsigned i = 0; i < FLOW_COUNT; i++) {
        struct flow *flow = &sim->flows[i];
        if (through < arrival(flow, flow->offered))
            continue;
        uint64_t offered = 1 + (through - flow->first_arrival_us) / flow->period_us;
        uint64_t bytes = (offered - flow->offered) * flow->frame_bytes;
        flow->pending_bytes += bytes;
        sim->result.offered_bytes += bytes;
        flow->offered = offered;
    }
}

static bool ready(const struct flow *flow, uint64_t now_us)
{
    return flow->completed < flow->offered && flow->retry_at_us <= now_us;
}

static void admit_bytes(struct flow *flow, uint64_t bytes)
{
    flow->pending_bytes -= bytes;
    flow->queued_bytes += bytes;
}

static void observe_backlog(struct scheduler *sim)
{
    uint64_t queued = 0, pending = 0;
    for (unsigned i = 0; i < FLOW_COUNT; i++) {
        queued += sim->flows[i].queued_bytes;
        pending += sim->flows[i].pending_bytes;
    }
    struct net_lab_sched_row *row = &sim->result;
    if (queued > row->peak_queue_bytes)
        row->peak_queue_bytes = queued;
    if (pending > row->peak_sender_backlog_bytes)
        row->peak_sender_backlog_bytes = pending;
    if (queued + pending > row->peak_total_backlog_bytes)
        row->peak_total_backlog_bytes = queued + pending;
}

static unsigned class_first(unsigned class_id)
{
    return class_id == PRIORITY_CLASS ? INTERACTIVE : BULK_LARGE;
}

static unsigned pick_frame_rr(struct scheduler *sim)
{
    for (unsigned visit = 0; visit < 2; visit++) {
        unsigned class_id = sim->rr_class;
        struct traffic_class *tier = &sim->classes[class_id];
        unsigned first = class_first(class_id);
        for (unsigned i = 0; i < 2; i++) {
            unsigned index = first + tier->cursor;
            tier->cursor ^= 1u;
            if (ready(&sim->flows[index], sim->now_us)) {
                unsigned batch = class_id == PRIORITY_CLASS ? 16u : 8u;
                if (++sim->rr_frames == batch) {
                    sim->rr_class ^= 1u;
                    sim->rr_frames = 0;
                }
                return index;
            }
        }
        sim->rr_class ^= 1u;
        sim->rr_frames = 0;
    }
    return FLOW_COUNT;
}

static unsigned service_bytes(const struct flow *flow, unsigned bulk_grant)
{
    unsigned remaining = flow->remaining_bytes ? flow->remaining_bytes : flow->frame_bytes;
    uint64_t available = flow->queued_bytes ? flow->queued_bytes : bulk_grant;
    return (unsigned)net_lab_min(remaining, available);
}

/* A quantum covers the largest frame in each class. Stay on a flow while
 * its deficit covers the next service unit. Preserve residual credit
 * across rounds and clear it for idle flows. */
static unsigned pick_drr_class(struct scheduler *sim, unsigned class_id, unsigned bulk_grant)
{
    struct traffic_class *tier = &sim->classes[class_id];
    unsigned first = class_first(class_id);
    unsigned quantum = class_id == PRIORITY_CLASS ? 1024u : 65536u;
    for (unsigned visit = 0; visit < 3; visit++) {
        unsigned index = first + tier->cursor;
        struct flow *flow = &sim->flows[index];
        if (!ready(flow, sim->now_us)) {
            flow->deficit = 0;
        } else {
            unsigned needed = service_bytes(flow, bulk_grant);
            if (!tier->visit_started) {
                flow->deficit += quantum;
                tier->visit_started = true;
            }
            if (flow->deficit >= needed)
                return index;
        }
        tier->cursor ^= 1u;
        tier->visit_started = false;
    }
    return FLOW_COUNT;
}

static unsigned pick_drr(struct scheduler *sim, unsigned bulk_grant)
{
    unsigned priority = pick_drr_class(sim, PRIORITY_CLASS, 0);
    return priority < FLOW_COUNT ? priority : pick_drr_class(sim, BULK_CLASS, bulk_grant);
}

static uint64_t next_event(const struct scheduler *sim, unsigned duration_us)
{
    uint64_t next = UINT64_MAX;
    for (unsigned i = 0; i < FLOW_COUNT; i++) {
        const struct flow *flow = &sim->flows[i];
        uint64_t next_arrival = arrival(flow, flow->offered);
        if (next_arrival < duration_us)
            next = net_lab_min(next, next_arrival);
        if (flow->retry_at_us > sim->now_us)
            next = net_lab_min(next, flow->retry_at_us);
    }
    return next;
}

static unsigned integer_sqrt(uint64_t value)
{
    unsigned root = 1;
    while ((uint64_t)(root + 1) * (root + 1) <= value)
        root++;
    return root;
}

/* Use CoDel's target/interval detector and signal cadence on the oldest
 * sendable bulk head, including time held at the producer. A signal
 * closes unrestricted bulk admission. Already admitted bytes drain.
 * After that, each serializer turn can admit one bounded byte grant,
 * with priority reconsidered before the next grant. */
static unsigned bulk_admission_grant(struct scheduler *sim, unsigned bandwidth_mbps)
{
    uint64_t now = sim->now_us;
    uint64_t sojourn = 0;
    for (unsigned i = BULK_LARGE; i < INTERACTIVE; i++) {
        const struct flow *flow = &sim->flows[i];
        if (ready(flow, now)) {
            /* A retransmit cannot queue for service until recovery permits it. */
            uint64_t enqueued = flow->retrying ? flow->retry_at_us : arrival(flow, flow->completed);
            uint64_t age = now - enqueued;
            if (age > sojourn)
                sojourn = age;
        }
    }
    if (sojourn <= CODEL_TARGET_US) {
        sim->codel_signal_due_us = 0;
        sim->codel_count = 0;
    } else if (!sim->codel_signal_due_us) {
        sim->codel_signal_due_us = now + CODEL_INTERVAL_US;
    } else if (now >= sim->codel_signal_due_us) {
        sim->codel_count++;
        sim->result.codel_signals++;
        sim->codel_signal_due_us = now + CODEL_INTERVAL_US / integer_sqrt(sim->codel_count);
    }
    if (!sim->codel_count)
        return 0;
    unsigned slice_us = CODEL_TARGET_US / (1u + (unsigned)net_lab_min(sim->codel_count, 3));
    /* Full grants take an integer number of microseconds. Frame tails
     * therefore round once, just as an unpaced frame does. */
    return (slice_us / 8u) * bandwidth_mbps;
}

static void complete_frame(struct scheduler *sim, unsigned index, uint64_t seed,
                           const struct net_lab_sched_config *config)
{
    struct flow *flow = &sim->flows[index];
    uint64_t random = sample(seed, index, flow->completed + 1);
    /* A seeded first-attempt loss schedules one reliable retransmission
     * after an RTT. The head of that ordered flow waits for recovery. */
    if (!flow->retrying && (uint32_t)random % NET_LAB_PPM < config->loss_ppm) {
        flow->retrying = true;
        flow->retry_at_us = sim->now_us + config->rtt_us;
        flow->pending_bytes += flow->frame_bytes;
        return;
    }
    uint64_t propagation = config->rtt_us / 2u - config->jitter_us
                           + (random >> 32) % (2u * config->jitter_us + 1u);
    uint64_t delivered_at = sim->now_us + propagation;
    if (delivered_at < flow->last_delivery_us)
        delivered_at = flow->last_delivery_us;
    flow->last_delivery_us = delivered_at;
    uint64_t latency = delivered_at - arrival(flow, flow->completed);
    if (index == INTERACTIVE)
        sim->interactive_latency[flow->completed] = latency;
    if (index == RPC)
        sim->rpc_latency[flow->completed] = latency;

    if (delivered_at <= config->duration_us)
        flow->delivered_in_window += flow->frame_bytes;
    sim->result.delivered_bytes += flow->frame_bytes;
    flow->completed++;
    flow->retrying = false;
    flow->retry_at_us = 0;
}

static void transmit(struct scheduler *sim, unsigned index, enum net_lab_scheduler algorithm,
                     unsigned bulk_grant, uint64_t seed, const struct net_lab_sched_config *config)
{
    struct flow *flow = &sim->flows[index];
    unsigned bytes = service_bytes(flow, bulk_grant);
    if (!flow->queued_bytes) {
        admit_bytes(flow, bytes);
        observe_backlog(sim);
    }
    if (!flow->remaining_bytes)
        flow->remaining_bytes = flow->frame_bytes;
    if (algorithm != NET_LAB_FRAME_RR)
        flow->deficit -= bytes;
    if (flow->retrying)
        sim->result.retransmitted_bytes += bytes;

    uint64_t end = sim->now_us + ceil_div(bytes * 8u, config->bandwidth_mbps);
    sim->busy_in_window_us += net_lab_min(end, config->duration_us)
                             - net_lab_min(sim->now_us, config->duration_us);
    sim->now_us = end;
    flow->queued_bytes -= bytes;
    flow->remaining_bytes -= bytes;
    if (!flow->remaining_bytes)
        complete_frame(sim, index, seed, config);
}

static int compare_latency(const void *first, const void *second)
{
    uint64_t a = *(const uint64_t *)first, b = *(const uint64_t *)second;
    return (a > b) - (a < b);
}

static uint64_t percentile(const uint64_t *samples, uint64_t count, unsigned percent)
{
    return count ? samples[ceil_div(count * percent, 100) - 1] : 0;
}

static uint64_t jain_ppm(uint64_t first, uint64_t second)
{
    if (first + second == 0)
        return 0;
    uint64_t share = first * NET_LAB_PPM / (first + second);
    uint64_t other = NET_LAB_PPM - share;
    return UINT64_C(1000000000000000000) / (2 * (share * share + other * other));
}

static uint64_t warmup_frames(const struct flow *flow, unsigned warmup_us)
{
    if (warmup_us <= flow->first_arrival_us)
        return 0;
    return net_lab_min(flow->completed,
                       ceil_div(warmup_us - flow->first_arrival_us, (unsigned)flow->period_us));
}

static void summarize(struct scheduler *sim, const struct net_lab_sched_config *config)
{
    uint64_t int_skip = warmup_frames(&sim->flows[INTERACTIVE], config->latency_warmup_us);
    uint64_t rpc_skip = warmup_frames(&sim->flows[RPC], config->latency_warmup_us);
    uint64_t *interactive = sim->interactive_latency + int_skip;
    uint64_t *rpc = sim->rpc_latency + rpc_skip;
    size_t int_count = (size_t)(sim->flows[INTERACTIVE].completed - int_skip);
    size_t rpc_count = (size_t)(sim->flows[RPC].completed - rpc_skip);
    qsort(interactive, int_count, sizeof(*interactive), compare_latency);
    qsort(rpc, rpc_count, sizeof(*rpc), compare_latency);

    struct net_lab_sched_row *row = &sim->result;
    row->interactive_p50_us = percentile(interactive, int_count, 50);
    row->interactive_p95_us = percentile(interactive, int_count, 95);
    row->interactive_p99_us = percentile(interactive, int_count, 99);
    row->rpc_p95_us = percentile(rpc, rpc_count, 95);
    row->rpc_p99_us = percentile(rpc, rpc_count, 99);
    row->utilization_ppm = sim->busy_in_window_us * NET_LAB_PPM / config->duration_us;
    row->bulk_jain_ppm = jain_ppm(sim->flows[BULK_LARGE].delivered_in_window,
                                 sim->flows[BULK_SMALL].delivered_in_window);
}

static struct net_lab_sched_row run_scheduler(enum net_lab_scheduler algorithm,
    uint64_t seed, const struct net_lab_sched_config *config)
{
    struct scheduler sim = {0};
    init_flows(&sim, seed, config->bandwidth_mbps);
    /* Drain the offered trace for complete latency samples and byte
     * accounting. Utilization and Jain fairness use only the offer window. */
    while (sim.now_us != UINT64_MAX) {
        offer_arrivals(&sim, config->duration_us);
        unsigned bulk_grant = algorithm == NET_LAB_BYTE_DRR_CODEL
            ? bulk_admission_grant(&sim, config->bandwidth_mbps) : 0;
        for (unsigned i = 0; i < FLOW_COUNT; i++) {
            if (!bulk_grant || i >= INTERACTIVE)
                admit_bytes(&sim.flows[i], sim.flows[i].pending_bytes);
        }
        observe_backlog(&sim);
        unsigned index = algorithm == NET_LAB_FRAME_RR ? pick_frame_rr(&sim) : pick_drr(&sim, bulk_grant);
        if (index == FLOW_COUNT)
            sim.now_us = next_event(&sim, config->duration_us);
        else
            transmit(&sim, index, algorithm, bulk_grant, seed, config);
    }
    summarize(&sim, config);
    return sim.result;
}

bool net_lab_schedule(uint64_t seed, const struct net_lab_sched_config *config,
                      struct net_lab_sched_row rows[NET_LAB_SCHEDULERS])
{
    if (!config || !config->bandwidth_mbps || config->bandwidth_mbps > 10000
        || !config->rtt_us || config->rtt_us > MAX_DURATION_US
        || config->jitter_us > config->rtt_us / 2u || config->loss_ppm > NET_LAB_PPM
        || !config->duration_us || config->duration_us > MAX_DURATION_US
        || config->latency_warmup_us >= config->duration_us)
        return false;
    for (unsigned i = 0; i < NET_LAB_SCHEDULERS; i++)
        rows[i] = run_scheduler((enum net_lab_scheduler)i, seed, config);
    return true;
}
