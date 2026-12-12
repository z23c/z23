/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: RTT, loss detection, congestion control and packet pacing. */

#include "gamelink/gamelink_recovery.h"

/* A late ACK can justify one extra pacing burst of packet tolerance.
 * Keep the time threshold independent so real losses still have a timer. */
#define PACKET_THRESHOLD 3u
#define REORDER_THRESHOLD (PACKET_THRESHOLD + GAMELINK_PACING_BURST)
#define REORDER_ACKS 64u

static uint64_t maximum(uint64_t a, uint64_t b)
{
    return a > b ? a : b;
}

static uint64_t add(uint64_t a, uint64_t b)
{
    return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

/* Weighted mean rounded once, including when timestamps approach UINT64_MAX. */
static uint64_t smooth(uint64_t old, uint64_t sample, unsigned denominator)
{
    unsigned weight = denominator - 1;
    return weight * (old / denominator) + sample / denominator +
           (weight * (old % denominator) + sample % denominator) / denominator;
}

void gamelink_rtt_sample(struct gamelink_rtt *rtt, uint64_t latest_us,
                         uint64_t ack_delay_us)
{
    rtt->latest_rtt = latest_us;
    if (!rtt->sampled) {
        rtt->min_rtt = latest_us;
        rtt->smoothed_rtt = latest_us;
        rtt->rttvar = latest_us / 2;
        rtt->sampled = true;
        return;
    }
    if (latest_us < rtt->min_rtt)
        rtt->min_rtt = latest_us;
    if (ack_delay_us > rtt->max_ack_delay)
        ack_delay_us = rtt->max_ack_delay;
    uint64_t adjusted = latest_us;
    if (latest_us - rtt->min_rtt >= ack_delay_us)
        adjusted -= ack_delay_us;
    uint64_t old = rtt->smoothed_rtt;
    uint64_t deviation = old > adjusted ? old - adjusted : adjusted - old;
    /* RFC 9002 §5, verified erratum 7539. */
    rtt->rttvar = smooth(rtt->rttvar, deviation, 4);
    rtt->smoothed_rtt = smooth(old, adjusted, 8);
}

void gamelink_recovery_init(struct gamelink_recovery *r, uint32_t generation,
                            uint16_t mtu, uint64_t max_ack_delay_us,
                            uint64_t pacing_cap)
{
    *r = (struct gamelink_recovery){
        .rtt = {.smoothed_rtt = GAMELINK_INITIAL_RTT_US,
                .rttvar = GAMELINK_INITIAL_RTT_US / 2, .max_ack_delay = max_ack_delay_us},
        .generation = generation, .mtu = mtu, .ssthresh = UINT64_MAX,
        .cwnd = mtu * 10u < maximum(14720u, mtu * 2u) ? mtu * 10u
                                                       : maximum(14720u, mtu * 2u),
        .pacing_cap = pacing_cap ? pacing_cap : GAMELINK_DEFAULT_RATE_BYTES_PER_S,
        .loss_time_us = UINT64_MAX,
    };
}

const struct gamelink_sent_packet *gamelink_recovery_find(
    const struct gamelink_recovery *r, uint64_t pn)
{
    const struct gamelink_sent_packet *p = &r->sent[pn % GAMELINK_SENT_HISTORY];
    return p->state != GAMELINK_SENT_EMPTY && p->number == pn &&
           p->generation == r->generation ? p : NULL;
}

uint64_t gamelink_recovery_rate(const struct gamelink_recovery *r)
{
    uint64_t interval = maximum(r->rtt.smoothed_rtt, GAMELINK_GRANULARITY_US);
    /* Gain 5/4, in bytes per second. cwnd is bounded by the history byte cap. */
    uint64_t rate = maximum(1, r->cwnd * UINT64_C(1250000) / interval);
    return rate < r->pacing_cap ? rate : r->pacing_cap;
}

bool gamelink_recovery_can_send(const struct gamelink_recovery *r, uint64_t pn,
    uint64_t now_us, uint16_t bytes, bool eliciting, bool pto_probe)
{
    const struct gamelink_sent_packet *slot = &r->sent[pn % GAMELINK_SENT_HISTORY];
    /* Preserve outstanding flight. Reserve the last slot for a PTO probe. */
    if (pn == UINT64_MAX || (r->sent_any && pn <= r->largest_sent) ||
        (eliciting && slot->state == GAMELINK_SENT_PENDING) ||
        (!pto_probe && eliciting &&
         r->sent[(pn + 1u) % GAMELINK_SENT_HISTORY].state == GAMELINK_SENT_PENDING))
        return false;
    return (pto_probe || !eliciting || add(r->in_flight, bytes) <= r->cwnd) &&
           (now_us >= r->departure_us || r->burst < GAMELINK_PACING_BURST);
}

void gamelink_recovery_sent(struct gamelink_recovery *r, uint64_t pn,
    uint64_t now_us, uint16_t bytes, bool eliciting, bool pmtu_probe,
    uint64_t frame_id)
{
    struct gamelink_sent_packet *slot = &r->sent[pn % GAMELINK_SENT_HISTORY];
    if (pn == UINT64_MAX || (r->sent_any && pn <= r->largest_sent) ||
        (eliciting && slot->state == GAMELINK_SENT_PENDING))
        return;
    if (now_us >= r->departure_us)
        r->burst = 0;
    if (r->burst < GAMELINK_PACING_BURST)
        r->burst++;
    uint64_t rate = gamelink_recovery_rate(r);
    uint64_t work = bytes * UINT64_C(1000000);
    r->departure_us = add(maximum(now_us, r->departure_us),
                          work / rate + (work % rate != 0));
    if (slot->state != GAMELINK_SENT_PENDING)
        *slot = (struct gamelink_sent_packet){
            .number = pn, .sent_us = now_us, .frame_id = frame_id,
            .generation = r->generation, .wire_bytes = bytes, .eliciting = eliciting,
            .pmtu_probe = pmtu_probe,
            .state = eliciting ? GAMELINK_SENT_PENDING : GAMELINK_SENT_NON_ELICITING,
        };
    r->committed[pn % GAMELINK_SENT_HISTORY] = pn + 1u;
    r->largest_sent = pn;
    r->sent_any = true;
    if (eliciting) {
        r->in_flight += bytes;
        r->last_eliciting_us = now_us;
    }
}

static uint64_t pto_base(const struct gamelink_recovery *r)
{
    uint64_t variance = r->rtt.rttvar > UINT64_MAX / 4 ? UINT64_MAX : 4 * r->rtt.rttvar;
    return add(add(r->rtt.smoothed_rtt, maximum(variance, GAMELINK_GRANULARITY_US)),
               r->rtt.max_ack_delay);
}

uint64_t gamelink_recovery_pto(const struct gamelink_recovery *r)
{
    uint64_t base = pto_base(r);
    if (r->pto_count >= 64 || base > (UINT64_MAX >> r->pto_count))
        return UINT64_MAX;
    return base << r->pto_count;
}

bool gamelink_recovery_pto_due(const struct gamelink_recovery *r, uint64_t now_us)
{
    return r->in_flight > 0 && r->loss_time_us == UINT64_MAX &&
           now_us >= r->last_eliciting_us &&
           now_us - r->last_eliciting_us >= gamelink_recovery_pto(r);
}

void gamelink_recovery_pto_sent(struct gamelink_recovery *r)
{
    if (r->pto_count < 63)
        r->pto_count++;
}

static uint64_t history_start(const struct gamelink_recovery *r)
{
    return r->largest_sent >= GAMELINK_SENT_HISTORY - 1u
        ? r->largest_sent - (GAMELINK_SENT_HISTORY - 1u) : 0;
}

static bool persistent_congestion(const struct gamelink_recovery *r)
{
    uint64_t pto = pto_base(r);
    uint64_t duration = add(add(pto, pto), pto);
    uint64_t start = UINT64_MAX;
    for (uint64_t pn = history_start(r); pn <= r->largest_acked; pn++) {
        const struct gamelink_sent_packet *p = gamelink_recovery_find(r, pn);
        if (!p) {
            start = UINT64_MAX;
            continue;
        }
        if (!p->eliciting)
            continue;
        if (p->state != GAMELINK_SENT_LOST) {
            start = UINT64_MAX;
        } else if (!p->pmtu_probe && p->sent_us >= r->first_sample_us) {
            if (start == UINT64_MAX)
                start = p->sent_us;
            if (p->sent_us >= start && p->sent_us - start > duration)
                return true;
        }
    }
    return false;
}

static void recovery_congestion(struct gamelink_recovery *r, uint64_t now_us,
                                 bool congestion, bool new_loss)
{
    if (congestion) {
        r->recovering = true;
        r->recovery_start = now_us;
        r->ssthresh = maximum(r->cwnd / 2, r->mtu * 2u);
        r->cwnd = r->ssthresh;
        r->avoidance_credit = 0;
    }
    if (new_loss && r->rtt.sampled && persistent_congestion(r)) {
        r->cwnd = r->mtu * 2u;
        r->ssthresh = r->cwnd;
        r->avoidance_credit = 0;
        r->rtt.min_rtt = r->rtt.latest_rtt;
        r->first_sample_us = now_us;
    }
}

static bool wait_for_gap(struct gamelink_recovery *r, struct gamelink_sent_packet *p,
                         uint64_t now_us, uint64_t delay)
{
    if (now_us >= p->sent_us && now_us - p->sent_us >= delay)
        return false;
    uint64_t gap = r->largest_acked - p->number;
    if (gap >= PACKET_THRESHOLD && !p->pmtu_probe)
        p->early_gap = true;
    unsigned threshold = r->reorder_acks_left ? REORDER_THRESHOLD : PACKET_THRESHOLD;
    if (gap >= threshold)
        return false;
    uint64_t due = add(p->sent_us, delay);
    if (due < r->loss_time_us)
        r->loss_time_us = due;
    return true;
}

void gamelink_recovery_detect(struct gamelink_recovery *r, uint64_t now_us,
                              gamelink_recovery_event_fn lost, void *user)
{
    r->loss_time_us = UINT64_MAX;
    if (!r->acked_any || !r->in_flight)
        return;
    uint64_t basis = maximum(r->rtt.latest_rtt, r->rtt.smoothed_rtt);
    uint64_t delay = maximum(GAMELINK_GRANULARITY_US,
                              add(basis, basis / 8 + (basis % 8 != 0)));
    bool congestion = false;
    bool new_loss = false;
    /* Inspect the ring itself. A run of failed socket handoffs burns nonces
     * and can leave a live slot behind the current packet-number horizon. */
    for (size_t i = 0; i < GAMELINK_SENT_HISTORY; i++) {
        struct gamelink_sent_packet *p = &r->sent[i];
        if (p->state != GAMELINK_SENT_PENDING || p->generation != r->generation ||
            p->number >= r->largest_acked)
            continue;
        if (wait_for_gap(r, p, now_us, delay))
            continue;
        p->state = GAMELINK_SENT_LOST;
        r->in_flight -= p->wire_bytes;
        if (!p->pmtu_probe) {
            new_loss = true;
            congestion |= !r->recovering || p->sent_us > r->recovery_start;
        }
        if (lost)
            lost(user, p);
    }
    recovery_congestion(r, now_us, congestion, new_loss);
}

static void grow_window(struct gamelink_recovery *r,
                        const struct gamelink_sent_packet *p)
{
    if (p->pmtu_probe || (r->recovering && p->sent_us <= r->recovery_start))
        return;
    if (r->cwnd < r->ssthresh) {
        r->cwnd += p->wire_bytes;
    } else {
        r->avoidance_credit += r->mtu * (uint64_t)p->wire_bytes;
        uint64_t increment = r->avoidance_credit / r->cwnd;
        r->avoidance_credit %= r->cwnd;
        r->cwnd += increment;
    }
    r->cwnd = r->cwnd < GAMELINK_SENT_HISTORY * GAMELINK_V2_UDP_CEILING
        ? r->cwnd : GAMELINK_SENT_HISTORY * GAMELINK_V2_UDP_CEILING;
}

static bool ack_covers(const struct gamelink_ack_range *ranges, size_t count,
                       uint64_t pn)
{
    for (size_t i = 0; i < count; i++)
        if (ranges[i].first <= pn && pn <= ranges[i].last)
            return true;
    return false;
}

static void advance_acked(struct gamelink_recovery *r, uint64_t pn)
{
    if (!r->acked_any || pn > r->largest_acked) {
        r->largest_acked = pn;
        r->acked_any = true;
    }
}

static bool ack_packet(struct gamelink_recovery *r, struct gamelink_sent_packet *p,
                       gamelink_recovery_event_fn acked, void *user)
{
    advance_acked(r, p->number);
    if (p->state == GAMELINK_SENT_ACKED)
        return false;
    if (p->state == GAMELINK_SENT_PENDING) {
        r->in_flight -= p->wire_bytes;
        grow_window(r, p);
    }
    if (p->eliciting && acked)
        acked(user, p);
    p->state = GAMELINK_SENT_ACKED;
    return p->eliciting;
}

static bool ack_history(struct gamelink_recovery *r,
    const struct gamelink_ack_range *ranges, size_t count,
    gamelink_recovery_event_fn acked, void *user)
{
    bool newly_eliciting = false;
    bool reordered = false;
    /* ACK-only transmissions may share an index with old outstanding flight.
     * Retire each retained packet independently of the highest ACK endpoint. */
    bool single = count == 1 && ranges[0].first == ranges[0].last;
    size_t begin = single ? ranges[0].first % GAMELINK_SENT_HISTORY : 0;
    size_t end = single ? begin + 1 : GAMELINK_SENT_HISTORY;
    for (size_t i = begin; i < end; i++) {
        struct gamelink_sent_packet *p = &r->sent[i];
        if (p->state != GAMELINK_SENT_EMPTY && p->generation == r->generation &&
            ack_covers(ranges, count, p->number)) {
            reordered |= p->early_gap && p->state != GAMELINK_SENT_ACKED;
            newly_eliciting |= ack_packet(r, p, acked, user);
        }
    }
    /* Refresh only on evidence from an earlier detection pass. A single
     * cumulative ACK or repeated ACK ranges cannot manufacture reordering. */
    if (reordered)
        r->reorder_acks_left = REORDER_ACKS;
    else if (newly_eliciting && r->reorder_acks_left)
        r->reorder_acks_left--;
    return newly_eliciting;
}

static bool valid_ranges(const struct gamelink_ack_range *ranges, size_t count)
{
    if (!ranges || !count || count > GAMELINK_V2_MAX_ACK_RANGES)
        return false;
    for (size_t i = 0; i < count; i++) {
        if (ranges[i].first > ranges[i].last || ranges[i].last == UINT64_MAX ||
            (i && ranges[i - 1].first <= ranges[i].last + 1))
            return false;
    }
    return true;
}

void gamelink_recovery_ack(struct gamelink_recovery *r,
    const struct gamelink_ack_range *ranges, size_t count, uint64_t now_us,
    uint64_t ack_delay_us, gamelink_recovery_event_fn acked,
    gamelink_recovery_event_fn lost, void *user)
{
    if (!valid_ranges(ranges, count) ||
        !r->sent_any || ranges[0].last > r->largest_sent)
        return;
    uint64_t largest_pn = ranges[0].last;
    if (r->committed[largest_pn % GAMELINK_SENT_HISTORY] == largest_pn + 1u)
        advance_acked(r, largest_pn);
    const struct gamelink_sent_packet *largest = gamelink_recovery_find(r, ranges[0].last);
    bool sample_largest = ack_delay_us != GAMELINK_ACK_DELAY_UNKNOWN &&
                          largest && largest->state != GAMELINK_SENT_ACKED;
    uint64_t sent = largest ? largest->sent_us : 0;
    bool newly_eliciting = ack_history(r, ranges, count, acked, user);
    if (sample_largest && newly_eliciting && now_us >= sent) {
        if (!r->rtt.sampled)
            r->first_sample_us = now_us;
        gamelink_rtt_sample(&r->rtt, now_us - sent, ack_delay_us);
    }
    if (newly_eliciting)
        r->pto_count = 0;
    gamelink_recovery_detect(r, now_us, lost, user);
}
