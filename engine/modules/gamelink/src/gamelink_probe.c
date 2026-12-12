/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The gamelink latency probe: ping, pong, and the three numbers a fleet
 * operator needs before anyone tries to fly against anyone.
 *
 * The round trip is measured with ONE clock. A ping carries the sender's own
 * send time; the peer echoes those eight bytes back untouched; the sender
 * subtracts. Nothing here compares two machines' clocks, so nothing here can
 * be wrong because two machines disagree about the time — and because the
 * clock is injected, a test asserts an exact microsecond count instead of a
 * tolerance nobody can justify.
 *
 * Jitter is RFC 3550's exponentially weighted |delta| and lives in
 * gamelink_session.c beside the sample that feeds it. Loss is counted on the
 * receive side from sequence gaps, which is the only place it is visible:
 * a sender cannot see what did not arrive.
 *
 * The vitals half writes what it measured into the owner's private fleet
 * ledger, so a latency number becomes a row like every other fleet fact
 * rather than a line that scrolled past in a terminal.
 */

#include "gamelink/directlink_route.h"
#include "gamelink_internal.h"
#include "gamelink/gamelink_recovery.h"
#include "net/netbase.h"

#include "fleetledger/fleet_ledger.h"

#include <stdio.h>
#include <string.h>

/* floor(numer * 10000 / denom) for numer < denom. The product can exceed
 * 2^64, so the wide case compares 64x64 products limb by limb. */
static void probe_mul_wide(uint64_t x, uint64_t y, uint64_t *hi, uint64_t *lo)
{
    uint64_t x0 = x & UINT64_C(0xffffffff);
    uint64_t x1 = x >> 32;
    uint64_t y0 = y & UINT64_C(0xffffffff);
    uint64_t y1 = y >> 32;
    uint64_t p0 = x0 * y0;
    uint64_t p1 = x0 * y1;
    uint64_t p2 = x1 * y0;
    uint64_t p3 = x1 * y1;
    uint64_t mid = (p0 >> 32) + (p1 & UINT64_C(0xffffffff)) +
                   (p2 & UINT64_C(0xffffffff));
    *lo = (p0 & UINT64_C(0xffffffff)) | (mid << 32);
    *hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
}

static int probe_cmp_mul(uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    uint64_t a_hi, a_lo, c_hi, c_lo;
    probe_mul_wide(a, b, &a_hi, &a_lo);
    probe_mul_wide(c, d, &c_hi, &c_lo);
    if (a_hi != c_hi)
        return a_hi > c_hi ? 1 : -1;
    if (a_lo != c_lo)
        return a_lo > c_lo ? 1 : -1;
    return 0;
}

static uint32_t probe_ratio_x100(uint64_t numer, uint64_t denom)
{
    uint32_t lo = 0;
    uint32_t hi = 10000u;
    if (denom == UINT64_C(0) || numer == UINT64_C(0))
        return 0;
    if (numer >= denom)
        return 10000u;
    if (numer <= UINT64_MAX / UINT64_C(10000))
        return (uint32_t)((numer * UINT64_C(10000)) / denom);
    while (lo + 1u < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (probe_cmp_mul(numer, UINT64_C(10000), mid, denom) >= 0)
            lo = mid;
        else
            hi = mid;
    }
    return lo;
}

static uint32_t probe_loss_x100(uint64_t pings, uint64_t pongs)
{
    if (pongs >= pings)
        return 0;
    return probe_ratio_x100(pings - pongs, pings);
}

static uint32_t probe_ppm_x100(uint64_t ppm)
{
    if (ppm >= UINT64_C(1000000))
        return 10000u;
    return (uint32_t)(ppm / UINT64_C(100));
}

bool gamelink_stats_to_route_sample(const struct gamelink_stats *stats,
                                    const struct gamelink_stats *baseline,
                                    enum directlink_transport transport,
                                    uint64_t now_ms,
                                    struct directlink_route_sample *out)
{
    uint64_t pings;
    uint64_t pongs;
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!stats || (unsigned)transport >= (unsigned)DIRECTLINK_TRANSPORT_COUNT ||
        now_ms == UINT64_C(0))
        return false;
    if (baseline) {
        /* A backward counter is not a window. Refuse it instead of wrapping. */
        if (stats->pings_sent < baseline->pings_sent ||
            stats->pongs_recv < baseline->pongs_recv)
            return false;
        pings = stats->pings_sent - baseline->pings_sent;
        pongs = stats->pongs_recv - baseline->pongs_recv;
        out->available = true;
        out->reachable = pongs != UINT64_C(0);
        out->observed_at_ms = now_ms;
        if (pongs == UINT64_C(0)) {
            out->rtt_us = UINT64_C(0);
            out->loss_pct_x100 = pings != UINT64_C(0) ? 10000u : 0u;
            return true;
        }
        out->rtt_us = stats->rtt_us;
        out->loss_pct_x100 = probe_loss_x100(pings, pongs);
        return true;
    }
    pings = stats->pings_sent;
    pongs = stats->pongs_recv;
    out->available = true;
    out->reachable = pongs != UINT64_C(0);
    out->rtt_us = stats->rtt_us;
    out->loss_pct_x100 = pings != UINT64_C(0) ? probe_loss_x100(pings, pongs)
                                               : probe_ppm_x100(stats->loss_ppm);
    out->observed_at_ms = now_ms;
    return true;
}

struct directlink_route_decision gamelink_probe_update_route_generation(
    struct directlink_route_tracker *tracker, const struct gamelink *link,
    enum directlink_transport transport, const struct gamelink_stats *baseline,
    const struct directlink_policy *policy, const struct directlink_peer *peer,
    uint64_t now_ms, uint64_t generation)
{
    struct directlink_route_decision invalid = {
        .selected = DIRECTLINK_TRANSPORT_COUNT,
        .reason = DIRECTLINK_ROUTE_INVALID,
        .policy_refusal = DIRECTLINK_REFUSE_INVALID,
        .probe_transport = DIRECTLINK_TRANSPORT_COUNT,
    };
    struct gamelink_stats stats;
    struct directlink_route_sample sample;
    if (!tracker || !link ||
        (unsigned)transport >= (unsigned)DIRECTLINK_TRANSPORT_COUNT ||
        now_ms == UINT64_C(0) || (generation && !baseline))
        return invalid;
    gamelink_stats(link, &stats);
    if (!gamelink_stats_to_route_sample(&stats, baseline, transport, now_ms,
                                        &sample))
        return invalid;
    sample.generation = generation;
    directlink_route_record_sample(tracker, transport, &sample);
    if (!generation && !sample.reachable)
        directlink_route_record_failure(tracker, transport, now_ms);
    return directlink_route_select(tracker, policy, peer, now_ms);
}

struct directlink_route_decision gamelink_probe_update_route(
    struct directlink_route_tracker *tracker, const struct gamelink *link,
    enum directlink_transport transport, const struct gamelink_stats *baseline,
    const struct directlink_policy *policy, const struct directlink_peer *peer,
    uint64_t now_ms)
{
    return gamelink_probe_update_route_generation(tracker, link, transport, baseline,
                                                   policy, peer, now_ms, 0);
}

size_t gamelink_probe_serve(struct gamelink *echo)
{
    /* gamelink_poll already answers pings; this is a name for that intent,
     * so an echo endpoint's loop reads as what it is. */
    return gamelink_poll(echo, NULL, NULL);
}

size_t gamelink_probe_run(struct gamelink *link, struct gamelink *echo,
                          size_t rounds, int64_t interval_ns)
{
    (void)interval_ns; /* the caller owns pacing: this module never sleeps */
    if (!link)
        return 0;
    uint64_t before = link->stats.pongs_recv;
    for (size_t i = 0; i < rounds; i++) {
        if (gamelink_ping(link) != GAMELINK_OK)
            break;
        if (echo)
            (void)gamelink_probe_serve(echo);
        (void)gamelink_poll(link, NULL, NULL);
    }
    return (size_t)(link->stats.pongs_recv - before);
}


/* Standalone v2 uses the same bounded candidate search as DirectLink. Its
 * fixed one-second probe timer is the RFC 8899 minimum. Application loss
 * feedback uses a separate RTT-based deadline for interactive recovery. */
static uint64_t discovery_now(const struct gamelink *link)
{
    int64_t ns = gamelink_now_ns(link);
    return ns > 0 ? (uint64_t)ns / 1000u : 0;
}

bool gamelink_dplpmtud_enable(struct gamelink *link, struct gamelink_pmtu *path,
                              uint16_t ceiling)
{
    if (!link || !link->open || !path || link->discovery.path ||
        link->config.profile != GAMELINK_PROFILE_SHAKE256_V2 ||
        ceiling < 1200u || ceiling > GAMELINK_DPLPMTUD_MAX)
        return false;
    gamelink_pmtu_init(path, 1, ceiling);
    link->discovery = (struct gamelink_discovery){.path = path};
    link->config.udp_ceiling = ceiling;
    return true;
}

void gamelink_discovery_fallback(struct gamelink *link, size_t rejected)
{
    struct gamelink_pmtu *path = link->discovery.path;
    if (!path)
        return;
    uint64_t now = discovery_now(link);
    /* Zero denotes migration or silent loss, without a rejected size. */
    if (rejected) {
        /* A failed BASE retry must renew ERROR even while data is capped at 548. */
        if (rejected <= path->base && path->limit < rejected)
            rejected = path->limit;
        gamelink_pmtu_emsgsize(path, (uint16_t)rejected, now);
    } else
        gamelink_pmtu_blackhole(path, now);
    link->discovery = (struct gamelink_discovery){.path = path};
}

void gamelink_dplpmtud_emsgsize(struct gamelink *link, uint16_t size)
{
    if (link && size)
        gamelink_discovery_fallback(link, size);
}

static void discovery_track(struct gamelink_discovery *d, uint64_t seq)
{
    if (d->range_count) {
        struct gamelink_ack_range *tail = &d->large_ranges[d->range_count - 1];
        if (seq > tail->last && seq - tail->last == 1) {
            tail->last = seq;
            return;
        }
    }
    if (d->range_count == GAMELINK_V2_REPLAY_WINDOW) {
        /* Incomplete history cannot establish a blackhole. Confirm the limit explicitly. */
        d->large_overflow = true;
        return;
    }
    d->large_ranges[d->range_count++] = (struct gamelink_ack_range){seq, seq};
}

void gamelink_discovery_sent(struct gamelink *link, uint64_t seq, size_t len)
{
    struct gamelink_discovery *d = &link->discovery;
    if (len <= d->path->base)
        return;
    discovery_track(d, seq);
    ++d->large_count;
    /* Continue tracking ACKs without postponing the third send’s deadline. */
    if (d->large_count > GAMELINK_DPLPMTUD_LOSSES)
        return;
    uint64_t rtt = d->srtt_us ? d->srtt_us : link->rtt_us;
    uint64_t wait = rtt ? 3 * rtt : 1000000u;
    d->loss_due_us = discovery_now(link) + (wait < 100000u ? 100000u : wait);
}

static bool discovery_acked(const struct gamelink_v2_header *packet, uint64_t lo, uint64_t hi)
{
    for (unsigned i = 0; i < packet->ack_count; ++i) {
        if (packet->ack_ranges[i].first <= hi && lo <= packet->ack_ranges[i].last)
            return true;
    }
    return false;
}

static bool discovery_large_acked(const struct gamelink_discovery *d,
                                  const struct gamelink_v2_header *packet)
{
    if (d->confirm_due_us && discovery_acked(packet, d->confirm_seq, d->confirm_seq))
        return true;
    for (unsigned i = 0; i < d->range_count; ++i) {
        const struct gamelink_ack_range *range = &d->large_ranges[i];
        if (discovery_acked(packet, range->first, range->last))
            return true;
    }
    return false;
}

void gamelink_discovery_ack(struct gamelink *link, const struct gamelink_v2_header *packet)
{
    struct gamelink_discovery *d = &link->discovery;
    struct gamelink_pmtu *p = d->path;
    if (discovery_large_acked(d, packet)) {
        d->large_count = 0;
        d->range_count = 0;
        d->large_overflow = false;
        d->loss_due_us = 0;
        d->confirm_seq = 0;
        d->confirm_due_us = 0;
    }
    if (!p->pending || !discovery_acked(packet, d->probe_seq, d->probe_seq))
        return;
    uint64_t now = discovery_now(link);
    if (!gamelink_pmtu_confirm(p, p->generation, p->probe_id, p->target, now))
        return;
    uint64_t sample = now - d->sent_us;
    d->srtt_us = d->srtt_us ? (7 * d->srtt_us + sample) / 8 : sample;
    if (p->state == GAMELINK_PMTU_SEARCH_COMPLETE)
        p->due_us = now + UINT64_C(600000000);
}

static enum gamelink_status discovery_confirm_limit(struct gamelink *link, uint64_t now)
{
    struct gamelink_discovery *d = &link->discovery;
    if (d->confirm_due_us)
        return GAMELINK_OK;
    enum gamelink_status status = gamelink_send_probe(link, d->path->limit, &d->confirm_seq);
    if (status == GAMELINK_OK)
        d->confirm_due_us = now + UINT64_C(1000000);
    return status;
}

static enum gamelink_status discovery_search(struct gamelink *link, uint64_t now)
{
    struct gamelink_discovery *d = &link->discovery;
    struct gamelink_pmtu *p = d->path;
    enum gamelink_pmtu_state before = p->state;
    /* Retry BASE after the ERROR holdoff while keeping data at 548. */
    if (before == GAMELINK_PMTU_ERROR && !p->pending && now >= p->due_us)
        p->target = p->base;
    uint16_t size = gamelink_pmtu_next(p, now);
    if (!size) {
        if (before == GAMELINK_PMTU_SEARCHING && p->state == GAMELINK_PMTU_SEARCH_COMPLETE)
            p->due_us = now + UINT64_C(600000000);
        return GAMELINK_OK;
    }
    enum gamelink_status status = gamelink_send_probe(link, size, &d->probe_seq);
    if (status == GAMELINK_OK) {
        d->sent_us = now;
        gamelink_pmtu_sent(p, now);
    }
    return status;
}

enum gamelink_status gamelink_dplpmtud_tick(struct gamelink *link)
{
    if (!link || !link->discovery.path)
        return GAMELINK_ARGUMENT;
    if (netbase_onlynet_onion()) {
        gamelink_close(link);
        return GAMELINK_POLICY_REFUSED;
    }
    struct gamelink_discovery *d = &link->discovery;
    uint64_t now = discovery_now(link);
    if (d->large_count >= GAMELINK_DPLPMTUD_LOSSES && now >= d->loss_due_us) {
        if (d->large_overflow && (!d->confirm_due_us || now < d->confirm_due_us))
            return discovery_confirm_limit(link, now);
        gamelink_discovery_fallback(link, 0);
    }
    return discovery_search(link, now);
}
