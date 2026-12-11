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

