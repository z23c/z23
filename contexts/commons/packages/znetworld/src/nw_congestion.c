// SPDX-License-Identifier: Apache-2.0
#include "znw_internal.h"
#include <math.h>

int znw_connect(znw_link *link, uint64_t peer, uint32_t min_bps, uint32_t max_bps)
{
    if (!link || !peer || min_bps < 60 || max_bps < min_bps)
        return ZNW_ERR_INVALID;
    *link = (znw_link){ .peer_id = peer, .min_bps = min_bps, .max_bps = max_bps,
        .bps = max_bps, .hz = 60, .tick_bytes = max_bps / 60 };
    return ZNW_OK;
}

static uint32_t adjust(uint32_t value, uint32_t low, uint32_t high,
                       uint32_t step, bool cut)
{
    if (cut) {
        uint32_t reduced = (uint64_t)value * 3 / 4;
        return reduced < low ? low : reduced;
    }
    return high - value < step ? high : value + step;
}

int znw_sample(znw_link *link, uint64_t peer, double rtt_ms, double loss)
{
    if (!link || !peer || link->peer_id != peer || !isfinite(rtt_ms) ||
        !isfinite(loss) || rtt_ms < 0 || rtt_ms > 60000 || loss < 0 || loss > 1)
        return ZNW_ERR_INVALID;

    double delta = link->sampled ? rtt_ms - link->rtt_ms : 0;
    bool cut = loss >= 0.02 || delta > 40 + 2 * link->jitter_ms || rtt_ms >= 250;
    double weight = link->sampled ? 0.125 : 1;
    link->rtt_ms += weight * (rtt_ms - link->rtt_ms);
    link->jitter_ms += 0.25 * (fabs(delta) - link->jitter_ms);
    link->loss += weight * (loss - link->loss);
    link->sampled = true;
    link->hz = adjust(link->hz, 5, 60, 1, cut);
    uint32_t step = (link->max_bps - link->min_bps) / 64 + 1;
    link->bps = adjust(link->bps, link->min_bps, link->max_bps, step, cut);
    link->tick_bytes = link->bps / 60;
    return ZNW_OK;
}
