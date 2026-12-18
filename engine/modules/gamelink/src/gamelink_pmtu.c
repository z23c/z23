/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: datagram path MTU probing and fallback. */

#include "gamelink/gamelink_recovery.h"

#include <string.h>

/* Datagram PLPMTUD: only a matching, authenticated probe confirmation raises
 * the usable size. Probe loss never changes the congestion window here. */
#define PMTU_BASE 1200u
#define PMTU_MIN 548u /* 576-byte IPv4 datagram minus IPv4 and UDP headers */
#define PMTU_RETRY_US UINT64_C(1000000)
#define PMTU_RECOVER_US UINT64_C(10000000)
#define PMTU_REVALIDATE_US UINT64_C(60000000)
#define PMTU_ATTEMPTS 3u

static uint64_t pmtu_after(uint64_t now_us, uint64_t delay)
{
    return now_us > UINT64_MAX - delay ? UINT64_MAX : now_us + delay;
}

static void pmtu_complete(struct gamelink_pmtu *p, uint64_t now_us)
{
    p->state = GAMELINK_PMTU_SEARCH_COMPLETE;
    p->target = 0;
    p->attempts = 0;
    p->pending = false;
    p->due_us = pmtu_after(now_us, PMTU_REVALIDATE_US);
}

static void pmtu_error(struct gamelink_pmtu *p, uint64_t now_us)
{
    p->state = GAMELINK_PMTU_ERROR;
    p->limit = p->base < PMTU_MIN ? p->base : PMTU_MIN;
    p->upper = p->ceiling;
    p->target = 0;
    p->attempts = 0;
    p->pending = false;
    p->due_us = pmtu_after(now_us, PMTU_RECOVER_US);
}

static uint16_t pmtu_candidate(const struct gamelink_pmtu *p)
{
    static const uint16_t table[] = {1232u, 1280u, 1400u, 1472u};
    for (size_t i = 0; i < sizeof table / sizeof table[0]; ++i) {
        if (table[i] > p->limit && table[i] <= p->upper)
            return table[i];
    }
    if (p->limit >= p->upper)
        return 0;
    return (uint16_t)(p->limit + (p->upper - p->limit + 1u) / 2u);
}

void gamelink_pmtu_init(struct gamelink_pmtu *p, uint32_t generation,
                        uint16_t ceiling)
{
    if (!p)
        return;
    memset(p, 0, sizeof *p);
    p->generation = generation;
    p->base = ceiling < PMTU_BASE ? ceiling : PMTU_BASE;
    p->limit = p->base;
    p->ceiling = ceiling;
    p->upper = ceiling;
    p->state = GAMELINK_PMTU_BASE;
}

static bool pmtu_probe_ready(struct gamelink_pmtu *p, uint64_t now_us)
{
    if (!p->pending)
        return true;
    if (now_us < p->due_us)
        return false;
    p->pending = false;
    if (p->attempts < PMTU_ATTEMPTS)
        return true;
    if (p->state == GAMELINK_PMTU_SEARCH_COMPLETE) {
        gamelink_pmtu_blackhole(p, now_us);
    } else if (p->state == GAMELINK_PMTU_SEARCHING) {
        p->upper = (uint16_t)(p->target - 1u);
        p->target = 0;
        p->attempts = 0;
    } else {
        pmtu_error(p, now_us);
        return false;
    }
    return true;
}

uint16_t gamelink_pmtu_next(struct gamelink_pmtu *p, uint64_t now_us)
{
    if (!p || !p->base || !pmtu_probe_ready(p, now_us) ||
        now_us > UINT64_MAX - PMTU_RETRY_US)
        return 0;
    if (p->state == GAMELINK_PMTU_BLACKHOLE)
        p->state = GAMELINK_PMTU_BASE;
    /* Recovery and revalidation both wait before probing the current limit. */
    if ((p->state == GAMELINK_PMTU_ERROR || p->state == GAMELINK_PMTU_SEARCH_COMPLETE) &&
        now_us < p->due_us)
        return 0;
    if (!p->target) {
        if (p->state == GAMELINK_PMTU_SEARCHING)
            p->target = pmtu_candidate(p);
        else
            p->target = p->limit;
        if (!p->target) {
            pmtu_complete(p, now_us);
            return 0;
        }
    }
    /* A prepared probe must survive EAGAIN unchanged. A timed-out committed
     * attempt gets a fresh identity so its late confirmation cannot win. */
    if (p->due_us != 0) {
        if (p->probe_id == UINT64_MAX) {
            pmtu_error(p, now_us);
            return 0;
        }
        ++p->probe_id;
        p->due_us = 0;
    } else if (!p->probe_id) {
        p->probe_id = 1;
    }
    return p->target;
}

void gamelink_pmtu_sent(struct gamelink_pmtu *p, uint64_t now_us)
{
    /* Confirmation recovers the send time from due_us. Never commit a
     * truncated retry interval, even after a delayed socket handoff. */
    if (!p || !p->target || p->pending || now_us > UINT64_MAX - PMTU_RETRY_US)
        return;
    p->pending = true;
    ++p->attempts;
    p->due_us = pmtu_after(now_us, PMTU_RETRY_US);
}

bool gamelink_pmtu_confirm(struct gamelink_pmtu *p, uint32_t generation,
                           uint64_t id, uint16_t size, uint64_t now_us)
{
    if (!p || !p->pending || p->generation != generation ||
        p->probe_id != id || p->target != size || now_us >= p->due_us ||
        (p->due_us >= PMTU_RETRY_US &&
         now_us < p->due_us - PMTU_RETRY_US))
        return false;
    p->pending = false;
    p->attempts = 0;
    p->limit = size;
    p->target = 0;
    if (p->state == GAMELINK_PMTU_SEARCH_COMPLETE)
        p->upper = p->ceiling;
    p->state = GAMELINK_PMTU_SEARCHING;
    if (p->limit >= p->upper)
        pmtu_complete(p, now_us);
    return true;
}

void gamelink_pmtu_emsgsize(struct gamelink_pmtu *p, uint16_t size,
                           uint64_t now_us)
{
    if (!p || !size || size > p->upper)
        return;
    if (size <= p->base && size <= p->limit) {
        pmtu_error(p, now_us);
        return;
    }
    p->upper = (uint16_t)(size - 1u);
    /* A late error for a larger datagram leaves this probe viable. */
    if (p->pending && p->target < size)
        return;
    p->pending = false;
    p->target = 0;
    p->attempts = 0;
    if (p->limit >= size) {
        p->limit = p->base;
        p->state = GAMELINK_PMTU_BASE;
    } else {
        p->state = GAMELINK_PMTU_SEARCHING;
    }
    /* Preserve a nonzero marker so the next prepared probe has a new ID. */
    p->due_us = now_us ? now_us : 1;
}

void gamelink_pmtu_blackhole(struct gamelink_pmtu *p, uint64_t now_us)
{
    if (!p)
        return;
    p->state = GAMELINK_PMTU_BLACKHOLE;
    /* A path already operating below BASE must not retry the failing
     * size as its safe floor or increase the usable size without proof. */
    if (p->limit > p->base)
        p->limit = p->base;
    else if (p->limit < p->base && p->limit > PMTU_MIN)
        p->limit = PMTU_MIN;
    p->upper = p->ceiling;
    p->pending = false;
    p->target = 0;
    p->attempts = 0;
    p->due_us = now_us ? now_us : 1;
}
