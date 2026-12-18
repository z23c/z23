/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmatch/zmatch.h"

#include <string.h>

static bool config_ok(const struct zmt_cfg *c)
{
    return c && c->team_count >= 2 && c->team_count <= 4 &&
           c->team_size >= 1 && c->team_size <= 8 &&
           c->base_mmr_window <= c->max_mmr_window;
}

static bool ready(const struct zmt_queue *q)
{
    return q && q->tickets && q->cap && q->count <= q->cap && config_ok(&q->cfg);
}

bool zmt_queue_init(struct zmt_queue *q, const struct zmt_cfg *cfg,
                    struct zmt_ticket *tickets, uint32_t cap)
{
    if (!q)
        return false;
    if (!tickets || !cap || SIZE_MAX / cap < sizeof *tickets || !config_ok(cfg)) {
        *q = (struct zmt_queue){0};
        return false;
    }
    *q = (struct zmt_queue){tickets, cap, 0, *cfg};
    return true;
}

static uint32_t locate(const struct zmt_queue *q, uint32_t id)
{
    for (uint32_t i = 0; i < q->count; ++i)
        if (q->tickets[i].ticket_id == id)
            return i;
    return q->count;
}

bool zmt_queue_enqueue(struct zmt_queue *q, const struct zmt_ticket *ticket)
{
    if (!ready(q) || !ticket || q->count == q->cap || !ticket->ticket_id ||
        !ticket->party_size || ticket->party_size > 4 ||
        ticket->party_size > q->cfg.team_size || !ticket->region_mask ||
        ticket->region_mask > 255 || locate(q, ticket->ticket_id) != q->count)
        return false;
    q->tickets[q->count++] = *ticket;
    return true;
}

bool zmt_queue_cancel(struct zmt_queue *q, uint32_t ticket_id)
{
    if (!ready(q) || !ticket_id)
        return false;
    uint32_t i = locate(q, ticket_id);
    if (i == q->count)
        return false;
    --q->count;
    memmove(q->tickets + i, q->tickets + i + 1, (q->count - i) * sizeof *q->tickets);
    return true;
}

static bool expired(const struct zmt_ticket *t, uint64_t now, uint32_t limit)
{
    return now >= t->enqueue_s && now - t->enqueue_s > limit;
}

bool zmt_queue_expire(struct zmt_queue *q, uint64_t now_s, uint32_t *out_expired_ids,
                      uint32_t out_cap, uint32_t *out_expired_count)
{
    if (out_expired_count)
        *out_expired_count = 0;
    if (out_expired_ids && out_cap && SIZE_MAX / out_cap >= sizeof *out_expired_ids)
        memset(out_expired_ids, 0, out_cap * sizeof *out_expired_ids);
    if (!ready(q) || !out_expired_count || !out_expired_ids ||
        (out_cap && SIZE_MAX / out_cap < sizeof *out_expired_ids))
        return false;
    uint32_t n = 0;
    for (uint32_t i = 0; i < q->count; ++i)
        n += expired(&q->tickets[i], now_s, q->cfg.max_wait_s);
    if (n > out_cap)
        return false;
    uint32_t kept = 0;
    for (uint32_t i = 0; i < q->count; ++i) {
        const struct zmt_ticket *t = &q->tickets[i];
        if (expired(t, now_s, q->cfg.max_wait_s))
            out_expired_ids[(*out_expired_count)++] = t->ticket_id;
        else
            q->tickets[kept++] = *t;
    }
    q->count = kept;
    return true;
}

static const struct zmt_ticket *oldest(const struct zmt_queue *q)
{
    const struct zmt_ticket *seed = q->tickets;
    for (uint32_t i = 1; i < q->count; ++i) {
        const struct zmt_ticket *t = &q->tickets[i];
        if (t->enqueue_s < seed->enqueue_s ||
            (t->enqueue_s == seed->enqueue_s && t->ticket_id < seed->ticket_id))
            seed = t;
    }
    return seed;
}

static uint32_t tolerance(const struct zmt_cfg *c, uint64_t wait)
{
    uint32_t room = c->max_mmr_window - c->base_mmr_window;
    if (c->mmr_expand_per_s && wait > room / c->mmr_expand_per_s)
        return c->max_mmr_window;
    return c->base_mmr_window + (uint32_t)wait * c->mmr_expand_per_s;
}

static bool reachable(const struct zmt_ticket *t, uint32_t region)
{
    return (t->region_mask & (1u << region)) && t->region_rtt_ms[region] <= t->max_rtt_ms;
}

struct roster {
    const struct zmt_ticket *party[32];
    uint32_t count;
};

/* Each base-(team_size + 1) digit is one team's occupancy. */
struct step {
    uint32_t index;
    uint16_t previous;
    bool used;
};

static void extend(struct step *path, uint32_t full, uint32_t base,
                   uint32_t size, uint32_t index)
{
    /* Descending states prevent reusing this ticket. */
    for (uint32_t state = full; state > 0; --state) {
        if (!path[state].used)
            continue;
        for (uint32_t unit = 1; unit <= full; unit *= base) {
            if (state / unit % base + size >= base)
                continue;
            uint32_t next = state + size * unit;
            if (!path[next].used)
                path[next] = (struct step){index, (uint16_t)state, true};
        }
    }
}

static bool select_parties(const struct zmt_queue *q, const struct zmt_ticket *seed,
                           uint64_t now, uint32_t region, struct roster *r)
{
    struct step path[9 * 9 * 9 * 9] = {0};
    uint32_t base = q->cfg.team_size + 1;
    uint32_t states = 1;
    for (uint32_t i = 0; i < q->cfg.team_count; ++i)
        states *= base;
    uint32_t window = tolerance(&q->cfg, now - seed->enqueue_s);
    path[seed->party_size].used = true;
    for (uint32_t i = 0; i < q->count && !path[states - 1].used; ++i) {
        const struct zmt_ticket *t = &q->tickets[i];
        uint32_t gap = t->mmr > seed->mmr ? t->mmr - seed->mmr : seed->mmr - t->mmr;
        if (t != seed && t->enqueue_s <= now && gap <= window && reachable(t, region))
            extend(path, states - 1, base, t->party_size, i);
    }
    if (!path[states - 1].used)
        return false;
    r->party[r->count++] = seed;
    for (uint32_t s = states - 1; s != seed->party_size; s = path[s].previous)
        r->party[r->count++] = &q->tickets[path[s].index];
    return true;
}

struct balance {
    const struct roster *r;
    uint32_t size;
    uint32_t teams;
    uint64_t total;
    uint64_t limit;
    uint32_t minimum;
    uint8_t assignment[32];
    struct zmt_match *best;
};

struct partial {
    uint32_t team;
    uint32_t first;
    uint32_t seats;
    uint64_t sum;
    uint32_t low;
    uint32_t high;
};

/* Relax party boundaries to bound the sum of a partial team. */
static bool completion_sum(const struct balance *b, struct partial p, bool highest, uint64_t *sum)
{
    *sum = p.sum;
    for (uint32_t j = p.first; j < b->r->count && p.seats; ++j) {
        uint32_t i = highest ? j : b->r->count - 1 - (j - p.first);
        if (b->assignment[i] != UINT8_MAX)
            continue;
        const struct zmt_ticket *t = b->r->party[i];
        uint32_t take = p.seats < t->party_size ? p.seats : t->party_size;
        *sum += (uint64_t)take * t->mmr;
        p.seats -= take;
    }
    return p.seats == 0;
}

/* Any improvement places every average within delta - 1 of every
   completed team and of the overall (rounded down) average. */
static bool promising(const struct balance *b, struct partial p)
{
    uint64_t delta = b->limit;
    if (delta <= b->minimum)
        return false;
    uint64_t mean = b->total / (b->teams * b->size);
    uint64_t low = p.low < mean ? p.low : mean;
    uint64_t high = p.high > mean ? p.high : mean;
    uint64_t least, most;
    if (!completion_sum(b, p, false, &least) || !completion_sum(b, p, true, &most))
        return false;
    return least / b->size < low + delta && most / b->size + delta > high;
}

static void assign(struct balance *b, struct partial p);

static void finish_team(struct balance *b, struct partial p)
{
    uint32_t avg = (uint32_t)(p.sum / b->size);
    if (avg < p.low)
        p.low = avg;
    if (avg > p.high)
        p.high = avg;
    uint32_t delta = p.high - p.low;
    if (delta >= b->limit)
        return;
    if (++p.team == b->teams) {
        b->best->ticket_count = b->r->count;
        b->best->team_mmr_delta = delta;
        b->limit = delta;
        memcpy(b->best->team_assignments, b->assignment, b->r->count);
        return;
    }
    p.first = 0;
    p.sum = 0;
    p.seats = b->size;
    assign(b, p);
}

static void assign(struct balance *b, struct partial p)
{
    if (!p.seats) {
        finish_team(b, p);
        return;
    }
    if (!promising(b, p))
        return;
    const struct zmt_ticket *last = NULL;
    for (uint32_t i = p.first; i < b->r->count; ++i) {
        const struct zmt_ticket *t = b->r->party[i];
        if (b->assignment[i] != UINT8_MAX || t->party_size > p.seats)
            continue;
        if (last && last->party_size == t->party_size && last->mmr == t->mmr)
            continue;
        last = t;
        b->assignment[i] = (uint8_t)p.team;
        struct partial next = p;
        next.first = i + 1;
        next.seats -= t->party_size;
        next.sum += (uint64_t)t->party_size * t->mmr;
        assign(b, next);
        b->assignment[i] = UINT8_MAX;
        /* Team labels are interchangeable. Anchor each new team. */
        if (p.seats == b->size || p.team + 1 == b->teams || b->limit <= b->minimum)
            break;
    }
}

/* With a common rating step divisible by team size, each team average
   is the lowest rating plus an integer multiple of step / size. */
static uint32_t minimum_delta(const struct balance *b)
{
    uint32_t base = b->r->party[b->r->count - 1]->mmr;
    uint32_t step = 0;
    for (uint32_t i = 0; i < b->r->count; ++i) {
        uint32_t gap = b->r->party[i]->mmr - base;
        while (gap) {
            uint32_t rem = step % gap;
            step = gap;
            gap = rem;
        }
    }
    uint64_t excess = b->total - (uint64_t)base * b->size * b->teams;
    if (step && step % b->size == 0 && (excess / step) % b->teams)
        return step / b->size;
    return 0;
}

static void balance_teams(struct roster *r, const struct zmt_cfg *cfg, struct zmt_match *m)
{
    struct balance b = {.r = r, .size = cfg->team_size, .teams = cfg->team_count, .best = m};
    memset(b.assignment, UINT8_MAX, sizeof b.assignment);
    for (uint32_t i = 0; i < r->count; ++i) {
        const struct zmt_ticket *t = r->party[i];
        uint32_t j = i;
        while (j && r->party[j - 1]->mmr < t->mmr) {
            r->party[j] = r->party[j - 1];
            --j;
        }
        r->party[j] = t;
        b.total += (uint64_t)t->party_size * t->mmr;
        if (t->region_rtt_ms[m->region_idx] > m->max_pair_rtt_ms)
            m->max_pair_rtt_ms = t->region_rtt_ms[m->region_idx];
    }
    for (uint32_t i = 0; i < r->count; ++i)
        m->ticket_ids[i] = r->party[i]->ticket_id;
    m->mmr_spread = r->party[0]->mmr - r->party[r->count - 1]->mmr;
    struct partial start = {.seats = b.size, .low = UINT32_MAX};
    b.minimum = minimum_delta(&b);
    b.limit = (uint64_t)b.minimum + 1;
    assign(&b, start);
    if (!m->ticket_count) {
        b.limit = (uint64_t)UINT32_MAX + 1;
        assign(&b, start);
    }
}

bool zmt_queue_matchmake(struct zmt_queue *q, uint64_t now_s,
                         struct zmt_match *out_match, bool *out_found)
{
    if (out_found)
        *out_found = false;
    if (out_match)
        memset(out_match, 0, sizeof *out_match);
    if (!ready(q) || !out_match || !out_found)
        return false;
    if (!q->count)
        return true;
    const struct zmt_ticket *seed = oldest(q);
    if (seed->enqueue_s > now_s)
        return true;
    for (uint32_t region = 0; region < 8; ++region) {
        struct roster r = {0};
        if (!reachable(seed, region) || !select_parties(q, seed, now_s, region, &r))
            continue;
        out_match->region_idx = region;
        balance_teams(&r, &q->cfg, out_match);
        for (uint32_t i = 0; i < out_match->ticket_count; ++i)
            zmt_queue_cancel(q, out_match->ticket_ids[i]);
        *out_found = true;
        break;
    }
    return true;
}
