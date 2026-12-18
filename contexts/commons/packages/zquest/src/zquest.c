/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zquest/zquest.h"

static uint32_t bit(unsigned i)
{
    return UINT32_C(1) << i;
}

static bool contains(uint32_t mask, uint32_t required)
{
    return (mask & required) == required;
}

/* A cycle or a dangling dependency leaves at least one bit unreachable. */
static uint32_t reachable(const zquest_graph *g)
{
    uint32_t seen = 0, previous;
    do {
        previous = seen;
        for (unsigned i = 0; i < g->objectives; ++i) {
            const zquest_objective *o = &g->objective[i];
            if (o->goal && contains(seen, o->prerequisites))
                seen |= bit(i);
        }
    } while (seen != previous);
    return seen;
}

bool zquest_validate(const zquest_graph *g)
{
    if (!g || g->objectives > ZQUEST_OBJECTIVES || g->nodes > ZQUEST_NODES ||
        g->choices > ZQUEST_CHOICES)
        return false;
    uint32_t all = g->objectives == 32 ? UINT32_MAX : bit(g->objectives) - 1;
    if (reachable(g) != all)
        return false;
    for (unsigned i = 0; i < g->choices; ++i) {
        const zquest_choice *c = &g->choice[i];
        if (c->from >= g->nodes || c->to >= g->nodes ||
            !contains(all, c->prerequisites) || (c->set_flags & c->clear_flags) ||
            (c->required_flags & c->forbidden_flags))
            return false;
    }
    return true;
}

uint32_t zquest_emit_event(const zquest_graph *g, zquest_state *s,
                           uint32_t event, uint32_t amount)
{
    if (!s || !amount || !zquest_validate(g))
        return 0;
    uint32_t before = s->completed, changed = 0;
    for (unsigned i = 0; i < g->objectives; ++i) {
        const zquest_objective *o = &g->objective[i];
        if (o->event != event || s->count[i] >= o->goal ||
            !contains(before, o->prerequisites) || !contains(s->flags, o->required_flags))
            continue;
        uint32_t remaining = o->goal - s->count[i];
        s->count[i] += amount < remaining ? amount : remaining;
        changed |= bit(i);
        if (s->count[i] == o->goal)
            s->completed |= bit(i);
    }
    return changed;
}

bool zquest_choose(const zquest_graph *g, zquest_state *s, unsigned choice)
{
    if (!s || !zquest_validate(g) || choice >= g->choices)
        return false;
    const zquest_choice *c = &g->choice[choice];
    if (s->node != c->from || !contains(s->completed, c->prerequisites) ||
        !contains(s->flags, c->required_flags) || (s->flags & c->forbidden_flags))
        return false;
    s->flags = (s->flags & ~c->clear_flags) | c->set_flags;
    s->node = c->to;
    return true;
}

static bool available(const zecon_ledger *l, unsigned a, unsigned asset, uint64_t n)
{
    return l->balance[a][asset] >= n &&
           l->balance[a][asset] - n >= l->reserved[a][asset];
}

bool zecon_transfer(zecon_ledger *l, unsigned from, unsigned to,
                    unsigned asset, uint64_t n)
{
    if (!l || !n || from >= ZECON_ACCOUNTS || to >= ZECON_ACCOUNTS ||
        from == to || asset >= ZECON_ASSETS || !available(l, from, asset, n) ||
        l->balance[to][asset] > UINT64_MAX - n ||
        l->debits[asset] != l->credits[asset] || l->debits[asset] > UINT64_MAX - n)
        return false;
    l->balance[from][asset] -= n;
    l->balance[to][asset] += n;
    l->debits[asset] += n;
    l->credits[asset] += n;
    return true;
}

static bool market(unsigned item, unsigned currency)
{
    return item < ZECON_ASSETS && currency < ZECON_ASSETS && item != currency;
}

static bool product(uint64_t x, uint64_t y, uint64_t *out)
{
    if (x && y > UINT64_MAX / x)
        return false;
    *out = x * y;
    return true;
}

static bool curve(const zecon_shop *shop, uint64_t start, uint64_t n, uint64_t *total)
{
    /* Sum the scarcity indices over [start, start+n). Both endpoints
       fit in 32 bits, so the sum fits in 64 bits. */
    uint64_t indices = start * n + n * (n - 1) / 2;
    uint64_t base, premium;
    if (!product(shop->base, n, &base) || !product(shop->step, indices, &premium) ||
        premium > UINT64_MAX - base)
        return false;
    *total = base + premium;
    return true;
}

bool zecon_quote(const zecon_ledger *l, const zecon_shop *shop,
                 zecon_side side, uint32_t n, uint64_t *total)
{
    if (!l || !shop || !n || !total || !shop->base || shop->account >= ZECON_ACCOUNTS ||
        !market(shop->item, shop->currency))
        return false;
    uint64_t stock = l->balance[shop->account][shop->item];
    if (stock > shop->capacity)
        return false;
    uint64_t missing = shop->capacity - stock;
    if (side == ZECON_BUY && stock >= n)
        return curve(shop, missing, n, total);
    if (side == ZECON_SELL && missing >= n)
        return curve(shop, missing - n, n, total);
    return false;
}

static bool settle(zecon_ledger *l, unsigned buyer, unsigned seller, unsigned item,
                   unsigned currency, uint32_t n, uint64_t cost)
{
    return zecon_transfer(l, buyer, seller, currency, cost) &&
           zecon_transfer(l, seller, buyer, item, n);
}

bool zecon_trade(zecon_ledger *l, const zecon_shop *shop, unsigned customer,
                 zecon_side side, uint32_t n)
{
    uint64_t cost;
    if (!zecon_quote(l, shop, side, n, &cost))
        return false;
    unsigned buyer = side == ZECON_BUY ? customer : shop->account;
    unsigned seller = side == ZECON_BUY ? shop->account : customer;
    zecon_ledger next = *l;
    if (!settle(&next, buyer, seller, shop->item, shop->currency, n, cost))
        return false;
    *l = next;
    return true;
}

static bool valid_order(zecon_order o)
{
    uint64_t value;
    return o.account < ZECON_ACCOUNTS && o.quantity && o.price &&
           (o.side == ZECON_BUY || o.side == ZECON_SELL) &&
           product(o.price, o.quantity, &value);
}

static bool valid_book(const zecon_book *b)
{
    if (!b || !market(b->item, b->currency) || b->count > ZECON_ORDERS)
        return false;
    for (unsigned i = 0; i < b->count; ++i)
        if (!valid_order(b->orders[i]))
            return false;
    return true;
}

static bool reserve_order(zecon_ledger *l, const zecon_book *b, zecon_order o,
                          uint32_t n, bool release)
{
    unsigned asset = o.side == ZECON_BUY ? b->currency : b->item;
    uint64_t amount = o.side == ZECON_BUY ? o.price * n : n;
    uint64_t *held = &l->reserved[o.account][asset];
    if (release) {
        if (*held < amount)
            return false;
        *held -= amount;
    } else {
        if (!available(l, o.account, asset, amount))
            return false;
        *held += amount;
    }
    return true;
}

static void erase_order(zecon_book *b, unsigned i)
{
    --b->count;
    for (; i < b->count; ++i)
        b->orders[i] = b->orders[i + 1];
    b->orders[i] = (zecon_order){0};
}

bool zecon_cancel(zecon_ledger *l, zecon_book *b, unsigned index)
{
    if (!l || !valid_book(b) || index >= b->count)
        return false;
    zecon_order o = b->orders[index];
    if (!reserve_order(l, b, o, o.quantity, true))
        return false;
    erase_order(b, index);
    return true;
}

static unsigned best_match(const zecon_book *b, zecon_order incoming)
{
    unsigned best = b->count;
    bool buy = incoming.side == ZECON_BUY;
    for (unsigned i = 0; i < b->count; ++i) {
        zecon_order o = b->orders[i];
        if (o.side == incoming.side)
            continue;
        if (buy ? o.price > incoming.price : o.price < incoming.price)
            continue;
        if (best == b->count || (buy ? o.price < b->orders[best].price
                                     : o.price > b->orders[best].price))
            best = i;
    }
    return best;
}

static bool fill(zecon_ledger *l, zecon_book *b, zecon_order *incoming, unsigned i)
{
    zecon_order *maker = &b->orders[i];
    uint32_t n = maker->quantity < incoming->quantity ? maker->quantity : incoming->quantity;
    unsigned buyer = maker->side == ZECON_BUY ? maker->account : incoming->account;
    unsigned seller = maker->side == ZECON_SELL ? maker->account : incoming->account;
    if (!reserve_order(l, b, *maker, n, true) ||
        !reserve_order(l, b, *incoming, n, true) ||
        !settle(l, buyer, seller, b->item, b->currency, n, maker->price * n))
        return false;
    incoming->quantity -= n;
    maker->quantity -= n;
    if (!maker->quantity)
        erase_order(b, i);
    return true;
}

bool zecon_place(zecon_ledger *l, zecon_book *b, zecon_order o)
{
    if (!l || !valid_book(b) || !valid_order(o))
        return false;
    zecon_ledger next = *l;
    zecon_book book = *b;
    if (!reserve_order(&next, &book, o, o.quantity, false))
        return false;
    while (o.quantity) {
        unsigned i = best_match(&book, o);
        if (i == book.count) {
            if (book.count == ZECON_ORDERS)
                return false;
            book.orders[book.count++] = o;
            break;
        }
        if (!fill(&next, &book, &o, i))
            return false;
    }
    *l = next;
    *b = book;
    return true;
}
