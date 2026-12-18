/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zeconomy/zeconomy.h"

bool zec_book_init(struct zec_book *book, struct zec_order *slots, uint32_t cap)
{
    if (!book || !slots || !cap)
        return false;
    *book = (struct zec_book){ .slots = slots, .cap = cap };
    return true;
}

static bool ready(const struct zec_book *book)
{
    return book && book->slots && book->cap && book->count <= book->cap;
}

bool zec_book_cancel(struct zec_book *book, uint64_t order_id)
{
    if (!ready(book))
        return false;
    for (uint32_t i = 0; i < book->count; ++i) {
        if (book->slots[i].order_id != order_id)
            continue;
        --book->count;
        for (; i < book->count; ++i)
            book->slots[i] = book->slots[i + 1];
        return true;
    }
    return false;
}

static bool crosses(struct zec_order incoming, struct zec_order resting)
{
    if (incoming.side == resting.side || incoming.actor_id == resting.actor_id)
        return false;
    return incoming.side == ZEC_BUY ? incoming.price >= resting.price
                                    : incoming.price <= resting.price;
}

static bool fits(const struct zec_book *book, struct zec_order incoming, uint32_t capacity)
{
    uint32_t survivors = book->count;
    for (uint32_t i = 0; i < book->count; ++i) {
        struct zec_order resting = book->slots[i];
        if (resting.order_id == incoming.order_id)
            return false;
        if (!incoming.qty || !crosses(incoming, resting))
            continue;
        if (!capacity)
            return false;
        --capacity;
        if (incoming.qty >= resting.qty) {
            incoming.qty -= resting.qty;
            --survivors;
        } else {
            incoming.qty = 0;
        }
    }
    return !incoming.qty || (survivors < book->cap && book->last_seq < UINT64_MAX);
}

static bool precedes(struct zec_order a, struct zec_order b)
{
    if (a.side != b.side)
        return a.side == ZEC_BUY;
    if (a.price == b.price)
        return a.seq < b.seq;
    return a.side == ZEC_BUY ? a.price > b.price : a.price < b.price;
}

static void rest(struct zec_book *book, struct zec_order order)
{
    order.seq = ++book->last_seq;
    uint32_t i = book->count++;
    while (i && precedes(order, book->slots[i - 1])) {
        book->slots[i] = book->slots[i - 1];
        --i;
    }
    book->slots[i] = order;
}

static struct zec_fill execute(struct zec_order *incoming, struct zec_order *resting)
{
    const struct zec_order *buy = incoming->side == ZEC_BUY ? incoming : resting;
    const struct zec_order *sell = incoming->side == ZEC_SELL ? incoming : resting;
    uint64_t qty = incoming->qty < resting->qty ? incoming->qty : resting->qty;
    incoming->qty -= qty;
    resting->qty -= qty;
    return (struct zec_fill){ buy->order_id, sell->order_id, buy->actor_id,
                              sell->actor_id, resting->price, qty };
}

static bool tradable(enum zec_side side, uint64_t price, uint64_t qty)
{
    return price && qty && (side == ZEC_BUY || side == ZEC_SELL);
}

bool zec_book_place(struct zec_book *book, uint64_t order_id, uint32_t actor_id,
                    enum zec_side side, uint64_t price, uint64_t qty,
                    struct zec_fill *out_fills, uint32_t fill_cap,
                    uint32_t *out_fill_count, uint64_t *out_remaining_qty)
{
    if (!ready(book) || !out_fill_count || !out_remaining_qty || (fill_cap && !out_fills))
        return false;
    if (!tradable(side, price, qty))
        return false;
    struct zec_order incoming = { order_id, actor_id, side, price, qty, 0 };
    if (!fits(book, incoming, fill_cap))
        return false;

    uint32_t fills = 0, kept = 0;
    for (uint32_t i = 0; i < book->count; ++i) {
        struct zec_order resting = book->slots[i];
        if (incoming.qty && crosses(incoming, resting))
            out_fills[fills++] = execute(&incoming, &resting);
        if (resting.qty)
            book->slots[kept++] = resting;
    }
    book->count = kept;
    if (incoming.qty)
        rest(book, incoming);
    *out_fill_count = fills;
    *out_remaining_qty = incoming.qty;
    return true;
}

/* Both operands are below d. Subtract before adding to avoid a 65th bit. */
static uint64_t add_mod(uint64_t *r, uint64_t x, uint64_t d)
{
    if (*r >= d - x) {
        *r -= d - x;
        return 1;
    }
    *r += x;
    return 0;
}

/* Exact floor(a*b/d), a < d. For each prefix p of b, q*d+r = a*p.
   Each new bit doubles that expression and optionally adds a. q <= p. */
static uint64_t mul_div(uint64_t a, uint64_t b, uint64_t d)
{
    uint64_t q = 0, r = 0;
    for (unsigned i = 64; i > 0; --i) {
        q = q * 2 + add_mod(&r, r, d);
        if ((b >> (i - 1)) & 1)
            q += add_mod(&r, a, d);
    }
    return q;
}

bool zec_pool_swap_a_to_b(struct zec_pool *pool, uint64_t amount_in_a,
                          uint64_t min_out_b, uint64_t *out_b)
{
    if (!pool || !out_b || !pool->reserve_a || !pool->reserve_b || pool->fee_bps > 1000)
        return false;
    if (!amount_in_a || amount_in_a > UINT64_MAX - pool->reserve_a)
        return false;
    uint64_t eff = pool->fee_bps ? mul_div(10000 - pool->fee_bps, amount_in_a, 10000)
                                 : amount_in_a;
    uint64_t amount = mul_div(eff, pool->reserve_b, pool->reserve_a + eff);
    if (!amount || amount < min_out_b)
        return false;
    pool->reserve_a += amount_in_a;
    pool->reserve_b -= amount;
    *out_b = amount;
    return true;
}

static uint32_t find_item(const struct zec_item_stack *items, uint32_t n, uint32_t id)
{
    for (uint32_t i = 0; i < n; ++i)
        if (items[i].item_id == id)
            return i;
    return n;
}

static bool scale(struct zec_item_stack *item, uint64_t batches)
{
    if (!item->qty || item->qty > UINT64_MAX / batches)
        return false;
    item->qty *= batches;
    return true;
}

/* Collect repeated ingredients into the first matching entry. */
static bool prepare(struct zec_recipe *plan, uint64_t batches)
{
    if (!plan->input_count || plan->input_count > 4 || !scale(&plan->output, batches))
        return false;
    for (uint32_t i = 0; i < plan->input_count; ++i) {
        struct zec_item_stack *item = &plan->inputs[i];
        if (!scale(item, batches))
            return false;
        uint32_t j = find_item(plan->inputs, i, item->item_id);
        if (j == i)
            continue;
        if (plan->inputs[j].qty > UINT64_MAX - item->qty)
            return false;
        plan->inputs[j].qty += item->qty;
        item->qty = 0;
    }
    return true;
}

static uint64_t debit(const struct zec_recipe *plan, uint32_t id)
{
    uint32_t i = find_item(plan->inputs, plan->input_count, id);
    return i == plan->input_count ? 0 : plan->inputs[i].qty;
}

static bool affordable(const struct zec_item_stack *inv, uint32_t n, uint32_t cap,
                       const struct zec_recipe *plan)
{
    uint32_t kept = n;
    for (uint32_t i = 0; i < plan->input_count; ++i) {
        struct zec_item_stack need = plan->inputs[i];
        if (!need.qty)
            continue;
        uint32_t j = find_item(inv, n, need.item_id);
        if (j == n || inv[j].qty < need.qty)
            return false;
        if (find_item(inv + j + 1, n - j - 1, need.item_id) != n - j - 1)
            return false;
        if (inv[j].qty == need.qty)
            --kept;
    }
    uint32_t k = find_item(inv, n, plan->output.item_id);
    if (k == n)
        return kept < cap;
    if (find_item(inv + k + 1, n - k - 1, plan->output.item_id) != n - k - 1)
        return false;
    uint64_t balance = inv[k].qty - debit(plan, inv[k].item_id);
    return balance <= UINT64_MAX - plan->output.qty;
}

bool zec_craft_apply(struct zec_item_stack *inv, uint32_t inv_cap, uint32_t *inv_count,
                     const struct zec_recipe *recipe, uint64_t batches)
{
    if (!inv || !inv_count || *inv_count > inv_cap || !recipe || !batches)
        return false;
    struct zec_recipe plan = *recipe;
    uint32_t n = *inv_count;
    if (!prepare(&plan, batches) || !affordable(inv, n, inv_cap, &plan))
        return false;

    uint32_t kept = 0;
    bool credited = false;
    for (uint32_t i = 0; i < n; ++i) {
        struct zec_item_stack item = inv[i];
        item.qty -= debit(&plan, item.item_id);
        if (item.item_id == plan.output.item_id) {
            item.qty += plan.output.qty;
            credited = true;
        }
        if (item.qty)
            inv[kept++] = item;
    }
    if (!credited)
        inv[kept++] = plan.output;
    *inv_count = kept;
    return true;
}
