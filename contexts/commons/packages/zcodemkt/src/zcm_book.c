/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcm_internal.h"

#include <math.h>
#include <string.h>

struct storage {
    const void *address;
    size_t stride, count;
};

static bool disjoint_storage(const struct storage *regions, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        const struct storage *a = &regions[i];
        if (a->count == 0)
            continue;
        if (!a->address || a->count > SIZE_MAX / a->stride)
            return false;
        for (size_t j = 0; j < i; ++j) {
            const struct storage *b = &regions[j];
            if (zcm_overlap(a->address, a->count * a->stride,
                            b->address, b->count * b->stride))
                return false;
        }
    }
    return true;
}

bool zcm_external(const struct zcm_book *book, const void *p, size_t bytes)
{
    return book && p &&
        !zcm_overlap(book, sizeof *book, p, bytes) &&
        !zcm_overlap(book->markets, book->market_cap * sizeof *book->markets, p, bytes) &&
        !zcm_overlap(book->traders, book->trader_cap * sizeof *book->traders, p, bytes) &&
        !zcm_overlap(book->positions, book->position_cap * sizeof *book->positions, p, bytes) &&
        !zcm_overlap(book->forecasts, book->forecast_cap * sizeof *book->forecasts, p, bytes);
}

bool zcm_open(const struct zcm_book *book, uint32_t market_id)
{
    return book && market_id < book->market_count &&
        book->markets[market_id].state == ZCM_STATE_OPEN;
}

enum zcontract_err zcm_book_init(struct zcm_book *book,
                                struct zcm_market *markets, uint32_t market_cap,
                                struct zcm_trader *traders, uint32_t trader_cap,
                                struct zcm_position *positions, uint32_t position_cap,
                                struct zcm_forecast *forecasts, uint32_t forecast_cap,
                                uint64_t subsidy)
{
    const struct storage regions[] = {
        {book, sizeof *book, 1},
        {markets, sizeof *markets, market_cap},
        {traders, sizeof *traders, trader_cap},
        {positions, sizeof *positions, position_cap},
        {forecasts, sizeof *forecasts, forecast_cap}
    };
    if (subsidy > ZCM_MAX_UNITS || !disjoint_storage(regions, sizeof regions / sizeof *regions))
        return ZCONTRACT_INVALID_ARG;
    *book = (struct zcm_book){
        .markets = markets, .market_cap = market_cap,
        .traders = traders, .trader_cap = trader_cap,
        .positions = positions, .position_cap = position_cap,
        .forecasts = forecasts, .forecast_cap = forecast_cap,
        .subsidy = subsidy, .reserve = subsidy
    };
    return ZCONTRACT_OK;
}

enum zcontract_err zcm_register_trader(struct zcm_book *book, uint64_t endowed,
                                      uint32_t *trader_id)
{
    if (!zcm_external(book, trader_id, sizeof *trader_id))
        return ZCONTRACT_INVALID_ARG;
    if (book->trader_count == book->trader_cap)
        return ZCONTRACT_CAPACITY;
    if (endowed > ZCM_MAX_UNITS - book->subsidy - book->endowed)
        return ZCONTRACT_OVERFLOW;
    uint32_t id = book->trader_count++;
    book->traders[id] = (struct zcm_trader){.balance = endowed};
    book->endowed += endowed;
    *trader_id = id;
    return ZCONTRACT_OK;
}

static bool market_parameters(enum zcm_market_kind kind, uint8_t k, double b, uint64_t den)
{
    if (kind < ZCM_MKT_LINE_SURVIVAL || kind > ZCM_MKT_ARCH_STABILITY ||
        k < 2 || k > ZCM_MAX_OUTCOMES || !isfinite(b) || b <= 0 || den == 0)
        return false;
    return true;
}

enum zcontract_err zcm_create_market(struct zcm_book *book, uint64_t subject_id,
                                    uint64_t chapter_id, enum zcm_market_kind kind,
                                    uint8_t outcome_count, double liquidity_b,
                                    uint64_t threshold_num, uint64_t threshold_den,
                                    zcontract_tick_t deadline_tick, uint32_t *market_id)
{
    if (!zcm_external(book, market_id, sizeof *market_id) ||
        !market_parameters(kind, outcome_count, liquidity_b, threshold_den))
        return ZCONTRACT_INVALID_ARG;
    if (book->market_count == book->market_cap)
        return ZCONTRACT_CAPACITY;
    long double seed = ceill((long double)liquidity_b * (logl(outcome_count) * ZCM_ONE));
    if (seed > book->reserve)
        return ZCONTRACT_DENIED;
    uint64_t escrow = (uint64_t)seed;
    uint32_t id = book->market_count++;
    book->markets[id] = (struct zcm_market){
        .subject_id = subject_id, .chapter_id = chapter_id, .kind = kind,
        .outcome_count = outcome_count, .liquidity_b = liquidity_b,
        .threshold_num = threshold_num, .threshold_den = threshold_den,
        .deadline_tick = deadline_tick, .escrow = escrow
    };
    book->reserve -= escrow;
    *market_id = id;
    return ZCONTRACT_OK;
}

void zcm_market_shares(const struct zcm_market *market, double *q)
{
    for (uint8_t i = 0; i < market->outcome_count; ++i)
        q[i] = (double)market->shares[i] / ZCM_ONE;
}

static bool valid_forecast(const double *p, uint8_t k)
{
    long double sum = 0;
    for (uint8_t i = 0; i < k; ++i) {
        if (!isfinite(p[i]) || p[i] < 0 || p[i] > 1)
            return false;
        sum += p[i];
    }
    return fabsl(sum - 1) <= 1e-12L;
}

enum zcontract_err zcm_submit_forecast(struct zcm_book *book, uint32_t market_id,
                                       uint32_t trader_id, const double *p)
{
    if (!zcm_open(book, market_id) || trader_id >= book->trader_count)
        return ZCONTRACT_INVALID_ARG;
    uint8_t k = book->markets[market_id].outcome_count;
    if (!zcm_external(book, p, k * sizeof *p) || !valid_forecast(p, k))
        return ZCONTRACT_INVALID_ARG;
    if (book->forecast_count == book->forecast_cap)
        return ZCONTRACT_CAPACITY;
    struct zcm_forecast forecast = {.market_id = market_id, .trader_id = trader_id};
    memcpy(forecast.p, p, k * sizeof *p);
    book->forecasts[book->forecast_count++] = forecast;
    return ZCONTRACT_OK;
}
