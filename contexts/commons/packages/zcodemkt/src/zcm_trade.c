/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcm_internal.h"

#include <math.h>

static uint32_t find_position(const struct zcm_book *book, uint32_t market, uint32_t trader)
{
    for (uint32_t i = 0; i < book->position_count; ++i)
        if (book->positions[i].market_id == market && book->positions[i].trader_id == trader)
            return i;
    return book->position_count;
}

static uint64_t void_debit(int64_t net_cost)
{
    return net_cost < 0 ? (uint64_t)-net_cost : 0;
}

static bool fund_trade(struct zcm_market *market, struct zcm_trader *trader,
                       struct zcm_position *position, int64_t cost)
{
    if (cost > (int64_t)trader->balance || cost < -(int64_t)market->escrow)
        return false;
    trader->locked -= void_debit(position->net_cost);
    position->net_cost += cost;
    trader->locked += void_debit(position->net_cost);
    trader->balance = (uint64_t)((int64_t)trader->balance - cost);
    market->escrow = (uint64_t)((int64_t)market->escrow + cost);
    if (trader->locked > trader->balance)
        return false;
    for (uint8_t i = 0; i < market->outcome_count; ++i)
        if (market->escrow < market->shares[i])
            return false;
    return true;
}

static enum zcontract_err apply_trade(struct zcm_market *market, struct zcm_trader *trader,
                                      struct zcm_position *position, uint8_t outcome,
                                      int64_t delta, int64_t *cost)
{
    if (delta < -(int64_t)position->shares[outcome] ||
        delta > (int64_t)(ZCM_MAX_UNITS - market->shares[outcome]))
        return ZCONTRACT_DENIED;
    double shares = (double)delta / ZCM_ONE;
    double q[ZCM_MAX_OUTCOMES];
    zcm_market_shares(market, q);
    long double quote = zcm_quote(q, market->outcome_count, market->liquidity_b, outcome, shares);
    if (isnan(quote))
        return ZCONTRACT_OVERFLOW;
    long double units = quote * ZCM_ONE;
    *cost = (int64_t)ceill(fminl(fmaxl(0, delta), fmaxl(fminl(0, delta), units)));
    market->shares[outcome] = (uint64_t)((int64_t)market->shares[outcome] + delta);
    position->shares[outcome] = (uint64_t)((int64_t)position->shares[outcome] + delta);
    market->volume += fabsl(shares);
    return fund_trade(market, trader, position, *cost) ? ZCONTRACT_OK : ZCONTRACT_DENIED;
}

enum zcontract_err zcm_trade(struct zcm_book *book, uint32_t market_id, uint32_t trader_id,
                             uint8_t outcome, int64_t delta_shares, int64_t *cost)
{
    if (!zcm_open(book, market_id) || trader_id >= book->trader_count ||
        !zcm_external(book, cost, sizeof *cost) || delta_shares == 0)
        return ZCONTRACT_INVALID_ARG;
    struct zcm_market market = book->markets[market_id];
    if (outcome >= market.outcome_count)
        return ZCONTRACT_OUT_OF_RANGE;
    uint32_t index = find_position(book, market_id, trader_id);
    bool new_position = index == book->position_count;
    if (index == book->position_cap || book->forecast_count == book->forecast_cap)
        return ZCONTRACT_CAPACITY;
    struct zcm_position position = {.market_id = market_id, .trader_id = trader_id};
    if (!new_position)
        position = book->positions[index];
    struct zcm_trader trader = book->traders[trader_id];
    int64_t charge;
    enum zcontract_err rc = apply_trade(&market, &trader, &position, outcome, delta_shares, &charge);
    if (rc != ZCONTRACT_OK)
        return rc;
    double q[ZCM_MAX_OUTCOMES];
    zcm_market_shares(&market, q);
    struct zcm_forecast forecast = {.market_id = market_id, .trader_id = trader_id};
    rc = zcm_probabilities(q, market.outcome_count, market.liquidity_b, forecast.p);
    if (rc != ZCONTRACT_OK)
        return rc;
    book->markets[market_id] = market;
    book->traders[trader_id] = trader;
    book->positions[index] = position;
    book->position_count += new_position;
    book->forecasts[book->forecast_count++] = forecast;
    *cost = charge;
    return ZCONTRACT_OK;
}
