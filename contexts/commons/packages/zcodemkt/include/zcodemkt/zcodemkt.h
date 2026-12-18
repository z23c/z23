/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCODEMKT_H
#define ZCODEMKT_H

#include <zcontract/zcontract.h>

#define ZCM_MAX_OUTCOMES 8
#define ZCM_UNITS_PER_CREDIT UINT64_C(1048576)
#define ZCM_MAX_UNITS UINT64_C(9007199254740991)

enum zcm_market_kind {
    ZCM_MKT_LINE_SURVIVAL, ZCM_MKT_FIRST_PASS_LAND,
    ZCM_MKT_PERF_BUDGET, ZCM_MKT_ARCH_STABILITY
};

enum zcm_market_state { ZCM_STATE_OPEN, ZCM_STATE_RESOLVED, ZCM_STATE_VOID };
enum zcm_risk_scope { ZCM_RISK_SUBJECT, ZCM_RISK_CHAPTER };

/* Book amounts are atomic units of 2^-20 credit or share. Quotes below use
 * whole credits and shares. IDs are zero-based indices owned by the book. */
struct zcm_market {
    uint64_t subject_id, chapter_id;
    enum zcm_market_kind kind;
    uint8_t outcome_count;
    double liquidity_b;
    uint64_t threshold_num, threshold_den;
    zcontract_tick_t deadline_tick, observed_tick;
    uint64_t evidence_digest;
    enum zcm_market_state state;
    uint8_t winning_outcome;
    uint64_t shares[ZCM_MAX_OUTCOMES];
    uint64_t escrow;
    long double volume;
};

struct zcm_trader {
    uint64_t balance, locked, resolved_count;
    double brier_sum, log_loss_sum;
    int64_t realized_pnl;
};

struct zcm_position {
    uint32_t market_id, trader_id;
    uint64_t shares[ZCM_MAX_OUTCOMES];
    int64_t net_cost;
};

struct zcm_forecast {
    uint32_t market_id, trader_id;
    double p[ZCM_MAX_OUTCOMES];
};

struct zcm_book {
    struct zcm_market *markets;
    struct zcm_trader *traders;
    struct zcm_position *positions;
    struct zcm_forecast *forecasts;
    uint32_t market_cap, trader_cap, position_cap, forecast_cap;
    uint32_t market_count, trader_count, position_count, forecast_count;
    uint64_t endowed, subsidy, reserve;
};

/* Failures preserve all caller storage. Inputs and outputs must be disjoint
 * except for the book and its registered arrays. Only the API writes the book
 * or its arrays. The caller provides synchronization and valid object extents. */
enum zcontract_err zcm_cost(const double *q, uint8_t k, double b, double *out);
enum zcontract_err zcm_probabilities(const double *q, uint8_t k, double b, double *out);
enum zcontract_err zcm_trade_cost(const double *q, uint8_t k, double b,
                                 uint8_t outcome, double delta_shares, double *out);
enum zcontract_err zcm_shares_for_budget(const double *q, uint8_t k, double b,
                                        uint8_t outcome, double max_cost, double *out);

enum zcontract_err zcm_book_init(struct zcm_book *book,
                                struct zcm_market *markets, uint32_t market_cap,
                                struct zcm_trader *traders, uint32_t trader_cap,
                                struct zcm_position *positions, uint32_t position_cap,
                                struct zcm_forecast *forecasts, uint32_t forecast_cap,
                                uint64_t subsidy);
enum zcontract_err zcm_register_trader(struct zcm_book *book, uint64_t endowed,
                                      uint32_t *trader_id);
enum zcontract_err zcm_create_market(struct zcm_book *book, uint64_t subject_id,
                                    uint64_t chapter_id, enum zcm_market_kind kind,
                                    uint8_t outcome_count, double liquidity_b,
                                    uint64_t threshold_num, uint64_t threshold_den,
                                    zcontract_tick_t deadline_tick, uint32_t *market_id);
enum zcontract_err zcm_trade(struct zcm_book *book, uint32_t market_id, uint32_t trader_id,
                             uint8_t outcome, int64_t delta_shares, int64_t *cost);
enum zcontract_err zcm_submit_forecast(struct zcm_book *book, uint32_t market_id,
                                       uint32_t trader_id, const double *p);
enum zcontract_err zcm_resolve_ratio(struct zcm_book *book, uint32_t market_id,
                                     uint64_t num, uint64_t den,
                                     zcontract_tick_t observed_tick, uint64_t evidence_digest);
enum zcontract_err zcm_resolve_outcome(struct zcm_book *book, uint32_t market_id,
                                       uint8_t winning_outcome, zcontract_tick_t observed_tick,
                                       uint64_t evidence_digest);
enum zcontract_err zcm_void_market(struct zcm_book *book, uint32_t market_id);
enum zcontract_err zcm_subject_risk(const struct zcm_book *book, enum zcm_risk_scope scope,
                                    uint64_t id, double *out);

#endif
