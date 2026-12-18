/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zcodemkt/zcodemkt.h>

#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define ONE ZCM_UNITS_PER_CREDIT
#define OK(call) assert((call) == ZCONTRACT_OK)

struct fixture {
    struct zcm_book book;
    struct zcm_market markets[4];
    struct zcm_trader traders[3];
    struct zcm_position positions[8];
    struct zcm_forecast forecasts[20];
    int64_t cost;
    uint32_t id;
    double risk;
};

static void near(double got, double want, double epsilon)
{
    assert(fabs(got - want) <= epsilon);
}

static void test_quotes(void)
{
    double q[] = {0, 0, 0}, p[3], cost, reverse, shares;
    OK(zcm_cost(q, 3, 2, &cost));
    near(cost, 2 * log(3), 1e-14);
    OK(zcm_probabilities(q, 3, 2, p));
    near(p[0] + p[1] + p[2], 1, 1e-12);
    near(p[2], 1.0 / 3, 1e-15);
    OK(zcm_trade_cost(q, 3, 2, 1, 4, &cost));
    near(cost, 2 * log((2 + exp(2)) / 3), 1e-14);
    q[1] = 4;
    OK(zcm_trade_cost(q, 3, 2, 1, -4, &reverse));
    near(reverse, -cost, 1e-14);
    OK(zcm_shares_for_budget(q, 3, 2, 2, 0.123, &shares));
    assert(shares > 0);
    OK(zcm_trade_cost(q, 3, 2, 2, shares, &cost));
    near(cost, 0.123, 1e-14);
    assert(cost <= 0.123);
    OK(zcm_trade_cost(q, 3, 2, 2, nextafter(shares, INFINITY), &cost));
    assert(cost > 0.123);
}

static void test_extremes(void)
{
    double q[] = {DBL_MAX, -DBL_MAX, 0}, p[3], cost;
    OK(zcm_cost(q, 3, DBL_TRUE_MIN, &cost));
    assert(cost == DBL_MAX);
    OK(zcm_cost(q, 3, DBL_MAX, &cost));
    assert(cost == DBL_MAX);
    OK(zcm_probabilities(q, 3, DBL_TRUE_MIN, p));
    for (uint8_t i = 0; i < 3; ++i)
        assert(p[i] > 0 && p[i] < 1);
    near(p[0] + p[1] + p[2], 1, 1e-12);
    OK(zcm_probabilities(q, 3, DBL_MAX, p));
    near(p[2] / p[0], exp(-1), 1e-15);
    OK(zcm_trade_cost(q, 3, DBL_TRUE_MIN, 0, 1, &cost));
    assert(cost == 1);
    q[1] = DBL_MAX;
    OK(zcm_trade_cost(q, 3, DBL_MAX, 1, 1e-100, &cost));
    near(cost / 1e-100, 1 / (2 + exp(-1)), 1e-15);
    OK(zcm_trade_cost(q, 2, 1e-10, 0, -1, &cost));
    near(cost / 1e-10, -log(2), 1e-15);
    const double extreme[] = {0, -1000};
    OK(zcm_trade_cost(extreme, 2, DBL_TRUE_MIN, 1, 1100, &cost));
    assert(cost == 100);
    OK(zcm_cost((double[]){0, -100}, 2, 1, &cost));
    near(cost / exp(-100), 1, 1e-14);
}

static void test_quote_rejections(void)
{
    double q[] = {1, 2, 3}, original[3];
    memcpy(original, q, sizeof q);
    assert(zcm_cost(q, 2, 1, q + 1) != ZCONTRACT_OK);
    assert(zcm_probabilities(q, 2, 1, q + 1) != ZCONTRACT_OK);
    assert(zcm_trade_cost(q, 2, 1, 0, 1, q + 1) != ZCONTRACT_OK);
    assert(zcm_shares_for_budget(q, 2, 1, 0, 1, q + 1) != ZCONTRACT_OK);
    assert(memcmp(q, original, sizeof q) == 0);
    const double invalid[] = {0, -1, NAN, INFINITY};
    for (size_t i = 0; i < sizeof invalid / sizeof *invalid; ++i)
        assert(zcm_cost(q, 2, invalid[i], q + 2) != ZCONTRACT_OK);
    assert(zcm_cost(q, 1, 1, q + 2) != ZCONTRACT_OK);
    assert(zcm_trade_cost(q, 2, 1, 2, 1, q + 2) != ZCONTRACT_OK);
    assert(zcm_trade_cost(q, 2, 1, 0, NAN, q + 2) != ZCONTRACT_OK);
    assert(zcm_shares_for_budget(q, 2, 1, 0, INFINITY, q + 2) != ZCONTRACT_OK);
    assert(memcmp(q, original, sizeof q) == 0);
    q[0] = INFINITY;
    assert(zcm_cost(q, 2, 1, q + 2) != ZCONTRACT_OK);
    assert(memcmp(q + 1, original + 1, 2 * sizeof *q) == 0);
}

static void conserve(const struct zcm_book *book)
{
    uint64_t total = book->reserve;
    for (uint32_t i = 0; i < book->trader_count; ++i) {
        assert(book->traders[i].locked <= book->traders[i].balance);
        total += book->traders[i].balance;
    }
    for (uint32_t i = 0; i < book->market_count; ++i) {
        const struct zcm_market *market = &book->markets[i];
        if (market->state == ZCM_STATE_OPEN) {
            for (uint8_t j = 0; j < market->outcome_count; ++j)
                assert(market->escrow >= market->shares[j]);
            total += market->escrow;
        } else {
            assert(market->escrow == 0);
        }
    }
    assert(total == book->endowed + book->subsidy);
}

#define STEP(fixture, call) do { OK(call); conserve(&(fixture)->book); } while (0)
#define REJECT(fixture, call) do {                         \
    unsigned char before[sizeof *(fixture)];              \
    memcpy(before, (fixture), sizeof before);             \
    assert((call) != ZCONTRACT_OK);                        \
    assert(memcmp(before, (fixture), sizeof before) == 0); \
} while (0)

static void open_fixture(struct fixture *f)
{
    struct zcm_book *b = &f->book;
    REJECT(f, zcm_book_init(b, (struct zcm_market *)b, 1, f->traders, 3,
                            f->positions, 8, f->forecasts, 20, 40 * ONE));
    STEP(f, zcm_book_init(b, f->markets, 4, f->traders, 3, f->positions, 8,
                         f->forecasts, 20, 40 * ONE));
    for (uint32_t i = 0; i < 3; ++i) {
        STEP(f, zcm_register_trader(b, i == 2 ? 0 : 20 * ONE, &f->id));
        assert(f->id == i);
    }
    STEP(f, zcm_create_market(b, 12, 16, ZCM_MKT_LINE_SURVIVAL, 2, 2,
                             UINT64_MAX - 2, UINT64_MAX - 1, 30, &f->id));
    STEP(f, zcm_create_market(b, 13, 16, ZCM_MKT_FIRST_PASS_LAND, 2, 3, 0, 1, 30, &f->id));
    STEP(f, zcm_create_market(b, 12, 17, ZCM_MKT_ARCH_STABILITY, 3, 1, 0, 1, 30, &f->id));
}

static void rejected_book_calls(struct fixture *f)
{
    struct zcm_book *b = &f->book;
    REJECT(f, zcm_create_market(b, 12, 16, ZCM_MKT_PERF_BUDGET, 2, NAN, 1, 2, 30, &f->id));
    REJECT(f, zcm_create_market(b, 12, 16, ZCM_MKT_PERF_BUDGET, 2, 0, 1, 2, 30, &f->id));
    REJECT(f, zcm_trade(b, 0, 2, 1, ONE, &f->cost));
    REJECT(f, zcm_trade(b, 0, 0, 1, -(int64_t)ONE, &f->cost));
    REJECT(f, zcm_trade(b, 0, 0, 1, INT64_MIN, &f->cost));
    REJECT(f, zcm_trade(b, 0, 0, 2, ONE, &f->cost));
    REJECT(f, zcm_trade(b, 0, 3, 1, ONE, &f->cost));
    REJECT(f, zcm_trade(b, 4, 0, 1, ONE, &f->cost));
    REJECT(f, zcm_trade(b, 0, 0, 1, ONE, &f->traders[0].realized_pnl));
    REJECT(f, zcm_submit_forecast(b, 0, 0, f->forecasts[19].p));
    REJECT(f, zcm_submit_forecast(b, 0, 0, (double[]){NAN, 0}));
    REJECT(f, zcm_submit_forecast(b, 0, 0, (double[]){0.3, 0.6}));
    REJECT(f, zcm_resolve_ratio(b, 0, 1, 0, 28, 123));
    REJECT(f, zcm_resolve_ratio(b, 1, 1, 1, 28, 123));
    REJECT(f, zcm_resolve_outcome(b, 0, 2, 28, 123));
    REJECT(f, zcm_resolve_outcome(b, 0, 1, 31, 123));
    REJECT(f, zcm_resolve_outcome(b, 0, 1, 28, 0));
    REJECT(f, zcm_subject_risk(b, ZCM_RISK_SUBJECT, 99, &f->risk));
    REJECT(f, zcm_subject_risk(b, ZCM_RISK_SUBJECT, 12, &f->markets[0].liquidity_b));
}

static void add_void_trades(struct fixture *f)
{
    struct zcm_book *b = &f->book;
    uint64_t alice = f->traders[0].balance, bob = f->traders[1].balance;
    uint64_t house = b->reserve + f->markets[2].escrow;
    STEP(f, zcm_trade(b, 2, 0, 1, 2 * ONE, &f->cost));
    STEP(f, zcm_trade(b, 2, 1, 1, 12 * ONE, &f->cost));
    STEP(f, zcm_trade(b, 2, 0, 1, -2 * (int64_t)ONE, &f->cost));
    assert(f->cost < 0 && f->traders[0].locked > 0);
    assert(f->traders[0].balance > alice);
    STEP(f, zcm_void_market(b, 2));
    assert(f->traders[0].balance == alice && f->traders[0].locked == 0);
    assert(f->traders[1].balance == bob && f->traders[1].locked == 0);
    assert(b->reserve == house);
    assert(f->traders[0].resolved_count == 0 && f->traders[1].resolved_count == 0);
    REJECT(f, zcm_void_market(b, 2));
    REJECT(f, zcm_resolve_outcome(b, 2, 1, 30, 125));
}

static void resolve_fixture(struct fixture *f)
{
    struct zcm_book *b = &f->book;
    STEP(f, zcm_trade(b, 0, 0, 1, 2 * ONE, &f->cost));
    int64_t alice_charge = f->cost;
    STEP(f, zcm_trade(b, 1, 1, 0, ONE, &f->cost));
    int64_t bob_charge = f->cost;
    STEP(f, zcm_submit_forecast(b, 0, 2, (double[]){0.25, 0.75}));
    STEP(f, zcm_submit_forecast(b, 1, 2, (double[]){0, 1}));
    add_void_trades(f);
    OK(zcm_subject_risk(b, ZCM_RISK_CHAPTER, 16, &f->risk));
    double p_fail_a = 1 / (1 + exp(1)), p_fail_b = 1 / (1 + exp(-1.0 / 3));
    near(f->risk, (p_fail_a + p_fail_b) / 2, 1e-12);
    OK(zcm_subject_risk(b, ZCM_RISK_SUBJECT, 12, &f->risk));
    near(f->risk, p_fail_a, 1e-12);
    STEP(f, zcm_resolve_ratio(b, 0, UINT64_MAX - 1, UINT64_MAX, 30, 123));
    STEP(f, zcm_resolve_outcome(b, 1, 0, 29, 124));
    assert(f->markets[0].winning_outcome == 1 && f->markets[0].evidence_digest == 123);
    assert(f->traders[0].realized_pnl == 2 * (int64_t)ONE - alice_charge);
    assert(f->traders[1].realized_pnl == (int64_t)ONE - bob_charge);
    assert(f->traders[0].resolved_count == 1 && f->traders[1].resolved_count == 1);
    assert(f->traders[2].resolved_count == 2 && f->traders[2].balance == 0);
    near(f->traders[2].brier_sum, 2.125, 1e-14);
    near(f->traders[2].log_loss_sum, -log(0.75) - log(1e-6), 1e-14);
    REJECT(f, zcm_resolve_outcome(b, 0, 1, 30, 123));
    REJECT(f, zcm_trade(b, 0, 0, 1, ONE, &f->cost));
    REJECT(f, zcm_subject_risk(b, ZCM_RISK_CHAPTER, 16, &f->risk));
}

static void hash_word(struct zcontract_digest *digest, uint64_t value)
{
    unsigned char bytes[8];
    for (uint8_t i = 0; i < 8; ++i)
        bytes[i] = (unsigned char)(value >> (i * 8));
    OK(zcontract_digest_update(digest, bytes, sizeof bytes));
}

static void test_ratio_boundary(void)
{
    struct fixture f = {0};
    struct zcm_book *b = &f.book;
    open_fixture(&f);
    STEP(&f, zcm_create_market(b, 14, 16, ZCM_MKT_PERF_BUDGET, 2, 1,
                              UINT64_MAX - 1, UINT64_MAX, 30, &f.id));
    STEP(&f, zcm_resolve_ratio(b, f.id, UINT64_MAX - 2, UINT64_MAX - 1, 30, 126));
    assert(f.markets[f.id].winning_outcome == 0);
    STEP(&f, zcm_resolve_ratio(b, 0, UINT64_MAX - 2, UINT64_MAX - 1, 30, 127));
    assert(f.markets[0].winning_outcome == 1);
}

static uint64_t score_word(double value)
{
    return (uint64_t)llround(value * 1e9);
}

/* Encode fields explicitly so native padding and last-bit math variation
 * do not change the scenario fingerprint. */
static uint64_t fingerprint(const struct fixture *f)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    hash_word(&digest, f->book.reserve);
    hash_word(&digest, score_word(f->risk));
    for (uint32_t i = 0; i < f->book.market_count; ++i) {
        const struct zcm_market *market = &f->markets[i];
        hash_word(&digest, market->state);
        hash_word(&digest, market->winning_outcome);
        hash_word(&digest, market->observed_tick);
        hash_word(&digest, market->evidence_digest);
    }
    for (uint32_t i = 0; i < f->book.trader_count; ++i) {
        const struct zcm_trader *trader = &f->traders[i];
        hash_word(&digest, trader->balance);
        hash_word(&digest, trader->locked);
        hash_word(&digest, (uint64_t)trader->realized_pnl);
        hash_word(&digest, trader->resolved_count);
        hash_word(&digest, score_word(trader->brier_sum));
        hash_word(&digest, score_word(trader->log_loss_sum));
    }
    return zcontract_digest_finish(&digest);
}

int main(void)
{
    test_quotes();
    test_extremes();
    test_quote_rejections();
    test_ratio_boundary();
    struct fixture scenario = {0};
    open_fixture(&scenario);
    rejected_book_calls(&scenario);
    resolve_fixture(&scenario);
    uint64_t digest = fingerprint(&scenario);
    assert(digest == UINT64_C(0x4f71e085af258aed));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
