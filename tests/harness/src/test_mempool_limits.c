/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Tests for engine/services/mempool_limits.
 *
 * Every case builds a fresh `struct tx_mempool` with hand-crafted fake
 * transactions and drives the service synchronously.
 *
 * `tx_mempool_add_unchecked` rejects adds whose inputs are already present,
 * so every test tx gets a unique prevout derived from its index.
 */

#include "test/test_core.h"
#include "services/mempool_limits.h"
#include "validation/txmempool.h"
#include "event/event.h"
#include "platform/os_proc.h"
#include "util/hw_profile.h"
#include "util/mem_pressure.h"

#include <stdatomic.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ── Fake clock ─────────────────────────────────────────────── */

static _Atomic int64_t g_fake_now;

static int64_t mlt_fake_clock(void)
{
    return atomic_load(&g_fake_now);
}

/* ── Event observer ─────────────────────────────────────────── */

static _Atomic int g_ev_evict;
static _Atomic int g_ev_expire;

static void mlt_ev_observer(enum event_type type, uint32_t peer_id,
                             const void *payload, uint32_t payload_len,
                             void *ctx)
{
    (void)peer_id; (void)payload; (void)payload_len; (void)ctx;
    if (type == EV_MEMPOOL_EVICT)  atomic_fetch_add(&g_ev_evict,  1);
    if (type == EV_MEMPOOL_EXPIRE) atomic_fetch_add(&g_ev_expire, 1);
}

static void mlt_install_observer(void)
{
    event_clear_observers(EV_MEMPOOL_EVICT);
    event_clear_observers(EV_MEMPOOL_EXPIRE);
    atomic_store(&g_ev_evict,  0);
    atomic_store(&g_ev_expire, 0);
    event_observe(EV_MEMPOOL_EVICT,  mlt_ev_observer, NULL);
    event_observe(EV_MEMPOOL_EXPIRE, mlt_ev_observer, NULL);
}

/* ── Test tx builder ────────────────────────────────────────── */

/* Fill a transaction with `num_vin`/`num_vout` synthetic inputs
 * whose prevouts are unique by byte-prefix (taken from `seed`).
 * The fee+time are attached at the entry level. */
static void mlt_build_tx(struct transaction *tx, unsigned seed,
                         int num_vin, int num_vout, int64_t amount)
{
    transaction_init(tx);
    transaction_alloc(tx, num_vin, num_vout);
    for (int i = 0; i < num_vin; i++) {
        memset(tx->vin[i].prevout.hash.data, 0, 32);
        /* Encode seed + i into first 4 bytes so each prevout is unique. */
        tx->vin[i].prevout.hash.data[0] = (unsigned char)(seed & 0xFF);
        tx->vin[i].prevout.hash.data[1] = (unsigned char)((seed >> 8) & 0xFF);
        tx->vin[i].prevout.hash.data[2] = (unsigned char)((seed >> 16) & 0xFF);
        tx->vin[i].prevout.hash.data[3] = (unsigned char)(i & 0xFF);
        tx->vin[i].prevout.n = (uint32_t)i;
        tx->vin[i].sequence = 0xFFFFFFFF;
    }
    for (int i = 0; i < num_vout; i++) {
        tx->vout[i].value = amount;
    }
    tx->lock_time = 0;
    transaction_compute_hash(tx);
}

/* Add a tx with the given fee + timestamp. Returns tx_size on
 * success, 0 on failure. Frees the entry but leaves `tx`
 * ownership to the caller (it may need the hash for assertions). */
static size_t mlt_add(struct tx_mempool *pool, struct transaction *tx,
                      int64_t fee, int64_t time_unix)
{
    struct mempool_entry entry;
    mempool_entry_init(&entry, tx, fee, time_unix, 1e6, 100,
                       true, false, 0);
    bool ok = tx_mempool_add_unchecked(pool, &tx->hash, &entry);
    size_t sz = entry.tx_size;
    mempool_entry_free(&entry);
    return ok ? sz : 0;
}

/* ── Tests ──────────────────────────────────────────────────── */

int test_mempool_limits(void);

/* ── 1. defaults populate from env-aware config ────────── */
static int mlt_defaults_match_builtin(void)
{
    int failures = 0;
    printf("mempool_limits: config defaults... ");
    {
        unsetenv("ZCL_MEMPOOL_MAX_BYTES");
        struct mempool_limits_config cfg;
        mempool_limits_config_defaults(&cfg);
        /* Same formula as mempool_limits_config_defaults: the byte
         * cap falls back to this host's RAM-class default. */
        const int64_t class_default = mempool_limits_class_default_max_bytes(
            hw_profile_ram_class_of(hw_profile_ram_bytes()));
        bool ok = cfg.max_bytes      == class_default;
        ok = ok && cfg.max_tx_count  == MEMPOOL_LIMITS_DEFAULT_MAX_TX_COUNT;
        ok = ok && cfg.expiry_seconds == MEMPOOL_LIMITS_DEFAULT_EXPIRY_SEC;
        ok = ok && cfg.min_relay_fee_zat == MEMPOOL_LIMITS_DEFAULT_MIN_RELAY;
        ok = ok && cfg.tick_seconds  == MEMPOOL_LIMITS_DEFAULT_TICK_SEC;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── 2. env overrides ─────────────────────────────────── */
static int mlt_env_overrides_limits_config(void)
{
    int failures = 0;
    printf("mempool_limits: env override... ");
    {
        setenv("ZCL_MEMPOOL_MAX_BYTES",   "1048576",  1);
        setenv("ZCL_MEMPOOL_MAX_TXS",     "42",       1);
        setenv("ZCL_MEMPOOL_EXPIRY_SECONDS", "3600",  1);
        setenv("ZCL_MIN_RELAY_FEE_ZAT",   "500",      1);
        setenv("ZCL_MEMPOOL_LIMITS_TICK_SEC", "5",    1);
        struct mempool_limits_config cfg;
        mempool_limits_config_defaults(&cfg);
        bool ok = cfg.max_bytes        == 1048576;
        /* 1 MB is not any class's default, so a pass here proves
         * ZCL_MEMPOOL_MAX_BYTES beats every RAM class. */
        ok = ok && cfg.max_bytes
                != mempool_limits_class_default_max_bytes(HW_PROFILE_RAM_HIGH);
        ok = ok && cfg.max_bytes
                != mempool_limits_class_default_max_bytes(HW_PROFILE_RAM_MEDIUM);
        ok = ok && cfg.max_bytes
                != mempool_limits_class_default_max_bytes(HW_PROFILE_RAM_LOW);
        ok = ok && cfg.max_tx_count    == 42;
        ok = ok && cfg.expiry_seconds  == 3600;
        ok = ok && cfg.min_relay_fee_zat == 500;
        ok = ok && cfg.tick_seconds    == 5;
        unsetenv("ZCL_MEMPOOL_MAX_BYTES");
        unsetenv("ZCL_MEMPOOL_MAX_TXS");
        unsetenv("ZCL_MEMPOOL_EXPIRY_SECONDS");
        unsetenv("ZCL_MIN_RELAY_FEE_ZAT");
        unsetenv("ZCL_MEMPOOL_LIMITS_TICK_SEC");
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static bool mlt_set_config_env(const char *value)
{
    static const char *const names[] = {
        "ZCL_MEMPOOL_MAX_BYTES", "ZCL_MEMPOOL_MAX_TXS",
        "ZCL_MEMPOOL_EXPIRY_SECONDS", "ZCL_MIN_RELAY_FEE_ZAT",
        "ZCL_MEMPOOL_LIMITS_TICK_SEC",
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int rc = value ? setenv(names[i], value, 1) : unsetenv(names[i]);
        if (rc != 0) ok = false;
    }
    return ok;
}

static bool mlt_env_case(const char *value, int64_t wide, int tick)
{
    bool ok = mlt_set_config_env(value);
    struct mempool_limits_config cfg;
    errno = ERANGE; /* A stale conversion error must not reject valid digits. */
    mempool_limits_config_defaults(&cfg);
    if (!mlt_set_config_env(NULL)) ok = false;
    const int64_t bytes = mempool_limits_class_default_max_bytes(
        hw_profile_ram_class_of(hw_profile_ram_bytes()));
    if (cfg.max_bytes != (wide ? wide : bytes)) ok = false;
    if (cfg.max_tx_count != (wide ? wide : MEMPOOL_LIMITS_DEFAULT_MAX_TX_COUNT)) ok = false;
    if (cfg.expiry_seconds != (wide ? wide : MEMPOOL_LIMITS_DEFAULT_EXPIRY_SEC)) ok = false;
    if (cfg.min_relay_fee_zat != (wide ? wide : MEMPOOL_LIMITS_DEFAULT_MIN_RELAY)) ok = false;
    if (cfg.tick_seconds != (tick ? tick : MEMPOOL_LIMITS_DEFAULT_TICK_SEC)) ok = false;
    return ok;
}

static int mlt_env_rejects_invalid_decimals(void)
{
    static const char *const invalid[] = {
        NULL, "", "100MB", "300m", "500abc", " 1000", "\t1000",
        "+1000", "-100", "0", "000", "1000 ", "10+0", "1.5",
        "9223372036854775808", "99999999999999999999999",
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        bool ok = mlt_env_case(invalid[i], 0, 0);
        printf("mempool_limits: invalid decimal [%s]... %s\n",
               invalid[i] ? invalid[i] : "unset", ok ? "OK" : "FAIL");
        if (!ok) failures++;
    }
    return failures;
}

static int mlt_env_decimal_boundaries(void)
{
    char int_max[32];
    snprintf(int_max, sizeof(int_max), "%d", INT_MAX);
    bool ok = mlt_env_case("1", 1, 1);
    ok = mlt_env_case("001000", 1000, 1000) && ok;
    ok = mlt_env_case(int_max, INT_MAX, INT_MAX) && ok;
    ok = mlt_env_case("2147483648", INT64_C(2147483648), 0) && ok;
    ok = mlt_env_case("4294967297", INT64_C(4294967297), 0) && ok;
    ok = mlt_env_case("9223372036854775807", INT64_MAX, 0) && ok;
    printf("mempool_limits: decimal boundaries... %s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

/* ── 2b. class-default byte caps (pure anchors) ───────── */
static int mlt_class_defaults_anchor(void)
{
    int failures = 0;
    printf("mempool_limits: class default byte caps... ");
    {
        bool ok = mempool_limits_class_default_max_bytes(HW_PROFILE_RAM_HIGH)
                      == MEMPOOL_LIMITS_DEFAULT_MAX_BYTES;
        ok = ok && mempool_limits_class_default_max_bytes(HW_PROFILE_RAM_MEDIUM)
                      == (int64_t)(200LL * 1024 * 1024);
        ok = ok && mempool_limits_class_default_max_bytes(HW_PROFILE_RAM_LOW)
                      == (int64_t)(100LL * 1024 * 1024);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── 3. enforce: no-op when under caps ─────────────────── */
static int mlt_enforce_keeps_pool_under_caps(void)
{
    int failures = 0;
    printf("mempool_limits: enforce no-op when under caps... ");
    {
        struct tx_mempool pool;
        tx_mempool_init(&pool, 0);

        struct transaction tx[3];
        for (int i = 0; i < 3; i++) {
            mlt_build_tx(&tx[i], 0x100 + i, 1, 1, (int64_t)(i + 1) * COIN_VALUE);
            mlt_add(&pool, &tx[i], 1000, 1700000000);
        }
        mempool_limits_reset_stats();
        atomic_store(&g_ev_evict, 0);
        struct mempool_limits_config cfg = {0};
        cfg.max_bytes = 1000000;
        cfg.max_tx_count = 100;
        int evicted = mempool_limits_enforce(&pool, &cfg);
        bool ok = evicted == 0 && tx_mempool_size(&pool) == 3;
        ok = ok && atomic_load(&g_ev_evict) == 0;
        struct mempool_limits_stats st;
        mempool_limits_stats_snapshot(&st);
        ok = ok && st.enforce_calls == 1 && st.evicted_total == 0;

        for (int i = 0; i < 3; i++) transaction_free(&tx[i]);
        tx_mempool_free(&pool);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── 4. enforce: evicts lowest fee-per-byte first (count cap) ── */
static int mlt_enforce_drops_lowest_fee_per_byte(void)
{
    int failures = 0;
    printf("mempool_limits: evict lowest fee/byte first... ");
    {
        struct tx_mempool pool;
        tx_mempool_init(&pool, 0);

        /* Three txs, all ~same size, clearly ranked by fee:
         *   idx 0 fee=100   (worst)
         *   idx 1 fee=5000  (middle)
         *   idx 2 fee=10000 (best)
         * Cap = 2 → idx 0 must be evicted. */
        struct transaction tx[3];
        int64_t fees[3] = {100, 5000, 10000};
        for (int i = 0; i < 3; i++) {
            mlt_build_tx(&tx[i], 0x200 + i, 1, 1, COIN_VALUE);
            mlt_add(&pool, &tx[i], fees[i], 1700000000);
        }
        mempool_limits_reset_stats();
        atomic_store(&g_ev_evict, 0);

        struct mempool_limits_config cfg = {0};
        cfg.max_tx_count = 2;
        int evicted = mempool_limits_enforce(&pool, &cfg);

        bool ok = evicted == 1;
        ok = ok && tx_mempool_size(&pool) == 2;
        ok = ok && !tx_mempool_exists(&pool, &tx[0].hash);
        ok = ok && tx_mempool_exists(&pool, &tx[1].hash);
        ok = ok && tx_mempool_exists(&pool, &tx[2].hash);
        ok = ok && atomic_load(&g_ev_evict) == 1;

        for (int i = 0; i < 3; i++) transaction_free(&tx[i]);
        tx_mempool_free(&pool);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── 5. enforce: evicts by byte cap (count under limit) ─── */
static int mlt_enforce_drops_until_byte_cap(void)
{
    int failures = 0;
    printf("mempool_limits: evict by byte cap... ");
    {
        struct tx_mempool pool;
        tx_mempool_init(&pool, 0);

        struct transaction tx[4];
        size_t sizes[4] = {0};
        for (int i = 0; i < 4; i++) {
            mlt_build_tx(&tx[i], 0x300 + i, 1, 1, COIN_VALUE);
            sizes[i] = mlt_add(&pool, &tx[i], 1000, 1700000000);
        }
        /* Set byte cap below 4× but above 1×. Let one add get in
         * free, force enforce to drop ~half. All have the same fee
         * so the tie-breaker (earlier time) kicks in — but all
         * have the same time too, so order is implementation-defined
         * within the tie group. We only require: under-cap after,
         * at least one eviction. */
        uint64_t total = tx_mempool_total_size(&pool);
        struct mempool_limits_config cfg = {0};
        cfg.max_bytes = (int64_t)(total / 2);
        cfg.max_tx_count = 100;
        atomic_store(&g_ev_evict, 0);
        int evicted = mempool_limits_enforce(&pool, &cfg);

        bool ok = evicted > 0;
        ok = ok && (int64_t)tx_mempool_total_size(&pool) <= cfg.max_bytes;
        ok = ok && atomic_load(&g_ev_evict) == 1;
        (void)sizes; /* sizes unused in assertions — kept for debug */

        for (int i = 0; i < 4; i++) transaction_free(&tx[i]);
        tx_mempool_free(&pool);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── 6. enforce: fee/byte not fee alone ────────────────── */
static int mlt_enforce_prefers_fee_per_byte(void)
{
    int failures = 0;
    printf("mempool_limits: fee-per-byte beats raw fee... ");
    {
        struct tx_mempool pool;
        tx_mempool_init(&pool, 0);

        /* A huge tx (3 vin, 3 vout) with high absolute fee but
         * low fee-per-byte, vs a tiny tx (1 vin, 1 vout) with
         * lower absolute fee but higher fee-per-byte. With
         * count-cap = 1, the huge tx should be evicted. */
        struct transaction tx_huge, tx_tiny;
        mlt_build_tx(&tx_huge, 0x400, 3, 3, COIN_VALUE);
        mlt_build_tx(&tx_tiny, 0x401, 1, 1, COIN_VALUE);

        size_t size_huge = mlt_add(&pool, &tx_huge, 1500, 1700000000);
        size_t size_tiny = mlt_add(&pool, &tx_tiny,  800, 1700000000);

        /* Verify our assumption: size_huge > size_tiny, and
         * 1500/size_huge < 800/size_tiny so huge really is the
         * lower fee-per-byte one. */
        bool assumption = (size_huge > size_tiny) &&
            (1500LL * (int64_t)size_tiny < 800LL * (int64_t)size_huge);

        struct mempool_limits_config cfg = {0};
        cfg.max_tx_count = 1;
        int evicted = mempool_limits_enforce(&pool, &cfg);

        bool ok = assumption && evicted == 1;
        ok = ok && tx_mempool_size(&pool) == 1;
        ok = ok && !tx_mempool_exists(&pool, &tx_huge.hash);
        ok = ok && tx_mempool_exists(&pool, &tx_tiny.hash);

        transaction_free(&tx_huge);
        transaction_free(&tx_tiny);
        tx_mempool_free(&pool);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── 7. expire: sweeps old entries (injected clock) ────── */
static int mlt_expire_drops_stale_tx(void)
{
    int failures = 0;
    printf("mempool_limits: expiry sweep... ");
    {
        struct tx_mempool pool;
        tx_mempool_init(&pool, 0);

        atomic_store(&g_fake_now, 2000000000);
        mempool_limits_set_clock_fn(mlt_fake_clock);

        struct transaction old_tx, new_tx;
        mlt_build_tx(&old_tx, 0x500, 1, 1, COIN_VALUE);
        mlt_build_tx(&new_tx, 0x501, 1, 1, COIN_VALUE);
        /* old added at t-5000, new added at t-10 */
        mlt_add(&pool, &old_tx, 1000, 2000000000 - 5000);
        mlt_add(&pool, &new_tx, 1000, 2000000000 - 10);
        mempool_limits_reset_stats();
        atomic_store(&g_ev_expire, 0);

        struct mempool_limits_config cfg = {0};
        cfg.expiry_seconds = 1000;
        int expired = mempool_limits_expire(&pool, &cfg);

        bool ok = expired == 1;
        ok = ok && !tx_mempool_exists(&pool, &old_tx.hash);
        ok = ok && tx_mempool_exists(&pool, &new_tx.hash);
        ok = ok && atomic_load(&g_ev_expire) == 1;
        struct mempool_limits_stats st;
        mempool_limits_stats_snapshot(&st);
        ok = ok && st.expire_calls == 1 && st.expired_total == 1;

        mempool_limits_set_clock_fn(NULL);
        transaction_free(&old_tx);
        transaction_free(&new_tx);
        tx_mempool_free(&pool);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── 8. expire: no-op when empty ───────────────────────── */
static int mlt_expire_skips_empty_pool(void)
{
    int failures = 0;
    printf("mempool_limits: expire empty pool... ");
    {
        struct tx_mempool pool;
        tx_mempool_init(&pool, 0);
        struct mempool_limits_config cfg = {0};
        cfg.expiry_seconds = 60;
        int expired = mempool_limits_expire(&pool, &cfg);
        bool ok = expired == 0;
        tx_mempool_free(&pool);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── 9. min relay fee gate ─────────────────────────────── */
static int mlt_min_relay_fee_gates_tx(void)
{
    int failures = 0;
    printf("mempool_limits: min relay fee gate... ");
    {
        struct mempool_limits_config cfg = {0};
        cfg.min_relay_fee_zat = 1000;
        bool ok = true;
        ok = ok &&  mempool_limits_passes_min_relay(&cfg, 1000, 200).ok;
        ok = ok &&  mempool_limits_passes_min_relay(&cfg, 5000, 200).ok;
        ok = ok && !mempool_limits_passes_min_relay(&cfg,  999, 200).ok;
        ok = ok && !mempool_limits_passes_min_relay(&cfg, 1000,   0).ok;
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── 10. post-add hook auto-enforces ───────────────────── */
static int mlt_post_add_enforces_count_cap(void)
{
    int failures = 0;
    printf("mempool_limits: post-add hook enforces automatically... ");
    {
        struct tx_mempool pool;
        tx_mempool_init(&pool, 0);

        struct mempool_limits_config cfg = {0};
        cfg.max_tx_count = 2;
        cfg.tick_seconds = 3600; /* never tick during test */
        bool started = mempool_limits_start(&pool, &cfg).ok;
        atomic_store(&g_ev_evict, 0);

        /* Add 5 txs with strictly ascending fees — every add past
         * the second will fire the hook, which should evict until
         * the pool fits. End state: the 2 best-fee txs survive. */
        struct transaction tx[5];
        for (int i = 0; i < 5; i++) {
            mlt_build_tx(&tx[i], 0x600 + i, 1, 1, COIN_VALUE);
            mlt_add(&pool, &tx[i], 1000 * (int64_t)(i + 1), 1700000000);
        }
        bool ok = started;
        ok = ok && tx_mempool_size(&pool) == 2;
        /* The two best-fee survivors are idx 3 and idx 4. */
        ok = ok && tx_mempool_exists(&pool, &tx[3].hash);
        ok = ok && tx_mempool_exists(&pool, &tx[4].hash);
        ok = ok && atomic_load(&g_ev_evict) >= 1;

        mempool_limits_stop();
        for (int i = 0; i < 5; i++) transaction_free(&tx[i]);
        tx_mempool_free(&pool);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── 11. start/stop idempotent ─────────────────────────── */
static int mlt_start_stop_lifecycle(void)
{
    int failures = 0;
    printf("mempool_limits: start/stop lifecycle... ");
    {
        struct tx_mempool pool;
        tx_mempool_init(&pool, 0);

        struct mempool_limits_config cfg = {0};
        cfg.tick_seconds = 3600;

        bool r1 = mempool_limits_start(&pool, &cfg).ok;
        bool r2 = mempool_limits_start(&pool, &cfg).ok; /* already running */
        struct mempool_limits_stats st;
        mempool_limits_stats_snapshot(&st);
        bool running = st.running;
        mempool_limits_stop();
        mempool_limits_stop(); /* idempotent */
        mempool_limits_stats_snapshot(&st);
        bool stopped = !st.running;

        bool ok = r1 && !r2 && running && stopped;
        tx_mempool_free(&pool);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

#ifdef ZCL_TESTING
static int mlt_failed_start_does_not_shrink(void)
{
    int failures = 0;
    printf("mempool_limits: failed start leaves pressure sink inert... ");
    struct tx_mempool pool;
    tx_mempool_init(&pool, 0);
    struct transaction tx[3];
    bool added = true;
    for (int i = 0; i < 3; i++) {
        mlt_build_tx(&tx[i], 0x900 + i, 1, 1, COIN_VALUE);
        added = mlt_add(&pool, &tx[i], 1000 * (int64_t)(i + 1),
                        1700000000) > 0 && added;
    }
    struct mempool_limits_config cfg = {0};
    cfg.max_tx_count = 2;
    mempool_limits_fail_next_spawn_for_test();
    struct zcl_result result = mempool_limits_start(&pool, &cfg);
    struct os_proc_mem forced = {
        .rss_bytes = 100, .vsize_bytes = 100,
        .cgroup_current = 100, .cgroup_high = 100, .cgroup_max = 100,
        .sys_total_bytes = 100, .sys_avail_bytes = 0,
    };
    os_proc_mem_set_override(&forced);
    mem_pressure_poll_tick();
    bool ok = added && !result.ok && mem_pressure_current() >= MEM_HIGH &&
              tx_mempool_size(&pool) == 3;
    os_proc_mem_set_override(NULL);
    mempool_limits_stop();
    for (int i = 0; i < 3; i++) transaction_free(&tx[i]);
    tx_mempool_free(&pool);
    if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    return failures;
}
#endif

/* ── 12. stats counters reflect calls ──────────────────── */
static int mlt_stats_track_enforce_expire(void)
{
    int failures = 0;
    printf("mempool_limits: stats counters... ");
    {
        struct tx_mempool pool;
        tx_mempool_init(&pool, 0);
        mempool_limits_reset_stats();

        struct transaction tx[3];
        for (int i = 0; i < 3; i++) {
            mlt_build_tx(&tx[i], 0x700 + i, 1, 1, COIN_VALUE);
            mlt_add(&pool, &tx[i], 1000, 1700000000);
        }
        struct mempool_limits_config cfg = {0};
        cfg.max_tx_count = 1;
        (void)mempool_limits_enforce(&pool, &cfg);
        (void)mempool_limits_expire(&pool, &cfg);

        struct mempool_limits_stats st;
        mempool_limits_stats_snapshot(&st);
        bool ok = st.enforce_calls == 1;
        ok = ok && st.expire_calls  == 1;
        ok = ok && st.evicted_total == 2;
        ok = ok && st.last_enforce_evicted == 2;

        for (int i = 0; i < 3; i++) transaction_free(&tx[i]);
        tx_mempool_free(&pool);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

/* ── 13. fee/byte sort does NOT overflow at MoneyRange fees ──
 * The comparator cross-multiplies fee*size. Fees are chosen from the
 * measured size so feeA*size exceeds INT64_MAX while feeB*size does not;
 * with count-cap=1 the lower-fee B must still be evicted. Both fees stay
 * within MoneyRange (<= MAX_MONEY). */
static int mlt_enforce_survives_fee_overflow(void)
{
    int failures = 0;
    printf("mempool_limits: fee/byte no int64 overflow at MoneyRange... ");
    {
        struct tx_mempool pool;
        tx_mempool_init(&pool, 0);

        /* ~600 empty vouts → serialized size well above the ~4400
         * bytes needed for the overflow window to exist. */
        struct transaction tx_a, tx_b;
        mlt_build_tx(&tx_a, 0x800, 1, 600, COIN_VALUE);
        mlt_build_tx(&tx_b, 0x801, 1, 600, COIN_VALUE);

        /* Add cheaply first to measure the real serialized size,
         * then re-derive fees from it. Sizes are equal (identical
         * vin/vout shape), so measure once via a throwaway add. */
        size_t size_a = mlt_add(&pool, &tx_a, 1, 1700000000);
        bool sized = size_a >= 4400;
        /* Remove the throwaway so we can re-add with the real fee. */
        tx_mempool_remove(&pool, &tx_a.hash);

        int64_t feeA = (INT64_MAX / (int64_t)size_a) + 1; /* feeA*size overflows */
        int64_t feeB = (INT64_MAX / (int64_t)size_a) / 2; /* feeB*size positive */
        bool inrange = MoneyRange(feeA) && MoneyRange(feeB) && feeA > feeB;

        size_t ra = mlt_add(&pool, &tx_a, feeA, 1700000000);
        size_t rb = mlt_add(&pool, &tx_b, feeB, 1700000000);
        bool added = ra > 0 && rb > 0;

        mempool_limits_reset_stats();
        atomic_store(&g_ev_evict, 0);

        struct mempool_limits_config cfg = {0};
        cfg.max_tx_count = 1;
        int evicted = mempool_limits_enforce(&pool, &cfg);

        /* B (lower fee, equal size) is evicted; A survives. */
        bool ok = sized && inrange && added && evicted == 1;
        ok = ok && tx_mempool_size(&pool) == 1;
        ok = ok &&  tx_mempool_exists(&pool, &tx_a.hash);
        ok = ok && !tx_mempool_exists(&pool, &tx_b.hash);
        ok = ok && atomic_load(&g_ev_evict) == 1;

        transaction_free(&tx_a);
        transaction_free(&tx_b);
        tx_mempool_free(&pool);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }
    return failures;
}

static int mlt_expire_clock_boundaries(void)
{
    int failures = 0;
    printf("mempool_limits: expiry cutoff at int64 boundaries... ");
    struct tx_mempool pool;
    tx_mempool_init(&pool, 0);
    struct transaction tx;
    mlt_build_tx(&tx, 0x902, 1, 1, COIN_VALUE);
    bool ok = mlt_add(&pool, &tx, 1000, INT64_MIN) > 0;
    struct mempool_limits_config cfg = {0};
    cfg.expiry_seconds = INT64_MAX;
    mempool_limits_set_clock_fn(mlt_fake_clock);
    atomic_store(&g_fake_now, INT64_MIN);
    ok = mempool_limits_expire(&pool, &cfg) == 0 && ok;
    ok = tx_mempool_size(&pool) == 1 && ok;
    atomic_store(&g_fake_now, -2);
    ok = mempool_limits_expire(&pool, &cfg) == 0 && ok;
    ok = tx_mempool_size(&pool) == 1 && ok;
    /* At -1 the exact cutoff is INT64_MIN: equality must expire. */
    atomic_store(&g_fake_now, -1);
    ok = mempool_limits_expire(&pool, &cfg) == 1 && ok;
    ok = tx_mempool_size(&pool) == 0 && ok;
    ok = mlt_add(&pool, &tx, 1000, 1) > 0 && ok;
    atomic_store(&g_fake_now, INT64_MAX);
    ok = mempool_limits_expire(&pool, &cfg) == 0 && ok;
    ok = tx_mempool_size(&pool) == 1 && ok;
    cfg.expiry_seconds = INT64_MAX - 1;
    ok = mempool_limits_expire(&pool, &cfg) == 1 && ok;
    ok = tx_mempool_size(&pool) == 0 && ok;
    mempool_limits_set_clock_fn(NULL);
    transaction_free(&tx);
    tx_mempool_free(&pool);
    if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    return failures;
}

static bool mlt_seed_scrambled_pool(struct tx_mempool *pool,
                                    struct uint256 hashes[20])
{
    static const int64_t fees[20] = {
        100, 100, 900, 300, 1500, 200, 1800, 500, 1200, 400,
        1900, 700, 1100, 600, 1700, 800, 1400, 1000, 1600, 1300
    };
    static const int64_t times[20] = {
        200, 100, 150, 150, 150, 150, 150, 150, 150, 150,
        150, 150, 150, 150, 150, 150, 150, 150, 150, 150
    };
    bool ok = true;
    for (int i = 0; i < 20; i++) {
        struct transaction tx;
        mlt_build_tx(&tx, 0xa00u + (unsigned)i, 1, 1, COIN_VALUE);
        hashes[i] = tx.hash;
        ok = mlt_add(pool, &tx, fees[i], times[i]) > 0 && ok;
        transaction_free(&tx);
    }
    return ok;
}

static bool mlt_only_top5_remain(struct tx_mempool *pool,
                                 const struct uint256 hashes[20])
{
    static const int keep[5] = { 4, 6, 10, 14, 18 };
    for (int i = 0; i < 5; i++) {
        if (!tx_mempool_exists(pool, &hashes[keep[i]]))
            return false;
    }
    return tx_mempool_size(pool) == 5;
}

/* Regression: verify both the linear O(N) eviction path (<= 8 victims)
 * and the fallback qsort path (> 8 victims) evict exact lowest fee-per-byte
 * entries with earliest-time tie-breaking. */
static int mlt_enforce_linear_and_bulk_eviction(void)
{
    int failures = 0;
    printf("mempool_limits: linear and bulk eviction order... ");
    struct tx_mempool pool;
    tx_mempool_init(&pool, 0);
    struct uint256 hashes[20];
    bool ok = mlt_seed_scrambled_pool(&pool, hashes);
    struct mempool_limits_config cfg = {
        .max_bytes = 100 * 1024 * 1024, .max_tx_count = 19,
        .min_relay_fee_zat = 0, .expiry_seconds = 3600,
    };
    /* Evict 1 (linear path): tie-break drops earlier idx 1 (t=100), keeps idx 0 (t=200). */
    ok = mempool_limits_enforce(&pool, &cfg) == 1 && ok;
    ok = !tx_mempool_exists(&pool, &hashes[1]) &&
         tx_mempool_exists(&pool, &hashes[0]) && ok;
    /* Evict 2 more (linear path): drops idx 0 (fee=100,t=200) and idx 5 (fee=200). */
    cfg.max_tx_count = 17;
    ok = mempool_limits_enforce(&pool, &cfg) == 2 && ok;
    ok = tx_mempool_size(&pool) == 17 && ok;
    ok = !tx_mempool_exists(&pool, &hashes[0]) &&
         !tx_mempool_exists(&pool, &hashes[5]) &&
         tx_mempool_exists(&pool, &hashes[3]) && ok;
    /* Evict 12 more (crosses linear cap of 8 into qsort): keep top 5 fees. */
    cfg.max_tx_count = 5;
    ok = mempool_limits_enforce(&pool, &cfg) == 12 && ok;
    ok = mlt_only_top5_remain(&pool, hashes) && ok;
    tx_mempool_free(&pool);
    if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    return failures;
}

int test_mempool_limits(void)
{
    int failures = 0;
    mlt_install_observer();

    failures += mlt_defaults_match_builtin();
    failures += mlt_env_overrides_limits_config();
    failures += mlt_env_rejects_invalid_decimals();
    failures += mlt_env_decimal_boundaries();
    failures += mlt_class_defaults_anchor();
    failures += mlt_enforce_keeps_pool_under_caps();
    failures += mlt_enforce_drops_lowest_fee_per_byte();
    failures += mlt_enforce_drops_until_byte_cap();
    failures += mlt_enforce_prefers_fee_per_byte();
    failures += mlt_expire_drops_stale_tx();
    failures += mlt_expire_skips_empty_pool();
    failures += mlt_expire_clock_boundaries();
    failures += mlt_min_relay_fee_gates_tx();
    failures += mlt_post_add_enforces_count_cap();
    failures += mlt_start_stop_lifecycle();
#ifdef ZCL_TESTING
    failures += mlt_failed_start_does_not_shrink();
#endif
    failures += mlt_stats_track_enforce_expire();
    failures += mlt_enforce_survives_fee_overflow();
    failures += mlt_enforce_linear_and_bulk_eviction();

    event_clear_observers(EV_MEMPOOL_EVICT);
    event_clear_observers(EV_MEMPOOL_EXPIRE);
    return failures;
}
