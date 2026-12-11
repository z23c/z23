/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: verify network lab determinism, policy invariants, and record parity. */
#include "test/test_core.h"

#include "net_perf_lab.h"
#include "json/json.h"
#include "platform/clock.h"
#include "sha3/sha3.h"

#include <string.h>

static int test_scheduler_policies(void)
{
    int failures = 0;
    TEST_CASE("seeded scheduler comparison preserves reliable stream bytes") {
        struct net_lab_sched_config config = net_lab_sched_defaults(true);
        struct net_lab_sched_row rows[NET_LAB_SCHEDULERS], repeat[NET_LAB_SCHEDULERS];
        ASSERT(net_lab_schedule(23, &config, rows));
        ASSERT(net_lab_schedule(23, &config, repeat));
        ASSERT_EQ(memcmp(rows, repeat, sizeof(rows)), 0);
        ASSERT(net_lab_schedule(24, &config, repeat));
        ASSERT(memcmp(rows, repeat, sizeof(rows)) != 0);

        const struct net_lab_sched_row *rr = &rows[NET_LAB_FRAME_RR];
        const struct net_lab_sched_row *drr = &rows[NET_LAB_BYTE_DRR];
        const struct net_lab_sched_row *paced = &rows[NET_LAB_BYTE_DRR_CODEL];
        ASSERT(drr->bulk_jain_ppm > rr->bulk_jain_ppm + 200000u);
        ASSERT(paced->bulk_jain_ppm >= 980000u);
        ASSERT(paced->peak_queue_bytes < drr->peak_queue_bytes);
        ASSERT(paced->peak_sender_backlog_bytes > 0);
        ASSERT(paced->peak_total_backlog_bytes >= paced->peak_sender_backlog_bytes);
        ASSERT(paced->interactive_p95_us < drr->interactive_p95_us);
        ASSERT(paced->interactive_p99_us < drr->interactive_p99_us);
        ASSERT(paced->rpc_p95_us < drr->rpc_p95_us);
        ASSERT(paced->rpc_p99_us < drr->rpc_p99_us);
        ASSERT(paced->codel_signals > 0);
        ASSERT(paced->utilization_ppm >= 980000u);

        /* Keep the original lossless bounds for arrivals after the initial
         * detection interval and the drain of already admitted bulk. */
        config.loss_ppm = 0;
        config.latency_warmup_us = 200000;
        ASSERT(net_lab_schedule(23, &config, rows));
        ASSERT(paced->codel_signals > 0);
        ASSERT(paced->interactive_p99_us > 0 && paced->rpc_p99_us > 0);
        ASSERT(paced->interactive_p99_us <= config.rtt_us / 2u + config.jitter_us + 1100u);
        ASSERT(paced->rpc_p99_us <= config.rtt_us / 2u + config.jitter_us + 1200u);
    } TEST_END;
    return failures;
}

static int test_scheduler_before_signal(void)
{
    int failures = 0;
    TEST_CASE("CoDel and plain DRR produce identical results before a signal") {
        struct net_lab_sched_config config = net_lab_sched_defaults(true);
        struct net_lab_sched_row rows[NET_LAB_SCHEDULERS];
        config.duration_us = 50000;
        config.loss_ppm = 0;
        ASSERT(net_lab_schedule(23, &config, rows));
        const struct net_lab_sched_row *drr = &rows[NET_LAB_BYTE_DRR];
        const struct net_lab_sched_row *codel = &rows[NET_LAB_BYTE_DRR_CODEL];
        ASSERT(drr->offered_bytes > NET_LAB_KIB);
        ASSERT_EQ(codel->codel_signals, 0u);
        ASSERT_EQ(memcmp(codel, drr, sizeof(*drr)), 0);
    } TEST_END;
    return failures;
}

static int test_scheduler_loss(void)
{
    int failures = 0;
    TEST_CASE("all scheduler policies drain the same trace with or without loss") {
        struct net_lab_sched_config config = net_lab_sched_defaults(true);
        struct net_lab_sched_row rows[NET_LAB_SCHEDULERS];
        const unsigned losses[] = {0, 10000, NET_LAB_PPM};
        uint64_t offered = 0;
        for (size_t l = 0; l < sizeof(losses) / sizeof(losses[0]); l++) {
            config.loss_ppm = losses[l];
            ASSERT(net_lab_schedule(0, &config, rows));
            if (!l)
                offered = rows[0].offered_bytes;
            for (unsigned i = 0; i < NET_LAB_SCHEDULERS; i++) {
                ASSERT_EQ(rows[i].offered_bytes, offered);
                ASSERT_EQ(rows[i].delivered_bytes, offered);
                ASSERT_EQ(rows[i].retransmitted_bytes, rows[0].retransmitted_bytes);
            }
            if (l == 0)
                ASSERT_EQ(rows[0].retransmitted_bytes, 0u);
            if (l == 2)
                ASSERT_EQ(rows[0].retransmitted_bytes, offered);
        }
    } TEST_END;
    return failures;
}

static int test_receiver_windows(void)
{
    int failures = 0;
    TEST_CASE("tuned receiver reaches WAN capacity and reclaims idle grants") {
        struct net_lab_bdp_row rows[NET_LAB_BDP_SCENARIOS][NET_LAB_WINDOW_POLICIES];
        struct net_lab_bdp_row repeat[NET_LAB_BDP_SCENARIOS][NET_LAB_WINDOW_POLICIES];
        ASSERT(net_lab_bdp(rows));
        ASSERT(net_lab_bdp(repeat));
        ASSERT_EQ(memcmp(rows, repeat, sizeof(rows)), 0);

        for (unsigned s = 0; s < NET_LAB_BDP_SCENARIOS; s++) {
            const struct net_lab_bdp_row *fixed = &rows[s][NET_LAB_FIXED_256K];
            const struct net_lab_bdp_row *stepped = &rows[s][NET_LAB_STEP_2M_4M];
            const struct net_lab_bdp_row *tuned = &rows[s][NET_LAB_BDP_AUTOTUNE];
            ASSERT(tuned->utilization_ppm >= stepped->utilization_ppm);
            ASSERT(tuned->utilization_ppm > fixed->utilization_ppm);
            ASSERT(tuned->post_idle_reserved_bytes * 4 <= stepped->post_idle_reserved_bytes);
            ASSERT_EQ(tuned->time_to_90_us > 0, tuned->utilization_ppm >= 900000u);
        }
    } TEST_END;
    return failures;
}

static int test_receiver_cleanup(void)
{
    int failures = 0;
    TEST_CASE("real mesh budget accounts for all windows and releases every lease") {
        struct net_lab_bdp_row rows[NET_LAB_BDP_SCENARIOS][NET_LAB_WINDOW_POLICIES];
        ASSERT(net_lab_bdp(rows));
        for (unsigned s = 0; s < NET_LAB_BDP_SCENARIOS; s++) {
            for (unsigned p = 0; p < NET_LAB_WINDOW_POLICIES; p++) {
                const struct net_lab_bdp_row *row = &rows[s][p];
                ASSERT_EQ(row->active_leases, 0u);
                ASSERT(row->peak_reserved_bytes <= 64u * NET_LAB_MIB);
                ASSERT(row->post_idle_reserved_bytes <= row->peak_reserved_bytes);
            }
        }
        ASSERT_EQ(rows[3][NET_LAB_BDP_AUTOTUNE].peak_reserved_bytes, 64u * NET_LAB_MIB);
        ASSERT_EQ(rows[3][NET_LAB_BDP_AUTOTUNE].post_idle_reserved_bytes, 8u * NET_LAB_MIB);
    } TEST_END;
    return failures;
}

static int test_record_geometry(void)
{
    int failures = 0;
    TEST_CASE("Noise and candidate AEAD records recover exact plaintext and reject tampered tags") {
        const unsigned payloads[] = {1535, 4096, 16384, 32768, 65280};
        const unsigned records[] = {43, 16, 4, 2, 2};
        struct net_lab_crypto_row rows[NET_LAB_CRYPTO_ROWS];
        ASSERT(net_lab_crypto(4, false, rows));
        for (unsigned i = 0; i < NET_LAB_CRYPTO_ROWS; i++) {
            ASSERT_EQ(rows[i].payload_bytes, payloads[i]);
            ASSERT_EQ(rows[i].records_per_frame, records[i]);
            ASSERT_EQ(rows[i].overhead_bytes_per_frame, 20u * records[i]);
            ASSERT_EQ(rows[i].verified_iterations, 4u);
        }
    } TEST_END;
    return failures;
}

struct timing_fixture {
    int64_t start, end;
    const clock_iface_t *previous;
};

static int64_t benchmark_monotonic(void *self)
{
    struct timing_fixture *fixture = self;
    int64_t sample = fixture->start;
    fixture->start = fixture->end;
    return sample;
}

static int64_t benchmark_wall(void *self)
{
    const struct timing_fixture *fixture = self;
    return fixture->previous->now_wall_ms(fixture->previous->self);
}

static int test_crypto_timing(void)
{
    int failures = 0;
    TEST_CASE("crypto timing rejects failed and non-advancing monotonic readings") {
        const int64_t samples[][2] = {{0, 25}, {25, 0}, {25, 25}, {25, 24}};
        struct net_lab_crypto_row rows[NET_LAB_CRYPTO_ROWS];
        for (size_t i = 0; i < sizeof(samples) / sizeof(samples[0]); i++) {
            struct timing_fixture fixture = {samples[i][0], samples[i][1], clock_default()};
            const clock_iface_t clock = {benchmark_monotonic, benchmark_wall, &fixture};
            clock_set_default(&clock);
            bool accepted = net_lab_crypto(1, true, rows);
            clock_set_default(fixture.previous);
            ASSERT(!accepted);
            struct net_lab_aead_row aead[NET_LAB_AEAD_ROWS];
            fixture.start = samples[i][0];
            fixture.end = samples[i][1];
            clock_set_default(&clock);
            accepted = net_lab_aead(1, true, aead);
            clock_set_default(fixture.previous);
            ASSERT(!accepted);
        }
    } TEST_END;
    return failures;
}

static bool read_aead_json(struct json_value *doc, const struct net_lab_aead_row *rows)
{
    FILE *capture = tmpfile();
    if (!capture)
        return false;
    net_lab_aead_json(capture, rows);
    char text[8192];
    bool ok = fseek(capture, 0, SEEK_SET) == 0;
    if (ok) {
        size_t n = fread(text, 1, sizeof(text), capture);
        ok = feof(capture) && !ferror(capture) && json_read(doc, text, n);
    }
    fclose(capture);
    return ok;
}

static bool json_string_is(const struct json_value *row, const char *key, const char *expected)
{
    const struct json_value *value = json_get(row, key);
    if (!expected)
        return value && value->type == JSON_NULL;
    return value && value->type == JSON_STR && strcmp(json_get_str(value), expected) == 0;
}

static bool json_metric_is(const struct json_value *row, const char *key, double expected,
                           enum json_type type)
{
    const struct json_value *value = json_get(row, key);
    return value && value->type == type &&
        (type == JSON_NULL || json_get_real(value) == expected);
}

static bool aead_json_row_matches(const struct json_value *json, const struct net_lab_aead_row *row)
{
    return json && json->type == JSON_OBJ
        && json_string_is(json, "suite", row->suite)
        && json_string_is(json, "security_margin", row->security_margin)
        && json_string_is(json, "keccak_execution_backend", row->keccak_execution_backend)
        && json_metric_is(json, "payload_bytes", row->payload_bytes, JSON_INT)
        && json_metric_is(json, "rounds", row->rounds, JSON_INT)
        && json_metric_is(json, "records_per_payload", row->records_per_payload, JSON_INT)
        && json_metric_is(json, "wire_overhead_bytes", row->wire_overhead_bytes, JSON_INT)
        && json_metric_is(json, "seal_mib_s", 0, JSON_REAL)
        && json_metric_is(json, "open_mib_s", 0, JSON_REAL)
        && json_metric_is(json, "cycles_per_byte_seal", 0, JSON_NULL)
        && json_metric_is(json, "cycles_per_byte_open", 0, JSON_NULL);
}

static int test_aead_suites(void)
{
    int failures = 0;
    struct json_value doc = {0};
    TEST_CASE("AEAD suites round-trip and reject ciphertext and tag flips with known geometry") {
        const unsigned payloads[] = {64, 1200, 16383, 65280};
        const unsigned hash_records[] = {1, 1, 4, 16};
        const struct {
            const char *name, *margin;
            unsigned rounds, overhead;
        } suites[] = {
            {"chacha20_poly1305", "baseline", 20, 16},
            {"shake256_wrap", "full-round", 24, 64},
            {"turboshake256_wrap", "reduced-round", 12, 64},
            {"shake256_dgram_aead", "full-round", 24, 24},
            {"turboshake256_dgram_aead", "reduced-round", 12, 24},
        };
        struct net_lab_aead_row rows[NET_LAB_AEAD_ROWS];
        ASSERT(net_lab_aead(1, false, rows));
        ASSERT(read_aead_json(&doc, rows));
        ASSERT_EQ(doc.type, JSON_ARR);
        ASSERT_EQ(json_size(&doc), NET_LAB_AEAD_ROWS);
        for (unsigned s = 0; s < NET_LAB_AEAD_SUITES; s++) {
            for (unsigned p = 0; p < NET_LAB_AEAD_PAYLOADS; p++) {
                unsigned i = s * NET_LAB_AEAD_PAYLOADS + p;
                const struct net_lab_aead_row *row = &rows[i];
                unsigned records = s ? hash_records[p] : 1u;
                ASSERT_EQ(strcmp(row->suite, suites[s].name), 0);
                ASSERT_EQ(strcmp(row->security_margin, suites[s].margin), 0);
                ASSERT_EQ(row->rounds, suites[s].rounds);
                ASSERT_EQ(row->payload_bytes, payloads[p]);
                ASSERT_EQ(row->records_per_payload, records);
                ASSERT_EQ(row->wire_overhead_bytes, records * suites[s].overhead);
                ASSERT(aead_json_row_matches(json_at(&doc, i), row));
                ASSERT(json_string_is(json_at(&doc, i), "keccak_backend",
                                      s ? keccak_simd_active_backend() : NULL));
                const char *backend = s ? "scalar" : NULL;
                if (s > 1 && strcmp(keccak_simd_active_backend(), "armsha3-x2") == 0)
                    backend = "armsha3-x2";
                ASSERT(json_string_is(json_at(&doc, i), "keccak_execution_backend", backend));
            }
        }
    } TEST_END;
    json_free(&doc);
    return failures;
}

int test_net_perf_lab(void)
{
    return test_scheduler_policies() + test_scheduler_before_signal() + test_scheduler_loss()
           + test_receiver_windows() + test_receiver_cleanup() + test_record_geometry()
           + test_crypto_timing() + test_aead_suites();
}
