/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: command-line options and reports for the network performance lab. */
#include "net_perf_lab.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum lab_suite { SUITE_ALL, SUITE_CRYPTO, SUITE_SCHED, SUITE_BDP };

struct options {
    enum lab_suite suite;
    uint64_t seed;
    struct net_lab_sched_config scheduler;
    bool json;
    bool quick;
};

static const char *const scheduler_names[] = {"frame_rr", "byte_drr", "byte_drr_codel"};
static const char *const window_names[] = {"fixed_256k", "step_2m_4m", "bdp_autotune"};

static bool parse_uint(const char *text, uint64_t *value)
{
    if (text[0] < '0' || text[0] > '9')
        return false;
    char *end;
    errno = 0;
    uintmax_t parsed = strtoumax(text, &end, 10);
    if (errno == ERANGE || *end || parsed > UINT64_MAX)
        return false;
    *value = (uint64_t)parsed;
    return true;
}

static bool parse_suite(const char *name, enum lab_suite *suite)
{
    const char *const names[] = {"all", "crypto", "sched", "bdp"};
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (strcmp(name, names[i]) == 0) {
            *suite = (enum lab_suite)i;
            return true;
        }
    }
    return false;
}

static bool parse_link_option(const char *arg, struct net_lab_sched_config *config)
{
    const struct {
        const char *prefix;
        unsigned *field;
        unsigned max;
    } fields[] = {
        {"--bandwidth-mbps=", &config->bandwidth_mbps, 10000},
        {"--rtt-us=", &config->rtt_us, 2000000},
        {"--jitter-us=", &config->jitter_us, 1000000},
        {"--loss-ppm=", &config->loss_ppm, NET_LAB_PPM},
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        size_t len = strlen(fields[i].prefix);
        if (strncmp(arg, fields[i].prefix, len) == 0) {
            uint64_t value;
            if (!parse_uint(arg + len, &value) || value > fields[i].max)
                return false;
            *fields[i].field = (unsigned)value;
            return true;
        }
    }
    return false;
}

static bool parse_option(const char *arg, struct options *options)
{
    if (strcmp(arg, "--quick") == 0) {
        options->quick = true;
        return true;
    }
    if (strcmp(arg, "--json") == 0) {
        options->json = true;
        return true;
    }
    if (strncmp(arg, "--suite=", 8) == 0)
        return parse_suite(arg + 8, &options->suite);
    if (strncmp(arg, "--seed=", 7) == 0)
        return parse_uint(arg + 7, &options->seed);
    return parse_link_option(arg, &options->scheduler);
}

static void usage(FILE *stream)
{
    fputs("Usage: net_perf_lab [--suite=all|crypto|sched|bdp] [--seed=<u64>] [--json] [--quick]\n"
          "Scheduler options: --bandwidth-mbps=1..10000 --rtt-us=1..2000000\n"
          "                   --jitter-us=0..RTT/2 --loss-ppm=0..1000000\n", stream);
}

static bool read_options(int argc, char **argv, struct options *options)
{
    options->seed = 23;
    options->scheduler = net_lab_sched_defaults(false);
    for (int i = 1; i < argc; i++) {
        if (!parse_option(argv[i], options)) {
            fprintf(stderr, "net_perf_lab: invalid option '%s'\n", argv[i]);
            return false;
        }
    }
    if (options->quick)
        options->scheduler.duration_us = net_lab_sched_defaults(true).duration_us;
    if (!options->scheduler.bandwidth_mbps || !options->scheduler.rtt_us
        || options->scheduler.jitter_us > options->scheduler.rtt_us / 2) {
        fputs("net_perf_lab: bandwidth and RTT must be positive and jitter must be at most RTT/2\n", stderr);
        return false;
    }
    return true;
}

static double framing_percent(const struct net_lab_crypto_row *row)
{
    return 100.0 * row->overhead_bytes_per_frame / (64 * NET_LAB_KIB + row->overhead_bytes_per_frame);
}

static void crypto_json(const struct net_lab_crypto_row *row)
{
    printf("{\"payload_bytes\":%u,\"mib_per_second\":%.6f,\"ns_per_byte\":%.6f,"
           "\"cycles_per_byte\":", row->payload_bytes, row->mib_per_second, row->ns_per_byte);
    if (row->cycles_available)
        printf("%.6f", row->cycles_per_byte);
    else
        fputs("null", stdout);

    printf(",\"encrypt_ops_per_64k\":%u,\"decrypt_ops_per_64k\":%u,"
           "\"overhead_bytes_per_64k\":%u,\"framing_overhead_pct\":%.6f,"
           "\"verified_iterations\":%u}", row->records_per_frame, row->records_per_frame,
           row->overhead_bytes_per_frame, framing_percent(row), row->verified_iterations);
}

static void crypto_table(const struct net_lab_crypto_row rows[NET_LAB_CRYPTO_ROWS])
{
    puts("\nCrypto | verified seal/open pairs | x86 TSC reference cycles");
    printf("%9s %10s %9s %10s %15s %11s %9s\n", "Payload B", "MiB/s",
           "ns/B", "cycles/B", "Enc+dec / 64KiB", "Framing %", "Verified");
    for (size_t i = 0; i < NET_LAB_CRYPTO_ROWS; i++) {
        const struct net_lab_crypto_row *row = &rows[i];
        char cycles[32] = "n/a";
        if (row->cycles_available)
            snprintf(cycles, sizeof(cycles), "%.3f", row->cycles_per_byte);
        printf("%9u %10.2f %9.3f %10s %7u+%-7u %11.4f %9u\n",
               row->payload_bytes, row->mib_per_second, row->ns_per_byte, cycles,
               row->records_per_frame, row->records_per_frame, framing_percent(row),
               row->verified_iterations);
    }
}

static void aead_table(const struct net_lab_aead_row rows[NET_LAB_AEAD_ROWS])
{
    puts("\nAEAD suites | single-record APIs | x86 TSC reference cycles");
    puts("Keccak SIMD shows the widest available backend. Keccak path shows the backend timed.");
    puts("Overhead includes tags and datagram packet numbers. Large hash payloads span 4 KiB records.");
    printf("%-26s %9s %7s %10s %10s %10s %10s %10s %-11s %-11s %6s %s\n",
           "Suite", "Payload B", "Records", "Seal MiB/s", "Open MiB/s", "Seal cyc/B",
           "Open cyc/B", "Overhead B", "Keccak SIMD", "Keccak path", "Rounds", "Margin");
    for (size_t i = 0; i < NET_LAB_AEAD_ROWS; i++) {
        const struct net_lab_aead_row *row = &rows[i];
        char seal_cycles[32] = "n/a", open_cycles[32] = "n/a";
        if (row->seal.cycles_per_byte > 0)
            snprintf(seal_cycles, sizeof(seal_cycles), "%.3f", row->seal.cycles_per_byte);
        if (row->open.cycles_per_byte > 0)
            snprintf(open_cycles, sizeof(open_cycles), "%.3f", row->open.cycles_per_byte);
        printf("%-26s %9u %7u %10.2f %10.2f %10s %10s %10u %-11s %-11s %6u %s\n",
               row->suite, row->payload_bytes, row->records_per_payload, row->seal.mib_s,
               row->open.mib_s, seal_cycles, open_cycles, row->wire_overhead_bytes,
               row->keccak_backend ? row->keccak_backend : "n/a",
               row->keccak_execution_backend ? row->keccak_execution_backend : "n/a",
               row->rounds, row->security_margin);
    }
}

static void scheduler_json(const struct net_lab_sched_config *config,
                           const struct net_lab_sched_row rows[NET_LAB_SCHEDULERS])
{
    printf(",\"sched\":{\"bandwidth_mbps\":%u,\"rtt_us\":%u,\"jitter_us\":%u,"
           "\"loss_ppm\":%u,\"duration_us\":%u,\"algorithms\":[",
           config->bandwidth_mbps, config->rtt_us, config->jitter_us,
           config->loss_ppm, config->duration_us);
    for (size_t i = 0; i < NET_LAB_SCHEDULERS; i++) {
        const struct net_lab_sched_row *row = &rows[i];
        printf("%s{\"algorithm\":\"%s\",\"utilization_ppm\":%" PRIu64
               ",\"bulk_jain_ppm\":%" PRIu64 ",\"interactive_p50_us\":%" PRIu64
               ",\"interactive_p95_us\":%" PRIu64 ",\"interactive_p99_us\":%" PRIu64
               ",\"rpc_p95_us\":%" PRIu64 ",\"rpc_p99_us\":%" PRIu64
               ",\"peak_queue_bytes\":%" PRIu64 ",\"peak_sender_backlog_bytes\":%" PRIu64
               ",\"peak_total_backlog_bytes\":%" PRIu64
               ",\"offered_bytes\":%" PRIu64 ",\"delivered_bytes\":%" PRIu64
               ",\"retransmitted_bytes\":%" PRIu64 ",\"codel_signals\":%" PRIu64 "}",
               i ? "," : "", scheduler_names[i], row->utilization_ppm, row->bulk_jain_ppm,
               row->interactive_p50_us, row->interactive_p95_us, row->interactive_p99_us,
               row->rpc_p95_us, row->rpc_p99_us, row->peak_queue_bytes,
               row->peak_sender_backlog_bytes, row->peak_total_backlog_bytes, row->offered_bytes,
               row->delivered_bytes, row->retransmitted_bytes, row->codel_signals);
    }
    fputs("]}", stdout);
}

static void scheduler_table(const struct net_lab_sched_config *config,
                            const struct net_lab_sched_row rows[NET_LAB_SCHEDULERS])
{
    printf("\nScheduler | %u Mbps | RTT %u us | jitter +/-%u us | loss %u ppm | offer window %u us\n",
           config->bandwidth_mbps, config->rtt_us, config->jitter_us, config->loss_ppm,
           config->duration_us);
    printf("%-16s %7s %8s %9s %9s %9s %9s %9s %12s %12s %12s %7s\n", "Algorithm", "Util %",
           "Jain", "Int p50", "Int p95", "Int p99", "RPC p95", "RPC p99",
           "Peak queue B", "Peak held B", "Peak total B", "Signals");
    for (size_t i = 0; i < NET_LAB_SCHEDULERS; i++) {
        const struct net_lab_sched_row *row = &rows[i];
        printf("%-16s %7.2f %8.6f %9" PRIu64 " %9" PRIu64 " %9" PRIu64
               " %9" PRIu64 " %9" PRIu64 " %12" PRIu64 " %12" PRIu64 " %12" PRIu64
               " %7" PRIu64 "\n", scheduler_names[i],
               (double)row->utilization_ppm / 10000, (double)row->bulk_jain_ppm / NET_LAB_PPM,
               row->interactive_p50_us, row->interactive_p95_us, row->interactive_p99_us,
               row->rpc_p95_us, row->rpc_p99_us, row->peak_queue_bytes,
               row->peak_sender_backlog_bytes, row->peak_total_backlog_bytes, row->codel_signals);
    }
    puts("Latencies in us. Queue counts admitted bytes, held counts waiting sender bytes,");
    puts("and total counts both at the same instant. Utilization includes retransmits.");
}

static void bdp_json(const struct net_lab_bdp_row rows[NET_LAB_BDP_SCENARIOS][NET_LAB_WINDOW_POLICIES])
{
    fputs(",\"bdp\":[", stdout);
    for (size_t s = 0; s < NET_LAB_BDP_SCENARIOS; s++) {
        const struct net_lab_bdp_scenario *scenario = &net_lab_bdp_scenarios[s];
        printf("%s{\"scenario\":\"%s\",\"bandwidth_mbps\":%u,\"rtt_us\":%u,"
               "\"streams\":%u,\"algorithms\":[", s ? "," : "", scenario->name,
               scenario->bandwidth_mbps, scenario->rtt_us, scenario->streams);
        for (size_t p = 0; p < NET_LAB_WINDOW_POLICIES; p++) {
            const struct net_lab_bdp_row *row = &rows[s][p];
            printf("%s{\"algorithm\":\"%s\",\"utilization_ppm\":%" PRIu64
                   ",\"time_to_90_us\":", p ? "," : "", window_names[p], row->utilization_ppm);
            if (row->time_to_90_us)
                printf("%" PRIu64, row->time_to_90_us);
            else
                fputs("null", stdout);
            printf(",\"peak_reserved_bytes\":%" PRIu64 ",\"post_idle_reserved_bytes\":%" PRIu64
                   ",\"active_leases\":%" PRIu64 "}", row->peak_reserved_bytes,
                   row->post_idle_reserved_bytes, row->active_leases);
        }
        fputs("]}", stdout);
    }
    putchar(']');
}

static void bdp_table(const struct net_lab_bdp_row rows[NET_LAB_BDP_SCENARIOS][NET_LAB_WINDOW_POLICIES])
{
    puts("\nReceiver windows | final four active RTTs | idle sampled after three RTTs");
    printf("%-18s %-14s %7s %10s %9s %9s %6s\n", "Scenario", "Algorithm",
           "Util %", "90% at ms", "Peak MiB", "Idle MiB", "Leases");
    for (size_t s = 0; s < NET_LAB_BDP_SCENARIOS; s++) {
        for (size_t p = 0; p < NET_LAB_WINDOW_POLICIES; p++) {
            const struct net_lab_bdp_row *row = &rows[s][p];
            char time[32] = "-";
            if (row->time_to_90_us)
                snprintf(time, sizeof(time), "%.3f", (double)row->time_to_90_us / 1000);
            printf("%-18s %-14s %7.2f %10s %9.3f %9.3f %6" PRIu64 "\n",
                   net_lab_bdp_scenarios[s].name, window_names[p],
                   (double)row->utilization_ppm / 10000, time,
                   (double)row->peak_reserved_bytes / NET_LAB_MIB,
                   (double)row->post_idle_reserved_bytes / NET_LAB_MIB, row->active_leases);
        }
    }
}

static bool selected(const struct options *options, enum lab_suite suite)
{
    return options->suite == SUITE_ALL || options->suite == suite;
}

static void report_json(const struct options *options,
                        const struct net_lab_crypto_row *crypto,
                        const struct net_lab_aead_row *aead,
                        const struct net_lab_sched_row *sched,
                        const struct net_lab_bdp_row bdp[NET_LAB_BDP_SCENARIOS][NET_LAB_WINDOW_POLICIES])
{
    printf("{\"seed\":%" PRIu64 ",\"quick\":%s", options->seed,
           options->quick ? "true" : "false");
    if (selected(options, SUITE_CRYPTO)) {
        fputs(",\"crypto\":[", stdout);
        for (size_t i = 0; i < NET_LAB_CRYPTO_ROWS; i++) {
            if (i)
                putchar(',');
            crypto_json(&crypto[i]);
        }
        putchar(']');
        fputs(",\"suites\":", stdout);
        net_lab_aead_json(stdout, aead);
    }
    if (selected(options, SUITE_SCHED))
        scheduler_json(&options->scheduler, sched);
    if (selected(options, SUITE_BDP))
        bdp_json(bdp);
    puts("}");
}

static void report_table(const struct options *options,
                         const struct net_lab_crypto_row *crypto,
                         const struct net_lab_aead_row *aead,
                         const struct net_lab_sched_row *sched,
                         const struct net_lab_bdp_row bdp[NET_LAB_BDP_SCENARIOS][NET_LAB_WINDOW_POLICIES])
{
    printf("Z23 Network Performance Laboratory | seed %" PRIu64 "%s\n",
           options->seed, options->quick ? " | quick" : "");
    if (selected(options, SUITE_CRYPTO)) {
        crypto_table(crypto);
        aead_table(aead);
    }
    if (selected(options, SUITE_SCHED))
        scheduler_table(&options->scheduler, sched);
    if (selected(options, SUITE_BDP))
        bdp_table(bdp);
}

static int run_lab(const struct options *options)
{
    struct net_lab_crypto_row crypto[NET_LAB_CRYPTO_ROWS];
    struct net_lab_aead_row aead[NET_LAB_AEAD_ROWS];
    struct net_lab_sched_row sched[NET_LAB_SCHEDULERS];
    struct net_lab_bdp_row bdp[NET_LAB_BDP_SCENARIOS][NET_LAB_WINDOW_POLICIES];

    unsigned iterations = options->quick ? 64u : 1024u;
    if (selected(options, SUITE_CRYPTO) && !net_lab_crypto(iterations, true, crypto)) {
        fputs("net_perf_lab: crypto allocation, record verification, or monotonic timing failed\n", stderr);
        return 1;
    }
    if (selected(options, SUITE_CRYPTO) && !net_lab_aead(iterations, true, aead)) {
        fputs("net_perf_lab: AEAD allocation, self-check, or monotonic timing failed\n", stderr);
        return 1;
    }
    if (selected(options, SUITE_SCHED) && !net_lab_schedule(options->seed, &options->scheduler, sched)) {
        fputs("net_perf_lab: invalid scheduler configuration\n", stderr);
        return 1;
    }
    if (selected(options, SUITE_BDP) && !net_lab_bdp(bdp)) {
        fputs("net_perf_lab: budget reservation or teardown failed\n", stderr);
        return 1;
    }
    if (options->json)
        report_json(options, crypto, aead, sched, bdp);
    else
        report_table(options, crypto, aead, sched, bdp);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        usage(stdout);
        return 0;
    }
    struct options options = {0};
    if (!read_options(argc, argv, &options)) {
        usage(stderr);
        return 2;
    }
    return run_lab(&options);
}
