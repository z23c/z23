/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zlatencywatch/zlatencywatch.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

struct replay {
    struct zlw_watch watch;
    uint64_t digest;
    size_t cards;
};

static void hash_line(struct replay *replay, const char *line)
{
    while (*line)
        replay->digest = (replay->digest ^ (unsigned char)*line++) * UINT64_C(1099511628211);
    replay->digest = (replay->digest ^ '\n') * UINT64_C(1099511628211);
}

static bool emit(struct replay *replay)
{
    struct zlw_work_card card;
    while (zlw_emit_work_cards(&replay->watch, &card, 1)) {
        char line[ZLW_CARD_JSON_MAX];
        if (!zlw_format_work_card(&card, line, sizeof line) || puts(line) == EOF)
            return false;
        hash_line(replay, line);
        ++replay->cards;
    }
    return true;
}

static bool fixture(struct replay *replay, unsigned link, unsigned swap)
{
    char line[384];
    int n = snprintf(line, sizeof line,
        "{\"request_ack_us\":18000,\"preview_us\":24000,\"codegen_us\":850000,"
        "\"compile_us\":72000,\"link_us\":%u,\"delivery_us\":38000,"
        "\"shadow_verify_us\":46000,\"activation_us\":46200,\"swap_us\":%u,"
        "\"proof_us\":28000000,\"total_us\":1230000,\"frame_p99_us\":16700,"
        "\"rollback_count\":0}", link, swap);
    return n > 0 && (size_t)n < sizeof line &&
           zlw_ingest_jsonl_line(&replay->watch, line, (size_t)n) && emit(replay);
}

static bool normal_receipts(struct replay *replay)
{
    for (unsigned i = 0; i < 64; ++i) {
        if (!fixture(replay, 20000u + i % 32u * 100u, 120u))
            return false;
    }
    return true;
}

static bool show_normal_link(struct replay *replay)
{
    struct zlw_report report;
    if (!normal_receipts(replay) || !zlw_analyze(&replay->watch, &report))
        return false;
    struct zlw_stats link = report.stage[ZLW_STAGE_LINK].current;
    if (link.p50_us != 21500 || link.p95_us != 23000 || link.p99_us != 23100)
        return false;
    return printf("normal link p50=%" PRIu64 " p95=%" PRIu64 " p99=%" PRIu64 " us\n",
                  link.p50_us, link.p95_us, link.p99_us) >= 0;
}

static bool run_demo(struct replay *replay)
{
    if (!show_normal_link(replay))
        return false;
    for (unsigned i = 0; i < 64; ++i) {
        if (!fixture(replay, 31050, i == 16 ? 310u : 120u))
            return false;
    }
    struct zlw_report report;
    if (replay->cards != 2 || !zlw_analyze(&replay->watch, &report) ||
        !(report.stage[ZLW_STAGE_LINK].active_causes & (1u << ZLW_CAUSE_DRIFT)))
        return false;
    if (!normal_receipts(replay) || !zlw_analyze(&replay->watch, &report) ||
        report.stage[ZLW_STAGE_LINK].active_causes ||
        report.stage[ZLW_STAGE_FRAME_SWAP].active_causes || replay->cards != 2)
        return false;
    return puts("recovered after the hysteresis window") != EOF;
}

static bool run_replay(struct replay *replay)
{
    char line[ZLW_JSONL_MAX];
    size_t length = 0;
    int ch;
    while ((ch = getchar()) != EOF) {
        if (length == sizeof line)
            return false;
        line[length++] = (char)ch;
        if (ch != '\n')
            continue;
        if (!zlw_ingest_jsonl_line(&replay->watch, line, length) || !emit(replay))
            return false;
        length = 0;
    }
    return !ferror(stdin) &&
           (!length || (zlw_ingest_jsonl_line(&replay->watch, line, length) &&
                        emit(replay)));
}

int main(int argc, char **argv)
{
    static struct replay replay = {.digest = UINT64_C(14695981039346656037)};
    const struct zlw_config config = ZLW_DEFAULT_CONFIG;
    if (!zlw_init(&replay.watch, config))
        return 1;
    bool ok;
    if (argc == 1)
        ok = run_demo(&replay);
    else if (argc == 2 && !strcmp(argv[1], "--replay"))
        ok = run_replay(&replay);
    else {
        fputs("usage: zlatencywatch-demo [--replay]\n", stderr);
        return 2;
    }
    if (!ok) {
        fputs("zlatencywatch-demo: invalid receipt or failed replay check\n", stderr);
        return 1;
    }
    return printf("cards=%zu fnv1a=%016" PRIx64 "\n", replay.cards, replay.digest) < 0;
}
