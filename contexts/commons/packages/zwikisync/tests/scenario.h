/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZWS_SCENARIO_H
#define ZWS_SCENARIO_H

#include "zwikisync/zwikisync.h"

#include <string.h>

#define ZWS_GOLDEN_DIGEST UINT64_C(0x9dbe18a4b265b1db)

struct zws_fixture {
    struct zws_chapter chapters[2];
    struct zws_file_entry files[3];
    struct zws_claim claims[6];
    struct zws_index index;
};

static bool zws_fixture_init(struct zws_fixture *fixture)
{
    memset(fixture, 0, sizeof *fixture);
    if (!zws_index_init(&fixture->index, fixture->chapters, 2,
                        fixture->files, 3, fixture->claims, 6))
        return false;
    const struct zws_chapter engine = {
        .chapter_id = 16, .volume_id = 4, .target_loc = 2000000,
        .current_loc = 1250000, .package_count = 12, .name = "Engine reducer"
    };
    const struct zws_chapter commons = {
        .chapter_id = 17, .volume_id = 4, .target_loc = 500000,
        .current_loc = 400000, .package_count = 8, .name = "Commons"
    };
    if (!zws_add_chapter(&fixture->index, &engine) ||
        !zws_add_chapter(&fixture->index, &commons))
        return false;
    const struct zws_file_entry live = {
        .file_id = 101, .chapter_id = 16, .path = "engine/reducer/live.c",
        .alive_lines = 4000, .dead_lines = 250, .survival_30d = 0.96,
        .mean_churn = 0.08, .fixup_density = 0.03, .market_risk_prob = 0.20,
        .open_markets = 2, .content_digest = UINT64_C(0x1111)
    };
    struct zws_file_entry legacy = {
        .file_id = 102, .chapter_id = 16, .path = "engine/reducer/legacy.c",
        .alive_lines = 2000, .dead_lines = 900, .survival_30d = 0.72,
        .mean_churn = 0.44, .fixup_density = 0.31, .market_risk_prob = 0.78,
        .open_markets = 5, .content_digest = UINT64_C(0x2222)
    };
    struct zws_file_entry cards = live;
    cards.file_id = 103;
    cards.chapter_id = 17;
    memcpy(cards.path, "contexts/commons/cards.c", sizeof("contexts/commons/cards.c"));
    cards.alive_lines = 3000;
    cards.dead_lines = 100;
    cards.content_digest = UINT64_C(0x3333);
    if (!zws_add_file(&fixture->index, &live) ||
        !zws_add_file(&fixture->index, &legacy) || !zws_add_file(&fixture->index, &cards))
        return false;
    const struct zws_claim claims[] = {
        {.claim_id = 201, .file_id = 101, .line_start = 40, .line_end = 60,
         .claim_hash = 1, .verified_digest = 11, .summary = "Reducer transition remains total"},
        {.claim_id = 202, .file_id = 101, .line_start = 90, .line_end = 110,
         .claim_hash = 2, .verified_digest = 12, .summary = "Failure preserves the previous state"},
        {.claim_id = 203, .file_id = 102, .line_start = 10, .line_end = 20,
         .claim_hash = 3, .verified_digest = 13, .status = ZWS_CLAIM_STALE,
         .summary = "Legacy path needs review"},
        {.claim_id = 204, .file_id = 102, .line_start = 30, .line_end = 40,
         .claim_hash = 4, .verified_digest = 14, .status = ZWS_CLAIM_BROKEN,
         .summary = "Removed invariant"},
        {.claim_id = 205, .file_id = 103, .line_start = 5, .line_end = 15,
         .claim_hash = 5, .verified_digest = 15,
         .summary = "Quote \" and \\\n stay escaped"}
    };
    for (size_t i = 0; i < sizeof claims / sizeof claims[0]; ++i) {
        if (!zws_add_claim(&fixture->index, &claims[i]))
            return false;
    }
    return true;
}

#endif
