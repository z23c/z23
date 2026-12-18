/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

#include <inttypes.h>
#include <stdio.h>

static struct zsi_demo demo;

int main(void)
{
    if (!zsi_demo_build(&demo) || !zsi_demo_summarize(&demo) ||
        !zsi_demo_diff(&demo))
        return 1;
    char json[4096];
    size_t length = 0, required = 0;
    if (zsi_format_summary(&demo.summary, demo.prefixes, 3, demo.tags,
                           json, sizeof json, &length, &required) != ZCONTRACT_OK ||
        length != required || length == 0)
        return 2;
    char tiny[8];
    size_t tiny_length = 0, tiny_required = 0;
    if (zsi_format_summary(&demo.summary, demo.prefixes, 3, demo.tags,
                           tiny, sizeof tiny, &tiny_length,
                           &tiny_required) != ZCONTRACT_CAPACITY ||
        tiny_length != sizeof tiny - 1u || tiny_required != required)
        return 3;
    if (demo.diff.counts[ZSI_DIFF_ADDED] != 1 ||
        demo.diff.counts[ZSI_DIFF_REMOVED] != 1 ||
        demo.diff.counts[ZSI_DIFF_TRANSFORM_CHANGED] != 1 ||
        demo.diff.counts[ZSI_DIFF_PROP_CHANGED] != 1)
        return 4;
    printf("%016" PRIx64 "\n", demo.diff.digest);
    return 0;
}
