/* Copyright 2026 Rhett Creiton. SPDX-License-Identifier: Apache-2.0
 * purpose: Public per-area and per-AI-driver impact breakdown views. */
#ifndef ZCL_CONTROLLERS_API_CONTRIB_BREAKDOWNS_H
#define ZCL_CONTROLLERS_API_CONTRIB_BREAKDOWNS_H

#include <stdbool.h>

struct json_value;
struct zcl_contrib_stats_ledger;

/* Emit the additive "by_area"[] and "drivers"[] members for one contributor
 * key onto out (a JSON object under construction). Events with an empty
 * driver are skipped, so legacy verdicts yield an empty drivers array, and a
 * key with no events yields both arrays empty — the schema stays consistent
 * for unknown keys. Rows sort deterministically: descending landed count,
 * then lexicographical by name. */
bool api_contrib_emit_me_breakdowns(struct json_value *out,
                                    const struct zcl_contrib_stats_ledger *ledger,
                                    const char *key);

/* Emit the additive global "areas_summary"[] across every ledger event onto
 * out, sorted descending by landed_slices then lexicographical by area. */
bool api_contrib_emit_areas_summary(struct json_value *out,
                                   const struct zcl_contrib_stats_ledger *ledger);

#endif
