/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSV_INTERNAL_H
#define ZSV_INTERNAL_H

#include "zscenevalidate/zscenevalidate.h"

struct zsv_sink {
    struct zsv_issue *issues;
    size_t capacity;
    size_t count;
    uint64_t errors;
    uint64_t warnings;
};

struct zsv_trs {
    double pos[3];
    double rot[4];
    double scale[3];
};

bool zsv_config_ok(const struct zsv_config *config);
enum zcontract_err zsv_inputs_ok(const struct zsv_world *world);
enum zcontract_err zsv_output_alias_ok(const struct zsv_world *world,
                                       const struct zsv_config *config,
                                       const struct zsv_issue *issues,
                                       size_t issue_capacity,
                                       const struct zsv_report *report);

void zsv_emit(struct zsv_sink *sink, enum zsv_rule_id rule,
              zscene_node_t primary, uint64_t secondary, double measured);
int zsv_issue_compare(const struct zsv_issue *a, const struct zsv_issue *b);

enum zcontract_err zsv_validate_nodes(const struct zsv_world *world,
                                      const struct zsv_config *config,
                                      struct zsv_sink *sink);
void zsv_validate_relations(const struct zsv_world *world,
                            const struct zsv_config *config,
                            struct zsv_sink *sink);
void zsv_validate_spatial(const struct zsv_world *world,
                          const struct zsv_config *config,
                          struct zsv_sink *sink);

#endif
