/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCENTER_H
#define ZCENTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum zct_domain {
    ZCT_DOM_MATH = 1,
    ZCT_DOM_CS,
    ZCT_DOM_AEROSPACE,
    ZCT_DOM_AUTO,
    ZCT_DOM_ELECTRONICS,
    ZCT_DOM_MECH,
    ZCT_DOM_PHYSICS,
    ZCT_DOM_ARCH,
    ZCT_DOM_MUSIC,
    ZCT_DOM_AI
};

enum zct_evidence_level {
    ZCT_EV_UNVERIFIED = 0,
    ZCT_EV_ANALYTICAL = 1,
    ZCT_EV_REPRODUCED = 2
};

struct zct_ref_hash {
    uint8_t sha3_256[32];
};

struct zct_knowledge {
    uint32_t id;
    enum zct_domain domain;
    enum zct_evidence_level evidence;
    uint32_t prereq_id; /* 0 = none */
    char title[48];
    char summary[96];
    struct zct_ref_hash pkg_root;
};

struct zct_exhibit {
    uint32_t id;
    uint32_t knowledge_id;
    double world_x_m, world_y_m, world_z_m;
    double param_a, param_b;
    double expected_val;
    double abs_tol;
};

struct zct_center {
    uint32_t center_id;
    enum zct_domain domain;
    char name[48];
    double anchor_x_m, anchor_y_m, anchor_z_m;
    const struct zct_knowledge *items;
    uint32_t item_count;
    const struct zct_exhibit *exhibits;
    uint32_t exhibit_count;
};

struct zct_exp_result {
    uint32_t exhibit_id;
    double observed_val;
    double abs_err;
    bool within_tol;
};

typedef bool (*zct_exp_fn)(double param_a, double param_b, double *out_val, void *ctx);

bool zct_validate(const struct zct_center *c);
bool zct_query_domain(const struct zct_center *centers, uint32_t center_count,
                      enum zct_domain domain, enum zct_evidence_level min_ev,
                      uint32_t *out_knowledge_ids, uint32_t out_cap,
                      uint32_t *out_count);
bool zct_resolve_prereqs(const struct zct_center *c, uint32_t target_knowledge_id,
                         uint32_t *out_ordered_ids, uint32_t out_cap,
                         uint32_t *out_count);
bool zct_run_exhibit(const struct zct_center *c, uint32_t exhibit_id,
                     zct_exp_fn fn, void *ctx, struct zct_exp_result *out_res);
bool zct_export_manifest_json(const struct zct_center *c, char *out_buf,
                              size_t out_cap, size_t *out_len);

#endif
