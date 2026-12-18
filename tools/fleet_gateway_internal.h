/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Share the gateway limits and operational read validation interface. */
#ifndef Z23_FLEET_GATEWAY_INTERNAL_H
#define Z23_FLEET_GATEWAY_INTERNAL_H

#include "json/json.h"

#define GW_ARG_PREFIX "--input="
#define GW_CAP_NODE_INPUT (131071u - (unsigned)(sizeof(GW_ARG_PREFIX) - 1u))

enum gw_leaf_verdict {
    GW_LEAF_CLEAN = 0,
    GW_LEAF_NOT_OBJECT,
    GW_LEAF_UNKNOWN_KEY,
    GW_LEAF_DUPLICATE_KEY,
    GW_LEAF_TYPE,
    GW_LEAF_MISSING
};

enum { GW_LEAF_KEYS_MAX = 6, GW_LEAF_KEY_CAP = 64 };

struct gw_leaf_refusal {
    enum gw_leaf_verdict verdict;
    char key[GW_LEAF_KEY_CAP]; /* the offending key, when one is named */
};

extern const char *const gw_place_keys[5];
extern const char *const gw_route_keys[6];
extern const char *const gw_land_keys[3];

int gw_leaf_key_rank(const char *key, const char *const *allowed, size_t nallowed);
bool gw_place_args_clean(const struct json_value *args, struct gw_leaf_refusal *r);
bool gw_route_args_clean(const struct json_value *args, struct gw_leaf_refusal *r);
bool gw_ops_args_clean(const struct json_value *args, bool land);
bool gw_node_status_project(struct json_value *data);

#endif
