/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: verify signed board bundle pins without fetching or accepting code. */
#ifndef ZCL_NATIVE_FLEET_OFFER_H
#define ZCL_NATIVE_FLEET_OFFER_H
#include <stdbool.h>
#include <stdint.h>
#include "json/json.h"
struct zcl_fleet_offer {
    char id[65], signer[65], root[65], sha[65], peer[128], scope[8];
    char commit[41], base[41], lane[49];
    int64_t size;
};
/* scope defaults to fleet; only explicit fleet/public are admitted. host is
 * an optional exact signer pin. The original signed text is never rewritten.
 * Optional error receives a static refusal code, or NULL on success. */
bool zcl_fleet_offer_verify(const struct json_value *row, const char *id,
                            const char *scope, const char *host,
                            struct zcl_fleet_offer *offer, const char **error);
/* A manifest exists only when all three signed source pins are present. */
bool zcl_fleet_offer_manifest(const struct zcl_fleet_offer *offer, struct json_value *out);
#endif
