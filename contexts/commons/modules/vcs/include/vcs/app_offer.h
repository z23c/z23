/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Define the legacy and transport-neutral app offer wire contracts. */
#ifndef VCS_APP_OFFER_H
#define VCS_APP_OFFER_H

#include "vcs/package_release.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZCL_APP_OFFER_SCHEMA "zcl.app_offer.v1"
#define ZCL_APP_OFFER_TEXT_MAX 2048u
#define ZCL_APP_OFFER_SIZE_MAX (5u * 1024u * 1024u)
#define ZCL_APP_OFFER_ONION_MAX 72u

struct zcl_app_offer {
    char name[VCS_PACKAGE_RELEASE_NAME_MAX + 1u];
    char root[65], publisher[67], carrier[65], sha256[65];
    int64_t size;
    char onion[ZCL_APP_OFFER_ONION_MAX + 1u];
};

bool vcs_app_offer_hex_valid(const char *s, size_t bytes);
bool vcs_app_offer_peer_is_onion(const char *peer);
/* Deterministic owner-plan binding; this identifies fields, not a human. */
void vcs_app_plan_hash(const char *domain, const char *const *parts,
                       size_t count, uint8_t out[32]);
bool vcs_app_get_recurring_plan(const struct zcl_app_offer *offer,
                                const char *post_id, const char *post_host,
                                const char *receive_plan, const char *datadir,
                                const char *token, uint8_t out[32]);
struct json_value;
bool vcs_app_offer_endpoint(const struct json_value *status, char host[static 63],
                            char endpoint[static ZCL_APP_OFFER_ONION_MAX + 1u]);
bool zcl_app_offer_valid(const struct zcl_app_offer *offer);
bool zcl_app_offer_format(const struct zcl_app_offer *offer, char *out, size_t cap);
bool zcl_app_offer_parse(const char *text, size_t len, struct zcl_app_offer *offer);

#define ZCL_APP_OFFER_V2_SCHEMA "zcl.app_offer.v2"
/* 253 bytes of presentation-form DNS name, colon, five decimal digits. */
#define ZCL_APP_OFFER_V2_ENDPOINT_MAX 259u

struct zcl_app_offer_route_v2 {
    char transport[4];
    char endpoint[ZCL_APP_OFFER_V2_ENDPOINT_MAX + 1u];
    char peer_identity[65];
};

struct zcl_app_offer_v2 {
    char name[VCS_PACKAGE_RELEASE_NAME_MAX + 1u];
    char root[65], publisher[67], carrier[65], sha256[65];
    int64_t size;
    struct zcl_app_offer_route_v2 route;
};

/* Producer API. Accepts an exact byte span. Supports input/output overlap.
 * Lowercases DNS and renders IP literals and ports in canonical form.
 * Failure clears out[0] when space is available. */
bool vcs_app_tcp_endpoint_v2(const char *text, size_t len, char *out, size_t cap);

/* Signed routes must already have their canonical spelling. */
bool vcs_app_route_valid_v2(const struct zcl_app_offer_route_v2 *route);
bool zcl_app_offer_valid_v2(const struct zcl_app_offer_v2 *offer);
bool zcl_app_offer_parse_v2(const char *text, size_t len,
                            struct zcl_app_offer_v2 *offer);
bool zcl_app_offer_format_v2(const struct zcl_app_offer_v2 *offer,
                             char *out, size_t cap);

/* Publish preview precedes bundle creation. Bind the selected copy, local
 * staging inputs, inner share plan and complete advertised route. */
bool vcs_app_publish_plan_v2(const char *copy, const char *datadir,
                             const char *path, const char *share_plan,
                             const struct zcl_app_offer_route_v2 *route,
                             uint8_t out[32]);

/* Both explicit v2 routes authorize receipt, public rebuild reporting and
 * local pinning. Recurring public hosting requires separate consent. */
bool vcs_app_get_plan_v3(const struct zcl_app_offer_v2 *offer,
                         const char *post_id, const char *post_host,
                         const char *receive_plan, const char *datadir,
                         const char *token, uint8_t out[32]);

/* Explicit v2 get consent that also authorizes pinning the verified carrier
 * and recurring public Tor hosting once the local node's onion is ready. */
bool vcs_app_get_recurring_plan_v2(const struct zcl_app_offer_v2 *offer,
                                   const char *post_id, const char *post_host,
                                   const char *receive_plan, const char *datadir,
                                   const char *token, uint8_t out[32]);

#endif
