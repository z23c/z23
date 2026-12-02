/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: verify signed fleet bundle offers and prepare a fetch handoff. */
#ifndef ZCL_MCP_FLEET_OFFER_H
#define ZCL_MCP_FLEET_OFFER_H
#include <stdbool.h>
#include <stdint.h>
#include "json/json.h"
struct mcp_buf;
struct mcp_fleet_offer {
    char id[65], signer[65], root[65], sha[65], peer[128];
    int64_t size;
};
/* The row is the complete data returned by fleet.board.show. */
bool mcp_fleet_offer_verify(const struct json_value *row, const char *id,
                            struct mcp_fleet_offer *offer);
bool mcp_fleet_offer_prepare(const struct mcp_fleet_offer *offer,
                             const struct mcp_fleet_offer *comparison,
                             const char *out, struct mcp_buf *reply);
#endif
