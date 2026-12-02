/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: verify signed fleet bundle offers and prepare a fetch handoff. */
#ifndef ZCL_MCP_FLEET_OFFER_H
#define ZCL_MCP_FLEET_OFFER_H
#include <stdbool.h>
#include "json/json.h"
struct mcp_buf;
/* The row is the complete data returned by fleet.board.show. */
bool mcp_fleet_offer_prepare(const struct json_value *row, const char *id,
                             const char *out, struct mcp_buf *reply);
#endif
