/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: prepare an inert fetch handoff from a verified signed offer. */
#ifndef ZCL_MCP_FLEET_OFFER_H
#define ZCL_MCP_FLEET_OFFER_H
#include "command/native_fleet_offer.h"
struct mcp_buf;
bool mcp_fleet_offer_prepare(const struct zcl_fleet_offer *offer,
                             const struct zcl_fleet_offer *comparison,
                             const char *out, struct mcp_buf *reply);
#endif
