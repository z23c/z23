/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The owner opt-ins `z23 mcp serve` reads from its command line. */

#ifndef ZCL_TOOLS_MCP_SERVE_OPT_IN_H
#define ZCL_TOOLS_MCP_SERVE_OPT_IN_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Each opt-in is off unless its exact flag is on the server's command line;
 * none is read from the environment, so a launcher's environment cannot turn
 * one on. An opt-in decides only the leaves its mcp_policy_ check names;
 * every other call keeps the plain policy (mcp_policy_allows). */
struct mcp_serve_opt_in {
    /* --hotswap-probe: z23_run may run dev.hotswap.probe, the one
     * owner-authority leaf that is verify-only (mcp_policy_hotswap_probe). */
    bool hotswap_probe;
};

/* One option after "serve". True when a is one of these switches, recorded
 * in opt_in; false leaves it to the caller's own options, which refuse it
 * with the usage. */
bool mcp_serve_opt_in_parse(struct mcp_serve_opt_in *opt_in, const char *a);

/* The switches for the usage line, in parse order. */
#define MCP_SERVE_OPT_IN_USAGE "[--hotswap-probe]"

#ifdef __cplusplus
}
#endif

#endif
