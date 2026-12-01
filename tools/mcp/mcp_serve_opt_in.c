/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The owner opt-ins `z23 mcp serve` reads from its command line (see
 * mcp_serve_opt_in.h). Kept beside mcp_serve.c rather than inside it: that
 * adapter is already large, and a switch belongs with its own name. */

#include "mcp_serve_opt_in.h"

#include <string.h>

bool mcp_serve_opt_in_parse(struct mcp_serve_opt_in *opt_in, const char *a)
{
    if (strcmp(a, "--hotswap-probe") == 0) {
        opt_in->hotswap_probe = true;
        return true;
    }
    return false;
}
