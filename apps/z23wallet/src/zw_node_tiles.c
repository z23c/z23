/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Node dashboard labels shared by the metric tiles and historical chart. */
#include "zw_node_tiles.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>

void zw_node_format_rate(double solps, char *out, size_t cap)
{
    if (!isfinite(solps) || solps < 0) snprintf(out, cap, "—");
    else if (solps >= 1e9) snprintf(out, cap, "%.2f GSol/s", solps / 1e9);
    else if (solps >= 1e6) snprintf(out, cap, "%.2f MSol/s", solps / 1e6);
    else if (solps >= 1e3) snprintf(out, cap, "%.1f kSol/s", solps / 1e3);
    else snprintf(out, cap, "%.0f Sol/s", round(solps));
}

void zw_node_format_age(int64_t seconds, char *out, size_t cap)
{
    if (seconds < 0) seconds = 0;
    int64_t unit = 1;
    const char *label = "s";
    if (seconds >= 172800) { unit = 86400; label = "days"; }
    else if (seconds >= 5400) { unit = 3600; label = "h"; }
    else if (seconds >= 90) { unit = 60; label = "min"; }
    int64_t rounded = seconds / unit + (seconds % unit > (unit - 1) / 2);
    snprintf(out, cap, "%" PRId64 " %s ago", rounded, label);
}
