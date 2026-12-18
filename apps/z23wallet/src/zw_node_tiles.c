/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Node dashboard labels shared by the metric tiles and historical chart. */
#include "zw_node_tiles.h"
#include "zw.h"

#include <math.h>
#include <stdio.h>

void zw_node_format_rate(double solps, char *out, size_t cap)
{
    if (!isfinite(solps) || solps < 0) { zw_copy(out, cap, "—"); return; }
    const char *unit = "";
    int places = 0;
    if (solps >= 1e9) { solps /= 1e9; unit = "G"; places = 2; }
    else if (solps >= 1e6) { solps /= 1e6; unit = "M"; places = 2; }
    else if (solps >= 1e3) { solps /= 1e3; unit = "k"; places = 1; }
    else solps = round(solps);
    snprintf(out, cap, "%.*f %sSol/s", places, solps, unit);
}
