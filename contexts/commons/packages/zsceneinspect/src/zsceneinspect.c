/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsceneinspect/zsceneinspect.h"

struct zsi_query_filter zsi_query_defaults(void)
{
    struct zsi_query_filter filter = {0};
    filter.limit = 64u;
    filter.max_depth = ZSI_ALL_DEPTHS;
    return filter;
}
