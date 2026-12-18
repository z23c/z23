/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvkcompute/zvkcompute.h"

/* Primary Commons translation unit anchor for zvkcompute.
 * Modular implementation lives in zvc_dag.c, zvc_barrier.c, and zvc_alias.c. */
const char *zvc_package_name(void)
{
    return "zvkcompute";
}
