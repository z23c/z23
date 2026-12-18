/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvirtualtex/zvirtualtex.h"

/* Primary Commons translation unit anchor for zvirtualtex.
 * Modular implementation lives in zvt_atlas.c, zvt_pagetable.c, and zvt_feedback.c. */
const char *zvt_package_name(void)
{
    return "zvirtualtex";
}
