/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvkswap/zvkswap.h"

/* Primary Commons translation unit anchor for zvkswap.
 * Modular implementation lives in zvs_negotiate.c, zvs_lifecycle.c,
 * zvs_pacing.c, zvs_loader.c, zvs_probe.c, and zvs_vk_adapter.c. */
const char *zvs_package_name(void)
{
    return "zvkswap";
}
