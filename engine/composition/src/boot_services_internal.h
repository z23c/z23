/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Declare bootstrap stages called by the node startup coordinator. */
#ifndef ZCL_BOOT_SERVICES_INTERNAL_H
#define ZCL_BOOT_SERVICES_INTERNAL_H

#include <stdbool.h>

struct app_context;
struct boot_svc_ctx;
struct chain_params;

bool boot_file_sync_phase(struct boot_svc_ctx *svc,
    const struct app_context *ctx, const struct chain_params *params);
bool boot_register_service_rpcs(struct boot_svc_ctx *svc,
    const struct app_context *ctx, const struct chain_params *params,
    const char *body_datadir);
void boot_start_offer_if_ready(struct boot_svc_ctx *svc);

#endif
