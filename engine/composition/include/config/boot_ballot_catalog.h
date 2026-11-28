/* purpose: Load an explicitly pinned test-network ballot catalog at boot. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_CONFIG_BOOT_BALLOT_CATALOG_H
#define ZCL_CONFIG_BOOT_BALLOT_CATALOG_H
#include <stdbool.h>
struct app_context;
struct chain_research_descriptor;
struct chain_params;
/* A research node boot creates, chmods or publishes nothing in its datadir
 * before catalog consent is present in argv or config (main_research_bind);
 * the prologue check remains authoritative for in-process boots. */
/* Valid only after argv and config parsing; malformed pins are refused. */
bool boot_ballot_catalog_consent_present(void);
/* Require the selected release-2 catalog before creating its identity. */
bool boot_ballot_catalog_consent_profile(const struct chain_research_descriptor *profile);
/* Release-2 requires the identical active descriptor and selected chain. */
bool boot_ballot_catalog_profiles_consistent(
    const struct chain_research_descriptor *context,
    const struct chain_research_descriptor *active, const struct chain_params *params);
extern const char boot_ballot_catalog_consent_refusal[];
bool boot_ballot_catalog_consent(const struct app_context *ctx);
/* Called after chain selection and datadir locking, before network services. */
bool boot_ballot_catalog_load(struct app_context *ctx);
/* Select the profile named by ctx->testnet_profile; Windows supports none. */
bool boot_research_profile_select(const struct app_context *ctx);
#endif
