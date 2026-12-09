/* purpose: Load an explicitly pinned test-network ballot catalog at boot. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "config/boot_ballot_catalog.h"
#include "config/boot.h"
#include "config/boot_error.h"
#include "base/hex.h"
#include "chain/chainparams.h"
#include "consensus/params.h"
#include "json/json.h"
#include "services/research_rules.h"
#include "util/util.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

/* This is a chain parameter of the private research history: every peer build
 * and the release manifest must agree on it. Only the selected runtime copy
 * is changed, after the verified catalog is bound and before consumers run. */
static void boot_research_shielded(void)
{
    struct chain_params *params = (struct chain_params *)chain_params_get();
    params->consensus.vUpgrades[UPGRADE_OVERWINTER].nActivationHeight =
        NETWORK_UPGRADE_ALWAYS_ACTIVE;
    params->consensus.vUpgrades[UPGRADE_SAPLING].nActivationHeight =
        NETWORK_UPGRADE_ALWAYS_ACTIVE;
    printf("research: Overwinter+Sapling active from genesis\n");
}

static bool boot_ballot_network_allowed(const struct app_context *ctx, bool research)
{
    return !((!research && ctx->testnet == ctx->regtest) ||
             (research && (ctx->testnet || ctx->regtest)) ||
             (GetBoolArg("-testnet", false) && GetBoolArg("-regtest", false)));
}

const char boot_ballot_catalog_consent_refusal[] =
    "FATAL: the research profile requires an explicitly pinned catalog "
    "(-testballotcatalog <digest>)";

bool boot_ballot_catalog_consent_present(void)
{
    const char *digest = GetArg("-testballotcatalog", NULL);
    uint8_t parsed[32];
    if (digest && !zcl_hex_decode_lower(digest, parsed, sizeof(parsed))) {
        fprintf(stderr, "FATAL: -testballotcatalog must be exactly 64 lowercase hexadecimal characters\n");
        return false;
    }
    return digest != NULL;
}

static bool boot_release2_profile(const struct chain_research_descriptor *profile)
{
    return profile && profile->base && profile->base->strDataDir &&
        !strcmp(profile->base->strDataDir, "ironwood-release2");
}

/* When either side names release-2, the boot context and currently selected
 * chain must be the same authenticated descriptor. */
bool boot_ballot_catalog_profiles_consistent(
    const struct chain_research_descriptor *context,
    const struct chain_research_descriptor *active,
    const struct chain_params *params)
{
    if (!boot_release2_profile(context) && !boot_release2_profile(active))
        return true;
    return context && context == active && active->chain &&
        params == active->chain;
}

bool boot_ballot_catalog_consent_profile(const struct chain_research_descriptor *profile)
{
    if (!profile || !profile->base || !profile->base->strDataDir) {
        fprintf(stderr, "FATAL: Startup stopped because the research network profile is incomplete. Check that you are using the intended Z23 build and profile.\n");
        return false;
    }
    if (strcmp(profile->base->strDataDir, "ironwood-research") &&
        strcmp(profile->base->strDataDir, "ironwood-release2")) {
        fprintf(stderr, "FATAL: Startup stopped because this research network profile is not supported. Check that you are using the intended Z23 build and profile.\n");
        return false;
    }
    if (!boot_ballot_catalog_consent_present()) {
        fprintf(stderr, "%s\n", boot_ballot_catalog_consent_refusal);
        return false;
    }
    if (boot_release2_profile(profile) &&
        strcmp(GetArg("-testballotcatalog", ""),
               "bb447e1ae3827c976f4ff08a5b5ac7379fa486ce1bc13480f3e9db7e0dc733af")) {
        fprintf(stderr, "FATAL: Ironwood testnet requires its selected ballot catalog\n");
        return false;
    }
    return true;
}

bool boot_ballot_catalog_consent(const struct app_context *ctx)
{
    if (!ctx) {
        fprintf(stderr, "FATAL: cannot configure ballot catalog without boot context\n");
        return false;
    }
    if (ctx->testnet_profile && !boot_ballot_catalog_consent_profile(ctx->testnet_profile))
        return false;
    return true;
}

/* Recheck the early consent and the active chain before loading any rules. */
static bool boot_ballot_profile_check(const struct app_context *ctx)
{
    if (ctx->testnet_profile && !boot_ballot_catalog_consent_profile(ctx->testnet_profile))
        return false;
    const struct chain_research_descriptor *active = chain_research_profile_current();
    const struct chain_params *selected = active && active == ctx->testnet_profile && active->chain
        ? chain_params_get() : NULL;
    if (!boot_ballot_catalog_profiles_consistent(ctx->testnet_profile, active, selected)) {
        fprintf(stderr, "FATAL: Ironwood testnet descriptor does not match selected profile\n");
        return false;
    }
    return true;
}

static bool boot_release2_embedded_pin(const uint8_t expected[32],
    const uint8_t genesis[32], struct miner_signal_catalog_pin *out)
{
    static const char manifest[] =
        "[\"def636460fec42410bf914fcc19541b050787dacd3638d2920ad49d64742ed35\","
        "121,20,[[\"6768eafc3e43a946ac945bdec839f5cdc751e6be73570b53b6101b65616fa286\",143],"
        "[\"dd9a28179af68e0e8b65831cca98d73c398da03ae66cc0e50f0f810904a664e8\",144]]]";
    struct json_value parsed = {0};
    struct miner_signal_catalog_pin next = {0};
    bool ok = json_read(&parsed, manifest, sizeof(manifest) - 1) &&
              parsed.type == JSON_ARR && json_size(&parsed) == 4 &&
              miner_signal_catalog_pin_parse(json_at(&parsed, 0), json_at(&parsed, 1),
                                             json_at(&parsed, 2), json_at(&parsed, 3),
                                             genesis, &next).ok &&
              memcmp(expected, next.digest, 32) == 0;
    json_free(&parsed);
    if (ok) *out = next;
    return ok;
}

static struct zcl_result boot_ballot_load_pin(struct app_context *ctx, const char *digest,
    const uint8_t parsed[32], const uint8_t genesis[32])
{
    errno = 0;
    struct zcl_result result = miner_signal_catalog_pin_load(
        ctx->datadir, digest, genesis, &ctx->ballot_catalog_pin);
    if (!result.ok && result.code == -10 && errno == ENOENT &&
        boot_release2_profile(ctx->testnet_profile) && ctx->datadir && ctx->datadir[0] &&
        boot_release2_embedded_pin(parsed, genesis, &ctx->ballot_catalog_pin))
        return ZCL_OK;
    return result;
}

/* GetArg uses argv-over-config precedence and distinguishes absent from empty. */
bool boot_ballot_catalog_load(struct app_context *ctx)
{
    if (!ctx) {
        fprintf(stderr, "FATAL: cannot configure ballot catalog without boot context\n");
        return false;
    }
    ctx->ballot_catalog_pin_present = false;
    if (!boot_ballot_profile_check(ctx)) return false;
    const char *digest = GetArg("-testballotcatalog", NULL);
    bool research = chain_research_profile_current() != NULL;
    if (!digest) {
        if (!research) return true;
        fprintf(stderr, "%s\n", boot_ballot_catalog_consent_refusal);
        return false;
    }
    if (!boot_ballot_network_allowed(ctx, research)) {
        if (research)
            fprintf(stderr, "FATAL: research profile cannot be combined with testnet or regtest\n");
        else
            fprintf(stderr, "FATAL: -testballotcatalog requires one unambiguous testnet or regtest\n");
        return false;
    }
    uint8_t parsed[32];
    if (!zcl_hex_decode_lower(digest, parsed, sizeof(parsed))) {
        fprintf(stderr, "FATAL: -testballotcatalog must be exactly 64 lowercase hexadecimal characters\n");
        return false;
    }
    const struct chain_params *cp = chain_params_get();
    if (!cp) {
        fprintf(stderr, "FATAL: cannot bind ballot catalog without selected network parameters\n");
        return false;
    }
    /* Use the selected datadir root, not the network-specific block folder. */
    struct zcl_result result = boot_ballot_load_pin(
        ctx, digest, parsed, cp->consensus.hashGenesisBlock.data);
    if (!result.ok) {
        boot_error_report(BOOT_ERROR_FATAL, "BOOT_BALLOT_CATALOG_LOAD_FAILED",
                          "ballot_catalog", result.message, NULL, 0,
                          "catalog=ballots/%s.json datadir=%s", digest,
                          ctx->datadir ? ctx->datadir : "(unset)");
        return false;
    }
    if (research && !research_rules_install(cp, &ctx->ballot_catalog_pin)) {
        fprintf(stderr, "FATAL: cannot bind research rules: wrong chain or catalog genesis, "
                        "or rules already bound\n");
        return false;
    }
    ctx->ballot_catalog_pin_present = true;
    if (research) boot_research_shielded();
    return true;
}

/* The entry path authenticates the research storage before node startup. */
bool boot_research_profile_select(const struct app_context *ctx)
{
    return chain_research_profile_select(ctx->testnet_profile->id);
}
