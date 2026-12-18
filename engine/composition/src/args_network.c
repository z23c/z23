/* purpose: Resolve node network selectors against the shared argument table. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "args_network_internal.h"
#include "config/args.h"
#include "config/boot.h"
#include "util/parse_num.h"
#include "util/util.h"
#include <stdio.h>
#include <string.h>

static bool network_bool(const char *text, bool *out)
{
    if (!text || !*text) { *out = true; return true; }
    /* The shared argument table truncates at MAX_ARG_LEN - 1. */
    if (strlen(text) >= MAX_ARG_LEN - 1) return false;
    int64_t n;
    if (!zcl_parse_i64(text, &n)) return false;
    *out = n != 0;
    return true;
}

/* ParseParameters normalizes negated argv keys before config is read. A
 * config-only negated key has no positive entry for downstream GetBoolArg. */
static bool network_config_one(const char *key, const char *negative, bool *out)
{
    const char *positive = GetArg(key, NULL), *negated = GetArg(negative, NULL);
    bool neg = false;
    if (negated && !network_bool(negated, &neg)) return false;
    if (positive) return network_bool(positive, out);
    return negated == NULL;
}

static int unsupported_testnet_profile(void)
{
    fputs("Cannot start node: -testnet-profile requires a build with generic profile startup support\n", stderr);
    return 1;
}

int args_network_begin(struct app_context *ctx)
{
    if (GetArg("-testnet-profile", NULL) || GetArg("--testnet-profile", NULL))
        return unsupported_testnet_profile();
    /* At capacity later argv or config keys may have been silently omitted. */
    if (g_nargs >= MAX_ARGS) {
        fprintf(stderr, "Too many settings to safely choose a network. Remove unused command-line or configuration settings and try again.\n");
        return 1;
    }
    if (!network_config_one("-testnet", "-notestnet", &ctx->testnet) ||
        !network_config_one("-regtest", "-noregtest", &ctx->regtest)) {
        fprintf(stderr, "Cannot read the test network settings. Check -testnet, -notestnet, -regtest and -noregtest in your configuration; use 0 for off or 1 for on.\n");
        return 1;
    }
    return 0;
}

int args_network_arg(const char *arg, struct app_context *ctx, bool positional)
{
    const char *a = arg[0] == '-' && arg[1] == '-' ? arg + 1 : arg;
    const char *names[] = { "-testnet", "-regtest", "-notestnet", "-noregtest", "-testnet-profile" };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        size_t n = strlen(names[i]);
        if (strncmp(a, names[i], n) || (a[n] != '\0' && a[n] != '=')) continue;
        if (i == 4) return unsupported_testnet_profile();
        if (positional) {
            fprintf(stderr, "Network selector after a positional argument is not supported\n");
            return 1;
        }
        bool value;
        if (!network_bool(a[n] == '=' ? a + n + 1 : NULL, &value)) {
            fprintf(stderr, "Invalid network selector: %s\n", arg);
            return 1;
        }
        bool *target = i % 2 ? &ctx->regtest : &ctx->testnet;
        if (i < 2) *target = value;
        else if (!GetArg(names[i - 2], NULL)) *target = !value;
        return -1;
    }
    return -2;
}

int args_network_finish(const struct app_context *ctx)
{
    if (ctx->testnet && ctx->regtest) {
        fprintf(stderr, "Conflicting network selectors: testnet and regtest cannot both be enabled\n");
        return 1;
    }
    return 0;
}

/* Preserve the existing unknown-option warning wording and suggestions. */
void args_warn_unrecognized(const char *arg)
{
    char suggest[24] = {0};
    if (cli_flag_classify(arg, suggest, sizeof(suggest)) != CLI_FLAG_OK) {
        fprintf(stderr,
                "Warning: unrecognized flag '%s' (ignored) — "
                "z23 flags use a single dash with '=' "
                "joining the value; did you mean %s?\n", arg, suggest);
    } else {
        fprintf(stderr,
                "Warning: unrecognized flag '%s' (ignored) — check "
                "spelling or docs/RUNBOOK.md; this is not a supported "
                "z23 flag.\n", arg);
    }
}

/* Start-here lines name the program, not a long argv[0] path. Both
 * separators, so a Windows path still prints z23 or z23-dev. Long or
 * non-ASCII names fall back to z23 to preserve pure ASCII <= 78 cols. */
static const char *usage_prog_base(const char *prog)
{
    const char *slash;
    const char *bslash;
    const char *base;
    size_t len = 0;
    if (!prog || prog[0] == '\0')
        return "z23";
    slash = strrchr(prog, '/');
    bslash = strrchr(prog, '\\');
    if (bslash && (!slash || bslash > slash))
        slash = bslash;
    base = slash ? slash + 1 : prog;
    if (base[0] == '\0')
        return "z23";
    for (; base[len] != '\0'; ++len) {
        unsigned char c = (unsigned char)base[len];
        if (len >= 12 || c < 0x21u || c > 0x7Eu)
            return "z23";
    }
    return base;
}

void print_usage(const char *prog)
{
    const char *name = usage_prog_base(prog);
    printf("Start here:\n");
    printf("  %s start    Run in foreground. Bare %s opens the menu.\n", name, name);
    printf("  %s status             How the node is doing, and what to do next\n", name);
    printf("  %s wiki               Read the built-in guides\n", name);
    printf("  %s card     Pick a task. Try %s lab run --demo (Linux).\n", name, name);
    printf("  %s lab run <file.c>   Compile and run one C23 file in a sandbox\n", name);
    printf("  %s app list           Apps you can open, copy, build and share\n", name);
    printf("  %s fleet doctor       Check your Personal Compute Network health\n", name);
    printf("  %s discover help      Find every command by task\n", name);
    printf("  %s --help-all         Every command and node option\n", name);
}
