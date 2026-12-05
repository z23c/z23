/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Run a standalone subsystem against its signed local verdict history. */
#include "dev_proof_rootless_vmmr_skip.h"

/* The node's source glob includes this file, but links no development proof runner. */
#if defined(ZCL_SUB_VMMR_STANDALONE) || defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
#include "base/hex.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif

enum option { STORE, ROOT, SUB, BIN, MANIFEST, BUILD, POLICY, NONCE, OPTION_COUNT };

struct arguments {
    const char *value[OPTION_COUNT];
    uint8_t build[32], policy[32];
    uint64_t nonce;
    bool force_cold;
    bool json;
};

static bool parse_options(int argc, char **argv, struct arguments *args)
{
    static const char *const names[] = {
        "--store", "--root", "--sub", "--bin", "--manifest", "--build-id",
        "--policy-id", "--nonce",
    };
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--force-cold")) {
            if (args->force_cold) return false;
            args->force_cold = true;
            continue;
        }
        if (!strcmp(argv[i], "--json")) {
            if (args->json) return false;
            args->json = true;
            continue;
        }
        size_t opt = 0;
        while (opt < OPTION_COUNT && strcmp(argv[i], names[opt])) ++opt;
        if (opt == OPTION_COUNT || args->value[opt] || ++i == argc ||
            !argv[i][0] || !strncmp(argv[i], "--", 2))
            return false;
        args->value[opt] = argv[i];
    }
    return true;
}

static bool parse_nonce(const char *value, uint64_t *nonce)
{
    *nonce = 1;
    if (!value) return true;
    if (value[strspn(value, "0123456789")]) return false;
    errno = 0;
    unsigned long long parsed = strtoull(value, NULL, 10);
    if (errno == ERANGE || parsed > UINT64_MAX) return false;
    *nonce = (uint64_t)parsed;
    return true;
}

static bool validate(struct arguments *args)
{
    for (size_t opt = STORE; opt <= POLICY; ++opt)
        if (!args->value[opt]) return false;
    const char *sub = args->value[SUB];
    return !sub[strspn(sub, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")] &&
           zcl_hex_decode(args->value[BUILD], args->build, sizeof(args->build)) &&
           zcl_hex_decode(args->value[POLICY], args->policy, sizeof(args->policy)) &&
           parse_nonce(args->value[NONCE], &args->nonce);
}

static int run(const struct arguments *args, struct zcl_dev_vmmr_sub_run_result *result)
{
#if !defined(_WIN32)
    /* Slice 4D inherits stdout into the test child. Keep it on stderr and
     * retain the verdict stream in a descriptor the child cannot inherit. */
    int output = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    if (output < 0) return -1;
    if (dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        (void)close(output);
        return -1;
    }
#endif
    (void)zcl_dev_vmmr_run_subsystem(args->value[STORE], args->value[ROOT], args->value[SUB],
        args->value[BIN], args->value[MANIFEST], args->build, args->policy,
        args->nonce, args->force_cold, result);
#if !defined(_WIN32)
    int flushed = fflush(stdout);
    int restored = dup2(output, STDOUT_FILENO);
    (void)close(output);
    if (flushed == EOF || restored < 0) return -1;
#endif
    return 0;
}

int zcl_sub_vmmr_cli_run(int argc, char **argv);
int zcl_sub_vmmr_cli_run(int argc, char **argv)
{
    struct arguments args = {0};
    if (!parse_options(argc, argv, &args) || !validate(&args)) {
        fputs("usage: sub_vmmr_run --store <dir> --root <dir> --sub <name> "
              "--bin <rel_path> --manifest <rel_path> --build-id <64-hex> "
              "--policy-id <64-hex> [--nonce <u64>] [--force-cold] [--json]\n", stderr);
        return 2;
    }

    struct zcl_dev_vmmr_sub_run_result result;
    if (run(&args, &result) != 0) {
        fputs("sub_vmmr_run: cannot isolate the verdict stream\n", stderr);
        return 2;
    }
    static const char *const outcomes[] = {
        [SUB_SKIPPED_VERIFIED] = "SUB_SKIPPED_VERIFIED",
        [SUB_RAN_PASSED_RECORDED] = "SUB_RAN_PASSED_RECORDED",
        [SUB_RAN_PASSED_AUDIT] = "SUB_RAN_PASSED_AUDIT",
        [SUB_RAN_FAILED] = "SUB_RAN_FAILED",
        [SUB_REFUSED_INVALID] = "SUB_REFUSED_INVALID",
    };
    char closure[65];
    zcl_hex_encode(result.closure_root, sizeof(result.closure_root), closure);
    /* --sub is validated to [A-Za-z0-9_-] ASCII and every other field is a
     * fixed identifier, hex or integer, so no JSON string needs escaping. */
    int written;
    if (args.json)
        written = printf("{\"schema\":\"zcl.sub_vmmr_verdict.v1\",\"sub\":\"%s\","
                         "\"outcome\":\"%s\",\"child_exit\":%d,\"elapsed_us\":%" PRIu64 ","
                         "\"inputs_hashed\":%zu,\"closure\":\"%s\"}\n",
                         args.value[SUB], outcomes[result.outcome], result.child_exit_code,
                         result.elapsed_us, result.inputs_hashed, closure);
    else
        written = printf("SUBSYSTEM VMMR VERDICT sub=%s outcome=%s child_exit=%d "
                         "elapsed_us=%" PRIu64 " inputs_hashed=%zu closure=%s\n",
                         args.value[SUB], outcomes[result.outcome], result.child_exit_code,
                         result.elapsed_us, result.inputs_hashed, closure);
    if (written < 0 || fflush(stdout) == EOF)
        return 2;
    if (result.outcome == SUB_REFUSED_INVALID) return 2;
    return result.outcome == SUB_RAN_FAILED;
}

#if defined(ZCL_SUB_VMMR_STANDALONE)
int main(int argc, char **argv)
{
    return zcl_sub_vmmr_cli_run(argc, argv);
}
#endif
#endif
