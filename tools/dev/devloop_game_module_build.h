/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Declare the standalone game module build inputs and receipt. */
#ifndef ZCL_DEVLOOP_GAME_MODULE_BUILD_H
#define ZCL_DEVLOOP_GAME_MODULE_BUILD_H

#include "sha3/sha3.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct zcl_game_module_options {
    const char *plan;
    const char *out;
    const char *cache_dir;
    char *const *sources;
    size_t source_count;
    size_t jobs;
    bool pch;
    bool win64;
};

struct zcl_game_module_receipt {
    char image_sha3[65];
    size_t make_invocations;
    bool pch_hit;
    size_t cache_hits;
    size_t cache_misses;
    int64_t compile_us;
    int64_t link_us;
    int64_t total_us;
};

/* Paths in the frozen plan are relative to the build's working directory.
 * On failure, diagnostics go to stderr and the previous output is preserved. */
bool zcl_game_module_build(const struct zcl_game_module_options *options,
                           struct zcl_game_module_receipt *receipt);

bool zcl_game_module_hash_file(const char *path, unsigned char digest[SHA3_256_OUTPUT_SIZE],
                              bool sync);
bool zcl_game_module_hash_deps(const char *path, unsigned char digest[SHA3_256_OUTPUT_SIZE]);
bool zcl_game_module_hash_compiler(const char *path, unsigned char digest[SHA3_256_OUTPUT_SIZE]);
int64_t zcl_game_module_monotonic_us(void);

struct zcl_game_module_daemon_options {
    const char *plan;
    const char *cache_dir;
    const char *publish_dir;
    size_t jobs;
    bool pch;
};

/* Validate the frozen build plan and optionally pre-warm the host ABI PCH once. */
bool zcl_game_module_prepare_daemon(const char *plan_path, const char *cache_dir,
                                    bool warm_pch, bool *pch_warm_out);

/* Run the persistent streaming C23 hot-compiler daemon on stdin/stdout. */
int zcl_game_module_daemon_run(const struct zcl_game_module_daemon_options *options);

#endif
