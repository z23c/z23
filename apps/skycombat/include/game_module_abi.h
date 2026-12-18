/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: frozen gameplay module descriptor shared by the builder and TUs. */
#ifndef ZCL_GAME_MODULE_ABI_H
#define ZCL_GAME_MODULE_ABI_H

#include <stdint.h>

#define ZGM_BUILD_ABI_V1 1u
#define ZGM_BUILD_SYMBOL "zgm_module_manifest"

/* The raw image cannot contain its own hash. The host supplies the measured
 * SHA3-256 at load time and verifies the digest bound by the module. */
struct zgm_build_manifest {
    uint32_t abi_version;
    uint32_t size;
    void (*bind_image)(const unsigned char measured[32], unsigned char image_digest[32]);
};

#if defined(_WIN32)
#define ZGM_EXPORT __declspec(dllexport)
#else
#define ZGM_EXPORT __attribute__((visibility("default")))
#endif
extern const struct zgm_build_manifest zgm_module_manifest;
#endif
