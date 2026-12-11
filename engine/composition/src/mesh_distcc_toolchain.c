/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: cached local path-free toolchain fingerprint discovery for "c23cc". */

#include "mesh_distcc_internal.h"

#if defined(_WIN32)
#include "platform/file_stream.h"
#endif
#include "platform/toolchain.h"
#include "sha3/sha3.h"
#include "util/spawn.h"

#include <stdio.h>
#include <string.h>

static zcl_once_t g_fp_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_fp_mu;
static bool g_fp_cached = false;
static uint8_t g_fp_cached_val[32];
static char g_fp_driver[ZCL_TOOLCHAIN_PATH_SIZE];

#if defined(__APPLE__)
/* Keep in sync with the confined TU verifier's Darwin compiler allowlist. */
static const char mdt_macos_clt_driver[] =
    "/Library/Developer/CommandLineTools/usr/bin/clang";
#endif

#ifdef ZCL_TESTING
static bool g_fp_override_set = false;
static uint8_t g_fp_override[32];
#endif

static void mdt_once_init(void)
{
    zcl_mutex_init(&g_fp_mu);
}

static void mdt_init(void)
{
    (void)zcl_once_call(&g_fp_once, mdt_once_init);
}

static bool mdt_sha3_file(const char *path, uint8_t out[32])
{
    memset(out, 0, 32);
    if (!path || !path[0])
        return false;
#if defined(_WIN32)
    FILE *f = platform_file_stream_open_read(path);
#else
    FILE *f = fopen(path, "rb");
#endif
    if (!f)
        return false;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    uint8_t buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        sha3_256_write(&sha, buf, n);
    bool clean = !ferror(f);
    if (fclose(f) != 0)
        clean = false;
    if (!clean)
        return false;
    sha3_256_finalize(&sha, out);
    return true;
}

static bool mdt_toolchain_query(void *ctx, const char *const argv[],
                                char *out, size_t cap)
{
    (void)ctx;
    out[0] = '\0';
#if defined(_WIN32)
    /* Capture adds a final NUL. Leave a nonzero tail so embedded NUL bytes
     * are distinguishable from that terminator. A full buffer is ambiguous. */
    memset(out, 1, cap);
    if (zcl_spawn_capture(argv, out, cap, 10000) != 0) {
        out[0] = '\0';
        return false;
    }
    size_t n = strlen(out);
    return n > 0 && n < cap - 1 && !memchr(out + n + 1, 0, cap - n - 1);
#else
    if (zcl_spawn_capture(argv, out, cap, 10000) != 0 || !out[0])
        return false;
    out[strcspn(out, "\r\n")] = '\0';
    return out[0] != '\0';
#endif
}

static bool mdt_compute_local_fp(uint8_t out_fp[32],
                                 char driver[ZCL_TOOLCHAIN_PATH_SIZE])
{
    memset(out_fp, 0, 32);
    struct platform_toolchain_descriptor desc;
    if (!platform_toolchain_capture_descriptor(mdt_toolchain_query, NULL, &desc))
        return false;
#if defined(__APPLE__)
    /* Only advertise the real driver the TU verifier can execute directly. */
    if (strcmp(desc.compiler_backend, mdt_macos_clt_driver) != 0)
        return false;
#endif
    struct vcs_dist_toolchain_id tid;
    memset(&tid, 0, sizeof(tid));
    const char *triple = desc.host_triple[0] ? desc.host_triple : desc.target;
    int n = snprintf(tid.target_triple, sizeof(tid.target_triple), "%s", triple);
    if (n <= 0 || (size_t)n >= sizeof(tid.target_triple))
        return false;
    if (!mdt_sha3_file(desc.compiler_driver, tid.driver_sha3))
        return false;
    if (desc.compiler_backend[0] &&
        !mdt_sha3_file(desc.compiler_backend, tid.backend_sha3))
        return false;
    if (desc.assembler[0] &&
        !mdt_sha3_file(desc.assembler, tid.assembler_sha3))
        return false;
    struct sha3_256_ctx abi;
    sha3_256_init(&abi);
    sha3_256_write(&abi, (const uint8_t *)desc.full_version,
                   strlen(desc.full_version) + 1u);
    sha3_256_write(&abi, (const uint8_t *)desc.platform_contract,
                   strlen(desc.platform_contract) + 1u);
#if defined(__APPLE__)
    /* Exclude objects produced with the old deployment or driver defaults. */
    static const uint8_t deployment_policy[] = "distcc.macos.pinned-clt.v1";
    sha3_256_write(&abi, deployment_policy, sizeof(deployment_policy));
#endif
    sha3_256_finalize(&abi, tid.abi_digest);
    if (!vcs_dist_toolchain_fingerprint(&tid, out_fp))
        return false;
#if defined(__APPLE__)
    /* The Apple backend is the real Clang driver behind /usr/bin/cc. */
    memcpy(driver, desc.compiler_backend, strlen(desc.compiler_backend) + 1u);
#else
    memcpy(driver, desc.compiler_driver, strlen(desc.compiler_driver) + 1u);
#endif
    return true;
}

bool mesh_distcc_local_toolchain_fp_with_driver(
    uint8_t out_fp[32], char driver[ZCL_TOOLCHAIN_PATH_SIZE])
{
    if (!out_fp)
        return false;
    memset(out_fp, 0, 32);
    mdt_init();
    zcl_mutex_lock(&g_fp_mu);
#ifdef ZCL_TESTING
    if (g_fp_override_set) {
        memcpy(out_fp, g_fp_override, 32);
        if (driver) {
#if defined(__APPLE__)
            memcpy(driver, mdt_macos_clt_driver, sizeof mdt_macos_clt_driver);
#else
            driver[0] = '\0';
#endif
        }
        zcl_mutex_unlock(&g_fp_mu);
        return true;
    }
#endif
    if (g_fp_cached) {
        memcpy(out_fp, g_fp_cached_val, 32);
        if (driver)
            memcpy(driver, g_fp_driver, strlen(g_fp_driver) + 1u);
        zcl_mutex_unlock(&g_fp_mu);
        return true;
    }
    zcl_mutex_unlock(&g_fp_mu);

    uint8_t computed[32];
    char resolved[ZCL_TOOLCHAIN_PATH_SIZE];
    if (!mdt_compute_local_fp(computed, resolved))
        return false;
    zcl_mutex_lock(&g_fp_mu);
    memcpy(g_fp_cached_val, computed, 32);
    memcpy(g_fp_driver, resolved, strlen(resolved) + 1u);
    g_fp_cached = true;
    memcpy(out_fp, computed, 32);
    if (driver)
        memcpy(driver, resolved, strlen(resolved) + 1u);
    zcl_mutex_unlock(&g_fp_mu);
    return true;
}

bool mesh_distcc_local_toolchain_fp(uint8_t out_fp[32])
{
    return mesh_distcc_local_toolchain_fp_with_driver(out_fp, NULL);
}

#ifdef ZCL_TESTING
void mesh_distcc_test_reset_toolchain_cache(void)
{
    mdt_init();
    zcl_mutex_lock(&g_fp_mu);
    g_fp_cached = false;
    zcl_mutex_unlock(&g_fp_mu);
}

void mesh_distcc_test_set_toolchain_fp(const uint8_t fp[32])
{
    mdt_init();
    zcl_mutex_lock(&g_fp_mu);
    if (fp) {
        memcpy(g_fp_override, fp, 32);
        g_fp_override_set = true;
    } else {
        g_fp_override_set = false;
    }
    zcl_mutex_unlock(&g_fp_mu);
}

void mesh_distcc_test_clear_toolchain_fp(void)
{
    mesh_distcc_test_set_toolchain_fp(NULL);
}
#endif
