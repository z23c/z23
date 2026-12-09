/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: cached local path-free toolchain fingerprint discovery for "c23cc". */

#include "mesh_distcc_internal.h"

#include "platform/toolchain.h"
#include "sha3/sha3.h"
#include "util/spawn.h"

#include <stdio.h>
#include <string.h>

static zcl_once_t g_fp_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_fp_mu;
static bool g_fp_cached = false;
static uint8_t g_fp_cached_val[32];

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

#if !defined(_WIN32)
static bool mdt_sha3_file(const char *path, uint8_t out[32])
{
    if (!path || !path[0])
        return false;
    FILE *f = fopen(path, "rb");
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
    if (zcl_spawn_capture(argv, out, cap, 10000) != 0 || !out[0])
        return false;
    out[strcspn(out, "\r\n")] = '\0';
    return out[0] != '\0';
}

static bool mdt_compute_local_fp(uint8_t out_fp[32])
{
    struct platform_toolchain_descriptor desc;
    memset(&desc, 0, sizeof(desc));
    if (!platform_toolchain_capture_descriptor(mdt_toolchain_query, NULL, &desc))
        return false;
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
    sha3_256_finalize(&abi, tid.abi_digest);
    return vcs_dist_toolchain_fingerprint(&tid, out_fp);
}
#endif

bool mesh_distcc_local_toolchain_fp(uint8_t out_fp[32])
{
    if (!out_fp)
        return false;
    mdt_init();
    zcl_mutex_lock(&g_fp_mu);
#ifdef ZCL_TESTING
    if (g_fp_override_set) {
        memcpy(out_fp, g_fp_override, 32);
        zcl_mutex_unlock(&g_fp_mu);
        return true;
    }
#endif
    if (g_fp_cached) {
        memcpy(out_fp, g_fp_cached_val, 32);
        zcl_mutex_unlock(&g_fp_mu);
        return true;
    }
    zcl_mutex_unlock(&g_fp_mu);

#if defined(_WIN32)
    return false;
#else
    uint8_t computed[32];
    if (!mdt_compute_local_fp(computed))
        return false;
    zcl_mutex_lock(&g_fp_mu);
    memcpy(g_fp_cached_val, computed, 32);
    g_fp_cached = true;
    memcpy(out_fp, computed, 32);
    zcl_mutex_unlock(&g_fp_mu);
    return true;
#endif
}

#ifdef ZCL_TESTING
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
