/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhotcc/zhotcc.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void init_demo_elf(uint8_t buf[96])
{
    memset(buf, 0, 96u);
    buf[0] = 0x7fu;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = 2u;
    buf[5] = 1u;
    buf[6] = 1u;
    buf[16] = 3u;
    buf[18] = 62u;
    buf[64] = 0x42u;
}

int main(void)
{
    static const char k_source[] =
        "double step_dt(double v, double dt) { return v + 9.81 * dt; }\n";
    static const char k_diag_sample[] =
        "<stdin>:1:24: warning: implicit conversion [-Wconversion]\n"
        "<stdin>:1:1: note: in hot module 'arena_sim'\n";

    uint8_t abi_hash[ZHCC_DIGEST_LEN];
    zsha256("zgamemodule.abi.v1", 18u, abi_hash);

    struct zhcc_pch_key_input key_in;
    memset(&key_in, 0, sizeof(key_in));
    key_in.compiler_id = "clang-23.1.6";
    key_in.target = ZHCC_TARGET_LINUX_X64_SO;
    key_in.opt_level = ZHCC_OPT_O1;
    memcpy(key_in.abi_header_digest, abi_hash, ZHCC_DIGEST_LEN);

    uint8_t pch_key[ZHCC_DIGEST_LEN];
    if (zhcc_compute_pch_key(&key_in, pch_key) != ZHCC_OK)
        return 1;

    struct zhcc_stream_spec sspec;
    memset(&sspec, 0, sizeof(sspec));
    sspec.compiler = "clang-23";
    sspec.target = ZHCC_TARGET_LINUX_X64_SO;
    sspec.opt_level = ZHCC_OPT_O1;
    sspec.pch_path = "/var/cache/zhotcc/abi.pch";
    sspec.out_path = "/var/cache/zhotcc/arena_sim.so";

    struct zhcc_argv_plan plan;
    if (zhcc_build_stream_argv(&sspec, &plan) != ZHCC_OK)
        return 1;

    struct zhcc_req_capsule req;
    memset(&req, 0, sizeof(req));
    req.abi_version = ZHCC_ABI_VERSION;
    req.target = ZHCC_TARGET_LINUX_X64_SO;
    req.generation = 1u;
    memcpy(req.abi_hash, abi_hash, ZHCC_DIGEST_LEN);
    snprintf(req.module_name, sizeof(req.module_name), "%s", "arena_sim");
    req.source = (const uint8_t *)k_source;
    req.source_len = (uint32_t)(sizeof(k_source) - 1u);

    uint8_t wire[512];
    size_t wire_len = 0;
    if (zhcc_req_encode(&req, wire, sizeof(wire), &wire_len) != ZHCC_OK)
        return 1;

    struct zhcc_req_capsule dec_req;
    if (zhcc_req_decode(wire, wire_len, &dec_req) != ZHCC_OK)
        return 1;

    struct zhcc_diag_list diags;
    if (zhcc_parse_diagnostics(k_diag_sample, sizeof(k_diag_sample) - 1u, &diags) != ZHCC_OK)
        return 1;

    uint8_t elf[96];
    init_demo_elf(elf);
    struct zhcc_bin_capsule bin;
    memset(&bin, 0, sizeof(bin));
    bin.abi_version = ZHCC_ABI_VERSION;
    bin.target = ZHCC_TARGET_LINUX_X64_SO;
    bin.generation = 1u;
    memcpy(bin.abi_hash, abi_hash, ZHCC_DIGEST_LEN);
    memcpy(bin.source_digest, dec_req.source_digest, ZHCC_DIGEST_LEN);
    zsha256(elf, sizeof(elf), bin.image_digest);
    bin.compile_us = 21400u;
    bin.link_us = 8044u;
    bin.pch_hit = true;
    bin.binary = elf;
    bin.binary_len = sizeof(elf);

    uint8_t pool[ZHCC_CACHE_SLOTS * 128u];
    struct zhcc_cache cache;
    struct zhcc_bin_capsule hit;
    if (zhcc_cache_init(&cache, pool, sizeof(pool)) != ZHCC_OK ||
        zhcc_cache_store(&cache, &bin) != ZHCC_OK ||
        zhcc_cache_lookup(&cache, ZHCC_TARGET_LINUX_X64_SO, abi_hash,
                          dec_req.source_digest, &hit) != ZHCC_OK)
        return 1;

    uint64_t state_digest = zhcc_cache_state_digest(&cache);
    uint64_t diag_digest = zhcc_diag_digest(&diags);

    printf("zhotcc plan target=%s argc=%u cmd0=%s\n",
           zhcc_target_name(sspec.target), plan.argc, plan.argv[0]);
    printf("zhotcc stream schema=%s req_bytes=%zu\n", ZHCC_WIRE_SCHEMA, wire_len);
    printf("zhotcc diagnostics total=%u errors=%u warnings=%u notes=%u digest=0x%016" PRIx64 "\n",
           diags.count, diags.error_count, diags.warning_count, diags.note_count, diag_digest);
    printf("zhotcc cache hit=1 gen=%" PRIu64 " state_digest=0x%016" PRIx64 "\n",
           hit.generation, state_digest);
    return 0;
}
