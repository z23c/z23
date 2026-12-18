/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhotcc/zhotcc.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

static void check_cond(bool cond, const char *expr, int line)
{
    if (!cond) {
        fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        g_failures++;
    }
}

#define CHECK(c) check_cond((c), #c, __LINE__)

static void make_elf64_so(uint8_t buf[96], uint8_t tag)
{
    memset(buf, 0, 96u);
    buf[0] = 0x7fu;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = 2u;  /* ELFCLASS64 */
    buf[5] = 1u;  /* ELFDATA2LSB */
    buf[6] = 1u;  /* EV_CURRENT */
    buf[16] = 3u; /* ET_DYN */
    buf[18] = 62u; /* EM_X86_64 */
    buf[64] = tag;
}

static void make_pe64_dll(uint8_t buf[128], uint8_t tag)
{
    memset(buf, 0, 128u);
    buf[0] = 'M';
    buf[1] = 'Z';
    buf[60] = 64u; /* e_lfanew = 64 */
    buf[64] = 'P';
    buf[65] = 'E';
    buf[66] = 0u;
    buf[67] = 0u;
    buf[68] = 0x64u; /* 0x8664 AMD64 */
    buf[69] = 0x86u;
    buf[86] = 0x00u; /* 0x2000 IMAGE_FILE_DLL */
    buf[87] = 0x20u;
    buf[96] = tag;
}

static void make_macho64_dylib(uint8_t buf[64], uint8_t tag)
{
    memset(buf, 0, 64u);
    buf[0] = 0xcfu;
    buf[1] = 0xfau;
    buf[2] = 0xedu;
    buf[3] = 0xfeu;
    buf[4] = 0x07u; /* CPU_TYPE_X86_64 = 0x01000007 */
    buf[7] = 0x01u;
    buf[12] = 0x06u; /* MH_DYLIB */
    buf[32] = tag;
}

static void fill_digest(uint8_t out[ZHCC_DIGEST_LEN], const char *seed)
{
    zsha256(seed, strlen(seed), out);
}

static void test_stream_req_roundtrip(void)
{
    static const char k_src[] = "int hot_step(int x) { return x + 1; }\n";
    struct zhcc_req_capsule req;
    memset(&req, 0, sizeof(req));
    req.abi_version = ZHCC_ABI_VERSION;
    req.target = ZHCC_TARGET_LINUX_X64_SO;
    req.generation = 7u;
    fill_digest(req.abi_hash, "abi.v1");
    snprintf(req.module_name, sizeof(req.module_name), "%s", "physics_v1");
    req.source = (const uint8_t *)k_src;
    req.source_len = (uint32_t)(sizeof(k_src) - 1u);

    uint8_t wire[512];
    size_t wire_len = 0;
    CHECK(zhcc_req_encode(&req, wire, sizeof(wire), &wire_len) == ZHCC_OK);
    CHECK(wire_len == (size_t)ZHCC_REQ_OVERHEAD_BYTES + req.source_len);

    /* Chunked ingestion with small 7-byte chunks. */
    uint8_t acc[512];
    struct zhcc_stream_ingest ing;
    CHECK(zhcc_stream_ingest_init(&ing, acc, sizeof(acc)) == ZHCC_OK);
    for (size_t off = 0; off < wire_len; off += 7u) {
        size_t chunk = (wire_len - off < 7u) ? (wire_len - off) : 7u;
        CHECK(zhcc_stream_ingest_chunk(&ing, wire + off, chunk) == ZHCC_OK);
    }

    enum zhcc_ingest_kind kind = ZHCC_INGEST_UNKNOWN;
    struct zhcc_req_capsule dec;
    CHECK(zhcc_stream_ingest_finish(&ing, &kind, &dec, NULL) == ZHCC_OK);
    CHECK(kind == ZHCC_INGEST_REQUEST);
    CHECK(dec.generation == 7u);
    CHECK(dec.target == ZHCC_TARGET_LINUX_X64_SO);
    CHECK(strcmp(dec.module_name, "physics_v1") == 0);
    CHECK(dec.source_len == req.source_len);
    CHECK(memcmp(dec.source, k_src, req.source_len) == 0);
}

static void test_stream_adversarial(void)
{
    static const char k_src[] = "int f(void) { return 42; }\n";
    struct zhcc_req_capsule req;
    memset(&req, 0, sizeof(req));
    req.abi_version = ZHCC_ABI_VERSION;
    req.target = ZHCC_TARGET_LINUX_X64_SO;
    req.generation = 1u;
    fill_digest(req.abi_hash, "abi.v1");
    snprintf(req.module_name, sizeof(req.module_name), "%s", "mod_a");
    req.source = (const uint8_t *)k_src;
    req.source_len = (uint32_t)(sizeof(k_src) - 1u);

    uint8_t wire[512];
    size_t wire_len = 0;
    CHECK(zhcc_req_encode(&req, wire, sizeof(wire), &wire_len) == ZHCC_OK);

    struct zhcc_req_capsule out;
    /* Truncated frame. */
    CHECK(zhcc_req_decode(wire, wire_len - 1u, &out) == ZHCC_ERR_CORRUPT);

    /* Trailing byte rejected. */
    wire[wire_len] = 0xAAu;
    CHECK(zhcc_req_decode(wire, wire_len + 1u, &out) == ZHCC_ERR_CORRUPT);

    /* Corrupted payload digest rejected. */
    wire[ZHCC_REQ_HEADER_BYTES] ^= 0x01u;
    CHECK(zhcc_req_decode(wire, wire_len, &out) == ZHCC_ERR_DIGEST);
    wire[ZHCC_REQ_HEADER_BYTES] ^= 0x01u;

    /* Bad magic rejected early in streaming ingest. */
    static const uint8_t bad_magic[16] = {
        'B', 'A', 'D', 'M', 'A', 'G', 'I', 'C',
        '1', '2', '3', '4', '5', '6', '7', '8'
    };
    uint8_t acc[512];
    struct zhcc_stream_ingest ing;
    CHECK(zhcc_stream_ingest_init(&ing, acc, sizeof(acc)) == ZHCC_OK);
    CHECK(zhcc_stream_ingest_chunk(&ing, bad_magic, sizeof(bad_magic)) == ZHCC_ERR_MAGIC);

    /* Trailing chunk in streaming ingest rejected. */
    CHECK(zhcc_stream_ingest_init(&ing, acc, sizeof(acc)) == ZHCC_OK);
    CHECK(zhcc_stream_ingest_chunk(&ing, wire, wire_len) == ZHCC_OK);
    uint8_t extra = 0x55u;
    CHECK(zhcc_stream_ingest_chunk(&ing, &extra, 1u) == ZHCC_ERR_CORRUPT);
}

static void test_stream_bin_roundtrip(void)
{
    uint8_t elf[96];
    make_elf64_so(elf, 0x33u);

    struct zhcc_bin_capsule bin;
    memset(&bin, 0, sizeof(bin));
    bin.abi_version = ZHCC_ABI_VERSION;
    bin.target = ZHCC_TARGET_LINUX_X64_SO;
    bin.generation = 4u;
    fill_digest(bin.abi_hash, "abi.v1");
    fill_digest(bin.source_digest, "src.v4");
    bin.compile_us = 21400u;
    bin.link_us = 8044u;
    bin.pch_hit = true;
    bin.binary = elf;
    bin.binary_len = sizeof(elf);

    uint8_t wire[512];
    size_t wire_len = 0;
    CHECK(zhcc_bin_encode(&bin, wire, sizeof(wire), &wire_len) == ZHCC_OK);
    CHECK(wire_len == (size_t)ZHCC_BIN_OVERHEAD_BYTES + sizeof(elf));

    /* Corrupt reserved byte. */
    wire[137u] = 1u;
    struct zhcc_bin_capsule dec;
    CHECK(zhcc_bin_decode(wire, wire_len, &dec) == ZHCC_ERR_CORRUPT);
    wire[137u] = 0u;

    /* Stream decode 1 byte at a time. */
    uint8_t acc[512];
    struct zhcc_stream_ingest ing;
    CHECK(zhcc_stream_ingest_init(&ing, acc, sizeof(acc)) == ZHCC_OK);
    for (size_t i = 0; i < wire_len; ++i)
        CHECK(zhcc_stream_ingest_chunk(&ing, wire + i, 1u) == ZHCC_OK);
    enum zhcc_ingest_kind kind = ZHCC_INGEST_UNKNOWN;
    CHECK(zhcc_stream_ingest_finish(&ing, &kind, NULL, &dec) == ZHCC_OK);
    CHECK(kind == ZHCC_INGEST_BINARY);
    CHECK(dec.pch_hit == true);
    CHECK(dec.compile_us == 21400u);
    CHECK(dec.link_us == 8044u);
    CHECK(dec.binary_len == sizeof(elf));
    CHECK(memcmp(dec.binary, elf, sizeof(elf)) == 0);
}

static void test_plan_pch_and_argv(void)
{
    struct zhcc_pch_key_input k1;
    memset(&k1, 0, sizeof(k1));
    k1.compiler_id = "clang-23.1.6";
    k1.target = ZHCC_TARGET_LINUX_X64_SO;
    k1.opt_level = ZHCC_OPT_O1;
    fill_digest(k1.abi_header_digest, "abi.h.v1");

    uint8_t key_a[ZHCC_DIGEST_LEN];
    uint8_t key_b[ZHCC_DIGEST_LEN];
    uint8_t key_c[ZHCC_DIGEST_LEN];
    CHECK(zhcc_compute_pch_key(&k1, key_a) == ZHCC_OK);
    CHECK(zhcc_compute_pch_key(&k1, key_b) == ZHCC_OK);
    CHECK(zsha256_compare(key_a, key_b) == 0);

    k1.opt_level = ZHCC_OPT_O2;
    CHECK(zhcc_compute_pch_key(&k1, key_c) == ZHCC_OK);
    CHECK(zsha256_compare(key_a, key_c) != 0);

    const char *incs[] = { "/tmp/zhotcc/include" };
    struct zhcc_pch_spec pspec;
    memset(&pspec, 0, sizeof(pspec));
    pspec.compiler = "clang-23";
    pspec.target = ZHCC_TARGET_LINUX_X64_SO;
    pspec.opt_level = ZHCC_OPT_O1;
    pspec.abi_header_path = "/tmp/zhotcc/abi.h";
    pspec.pch_out_path = "/tmp/zhotcc/abi.pch";
    pspec.include_dirs = incs;
    pspec.include_dir_count = 1u;

    struct zhcc_argv_plan plan;
    CHECK(zhcc_build_pch_argv(&pspec, &plan) == ZHCC_OK);
    CHECK(plan.argc >= 10u);
    CHECK(strcmp(plan.argv[0], "clang-23") == 0);
    CHECK(plan.argv[plan.argc] == NULL);

    struct zhcc_stream_spec sspec;
    memset(&sspec, 0, sizeof(sspec));
    sspec.compiler = "clang-23";
    sspec.target = ZHCC_TARGET_LINUX_X64_SO;
    sspec.opt_level = ZHCC_OPT_O1;
    sspec.pch_path = "/tmp/zhotcc/abi.pch";
    sspec.out_path = "/tmp/zhotcc/mod.so";
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_OK);
    CHECK(strcmp(plan.argv[1], "-std=c23") == 0);
    CHECK(strcmp(plan.argv[4], "-") == 0);
    CHECK(strcmp(plan.argv[5], "-include-pch") == 0);

    /* MinGW Windows cross target. */
    sspec.compiler = "x86_64-w64-mingw32-gcc";
    sspec.target = ZHCC_TARGET_WIN64_DLL;
    sspec.pch_path = NULL;
    sspec.out_path = "/tmp/zhotcc/mod.dll";
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_OK);
    CHECK(strcmp(plan.argv[0], "x86_64-w64-mingw32-gcc") == 0);
    CHECK(strcmp(plan.argv[1], "-std=c2x") == 0);
}

static void test_plan_policy_rejections(void)
{
    struct zhcc_stream_spec sspec;
    memset(&sspec, 0, sizeof(sspec));
    sspec.compiler = "clang-23";
    sspec.target = ZHCC_TARGET_LINUX_X64_SO;
    sspec.opt_level = ZHCC_OPT_O1;
    sspec.pch_path = "/tmp/zhotcc/abi.pch";
    sspec.out_path = "/tmp/zhotcc/mod.so";

    struct zhcc_argv_plan plan;
    const char *bad_lto[] = { "-flto=thin" };
    sspec.extra_flags = bad_lto;
    sspec.extra_flag_count = 1u;
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_ERR_POLICY);

    const char *bad_plugin[] = { "-Wl,--plugin=evil.so" };
    sspec.extra_flags = bad_plugin;
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_ERR_POLICY);

    sspec.extra_flags = NULL;
    sspec.extra_flag_count = 0u;
    sspec.pch_path = "/tmp/../etc/passwd";
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_ERR_POLICY);

    sspec.pch_path = "/tmp/zhotcc/abi.pch";
    sspec.out_path = "/tmp/mod.so;rm -rf /";
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_ERR_POLICY);

    sspec.out_path = "/tmp/mod\n.so";
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_ERR_POLICY);

    /* Traversal & plugin/linker/wrapper injection vectors in extra_flags. */
    static const char *const k_bad_flags[] = {
        "-I../secret",
        "-L../evil",
        "--sysroot=../etc",
        "-Wl,-rpath,../evil",
        "-Wl,-plugin=evil.so",
        "-Wl,-PLUGIN=evil.so",
        "-fpass-plugin=evil.so",
        "-Wl,-flto",
        "-fuse-ld=/tmp/evil",
        "-Xlinker",
        "-specs=foo",
        "-wrapper",
        "-B/tmp/evil",
        "-Wl,-B/tmp/evil",
        "@/tmp/rsp",
        "-Wl,@/tmp/rsp"
    };
    sspec.out_path = "/tmp/zhotcc/mod.so";
    for (size_t i = 0; i < sizeof(k_bad_flags) / sizeof(k_bad_flags[0]); ++i) {
        const char *flag = k_bad_flags[i];
        sspec.extra_flags = &flag;
        sspec.extra_flag_count = 1u;
        CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_ERR_POLICY);
    }

    /* Windows drive-relative traversal & leading '-' flag injection on paths. */
    sspec.extra_flags = NULL;
    sspec.extra_flag_count = 0u;
    sspec.out_path = "C:../secret";
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_ERR_POLICY);
    sspec.out_path = "-shared";
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_ERR_POLICY);
    sspec.out_path = "/tmp/zhotcc/mod.so";
    sspec.pch_path = "-flto";
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_ERR_POLICY);
    sspec.pch_path = "/tmp/zhotcc/abi.pch";
    sspec.compiler = "-flto";
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_ERR_POLICY);

    struct zhcc_pch_spec pspec;
    memset(&pspec, 0, sizeof(pspec));
    pspec.compiler = "clang-23";
    pspec.target = ZHCC_TARGET_LINUX_X64_SO;
    pspec.opt_level = ZHCC_OPT_O1;
    pspec.abi_header_path = "-flto";
    pspec.pch_out_path = "/tmp/zhotcc/abi.pch";
    CHECK(zhcc_build_pch_argv(&pspec, &plan) == ZHCC_ERR_POLICY);

    pspec.abi_header_path = "C:../secret";
    CHECK(zhcc_build_pch_argv(&pspec, &plan) == ZHCC_ERR_POLICY);

    pspec.abi_header_path = "/tmp/zhotcc/abi.h";
    pspec.pch_out_path = "-o";
    CHECK(zhcc_build_pch_argv(&pspec, &plan) == ZHCC_ERR_POLICY);

    pspec.pch_out_path = "/tmp/zhotcc/abi.pch";
    pspec.compiler = "-wrapper";
    CHECK(zhcc_build_pch_argv(&pspec, &plan) == ZHCC_ERR_POLICY);
}

static void test_diagnostics_parser(void)
{
    static const char k_stderr[] =
        "<stdin>:14:9: error: use of undeclared identifier 'vel_z'\n"
        "    vel_z += dt;\n"
        "    ^~~~~\n"
        "<stdin>:12:12: warning: unused variable 'tmp' [-Wunused-variable]\r\n"
        "<stdin>:4:1: note: declared here\n"
        "1 warning and 1 error generated.\n";

    struct zhcc_diag_list list;
    CHECK(zhcc_parse_diagnostics(k_stderr, sizeof(k_stderr) - 1u, &list) == ZHCC_OK);
    CHECK(list.count == 3u);
    CHECK(list.error_count == 1u);
    CHECK(list.warning_count == 1u);
    CHECK(list.note_count == 1u);
    CHECK(list.items[0].line == 14u);
    CHECK(list.items[0].column == 9u);
    CHECK(list.items[0].severity == ZHCC_DIAG_ERROR);
    CHECK(strcmp(list.items[0].file, "<stdin>") == 0);
    CHECK(strstr(list.items[0].message, "undeclared identifier") != NULL);
    CHECK(list.items[1].severity == ZHCC_DIAG_WARNING);
    CHECK(list.items[2].severity == ZHCC_DIAG_NOTE);
    CHECK(zhcc_diag_digest(&list) != 0u);
}

static void test_verify_formats_and_budget(void)
{
    uint8_t elf[96];
    uint8_t pe[128];
    uint8_t macho[64];
    make_elf64_so(elf, 1u);
    make_pe64_dll(pe, 2u);
    make_macho64_dylib(macho, 3u);

    CHECK(zhcc_verify_binary_format(ZHCC_TARGET_LINUX_X64_SO, elf, sizeof(elf)) == ZHCC_OK);
    CHECK(zhcc_verify_binary_format(ZHCC_TARGET_WIN64_DLL, pe, sizeof(pe)) == ZHCC_OK);
    CHECK(zhcc_verify_binary_format(ZHCC_TARGET_MACOS_DYLIB, macho, sizeof(macho)) == ZHCC_OK);
    CHECK(zhcc_verify_binary_format(ZHCC_TARGET_WIN64_DLL, elf, sizeof(elf)) == ZHCC_ERR_MAGIC);
    CHECK(zhcc_verify_binary_format(ZHCC_TARGET_LINUX_X64_SO, pe, sizeof(pe)) == ZHCC_ERR_MAGIC);

    /* Non-DLL PE rejected. */
    pe[87] = 0x00u;
    CHECK(zhcc_verify_binary_format(ZHCC_TARGET_WIN64_DLL, pe, sizeof(pe)) == ZHCC_ERR_TARGET);

    /* Capsule + zgm_manifest compatibility + latency receipt. */
    struct zhcc_bin_capsule cap;
    memset(&cap, 0, sizeof(cap));
    cap.abi_version = ZHCC_ABI_VERSION;
    cap.target = ZHCC_TARGET_LINUX_X64_SO;
    cap.generation = 2u;
    fill_digest(cap.abi_hash, "abi.v1");
    fill_digest(cap.source_digest, "src.v2");
    zsha256(elf, sizeof(elf), cap.image_digest);
    cap.compile_us = 22000u;
    cap.link_us = 7500u;
    cap.pch_hit = true;
    cap.binary = elf;
    cap.binary_len = sizeof(elf);

    struct zgm_manifest mf;
    memset(&mf, 0, sizeof(mf));
    mf.abi_version = ZGM_ABI_VERSION;
    mf.generation = 2u;
    memcpy(mf.image_digest, cap.image_digest, ZHCC_DIGEST_LEN);
    mf.state_bytes = 64u;
    mf.state_align = 8u;
    CHECK(zhcc_verify_capsule(&cap, &mf) == ZHCC_OK);

    mf.abi_version = 99u;
    CHECK(zhcc_verify_capsule(&cap, &mf) == ZHCC_ERR_ABI);

    struct zgm_deploy_receipt base;
    memset(&base, 0, sizeof(base));
    base.request_ack_us = 500u;
    base.compile_us = 30000u;
    base.shadow_verify_us = 4000u;
    base.swap_us = 300u;
    base.frame_p95_us = 8000u;
    base.frame_p99_us = 9500u;
    base.digest = zgm_receipt_digest(&base);

    struct zhcc_deploy_budget_result res;
    CHECK(zhcc_eval_deploy_receipt(&cap, 500u, 3800u, 250u, 8100u, 9400u, 0u,
                                   &base, 1.25, &res) == ZHCC_OK);
    CHECK(res.within_tier1_budget == true);
    CHECK(res.regression_flags == 0u);
    CHECK(res.receipt.digest == zgm_receipt_digest(&res.receipt));

    /* Compile spike regression caught via zgm_check_latency_regression. */
    cap.compile_us = 90000u;
    CHECK(zhcc_eval_deploy_receipt(&cap, 500u, 3800u, 250u, 8100u, 9400u, 0u,
                                   &base, 1.25, &res) == ZHCC_ERR_BUDGET);
    CHECK((res.regression_flags & ZGM_REG_COMPILE) != 0u);

    /* Non-finite ratio rejected. */
    CHECK(zhcc_eval_deploy_receipt(&cap, 500u, 3800u, 250u, 8100u, 9400u, 0u,
                                   &base, (double)INFINITY, &res) == ZHCC_ERR_INVALID);
}

static void test_cache_eviction_and_rollback(void)
{
    uint8_t pool[ZHCC_CACHE_SLOTS * 128u];
    struct zhcc_cache cache;
    CHECK(zhcc_cache_init(&cache, pool, sizeof(pool)) == ZHCC_OK);

    uint8_t abi[ZHCC_DIGEST_LEN];
    fill_digest(abi, "abi.v1");

    for (uint32_t gen = 1u; gen <= 10u; ++gen) {
        uint8_t elf[96];
        make_elf64_so(elf, (uint8_t)gen);
        struct zhcc_bin_capsule cap;
        memset(&cap, 0, sizeof(cap));
        cap.abi_version = ZHCC_ABI_VERSION;
        cap.target = ZHCC_TARGET_LINUX_X64_SO;
        cap.generation = gen;
        memcpy(cap.abi_hash, abi, ZHCC_DIGEST_LEN);
        uint8_t seed_b[4] = { (uint8_t)gen, 1u, 2u, 3u };
        zsha256(seed_b, sizeof(seed_b), cap.source_digest);
        zsha256(elf, sizeof(elf), cap.image_digest);
        cap.binary = elf;
        cap.binary_len = sizeof(elf);
        CHECK(zhcc_cache_store(&cache, &cap) == ZHCC_OK);
    }

    CHECK(cache.count == ZHCC_CACHE_SLOTS);
    /* Gen 1 and 2 were evicted; gen 10 is present. */
    uint8_t s1[ZHCC_DIGEST_LEN];
    uint8_t s10[ZHCC_DIGEST_LEN];
    uint8_t b1[4] = { 1u, 1u, 2u, 3u };
    uint8_t b10[4] = { 10u, 1u, 2u, 3u };
    zsha256(b1, sizeof(b1), s1);
    zsha256(b10, sizeof(b10), s10);

    struct zhcc_bin_capsule got;
    CHECK(zhcc_cache_lookup(&cache, ZHCC_TARGET_LINUX_X64_SO, abi, s1, &got) == ZHCC_ERR_NOT_FOUND);
    CHECK(zhcc_cache_lookup(&cache, ZHCC_TARGET_LINUX_X64_SO, abi, s10, &got) == ZHCC_OK);
    CHECK(got.generation == 10u);
    CHECK(got.binary[64] == 10u);

    /* Instant rollback from gen 10 returns gen 9. */
    CHECK(zhcc_cache_rollback(&cache, ZHCC_TARGET_LINUX_X64_SO, abi, 10u, &got) == ZHCC_OK);
    CHECK(got.generation == 9u);
    CHECK(got.binary[64] == 9u);

    /* Re-storing a looked-up capsule (same slot self-overlap) must be safe. */
    CHECK(zhcc_cache_lookup(&cache, ZHCC_TARGET_LINUX_X64_SO, abi, s10, &got) == ZHCC_OK);
    CHECK(zhcc_cache_store(&cache, &got) == ZHCC_OK);
    struct zhcc_bin_capsule after;
    CHECK(zhcc_cache_lookup(&cache, ZHCC_TARGET_LINUX_X64_SO, abi, s10, &after) == ZHCC_OK);
    CHECK(after.generation == 10u);
    CHECK(after.binary_len == got.binary_len);
    CHECK(after.binary[64] == 10u);

    /* Sequence overflow guard. */
    cache.next_seq = UINT64_MAX;
    CHECK(zhcc_cache_store(&cache, &after) == ZHCC_ERR_OVERFLOW);
    CHECK(cache.next_seq == UINT64_MAX);
    CHECK(zhcc_cache_state_digest(&cache) != 0u);
}

static void test_extra_edge_cases(void)
{
    /* Corrupt PE e_lfanew overflow and ELF ET_EXEC rejection. */
    uint8_t pe[128];
    make_pe64_dll(pe, 1u);
    pe[60] = 0xf0u;
    pe[61] = 0xffu;
    pe[62] = 0xffu;
    pe[63] = 0xffu;
    CHECK(zhcc_verify_binary_format(ZHCC_TARGET_WIN64_DLL, pe, sizeof(pe)) == ZHCC_ERR_CORRUPT);

    uint8_t elf[96];
    make_elf64_so(elf, 2u);
    elf[16] = 2u; /* ET_EXEC instead of ET_DYN */
    CHECK(zhcc_verify_binary_format(ZHCC_TARGET_LINUX_X64_SO, elf, sizeof(elf)) == ZHCC_ERR_TARGET);

    /* Over 2,000,000 us Tier-1 budget without baseline fails closed. */
    make_elf64_so(elf, 3u);
    struct zhcc_bin_capsule cap;
    memset(&cap, 0, sizeof(cap));
    cap.abi_version = ZHCC_ABI_VERSION;
    cap.target = ZHCC_TARGET_LINUX_X64_SO;
    cap.generation = 1u;
    zsha256(elf, sizeof(elf), cap.image_digest);
    cap.compile_us = 1999500u;
    cap.link_us = 1000u;
    cap.binary = elf;
    cap.binary_len = sizeof(elf);

    struct zhcc_deploy_budget_result res;
    CHECK(zhcc_eval_deploy_receipt(&cap, 0u, 0u, 0u, 4000u, 5000u, 0u,
                                   NULL, 1.0, &res) == ZHCC_ERR_BUDGET);
    CHECK(res.within_tier1_budget == false);

    /* Clang cross-target Windows DLL and macOS dylib argv plans. */
    struct zhcc_stream_spec sspec;
    struct zhcc_argv_plan plan;
    memset(&sspec, 0, sizeof(sspec));
    sspec.compiler = "clang-23";
    sspec.target = ZHCC_TARGET_WIN64_DLL;
    sspec.opt_level = ZHCC_OPT_O1;
    sspec.pch_path = "/tmp/win.pch";
    sspec.out_path = "/tmp/mod.dll";
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_OK);
    CHECK(strcmp(plan.argv[1], "--target=x86_64-pc-windows-gnu") == 0);

    sspec.target = ZHCC_TARGET_MACOS_DYLIB;
    sspec.pch_path = "/tmp/mac.pch";
    sspec.out_path = "/tmp/mod.dylib";
    CHECK(zhcc_build_stream_argv(&sspec, &plan) == ZHCC_OK);
    CHECK(strcmp(plan.argv[8], "-dynamiclib") == 0);

    /* Truncated streaming ingest rejected on finish. */
    uint8_t acc[512];
    struct zhcc_stream_ingest ing;
    enum zhcc_ingest_kind kind = ZHCC_INGEST_UNKNOWN;
    struct zhcc_req_capsule dec;
    CHECK(zhcc_stream_ingest_init(&ing, acc, sizeof(acc)) == ZHCC_OK);
    CHECK(zhcc_stream_ingest_chunk(&ing, (const uint8_t *)ZHCC_REQ_MAGIC, 8u) == ZHCC_OK);
    CHECK(zhcc_stream_ingest_finish(&ing, &kind, &dec, NULL) == ZHCC_ERR_CORRUPT);

    /* Diagnostic capacity truncation tracking (> ZHCC_DIAG_MAX lines). */
    char big_err[2048];
    size_t pos = 0;
    for (uint32_t i = 1u; i <= ZHCC_DIAG_MAX + 4u; ++i) {
        int n = snprintf(big_err + pos, sizeof(big_err) - pos,
                         "<stdin>:%u:1: error: e%u\n", i, i);
        CHECK(n > 0);
        pos += (size_t)n;
    }
    struct zhcc_diag_list dl;
    CHECK(zhcc_parse_diagnostics(big_err, pos, &dl) == ZHCC_OK);
    CHECK(dl.count == ZHCC_DIAG_MAX);
    CHECK(dl.error_count == ZHCC_DIAG_MAX + 4u);
    CHECK(dl.truncated_count == 4u);
}

static void test_stream_state_and_exact_cap(void)
{
    static const char k_src[] = "int g(int v) { return v * 2; }\n";
    struct zhcc_req_capsule req;
    memset(&req, 0, sizeof(req));
    req.abi_version = ZHCC_ABI_VERSION;
    req.target = ZHCC_TARGET_LINUX_X64_SO;
    req.generation = 3u;
    fill_digest(req.abi_hash, "abi.v1");
    snprintf(req.module_name, sizeof(req.module_name), "%s", "state_mod");
    req.source = (const uint8_t *)k_src;
    req.source_len = (uint32_t)(sizeof(k_src) - 1u);

    uint8_t wire[512];
    size_t wire_len = 0;
    CHECK(zhcc_req_encode(&req, wire, sizeof(wire), &wire_len) == ZHCC_OK);

    /* Exact-capacity buffer: trailing byte returns CORRUPT without mutating buf/len. */
    uint8_t exact_buf[512];
    memset(exact_buf, 0xCC, sizeof(exact_buf));
    struct zhcc_stream_ingest ing;
    CHECK(zhcc_stream_ingest_init(&ing, exact_buf, wire_len) == ZHCC_OK);
    CHECK(zhcc_stream_ingest_chunk(&ing, wire, wire_len) == ZHCC_OK);
    CHECK(ing.len == wire_len);

    uint8_t snap[512];
    memcpy(snap, exact_buf, sizeof(snap));
    uint8_t trailing = 0x99u;
    CHECK(zhcc_stream_ingest_chunk(&ing, &trailing, 1u) == ZHCC_ERR_CORRUPT);
    CHECK(ing.len == wire_len);
    CHECK(memcmp(exact_buf, snap, sizeof(snap)) == 0);

    /* finish() leaves *out_kind untouched on error (NULL out_req). */
    CHECK(zhcc_stream_ingest_init(&ing, exact_buf, wire_len) == ZHCC_OK);
    CHECK(zhcc_stream_ingest_chunk(&ing, wire, wire_len) == ZHCC_OK);
    enum zhcc_ingest_kind kind = ZHCC_INGEST_UNKNOWN;
    CHECK(zhcc_stream_ingest_finish(&ing, &kind, NULL, NULL) == ZHCC_ERR_INVALID);
    CHECK(kind == ZHCC_INGEST_UNKNOWN);

    /* Post-finish chunk(0), chunk(1), and double finish() all return ZHCC_ERR_STATE. */
    CHECK(zhcc_stream_ingest_init(&ing, exact_buf, wire_len) == ZHCC_OK);
    CHECK(zhcc_stream_ingest_chunk(&ing, wire, wire_len) == ZHCC_OK);
    struct zhcc_req_capsule dec;
    CHECK(zhcc_stream_ingest_finish(&ing, &kind, &dec, NULL) == ZHCC_OK);
    CHECK(kind == ZHCC_INGEST_REQUEST);
    CHECK(ing.finished == true);

    CHECK(zhcc_stream_ingest_chunk(&ing, NULL, 0u) == ZHCC_ERR_STATE);
    CHECK(zhcc_stream_ingest_chunk(&ing, &trailing, 1u) == ZHCC_ERR_STATE);
    enum zhcc_ingest_kind kind2 = ZHCC_INGEST_UNKNOWN;
    CHECK(zhcc_stream_ingest_finish(&ing, &kind2, &dec, NULL) == ZHCC_ERR_STATE);
    CHECK(kind2 == ZHCC_INGEST_UNKNOWN);
}

static void test_defense_in_depth(void)
{
    /* Reject ".", "..", and embedded ".." in module_name. */
    static const char *const k_bad_names[] = { ".", "..", "a..b", "..mod", "mod.." };
    static const char k_src[] = "int ok(void) { return 0; }\n";
    uint8_t wire[512];
    size_t wire_len = 0;
    for (size_t i = 0; i < sizeof(k_bad_names) / sizeof(k_bad_names[0]); ++i) {
        struct zhcc_req_capsule req;
        memset(&req, 0, sizeof(req));
        req.abi_version = ZHCC_ABI_VERSION;
        req.target = ZHCC_TARGET_LINUX_X64_SO;
        req.generation = 1u;
        snprintf(req.module_name, sizeof(req.module_name), "%s", k_bad_names[i]);
        req.source = (const uint8_t *)k_src;
        req.source_len = (uint32_t)(sizeof(k_src) - 1u);
        CHECK(zhcc_req_encode(&req, wire, sizeof(wire), &wire_len) == ZHCC_ERR_INVALID);
    }

    /* zhcc_verify_capsule rejects binary_len > ZHCC_MAX_BINARY_BYTES and manifest gen 0. */
    uint8_t elf[96];
    make_elf64_so(elf, 7u);
    struct zhcc_bin_capsule cap;
    memset(&cap, 0, sizeof(cap));
    cap.abi_version = ZHCC_ABI_VERSION;
    cap.target = ZHCC_TARGET_LINUX_X64_SO;
    cap.generation = 0u;
    zsha256(elf, sizeof(elf), cap.image_digest);
    cap.binary = elf;
    cap.binary_len = ZHCC_MAX_BINARY_BYTES + 1u;
    CHECK(zhcc_verify_capsule(&cap, NULL) == ZHCC_ERR_BOUNDS);

    cap.binary_len = sizeof(elf);
    struct zgm_manifest mf;
    memset(&mf, 0, sizeof(mf));
    mf.abi_version = ZGM_ABI_VERSION;
    mf.generation = 0u;
    memcpy(mf.image_digest, cap.image_digest, ZHCC_DIGEST_LEN);
    mf.state_bytes = 64u;
    mf.state_align = 8u;
    CHECK(zhcc_verify_capsule(&cap, &mf) == ZHCC_ERR_INVALID);

    /* zhcc_diag_digest length-delimits strings and safely handles full non-NUL fields. */
    struct zhcc_diag_list d1;
    struct zhcc_diag_list d2;
    memset(&d1, 0, sizeof(d1));
    memset(&d2, 0, sizeof(d2));
    d1.count = 1u;
    d2.count = 1u;
    memcpy(d1.items[0].file, "ab", 2u);
    memcpy(d1.items[0].message, "c", 1u);
    memcpy(d2.items[0].file, "a", 1u);
    memcpy(d2.items[0].message, "bc", 2u);
    CHECK(zhcc_diag_digest(&d1) != zhcc_diag_digest(&d2));

    memset(d1.items[0].file, 'x', sizeof(d1.items[0].file));
    memset(d1.items[0].message, 'y', sizeof(d1.items[0].message));
    CHECK(zhcc_diag_digest(&d1) != 0u);
}

int main(void)
{
    test_stream_req_roundtrip();
    test_stream_adversarial();
    test_stream_bin_roundtrip();
    test_plan_pch_and_argv();
    test_plan_policy_rejections();
    test_diagnostics_parser();
    test_verify_formats_and_budget();
    test_cache_eviction_and_rollback();
    test_extra_edge_cases();
    test_stream_state_and_exact_cap();
    test_defense_in_depth();
    if (g_failures != 0) {
        fprintf(stderr, "test_zhotcc: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_zhotcc: ALL PASS\n");
    return 0;
}
