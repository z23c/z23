/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: End-to-end HASH_PQ_ONLY real FIPS 205 SLH-DSA-SHAKE-128s acceptance
 *          tests for z23-pindex-v1 signing, signature envelope round-trip,
 *          k-of-n quorum verification, tamper/policy refusal, and mirror fetch. */

#include "command/release_pindex_crypto.h"
#include "base/hex.h"
#include "crypto/sha256.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "test/test_core.h"

#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

#define RPC_CHECK(label, cond)                                            \
    do {                                                                  \
        if (!(cond)) {                                                    \
            fprintf(stderr, "z23_front_door(crypto): FAIL: %s\n", label); \
            failures++;                                                   \
        }                                                                 \
    } while (0)

static const char k_real_pindex[] =
    "z23-pindex-v1\n"
    "release=z23-real-crypto-1\n"
    "seq=77\n"
    "issued=1796700000\n"
    "expires=1799300000\n"
    "mirror=https://z23.sh\n"
    "mirror=https://mirror2.z23.example\n"
    "platform=linux-x86_64:"
    "1111111111111111111111111111111111111111111111111111111111111111:"
    "2222222222222222222222222222222222222222222222222222222222222222:"
    "3333333333333333333333333333333333333333333333333333333333333333\n"
    "platform=windows-x86_64:"
    "7777777777777777777777777777777777777777777777777777777777777777:"
    "8888888888888888888888888888888888888888888888888888888888888888:"
    "9999999999999999999999999999999999999999999999999999999999999999\n";

static void rpc_fill_seed(uint8_t *buf, size_t len, uint8_t tag)
{
    for (size_t i = 0; i < len; i++)
        buf[i] = (uint8_t)(tag ^ (uint8_t)(i * 19u + 7u));
}

static void rpc_build_pins_text(const struct fd_pindex_sig *s0,
                                const struct fd_pindex_sig *s1,
                                bool threshold2, char *out, size_t cap)
{
    char e0[65], p0[65], e1[65], p1[65];
    zcl_hex_encode(s0->ed_pk, 32u, e0);
    zcl_hex_encode(s0->pq_pk, 32u, p0);
    zcl_hex_encode(s1->ed_pk, 32u, e1);
    zcl_hex_encode(s1->pq_pk, 32u, p1);
    (void)snprintf(out, cap, "%s\nzrs1 %s 0 %s\nzrs1 %s 0 %s\n",
                   threshold2 ? "threshold 2" : "require-pq",
                   e0, p0, e1, p1);
}

static int rpc_verify_quorums(const struct fd_pindex_pin_set *pins1,
                              const struct fd_pindex_pin_set *pins2,
                              const struct fd_pindex_sig sigs[2])
{
    int failures = 0;
    const size_t ilen = sizeof(k_real_pindex) - 1u;
    struct fd_platform_index idx;
    size_t matched = 0;
    enum fd_pindex_auth_err aerr = FD_PINDEX_AUTH_OK;
    enum fd_pindex_err perr = FD_PINDEX_OK;

    bool ok1 = release_pindex_verify_real(k_real_pindex, ilen, pins1,
                                          &sigs[0], 1u, 1796800000u, 77u,
                                          &idx, &matched, &aerr, &perr);
    RPC_CHECK("real SLH-DSA-SHAKE-128s 1-of-2 verifies and resolves windows-x86_64",
              ok1 && aerr == FD_PINDEX_AUTH_OK && perr == FD_PINDEX_OK &&
              matched == 1u && fd_pindex_find_platform(&idx, "windows-x86_64") != NULL);

    bool ok2 = release_pindex_verify_real(k_real_pindex, ilen, pins2,
                                          sigs, 2u, 1796800000u, 77u,
                                          &idx, &matched, &aerr, &perr);
    RPC_CHECK("real SLH-DSA-SHAKE-128s 2-of-2 quorum verifies cleanly",
              ok2 && aerr == FD_PINDEX_AUTH_OK && perr == FD_PINDEX_OK &&
              matched == 2u);

    bool exp = !release_pindex_verify_real(k_real_pindex, ilen, pins1,
                                           &sigs[0], 1u, 1799300001u, 77u,
                                           &idx, &matched, &aerr, &perr);
    RPC_CHECK("expired signed index is refused after crypto check",
              exp && perr == FD_PINDEX_ERR_EXPIRED && idx.platform_count == 0u);

    bool rb = !release_pindex_verify_real(k_real_pindex, ilen, pins1,
                                          &sigs[0], 1u, 1796800000u, 78u,
                                          &idx, &matched, &aerr, &perr);
    RPC_CHECK("rollback seq below min_seq is refused",
              rb && perr == FD_PINDEX_ERR_ROLLBACK && idx.platform_count == 0u);
    return failures;
}

static int rpc_verify_tampers(const struct fd_pindex_pin_set *pins1,
                              const struct fd_pindex_sig *sig0)
{
    int failures = 0;
    const size_t ilen = sizeof(k_real_pindex) - 1u;
    enum fd_pindex_auth_err aerr = FD_PINDEX_AUTH_OK;
    enum fd_pindex_err perr = FD_PINDEX_OK;

    char tampered[sizeof(k_real_pindex)];
    memcpy(tampered, k_real_pindex, sizeof(k_real_pindex));
    char *win = strstr(tampered, "7777");
    if (win)
        win[0] = '6';
    RPC_CHECK("single-byte index digest tamper fails verification",
              !release_pindex_verify_real(tampered, ilen, pins1, sig0, 1u,
                                          1796800000u, 77u, NULL, NULL,
                                          &aerr, &perr) &&
              aerr == FD_PINDEX_AUTH_BAD_ED_SIG);

    struct fd_pindex_sig flip_ed = *sig0;
    flip_ed.ed_sig[31] ^= 0x01u;
    RPC_CHECK("single-bit SHA3-512 binding flip fails verification",
              !release_pindex_verify_real(k_real_pindex, ilen, pins1, &flip_ed, 1u,
                                          1796800000u, 77u, NULL, NULL,
                                          &aerr, &perr) &&
              aerr == FD_PINDEX_AUTH_BAD_ED_SIG);

    struct fd_pindex_sig flip_pq = *sig0;
    flip_pq.pq_sig[FD_PINDEX_PQ_SIG_LEN - 1u] ^= 0x01u;
    RPC_CHECK("single-bit SLH-DSA signature flip fails real FIPS 205 verification",
              !release_pindex_verify_real(k_real_pindex, ilen, pins1, &flip_pq, 1u,
                                          1796800000u, 77u, NULL, NULL,
                                          &aerr, &perr) &&
              aerr == FD_PINDEX_AUTH_BAD_PQ_SIG);
    return failures;
}

static bool rpc_write_file(const char *path, const char *data, size_t len)
{
    FILE *fp = fopen(path, "wb");
    if (!fp)
        return false;
    bool ok = fwrite(data, 1u, len, fp) == len;
    return fclose(fp) == 0 && ok;
}

static void rpc_run_ops_verify(const char *idx_path, const char *pins_path,
                               const char *sig_csv, const char *platform,
                               int64_t min_seq, int64_t now_unix,
                               struct zcl_command_reply *reply)
{
    struct json_value in;
    json_init(&in);
    json_set_object(&in);
    (void)json_push_kv_str(&in, "index_file", idx_path);
    (void)json_push_kv_str(&in, "pin_file", pins_path);
    (void)json_push_kv_str(&in, "sig_files", sig_csv);
    if (platform)
        (void)json_push_kv_str(&in, "platform", platform);
    if (min_seq > 0)
        (void)json_push_kv_int(&in, "min_seq", min_seq);
    (void)json_push_kv_int(&in, "now_unix", now_unix);

    struct zcl_command_request req;
    memset(&req, 0, sizeof(req));
    req.input = &in;
    zcl_command_reply_init(reply, "zcl.ops_release_index_verify.v1");
    zcl_native_handle_ops_release_index_verify(&req, reply);
    json_free(&in);
}

static int rpc_verify_ops_command(const char *ptxt2,
                                  const struct fd_pindex_sig sigs[2])
{
    int failures = 0;
    char dir[256], idx_p[320], pins_p[320], s0_p[320], s1_p[320], csv[700];
    test_make_tmpdir(dir, sizeof(dir), "pindex_ops", "verify");
    (void)snprintf(idx_p, sizeof(idx_p), "%s/index.txt", dir);
    (void)snprintf(pins_p, sizeof(pins_p), "%s/pins.txt", dir);
    (void)snprintf(s0_p, sizeof(s0_p), "%s/s0.sig", dir);
    (void)snprintf(s1_p, sizeof(s1_p), "%s/s1.sig", dir);
    (void)snprintf(csv, sizeof(csv), "%s,%s", s0_p, s1_p);

    static char e0[FD_PINDEX_SIG_TEXT_MAX], e1[FD_PINDEX_SIG_TEXT_MAX];
    size_t l0 = 0, l1 = 0;
    bool wrote = rpc_write_file(idx_p, k_real_pindex, sizeof(k_real_pindex) - 1u) &&
                 rpc_write_file(pins_p, ptxt2, strlen(ptxt2)) &&
                 release_pindex_sig_format(&sigs[0], e0, sizeof(e0), &l0) &&
                 release_pindex_sig_format(&sigs[1], e1, sizeof(e1), &l1) &&
                 rpc_write_file(s0_p, e0, l0) &&
                 rpc_write_file(s1_p, e1, l1);
    RPC_CHECK("ops.release.index-verify temp fixtures written", wrote);
    if (!wrote) {
        test_rm_rf_recursive(dir);
        return failures;
    }

    struct zcl_command_reply rep;
    rpc_run_ops_verify(idx_p, pins_p, csv, "windows-x86_64", 77, 1796800000, &rep);
    const struct json_value *plat = json_get(&rep.data, "platform");
    const struct json_value *bsha = plat ? json_get(plat, "bootstrap_sha256") : NULL;
    RPC_CHECK("ops.release.index-verify passes 2-of-2 and returns windows-x86_64 digests",
              rep.status == ZCL_COMMAND_STATUS_PASSED &&
              bsha && bsha->type == JSON_STR && json_get_str(bsha)[0] == '9');
    zcl_command_reply_free(&rep);

    rpc_run_ops_verify(idx_p, pins_p, csv, "windows-x86_64", 78, 1796800000, &rep);
    RPC_CHECK("ops.release.index-verify refuses rollback min_seq",
              rep.status == ZCL_COMMAND_STATUS_FAILED &&
              strcmp(rep.error.code, "INDEX_ROLLBACK") == 0);
    zcl_command_reply_free(&rep);

    rpc_run_ops_verify(idx_p, pins_p, csv, "freebsd-amd64", 77, 1796800000, &rep);
    RPC_CHECK("ops.release.index-verify refuses missing platform triple",
              rep.status == ZCL_COMMAND_STATUS_FAILED &&
              strcmp(rep.error.code, "PLATFORM_MISSING") == 0);
    zcl_command_reply_free(&rep);

    test_rm_rf_recursive(dir);
    return failures;
}

#if !defined(_WIN32)
static void rpc_run_ops_sign(const char *idx_path, const char *key_id_hex,
                             const char *seed_path, const char *out_path,
                             struct zcl_command_reply *reply)
{
    struct json_value in;
    json_init(&in);
    json_set_object(&in);
    (void)json_push_kv_str(&in, "index_file", idx_path);
    (void)json_push_kv_str(&in, "pair_key_id", key_id_hex);
    (void)json_push_kv_str(&in, "pq_seed_file", seed_path);
    (void)json_push_kv_str(&in, "out_file", out_path);

    struct zcl_command_request req;
    memset(&req, 0, sizeof(req));
    req.input = &in;
    zcl_command_reply_init(reply, "zcl.ops_release_index_sign.v1");
    zcl_native_handle_ops_release_index_sign(&req, reply);
    json_free(&in);
}

static int rpc_verify_ops_sign_roundtrip(const uint8_t ed0[32], const uint8_t pq0[48])
{
    int failures = 0;
    char dir[256], idx_p[320], seed_p[320], sig_p[320], pins_p[320];
    test_make_tmpdir(dir, sizeof(dir), "pindex_ops", "sign");
    (void)snprintf(idx_p, sizeof(idx_p), "%s/index.txt", dir);
    (void)snprintf(seed_p, sizeof(seed_p), "%s/pq.seed", dir);
    (void)snprintf(sig_p, sizeof(sig_p), "%s/out.sig", dir);
    (void)snprintf(pins_p, sizeof(pins_p), "%s/pins.txt", dir);

    char key_hex[65], seed_hex[97];
    zcl_hex_encode(ed0, 32u, key_hex);
    zcl_hex_encode(pq0, 48u, seed_hex);
    bool wrote = rpc_write_file(idx_p, k_real_pindex, sizeof(k_real_pindex) - 1u) &&
                 rpc_write_file(seed_p, seed_hex, 96u);
    RPC_CHECK("ops.release.index-sign fixtures written", wrote);
    if (!wrote) {
        test_rm_rf_recursive(dir);
        return failures;
    }

    (void)chmod(seed_p, 0644);
    struct zcl_command_reply rep;
    rpc_run_ops_sign(idx_p, key_hex, seed_p, sig_p, &rep);
    RPC_CHECK("ops.release.index-sign refuses 0644 world-readable seed file",
              rep.status == ZCL_COMMAND_STATUS_FAILED &&
              strcmp(rep.error.code, "SEED_PERMISSIONS") == 0);
    zcl_command_reply_free(&rep);

    (void)chmod(seed_p, 0600);
    rpc_run_ops_sign(idx_p, key_hex, seed_p, sig_p, &rep);
    const struct json_value *pin_v = json_get(&rep.data, "pin_line");
    const char *pin_line = pin_v && pin_v->type == JSON_STR ? json_get_str(pin_v) : NULL;
    RPC_CHECK("ops.release.index-sign signs canonical index with 0600 seed",
              rep.status == ZCL_COMMAND_STATUS_PASSED && pin_line != NULL);
    char pins_body[256] = {0};
    if (pin_line)
        (void)snprintf(pins_body, sizeof(pins_body), "require-pq\n%s\n", pin_line);
    zcl_command_reply_free(&rep);

    rpc_run_ops_sign(idx_p, key_hex, seed_p, sig_p, &rep);
    RPC_CHECK("ops.release.index-sign refuses overwriting existing out_file",
              rep.status == ZCL_COMMAND_STATUS_FAILED &&
              strcmp(rep.error.code, "SIG_EXISTS") == 0);
    zcl_command_reply_free(&rep);

    if (pins_body[0] && rpc_write_file(pins_p, pins_body, strlen(pins_body))) {
        rpc_run_ops_verify(idx_p, pins_p, sig_p, "windows-x86_64", 77, 1796800000, &rep);
        RPC_CHECK("signature written by ops.release.index-sign verifies via ops.release.index-verify",
                  rep.status == ZCL_COMMAND_STATUS_PASSED);
        zcl_command_reply_free(&rep);
    }
    test_rm_rf_recursive(dir);
    return failures;
}

/* Platform tuples as index-build takes them:
 * <triple>:<bootstrap_sha256>:<installer_sha256>:<manifest_sha256>, chosen so
 * the canonical text fd_pindex_format emits is exactly k_real_pindex (whose
 * platform lines read <triple>:<manifest>:<installer>:<bootstrap>). */
static const char k_build_platforms[] =
    "linux-x86_64:"
    "3333333333333333333333333333333333333333333333333333333333333333:"
    "2222222222222222222222222222222222222222222222222222222222222222:"
    "1111111111111111111111111111111111111111111111111111111111111111,"
    "windows-x86_64:"
    "9999999999999999999999999999999999999999999999999999999999999999:"
    "8888888888888888888888888888888888888888888888888888888888888888:"
    "7777777777777777777777777777777777777777777777777777777777777777";

static const char k_build_zero_digest[] =
    "linux-x86_64:"
    "0000000000000000000000000000000000000000000000000000000000000000:"
    "2222222222222222222222222222222222222222222222222222222222222222:"
    "1111111111111111111111111111111111111111111111111111111111111111";

static const char k_build_short_tuple[] =
    "linux-x86_64:"
    "2222222222222222222222222222222222222222222222222222222222222222:"
    "1111111111111111111111111111111111111111111111111111111111111111";

static bool rpc_json_int_is(const struct json_value *obj, const char *key,
                            int64_t want)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_INT && json_get_int(v) == want;
}

static bool rpc_json_str_is(const struct json_value *obj, const char *key,
                            const char *want)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_STR && strcmp(json_get_str(v), want) == 0;
}

static void rpc_run_ops_build(const char *release_id, int64_t seq,
                              const char *issued, const char *expires,
                              const char *mirrors, const char *platforms,
                              const char *out_file,
                              struct zcl_command_reply *reply)
{
    struct json_value in;
    json_init(&in);
    json_set_object(&in);
    (void)json_push_kv_str(&in, "release_id", release_id);
    (void)json_push_kv_int(&in, "seq", seq);
    (void)json_push_kv_str(&in, "issued", issued);
    (void)json_push_kv_str(&in, "expires", expires);
    (void)json_push_kv_str(&in, "mirrors", mirrors);
    (void)json_push_kv_str(&in, "platforms", platforms);
    (void)json_push_kv_str(&in, "out_file", out_file);

    struct zcl_command_request req;
    memset(&req, 0, sizeof(req));
    req.input = &in;
    zcl_command_reply_init(reply, "zcl.release_index_build.v1");
    zcl_native_handle_ops_release_index_build(&req, reply);
    json_free(&in);
}

static bool rpc_build_reply_ok(const struct zcl_command_reply *rep,
                               const char *out_file, const char *sha_hex)
{
    return rep->status == ZCL_COMMAND_STATUS_PASSED &&
           rpc_json_str_is(&rep->data, "schema", "zcl.release_index_build.v1") &&
           rpc_json_str_is(&rep->data, "out_file", out_file) &&
           rpc_json_str_is(&rep->data, "release_id", "z23-real-crypto-1") &&
           rpc_json_int_is(&rep->data, "seq", 77) &&
           rpc_json_int_is(&rep->data, "mirror_count", 2) &&
           rpc_json_int_is(&rep->data, "platform_count", 2) &&
           rpc_json_int_is(&rep->data, "bytes",
                           (int64_t)(sizeof(k_real_pindex) - 1u)) &&
           rpc_json_str_is(&rep->data, "index_sha256", sha_hex);
}

/* The digest order the verify reply reports must match the tuple order
 * index-build accepted: bootstrap 3s, installer 2s, manifest 1s. */
static bool rpc_platform_digests_ordered(const struct json_value *plat)
{
    const struct json_value *m = json_get(plat, "manifest_sha256");
    const struct json_value *i = json_get(plat, "installer_sha256");
    const struct json_value *b = json_get(plat, "bootstrap_sha256");
    return m && m->type == JSON_STR && json_get_str(m)[0] == '1' &&
           i && i->type == JSON_STR && json_get_str(i)[0] == '2' &&
           b && b->type == JSON_STR && json_get_str(b)[0] == '3';
}

static int rpc_verify_ops_build_pipeline(const uint8_t ed0[32],
                                         const uint8_t pq0[48])
{
    int failures = 0;
    char dir[256], idx_p[320], seed_p[320], sig_p[320], sig2_p[320], pins_p[320];
    test_make_tmpdir(dir, sizeof(dir), "pindex_ops", "build");
    (void)snprintf(idx_p, sizeof(idx_p), "%s/index.txt", dir);
    (void)snprintf(seed_p, sizeof(seed_p), "%s/pq.seed", dir);
    (void)snprintf(sig_p, sizeof(sig_p), "%s/out.sig", dir);
    (void)snprintf(sig2_p, sizeof(sig2_p), "%s/direct.sig", dir);
    (void)snprintf(pins_p, sizeof(pins_p), "%s/pins.txt", dir);

    char key_hex[65], seed_hex[97], expect_sha[FD_HEX_LEN + 1];
    zcl_hex_encode(ed0, 32u, key_hex);
    zcl_hex_encode(pq0, 48u, seed_hex);
    /* Expected digest of the canonical text, fed through the streaming API
     * in two writes so it also proves the one-shot digest in the handler. */
    const size_t ilen = sizeof(k_real_pindex) - 1u;
    struct sha256_ctx ctx;
    uint8_t digest[SHA256_OUTPUT_SIZE];
    sha256_init(&ctx);
    sha256_write(&ctx, (const unsigned char *)k_real_pindex, ilen / 2u);
    sha256_write(&ctx, (const unsigned char *)k_real_pindex + ilen / 2u,
                 ilen - ilen / 2u);
    sha256_finalize(&ctx, digest);
    zcl_hex_encode(digest, SHA256_OUTPUT_SIZE, expect_sha);

    bool wrote = rpc_write_file(seed_p, seed_hex, 96u);
    RPC_CHECK("ops.release.index-build fixtures written", wrote);
    if (!wrote) {
        test_rm_rf_recursive(dir);
        return failures;
    }
    (void)chmod(seed_p, 0600);

    struct zcl_command_reply rep;
    rpc_run_ops_build("z23-real-crypto-1", 77, "1796700000", "1799300000",
                      "https://z23.sh,https://mirror2.z23.example",
                      k_build_platforms, idx_p, &rep);
    RPC_CHECK("ops.release.index-build writes the exact canonical index bytes",
              rpc_build_reply_ok(&rep, idx_p, expect_sha));
    zcl_command_reply_free(&rep);

    rpc_run_ops_build("z23-real-crypto-1", 77, "1796700000", "1799300000",
                      "https://z23.sh,https://mirror2.z23.example",
                      k_build_platforms, idx_p, &rep);
    RPC_CHECK("ops.release.index-build refuses overwriting an existing out_file",
              rep.status == ZCL_COMMAND_STATUS_FAILED &&
              strcmp(rep.error.code, "INDEX_EXISTS") == 0);
    zcl_command_reply_free(&rep);

    rpc_run_ops_sign(idx_p, key_hex, seed_p, sig_p, &rep);
    const struct json_value *pin_v = json_get(&rep.data, "pin_line");
    const char *pin_line = pin_v && pin_v->type == JSON_STR ? json_get_str(pin_v) : NULL;
    RPC_CHECK("ops.release.index-sign signs the built index file",
              rep.status == ZCL_COMMAND_STATUS_PASSED && pin_line != NULL);
    char pins_body[256] = {0};
    if (pin_line)
        (void)snprintf(pins_body, sizeof(pins_body), "require-pq\n%s\n", pin_line);
    zcl_command_reply_free(&rep);
    bool pins_written = pins_body[0] != 0 &&
                        rpc_write_file(pins_p, pins_body, strlen(pins_body));
    RPC_CHECK("owner pin file for the built index is written", pins_written);
    if (pins_written) {
        rpc_run_ops_verify(idx_p, pins_p, sig_p, "linux-x86_64", 77, 1796800000, &rep);
        RPC_CHECK("ops.release.index-verify resolves the built and signed index",
                  rep.status == ZCL_COMMAND_STATUS_PASSED &&
                  rpc_platform_digests_ordered(json_get(&rep.data, "platform")));
        zcl_command_reply_free(&rep);
    }

    /* A signature made directly over k_real_pindex can only verify the file
     * on disk if index-build wrote those exact bytes. */
    static struct fd_pindex_sig sig_direct;
    static char sig_text[FD_PINDEX_SIG_TEXT_MAX];
    size_t sig_len = 0;
    bool direct_ok = release_pindex_sign_pq(k_real_pindex, ilen, ed0, pq0, &sig_direct) &&
                     release_pindex_sig_format(&sig_direct, sig_text,
                                               sizeof(sig_text), &sig_len) &&
                     rpc_write_file(sig2_p, sig_text, sig_len);
    RPC_CHECK("direct signature over the canonical text is prepared", direct_ok);
    if (direct_ok) {
        rpc_run_ops_verify(idx_p, pins_p, sig2_p, "windows-x86_64", 77, 1796800000, &rep);
        RPC_CHECK("built index file is byte-identical to the signed canonical text",
                  rep.status == ZCL_COMMAND_STATUS_PASSED);
        zcl_command_reply_free(&rep);
    }
    test_rm_rf_recursive(dir);
    return failures;
}

static int rpc_verify_ops_build_refusals(void)
{
    int failures = 0;
    char dir[256], bad_p[320];
    test_make_tmpdir(dir, sizeof(dir), "pindex_ops", "buildref");
    (void)snprintf(bad_p, sizeof(bad_p), "%s/bad.txt", dir);

    struct zcl_command_reply rep;
    rpc_run_ops_build("z23-ref-1", 5, "1796700000", "1799300000",
                      "http://z23.sh", k_build_platforms, bad_p, &rep);
    RPC_CHECK("non-https mirror is refused by the canonical authority",
              rep.status == ZCL_COMMAND_STATUS_FAILED &&
              strcmp(rep.error.code, "INDEX_INVALID") == 0);
    zcl_command_reply_free(&rep);

    rpc_run_ops_build("z23-ref-1", 5, "1796700000", "1799300000",
                      "https://z23.sh", k_build_zero_digest, bad_p, &rep);
    RPC_CHECK("all-zero platform digest is refused by the canonical authority",
              rep.status == ZCL_COMMAND_STATUS_FAILED &&
              strcmp(rep.error.code, "INDEX_INVALID") == 0);
    zcl_command_reply_free(&rep);

    rpc_run_ops_build("z23-ref-1", 5, "1796700000", "1799300000",
                      "https://z23.sh", k_build_short_tuple, bad_p, &rep);
    RPC_CHECK("malformed platform tuple is refused before the authority",
              rep.status == ZCL_COMMAND_STATUS_FAILED &&
              strcmp(rep.error.code, "BAD_PLATFORM") == 0);
    zcl_command_reply_free(&rep);

    rpc_run_ops_build("z23-ref-1", 5, "1796700000", "1796700000",
                      "https://z23.sh", k_build_platforms, bad_p, &rep);
    RPC_CHECK("expires not after issued is refused by the canonical authority",
              rep.status == ZCL_COMMAND_STATUS_FAILED &&
              strcmp(rep.error.code, "INDEX_INVALID") == 0);
    zcl_command_reply_free(&rep);

    rpc_run_ops_build("z23-ref-1", -1, "1796700000", "1799300000",
                      "https://z23.sh", k_build_platforms, bad_p, &rep);
    RPC_CHECK("negative seq is refused as a bad integer input",
              rep.status == ZCL_COMMAND_STATUS_FAILED &&
              strcmp(rep.error.code, "BAD_INPUT") == 0);
    zcl_command_reply_free(&rep);

    RPC_CHECK("refused builds write no out_file", access(bad_p, F_OK) != 0);
    test_rm_rf_recursive(dir);
    return failures;
}
#endif

int case_pindex_real_crypto(void)
{
    int failures = 0;
    const size_t ilen = sizeof(k_real_pindex) - 1u;
    uint8_t ed0[32], ed1[32], pq0[48], pq1[48];
    rpc_fill_seed(ed0, sizeof(ed0), 0x11u);
    rpc_fill_seed(pq0, sizeof(pq0), 0x22u);
    rpc_fill_seed(ed1, sizeof(ed1), 0x33u);
    rpc_fill_seed(pq1, sizeof(pq1), 0x44u);

    static struct fd_pindex_sig sigs[2];
    bool signed_ok = release_pindex_sign_pq(k_real_pindex, ilen, ed0, pq0, &sigs[0]) &&
                     release_pindex_sign_pq(k_real_pindex, ilen, ed1, pq1, &sigs[1]);
    RPC_CHECK("real HASH_PQ_ONLY SLH-DSA-SHAKE-128s sign succeeds for two owners",
              signed_ok);
    if (!signed_ok)
        return failures;

    static char env_text[FD_PINDEX_SIG_TEXT_MAX];
    size_t env_len = 0;
    static struct fd_pindex_sig reparsed;
    enum fd_pindex_auth_err aerr = FD_PINDEX_AUTH_OK;
    bool rt = release_pindex_sig_format(&sigs[0], env_text, sizeof(env_text), &env_len) &&
              fd_pindex_sig_parse(env_text, env_len, &reparsed, &aerr) &&
              memcmp(&reparsed, &sigs[0], sizeof(reparsed)) == 0;
    RPC_CHECK("formatted real z23-pindex-sig-v1 round-trips byte-for-byte", rt);

    char ptxt1[512], ptxt2[512];
    rpc_build_pins_text(&sigs[0], &sigs[1], false, ptxt1, sizeof(ptxt1));
    rpc_build_pins_text(&sigs[0], &sigs[1], true, ptxt2, sizeof(ptxt2));
    struct fd_pindex_pin_set pins1, pins2;
    bool pok = fd_pindex_pins_parse(ptxt1, strlen(ptxt1), &pins1, &aerr) &&
               fd_pindex_pins_parse(ptxt2, strlen(ptxt2), &pins2, &aerr);
    RPC_CHECK("generated zrs1 pin files parse cleanly", pok);
    if (!pok)
        return failures;

    failures += rpc_verify_quorums(&pins1, &pins2, sigs);
    failures += rpc_verify_tampers(&pins1, &sigs[0]);
    failures += rpc_verify_ops_command(ptxt2, sigs);
#if !defined(_WIN32)
    failures += rpc_verify_ops_sign_roundtrip(ed0, pq0);
    failures += rpc_verify_ops_build_pipeline(ed0, pq0);
    failures += rpc_verify_ops_build_refusals();
#endif
    char win_x64[FD_TRIPLE_MAX], win_arm[FD_TRIPLE_MAX];
    fd_platform_triple("Windows", "AMD64", win_x64);
    fd_platform_triple("Windows", "ARM64", win_arm);
    RPC_CHECK("Windows AMD64/ARM64 platform triples match install.ps1",
              strcmp(win_x64, "windows-x86_64") == 0 &&
              strcmp(win_arm, "windows-arm64") == 0);
    return failures;
}
