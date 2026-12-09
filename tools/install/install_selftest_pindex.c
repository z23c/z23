/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * install_selftest_pindex - the signed platform-index front door, end to end.
 *
 * BOOTSTRAP_PLAN.md "Release authority to add" + "Mirror behavior" require
 * the real z23-bootstrap to consume a PQ-verified z23-pindex-v1 index and
 * fail over between bounded mirrors. These cases drive the REAL binary:
 *
 *   - a canonical index is built with the pure formatter and signed with the
 *     real FIPS 205 SLH-DSA-SHAKE-128s signer (release_pindex_sign_pq), so
 *     acceptance means real PQ verification, not a mock;
 *   - mirrors are local directories reached through the test-only mirror
 *     map, so failover, tamper and unavailability are real file states;
 *   - the second-stage installer is a stub that records its argv AND its own
 *     bytes, so the harness proves which digest-named bytes actually ran;
 *   - the signature channel is a real k-of-n list: a threshold-2 pin set
 *     with three pinned signers installs from a comma-separated list of two
 *     distinct-signer envelopes, refuses below threshold and refuses a
 *     replayed duplicate envelope, and a malformed URL list never fetches.
 *
 * Every refusal must leave the installer unexecuted: no argv log, no bytes.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "install_selftest.h"
#include "command/release_pindex_crypto.h"
#include "install/front_door.h"
#include "base/hex.h"

/* The installer each healthy mirror serves. Unlike ISF_ARGV_STUB it also
 * copies its own bytes to a log, because "identical installed bytes from
 * unrelated mirrors" is the property under test. */
static const char ISF_PINDEX_INSTALLER[] =
    "#!/bin/sh\n"
    "printf '%s\\n' \"$@\" >\"$Z23_FD_TEST_ARGV_LOG\"\n"
    "cat \"$0\" >\"$Z23_FD_TEST_PINDEX_BYTES\"\n";

/* Wrong bytes from a mirror that answers: same shape, different digest. */
static const char ISF_PINDEX_TAMPERED[] = "#!/bin/sh\nexit 7\n";

static const char k_pindex_triple[] = "linux-x86_64";
static const char k_mirror_a[] = "https://m-a.invalid";
static const char k_mirror_b[] = "https://m-b.invalid";
static const uint64_t k_issued = 1796700000;
static const uint64_t k_expires = 1799300000;
static const uint64_t k_now = 1797000000;
static const uint64_t k_seq = 7;

static struct fd_platform_index g_idx;
static char g_manifest_sha[ISF_HEX_LEN + 1];
static char g_installer_sha[ISF_HEX_LEN + 1];
static char g_boot_sha[ISF_HEX_LEN + 1];
static char g_sig_text[FD_PINDEX_SIG_TEXT_MAX];
static size_t g_sig_len;

static void isf_pdx_write(const char *rel, const char *text)
{
    char *path = isf_r(rel);
    isf_need(isf_write_file(path, text, 0755), "cannot write %s: %s", path,
             strerror(errno));
}

static void isf_pdx_digest(const char *rel, char out[ISF_HEX_LEN + 1])
{
    isf_need(isf_sha256_hex(isf_r(rel), out), "cannot digest %s: %s", rel,
             strerror(errno));
}

/* Build the signed index, the pinned keys, and every mirror state the
 * cases need. One signing: every case then verifies those exact bytes. */
static void isf_pdx_prepare(void)
{
    static const char *const dirs[] = {
        "pindex", "pindex/mirrors/a", "pindex/mirrors/b",
        "pindex/mirrors/down", "pindex/mirrors/tampered",
    };
    char index_text[FD_PINDEX_TEXT_MAX];
    char tampered_text[FD_PINDEX_TEXT_MAX];
    char badsig[FD_PINDEX_SIG_TEXT_MAX];
    char ed_hex[FD_PINDEX_ED_PK_LEN * 2 + 1];
    char pq_hex[FD_PINDEX_PQ_PK_LEN * 2 + 1];
    uint8_t pair_key_id[FD_PINDEX_ED_PK_LEN];
    uint8_t pq_seed[ZCL_SLHDSA_SHAKE_128S_KEYGEN_SEED_SIZE];
    struct fd_pindex_sig sig;
    struct fd_platform_entry *e = &g_idx.platforms[0];
    enum fd_pindex_err err = FD_PINDEX_OK;
    size_t index_len = 0, tampered_len = 0;
    char *pq;

    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++)
        isf_need(isf_mkdir_p(isf_r(dirs[i])), "cannot create %s: %s", dirs[i],
                 strerror(errno));

    isf_pdx_write("pindex/mirrors/a/install_z23.sh", ISF_PINDEX_INSTALLER);
    isf_pdx_write("pindex/mirrors/b/install_z23.sh", ISF_PINDEX_INSTALLER);
    isf_pdx_write("pindex/mirrors/tampered/install_z23.sh",
                  ISF_PINDEX_TAMPERED);
    isf_pdx_digest("pindex/mirrors/a/install_z23.sh", g_installer_sha);
    isf_need(isf_sha256_hex(isf_c.bootstrap, g_boot_sha),
             "cannot digest the bootstrap under test: %s", strerror(errno));
    /* The manifest the signed index pins: a closed SHA256SUMS over the real
     * fixture members this harness can actually digest. */
    isf_pdx_write("pindex/SHA256SUMS", isf_fmt(
                      "%s  install_z23.sh\n%s  z23-bootstrap\n",
                      g_installer_sha, g_boot_sha));
    isf_pdx_digest("pindex/SHA256SUMS", g_manifest_sha);

    memset(&g_idx, 0, sizeof g_idx);
    (void)snprintf(g_idx.release_id, sizeof g_idx.release_id, "%s",
                   "selftest-pindex-1");
    g_idx.seq = k_seq;
    g_idx.issued_at = k_issued;
    g_idx.expires_at = k_expires;
    g_idx.mirror_count = 2;
    (void)snprintf(g_idx.mirrors[0], FD_PINDEX_URL_MAX, "%s", k_mirror_a);
    (void)snprintf(g_idx.mirrors[1], FD_PINDEX_URL_MAX, "%s", k_mirror_b);
    g_idx.platform_count = 1;
    (void)snprintf(e->triple, FD_TRIPLE_MAX, "%s", k_pindex_triple);
    memcpy(e->manifest_sha256, g_manifest_sha, ISF_HEX_LEN + 1);
    memcpy(e->installer_sha256, g_installer_sha, ISF_HEX_LEN + 1);
    memcpy(e->bootstrap_sha256, g_boot_sha, ISF_HEX_LEN + 1);
    isf_need(fd_pindex_format(&g_idx, index_text, sizeof index_text,
                              &index_len, &err),
             "cannot format the test platform index (%s)",
             fd_pindex_err_str(err));
    isf_pdx_write("pindex/index.txt", index_text);

    for (size_t i = 0; i < sizeof pair_key_id; i++)
        pair_key_id[i] = (uint8_t)(i * 7u + 1u);
    for (size_t i = 0; i < sizeof pq_seed; i++)
        pq_seed[i] = (uint8_t)(i * 13u + 5u);
    isf_need(release_pindex_sign_pq(index_text, index_len, pair_key_id,
                                    pq_seed, &sig),
             "could not sign the test platform index");
    isf_need(release_pindex_sig_format(&sig, g_sig_text, sizeof g_sig_text,
                                       &g_sig_len),
             "could not format the test platform-index signature");
    isf_pdx_write("pindex/index.sig", g_sig_text);
    zcl_hex_encode(sig.ed_pk, FD_PINDEX_ED_PK_LEN, ed_hex);
    zcl_hex_encode(sig.pq_pk, FD_PINDEX_PQ_PK_LEN, pq_hex);
    isf_pdx_write("pindex/pins.txt", isf_fmt("require-pq\nzrs1 %s 0 %s\n",
                                             ed_hex, pq_hex));

    /* A tampered index keeps the canonical shape but changes one signed
     * value, so the signature over the bytes must fail. */
    g_idx.seq = k_seq + 1;
    isf_need(fd_pindex_format(&g_idx, tampered_text, sizeof tampered_text,
                              &tampered_len, &err),
             "cannot format the tampered platform index (%s)",
             fd_pindex_err_str(err));
    g_idx.seq = k_seq;
    isf_pdx_write("pindex/index.tampered.txt", tampered_text);

    /* A bad signature keeps every field valid but flips one pq_sig hex
     * digit, so parsing succeeds and SLH-DSA verification fails. */
    memcpy(badsig, g_sig_text, g_sig_len + 1u);
    pq = strstr(badsig, "\npq_sig=");
    isf_need(pq != NULL, "the signature fixture has no pq_sig field");
    pq[8] = pq[8] == '0' ? '1' : '0';
    isf_pdx_write("pindex/index.badsig", badsig);
}

/* A three-signer, threshold-2 fixture set over the same signed index bytes:
 * three distinct keys, three independent envelopes, one quorum pin file.
 * The k-of-n cases below verify real distinct-key quorums, never the
 * single-signer fixture above. */
static void isf_pdx_quorum_prepare(void)
{
    size_t index_len = 0;
    char *index_text = isf_slurp(isf_r("pindex/index.txt"), &index_len);
    char pins[FD_PINDEX_PINS_TEXT_MAX];
    size_t off = 0;
    int n = snprintf(pins, sizeof pins, "require-pq\nthreshold 2\n");

    isf_need(index_text != NULL, "cannot read back the test platform index: %s",
             strerror(errno));
    isf_need(n > 0, "cannot start the quorum pin file");
    off = (size_t)n;
    for (size_t i = 0; i < 3; i++) {
        uint8_t pair_key_id[FD_PINDEX_ED_PK_LEN];
        uint8_t pq_seed[ZCL_SLHDSA_SHAKE_128S_KEYGEN_SEED_SIZE];
        struct fd_pindex_sig sig;
        char sig_text[FD_PINDEX_SIG_TEXT_MAX];
        char ed_hex[FD_PINDEX_ED_PK_LEN * 2 + 1];
        char pq_hex[FD_PINDEX_PQ_PK_LEN * 2 + 1];
        size_t sig_len = 0;

        for (size_t j = 0; j < sizeof pair_key_id; j++)
            pair_key_id[j] = (uint8_t)(j * 5u + i * 61u + 9u);
        for (size_t j = 0; j < sizeof pq_seed; j++)
            pq_seed[j] = (uint8_t)(j * 11u + i * 41u + 7u);
        isf_need(release_pindex_sign_pq(index_text, index_len, pair_key_id,
                                        pq_seed, &sig),
                 "could not sign the test platform index with signer %zu",
                 i + 1);
        isf_need(release_pindex_sig_format(&sig, sig_text, sizeof sig_text,
                                           &sig_len),
                 "could not format signer %zu's platform-index signature",
                 i + 1);
        isf_pdx_write(isf_fmt("pindex/index.sig.k%zu", i + 1), sig_text);
        zcl_hex_encode(sig.ed_pk, FD_PINDEX_ED_PK_LEN, ed_hex);
        zcl_hex_encode(sig.pq_pk, FD_PINDEX_PQ_PK_LEN, pq_hex);
        n = snprintf(pins + off, sizeof pins - off, "zrs1 %s 0 %s\n",
                     ed_hex, pq_hex);
        isf_need(n > 0 && off + (size_t)n < sizeof pins,
                 "the quorum pin file overflowed at signer %zu", i + 1);
        off += (size_t)n;
    }
    isf_pdx_write("pindex/pins.quorum.txt", pins);
}

/* Run the real bootstrap in signed platform-index mode. mirror_map is the
 * test-only Z23_INSTALL_TEST_MIRROR_MAP; extra KEY=VALUE pairs override the
 * defaults (clock, rollback floor, index/sig/pins sources, seed). */
static void isf_pdx_run(const char *name, const char *arg1,
                        const char *mirror_map, ...)
{
    struct isf_env env = {};
    char *tmp = isf_r(isf_fmt("tmp/%s", name));
    char *argv_list[3] = {(char *)isf_c.bootstrap, (char *)arg1, NULL};
    const char *bytes = isf_r(isf_fmt("%s.bytes", name));
    va_list ap;

    isf_c.out = isf_r(isf_fmt("%s.out", name));
    isf_c.err = isf_r(isf_fmt("%s.err", name));
    isf_c.argv = isf_r(isf_fmt("%s.argv", name));
    isf_need(isf_rm_rf(isf_c.argv), "cannot remove %s", isf_c.argv);
    isf_need(isf_rm_rf(bytes), "cannot remove %s", bytes);
    isf_need(isf_rm_rf(tmp) && isf_mkdir_p(tmp), "cannot prepare %s", tmp);
    isf_c.boottmp = tmp;
    isf_env_set(&env, "PATH", isf_r("minbin"));
    isf_env_set(&env, "HOME", isf_c.root);
    isf_env_set(&env, "TMPDIR", tmp);
    isf_env_set(&env, "Z23_FD_TEST_ARGV_LOG", isf_c.argv);
    isf_env_set(&env, "Z23_FD_TEST_PINDEX_BYTES", bytes);
    isf_env_set(&env, "Z23_INSTALL_TEST_UNAME_S", "Linux");
    isf_env_set(&env, "Z23_INSTALL_TEST_UNAME_M", "x86_64");
    isf_env_set(&env, "Z23_INSTALL_TEST_INDEX_URL",
                isf_fmt("file://%s/pindex/index.txt", isf_c.root));
    isf_env_set(&env, "Z23_INSTALL_TEST_INDEX_SIG_URL",
                isf_fmt("file://%s/pindex/index.sig", isf_c.root));
    isf_env_set(&env, "Z23_INSTALL_TEST_PINS_FILE",
                isf_r("pindex/pins.txt"));
    isf_env_set(&env, "Z23_INSTALL_TEST_NOW_UNIX",
                isf_fmt("%llu", (unsigned long long)k_now));
    isf_env_set(&env, "Z23_INSTALL_TEST_MIRROR_SEED", "0");
    isf_env_set(&env, "Z23_INSTALL_TEST_MIRROR_MAP", mirror_map);
    va_start(ap, mirror_map);
    for (const char *kv = va_arg(ap, const char *); kv != NULL;
         kv = va_arg(ap, const char *))
        isf_env_add(&env, kv);
    va_end(ap);
    struct isf_job job = {.path = isf_c.bootstrap, .argv = argv_list,
                          .envp = (char *const *)env.kv,
                          .out_path = isf_c.out, .err_path = isf_c.err};
    isf_c.rc = isf_run(&job);
}

static char *isf_pdx_bytes(const char *name)
{
    return isf_r(isf_fmt("%s.bytes", name));
}

/* The bytes the installer actually executed must be the bytes the signed
 * index named, byte for byte. */
static void isf_pdx_need_installed(const char *name, const char *msg)
{
    size_t got_len = 0, want_len = 0;
    char *got = isf_slurp(isf_pdx_bytes(name), &got_len);
    char *want = isf_slurp(isf_r("pindex/mirrors/a/install_z23.sh"),
                           &want_len);
    isf_need(got != NULL && want != NULL, "%s: no installer bytes recorded",
             msg);
    isf_need(got_len == want_len && memcmp(got, want, got_len) == 0, "%s",
             msg);
}

static void isf_pdx_need_refused(const char *name, const char *msg)
{
    isf_rc_is(1, msg);
    isf_has(isf_c.err, "REFUSE", "the refusal must be a named refusal");
    isf_need(!isf_is_file(isf_c.argv), "%s: the installer ran anyway", msg);
    isf_need(!isf_is_file(isf_pdx_bytes(name)),
             "%s: installer bytes were staged anyway", msg);
}

/* --print-pin prints the verified index line and installs nothing. */
static void isf_case_pindex_print_pin(void)
{
    char *want = isf_fmt("z23-pindex-v1:selftest-pindex-1:%llu:%s:%s:%s",
                         (unsigned long long)k_seq, k_pindex_triple,
                         g_installer_sha, g_manifest_sha);
    isf_pdx_run("pindex-print-pin", "--print-pin",
                isf_fmt("%s=%s/pindex/mirrors/a;%s=%s/pindex/mirrors/b",
                        k_mirror_a, isf_c.root, k_mirror_b, isf_c.root),
                NULL);
    isf_rc_is(0, "--print-pin must resolve the signed index");
    isf_need(strcmp(isf_slurp_trim(isf_c.out), want) == 0,
             "pin output must be the verified index line, not '%s'",
             isf_slurp_trim(isf_c.out));
    isf_need(!isf_is_file(isf_c.argv), "pin inspection ran the installer");
    isf_say("PASS --print-pin prints the PQ-verified platform index line");
}

/* (a) An unavailable primary mirror falls back to the secondary, which is
 * handed to the installer as --source with the exact signed manifest. */
static void isf_case_pindex_unavailable_fallback(void)
{
    isf_pdx_run("pindex-fallback", NULL,
                isf_fmt("%s=%s/pindex/mirrors/down;%s=%s/pindex/mirrors/b",
                        k_mirror_a, isf_c.root, k_mirror_b, isf_c.root),
                NULL);
    isf_need(isf_c.rc == 0, "fallback must install (rc=%d): %s", isf_c.rc,
             isf_slurp_trim(isf_c.err));
    isf_has_line(isf_c.argv, isf_fmt("--source=%s/release/%s", k_mirror_b,
                                     k_pindex_triple),
                 "the secondary mirror must be the release source");
    isf_has_line(isf_c.argv, isf_fmt("--manifest-sha256=%s", g_manifest_sha),
                 "the signed manifest digest must reach the installer");
    isf_has(isf_c.err, isf_fmt("accepted from %s", k_mirror_b),
            "the fallback must name the mirror that won");
    isf_has(isf_c.err, "2 mirror(s) tried",
            "both mirrors must have been tried before the fallback");
    isf_pdx_need_installed("pindex-fallback",
                           "the fallback installed unverified bytes");
    isf_need(isf_dir_empty(isf_c.boottmp), "the handoff leaked scratch");
    isf_say("PASS an unavailable primary mirror falls back and installs");
}

/* (b) A tampered primary mirror is refused, and the healthy mirror wins. */
static void isf_case_pindex_tampered_fallback(void)
{
    isf_pdx_run("pindex-tampered", NULL,
                isf_fmt("%s=%s/pindex/mirrors/tampered;%s=%s/pindex/mirrors/b",
                        k_mirror_a, isf_c.root, k_mirror_b, isf_c.root),
                NULL);
    isf_need(isf_c.rc == 0, "tamper fallback must install (rc=%d): %s",
             isf_c.rc, isf_slurp_trim(isf_c.err));
    isf_has_line(isf_c.argv, isf_fmt("--source=%s/release/%s", k_mirror_b,
                                     k_pindex_triple),
                 "only the healthy mirror may be the release source");
    isf_has(isf_c.err, "2 mirror(s) tried",
            "the tampered mirror must count as tried, then be refused");
    isf_pdx_need_installed("pindex-tampered",
                           "tampered bytes reached the installer");
    isf_say("PASS a tampered primary mirror is refused and never installed");
}

/* Every mirror tampered: counted, named, and closed. */
static void isf_case_pindex_all_tampered_refuses(void)
{
    isf_pdx_run("pindex-all-tampered", NULL,
                isf_fmt("%s=%s/pindex/mirrors/tampered;%s=%s/pindex/mirrors/tampered",
                        k_mirror_a, isf_c.root, k_mirror_b, isf_c.root),
                NULL);
    isf_has(isf_c.err, "no mirror of release selftest-pindex-1",
            "the refusal must name the release");
    isf_has(isf_c.err, "2 tried, 0 unavailable, 2 tampered",
            "every mirror must be counted as tampered, none accepted");
    isf_pdx_need_refused("pindex-all-tampered",
                         "all mirrors tampered must refuse");
    isf_say("PASS all-mirrors-tampered refuses with an exact count");
}

/* (c) Two healthy mirrors under different seeds: same verified bytes. */
static void isf_case_pindex_interchangeable(void)
{
    size_t order[FD_PINDEX_MAX_MIRRORS];
    size_t first = fd_pindex_mirror_order(&g_idx, 0, order);
    uint64_t seed_swap = 0;
    size_t len_a = 0, len_b = 0;
    char *bytes_a, *bytes_b;

    isf_need(first == 2, "the test index must name two mirrors");
    for (uint64_t s = 1; s < 64 && seed_swap == 0; s++) {
        size_t swapped[FD_PINDEX_MAX_MIRRORS];
        (void)fd_pindex_mirror_order(&g_idx, s, swapped);
        if (swapped[0] != order[0])
            seed_swap = s;
    }
    isf_need(seed_swap != 0, "no seed reversed the mirror order");
    isf_pdx_run("pindex-seed-a", NULL,
                isf_fmt("%s=%s/pindex/mirrors/a;%s=%s/pindex/mirrors/b",
                        k_mirror_a, isf_c.root, k_mirror_b, isf_c.root),
                NULL);
    isf_need(isf_c.rc == 0, "seed %llu must install (rc=%d)",
             (unsigned long long)0, isf_c.rc);
    isf_pdx_run("pindex-seed-b", NULL,
                isf_fmt("%s=%s/pindex/mirrors/a;%s=%s/pindex/mirrors/b",
                        k_mirror_a, isf_c.root, k_mirror_b, isf_c.root),
                isf_fmt("Z23_INSTALL_TEST_MIRROR_SEED=%llu",
                        (unsigned long long)seed_swap),
                NULL);
    isf_need(isf_c.rc == 0, "seed %llu must install (rc=%d)",
             (unsigned long long)seed_swap, isf_c.rc);
    bytes_a = isf_slurp(isf_pdx_bytes("pindex-seed-a"), &len_a);
    bytes_b = isf_slurp(isf_pdx_bytes("pindex-seed-b"), &len_b);
    isf_need(bytes_a != NULL && bytes_b != NULL, "no installer bytes logged");
    isf_need(len_a == len_b && memcmp(bytes_a, bytes_b, len_a) == 0,
             "different mirror orders installed different bytes");
    isf_pdx_need_installed("pindex-seed-a",
                           "mirror order changed the installed bytes");
    isf_has_line(isf_r("pindex-seed-a.argv"),
                 isf_fmt("--source=%s/release/%s", k_mirror_a,
                         k_pindex_triple),
                 "the identity seed must win the primary mirror");
    isf_has_line(isf_r("pindex-seed-b.argv"),
                 isf_fmt("--source=%s/release/%s", k_mirror_b,
                         k_pindex_triple),
                 "the swapped seed must win the secondary mirror");
    isf_say("PASS two unrelated healthy mirrors install identical bytes");
}

/* (d) Authority refusals: tampered index, bad signature, expiry, rollback.
 * None may ever execute the installer. */
static void isf_case_pindex_authority_refusals(void)
{
    isf_pdx_run("pindex-tampered-index", NULL,
                isf_fmt("%s=%s/pindex/mirrors/a;%s=%s/pindex/mirrors/b",
                        k_mirror_a, isf_c.root, k_mirror_b, isf_c.root),
                isf_fmt("Z23_INSTALL_TEST_INDEX_URL=file://%s/pindex/index.tampered.txt",
                        isf_c.root),
                NULL);
    isf_has(isf_c.err, "the signed platform index was refused (bad-ed25519-signature)",
            "tampered index bytes must fail the key-binding check");
    isf_pdx_need_refused("pindex-tampered-index",
                         "a tampered index must refuse");

    isf_pdx_run("pindex-bad-sig", NULL,
                isf_fmt("%s=%s/pindex/mirrors/a;%s=%s/pindex/mirrors/b",
                        k_mirror_a, isf_c.root, k_mirror_b, isf_c.root),
                isf_fmt("Z23_INSTALL_TEST_INDEX_SIG_URL=file://%s/pindex/index.badsig",
                        isf_c.root),
                NULL);
    isf_has(isf_c.err, "the signed platform index was refused (bad-slhdsa-signature)",
            "a broken SLH-DSA signature must be refused by name");
    isf_pdx_need_refused("pindex-bad-sig", "a bad signature must refuse");

    isf_pdx_run("pindex-expired", NULL,
                isf_fmt("%s=%s/pindex/mirrors/a;%s=%s/pindex/mirrors/b",
                        k_mirror_a, isf_c.root, k_mirror_b, isf_c.root),
                isf_fmt("Z23_INSTALL_TEST_NOW_UNIX=%llu",
                        (unsigned long long)(k_expires + 1)),
                NULL);
    isf_has(isf_c.err, "the signed platform index was refused (index-expired)",
            "an expired index must be refused by name");
    isf_pdx_need_refused("pindex-expired", "an expired index must refuse");

    isf_pdx_run("pindex-rollback", NULL,
                isf_fmt("%s=%s/pindex/mirrors/a;%s=%s/pindex/mirrors/b",
                        k_mirror_a, isf_c.root, k_mirror_b, isf_c.root),
                isf_fmt("Z23_INSTALL_TEST_MIN_SEQ=%llu",
                        (unsigned long long)(k_seq + 1)),
                NULL);
    isf_has(isf_c.err, "the signed platform index was refused (index-rollback-refused)",
            "a rolled-back index must be refused by name");
    isf_pdx_need_refused("pindex-rollback",
                         "a rolled-back index must refuse");
    isf_say("PASS tampered index, bad signature, expiry and rollback all refuse");
}

/* A configured index with a missing companion is a refusal, never a silent
 * fall back to the three pin channels. */
static void isf_case_pindex_missing_companion(void)
{
    isf_pdx_run("pindex-no-sig", NULL,
                isf_fmt("%s=%s/pindex/mirrors/a;%s=%s/pindex/mirrors/b",
                        k_mirror_a, isf_c.root, k_mirror_b, isf_c.root),
                "Z23_INSTALL_TEST_INDEX_SIG_URL=", NULL);
    isf_has(isf_c.err,
            "needs the index, its signature and the pinned release keys together",
            "a partial platform-index configuration must refuse");
    isf_pdx_need_refused("pindex-no-sig",
                         "a missing signature URL must refuse");
    isf_say("PASS a partial index configuration fails closed");
}

/* The URL of one quorum signer's envelope. */
static char *isf_pdx_sig_url(unsigned signer)
{
    return isf_fmt("file://%s/pindex/index.sig.k%u", isf_c.root, signer);
}

/* Run the real bootstrap against the 3-signer threshold-2 quorum fixture,
 * passing the given signature URL list verbatim as
 * Z23_INSTALL_TEST_INDEX_SIG_URL. */
static void isf_pdx_quorum_run(const char *name, const char *sig_list)
{
    isf_pdx_run(name, NULL,
                isf_fmt("%s=%s/pindex/mirrors/a;%s=%s/pindex/mirrors/b",
                        k_mirror_a, isf_c.root, k_mirror_b, isf_c.root),
                isf_fmt("Z23_INSTALL_TEST_INDEX_SIG_URL=%s", sig_list),
                isf_fmt("Z23_INSTALL_TEST_PINS_FILE=%s",
                        isf_r("pindex/pins.quorum.txt")),
                NULL);
}

/* (a) 2-of-3 quorum PASS: threshold 2, two distinct pinned signers named
 * as a comma-separated URL list, so the verified second-stage installer
 * runs. Spaces and tabs around the entries must be trimmed, not fatal. */
static void isf_case_pindex_quorum_pass(void)
{
    isf_pdx_quorum_run("pindex-quorum-pass",
                       isf_fmt("%s,%s", isf_pdx_sig_url(1),
                               isf_pdx_sig_url(2)));
    isf_need(isf_c.rc == 0, "the 2-of-3 quorum must install (rc=%d): %s",
             isf_c.rc, isf_slurp_trim(isf_c.err));
    isf_has(isf_c.err,
            "verified by 2 distinct pinned signer(s) of 3 (threshold 2)",
            "the quorum must be reported as met by exactly two signers");
    isf_has_line(isf_c.argv, isf_fmt("--source=%s/release/%s", k_mirror_a,
                                     k_pindex_triple),
                 "the quorum-verified installer must run with a real mirror");
    isf_has_line(isf_c.argv, isf_fmt("--manifest-sha256=%s", g_manifest_sha),
                 "the signed manifest digest must reach the installer");
    isf_pdx_need_installed("pindex-quorum-pass",
                           "the quorum path installed unverified bytes");
    isf_say("PASS a 2-of-3 distinct-key quorum installs the release");

    isf_pdx_quorum_run("pindex-quorum-trim",
                       isf_fmt(" \t%s\t ,\t%s ", isf_pdx_sig_url(1),
                               isf_pdx_sig_url(2)));
    isf_need(isf_c.rc == 0,
             "the trimmed 2-of-3 quorum must install (rc=%d): %s", isf_c.rc,
             isf_slurp_trim(isf_c.err));
    isf_has(isf_c.err,
            "verified by 2 distinct pinned signer(s) of 3 (threshold 2)",
            "the trimmed list must reach the same two signers");
    isf_pdx_need_installed("pindex-quorum-trim",
                           "the trimmed quorum path installed unverified bytes");
    isf_say("PASS spaces and tabs around URL list entries are trimmed");
}

/* (b) Below-threshold REFUSE: one valid envelope cannot meet threshold 2,
 * and the installer must never run. A single URL is the list of one. */
static void isf_case_pindex_quorum_below_threshold(void)
{
    isf_pdx_quorum_run("pindex-quorum-one", isf_pdx_sig_url(1));
    isf_has(isf_c.err,
            "the signed platform index was refused (threshold-not-met)",
            "one of three signers cannot meet threshold 2");
    isf_pdx_need_refused("pindex-quorum-one",
                         "a below-threshold signature list must refuse");
    isf_say("PASS a 1-of-3 signature list below threshold refuses");
}

/* (c) Duplicate-key replay REFUSE: the same signer's envelope twice is a
 * replay, not a second signer, so the distinct-key quorum refuses. */
static void isf_case_pindex_quorum_duplicate_signer(void)
{
    isf_pdx_quorum_run("pindex-quorum-replay",
                       isf_fmt("%s,%s", isf_pdx_sig_url(1),
                               isf_pdx_sig_url(1)));
    isf_has(isf_c.err,
            "the signed platform index was refused (duplicate-cosigner)",
            "a replayed envelope must be refused as a duplicate signer");
    isf_pdx_need_refused("pindex-quorum-replay",
                         "a duplicate-key replay must refuse");
    isf_say("PASS a replayed signer envelope cannot forge the quorum");
}

/* One URL list of the same signer repeated 17 times: over the
 * FD_PINDEX_MAX_PINS bound, so the list itself must be refused. */
static char *isf_pdx_sig_url_list_17(void)
{
    char list[4096];
    size_t off = 0;
    for (int i = 0; i < 17; i++) {
        int n = snprintf(list + off, sizeof list - off, "%s%s",
                         i > 0 ? "," : "", isf_pdx_sig_url(1));
        isf_need(n > 0 && off + (size_t)n < sizeof list,
                 "cannot build the over-long signature URL list");
        off += (size_t)n;
    }
    return isf_fmt("%s", list);
}

/* Malformed URL lists fail closed before anything is fetched or verified:
 * leading, trailing and doubled commas are all empty entries. */
static void isf_case_pindex_quorum_bad_sig_url_list(void)
{
    static const char *const k_lists[] = {
        "pindex-quorum-bad-trailing", "pindex-quorum-bad-leading",
        "pindex-quorum-bad-empty",
    };
    char *bad[3];

    bad[0] = isf_fmt("%s,", isf_pdx_sig_url(1));
    bad[1] = isf_fmt(",%s", isf_pdx_sig_url(1));
    bad[2] = isf_fmt("%s,,%s", isf_pdx_sig_url(1), isf_pdx_sig_url(2));
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        isf_pdx_quorum_run(k_lists[i], bad[i]);
        isf_has(isf_c.err, "platform-index signature URL list at",
                "a malformed URL list must be refused by name");
        isf_has(isf_c.err, "k-of-n distinct-signer quorum",
                "the refusal must name the quorum invariant it protects");
        isf_pdx_need_refused(k_lists[i],
                             "a malformed signature URL list must refuse");
    }
    isf_pdx_quorum_run("pindex-quorum-bad-17", isf_pdx_sig_url_list_17());
    isf_has(isf_c.err, "platform-index signature URL list at",
            "a 17-URL list must be refused by name");
    isf_has(isf_c.err, "k-of-n distinct-signer quorum",
            "the over-long-list refusal must name the quorum invariant");
    isf_pdx_need_refused("pindex-quorum-bad-17",
                         "a signature URL list over the pin bound must refuse");
    isf_say("PASS malformed and over-long signature URL lists fail closed");
}

void isf_case_boot_pindex(void)
{
    isf_pdx_prepare();
    isf_case_pindex_print_pin();
    isf_case_pindex_unavailable_fallback();
    isf_case_pindex_tampered_fallback();
    isf_case_pindex_all_tampered_refuses();
    isf_case_pindex_interchangeable();
    isf_case_pindex_authority_refusals();
    isf_case_pindex_missing_companion();
    isf_pdx_quorum_prepare();
    isf_case_pindex_quorum_pass();
    isf_case_pindex_quorum_below_threshold();
    isf_case_pindex_quorum_duplicate_signer();
    isf_case_pindex_quorum_bad_sig_url_list();
}
