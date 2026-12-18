/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove the signed plugin store refuses unsigned, unknown-key and
 * altered plugins, keeps generations content addressed, and swaps the
 * current and last-good links without ever leaving them dangling. Fixtures
 * live under the repository test-tmp directory and sign with real Ed25519. */

#include "test/test_core.h"

#include "command/native_command.h"
#include "config/command_catalog.h"
#include "crypto/ed25519.h"
#include "json/json.h"
#include "platform/atomic_link.h"
#include "platform/barrier.h"
#include "platform/os_proc.h"
#include "plugin/plugin_attest.h"
#include "plugin/plugin_pack.h"
#include "plugin/plugin_run.h"
#include "plugin/plugin_store.h"
#include "platform/time_compat.h"
#include "../../../contexts/commons/modules/plugin/src/plugin_internal.h"
#include "sha3/sha3.h"
#include "test/plugin_dev_cases.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#if defined(__linux__)
#include <poll.h>
#include <sys/sysmacros.h> /* major()/minor() of a /proc/locks device */
#endif
#if !defined(_WIN32)
#include <sys/file.h>
#include <sys/wait.h>
#endif
#include <unistd.h>

#define PST_HEX (PLUGIN_HEX_SHA3_512 + 1)

struct pst_fx {
    char base[PATH_MAX];
    char home[PATH_MAX];
    char root[PATH_MAX];
    char src[PATH_MAX];
    uint8_t pk[2][32];
    uint8_t sk[2][32];
    char manifest[PATH_MAX];
    char generation[PST_HEX];
};

struct pst_opts {
    int key;
    const char *extra;
    const char *caps; /* JSON capability list body; default fs.read and clock */
    const char *sig_alg;
    bool tamper_exe;
    bool tamper_manifest;
};

static void pst_hex(const uint8_t *in, size_t n, char *out)
{
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = d[in[i] >> 4];
        out[2 * i + 1] = d[in[i] & 15];
    }
    out[2 * n] = '\0';
}

static bool pst_write(const char *path, const char *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    bool ok = f && fwrite(data, 1, len, f) == len;
    if (f)
        ok = fclose(f) == 0 && ok;
    return ok;
}

/* Owner-only file, whatever the process umask: the keys_file file must be one. */
static bool pst_write_private(const char *path, const char *data, size_t len)
{
    return pst_write(path, data, len) && chmod(path, 0600) == 0;
}

static bool pst_slurp(const char *path, char *out, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    size_t n = fread(out, 1, cap - 1, f);
    fclose(f);
    out[n] = '\0';
    return true;
}

static bool pst_path(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s/%s", a, b);
    return n > 0 && (size_t)n < cap;
}

static bool pst_fx_open(struct pst_fx *fx, bool with_keys)
{
    memset(fx, 0, sizeof(*fx));
    if (!test_mkdtemp(fx->base, sizeof(fx->base), "plugin_store"))
        return false;
    bool ok = pst_path(fx->home, sizeof(fx->home), fx->base, "home") &&
              mkdir(fx->home, 0700) == 0;
    char dot[PATH_MAX];
    ok = ok && pst_path(dot, sizeof(dot), fx->home, ".z23") &&
         mkdir(dot, 0700) == 0 && pst_path(fx->root, sizeof(fx->root), dot, "plugins") &&
         mkdir(fx->root, 0700) == 0 &&
         pst_path(fx->src, sizeof(fx->src), fx->base, "src") &&
         mkdir(fx->src, 0700) == 0;
    for (int k = 0; k < 2; k++) {
        uint8_t seed[32];
        memset(seed, 0x11 * (k + 1), sizeof(seed));
        zcl_ed25519_keypair(fx->pk[k], fx->sk[k], seed);
    }
    if (ok && with_keys) {
        char hex[65], line[80], path[PATH_MAX];
        pst_hex(fx->pk[0], 32, hex);
        snprintf(line, sizeof(line), "%s\n", hex);
        ok = pst_path(path, sizeof(path), fx->root, "publisher_keys") &&
             pst_write_private(path, line, strlen(line));
    }
    return ok;
}

static void pst_fx_close(struct pst_fx *fx)
{
    if (fx->base[0])
        (void)test_rm_rf_recursive(fx->base);
}

static void pst_digest(const char *manifest, unsigned char digest[64])
{
    static const unsigned char domain[] = "z23.plugin.manifest.v1";
    struct sha3_512_ctx ctx;
    sha3_512_init(&ctx);
    sha3_512_write(&ctx, domain, sizeof(domain));
    sha3_512_write(&ctx, (const unsigned char *)manifest, strlen(manifest));
    sha3_512_finalize(&ctx, digest);
}

static void pst_sign(const struct pst_fx *fx, int key, const char *manifest,
                     char sig_hex[129])
{
    unsigned char digest[64];
    uint8_t sig[64];
    pst_digest(manifest, digest);
    zcl_ed25519_sign(sig, digest, sizeof(digest), fx->sk[key], fx->pk[key]);
    pst_hex(sig, 64, sig_hex);
}

static bool pst_flip_version(const char *path)
{
    char buf[1024];
    if (!pst_slurp(path, buf, sizeof(buf)))
        return false;
    char *p = strstr(buf, "1.0.0");
    if (!p)
        return false;
    p[4] = '1';
    return pst_write(path, buf, strlen(buf));
}

/* Writes NAME, NAME.plugin.json and NAME.plugin.sig under fx->src. */
static bool pst_publish(struct pst_fx *fx, const char *name, const char *exe,
                        const struct pst_opts *o)
{
    unsigned char digest[64];
    char sha[129], sig_hex[129], pub[65], path[PATH_MAX], leaf[96];
    char manifest[1024], sigdoc[512];
    zcl_sha3_512((const unsigned char *)exe, strlen(exe), digest);
    pst_hex(digest, 64, sha);
    snprintf(manifest, sizeof(manifest),
             "{\"schema\":\"z23.plugin.v1\",\"name\":\"%s\",\"version\":\"1.0.0\","
             "\"interface_version\":1,\"sha3_512\":\"%s\","
             "\"capabilities\":[%s]%s}",
             name, sha, o->caps ? o->caps : "\"fs.read\",\"clock\"",
             o->extra ? o->extra : "");
    /* A generation is named by the signed manifest digest, which covers the
     * capabilities as well as the executable hash. */
    pst_digest(manifest, digest);
    pst_hex(digest, 64, fx->generation);
    pst_sign(fx, o->key, manifest, sig_hex);
    pst_hex(fx->pk[o->key], 32, pub);
    snprintf(sigdoc, sizeof(sigdoc),
             "{\"sig_alg\":\"%s\",\"public_key\":\"%s\",\"signature\":\"%s\"}",
             o->sig_alg ? o->sig_alg : "ed25519", pub, sig_hex);
    snprintf(leaf, sizeof(leaf), "%s.plugin.json", name);
    bool ok = pst_path(fx->manifest, sizeof(fx->manifest), fx->src, leaf) &&
              pst_write(fx->manifest, manifest, strlen(manifest));
    snprintf(leaf, sizeof(leaf), "%s.plugin.sig", name);
    ok = ok && pst_path(path, sizeof(path), fx->src, leaf) &&
         pst_write(path, sigdoc, strlen(sigdoc)) &&
         pst_path(path, sizeof(path), fx->src, name) &&
         pst_write(path, o->tamper_exe ? "tampered" : exe, o->tamper_exe ? 8 : strlen(exe));
    return ok && (!o->tamper_manifest || pst_flip_version(fx->manifest));
}

static enum plugin_status pst_install(struct pst_fx *fx, const char *name,
                                      const char *exe, const struct pst_opts *o)
{
    struct plugin_manifest m;
    int present = 0;
    if (!pst_publish(fx, name, exe, o))
        return PLUGIN_ERR_IO;
    return plugin_store_install(fx->root, fx->manifest, &m, &present);
}

struct pst_attest_fx {
    char key[3][PATH_MAX];
    char pub[3][65];
    char dir[PATH_MAX];
    char policy[PATH_MAX];
    char pins[PATH_MAX];
};

static bool pst_attest_open(const struct pst_fx *fx, struct pst_attest_fx *a)
{
    memset(a, 0, sizeof(*a));
    if (!pst_path(a->dir, sizeof(a->dir), fx->base, "attest-input") ||
        mkdir(a->dir, 0700) != 0 ||
        !pst_path(a->policy, sizeof(a->policy), fx->root, "attest.policy") ||
        !pst_path(a->pins, sizeof(a->pins), fx->root, "builders.pin"))
        return false;
    for (int i = 0; i < 3; i++) {
        char leaf[16];
        snprintf(leaf, sizeof(leaf), "builder%d.key", i);
        if (!pst_path(a->key[i], sizeof(a->key[i]), fx->base, leaf) ||
            plugin_keygen(a->key[i], a->pub[i]) != PLUGIN_OK)
            return false;
    }
    char pins[160];
    int n = snprintf(pins, sizeof(pins), "%s\n%s\n", a->pub[0], a->pub[1]);
    return n > 0 && (size_t)n < sizeof(pins) &&
           pst_write_private(a->pins, pins, (size_t)n);
}

static bool pst_attest_make(const struct pst_fx *fx, const struct pst_attest_fx *a,
                            int builder, struct plugin_attest_result *result)
{
    char image[PATH_MAX];
    if (!pst_path(image, sizeof(image), fx->src, "hello"))
        return false;
    struct plugin_attest_request request = {
        .image_path = image, .key_path = a->key[builder], .name = "hello",
        .version = "1.0.0",
        .source_root = "1111111111111111111111111111111111111111111111111111111111111111",
        .toolchain = "test", .dir = a->dir
    };
    return plugin_attest_make(&request, result) == PLUGIN_ATTEST_OK;
}

/* Target of NAME/link without the "generations/" prefix, or "". */
static void pst_link(const struct pst_fx *fx, const char *name, const char *link,
                     char out[PST_HEX])
{
    char dir[PATH_MAX], path[PATH_MAX], target[PATH_MAX];
    out[0] = '\0';
    if (!pst_path(dir, sizeof(dir), fx->root, name) ||
        !pst_path(path, sizeof(path), dir, link))
        return;
    ssize_t n = readlink(path, target, sizeof(target) - 1);
    if (n > 12 && strncmp(target, "generations/", 12) == 0 && (size_t)n - 12 < PST_HEX) {
        target[n] = '\0';
        memcpy(out, target + 12, (size_t)n - 12 + 1);
    }
}

static bool pst_exists(const char *a, const char *b)
{
    char p[PATH_MAX];
    return pst_path(p, sizeof(p), a, b) && access(p, F_OK) == 0;
}

static int pst_case_install_valid(void)
{
    int failures = 0;
    TEST_CASE("valid install stores a 0555 executable under its SHA3-512") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        struct plugin_manifest m;
        int present = -1;
        char dir[PATH_MAX], exe[PATH_MAX], cur[PST_HEX], body[64];
        struct stat st;
        ASSERT(pst_fx_open(&fx, true));
        ASSERT(pst_publish(&fx, "hello", "#!/bin/sh\necho hi\n", &o));
        ASSERT_EQ(plugin_store_install(fx.root, fx.manifest, &m, &present), PLUGIN_OK);
        ASSERT_EQ(present, 0);
        ASSERT_STR_EQ(m.generation, fx.generation);
        ASSERT_EQ(m.capabilities, 1u | 32u);
        snprintf(dir, sizeof(dir), "%s/hello/generations/%s", fx.root, fx.generation);
        snprintf(exe, sizeof(exe), "%s/hello", dir);
        ASSERT_EQ(stat(exe, &st), 0);
        ASSERT_EQ((unsigned)(st.st_mode & 0777), 0555u);
        ASSERT(pst_slurp(exe, body, sizeof(body)) && strcmp(body, "#!/bin/sh\necho hi\n") == 0);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_EQ(cur[0], '\0');
        ASSERT_EQ(plugin_store_install(fx.root, fx.manifest, &m, &present), PLUGIN_OK);
        ASSERT_EQ(present, 1);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_integrity_refusals(void)
{
    int failures = 0;
    TEST_CASE("tampered executable and manifest are refused and leave no trace") {
        struct pst_fx fx;
        struct pst_opts exe = { .tamper_exe = true };
        struct pst_opts man = { .tamper_manifest = true };
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &exe), PLUGIN_ERR_EXE_HASH);
        ASSERT(!pst_exists(fx.root, "hello"));
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &man), PLUGIN_ERR_SIG_BAD);
        ASSERT(!pst_exists(fx.root, "hello"));
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_keys_refusals(void)
{
    int failures = 0;
    TEST_CASE("unknown signing key and missing keys_file file are refused") {
        struct pst_fx fx;
        struct pst_opts other = { .key = 1 };
        struct pst_opts good = {0};
        char keys_file[PATH_MAX];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &other), PLUGIN_ERR_KEY_UNKNOWN);
        ASSERT(pst_path(keys_file, sizeof(keys_file), fx.root, "publisher_keys"));
        ASSERT_EQ(unlink(keys_file), 0);
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &good), PLUGIN_ERR_NO_KEYS);
        ASSERT(!pst_exists(fx.root, "hello"));
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_strict_format(void)
{
    int failures = 0;
    TEST_CASE("duplicate key, unknown key and unknown sig_alg are refused") {
        struct pst_fx fx;
        struct pst_opts dup = { .extra = ",\"version\":\"9.9.9\"" };
        struct pst_opts unk = { .extra = ",\"extra\":1" };
        struct pst_opts okay = { .extra = "" };
        struct pst_opts alg = { .sig_alg = "rsa" };
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &dup),
                  PLUGIN_ERR_MANIFEST_DUPLICATE_KEY);
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &unk),
                  PLUGIN_ERR_MANIFEST_UNKNOWN_KEY);
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &alg), PLUGIN_ERR_SIG_ALG);
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &okay), PLUGIN_OK);
        ASSERT(!pst_exists(fx.root, "other"));
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_manifest_vocabulary(void)
{
    int failures = 0;
    TEST_CASE("manifest parser refuses unknown capabilities and bad names") {
        struct plugin_manifest m;
        const char *base =
            "{\"schema\":\"z23.plugin.v1\",\"name\":\"%s\",\"version\":\"1\","
            "\"interface_version\":1,\"sha3_512\":\"%s\",\"capabilities\":[%s]}";
        char hex[129], doc[512];
        memset(hex, 'a', 128);
        hex[128] = '\0';
        snprintf(doc, sizeof(doc), base, "ok-1", hex, "\"fs.read\"");
        ASSERT_EQ(plugin_manifest_parse(doc, strlen(doc), &m), PLUGIN_OK);
        snprintf(doc, sizeof(doc), base, "ok-1", hex, "\"root.everything\"");
        ASSERT_EQ(plugin_manifest_parse(doc, strlen(doc), &m), PLUGIN_ERR_MANIFEST_INVALID);
        snprintf(doc, sizeof(doc), base, "ok-1", hex, "\"fs.read\",\"fs.read\"");
        ASSERT_EQ(plugin_manifest_parse(doc, strlen(doc), &m), PLUGIN_ERR_MANIFEST_INVALID);
        snprintf(doc, sizeof(doc), base, "Bad_Name", hex, "");
        ASSERT_EQ(plugin_manifest_parse(doc, strlen(doc), &m), PLUGIN_ERR_MANIFEST_INVALID);
        snprintf(doc, sizeof(doc), base, "ok-1", "ABC", "");
        ASSERT_EQ(plugin_manifest_parse(doc, strlen(doc), &m), PLUGIN_ERR_MANIFEST_INVALID);
        ASSERT_EQ(plugin_manifest_parse("not json", 8, &m), PLUGIN_ERR_MANIFEST_INVALID);
    } TEST_END
    return failures;
}

static int pst_case_conditional_rollback(void)
{
    int failures = 0;
    struct pst_fx fx;
    bool ready = pst_fx_open(&fx, true);
    TEST_CASE("conditional rollback compares current and reports no-op accurately") {
        struct pst_opts o = {0};
        char a[PST_HEX], b[PST_HEX], c[PST_HEX], back[PST_HEX], current[PST_HEX];
        bool changed = true;
        ASSERT(ready);
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        memcpy(a, fx.generation, PST_HEX);
        ASSERT_EQ(pst_install(&fx, "hello", "version two", &o), PLUGIN_OK);
        memcpy(b, fx.generation, PST_HEX);
        ASSERT_EQ(pst_install(&fx, "hello", "version three", &o), PLUGIN_OK);
        memcpy(c, fx.generation, PST_HEX);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", a), PLUGIN_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", b), PLUGIN_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", c), PLUGIN_OK);
        ASSERT_EQ(plugin_store_rollback_if_current(fx.root, "hello", a, back, &changed), PLUGIN_OK);
        ASSERT(!changed);
        ASSERT_EQ(back[0], '\0');
        pst_link(&fx, "hello", "current", current);
        ASSERT_STR_EQ(current, c);
        ASSERT_EQ(plugin_store_rollback_if_current(fx.root, "hello", c, back, &changed), PLUGIN_OK);
        ASSERT(changed);
        ASSERT_STR_EQ(back, b);
        pst_link(&fx, "hello", "current", current);
        ASSERT_STR_EQ(current, b);
        ASSERT_EQ(plugin_store_rollback_if_current(fx.root, "hello", b, back, &changed), PLUGIN_OK);
        ASSERT(!changed);
        ASSERT_EQ(back[0], '\0');
        ASSERT_EQ(plugin_store_rollback_if_current(fx.root, "hello", "invalid", back, &changed),
                  PLUGIN_ERR_ARGUMENT);
        ASSERT(!changed);
        ASSERT_EQ(back[0], '\0');
    } TEST_END
    pst_fx_close(&fx);
    return failures;
}

static int pst_case_switch_rollback(void)
{
    int failures = 0;
    TEST_CASE("switch records last-good and rollback restores it") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        char a[PST_HEX], b[PST_HEX], cur[PST_HEX], lg[PST_HEX], back[PST_HEX];
        struct plugin_info *infos = NULL;
        size_t count = 0;
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        memcpy(a, fx.generation, PST_HEX);
        ASSERT_EQ(pst_install(&fx, "hello", "version two", &o), PLUGIN_OK);
        memcpy(b, fx.generation, PST_HEX);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", a), PLUGIN_OK);
        pst_link(&fx, "hello", "current", cur);
        pst_link(&fx, "hello", "last-good", lg);
        ASSERT_STR_EQ(cur, a);
        ASSERT_EQ(lg[0], '\0');
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", b), PLUGIN_OK);
        pst_link(&fx, "hello", "current", cur);
        pst_link(&fx, "hello", "last-good", lg);
        ASSERT_STR_EQ(cur, b);
        ASSERT_STR_EQ(lg, a);
        ASSERT_EQ(plugin_store_rollback(fx.root, "hello", back), PLUGIN_OK);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, a);
        ASSERT_STR_EQ(back, a);
        ASSERT_EQ(plugin_store_list(fx.root, &infos, &count), PLUGIN_OK);
        ASSERT_EQ(count, 1u);
        ASSERT_EQ(infos[0].generation_count, 2u);
        ASSERT_STR_EQ(infos[0].current, a);
        ASSERT_STR_EQ(infos[0].last_good, a);
        plugin_store_list_free(infos, count);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_attest_policy(void)
{
    int failures = 0;
    TEST_CASE("attestation policy is optional and invalid policy preserves current") {
        struct pst_fx fx;
        struct pst_attest_fx a;
        struct pst_opts o = {0};
        char first[PST_HEX], second[PST_HEX], cur[PST_HEX], back[PST_HEX];
        struct plugin_gate_report report;
        ASSERT(pst_fx_open(&fx, true) && pst_attest_open(&fx, &a));
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        memcpy(first, fx.generation, PST_HEX);
        ASSERT_EQ(pst_install(&fx, "hello", "version two", &o), PLUGIN_OK);
        memcpy(second, fx.generation, PST_HEX);
        ASSERT_EQ(plugin_store_switch_report(fx.root, "hello", first, &report), PLUGIN_OK);
        ASSERT(!report.required);
        const char *bad = "threshold=oops\nbuilders=builders.pin\n";
        ASSERT(pst_write_private(a.policy, bad, strlen(bad)));
        ASSERT_EQ(plugin_store_switch_report(fx.root, "hello", second, &report),
                  PLUGIN_ERR_ATTEST_POLICY_INVALID);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, first);
        const char *valid = "threshold=2\nbuilders=builders.pin\n";
        ASSERT(pst_write_private(a.policy, valid, strlen(valid)));
        ASSERT_EQ(chmod(a.policy, 0666), 0);
        ASSERT_EQ(plugin_store_switch_report(fx.root, "hello", second, &report),
                  PLUGIN_ERR_ATTEST_POLICY_INVALID);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, first);
        ASSERT_EQ(chmod(a.policy, 0600), 0);
        ASSERT_EQ(plugin_store_switch_report(fx.root, "hello", second, &report),
                  PLUGIN_ERR_SWITCH_UNATTESTED);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, first);
        ASSERT_EQ(unlink(a.policy), 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", second), PLUGIN_OK);
        ASSERT(pst_write_private(a.policy, valid, strlen(valid)));
        ASSERT_EQ(plugin_store_rollback_report(fx.root, "hello", back, &report),
                  PLUGIN_ERR_SWITCH_UNATTESTED);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, second);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_attest_gate(void)
{
    int failures = 0;
    TEST_CASE("switch and rollback require two distinct pinned builders when configured") {
        struct pst_fx fx;
        struct pst_attest_fx a;
        struct pst_opts o = {0};
        struct plugin_attest_result record[3];
        struct plugin_gate_report report;
        char first[PST_HEX], second[PST_HEX], cur[PST_HEX], back[PST_HEX], out[4096];
        const char *policy = "threshold=2\nbuilders=builders.pin\n";
        ASSERT(pst_fx_open(&fx, true) && pst_attest_open(&fx, &a));
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        memcpy(first, fx.generation, PST_HEX);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", first), PLUGIN_OK);
        ASSERT_EQ(pst_install(&fx, "hello", "version two", &o), PLUGIN_OK);
        memcpy(second, fx.generation, PST_HEX);
        ASSERT(pst_attest_make(&fx, &a, 0, &record[0]));
        ASSERT(pst_attest_make(&fx, &a, 1, &record[1]));
        ASSERT(pst_attest_make(&fx, &a, 2, &record[2]));
        ASSERT_EQ(plugin_store_attest_add(fx.root, "hello", record[0].path, out), PLUGIN_ATTEST_OK);
        ASSERT_EQ(plugin_store_attest_add(fx.root, "hello", record[0].path, out),
                  PLUGIN_ATTEST_DUPLICATE_BUILDER);
        ASSERT(pst_write_private(a.policy, policy, strlen(policy)));
        ASSERT_EQ(plugin_store_switch_report(fx.root, "hello", second, &report),
                  PLUGIN_ERR_SWITCH_UNATTESTED);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, first);
        ASSERT_EQ(plugin_store_attest_add(fx.root, "hello", record[1].path, out), PLUGIN_ATTEST_OK);
        ASSERT_EQ(plugin_store_switch_report(fx.root, "hello", second, &report), PLUGIN_OK);
        ASSERT(report.required && report.threshold == 2 && report.builders_matched == 2);
        ASSERT_EQ(plugin_store_rollback_report(fx.root, "hello", back, &report),
                  PLUGIN_ERR_SWITCH_UNATTESTED);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, second);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_attest_add_bad_signature(void)
{
    int failures = 0;
    TEST_CASE("attest_add rejects a bad signature and malformed record") {
        struct pst_fx fx;
        struct pst_attest_fx a;
        struct pst_opts o = {0};
        struct plugin_attest_result record;
        char bytes[PLUGIN_ATTEST_RECORD_MAX + 1], out[4096];
        ASSERT(pst_fx_open(&fx, true) && pst_attest_open(&fx, &a));
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        ASSERT(pst_attest_make(&fx, &a, 0, &record));
        ASSERT(pst_slurp(record.path, bytes, sizeof(bytes)));
        char *sig = strstr(bytes, "\"signature\":\"");
        ASSERT(sig);
        sig += strlen("\"signature\":\"");
        *sig = *sig == '0' ? '1' : '0';
        ASSERT(pst_write(record.path, bytes, strlen(bytes)));
        ASSERT_EQ(plugin_store_attest_add(fx.root, "hello", record.path, out), PLUGIN_ATTEST_SIG_BAD);
        ASSERT(pst_write(record.path, "{}\n", 3));
        ASSERT_EQ(plugin_store_attest_add(fx.root, "hello", record.path, out), PLUGIN_ATTEST_MALFORMED);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_attest_wrong_builders(void)
{
    int failures = 0;
    TEST_CASE("wrong image and unpinned builders cannot satisfy the switch threshold") {
        struct pst_fx fx;
        struct pst_attest_fx a;
        struct pst_opts o = {0};
        struct plugin_attest_result wrong, pinned, unpinned;
        struct plugin_gate_report report;
        char first[PST_HEX], second[PST_HEX], cur[PST_HEX], out[4096], wrong_path[4096];
        const char *policy = "threshold=2\nbuilders=builders.pin\n";
        ASSERT(pst_fx_open(&fx, true) && pst_attest_open(&fx, &a));
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        memcpy(first, fx.generation, PST_HEX);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", first), PLUGIN_OK);
        ASSERT(pst_attest_make(&fx, &a, 1, &wrong));
        ASSERT_EQ(pst_install(&fx, "hello", "version two", &o), PLUGIN_OK);
        memcpy(second, fx.generation, PST_HEX);
        ASSERT(pst_attest_make(&fx, &a, 0, &pinned));
        ASSERT(pst_attest_make(&fx, &a, 2, &unpinned));
        ASSERT_EQ(plugin_store_attest_add(fx.root, "hello", wrong.path, out), PLUGIN_ATTEST_OK);
        memcpy(wrong_path, out, sizeof(wrong_path));
        ASSERT_EQ(plugin_store_attest_add(fx.root, "hello", pinned.path, out), PLUGIN_ATTEST_OK);
        ASSERT(pst_write_private(a.policy, policy, strlen(policy)));
        ASSERT_EQ(plugin_store_switch_report(fx.root, "hello", second, &report),
                  PLUGIN_ERR_SWITCH_UNATTESTED);
        ASSERT_STR_EQ(report.detail, "PLUGIN_ATTEST_HASH_MISMATCH");
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, first);
        ASSERT_EQ(unlink(wrong_path), 0);
        ASSERT_EQ(plugin_store_attest_add(fx.root, "hello", unpinned.path, out), PLUGIN_ATTEST_OK);
        ASSERT_EQ(plugin_store_switch_report(fx.root, "hello", second, &report),
                  PLUGIN_ERR_SWITCH_UNATTESTED);
        ASSERT_STR_EQ(report.detail, "PLUGIN_ATTEST_BUILDER_UNPINNED");
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, first);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_attest_rollback_accept(void)
{
    int failures = 0;
    TEST_CASE("rollback accepts a last-good generation with two pinned attestations") {
        struct pst_fx fx;
        struct pst_attest_fx a;
        struct pst_opts o = {0};
        struct plugin_attest_result one, two;
        struct plugin_gate_report report;
        char first[PST_HEX], back[PST_HEX], cur[PST_HEX], out[4096];
        const char *policy = "threshold=2\nbuilders=builders.pin\n";
        ASSERT(pst_fx_open(&fx, true) && pst_attest_open(&fx, &a));
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        memcpy(first, fx.generation, PST_HEX);
        ASSERT(pst_attest_make(&fx, &a, 0, &one) && pst_attest_make(&fx, &a, 1, &two));
        ASSERT_EQ(plugin_store_attest_add(fx.root, "hello", one.path, out), PLUGIN_ATTEST_OK);
        ASSERT_EQ(plugin_store_attest_add(fx.root, "hello", two.path, out), PLUGIN_ATTEST_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", first), PLUGIN_OK);
        ASSERT_EQ(pst_install(&fx, "hello", "version two", &o), PLUGIN_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_OK);
        ASSERT(pst_write_private(a.policy, policy, strlen(policy)));
        ASSERT_EQ(plugin_store_rollback_report(fx.root, "hello", back, &report), PLUGIN_OK);
        ASSERT_STR_EQ(back, first);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, first);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_attest_cli(void)
{
    int failures = 0;
    struct pst_fx fx = {0};
    struct pst_attest_fx a;
    struct plugin_attest_result one, two;
    struct pst_opts o = {0};
    const char *old_home = getenv("HOME");
    char *saved_home = old_home ? strdup(old_home) : NULL;
    TEST_CASE("attest_add dispatch accepts multiple positional record paths") {
        ASSERT(!old_home || saved_home);
        ASSERT(pst_fx_open(&fx, true) && pst_attest_open(&fx, &a));
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        ASSERT(pst_attest_make(&fx, &a, 0, &one) && pst_attest_make(&fx, &a, 1, &two));
        ASSERT_EQ(setenv("HOME", fx.home, 1), 0);
        const char *args[] = {"attest_add", "hello", one.path, two.path};
        ASSERT_EQ(zcl_native_command_main("plugin", args, 4, fx.base, 0,
                                         CHAIN_MAIN, true), ZCL_COMMAND_EXIT_OK);
        char out[4096];
        ASSERT_EQ(plugin_store_attest_add(fx.root, "hello", one.path, out),
                  PLUGIN_ATTEST_DUPLICATE_BUILDER);
        ASSERT_EQ(plugin_store_attest_add(fx.root, "hello", two.path, out),
                  PLUGIN_ATTEST_DUPLICATE_BUILDER);
    } TEST_END
    if (saved_home) { setenv("HOME", saved_home, 1); free(saved_home); }
    else if (!old_home) unsetenv("HOME");
    pst_fx_close(&fx);
    return failures;
}

static int pst_case_interrupted_swap(void)
{
    int failures = 0;
    TEST_CASE("an interrupted swap leaves current intact and the next swap clean") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        char a[PST_HEX], b[PST_HEX], cur[PST_HEX], stale[PATH_MAX], bogus[PST_HEX];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        memcpy(a, fx.generation, PST_HEX);
        ASSERT_EQ(pst_install(&fx, "hello", "version two", &o), PLUGIN_OK);
        memcpy(b, fx.generation, PST_HEX);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", a), PLUGIN_OK);
        snprintf(stale, sizeof(stale), "%s/hello/current.new.%ld", fx.root, (long)getpid());
        ASSERT_EQ(symlink("generations/dangling", stale), 0);
        memset(bogus, 'a', 128);
        bogus[128] = '\0';
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", bogus), PLUGIN_ERR_NO_GENERATION);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, a);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", b), PLUGIN_OK);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, b);
        ASSERT(access(stale, F_OK) != 0);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_atomic_link_failure(void)
{
    int failures = 0;
    TEST_CASE("a failed atomic link leaves the old path untouched") {
        struct pst_fx fx;
        char dir[PATH_MAX], inner[PATH_MAX], tmp[PATH_MAX], good[PATH_MAX];
        char target[64];
        ASSERT(pst_fx_open(&fx, false));
        ASSERT(pst_path(dir, sizeof(dir), fx.base, "occupied"));
        ASSERT(pst_path(inner, sizeof(inner), dir, "keep"));
        ASSERT_EQ(mkdir(dir, 0700), 0);
        ASSERT(pst_write(inner, "x", 1));
        ASSERT_EQ(platform_atomic_symlink("elsewhere", dir), -1);
        ASSERT(access(inner, F_OK) == 0);
        snprintf(tmp, sizeof(tmp), "%s.new.%ld", dir, (long)getpid());
        ASSERT(access(tmp, F_OK) != 0);
        ASSERT(pst_path(good, sizeof(good), fx.base, "link"));
        ASSERT_EQ(platform_atomic_symlink("one", good), 0);
        ASSERT_EQ(platform_atomic_symlink("two", good), 0);
        ssize_t n = readlink(good, target, sizeof(target) - 1);
        ASSERT(n == 3 && strncmp(target, "two", 3) == 0);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_rollback_refusals(void)
{
    int failures = 0;
    TEST_CASE("rollback without last-good and for unknown plugins refuses") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        char back[PST_HEX], cur[PST_HEX];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(plugin_store_rollback(fx.root, "ghost", back), PLUGIN_ERR_NOT_INSTALLED);
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_OK);
        ASSERT_EQ(plugin_store_rollback(fx.root, "hello", back), PLUGIN_ERR_NO_LAST_GOOD);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, fx.generation);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_post_install_tamper(void)
{
    int failures = 0;
    TEST_CASE("switch re-verifies a generation altered after install") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        char exe[PATH_MAX], cur[PST_HEX];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        snprintf(exe, sizeof(exe), "%s/hello/generations/%s/hello", fx.root, fx.generation);
        ASSERT_EQ(chmod(exe, 0755), 0);
        ASSERT(pst_write(exe, "evil", 4));
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_ERR_EXE_HASH);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_EQ(cur[0], '\0');
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}


static bool pst_keys_path_of(const struct pst_fx *fx, char *out, size_t cap)
{
    return pst_path(out, cap, fx->root, "publisher_keys");
}

static int pst_case_insecure_keys(void)
{
    int failures = 0;
    TEST_CASE("keys_file file that is group-writable, a link or a directory is refused") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        char keys_file[PATH_MAX], real[PATH_MAX];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT(pst_keys_path_of(&fx, keys_file, sizeof(keys_file)));
        ASSERT_EQ(chmod(keys_file, 0664), 0);
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &o), PLUGIN_ERR_KEYS_INSECURE);
        ASSERT_EQ(chmod(keys_file, 0600), 0);
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &o), PLUGIN_OK);
        ASSERT(pst_path(real, sizeof(real), fx.base, "keys_elsewhere"));
        ASSERT_EQ(rename(keys_file, real), 0);
        ASSERT_EQ(symlink(real, keys_file), 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation),
                  PLUGIN_ERR_KEYS_INSECURE);
        ASSERT_EQ(unlink(keys_file), 0);
        ASSERT_EQ(mkdir(keys_file, 0700), 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation),
                  PLUGIN_ERR_KEYS_INSECURE);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_insecure_dirs(void)
{
    int failures = 0;
    TEST_CASE("store, plugin and generations directories must be closed to others") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        char plug[PATH_MAX], gens[PATH_MAX];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &o), PLUGIN_OK);
        ASSERT(pst_path(plug, sizeof(plug), fx.root, "hello"));
        ASSERT(pst_path(gens, sizeof(gens), plug, "generations"));
        ASSERT_EQ(chmod(fx.root, 0777), 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_ERR_KEYS_INSECURE);
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &o), PLUGIN_ERR_KEYS_INSECURE);
        ASSERT_EQ(chmod(fx.root, 0700), 0);
        ASSERT_EQ(chmod(plug, 0770), 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_ERR_KEYS_INSECURE);
        ASSERT_EQ(chmod(plug, 0700), 0);
        ASSERT_EQ(chmod(gens, 0707), 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_ERR_KEYS_INSECURE);
        ASSERT_EQ(chmod(gens, 0700), 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_OK);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_store_symlinks(void)
{
    int failures = 0;
    TEST_CASE("a generation reached through a symbolic link is refused") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        char gen[PATH_MAX], copy[PATH_MAX], exe[PATH_MAX], stash[PATH_MAX];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &o), PLUGIN_OK);
        snprintf(gen, sizeof(gen), "%s/hello/generations/%s", fx.root, fx.generation);
        ASSERT(pst_path(copy, sizeof(copy), fx.base, "verified_copy"));
        ASSERT_EQ(rename(gen, copy), 0);
        ASSERT_EQ(symlink(copy, gen), 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_ERR_KEYS_INSECURE);
        ASSERT_EQ(unlink(gen), 0);
        ASSERT_EQ(rename(copy, gen), 0);
        snprintf(exe, sizeof(exe), "%s/hello", gen);
        ASSERT(pst_path(stash, sizeof(stash), fx.base, "exe_elsewhere"));
        ASSERT_EQ(rename(exe, stash), 0);
        ASSERT_EQ(symlink(stash, exe), 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_ERR_KEYS_INSECURE);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_republish_broken(void)
{
    int failures = 0;
    TEST_CASE("install replaces a broken generation and keeps current valid") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        char exe[PATH_MAX], body[PST_HEX];
        int present = -1;
        struct plugin_manifest m;
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &o), PLUGIN_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_OK);
        snprintf(exe, sizeof(exe), "%s/hello/generations/%s/hello", fx.root, fx.generation);
        ASSERT_EQ(chmod(exe, 0755), 0);
        ASSERT(pst_write(exe, "evil", 4));
        ASSERT_EQ(plugin_store_install(fx.root, fx.manifest, &m, &present), PLUGIN_OK);
        ASSERT_EQ(present, 0);
        ASSERT(pst_slurp(exe, body, sizeof(body)) && strcmp(body, "payload") == 0);
        ASSERT_EQ(plugin_store_install(fx.root, fx.manifest, &m, &present), PLUGIN_OK);
        ASSERT_EQ(present, 1);
        pst_link(&fx, "hello", "current", body);
        ASSERT_STR_EQ(body, fx.generation);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_OK);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_keys_file_forms(void)
{
    int failures = 0;
    TEST_CASE("keys_file file: CRLF lines work, malformed lines and empty files refuse") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        char keys_file[PATH_MAX], hex[65], line[160];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT(pst_keys_path_of(&fx, keys_file, sizeof(keys_file)));
        pst_hex(fx.pk[0], 32, hex);
        snprintf(line, sizeof(line), "\r\n%s\r\n\r\n", hex);
        ASSERT(pst_write_private(keys_file, line, strlen(line)));
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &o), PLUGIN_OK);
        snprintf(line, sizeof(line), "%s\nnot-a-key\n", hex);
        ASSERT(pst_write_private(keys_file, line, strlen(line)));
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &o), PLUGIN_ERR_KEYS_MALFORMED);
        ASSERT(pst_write_private(keys_file, "\n\n", 2));
        ASSERT_EQ(pst_install(&fx, "hello", "payload", &o), PLUGIN_ERR_NO_KEYS);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_revoked_key(void)
{
    int failures = 0;
    TEST_CASE("removing a key from keys_file makes switch and rollback refuse") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        char a[PST_HEX], back[PST_HEX], keys_file[PATH_MAX], hex[65], line[80];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        memcpy(a, fx.generation, PST_HEX);
        ASSERT_EQ(pst_install(&fx, "hello", "version two", &o), PLUGIN_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", a), PLUGIN_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_OK);
        ASSERT(pst_keys_path_of(&fx, keys_file, sizeof(keys_file)));
        pst_hex(fx.pk[1], 32, hex);
        snprintf(line, sizeof(line), "%s\n", hex);
        ASSERT(pst_write_private(keys_file, line, strlen(line)));
        ASSERT_EQ(plugin_store_rollback(fx.root, "hello", back), PLUGIN_ERR_KEY_UNKNOWN);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", a), PLUGIN_ERR_KEY_UNKNOWN);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

/* True when generation GEN of NAME stores a manifest that grants capability CAP. */
static bool pst_gen_grants(const struct pst_fx *fx, const char *name, const char *gen,
                           const char *cap)
{
    char path[PATH_MAX], body[1024], needle[32];
    snprintf(path, sizeof(path), "%s/%s/generations/%s/%s.plugin.json", fx->root, name, gen, name);
    snprintf(needle, sizeof(needle), "\"%s\"", cap);
    return pst_slurp(path, body, sizeof(body)) && strstr(body, needle) != NULL;
}

static enum plugin_status pst_install_present(struct pst_fx *fx, const char *name,
                                              const char *exe, const struct pst_opts *o,
                                              struct plugin_manifest *m, int *present)
{
    if (!pst_publish(fx, name, exe, o))
        return PLUGIN_ERR_IO;
    return plugin_store_install(fx->root, fx->manifest, m, present);
}

static int pst_case_permission_update(void)
{
    int failures = 0;
    TEST_CASE("same executable with narrower capabilities is a new generation") {
        struct pst_fx fx;
        struct pst_opts wide = { .caps = "\"fs.write\",\"clock\"" };
        struct pst_opts narrow = { .caps = "\"clock\"" };
        struct plugin_manifest m1, m2, m3;
        struct plugin_info *infos = NULL;
        size_t count = 0;
        int present = -1;
        char g1[PST_HEX], g2[PST_HEX], cur[PST_HEX], back[PST_HEX];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install_present(&fx, "hello", "shared exe", &wide, &m1, &present), PLUGIN_OK);
        ASSERT_EQ(present, 0);
        memcpy(g1, fx.generation, PST_HEX);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", g1), PLUGIN_OK);
        ASSERT_EQ(pst_install_present(&fx, "hello", "shared exe", &narrow, &m2, &present),
                  PLUGIN_OK);
        ASSERT_EQ(present, 0);
        memcpy(g2, fx.generation, PST_HEX);
        ASSERT(strcmp(g1, g2) != 0);
        ASSERT_STR_EQ(m1.exe_sha3, m2.exe_sha3);
        ASSERT_STR_EQ(m2.generation, g2);
        ASSERT_EQ(m1.capabilities & 2u, 2u);
        ASSERT_EQ(m2.capabilities & 2u, 0u);
        ASSERT(pst_gen_grants(&fx, "hello", g1, "fs.write"));
        ASSERT(!pst_gen_grants(&fx, "hello", g2, "fs.write"));
        /* installing never moves current: the wide grant is still live until switched */
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, g1);
        ASSERT_EQ(plugin_store_list(fx.root, &infos, &count), PLUGIN_OK);
        ASSERT_EQ(count, 1u);
        ASSERT_EQ(infos[0].generation_count, 2u);
        plugin_store_list_free(infos, count);
        /* switch to the narrow grant, roll back to the wide one, switch forward again */
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", g2), PLUGIN_OK);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, g2);
        ASSERT(!pst_gen_grants(&fx, "hello", cur, "fs.write"));
        ASSERT_EQ(plugin_store_rollback(fx.root, "hello", back), PLUGIN_OK);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, g1);
        ASSERT(pst_gen_grants(&fx, "hello", cur, "fs.write"));
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", g2), PLUGIN_OK);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, g2);
        ASSERT(!pst_gen_grants(&fx, "hello", cur, "fs.write"));
        /* the identical manifest and executable is idempotent */
        ASSERT_EQ(pst_install_present(&fx, "hello", "shared exe", &narrow, &m3, &present),
                  PLUGIN_OK);
        ASSERT_EQ(present, 1);
        ASSERT_STR_EQ(m3.generation, g2);
        ASSERT_EQ(pst_install_present(&fx, "hello", "shared exe", &wide, &m3, &present),
                  PLUGIN_OK);
        ASSERT_EQ(present, 1);
        ASSERT_STR_EQ(m3.generation, g1);
        ASSERT_EQ(plugin_store_list(fx.root, &infos, &count), PLUGIN_OK);
        ASSERT_EQ(infos[0].generation_count, 2u);
        plugin_store_list_free(infos, count);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_permission_update_revoked(void)
{
    int failures = 0;
    TEST_CASE("a permission update signed by a revoked key is refused") {
        struct pst_fx fx;
        struct pst_opts wide = { .caps = "\"fs.write\",\"clock\"" };
        struct pst_opts narrow_revoked = { .key = 1, .caps = "\"clock\"" };
        struct plugin_manifest m;
        struct plugin_info *infos = NULL;
        size_t count = 0;
        int present = -1;
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install_present(&fx, "hello", "shared exe", &wide, &m, &present), PLUGIN_OK);
        ASSERT_EQ(pst_install_present(&fx, "hello", "shared exe", &narrow_revoked, &m, &present),
                  PLUGIN_ERR_KEY_UNKNOWN);
        ASSERT_EQ(plugin_store_list(fx.root, &infos, &count), PLUGIN_OK);
        ASSERT_EQ(infos[0].generation_count, 1u);
        plugin_store_list_free(infos, count);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_legacy_generation(void)
{
    int failures = 0;
    TEST_CASE("generations named by the executable hash still verify, switch and roll back") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        unsigned char dg[64];
        char exe_a[PST_HEX], exe_b[PST_HEX], from[PATH_MAX], to[PATH_MAX];
        char cur[PST_HEX], back[PST_HEX], bogus[PST_HEX];
        ASSERT(pst_fx_open(&fx, true));
        /* version one, renamed to the pre-change layout: exe hash as the name */
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        zcl_sha3_512((const unsigned char *)"version one", strlen("version one"), dg);
        pst_hex(dg, 64, exe_a);
        snprintf(from, sizeof(from), "%s/hello/generations/%s", fx.root, fx.generation);
        snprintf(to, sizeof(to), "%s/hello/generations/%s", fx.root, exe_a);
        ASSERT_EQ(rename(from, to), 0);
        ASSERT_EQ(pst_install(&fx, "hello", "version two", &o), PLUGIN_OK);
        zcl_sha3_512((const unsigned char *)"version two", strlen("version two"), dg);
        pst_hex(dg, 64, exe_b);
        snprintf(from, sizeof(from), "%s/hello/generations/%s", fx.root, fx.generation);
        snprintf(to, sizeof(to), "%s/hello/generations/%s", fx.root, exe_b);
        ASSERT_EQ(rename(from, to), 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", exe_a), PLUGIN_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", exe_b), PLUGIN_OK);
        ASSERT_EQ(plugin_store_rollback(fx.root, "hello", back), PLUGIN_OK);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, exe_a);
        ASSERT_STR_EQ(back, exe_a);
        /* a directory whose name matches neither id of its stored manifest is refused */
        memset(bogus, 'b', 128);
        bogus[128] = '\0';
        snprintf(from, sizeof(from), "%s/hello/generations/%s", fx.root, exe_b);
        snprintf(to, sizeof(to), "%s/hello/generations/%s", fx.root, bogus);
        ASSERT_EQ(rename(from, to), 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", bogus), PLUGIN_ERR_MANIFEST_INVALID);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, exe_a);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_tampered_last_good(void)
{
    int failures = 0;
    TEST_CASE("rollback refuses a last-good generation altered on disk") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        char a[PST_HEX], back[PST_HEX], cur[PST_HEX], exe[PATH_MAX];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install(&fx, "hello", "version one", &o), PLUGIN_OK);
        memcpy(a, fx.generation, PST_HEX);
        ASSERT_EQ(pst_install(&fx, "hello", "version two", &o), PLUGIN_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", a), PLUGIN_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", fx.generation), PLUGIN_OK);
        snprintf(exe, sizeof(exe), "%s/hello/generations/%s/hello", fx.root, a);
        ASSERT_EQ(chmod(exe, 0755), 0);
        ASSERT(pst_write(exe, "evil", 4));
        ASSERT_EQ(plugin_store_rollback(fx.root, "hello", back), PLUGIN_ERR_EXE_HASH);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, fx.generation);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_input_limits(void)
{
    int failures = 0;
    TEST_CASE("wrong-length signature hex and oversize manifest are refused") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        struct plugin_manifest m;
        char sig[PATH_MAX], body[1024];
        int present;
        ASSERT(pst_fx_open(&fx, true));
        ASSERT(pst_publish(&fx, "hello", "payload", &o));
        ASSERT(pst_path(sig, sizeof(sig), fx.src, "hello.plugin.sig"));
        ASSERT(pst_slurp(sig, body, sizeof(body)));
        char *p = strstr(body, "\"signature\":\"");
        ASSERT(p);
        p[14] = '"';
        p[15] = '}';
        p[16] = '\0';
        ASSERT(pst_write(sig, body, strlen(body)));
        ASSERT_EQ(plugin_store_install(fx.root, fx.manifest, &m, &present),
                  PLUGIN_ERR_SIG_INVALID);
        char *big = malloc(70000);
        ASSERT(big);
        memset(big, ' ', 69999);
        big[69999] = '\0';
        ASSERT(pst_write(fx.manifest, big, 69999));
        free(big);
        ASSERT_EQ(plugin_store_install(fx.root, fx.manifest, &m, &present),
                  PLUGIN_ERR_MANIFEST_INVALID);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static bool pst_call(zcl_command_handler_fn fn, const char *input_json,
                     struct zcl_command_reply *reply)
{
    struct json_value input;
    json_init(&input);
    bool ok = json_read(&input, input_json, strlen(input_json));
    struct zcl_command_request request = { .input = &input, .view = "normal" };
    zcl_command_reply_init(reply, "zcl.plugin_test.v1");
    if (ok)
        fn(&request, reply);
    json_free(&input);
    return ok;
}

static int pst_case_commands(void)
{
    int failures = 0;
    struct pst_fx fx = {0};
    const char *old_home = getenv("HOME");
    TEST_CASE("the four commands install, list, switch, roll back and refuse") {
        struct pst_opts o = {0}, bad = { .key = 1 };
        struct zcl_command_reply r;
        char in[2 * PATH_MAX], a[PST_HEX];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(setenv("HOME", fx.home, 1), 0);
        ASSERT(pst_publish(&fx, "hello", "version one", &bad));
        snprintf(in, sizeof(in), "{\"manifest\":\"%s\"}", fx.manifest);
        ASSERT(pst_call(zcl_native_handle_plugin_install, in, &r));
        ASSERT_STR_EQ(r.error.code, "PLUGIN_KEY_UNKNOWN");
        ASSERT(r.error.next_action[0] != '\0');
        zcl_command_reply_free(&r);
        ASSERT(pst_publish(&fx, "hello", "version one", &o));
        memcpy(a, fx.generation, PST_HEX);
        ASSERT(pst_call(zcl_native_handle_plugin_install, in, &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "generation")), a);
        zcl_command_reply_free(&r);
        snprintf(in, sizeof(in), "{\"name\":\"hello\",\"generation\":\"%s\"}", a);
        ASSERT(pst_call(zcl_native_handle_plugin_switch, in, &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&r);
        ASSERT(pst_call(zcl_native_handle_plugin_rollback, "{\"name\":\"hello\"}", &r));
        ASSERT_STR_EQ(r.error.code, "PLUGIN_NO_LAST_GOOD");
        zcl_command_reply_free(&r);
        ASSERT(pst_call(zcl_native_handle_plugin_list, "{}", &r));
        ASSERT_EQ(json_get_int(json_get(&r.data, "count")), 1);
        zcl_command_reply_free(&r);
        ASSERT(pst_call(zcl_native_handle_plugin_status, "{\"name\":\"hello\"}", &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "current")), a);
        ASSERT_STR_EQ(json_get_str(json_get(&r.data, "last_good")), "");
        ASSERT_EQ(json_get_int(json_get(&r.data, "generations")), 1);
        ASSERT_EQ(json_get_int(json_get(json_get(&r.data, "work"), "scanned")), 1);
        ASSERT_EQ(json_get_int(json_get(json_get(&r.data, "work"), "verified")), 0);
        ASSERT_EQ(json_get_int(json_get(json_get(&r.data, "work"), "hashed")), 0);
        zcl_command_reply_free(&r);
        ASSERT(pst_call(zcl_native_handle_plugin_status, "{\"name\":\"ghost\"}", &r));
        ASSERT_STR_EQ(r.error.code, "PLUGIN_NOT_INSTALLED");
        zcl_command_reply_free(&r);
    } TEST_END
    if (old_home)
        setenv("HOME", old_home, 1);
    pst_fx_close(&fx);
    return failures;
}

struct pst_pk {
    struct pst_fx fx;
    char exe[PATH_MAX];
    char key[PATH_MAX];
    char dist[PATH_MAX];
    struct plugin_pack_request rq;
    struct plugin_pack_result res;
};

/* One plugin with two generations: v1 was current, v2 is current now, so both
 * links and the generations directory are populated. */
static bool pst_two_generations(struct pst_fx *fx, bool switch_current)
{
    struct pst_opts o = {0};
    if (!pst_fx_open(fx, true) || pst_install(fx, "hello", "payload one", &o) != PLUGIN_OK)
        return false;
    if (switch_current && plugin_store_switch(fx->root, "hello", fx->generation) != PLUGIN_OK)
        return false;
    return pst_install(fx, "hello", "payload two", &o) == PLUGIN_OK &&
           (!switch_current ||
            plugin_store_switch(fx->root, "hello", fx->generation) == PLUGIN_OK);
}

static bool pst_plug_path(const struct pst_fx *fx, const char *leaf, char *out, size_t cap)
{
    char plug[PATH_MAX];
    return pst_path(plug, sizeof(plug), fx->root, "hello") &&
           (leaf ? pst_path(out, cap, plug, leaf) : snprintf(out, cap, "%s", plug) > 0);
}

/* List the store and expect exactly the one plugin "hello". */
static bool pst_list_one(const struct pst_fx *fx, struct plugin_info **infos)
{
    size_t n = 0;
    *infos = NULL;
    if (plugin_store_list(fx->root, infos, &n) != PLUGIN_OK || n != 1) {
        plugin_store_list_free(*infos, n);
        *infos = NULL;
        return false;
    }
    return true;
}

static bool pst_states(const struct plugin_info *i, enum plugin_slot_state cur,
                       enum plugin_slot_state last, enum plugin_slot_state gens)
{
    return i->current_state == cur && i->last_good_state == last &&
           i->generations_state == gens;
}

static int pst_case_slot_states_readable(void)
{
    int failures = 0;
    TEST_CASE("list types a healthy plugin, a never-switched one and a removed generations directory") {
        struct pst_fx fx;
        struct plugin_info *i = NULL;
        char path[PATH_MAX];
        ASSERT(pst_two_generations(&fx, true));
        ASSERT(pst_list_one(&fx, &i));
        ASSERT(pst_states(i, PLUGIN_SLOT_OK, PLUGIN_SLOT_OK, PLUGIN_SLOT_OK));
        ASSERT_EQ(i->generation_count, 2u);
        plugin_store_list_free(i, 1);
        /* nothing was ever switched: unset is missing, not a fault */
        pst_fx_close(&fx);
        ASSERT(pst_two_generations(&fx, false));
        ASSERT(pst_list_one(&fx, &i));
        ASSERT(pst_states(i, PLUGIN_SLOT_MISSING, PLUGIN_SLOT_MISSING, PLUGIN_SLOT_OK));
        ASSERT_STR_EQ(i->current, "");
        ASSERT_EQ(i->generation_count, 2u);
        plugin_store_list_free(i, 1);
        /* the generations directory is gone */
        ASSERT(pst_plug_path(&fx, "generations", path, sizeof(path)));
        ASSERT_EQ(test_rm_rf_recursive(path), 0);
        ASSERT(pst_list_one(&fx, &i));
        ASSERT(pst_states(i, PLUGIN_SLOT_MISSING, PLUGIN_SLOT_MISSING, PLUGIN_SLOT_MISSING));
        ASSERT_EQ(i->generation_count, 0u);
        plugin_store_list_free(i, 1);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_slot_states_corrupt(void)
{
    int failures = 0;
    TEST_CASE("list types a current link that is not a generation link and a generations file as corrupt") {
        struct pst_fx fx;
        struct plugin_info *i = NULL;
        char path[PATH_MAX];
        ASSERT(pst_two_generations(&fx, true));
        /* current is a regular file, last-good points outside generations/ */
        ASSERT(pst_plug_path(&fx, "current", path, sizeof(path)));
        ASSERT_EQ(unlink(path), 0);
        ASSERT(pst_write(path, "x", 1));
        ASSERT(pst_plug_path(&fx, "last-good", path, sizeof(path)));
        ASSERT_EQ(unlink(path), 0);
        ASSERT_EQ(symlink("../elsewhere", path), 0);
        ASSERT(pst_list_one(&fx, &i));
        ASSERT(pst_states(i, PLUGIN_SLOT_CORRUPT, PLUGIN_SLOT_CORRUPT, PLUGIN_SLOT_OK));
        ASSERT_STR_EQ(i->current, "");
        ASSERT_STR_EQ(i->last_good, "");
        plugin_store_list_free(i, 1);
        /* the generations path is a file */
        ASSERT(pst_plug_path(&fx, "generations", path, sizeof(path)));
        ASSERT_EQ(test_rm_rf_recursive(path), 0);
        ASSERT(pst_write(path, "x", 1));
        ASSERT(pst_list_one(&fx, &i));
        ASSERT(pst_states(i, PLUGIN_SLOT_CORRUPT, PLUGIN_SLOT_CORRUPT, PLUGIN_SLOT_CORRUPT));
        plugin_store_list_free(i, 1);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_slot_states_unreadable(void)
{
    int failures = 0;
    TEST_CASE("list types a denied generations directory and a denied plugin directory as unreadable") {
        struct pst_fx fx;
        struct plugin_info *i = NULL;
        char gens[PATH_MAX], plug[PATH_MAX];
        ASSERT(pst_two_generations(&fx, true));
        ASSERT(pst_plug_path(&fx, "generations", gens, sizeof(gens)));
        ASSERT(pst_plug_path(&fx, NULL, plug, sizeof(plug)));
        if (geteuid() != 0) {
            /* only the generations directory is denied: the links still read */
            ASSERT_EQ(chmod(gens, 0), 0);
            ASSERT(pst_list_one(&fx, &i));
            ASSERT(pst_states(i, PLUGIN_SLOT_OK, PLUGIN_SLOT_OK, PLUGIN_SLOT_UNREADABLE));
            ASSERT_EQ(i->generation_count, 0u);
            ASSERT(i->current[0] != '\0');
            plugin_store_list_free(i, 1);
            ASSERT_EQ(chmod(gens, 0700), 0);
            /* the plugin directory cannot be searched: nothing in it can be read */
            ASSERT_EQ(chmod(plug, 0600), 0);
            ASSERT(pst_list_one(&fx, &i));
            ASSERT(pst_states(i, PLUGIN_SLOT_UNREADABLE, PLUGIN_SLOT_UNREADABLE,
                              PLUGIN_SLOT_UNREADABLE));
            ASSERT_STR_EQ(i->current, "");
            plugin_store_list_free(i, 1);
            ASSERT_EQ(chmod(plug, 0700), 0);
        }
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_readdir_failure(void)
{
    int failures = 0;
    TEST_CASE("a directory read that fails part way is an error, not the end of the list") {
        struct pst_fx fx;
        struct plugin_info *i = NULL, *none = NULL;
        size_t n = 0;
        ASSERT(pst_two_generations(&fx, true));
        /* the generations directory holds ".", ".." and two ids */
        plugin_store_test_fail_readdir("/generations", 3);
        ASSERT(pst_list_one(&fx, &i));
        ASSERT(pst_states(i, PLUGIN_SLOT_OK, PLUGIN_SLOT_OK, PLUGIN_SLOT_UNREADABLE));
        ASSERT_EQ(i->generation_count, 0u);
        plugin_store_list_free(i, 1);
        /* the store root itself fails to read */
        plugin_store_test_fail_readdir("/plugins", 1);
        ASSERT_EQ(plugin_store_list(fx.root, &none, &n), PLUGIN_ERR_IO);
        ASSERT(none == NULL);
        ASSERT_EQ(n, 0u);
        plugin_store_test_fail_readdir(NULL, 0);
        ASSERT(pst_list_one(&fx, &i));
        ASSERT(pst_states(i, PLUGIN_SLOT_OK, PLUGIN_SLOT_OK, PLUGIN_SLOT_OK));
        ASSERT_EQ(i->generation_count, 2u);
        plugin_store_list_free(i, 1);
        pst_fx_close(&fx);
    } TEST_END
    plugin_store_test_fail_readdir(NULL, 0);
    return failures;
}

static int pst_case_generation_count_without_materialization(void)
{
    int failures = 0;
    struct pst_fx fx = {0};
    TEST_CASE("generation count enumerates ids without copying, sorting or decoding them") {
        size_t count = 0;
        char gens[PATH_MAX], path[PATH_MAX], saved[PATH_MAX];
        ASSERT(pst_two_generations(&fx, true));
        ASSERT(pst_plug_path(&fx, "generations", gens, sizeof(gens)));
        ASSERT(pst_path(path, sizeof(path), gens, "not-a-generation"));
        ASSERT_EQ(mkdir(path, 0700), 0);
        unsigned before = plugin_store_test_generation_slot_count();
        unsigned decodes = plugin_store_test_hex_decode_count();
        ASSERT_EQ(plugin_store_generation_count(fx.root, "hello", &count), PLUGIN_OK);
        ASSERT_EQ(count, 2u);
        ASSERT_EQ(plugin_store_test_generation_slot_count() - before, 0u);
        ASSERT_EQ(plugin_store_test_hex_decode_count() - decodes, 0u);

        ASSERT(pst_plug_path(&fx, "generations-away", saved, sizeof(saved)));
        ASSERT_EQ(rename(gens, saved), 0);
        ASSERT_EQ(plugin_store_generation_count(fx.root, "hello", &count), PLUGIN_OK);
        ASSERT_EQ(count, 0u);
        ASSERT_EQ(rename(saved, gens), 0);

        plugin_store_test_fail_readdir("/generations", 1);
        enum plugin_status st = plugin_store_generation_count(fx.root, "hello", &count);
        plugin_store_test_fail_readdir(NULL, 0);
        ASSERT_EQ(st, PLUGIN_ERR_IO);
        ASSERT_EQ(count, 0u);

        ASSERT_EQ(rename(gens, saved), 0);
        ASSERT(pst_write(gens, "x", 1));
        ASSERT_EQ(plugin_store_generation_count(fx.root, "hello", &count), PLUGIN_OK);
        ASSERT_EQ(count, 0u);
        pst_fx_close(&fx);
    } TEST_END
    plugin_store_test_fail_readdir(NULL, 0);
    pst_fx_close(&fx);
    return failures;
}

static const char *pst_str(const struct zcl_command_reply *r, const char *key)
{
    const char *s = json_get_str(json_get(&r->data, key));
    return s ? s : "";
}

static int pst_case_status_states(void)
{
    int failures = 0;
    struct pst_fx fx = {0};
    const char *old_home = getenv("HOME");
    TEST_CASE("status reports each state and refuses to call an unreadable or corrupt plugin empty") {
        struct zcl_command_reply r;
        char gens[PATH_MAX], cur[PATH_MAX];
        ASSERT(pst_two_generations(&fx, false));
        ASSERT_EQ(setenv("HOME", fx.home, 1), 0);
        /* never switched: ok exit, unset links reported as missing */
        ASSERT(pst_call(zcl_native_handle_plugin_status, "{\"name\":\"hello\"}", &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(pst_str(&r, "current_state"), "missing");
        ASSERT_STR_EQ(pst_str(&r, "last_good_state"), "missing");
        ASSERT_STR_EQ(pst_str(&r, "generations_state"), "ok");
        ASSERT_EQ(json_get_int(json_get(&r.data, "generations")), 2);
        zcl_command_reply_free(&r);
        ASSERT(pst_plug_path(&fx, "generations", gens, sizeof(gens)));
        ASSERT(pst_plug_path(&fx, "current", cur, sizeof(cur)));
        /* a corrupt current link */
        ASSERT(pst_write(cur, "x", 1));
        ASSERT(pst_call(zcl_native_handle_plugin_status, "{\"name\":\"hello\"}", &r));
        ASSERT_STR_EQ(r.error.code, "PLUGIN_IO");
        ASSERT(strstr(r.error.evidence, "current corrupt") != NULL);
        zcl_command_reply_free(&r);
        ASSERT_EQ(unlink(cur), 0);
        /* a generations directory that cannot be read */
        if (geteuid() != 0) {
            ASSERT_EQ(chmod(gens, 0), 0);
            ASSERT(pst_call(zcl_native_handle_plugin_status, "{\"name\":\"hello\"}", &r));
            ASSERT_STR_EQ(r.error.code, "PLUGIN_IO");
            ASSERT(strstr(r.error.evidence, "generations unreadable") != NULL);
            zcl_command_reply_free(&r);
            ASSERT(pst_call(zcl_native_handle_plugin_list, "{}", &r));
            ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
            ASSERT_STR_EQ(json_get_str(json_get(json_at(json_get(&r.data, "plugins"), 0),
                                                "generations_state")), "unreadable");
            zcl_command_reply_free(&r);
            ASSERT_EQ(chmod(gens, 0700), 0);
        }
        /* a generations directory that failed part way through its read */
        plugin_store_test_fail_readdir("/generations", 3);
        ASSERT(pst_call(zcl_native_handle_plugin_status, "{\"name\":\"hello\"}", &r));
        ASSERT_STR_EQ(r.error.code, "PLUGIN_IO");
        ASSERT(strstr(r.error.evidence, "generations unreadable") != NULL);
        zcl_command_reply_free(&r);
        plugin_store_test_fail_readdir(NULL, 0);
    } TEST_END
    plugin_store_test_fail_readdir(NULL, 0);
    if (old_home)
        setenv("HOME", old_home, 1);
    pst_fx_close(&fx);
    return failures;
}

static const char pst_pk_body[] = "#!/bin/sh\necho packed\n";

/* A publisher workspace: an executable, a key file holding the publisher seed
 * with the given mode, and an output directory name. */
static bool pst_pk_open(struct pst_pk *pk, mode_t key_mode)
{
    memset(pk, 0, sizeof(*pk));
    if (!pst_fx_open(&pk->fx, true) ||
        !pst_path(pk->exe, sizeof(pk->exe), pk->fx.src, "hello.bin") ||
        !pst_path(pk->key, sizeof(pk->key), pk->fx.base, "publisher.key") ||
        !pst_path(pk->dist, sizeof(pk->dist), pk->fx.base, "dist"))
        return false;
    bool ok = pst_write(pk->exe, pst_pk_body, strlen(pst_pk_body)) &&
              pst_write(pk->key, (const char *)pk->fx.sk[0], 32) &&
              chmod(pk->key, key_mode) == 0;
    pk->rq = (struct plugin_pack_request){
        .exe_path = pk->exe, .name = "hello", .version = "1.0.0",
        .key_path = pk->key, .out_dir = pk->dist, .capabilities = 1u | 32u};
    return ok;
}

static bool pst_pk_file(const struct pst_pk *pk, const char *leaf, char *out, size_t cap)
{
    char path[PATH_MAX];
    return pst_path(path, sizeof(path), pk->dist, leaf) && pst_slurp(path, out, cap);
}

static int pst_case_pack_roundtrip(void)
{
    int failures = 0;
    TEST_CASE("pack output installs and matches the documented bytes") {
        struct pst_pk pk;
        struct plugin_manifest m;
        char want[512], got[512], sig[512], pub[65], sha[129];
        unsigned char digest[64];
        int present = -1;
        ASSERT(pst_pk_open(&pk, 0600));
        ASSERT_EQ(plugin_pack(&pk.rq, &pk.res), PLUGIN_OK);
        zcl_sha3_512((const unsigned char *)pst_pk_body, strlen(pst_pk_body), digest);
        pst_hex(digest, 64, sha);
        snprintf(want, sizeof(want),
                 "{\"schema\":\"z23.plugin.v1\",\"name\":\"hello\",\"version\":\"1.0.0\","
                 "\"interface_version\":1,\"sha3_512\":\"%s\","
                 "\"capabilities\":[\"fs.read\",\"clock\"]}\n", sha);
        ASSERT(pst_pk_file(&pk, "hello.plugin.json", got, sizeof(got)));
        ASSERT_STR_EQ(got, want);
        ASSERT(pst_pk_file(&pk, "hello.plugin.sig", sig, sizeof(sig)));
        pst_hex(pk.fx.pk[0], 32, pub);
        ASSERT_STR_EQ(pk.res.public_key, pub);
        ASSERT(strstr(sig, "\"sig_alg\":\"ed25519\"") && strstr(sig, pub));
        ASSERT_EQ(plugin_store_install(pk.fx.root, pk.res.manifest_path, &m, &present),
                  PLUGIN_OK);
        ASSERT_EQ(present, 0);
        ASSERT_STR_EQ(m.generation, pk.res.generation);
        ASSERT_EQ(m.capabilities, 1u | 32u);
        pst_fx_close(&pk.fx);
    } TEST_END
    return failures;
}

static int pst_case_pack_deterministic(void)
{
    int failures = 0;
    TEST_CASE("two packs of the same inputs are byte-identical") {
        struct pst_pk pk;
        static const char *const leaves[] = { "hello", "hello.plugin.json", "hello.plugin.sig" };
        char first[3][512], again[512];
        ASSERT(pst_pk_open(&pk, 0600));
        ASSERT_EQ(plugin_pack(&pk.rq, &pk.res), PLUGIN_OK);
        for (int i = 0; i < 3; i++)
            ASSERT(pst_pk_file(&pk, leaves[i], first[i], sizeof(first[i])));
        ASSERT_EQ(plugin_pack(&pk.rq, &pk.res), PLUGIN_OK);
        for (int i = 0; i < 3; i++) {
            ASSERT(pst_pk_file(&pk, leaves[i], again, sizeof(again)));
            ASSERT_STR_EQ(again, first[i]);
        }
        pst_fx_close(&pk.fx);
    } TEST_END
    return failures;
}

static int pst_case_pack_tampered_exe(void)
{
    int failures = 0;
    TEST_CASE("an executable changed after pack is refused at install") {
        struct pst_pk pk;
        struct plugin_manifest m;
        char path[PATH_MAX];
        int present = 0;
        ASSERT(pst_pk_open(&pk, 0600));
        ASSERT_EQ(plugin_pack(&pk.rq, &pk.res), PLUGIN_OK);
        ASSERT(pst_path(path, sizeof(path), pk.dist, "hello"));
        ASSERT_EQ(chmod(path, 0700), 0);
        ASSERT(pst_write(path, "tampered", 8));
        ASSERT_EQ(plugin_store_install(pk.fx.root, pk.res.manifest_path, &m, &present),
                  PLUGIN_ERR_EXE_HASH);
        ASSERT(!pst_exists(pk.fx.root, "hello"));
        pst_fx_close(&pk.fx);
    } TEST_END
    return failures;
}

static int pst_case_pack_key_refusals(void)
{
    int failures = 0;
    TEST_CASE("pack refuses a readable, short, linked or missing key file") {
        struct pst_pk pk;
        char link[PATH_MAX];
        ASSERT(pst_pk_open(&pk, 0644));
        ASSERT_EQ(plugin_pack(&pk.rq, &pk.res), PLUGIN_ERR_KEY_INSECURE);
        ASSERT(!pst_exists(pk.dist, "hello.plugin.json"));
        ASSERT_EQ(chmod(pk.key, 0600), 0);
        ASSERT(pst_write(pk.key, "short", 5) && chmod(pk.key, 0600) == 0);
        ASSERT_EQ(plugin_pack(&pk.rq, &pk.res), PLUGIN_ERR_KEY_MALFORMED);
        ASSERT(pst_path(link, sizeof(link), pk.fx.base, "linked.key"));
        ASSERT_EQ(symlink(pk.key, link), 0);
        pk.rq.key_path = link;
        ASSERT_EQ(plugin_pack(&pk.rq, &pk.res), PLUGIN_ERR_KEY_INSECURE);
        ASSERT_EQ(unlink(pk.key), 0);
        pk.rq.key_path = pk.key;
        ASSERT_EQ(plugin_pack(&pk.rq, &pk.res), PLUGIN_ERR_KEY_MISSING);
        pst_fx_close(&pk.fx);
    } TEST_END
    return failures;
}

static int pst_case_keygen(void)
{
    int failures = 0;
    TEST_CASE("keygen writes a private seed, prints the public key, never overwrites") {
        struct pst_pk pk;
        struct stat st;
        char pub[PLUGIN_HEX_PUBLIC_KEY + 1], again[PLUGIN_HEX_PUBLIC_KEY + 1];
        char before[64], after[64], keys_file[PATH_MAX], line[80];
        ASSERT(pst_pk_open(&pk, 0600));
        ASSERT_EQ(unlink(pk.key), 0);
        ASSERT_EQ(plugin_keygen(pk.key, pub), PLUGIN_OK);
        ASSERT_EQ(stat(pk.key, &st), 0);
        ASSERT_EQ((unsigned)(st.st_mode & 0777), 0600u);
        ASSERT_EQ((long)st.st_size, 32L);
        ASSERT(strlen(pub) == 64);
        ASSERT(pst_slurp(pk.key, before, sizeof(before)));
        ASSERT_EQ(plugin_keygen(pk.key, again), PLUGIN_ERR_KEY_EXISTS);
        ASSERT(pst_slurp(pk.key, after, sizeof(after)));
        ASSERT_EQ(memcmp(before, after, 32), 0);
        snprintf(line, sizeof(line), "%s\n", pub);
        ASSERT(pst_path(keys_file, sizeof(keys_file), pk.fx.root, "publisher_keys"));
        ASSERT(pst_write_private(keys_file, line, strlen(line)));
        ASSERT_EQ(plugin_pack(&pk.rq, &pk.res), PLUGIN_OK);
        ASSERT_STR_EQ(pk.res.public_key, pub);
        ASSERT_EQ(plugin_store_install(pk.fx.root, pk.res.manifest_path,
                                       &(struct plugin_manifest){0}, &(int){0}),
                  PLUGIN_OK);
        pst_fx_close(&pk.fx);
    } TEST_END
    return failures;
}

/* Removes the first occurrence of cut from the manifest, signs the result
 * with the listed key and writes both files, so only strictness can refuse. */
static bool pst_pk_resign_without(const struct pst_pk *pk, const char *cut)
{
    char text[512], sig_hex[129], pub[65], doc[512], path[PATH_MAX];
    char *p;
    if (!pst_pk_file(pk, "hello.plugin.json", text, sizeof(text)) ||
        !(p = strstr(text, cut)))
        return false;
    memmove(p, p + strlen(cut), strlen(p + strlen(cut)) + 1);
    pst_sign(&pk->fx, 0, text, sig_hex);
    pst_hex(pk->fx.pk[0], 32, pub);
    snprintf(doc, sizeof(doc),
             "{\"sig_alg\":\"ed25519\",\"public_key\":\"%s\",\"signature\":\"%s\"}\n",
             pub, sig_hex);
    return pst_path(path, sizeof(path), pk->dist, "hello.plugin.json") &&
           pst_write(path, text, strlen(text)) &&
           pst_path(path, sizeof(path), pk->dist, "hello.plugin.sig") &&
           pst_write(path, doc, strlen(doc));
}

static int pst_case_pack_field_mutation(void)
{
    int failures = 0;
    TEST_CASE("dropping any manifest field from pack output breaks install") {
        struct pst_pk pk;
        struct plugin_manifest m;
        char sha_cut[160];
        unsigned char exe_digest[64];
        char exe_hex[129];
        int present = 0;
        const char *cuts[6] = { "\"schema\":\"z23.plugin.v1\",", "\"name\":\"hello\",",
                                "\"version\":\"1.0.0\",", "\"interface_version\":1,",
                                NULL, ",\"capabilities\":[\"fs.read\",\"clock\"]" };
        for (int i = 0; i < 6; i++) {
            ASSERT(pst_pk_open(&pk, 0600));
            ASSERT_EQ(plugin_pack(&pk.rq, &pk.res), PLUGIN_OK);
            zcl_sha3_512((const unsigned char *)pst_pk_body, strlen(pst_pk_body), exe_digest);
            pst_hex(exe_digest, 64, exe_hex);
            snprintf(sha_cut, sizeof(sha_cut), "\"sha3_512\":\"%s\",", exe_hex);
            ASSERT(pst_pk_resign_without(&pk, cuts[i] ? cuts[i] : sha_cut));
            ASSERT_EQ(plugin_store_install(pk.fx.root, pk.res.manifest_path, &m, &present),
                      PLUGIN_ERR_MANIFEST_INVALID);
            pst_fx_close(&pk.fx);
        }
    } TEST_END
    return failures;
}

static int pst_case_pack_commands(void)
{
    int failures = 0;
    TEST_CASE("plugin.pack and plugin.keygen commands report public data only") {
        struct pst_pk pk;
        struct zcl_command_reply r;
        char in[3 * PATH_MAX], seed_hex[65];
        ASSERT(pst_pk_open(&pk, 0600));
        pst_hex(pk.fx.sk[0], 32, seed_hex);
        snprintf(in, sizeof(in),
                 "{\"exe\":\"%s\",\"name\":\"hello\",\"version\":\"1.0.0\",\"key\":\"%s\","
                 "\"cap\":\"fs.read,clock\",\"dir\":\"%s\"}", pk.exe, pk.key, pk.dist);
        ASSERT(pst_call(zcl_native_handle_plugin_pack, in, &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_size(json_get(&r.data, "capabilities")) == 2);
        ASSERT(strcmp(json_get_str(json_get(&r.data, "public_key")), seed_hex) != 0);
        zcl_command_reply_free(&r);
        snprintf(in, sizeof(in), "{\"exe\":\"%s\",\"name\":\"hello\",\"version\":\"1.0.0\","
                 "\"key\":\"%s\",\"cap\":[\"clock\",\"clock\"]}", pk.exe, pk.key);
        ASSERT(pst_call(zcl_native_handle_plugin_pack, in, &r));
        ASSERT_STR_EQ(r.error.code, "PLUGIN_ARGUMENT");
        zcl_command_reply_free(&r);
        snprintf(in, sizeof(in), "{\"exe\":\"%s\",\"name\":\"hello\",\"version\":\"1.0.0\","
                 "\"key\":\"%s\",\"cap\":\"clock,\"}", pk.exe, pk.key);
        ASSERT(pst_call(zcl_native_handle_plugin_pack, in, &r));
        ASSERT_STR_EQ(r.error.code, "PLUGIN_ARGUMENT");
        zcl_command_reply_free(&r);
        snprintf(in, sizeof(in), "{\"exe\":\"%s\",\"name\":\"hello\",\"version\":\"1.0.0\","
                 "\"key\":\"%s\",\"cap\":\",\"}", pk.exe, pk.key);
        ASSERT(pst_call(zcl_native_handle_plugin_pack, in, &r));
        ASSERT_STR_EQ(r.error.code, "PLUGIN_ARGUMENT");
        zcl_command_reply_free(&r);
        snprintf(in, sizeof(in), "{\"key\":\"%s\"}", pk.key);
        ASSERT(pst_call(zcl_native_handle_plugin_keygen, in, &r));
        ASSERT_STR_EQ(r.error.code, "PLUGIN_KEY_EXISTS");
        zcl_command_reply_free(&r);
        snprintf(in, sizeof(in), "{\"key\":\"%s/second.key\"}", pk.fx.base);
        ASSERT(pst_call(zcl_native_handle_plugin_keygen, in, &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_size(&r.data) == 3);
        ASSERT(strlen(json_get_str(json_get(&r.data, "public_key"))) == 64);
        zcl_command_reply_free(&r);
        pst_fx_close(&pk.fx);
    } TEST_END
    return failures;
}

static int pst_case_pack_next_escaping(void)
{
    int failures = 0;
    TEST_CASE("a quote and a backslash in dir stay one string in the next step") {
        struct pst_pk pk;
        struct zcl_command_reply r;
        struct json_value next, d;
        char in[3 * PATH_MAX], dir[PATH_MAX], esc[2 * PATH_MAX], want[PATH_MAX + 32];
        ASSERT(pst_pk_open(&pk, 0600));
        ASSERT(pst_path(dir, sizeof(dir), pk.fx.base, "d\"q\\x"));
        json_init(&d);
        json_set_str(&d, dir);
        ASSERT(json_write(&d, esc, sizeof(esc)) < sizeof(esc));
        json_free(&d);
        snprintf(in, sizeof(in),
                 "{\"exe\":\"%s\",\"name\":\"hello\",\"version\":\"1.0.0\","
                 "\"key\":\"%s\",\"dir\":%s}", pk.exe, pk.key, esc);
        ASSERT(pst_call(zcl_native_handle_plugin_pack, in, &r));
        ASSERT_EQ(r.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(r.next_count == 1);
        snprintf(want, sizeof(want), "%s/hello.plugin.json", dir);
        json_init(&next);
        ASSERT(json_read(&next, r.next[0].input_json, strlen(r.next[0].input_json)));
        ASSERT(json_size(&next) == 1);
        ASSERT_STR_EQ(json_get_str(json_get(&next, "manifest")), want);
        json_free(&next);
        zcl_command_reply_free(&r);
        pst_fx_close(&pk.fx);
    } TEST_END
    return failures;
}

struct pst_trio {
    char a[PST_HEX], b[PST_HEX], c[PST_HEX];
};

#if !defined(_WIN32)
/* Run fn in a forked child; its plugin_status comes back as the exit code. */
static pid_t pst_spawn(enum plugin_status (*fn)(struct pst_fx *, const struct pst_trio *),
                       struct pst_fx *fx, const struct pst_trio *t)
{
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0)
        _exit((int)fn(fx, t));
    return pid;
}

static int pst_reap(pid_t pid)
{
    int wst = 0;
    if (pid < 0 || waitpid(pid, &wst, 0) != pid || !WIFEXITED(wst))
        return -1;
    return WEXITSTATUS(wst);
}

static bool pst_three_generations(struct pst_fx *fx, struct pst_trio *t)
{
    struct pst_opts o = {0};
    if (!pst_fx_open(fx, true) || pst_install(fx, "hello", "version a", &o) != PLUGIN_OK)
        return false;
    memcpy(t->a, fx->generation, PST_HEX);
    if (pst_install(fx, "hello", "version b", &o) != PLUGIN_OK)
        return false;
    memcpy(t->b, fx->generation, PST_HEX);
    if (pst_install(fx, "hello", "version c", &o) != PLUGIN_OK)
        return false;
    memcpy(t->c, fx->generation, PST_HEX);
    return true;
}

static enum plugin_status pst_flip_worker(struct pst_fx *fx, const struct pst_trio *t)
{
    for (int i = 0; i < 20; i++) {
        enum plugin_status st = plugin_store_switch(fx->root, "hello", t->b);
        if (st == PLUGIN_OK)
            st = plugin_store_switch(fx->root, "hello", t->c);
        if (st != PLUGIN_OK)
            return st;
    }
    return PLUGIN_OK;
}

/* Every entry of the plugin directory must be a known name: no stray temp link. */
static bool pst_plugdir_clean(const struct pst_fx *fx)
{
    char dir[PATH_MAX];
    if (!pst_plug_path(fx, NULL, dir, sizeof(dir)))
        return false;
    DIR *d = opendir(dir);
    if (!d)
        return false;
    bool clean = true;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0 &&
            strcmp(e->d_name, "generations") != 0 && strcmp(e->d_name, "current") != 0 &&
            strcmp(e->d_name, "last-good") != 0 && strcmp(e->d_name, ".lock") != 0 &&
            strcmp(e->d_name, ".lock.q") != 0)
            clean = false;
    }
    closedir(d);
    return clean;
}

static enum plugin_status pst_short_flip_worker(struct pst_fx *fx, const struct pst_trio *t)
{
    for (int i = 0; i < 2; i++) {
        enum plugin_status st = plugin_store_switch(fx->root, "hello", t->b);
        if (st == PLUGIN_OK)
            st = plugin_store_switch(fx->root, "hello", t->c);
        if (st != PLUGIN_OK)
            return st;
    }
    return PLUGIN_OK;
}

/* Seam budget: stays under the ~12.8 s the 32 serialized 400 ms holds take, so
 * the last waiters still wait longer than one budget, yet leaves 5.6 s of slack
 * over a 400 ms hold: on a loaded host a holder that oversleeps its pause by
 * more than the budget would show a waiter no handover and answer BUSY. */
enum { PST_SLOW_BUDGET_MS = 6000, PST_SLOW_HOLD_MS = 400 };

/* A loaded host makes every hold long against the wait budget. The seam sets
 * that ratio directly: 400 ms holds, 6 s budget, 8 contenders, so a waiter
 * needs more than the budget in wall time yet the lock keeps changing hands.
 * That is progress, not a stuck holder, and must not answer PLUGIN_BUSY. */
static int pst_case_slow_holds(void)
{
    int failures = 0;
    TEST_CASE("eight switchers with holds long against the wait budget never see PLUGIN_BUSY while the lock keeps moving") {
        enum { KIDS = 8 };
        struct pst_fx fx;
        struct pst_trio t;
        pid_t pids[KIDS];
        ASSERT(pst_three_generations(&fx, &t));
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", t.a), PLUGIN_OK);
        plugin_lock_test_timing(PST_SLOW_BUDGET_MS, PST_SLOW_HOLD_MS);
        for (int i = 0; i < KIDS; i++)
            pids[i] = pst_spawn(pst_short_flip_worker, &fx, &t);
        plugin_lock_test_timing(0, 0);
        for (int i = 0; i < KIDS; i++)
            ASSERT_EQ(pst_reap(pids[i]), (int)PLUGIN_OK);
        ASSERT(pst_plugdir_clean(&fx));
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_concurrent_switch(void)
{
    int failures = 0;
    TEST_CASE("eight concurrent switchers leave current and last-good distinct and verified") {
        enum { KIDS = 8 };
        struct pst_fx fx;
        struct pst_trio t;
        pid_t pids[KIDS];
        char cur[PST_HEX], lg[PST_HEX], exe[PATH_MAX];
        struct plugin_manifest m;
        ASSERT(pst_three_generations(&fx, &t));
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", t.a), PLUGIN_OK);
        for (int i = 0; i < KIDS; i++)
            pids[i] = pst_spawn(pst_flip_worker, &fx, &t);
        for (int i = 0; i < KIDS; i++)
            ASSERT_EQ(pst_reap(pids[i]), (int)PLUGIN_OK);
        pst_link(&fx, "hello", "current", cur);
        pst_link(&fx, "hello", "last-good", lg);
        ASSERT_EQ(plugin_store_current(fx.root, "hello", &m, exe, sizeof(exe)), PLUGIN_OK);
        ASSERT_STR_EQ(m.generation, cur);
        ASSERT(strcmp(cur, lg) != 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", lg), PLUGIN_OK); /* verifies lg */
        ASSERT(pst_plugdir_clean(&fx));
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static enum plugin_status pst_busy_switch(struct pst_fx *fx, const struct pst_trio *t)
{
    return plugin_store_switch(fx->root, "hello", t->c);
}

static enum plugin_status pst_busy_rollback(struct pst_fx *fx, const struct pst_trio *t)
{
    char restored[PST_HEX];
    (void)t;
    return plugin_store_rollback(fx->root, "hello", restored);
}

static enum plugin_status pst_busy_install(struct pst_fx *fx, const struct pst_trio *t)
{
    struct pst_opts o = {0};
    (void)t;
    return pst_install(fx, "hello", "version d", &o);
}

static int pst_case_lock_exclusion(void)
{
    int failures = 0;
    TEST_CASE("a held plugin lock refuses install, switch and rollback with PLUGIN_BUSY") {
        struct pst_fx fx;
        struct pst_trio t;
        char lockpath[PATH_MAX], cur[PST_HEX], lg[PST_HEX];
        ASSERT(pst_three_generations(&fx, &t));
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", t.a), PLUGIN_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", t.b), PLUGIN_OK);
        ASSERT(pst_plug_path(&fx, ".lock", lockpath, sizeof(lockpath)));
        int fd = open(lockpath, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        ASSERT(fd >= 0);
        ASSERT_EQ(flock(fd, LOCK_EX | LOCK_NB), 0);
        pid_t sw = pst_spawn(pst_busy_switch, &fx, &t);
        pid_t rb = pst_spawn(pst_busy_rollback, &fx, &t);
        pid_t in = pst_spawn(pst_busy_install, &fx, &t);
        ASSERT_EQ(pst_reap(sw), (int)PLUGIN_ERR_BUSY);
        ASSERT_EQ(pst_reap(rb), (int)PLUGIN_ERR_BUSY);
        ASSERT_EQ(pst_reap(in), (int)PLUGIN_ERR_BUSY);
        ASSERT_STR_EQ(plugin_status_code(PLUGIN_ERR_BUSY), "PLUGIN_BUSY");
        pst_link(&fx, "hello", "current", cur);
        pst_link(&fx, "hello", "last-good", lg);
        ASSERT_STR_EQ(cur, t.b);
        ASSERT_STR_EQ(lg, t.a);
        /* The refused installer staged nothing. */
        ASSERT(pst_plugdir_clean(&fx));
        ASSERT_EQ(flock(fd, LOCK_UN), 0);
        close(fd);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", t.c), PLUGIN_OK);
        pst_link(&fx, "hello", "current", cur);
        pst_link(&fx, "hello", "last-good", lg);
        ASSERT_STR_EQ(cur, t.c);
        ASSERT_STR_EQ(lg, t.b);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

/* Child: hold the plugin lock for 2 ms and re-acquire it at once, for ms; each
 * acquisition is counted in the shared counter so the waiter can measure how many
 * holder cycles passed it. */
static enum plugin_status pst_loop_worker(const char *plugdir, int64_t ms, _Atomic unsigned *cycles)
{
    int64_t end = platform_time_monotonic_ms() + ms;
    while (platform_time_monotonic_ms() < end) {
        struct plugin_lock lk;
        enum plugin_status st = plugin_lock_acquire(plugdir, &lk);
        if (st != PLUGIN_OK)
            return st;
        atomic_fetch_add(cycles, 1);
        platform_sleep_ms(2);
        plugin_lock_release(&lk);
    }
    return PLUGIN_OK;
}

/* Observer for one waiter. A queued waiter holds the ".lock.q" gate shared, so
 * the gate shows a shared (READ) flock exactly while a waiter is
 * announced. The thread snapshots the holders' cycle counter when it first sees
 * one: cycles counted after that point passed a waiter that
 * was already in the FIFO. Time the waiter spends descheduled before it
 * enqueues is never counted, so host load cannot inflate the figure. */
struct pst_gate_watch {
    char gatepath[PATH_MAX];
    _Atomic unsigned *cycles;
    _Atomic bool stop;
    _Atomic bool queued;
    _Atomic unsigned at_queue;
};

/* True when one /proc/locks line is a shared flock that process owner holds on
 * the file st names. /proc/locks names a file as MAJ:MIN:INODE (hex device
 * numbers), so device and inode must both match: an inode number alone also
 * names a file on another filesystem. */
static bool pst_lock_line_is_reader(const char *line, const struct stat *st, pid_t owner)
{
    char kind[16], rw[16];
    unsigned int maj = 0, min = 0;
    unsigned long lino = 0;
    int lpid = 0;
    if (strstr(line, "->") != NULL ||
        sscanf(line, "%*s %15s %*s %15s %d %x:%x:%lu", kind, rw, &lpid, &maj, &min, &lino) != 6)
        return false;
    return strcmp(kind, "FLOCK") == 0 && strcmp(rw, "READ") == 0 && lpid == (int)owner &&
           maj == (unsigned int)major(st->st_dev) && min == (unsigned int)minor(st->st_dev) &&
           lino == (unsigned long)st->st_ino;
}

/* True while process owner holds the gate's flock shared (a queued waiter).
 * The holders' own momentary exclusive gate test is a WRITE lock and is
 * ignored, which a plain failed exclusive try could not tell apart. *known is
 * false where /proc/locks is not readable. */
static bool pst_gate_has_reader(const struct stat *st, pid_t owner, bool *known)
{
    FILE *f = fopen("/proc/locks", "r");
    char line[256];
    bool found = false;
    *known = f != NULL;
    while (f && !found && fgets(line, sizeof(line), f))
        found = pst_lock_line_is_reader(line, st, owner);
    if (f)
        fclose(f);
    return found;
}

static void *pst_gate_watch_thread(void *arg)
{
    struct pst_gate_watch *g = arg;
    int fd = open(g->gatepath, O_RDWR | O_CLOEXEC);
    struct stat st;
    int misses = 0;
    if (fd < 0 || fstat(fd, &st) != 0) {
        if (fd >= 0)
            close(fd);
        return NULL;
    }
    while (!atomic_load(&g->stop)) {
        bool known = false;
        bool queued = pst_gate_has_reader(&st, getpid(), &known);
        if (!known) {
            /* No /proc/locks: a failed exclusive try that persists across two
             * probes is a waiter; the holders' own test is momentary. */
            if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
                flock(fd, LOCK_UN);
                misses = 0;
            } else {
                queued = ++misses >= 2;
            }
            platform_sleep_ms(1);
        }
        if (queued) {
            atomic_store(&g->at_queue, atomic_load(g->cycles));
            atomic_store(&g->queued, true);
            break;
        }
        sched_yield();
    }
    close(fd);
    return NULL;
}

/* One waiter acquisition watched by the gate observer; returns the cycles that
 * passed the queued waiter, or -1 if the acquire or the observer failed. */
static int pst_fair_wait_once(const char *plugdir, struct pst_gate_watch *g, unsigned *passed)
{
    struct plugin_lock lk;
    pthread_t th;
    atomic_store(&g->stop, false);
    atomic_store(&g->queued, false);
    if (pthread_create(&th, NULL, pst_gate_watch_thread, g) != 0)
        return -1;
    enum plugin_status st = plugin_lock_acquire(plugdir, &lk);
    /* The holder is blocked while we hold the lock, so this read is exact. */
    unsigned now = atomic_load(g->cycles);
    atomic_store(&g->stop, true);
    pthread_join(th, NULL);
    if (st != PLUGIN_OK)
        return -1;
    plugin_lock_release(&lk);
    /* Never queued (the lock was free at the first try): nothing passed us. */
    *passed = atomic_load(&g->queued) ? now - atomic_load(&g->at_queue) : 0;
    return 0;
}

/* The whole fairness run. Plain returns, no assertions, so the caller can
 * release the shared mapping on every path: 0 ok, 1 setup, 2 acquire or
 * observer failure, 3 a holder child failed. *worst is the most cycles that
 * passed any queued waiter. */
static int pst_fair_run(_Atomic unsigned *cycles, unsigned *worst)
{
    enum { WAITS = 20 };
    struct pst_fx fx;
    struct pst_gate_watch g = {.cycles = cycles};
    char plugdir[PATH_MAX];
    int rc = 0;
    if (!pst_fx_open(&fx, true))
        return 1;
    if (pst_install(&fx, "hello", "version a", &(struct pst_opts){0}) != PLUGIN_OK ||
        !pst_plug_path(&fx, NULL, plugdir, sizeof(plugdir)) ||
        !pst_plug_path(&fx, ".lock.q", g.gatepath, sizeof(g.gatepath))) {
        pst_fx_close(&fx);
        return 1;
    }
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        pst_fx_close(&fx);
        return 1;
    }
    if (pid == 0)
        _exit((int)pst_loop_worker(plugdir, 3000, cycles));
    for (int i = 0; i < WAITS && rc == 0; i++) {
        unsigned passed = 0;
        if (pst_fair_wait_once(plugdir, &g, &passed) != 0)
            rc = 2;
        else if (passed > *worst)
            *worst = passed;
        platform_sleep_ms(1);
    }
    if (pst_reap(pid) != (int)PLUGIN_OK && rc == 0)
        rc = 3;
    pst_fx_close(&fx);
    return rc;
}

/* Foreign process: takes the gate shared on its own description, tells the
 * parent through up_fd, then holds it until hold_fd closes. */
static void pst_gate_foreign_child(const char *gatepath, int up_fd, int hold_fd)
{
    char c = 'x';
    int cfd = open(gatepath, O_RDWR | O_CLOEXEC);
    if (cfd < 0 || flock(cfd, LOCK_SH) != 0 || write(up_fd, &c, 1) != 1)
        _exit(1);
    _exit(read(hold_fd, &c, 1) >= 0 ? 0 : 1);
}

/* A shared flock on the gate taken by another process is not a queued waiter
 * of this one. Matched on the inode number alone, a shared lock on a
 * same-numbered inode elsewhere on a loaded host looks like a queued waiter.
 * The cycle snapshot is then taken long before the waiter really enqueues,
 * and the figure counts the whole gap. The observer therefore matches the
 * owner pid and the gate's device and inode. Seeing this process's own lock
 * ("mine") also proves the device numbers agree on this filesystem; if they
 * did not, the fairness case would never see a waiter and would pass
 * vacuously. Returns 0 when the answers are as expected, 1 on a wrong
 * answer, 2 on setup failure, 3 when /proc/locks is unreadable (nothing to
 * test). */
static int pst_gate_observe(const struct stat *st, int fd, pid_t pid)
{
    bool known_foreign = false, known_ours = false, known_mine = false;
    bool foreign = pst_gate_has_reader(st, pid, &known_foreign);
    bool as_ours = pst_gate_has_reader(st, getpid(), &known_ours);
    int lock_rc = flock(fd, LOCK_SH);
    int lock_errno = lock_rc == 0 ? 0 : errno;
    bool mine = lock_rc == 0 && pst_gate_has_reader(st, getpid(), &known_mine);
    int rc;
    if (lock_rc != 0)
        rc = 2;
    else if (!known_foreign || !known_ours || !known_mine)
        rc = 3;
    else
        rc = (foreign && !as_ours && mine) ? 0 : 1;
    if (rc != 0)
        fprintf(stderr, "plugin gate observer: rc=%d foreign=%d/%d as_ours=%d/%d mine=%d/%d flock=%d errno=%d\n",
                rc, foreign, known_foreign, as_ours, known_ours,
                mine, known_mine, lock_rc, lock_errno);
    return rc;
}

static int pst_gate_owner_probe(const char *gatepath)
{
    int fd = open(gatepath, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    struct stat st;
    int hold[2], up[2], rc = 2;
    if (fd < 0 || fstat(fd, &st) != 0 || pipe(hold) != 0 || pipe(up) != 0) {
        fprintf(stderr, "plugin gate observer: setup failed errno=%d\n", errno);
        return 2;
    }
    pid_t pid = fork();
    if (pid == 0) {
        close(fd);
        close(hold[1]);
        close(up[0]);
        pst_gate_foreign_child(gatepath, up[1], hold[0]);
    }
    close(hold[0]);
    close(up[1]);
    char c;
    if (pid > 0 && read(up[0], &c, 1) == 1) { /* the child holds the gate now */
        rc = pst_gate_observe(&st, fd, pid);
    }
    close(hold[1]);
    if (pid > 0)
        (void)pst_reap(pid);
    close(up[0]);
    close(fd);
    return rc;
}

static int pst_case_gate_owner(void)
{
    int failures = 0;
    TEST_CASE("the gate observer ignores a shared flock held by another process") {
        struct pst_fx fx;
        char gatepath[PATH_MAX];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT(pst_install(&fx, "hello", "version a", &(struct pst_opts){0}) == PLUGIN_OK);
        ASSERT(pst_plug_path(&fx, ".lock.q", gatepath, sizeof(gatepath)));
        int rc = pst_gate_owner_probe(gatepath);
        pst_fx_close(&fx);
        if (rc != 0) fprintf(stderr, "plugin gate observer: final rc=%d\n", rc);
        ASSERT(rc == 0 || rc == 3); /* 3: no /proc/locks, the observer's fallback applies */
    } TEST_END
    return failures;
}

static int pst_case_lock_fairness(void)
{
    int failures = 0;
    TEST_CASE("a waiter acquires the plugin lock while holders re-acquire in a tight loop") {
        /* The plugin lock queues waiters behind a FIFO gate, so once a waiter is
         * announced at most the one holder cycle already in flight may pass it;
         * MAX_PASSED allows four, far below the hundreds a starved waiter sees.
         * The count starts when the observer sees the waiter on the gate, not
         * when the waiter calls acquire, so a waiter that is descheduled before
         * it enqueues (or a loaded host) cannot add cycles to the figure. A
         * waiter that is descheduled after it enqueued still loses nothing it
         * could not lose under FIFO: the holder's next cycle is gated. */
        enum { MAX_PASSED = 4 };
        unsigned worst = 0;
        _Atomic unsigned *cycles = mmap(NULL, sizeof(*cycles), PROT_READ | PROT_WRITE,
                                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        ASSERT(cycles != MAP_FAILED);
        atomic_init(cycles, 0);
        int rc = pst_fair_run(cycles, &worst);
        munmap(cycles, sizeof(*cycles)); /* every path of the run lands here */
        ASSERT_EQ(rc, 0);
        if (worst > MAX_PASSED)
            fprintf(stderr, "plugin lock fairness: worst=%u (max %d)\n", worst, MAX_PASSED);
        ASSERT(worst <= MAX_PASSED);
    } TEST_END
    return failures;
}

/* A stall shorter than the hard backstop must not cause an early refusal.
 * The one-shot seam advances the same clock used for both deadlines. */
static int pst_case_lock_clock_jump(void)
{
    int failures = 0;
    TEST_CASE("a stall within the backstop does not refuse a waiter whose holder then lets go") {
        struct pst_fx fx;
        char plugdir[PATH_MAX], lockpath[PATH_MAX];
        ASSERT(pst_fx_open(&fx, true) && pst_install(&fx, "hello", "version a", &(struct pst_opts){0}) == PLUGIN_OK);
        ASSERT(pst_plug_path(&fx, NULL, plugdir, sizeof(plugdir)));
        ASSERT(pst_plug_path(&fx, ".lock", lockpath, sizeof(lockpath)));
        int held = open(lockpath, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        ASSERT(held >= 0);
        ASSERT_EQ(flock(held, LOCK_EX | LOCK_NB), 0);
        fflush(NULL);
        pid_t pid = fork();
        ASSERT(pid >= 0);
        if (pid == 0) {
            struct plugin_lock lk;
            plugin_lock_test_clock_jump(2 * PLUGIN_LOCK_WAIT_MS);
            enum plugin_status st = plugin_lock_acquire(plugdir, &lk);
            if (st == PLUGIN_OK)
                plugin_lock_release(&lk);
            _exit((int)st);
        }
        platform_sleep_ms(100); /* the waiter polls and sees the jump meanwhile */
        ASSERT_EQ(flock(held, LOCK_UN), 0);
        ASSERT_EQ(pst_reap(pid), (int)PLUGIN_OK);
        close(held);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static bool pst_wait_for_announcement(const char *gatepath)
{
    int gate = open(gatepath, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    bool announced = false;
    for (int i = 0; gate >= 0 && i < 1000; i++) {
        if (flock(gate, LOCK_EX | LOCK_NB) != 0) { announced = true; break; }
        flock(gate, LOCK_UN);
        platform_sleep_ms(1); /* real-clock: forked waiter's kernel flock announcement has no injected scheduler. */
    }
    if (gate >= 0) close(gate);
    return announced;
}

static bool pst_wait_for_exit(pid_t pid, int *status)
{
    pid_t reaped = 0;
    for (int i = 0; i < 300 && reaped == 0; i++) {
        reaped = waitpid(pid, status, WNOHANG);
        if (reaped == 0) platform_sleep_ms(1); /* real-clock: bound reaping of the SIGCONT-resumed child; waitpid has no virtual clock. */
    }
    if (reaped == pid) return true;
    kill(pid, SIGKILL);
    (void)waitpid(pid, status, 0);
    return false;
}

static void pst_slow_waiter(const char *plugdir, uint64_t parent)
{
    if (!os_proc_bind_parent_death(SIGKILL, parent)) _exit(126);
    struct plugin_lock lk;
    plugin_lock_test_timing(2000, 0);
    _exit((int)plugin_lock_acquire(plugdir, &lk));
}

#if defined(__linux__)
static bool pst_pipe_ready(int fd, short events, int timeout_ms)
{
    struct pollfd p = { .fd = fd, .events = events };
    return poll(&p, 1, timeout_ms) == 1 && (p.revents & events) != 0;
}

static bool pst_bind_supervisor(uint64_t parent)
{
    return os_proc_bind_parent_death(SIGKILL, parent);
}

/* The waitable leader reserves its process-group id until group cleanup. */
static void pst_kill_session_and_reap(pid_t leader)
{
    siginfo_t info;
    int rc;
    (void)kill(leader, SIGKILL);
    do {
        rc = waitid(P_PID, (id_t)leader, &info, WEXITED | WNOWAIT);
    } while (rc != 0 && errno == EINTR);
    if (rc == 0) (void)kill(-leader, SIGKILL);
    while (waitpid(leader, NULL, 0) < 0 && errno == EINTR) {}
}

static void pst_waiter_parent(int control[2], int live[2],
                              const char *plugdir, const char *gatepath,
                              uint64_t supervisor_parent)
{
    if (!pst_bind_supervisor(supervisor_parent) || setsid() < 0) _exit(1);
    close(control[0]);
    close(live[0]);
    uint64_t owner = (uint64_t)getpid();
    pid_t child = fork();
    if (child == 0) {
        close(control[1]);
        pst_slow_waiter(plugdir, owner);
    }
    close(live[1]);
    if (child <= 0 || write(control[1], &child, sizeof(child)) != (ssize_t)sizeof(child)) _exit(1);
    int status = 0;
    bool ready = pst_wait_for_announcement(gatepath) && kill(child, SIGSTOP) == 0 &&
                 waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status);
    char marker = ready ? 'Y' : 'N';
    if (write(control[1], &marker, 1) != 1 || !ready) _exit(1);
    for (;;) pause();
}

static bool pst_waiter_stopped(int fd)
{
    pid_t waiter = -1;
    char marker = 0;
    return pst_pipe_ready(fd, POLLIN, 3000) &&
           read(fd, &waiter, sizeof(waiter)) == (ssize_t)sizeof(waiter) && waiter > 0 &&
           pst_pipe_ready(fd, POLLIN, 3000) && read(fd, &marker, 1) == 1 && marker == 'Y';
}

/* A private process group permits bounded cleanup on every setup path. The
 * pipe remains open only in the waiter, so EOF proves its death. */
static bool pst_stopped_waiter_parent_death(const char *plugdir,
                                            const char *gatepath)
{
    int control[2] = {-1, -1}, live[2] = {-1, -1};
    pid_t parent = -1;
    bool stopped = false, died = false;
    if (pipe(control) != 0 || pipe(live) != 0) goto done;
    fflush(NULL);
    uint64_t supervisor_parent = (uint64_t)getpid();
    parent = fork();
    if (parent < 0) goto done;
    if (parent == 0) pst_waiter_parent(control, live, plugdir, gatepath, supervisor_parent);
    close(control[1]); control[1] = -1;
    close(live[1]); live[1] = -1;
    if (pst_waiter_stopped(control[0])) {
        stopped = true;
        (void)kill(parent, SIGKILL);
        died = pst_pipe_ready(live[0], POLLHUP, 3000);
    }
done:
    if (parent > 0) pst_kill_session_and_reap(parent);
    for (size_t i = 0; i < 2; i++) {
        if (control[i] >= 0) close(control[i]);
        if (live[i] >= 0) close(live[i]);
    }
    return stopped && died;
}

static void pst_supervisor_outer(int live[2], uint64_t test_parent)
{
    close(live[0]);
    if (!pst_bind_supervisor(test_parent) || setsid() < 0) _exit(1);
    uint64_t owner = (uint64_t)getpid();
    pid_t supervisor = fork();
    if (supervisor == 0) {
        if (!pst_bind_supervisor(owner)) _exit(1);
        if (write(live[1], "Y", 1) != 1) _exit(1);
        for (;;) pause();
    }
    close(live[1]);
    if (supervisor < 0) _exit(1);
    for (;;) pause();
}

/* An outer observer kills the disposable test parent, then observes the
 * supervisor's pipe close. The private session is cleaned before reaping its
 * leader, preventing reuse of its numeric process-group id. */
static bool pst_supervisor_parent_death(void)
{
    int live[2] = {-1, -1};
    pid_t outer = -1;
    bool ready = false, died = false;
    if (pipe(live) != 0) goto done;
    uint64_t test_parent = (uint64_t)getpid();
    outer = fork();
    if (outer < 0) goto done;
    if (outer == 0) pst_supervisor_outer(live, test_parent);
    close(live[1]); live[1] = -1;
    char marker = 0;
    ready = pst_pipe_ready(live[0], POLLIN, 3000) &&
            read(live[0], &marker, 1) == 1 && marker == 'Y';
    if (ready) {
        (void)kill(outer, SIGKILL);
        died = pst_pipe_ready(live[0], POLLHUP, 3000);
    }
done:
    if (outer > 0) pst_kill_session_and_reap(outer);
    for (size_t i = 0; i < 2; i++)
        if (live[i] >= 0) close(live[i]);
    return ready && died;
}

static int pst_case_supervisor_parent_death(void)
{
    int failures = 0;
    TEST_CASE("a plugin fixture supervisor dies with its test parent") {
        ASSERT(pst_supervisor_parent_death());
    } TEST_END
    return failures;
}

static int pst_case_stopped_waiter_parent_death(void)
{
    int failures = 0;
    TEST_CASE("a stopped plugin waiter dies with its abruptly killed parent") {
        struct pst_fx fx;
        char plugdir[PATH_MAX], lockpath[PATH_MAX], gatepath[PATH_MAX];
        ASSERT(pst_fx_open(&fx, true) && pst_install(&fx, "hello", "version a", &(struct pst_opts){0}) == PLUGIN_OK);
        ASSERT(pst_plug_path(&fx, NULL, plugdir, sizeof(plugdir)));
        ASSERT(pst_plug_path(&fx, ".lock", lockpath, sizeof(lockpath)));
        ASSERT(pst_plug_path(&fx, ".lock.q", gatepath, sizeof(gatepath)));
        int held = open(lockpath, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        ASSERT(held >= 0 && flock(held, LOCK_EX | LOCK_NB) == 0);
        bool died = pst_stopped_waiter_parent_death(plugdir, gatepath);
        close(held);
        pst_fx_close(&fx);
        ASSERT(died);
    } TEST_END
    return failures;
}
#endif

static int pst_case_lock_slow_poll(void)
{
    int failures = 0;
    TEST_CASE("a stopped waiter refuses promptly once its no-handover backstop expires") {
        struct pst_fx fx;
        char plugdir[PATH_MAX], lockpath[PATH_MAX], gatepath[PATH_MAX];
        ASSERT(pst_fx_open(&fx, true) && pst_install(&fx, "hello", "version a", &(struct pst_opts){0}) == PLUGIN_OK);
        ASSERT(pst_plug_path(&fx, NULL, plugdir, sizeof(plugdir)));
        ASSERT(pst_plug_path(&fx, ".lock", lockpath, sizeof(lockpath)));
        ASSERT(pst_plug_path(&fx, ".lock.q", gatepath, sizeof(gatepath)));
        int held = open(lockpath, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        ASSERT(held >= 0 && flock(held, LOCK_EX | LOCK_NB) == 0);
        fflush(NULL);
        uint64_t parent = (uint64_t)getpid();
        pid_t pid = fork();
        ASSERT(pid >= 0);
        if (pid == 0) pst_slow_waiter(plugdir, parent);
        bool announced = pst_wait_for_announcement(gatepath);
        int stopped = kill(pid, SIGSTOP);
        int status = 0;
        int observed = waitpid(pid, &status, WUNTRACED) == pid && WIFSTOPPED(status);
        platform_sleep_ms(8100);
        int resumed = kill(pid, SIGCONT);
        bool prompt = pst_wait_for_exit(pid, &status);
        close(held);
        pst_fx_close(&fx);
        ASSERT(announced && stopped == 0 && observed && resumed == 0);
        ASSERT(prompt && WIFEXITED(status) && WEXITSTATUS(status) == (int)PLUGIN_ERR_BUSY);
    } TEST_END
    return failures;
}

static int pst_case_lock_budget(void)
{
    int failures = 0;
    TEST_CASE("a lock held past the budget returns PLUGIN_BUSY with a next action and withdraws the waiter") {
        struct pst_fx fx;
        char plugdir[PATH_MAX], lockpath[PATH_MAX], gatepath[PATH_MAX];
        struct plugin_lock lk;
        ASSERT(pst_fx_open(&fx, true) && pst_install(&fx, "hello", "version a", &(struct pst_opts){0}) == PLUGIN_OK);
        ASSERT(pst_plug_path(&fx, NULL, plugdir, sizeof(plugdir)));
        ASSERT(pst_plug_path(&fx, ".lock", lockpath, sizeof(lockpath)));
        ASSERT(pst_plug_path(&fx, ".lock.q", gatepath, sizeof(gatepath)));
        int held = open(lockpath, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        ASSERT(held >= 0);
        ASSERT_EQ(flock(held, LOCK_EX | LOCK_NB), 0);
        int64_t t0 = platform_time_monotonic_ms();
        ASSERT_EQ(plugin_lock_acquire(plugdir, &lk), PLUGIN_ERR_BUSY);
        ASSERT(platform_time_monotonic_ms() - t0 >= PLUGIN_LOCK_WAIT_MS); /* real-clock: the product deadline is a kernel flock wait on a monotonic clock; no fake-clock seam exists */
        ASSERT_EQ(lk.fd, -1);
        const char *next = plugin_status_next_action(PLUGIN_ERR_BUSY);
        ASSERT(next != NULL && strstr(next, "wait") != NULL && strstr(next, "retry") != NULL);
        /* The timed-out waiter withdrew its gate announcement. */
        int gate = open(gatepath, O_RDWR | O_CLOEXEC);
        ASSERT(gate >= 0);
        ASSERT_EQ(flock(gate, LOCK_EX | LOCK_NB), 0);
        close(gate);
        ASSERT_EQ(flock(held, LOCK_UN), 0);
        close(held);
        ASSERT_EQ(plugin_lock_acquire(plugdir, &lk), PLUGIN_OK);
        plugin_lock_release(&lk);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_lock_gate_leftover(void)
{
    int failures = 0;
    TEST_CASE("a leftover unlocked .lock.q is harmless and a switch still succeeds") {
        struct pst_fx fx;
        struct pst_trio t;
        char gatepath[PATH_MAX], cur[PST_HEX];
        ASSERT(pst_three_generations(&fx, &t));
        ASSERT(pst_plug_path(&fx, ".lock.q", gatepath, sizeof(gatepath)));
        int gate = open(gatepath, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        ASSERT(gate >= 0);
        ASSERT(write(gate, "stale", 5) == 5);
        close(gate);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", t.a), PLUGIN_OK);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", t.b), PLUGIN_OK);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, t.b);
        ASSERT(pst_plugdir_clean(&fx));
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

/* Two threads installing one plugin start together (barrier). The per-plugin
 * flock serializes them: exactly one stages, the other sees the generation
 * present and stages nothing, and both end consistent. This does NOT prove
 * staging-name uniqueness (the lock hides it); pst_case_unique_names does. */
enum { PST_THREAD_BUDGET_MS = 120000 };
struct pst_thread_job {
    zcl_barrier_t *go;
    const struct pst_fx *fx;
    enum plugin_status st;
    int present;
};

static void *pst_install_thread(void *arg)
{
    struct pst_thread_job *j = arg;
    struct plugin_manifest m;
    zcl_barrier_wait(j->go);
    j->st = plugin_store_install(j->fx->root, j->fx->manifest, &m, &j->present);
    return NULL;
}

static int pst_case_threaded_install(void)
{
    int failures = 0;
    TEST_CASE("concurrent installs of one plugin serialize and both end consistent") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        zcl_barrier_t bar;
        struct pst_thread_job job[2] = {{&bar, &fx, PLUGIN_ERR_IO, -1}, {&bar, &fx, PLUGIN_ERR_IO, -1}};
        pthread_t th[2];
        ASSERT(pst_fx_open(&fx, true));
        ASSERT(pst_publish(&fx, "hello", "version t", &o));
        ASSERT_EQ(zcl_barrier_init(&bar, 2), 0);
        /* The second installer waits for the whole first install, and that
         * is one hold with no handover in between. On a loaded host an
         * install that fsyncs can outlast the production 5 s no-progress
         * budget and the waiter honestly answers PLUGIN_ERR_BUSY (25). This
         * case checks serialization, not the budget (pst_case_lock_budget
         * does), so give the wait a budget no loaded host reaches. */
        plugin_lock_test_timing(PST_THREAD_BUDGET_MS, 0);
        int created = 0;
        for (int i = 0; i < 2; i++)
            if (pthread_create(&th[i], NULL, pst_install_thread, &job[i]) == 0)
                created++;
        for (int i = 0; i < created; i++)
            (void)pthread_join(th[i], NULL);
        plugin_lock_test_timing(0, 0);
        ASSERT_EQ(created, 2);
        zcl_barrier_destroy(&bar);
        ASSERT_EQ(job[0].st, PLUGIN_OK);
        ASSERT_EQ(job[1].st, PLUGIN_OK);
        ASSERT_EQ(job[0].present + job[1].present, 1);
        ASSERT(pst_plugdir_clean(&fx));
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

/* The staging and aside names must be unique per call across threads that
 * share a pid, independent of the flock. Several threads draw names after a
 * common start barrier; every name must be distinct. */
enum { PST_UQ_THREADS = 8, PST_UQ_DRAWS = 2000 };
struct pst_uq_job {
    zcl_barrier_t *go;
    unsigned long *out;
};

static void *pst_uq_thread(void *arg)
{
    struct pst_uq_job *j = arg;
    zcl_barrier_wait(j->go);
    for (int i = 0; i < PST_UQ_DRAWS; i++)
        j->out[i] = plugin_store_test_unique();
    return NULL;
}

static int pst_uq_cmp(const void *a, const void *b)
{
    unsigned long x = *(const unsigned long *)a, y = *(const unsigned long *)b;
    return x < y ? -1 : x > y;
}

static int pst_case_unique_names(void)
{
    int failures = 0;
    TEST_CASE("staging and aside names are distinct across concurrent threads") {
        static unsigned long all[PST_UQ_THREADS * PST_UQ_DRAWS];
        struct pst_uq_job job[PST_UQ_THREADS];
        zcl_barrier_t bar;
        pthread_t th[PST_UQ_THREADS];
        size_t dup = 0;
        ASSERT_EQ(zcl_barrier_init(&bar, PST_UQ_THREADS), 0);
        for (int i = 0; i < PST_UQ_THREADS; i++) {
            job[i].go = &bar;
            job[i].out = all + (size_t)i * PST_UQ_DRAWS;
            ASSERT_EQ(pthread_create(&th[i], NULL, pst_uq_thread, &job[i]), 0);
        }
        for (int i = 0; i < PST_UQ_THREADS; i++)
            ASSERT_EQ(pthread_join(th[i], NULL), 0);
        zcl_barrier_destroy(&bar);
        qsort(all, PST_UQ_THREADS * PST_UQ_DRAWS, sizeof(all[0]), pst_uq_cmp);
        for (size_t i = 1; i < PST_UQ_THREADS * PST_UQ_DRAWS; i++)
            dup += all[i] == all[i - 1];
        ASSERT_EQ(dup, 0u);
    } TEST_END
    return failures;
}
#endif

static int pst_case_crashed_install(void)
{
    int failures = 0;
    TEST_CASE("a crash between staging and rename leaves no partial generation and the retry installs") {
        struct pst_fx fx;
        struct pst_opts o = {0};
        struct plugin_info *infos = NULL;
        struct plugin_manifest m;
        char a[PST_HEX], cur[PST_HEX], staging[PATH_MAX], leftover[PATH_MAX], tag[32];
        int present = -1;
        ASSERT(pst_fx_open(&fx, true));
        ASSERT_EQ(pst_install(&fx, "hello", "version a", &o), PLUGIN_OK);
        memcpy(a, fx.generation, PST_HEX);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", a), PLUGIN_OK);
        ASSERT(pst_publish(&fx, "hello", "version b", &o));
        /* What a crashed installer leaves: its staging directory, filled but
         * never renamed into generations/ (a unique name no retry reuses). */
        snprintf(tag, sizeof(tag), "staging.%ld.0", (long)getpid());
        ASSERT(pst_plug_path(&fx, tag, staging, sizeof(staging)));
        ASSERT_EQ(mkdir(staging, 0700), 0);
        ASSERT(pst_path(leftover, sizeof(leftover), staging, "hello"));
        ASSERT(pst_write(leftover, "partial", 7));
        ASSERT(pst_list_one(&fx, &infos));
        ASSERT_EQ(infos[0].generation_count, 1u);
        ASSERT_STR_EQ(infos[0].generations[0], a);
        plugin_store_list_free(infos, 1);
        ASSERT_EQ(plugin_store_install(fx.root, fx.manifest, &m, &present), PLUGIN_OK);
        ASSERT_EQ(present, 0);
        pst_link(&fx, "hello", "current", cur);
        ASSERT_STR_EQ(cur, a);
        ASSERT(access(staging, F_OK) != 0);
        ASSERT_EQ(plugin_store_switch(fx.root, "hello", m.generation), PLUGIN_OK);
        ASSERT(pst_list_one(&fx, &infos));
        ASSERT_EQ(infos[0].generation_count, 2u);
        plugin_store_list_free(infos, 1);
        pst_fx_close(&fx);
    } TEST_END
    return failures;
}

static int pst_case_registered(void)
{
    int failures = 0;
    TEST_CASE("the plugin leaves are registered with their handlers") {
        const struct zcl_command_registry *reg = zcl_command_catalog();
        const struct zcl_command_spec *s;
        ASSERT(reg);
        s = zcl_command_registry_find(reg, "plugin.install", NULL);
        ASSERT(s && s->handler == zcl_native_handle_plugin_install);
        s = zcl_command_registry_find(reg, "plugin.list", NULL);
        ASSERT(s && s->handler == zcl_native_handle_plugin_list);
        s = zcl_command_registry_find(reg, "plugin.status", NULL);
        ASSERT(s && s->handler == zcl_native_handle_plugin_status);
        s = zcl_command_registry_find(reg, "plugin.switch", NULL);
        ASSERT(s && s->handler == zcl_native_handle_plugin_switch);
        s = zcl_command_registry_find(reg, "plugin.rollback", NULL);
        ASSERT(s && s->handler == zcl_native_handle_plugin_rollback);
        s = zcl_command_registry_find(reg, "plugin.pack", NULL);
        ASSERT(s && s->handler == zcl_native_handle_plugin_pack);
        s = zcl_command_registry_find(reg, "plugin.dev", NULL);
        ASSERT(s && s->handler == zcl_native_handle_plugin_dev);
        s = zcl_command_registry_find(reg, "plugin.keygen", NULL);
        ASSERT(s && s->handler == zcl_native_handle_plugin_keygen);
        ASSERT(zcl_native_command_is_root("plugin"));
    } TEST_END
    return failures;
}

static int pst_case_resolve_generation(void)
{
    int failures = 0;
    struct pst_fx fx;
    bool ready = pst_fx_open(&fx, true);
    TEST_CASE("switch resolves a version or a unique id prefix to one generation and refuses the rest") {
        struct pst_opts o = {0};
        char a[PST_HEX], b[PST_HEX], got[PST_HEX], prefix[17];
        ASSERT(ready);
        ASSERT_EQ(pst_install(&fx, "solo", "only build", &o), PLUGIN_OK);
        memcpy(a, fx.generation, PST_HEX);
        ASSERT_EQ(plugin_store_resolve_generation(fx.root, "solo", "1.0.0", got), PLUGIN_OK);
        ASSERT_STR_EQ(got, a);
        ASSERT_EQ(plugin_store_resolve_generation(fx.root, "solo", a, got), PLUGIN_OK);
        ASSERT_STR_EQ(got, a);
        snprintf(prefix, sizeof(prefix), "%.16s", a);
        ASSERT_EQ(plugin_store_resolve_generation(fx.root, "solo", prefix, got), PLUGIN_OK);
        ASSERT_STR_EQ(got, a);
        ASSERT_EQ(plugin_store_resolve_generation(fx.root, "solo", "9.9.9", got), PLUGIN_ERR_NO_GENERATION);
        ASSERT_EQ(plugin_store_resolve_generation(fx.root, "solo", "abc", got), PLUGIN_ERR_NO_GENERATION);
        ASSERT_EQ(plugin_store_resolve_generation(fx.root, "nothing", "1.0.0", got), PLUGIN_ERR_NOT_INSTALLED);
        /* a second build with the same version makes the version ambiguous, its id prefix not */
        ASSERT_EQ(pst_install(&fx, "solo", "second build", &o), PLUGIN_OK);
        memcpy(b, fx.generation, PST_HEX);
        ASSERT_EQ(plugin_store_resolve_generation(fx.root, "solo", "1.0.0", got),
                  PLUGIN_ERR_GENERATION_AMBIGUOUS);
        snprintf(prefix, sizeof(prefix), "%.16s", b);
        ASSERT_EQ(plugin_store_resolve_generation(fx.root, "solo", prefix, got), PLUGIN_OK);
        ASSERT_STR_EQ(got, b);
        ASSERT_EQ(plugin_store_resolve_generation(fx.root, "solo", "", got), PLUGIN_ERR_ARGUMENT);
        /* resolving never switches */
        ASSERT_EQ(plugin_store_switch(fx.root, "solo", got), PLUGIN_OK);
    } TEST_END
    pst_fx_close(&fx);
    return failures;
}

static int pst_case_run_status_text(void)
{
    int failures = 0;
    TEST_CASE("plugin_run status codes and next actions are stable and distinct") {
        static const struct {
            enum plugin_run_status status;
            const char *code;
        } want[] = {
            {PLUGIN_RUN_ERR_ARGUMENT, "PLUGIN_RUN_ARGUMENT"},
            {PLUGIN_RUN_ERR_PLATFORM, "PLUGIN_RUN_PLATFORM"},
            {PLUGIN_RUN_ERR_STORE, "PLUGIN_RUN_STORE"},
            {PLUGIN_RUN_ERR_CAPABILITY, "PLUGIN_RUN_CAPABILITY"},
            {PLUGIN_RUN_ERR_SPAWN, "PLUGIN_RUN_SPAWN"},
            {PLUGIN_RUN_ERR_FAILED, "PLUGIN_RUN_FAILED"},
            {PLUGIN_RUN_ERR_SANDBOX, "PLUGIN_RUN_SANDBOX"},
        };
        size_t n = sizeof(want) / sizeof(want[0]);
        ASSERT_STR_EQ(plugin_run_status_code(PLUGIN_RUN_ERR_CAPABILITY),
                      "PLUGIN_RUN_CAPABILITY");
        for (size_t i = 0; i < n; i++) {
            const char *code = plugin_run_status_code(want[i].status);
            const char *act = plugin_run_status_next_action(want[i].status);
            ASSERT(code && act);
            ASSERT_STR_EQ(code, want[i].code);
            ASSERT(strncmp(code, "PLUGIN_RUN_", 11) == 0 && code[11] != '\0');
            ASSERT(act[0] != '\0');
            for (size_t j = i + 1; j < n; j++) {
                /* Every refusal has its own code and its own remedy. */
                ASSERT(strcmp(code, plugin_run_status_code(want[j].status)) != 0);
                ASSERT(strcmp(act,
                              plugin_run_status_next_action(want[j].status)) != 0);
            }
        }
        /* Success carries no refusal; an unknown status reads as a failure
         * with no action rather than reading out of range. */
        ASSERT_STR_EQ(plugin_run_status_code(PLUGIN_RUN_OK), "");
        ASSERT_STR_EQ(plugin_run_status_next_action(PLUGIN_RUN_OK), "");
        ASSERT_STR_EQ(plugin_run_status_code((enum plugin_run_status)99),
                      "PLUGIN_RUN_FAILED");
        ASSERT_STR_EQ(plugin_run_status_next_action((enum plugin_run_status)99), "");
    } TEST_END
    return failures;
}

/* Test-only entry points exercise the production formatters at every boundary. */
extern bool plugin_pack_test_manifest(const struct plugin_pack_request *r,
                                      const char *sha, char *out, size_t cap);
extern bool plugin_run_test_announce(bool data, char *out, size_t cap);

static bool pst_untouched_tail(const unsigned char *bytes, size_t from, size_t cap)
{
    for (size_t i = from; i < cap; i++)
        if (bytes[i] != 0xa5)
            return false;
    return true;
}

static int pst_case_manifest_buffers(unsigned capabilities)
{
    int failures = 0;
    TEST("plugin pack: every short manifest buffer refuses without overwriting") {
        struct plugin_pack_request r = {
            .name = "demo", .version = "1.0.0", .capabilities = capabilities
        };
        char sha[129], full[1024];
        memset(sha, 'a', sizeof(sha) - 1);
        sha[sizeof(sha) - 1] = '\0';
        ASSERT(plugin_pack_test_manifest(&r, sha, full, sizeof(full)));
        struct plugin_manifest parsed;
        ASSERT_EQ(plugin_manifest_parse(full, strlen(full), &parsed), PLUGIN_OK);
        ASSERT_EQ(parsed.capabilities, capabilities);
        size_t length = strlen(full);
        for (size_t cap = 0; cap <= length + 1; cap++) {
            unsigned char bytes[1024];
            memset(bytes, 0xa5, sizeof(bytes));
            ASSERT_EQ(plugin_pack_test_manifest(&r, sha, (char *)bytes, cap),
                      cap == length + 1);
            ASSERT(pst_untouched_tail(bytes, cap, sizeof(bytes)));
            if (cap == length + 1)
                ASSERT(strcmp((char *)bytes, full) == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int pst_case_announce_buffers(bool data)
{
    int failures = 0;
    TEST("plugin spawn: every short descriptor announcement refuses") {
        const char *expected = data ? "Z23_PLUGIN_FDS=control=3,data.dir=4,log=5"
                                    : "Z23_PLUGIN_FDS=control=3,log=4";
        size_t length = strlen(expected);
        for (size_t cap = 0; cap <= length + 1; cap++) {
            unsigned char bytes[96];
            memset(bytes, 0xa5, sizeof(bytes));
            ASSERT_EQ(plugin_run_test_announce(data, (char *)bytes, cap),
                      cap == length + 1);
            ASSERT(pst_untouched_tail(bytes, cap, sizeof(bytes)));
            if (cap == length + 1)
                ASSERT(strcmp((char *)bytes, expected) == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

int test_plugin_store(void)
{
    int failures = 0;
    printf("\n=== Plugin store tests ===\n");
    failures += pst_case_install_valid();
    failures += pst_case_integrity_refusals();
    failures += pst_case_keys_refusals();
    failures += pst_case_strict_format();
    failures += pst_case_manifest_vocabulary();
    failures += pst_case_switch_rollback();
    failures += pst_case_attest_policy();
    failures += pst_case_attest_gate();
    failures += pst_case_attest_add_bad_signature();
    failures += pst_case_attest_wrong_builders();
    failures += pst_case_attest_rollback_accept();
    failures += pst_case_attest_cli();
    failures += pst_case_conditional_rollback();
    failures += pst_case_interrupted_swap();
    failures += pst_case_atomic_link_failure();
    failures += pst_case_rollback_refusals();
    failures += pst_case_post_install_tamper();
    failures += pst_case_insecure_keys();
    failures += pst_case_insecure_dirs();
    failures += pst_case_store_symlinks();
    failures += pst_case_republish_broken();
    failures += pst_case_keys_file_forms();
    failures += pst_case_revoked_key();
    failures += pst_case_permission_update();
    failures += pst_case_permission_update_revoked();
    failures += pst_case_legacy_generation();
    failures += pst_case_tampered_last_good();
    failures += pst_case_input_limits();
    failures += pst_case_commands();
    failures += pst_case_slot_states_readable();
    failures += pst_case_slot_states_corrupt();
    failures += pst_case_slot_states_unreadable();
    failures += pst_case_readdir_failure();
    failures += pst_case_generation_count_without_materialization();
    failures += pst_case_status_states();
    failures += pst_case_pack_roundtrip();
    failures += pst_case_pack_deterministic();
    failures += pst_case_pack_tampered_exe();
    failures += pst_case_pack_key_refusals();
    failures += pst_case_keygen();
    failures += pst_case_pack_field_mutation();
    failures += pst_case_pack_commands();
    failures += pst_case_pack_next_escaping();
#if !defined(_WIN32)
    failures += pst_case_concurrent_switch();
    failures += pst_case_lock_exclusion();
    failures += pst_case_slow_holds();
    failures += pst_case_gate_owner();
    failures += pst_case_lock_fairness();
    failures += pst_case_lock_clock_jump();
    failures += pst_case_lock_slow_poll();
#if defined(__linux__)
    failures += pst_case_stopped_waiter_parent_death();
    failures += pst_case_supervisor_parent_death();
#endif
    failures += pst_case_lock_budget();
    failures += pst_case_lock_gate_leftover();
    failures += pst_case_threaded_install();
    failures += pst_case_unique_names();
#endif
    failures += pst_case_crashed_install();
    failures += pst_case_resolve_generation();
    failures += pst_case_run_status_text();
    failures += pst_case_registered();
    failures += plugin_dev_cases();
    failures += pst_case_manifest_buffers(0);
    failures += pst_case_manifest_buffers((1u << 11) - 1u);
    failures += pst_case_announce_buffers(false);
    failures += pst_case_announce_buffers(true);
    return failures;
}
