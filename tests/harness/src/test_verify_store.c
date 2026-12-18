/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0.
 * Fixed-result verifier store: exact immutable observations or named refusal.
 * The same-UID fixture exists only in ZCL_TESTING and proves no production HIT. */
#define _XOPEN_SOURCE 700
#include "test/test_core.h"

#if defined(_WIN32)
int test_verify_store(void) { return 0; }
#else
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "crypto/ed25519.h"
#include "sha3/sha3.h"
#include "verify_attest.h"
#include "verify_store.h"
#include "test/verify_contract_fixture.h"

#include <fcntl.h>
#include <errno.h>
#include <ftw.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define VS_OBJ TEST_VC_OBJ
#define VS_KEY_ENV "ZCL_TEST_VERIFY_ATTEST_PUBKEY"

static const uint8_t vs_seed[32] = {0x31};
static const uint8_t vs_other_seed[32] = {0x42};

/* Build in place and never copy: vc borrows from itself. */
struct vs_fixture {
    char root[PATH_MAX], store[PATH_MAX], key_dir[PATH_MAX];
    char lock[PATH_MAX], key_root[PATH_MAX], pubfile[PATH_MAX];
    char pass_name[65], fail_name[65], forged_name[65];
    struct test_vc_fixture vc;
    struct zcl_verify_attest_expected expected;
    struct zcl_verify_attest_box_key box;
};

static bool vs_path(char out[PATH_MAX], const char *a, const char *b)
{
    int n = snprintf(out, PATH_MAX, "%s/%s", a, b);
    return n > 0 && n < PATH_MAX;
}

static bool vs_write(const char *path, const void *bytes, size_t len,
                     mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode);
    if (fd < 0) return false;
    const uint8_t *p = bytes;
    size_t at = 0;
    while (at < len) {
        ssize_t n = write(fd, p + at, len - at);
        if (n <= 0) { (void)close(fd); return false; }
        at += (size_t)n;
    }
    bool ok = fchmod(fd, mode) == 0;
    return close(fd) == 0 && ok;
}

static void vs_pub(const uint8_t seed[32], uint8_t pub[32])
{
    uint8_t secret[32];
    ed25519_keypair(pub, secret, seed);
}

static bool vs_write_pubkey(const char *path)
{
    uint8_t pub[32];
    char hex[66];
    vs_pub(vs_seed, pub);
    zcl_hex_encode(pub, 32, hex);
    hex[64] = '\n'; hex[65] = '\0';
    return vs_write(path, hex, 65, 0644);
}

/* store/, locks/ and the publication lock under the fixture root. */
static bool vs_layout(struct vs_fixture *f)
{
    char locks[PATH_MAX];
    return vs_path(f->store, f->root, "store") &&
           vs_path(locks, f->root, "locks") &&
           vs_path(f->lock, locks, "fixed_result.lock") &&
           vs_path(f->pubfile, f->key_root, "verifier.pub") &&
           mkdir(f->store, 0755) == 0 && mkdir(locks, 0755) == 0 &&
           vs_write(f->lock, "", 0, 0644);
}

/* The verifier-key loader checks every ancestor for writable-path attacks.
 * This host's checkout ancestors are group writable, so a pinned-key fixture
 * alone needs a private system-temp directory. */
bool test_vs_key_root_make(char *out)
{
    /* Kept in the system temp dir on purpose: the verifier accepts a test
     * key only when its parents are root-owned sticky (/tmp), and the
     * checkout's test-tmp sits under group-writable ancestors. */
    char key_temporary[] = "/tmp/z23-verify-store-key.XXXXXX";
    return mkdtemp(key_temporary) && realpath(key_temporary, out);
}

static bool vs_fixture_make(struct vs_fixture *f)
{
    memset(f, 0, sizeof(*f));
    char temporary[PATH_MAX];
    char *made = test_mkdtemp(temporary, sizeof(temporary), "z23-verify-store");
    if (!made || !realpath(made, f->root)) return false;
    if (!test_vs_key_root_make(f->key_root)) return false;
    if (!vs_layout(f)) return false;
    if (!test_vc_fixture_make(&f->vc, 'a')) return false;
    f->expected = f->vc.expected;
    char key[ZCL_VERIFY_ATTEST_STORE_KEY_HEX];
    zcl_verify_attest_store_key_hex(&f->expected.toolchain_id,
                                    &f->expected.argv_norm,
                                    &f->expected.recorded_cwd,
                                    f->expected.pp_sha3,
                                    f->expected.closure_sha3, key);
    if (!vs_path(f->key_dir, f->store, key) ||
        mkdir(f->key_dir, 0755) != 0) return false;
    if (!vs_write_pubkey(f->pubfile)) return false;
    f->box.known = true;
    return setenv(VS_KEY_ENV, f->pubfile, 1) == 0;
}

static bool vs_publish(const struct vs_fixture *f, const uint8_t seed[32],
                       int exit_code, char out_name[65])
{
    struct zcl_verify_attest_record record = test_vc_record(&f->vc, exit_code);
    uint8_t *bytes = NULL, hash[32];
    size_t len = 0;
    const char *why = NULL;
    if (!zcl_verify_attest_seal(&record, seed, &bytes, &len, &why))
        return false;
    zcl_sha3_256(bytes, len, hash);
    zcl_hex_encode(hash, sizeof(hash), out_name);
    char dir[PATH_MAX], path[PATH_MAX];
    bool ok = vs_path(dir, f->key_dir, out_name) && mkdir(dir, 0755) == 0 &&
              vs_path(path, dir, "attest.bin") && vs_write(path, bytes, len, 0644) &&
              vs_path(path, dir, "object.o") &&
              vs_write(path, VS_OBJ, sizeof(VS_OBJ) - 1u, 0644) &&
              vs_path(path, dir, "deps.d") &&
              vs_write(path, f->vc.dep, f->vc.dep_len, 0644) &&
              vs_path(path, dir, "stderr.bin") && vs_write(path, "", 0, 0644) &&
              vs_path(path, dir, "launch.bin") &&
              vs_write(path, f->vc.receipt_bytes, f->vc.receipt_len, 0644);
    free(bytes);
    return ok;
}

static bool vs_remove_observation(const struct vs_fixture *f,
                                  const char *name)
{
    char dir[PATH_MAX], path[PATH_MAX];
    if (!vs_path(dir, f->key_dir, name)) return false;
    const char *files[] = {"attest.bin", "object.o", "deps.d", "stderr.bin",
                           "launch.bin"};
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        if (!vs_path(path, dir, files[i])) return false;
        if (unlink(path) != 0 && errno != ENOENT) return false;
    }
    return rmdir(dir) == 0;
}

/* One stored child of an observation, saved whole so a test can replace
 * it and later put the exact bytes back. */
struct vs_saved {
    uint8_t *bytes;
    size_t len;
};

static bool vs_child_path(const struct vs_fixture *f, const char *name,
                          const char *child, char path[PATH_MAX])
{
    char dir[PATH_MAX];
    return vs_path(dir, f->key_dir, name) && vs_path(path, dir, child);
}

static bool vs_save(const struct vs_fixture *f, const char *name,
                    const char *child, struct vs_saved *s)
{
    char path[PATH_MAX];
    struct stat st;
    s->bytes = NULL;
    s->len = 0;
    if (!vs_child_path(f, name, child, path) || stat(path, &st) != 0)
        return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    /* One spare byte keeps an empty child a present buffer. */
    s->len = st.st_size > 0 ? (size_t)st.st_size : 0u;
    s->bytes = zcl_malloc(s->len + 1u, "verify store saved child");
    size_t at = 0;
    while (s->bytes && at < s->len) {
        ssize_t n = read(fd, s->bytes + at, s->len - at);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        at += (size_t)n;
    }
    bool ok = close(fd) == 0;
    if (!s->bytes || at != s->len) ok = false;
    if (!ok) {
        free(s->bytes);
        s->bytes = NULL;
    }
    return ok;
}

/* Remove whatever sits at path: a directory, link, FIFO or file. An
 * absent path is already gone. */
static bool vs_remove_any(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT;
    return S_ISDIR(st.st_mode) ? rmdir(path) == 0 : unlink(path) == 0;
}

/* The saved bytes again, as a fresh file linked once. */
static bool vs_put_back(const struct vs_fixture *f, const char *name,
                        const char *child, const struct vs_saved *s)
{
    char path[PATH_MAX];
    return vs_child_path(f, name, child, path) && vs_remove_any(path) &&
           vs_write(path, s->bytes, s->len, 0644);
}

enum vs_swap { VS_SWAP_DIR, VS_SWAP_FIFO, VS_SWAP_LINK };

/* Replace one stored child by something that is not a publisher-owned
 * regular file. */
static bool vs_swap(const struct vs_fixture *f, const char *name,
                    const char *child, enum vs_swap kind)
{
    char path[PATH_MAX];
    if (!vs_child_path(f, name, child, path) || !vs_remove_any(path))
        return false;
    if (kind == VS_SWAP_DIR) return mkdir(path, 0755) == 0;
    if (kind == VS_SWAP_FIFO) return mkfifo(path, 0644) == 0;
    return symlink(f->pubfile, path) == 0;
}

static int vs_remove_fixture_entry(const char *path, const struct stat *st,
                                   int type, struct FTW *walk)
{
    (void)st; (void)type; (void)walk;
    return remove(path);
}

static struct zcl_verify_store_result vs_lookup(const struct vs_fixture *f,
                                                bool allow_same_uid)
{
    struct zcl_verify_store_result r;
    zcl_verify_store_lookup_fixture(f->root, (unsigned)geteuid(),
                                     (unsigned)geteuid(),
                                     allow_same_uid, &f->expected,
                                     &f->vc.pins,
                                     &f->box, &r);
    return r;
}

static bool vs_reason(const struct zcl_verify_store_result *r,
                      enum zcl_verify_store_verdict verdict,
                      const char *reason)
{
    return r->verdict == verdict && r->reason &&
           strcmp(r->reason, reason) == 0;
}

static bool vs_expect(const struct vs_fixture *f, bool same_uid,
                      enum zcl_verify_store_verdict verdict,
                      const char *reason)
{
    struct zcl_verify_store_result r = vs_lookup(f, same_uid);
    bool ok = vs_reason(&r, verdict, reason);
    zcl_verify_store_result_release(&r);
    return ok;
}

/* A lookup that must HIT: the exact object bytes, under the lock. */
static bool vs_hit(const struct vs_fixture *f)
{
    struct zcl_verify_store_result r = vs_lookup(f, true);
    bool ok = r.verdict == ZCL_VERIFY_STORE_HIT && r.reason == NULL &&
              r.lock_fd >= 0 && r.object_len == sizeof(VS_OBJ) - 1u &&
              r.object && memcmp(r.object, VS_OBJ, r.object_len) == 0;
    if (!ok)
        fprintf(stderr, "expected a HIT, got %d %s\n", (int)r.verdict,
                r.reason ? r.reason : "(none)");
    zcl_verify_store_result_release(&r);
    return ok;
}

static int vs_test_artifacts(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: exact PASS bytes and unsafe artifact refusals") {
        struct zcl_verify_store_result r = vs_lookup(f, true);
        if (r.verdict != ZCL_VERIFY_STORE_HIT)
            fprintf(stderr, "verify store fixture cold: %s\n", r.reason);
        ASSERT(r.verdict == ZCL_VERIFY_STORE_HIT);
        ASSERT(r.lock_fd >= 0 && r.object_len == sizeof(VS_OBJ) - 1u);
        ASSERT(memcmp(r.object, VS_OBJ, r.object_len) == 0);
        ASSERT(strlen(r.store_key) == 64);
        ASSERT(strcmp(r.record_sha3, f->pass_name) == 0);
        zcl_verify_store_result_release(&r);
        ASSERT(vs_expect(f, false, ZCL_VERIFY_STORE_COLD,
                         "store_owner_same_uid"));
        zcl_verify_store_lookup_fixture(f->root, (unsigned)geteuid(), 0,
                                         true, &f->expected, &f->vc.pins,
                                         &f->box, &r);
        ASSERT(vs_reason(&r, ZCL_VERIFY_STORE_COLD, "store_path_unsafe"));
        zcl_verify_store_result_release(&r);

        char dir[PATH_MAX], path[PATH_MAX];
        ASSERT(vs_path(dir, f->key_dir, f->pass_name));
        ASSERT(vs_path(path, dir, "object.o"));
        ASSERT(unlink(path) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         "store_artifact_missing"));
        ASSERT(vs_write(path, VS_OBJ, sizeof(VS_OBJ) - 1u, 0644));
        ASSERT(unlink(path) == 0);
        ASSERT(mkfifo(path, 0644) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         "store_file_unsafe"));
        ASSERT(unlink(path) == 0);
        ASSERT(vs_write(path, VS_OBJ, sizeof(VS_OBJ) - 1u, 0644));
        ASSERT(unlink(path) == 0);
        ASSERT(symlink(f->pubfile, path) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         "store_file_unreadable"));
        ASSERT(unlink(path) == 0);
        ASSERT(vs_write(path, VS_OBJ, sizeof(VS_OBJ) - 1u, 0644));
        PASS();
    } _test_next:;
    return failures;
}

static bool vs_replace_receipt(const struct vs_fixture *f, const char *name,
                               const uint8_t *bytes, size_t len)
{
    char dir[PATH_MAX], path[PATH_MAX];
    return vs_path(dir, f->key_dir, name) &&
           vs_path(path, dir, "launch.bin") &&
           (unlink(path) == 0 || errno == ENOENT) &&
           (!bytes || vs_write(path, bytes, len, 0644));
}

static bool vs_expect_pins(const struct vs_fixture *f,
                           const struct zcl_fixed_result_v2_roots *pins,
                           const char *reason)
{
    struct zcl_verify_store_result r;
    zcl_verify_store_lookup_fixture(f->root, (unsigned)geteuid(),
                                    (unsigned)geteuid(), true, &f->expected,
                                    pins, &f->box, &r);
    bool ok = vs_reason(&r, ZCL_VERIFY_STORE_COLD, reason);
    zcl_verify_store_result_release(&r);
    return ok;
}

static int vs_test_receipts(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: a developer-published entry, a missing or foreign "
         "launch receipt, and unpinned receivers never HIT") {
        struct zcl_verify_store_result r;
        /* The publisher alone being the developer uid is enough. */
        zcl_verify_store_lookup_fixture(f->root, (unsigned)geteuid() + 1u,
                                         (unsigned)geteuid(),
                                         false, &f->expected, &f->vc.pins,
                                         &f->box, &r);
        ASSERT(vs_reason(&r, ZCL_VERIFY_STORE_COLD, "store_owner_same_uid"));
        zcl_verify_store_result_release(&r);
        /* Control: neither uid is the caller's, so it gets past custody. */
        zcl_verify_store_lookup_fixture(f->root, (unsigned)geteuid() + 1u,
                                         (unsigned)geteuid() + 2u,
                                         false, &f->expected, &f->vc.pins,
                                         &f->box, &r);
        ASSERT(vs_reason(&r, ZCL_VERIFY_STORE_COLD, "store_path_unsafe"));
        zcl_verify_store_result_release(&r);
        zcl_verify_store_lookup_fixture(f->root, (unsigned)geteuid(),
                                         (unsigned)geteuid() + 2u,
                                         false, &f->expected, &f->vc.pins,
                                         &f->box, &r);
        ASSERT(vs_reason(&r, ZCL_VERIFY_STORE_COLD, "store_owner_same_uid"));
        zcl_verify_store_result_release(&r);

        ASSERT(vs_replace_receipt(f, f->pass_name, NULL, 0));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         "store_artifact_missing"));
        /* A valid receipt for another launch: the record names the first. */
        struct test_vc_fixture other;
        ASSERT(test_vc_fixture_make(&other, 'a'));
        other.receipt.mount_namespace_ino += 1u;
        ASSERT(test_vc_receipt_reencode(&other, NULL));
        ASSERT(vs_replace_receipt(f, f->pass_name, other.receipt_bytes,
                                  other.receipt_len));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         ZCL_VERIFY_ATTEST_WHY_RECEIPT_MISMATCH));
        ASSERT(vs_replace_receipt(f, f->pass_name, f->vc.receipt_bytes,
                                  f->vc.receipt_len));
        r = vs_lookup(f, true);
        ASSERT(r.verdict == ZCL_VERIFY_STORE_HIT);
        zcl_verify_store_result_release(&r);

        struct zcl_fixed_result_v2_roots pins = f->vc.pins;
        pins.tree_checker[0] ^= 1u;
        ASSERT(vs_expect_pins(f, &pins, ZCL_FR_WHY_PIN_MISMATCH));
        ASSERT(vs_expect_pins(f, NULL, "store_pins_unqualified"));
        memset(pins.tree_checker, 0, sizeof(pins.tree_checker));
        ASSERT(vs_expect_pins(f, &pins, ZCL_FR_WHY_HASH_ZERO));
        PASS();
    } _test_next:;
    return failures;
}

static bool vs_pins_expect(const char *dir, unsigned dir_owner,
                           unsigned file_owner, const char *want)
{
    struct zcl_fixed_result_v2_roots got;
    const char *why = zcl_verify_store_pins_load_fixture(dir, dir_owner,
                                                         file_owner, &got);
    if (!why || strcmp(why, want) != 0) {
        fprintf(stderr, "pins load: %s, want %s\n", why ? why : "(ok)", want);
        return false;
    }
    return true;
}

static bool vs_pins_mode(const char *path, mode_t mode, const char *dir,
                         const char *want)
{
    unsigned me = (unsigned)geteuid();
    bool ok = chmod(path, mode) == 0 && vs_pins_expect(dir, me, me, want);
    return chmod(path, strcmp(path, dir) == 0 ? 0755 : 0444) == 0 && ok;
}

static int vs_test_pins_custody(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: the pins file loads only as an owned, nlink-1, "
         "mode-0444 regular file under an owned, unwritable directory") {
        char dir[PATH_MAX], pins[PATH_MAX], other[PATH_MAX];
        uint8_t bytes[2048];
        size_t len = 0;
        const char *why = NULL;
        unsigned me = (unsigned)geteuid();
        struct zcl_fixed_result_v2_roots got;
        ASSERT(vs_path(dir, f->root, "pins") && mkdir(dir, 0755) == 0);
        ASSERT(vs_path(pins, dir, "fixed_result.pins"));
        ASSERT(vs_path(other, dir, "fixed_result.pins.2"));
        ASSERT(vs_pins_expect(dir, me, me, "store_pins_missing"));
        ASSERT(zcl_fr_pins_encode(&f->vc.pins, bytes, sizeof(bytes), &len,
                                  &why));
        ASSERT(vs_write(pins, bytes, len, 0444));
        ASSERT(zcl_verify_store_pins_load_fixture(dir, me, me, &got) == NULL);
        ASSERT(memcmp(&got, &f->vc.pins, sizeof(got)) == 0);
        /* Owned by someone else: the file, then the directory. */
        ASSERT(vs_pins_expect(dir, me, me + 1u, "store_pins_unsafe"));
        ASSERT(vs_pins_expect(dir, me + 1u, me, "store_pins_path_unsafe"));
        ASSERT(vs_pins_mode(pins, 0644, dir, "store_pins_unsafe"));
        ASSERT(vs_pins_mode(pins, 0464, dir, "store_pins_unsafe"));
        ASSERT(vs_pins_mode(pins, 0446, dir, "store_pins_unsafe"));
        ASSERT(vs_pins_mode(dir, 0775, dir, "store_pins_path_unsafe"));
        ASSERT(vs_pins_mode(dir, 0757, dir, "store_pins_path_unsafe"));
        ASSERT(link(pins, other) == 0);
        ASSERT(vs_pins_expect(dir, me, me, "store_pins_unsafe"));
        ASSERT(unlink(pins) == 0 && symlink("fixed_result.pins.2", pins) == 0);
        ASSERT(vs_pins_expect(dir, me, me, "store_pins_unsafe"));
        ASSERT(unlink(pins) == 0 && rename(other, pins) == 0);
        ASSERT(zcl_verify_store_pins_load_fixture(dir, me, me, &got) == NULL);
        static const char v1[] = "z23verify.fixed_result.pins.v1\n"
                                 "strict_args_sha3=aa\n";
        ASSERT(unlink(pins) == 0 && vs_write(pins, v1, sizeof(v1) - 1u, 0444));
        ASSERT(vs_pins_expect(dir, me, me, ZCL_FR_WHY_V1_RETIRED));
        ASSERT(unlink(pins) == 0);
        ASSERT(vs_pins_expect(dir, me, me, "store_pins_missing"));
        /* Production takes no path: without an installed pins file it
         * refuses with a store_pins_ token, and never loads into NULL. */
        struct stat installed;
        if (lstat("/etc/z23verify/fixed_result.pins", &installed) != 0) {
            ASSERT(!zcl_verify_store_pins_load(&got, &why));
            ASSERT(why && strncmp(why, "store_pins_", 11) == 0);
        }
        ASSERT(!zcl_verify_store_pins_load(NULL, &why));
        ASSERT(why && strcmp(why, "store_pins_unqualified") == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* anchor/etc/z23verify/{store.policy,fixed_result.pins} beside the
 * fixture store moved to anchor/var/lib/z23verify: production's layout. */
struct vs_site {
    char anchor[PATH_MAX], etc[PATH_MAX], base[PATH_MAX];
    char policy[PATH_MAX], pins[PATH_MAX];
};

static bool vs_site_dirs(struct vs_site *s)
{
    char made[PATH_MAX], dir[PATH_MAX], lib[PATH_MAX];
    return test_mkdtemp(made, sizeof(made), "z23-verify-site") &&
           realpath(made, s->anchor) && chmod(s->anchor, 0755) == 0 &&
           vs_path(dir, s->anchor, "etc") && mkdir(dir, 0755) == 0 &&
           vs_path(s->etc, dir, "z23verify") && mkdir(s->etc, 0755) == 0 &&
           vs_path(dir, s->anchor, "var") && mkdir(dir, 0755) == 0 &&
           vs_path(lib, dir, "lib") && mkdir(lib, 0755) == 0 &&
           vs_path(s->base, lib, "z23verify");
}

static bool vs_site_make(struct vs_site *s, const struct vs_fixture *f)
{
    uint8_t bytes[2048];
    size_t len = 0;
    const char *why = NULL;
    memset(s, 0, sizeof(*s));
    return vs_site_dirs(s) && vs_path(s->policy, s->etc, "store.policy") &&
           vs_path(s->pins, s->etc, "fixed_result.pins") &&
           zcl_fr_pins_encode(&f->vc.pins, bytes, sizeof(bytes), &len, &why) &&
           vs_write(s->pins, bytes, len, 0444);
}

static bool vs_site_policy(const struct vs_site *s, unsigned signer,
                           unsigned publisher, mode_t mode)
{
    char text[96];
    int n = snprintf(text, sizeof(text),
                     "z23verify.store.v1\nsigner_uid=%u\npublisher_uid=%u\n",
                     signer, publisher);
    if (n <= 0 || (size_t)n >= sizeof(text)) return false;
    if (unlink(s->policy) != 0 && errno != ENOENT) return false;
    return vs_write(s->policy, text, (size_t)n, mode);
}

static bool vs_site_is(const struct vs_site *s, const struct vs_fixture *f,
                       bool same_uid, enum zcl_verify_store_verdict verdict,
                       const char *reason)
{
    struct zcl_verify_store_result r;
    zcl_verify_store_lookup_site_fixture(s->anchor, same_uid, &f->expected,
                                         &f->box, &r);
    bool ok = reason ? vs_reason(&r, verdict, reason)
                     : r.verdict == verdict &&
                       r.object_len == sizeof(VS_OBJ) - 1u;
    if (!ok)
        fprintf(stderr, "site lookup: %d %s\n", (int)r.verdict,
                r.reason ? r.reason : "(none)");
    zcl_verify_store_result_release(&r);
    return ok;
}

struct vs_rotate_pins {
    const struct vs_site *site;
    struct zcl_fixed_result_v2_roots pins;
    bool wrote;
};

static void vs_rotate_pins_after_scan(void *context)
{
    struct vs_rotate_pins *rotation = context;
    uint8_t bytes[2048];
    size_t len = 0;
    const char *why = NULL;
    char replacement[PATH_MAX];
    rotation->wrote = vs_path(replacement, rotation->site->etc,
                              "fixed_result.pins.next") &&
                      zcl_fr_pins_encode(&rotation->pins, bytes, sizeof(bytes),
                                         &len, &why) &&
                      vs_write(replacement, bytes, len, 0444) &&
                      rename(replacement, rotation->site->pins) == 0;
    zcl_verify_store_test_before_refresh(NULL, NULL);
}

static int vs_test_site(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: production's policy, custody, pins and store walk "
         "HIT under the waiver and refuse the developer uid without it") {
        static struct vs_site s;
        const unsigned me = (unsigned)geteuid();
        if (me == 0) { PASS(); goto _test_next; }
        ASSERT(vs_site_make(&s, f));
        ASSERT(rename(f->root, s.base) == 0);
        ASSERT(vs_site_is(&s, f, false, ZCL_VERIFY_STORE_COLD,
                          "store_policy_missing"));
        /* Positive: the exact production lookup, only the waiver set. */
        ASSERT(vs_site_policy(&s, me, me, 0444));
        ASSERT(vs_site_is(&s, f, true, ZCL_VERIFY_STORE_HIT, NULL));
        struct vs_rotate_pins rotation = { .site = &s, .pins = f->vc.pins };
        rotation.pins.source_content[0] ^= 1u;
        zcl_verify_store_test_before_refresh(vs_rotate_pins_after_scan,
                                              &rotation);
        ASSERT(vs_site_is(&s, f, true, ZCL_VERIFY_STORE_COLD,
                          "store_pins_changed"));
        ASSERT(rotation.wrote);
        ASSERT(unlink(s.pins) == 0);
        uint8_t original_pins[2048];
        size_t original_len = 0;
        const char *pins_why = NULL;
        ASSERT(zcl_fr_pins_encode(&f->vc.pins, original_pins,
                                   sizeof(original_pins), &original_len,
                                   &pins_why));
        ASSERT(vs_write(s.pins, original_pins, original_len, 0444));
        /* The same store without the waiver: signer and publisher are the
         * developer uid, then the publisher alone is. */
        ASSERT(vs_site_is(&s, f, false, ZCL_VERIFY_STORE_COLD,
                          "store_owner_same_uid"));
        ASSERT(vs_site_policy(&s, me + 1u, me, 0444));
        ASSERT(vs_site_is(&s, f, false, ZCL_VERIFY_STORE_COLD,
                          "store_owner_same_uid"));
        ASSERT(vs_site_is(&s, f, true, ZCL_VERIFY_STORE_HIT, NULL));
        /* The publisher is the site owner (root in production). */
        ASSERT(vs_site_policy(&s, me + 1u, 0u, 0444));
        ASSERT(vs_site_is(&s, f, true, ZCL_VERIFY_STORE_COLD,
                          "store_policy_malformed"));
        ASSERT(vs_site_policy(&s, me + 1u, me, 0644));
        ASSERT(vs_site_is(&s, f, true, ZCL_VERIFY_STORE_COLD,
                          "store_policy_unsafe"));
        ASSERT(vs_site_policy(&s, me + 1u, me, 0444));
        ASSERT(unlink(s.pins) == 0);
        ASSERT(vs_site_is(&s, f, true, ZCL_VERIFY_STORE_COLD,
                          "store_pins_missing"));
        ASSERT(chmod(s.etc, 0775) == 0);
        ASSERT(vs_site_is(&s, f, true, ZCL_VERIFY_STORE_COLD,
                          "store_policy_path_unsafe"));
        ASSERT(chmod(s.etc, 0755) == 0);
        ASSERT(rename(s.base, f->root) == 0);
        ASSERT(unlink(s.policy) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Production is hardwired to /etc and /var: without an installed policy
 * this host's lookup refuses before reading any store file. */
static int vs_test_production(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: the production lookup reads only root's /etc and "
         "/var paths") {
        struct stat st;
        struct zcl_verify_store_result r;
        if (lstat("/etc/z23verify/store.policy", &st) == 0) {
            PASS();
            goto _test_next;
        }
        zcl_verify_store_lookup(&f->expected, &f->box, &r);
        ASSERT(r.verdict == ZCL_VERIFY_STORE_COLD && r.reason &&
               strncmp(r.reason, "store_policy_", 13) == 0);
        zcl_verify_store_result_release(&r);
        PASS();
    } _test_next:;
    return failures;
}

static int vs_test_bounds(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: malformed expected key and unbounded children refuse") {
        struct zcl_verify_attest_expected oversized = f->expected;
        oversized.toolchain_id.len = ZCL_VERIFY_ATTEST_TOOLCHAIN_MAX + 1u;
        struct zcl_verify_store_result r;
        zcl_verify_store_lookup_fixture(f->root, (unsigned)geteuid(),
                                         (unsigned)geteuid(), true,
                                         &oversized, &f->vc.pins, &f->box,
                                         &r);
        ASSERT(vs_reason(&r, ZCL_VERIFY_STORE_COLD,
                         "store_expected_unqualified"));
        zcl_verify_store_result_release(&r);
        char unknown[PATH_MAX];
        for (unsigned i = 0; i < 97u; ++i) {
            char name[24];
            ASSERT(snprintf(name, sizeof(name), "unknown-%03u", i) > 0);
            ASSERT(vs_path(unknown, f->key_dir, name));
            ASSERT(vs_write(unknown, "", 0, 0644));
        }
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_BLOCK,
                         "store_scan_incomplete"));
        for (unsigned i = 0; i < 97u; ++i) {
            char name[24];
            ASSERT(snprintf(name, sizeof(name), "unknown-%03u", i) > 0);
            ASSERT(vs_path(unknown, f->key_dir, name));
            ASSERT(unlink(unknown) == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static bool vs_replace_pubkey(const struct vs_fixture *f,
                              const uint8_t seed[32])
{
    uint8_t pub[32];
    char hex[66];
    vs_pub(seed, pub);
    zcl_hex_encode(pub, 32, hex);
    hex[64] = '\n'; hex[65] = '\0';
    return unlink(f->pubfile) == 0 && vs_write(f->pubfile, hex, 65, 0644);
}

static int vs_test_signers(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: forged and stale keys, symlink key path") {
        ASSERT(vs_publish(f, vs_other_seed, 0, f->forged_name));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         "attest_signer_not_verifier"));
        ASSERT(vs_remove_observation(f, f->forged_name));
        ASSERT(vs_replace_pubkey(f, vs_other_seed));
        struct zcl_verify_store_result r = vs_lookup(f, true);
        ASSERT(vs_reason(&r, ZCL_VERIFY_STORE_COLD,
                         "attest_signer_not_verifier"));
        ASSERT(r.store_key[0] == '\0' && r.record_sha3[0] == '\0');
        zcl_verify_store_result_release(&r);
        ASSERT(vs_replace_pubkey(f, vs_seed));
        char alternate[PATH_MAX];
        ASSERT(vs_path(alternate, f->store, "saved-key"));
        ASSERT(rename(f->key_dir, alternate) == 0);
        ASSERT(symlink(alternate, f->key_dir) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         "store_key_unsafe"));
        ASSERT(unlink(f->key_dir) == 0);
        ASSERT(rename(alternate, f->key_dir) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Every child, each way it can stop being a publisher-owned regular file.
 * O_NONBLOCK makes the FIFO open return at once (it would otherwise wait
 * for a writer forever) and fstat refuses every kind before a byte is
 * read; the lost record alone leaves the scan incomplete. */
static int vs_test_entry_kinds(struct vs_fixture *f)
{
    static const char *const k_children[] = {"attest.bin", "object.o",
        "deps.d", "stderr.bin", "launch.bin"};
    static const enum zcl_verify_store_verdict k_verdict[] = {
        ZCL_VERIFY_STORE_BLOCK, ZCL_VERIFY_STORE_COLD,
        ZCL_VERIFY_STORE_COLD, ZCL_VERIFY_STORE_COLD,
        ZCL_VERIFY_STORE_COLD};
    static const char *const k_not_file[] = {"store_scan_incomplete",
        "store_file_unsafe", "store_file_unsafe", "store_file_unsafe",
        "store_file_unsafe"};
    static const char *const k_link[] = {"store_scan_incomplete",
        "store_file_unreadable", "store_file_unreadable",
        "store_file_unreadable", "store_file_unreadable"};
    int failures = 0;
    TEST("verify store: a directory, FIFO or symlink in place of any "
         "stored entry refuses without blocking") {
        for (size_t i = 0; i < sizeof(k_children) / sizeof(k_children[0]); ++i) {
            struct vs_saved saved;
            ASSERT(vs_save(f, f->pass_name, k_children[i], &saved));
            for (enum vs_swap kind = VS_SWAP_DIR; kind <= VS_SWAP_LINK; ++kind) {
                const char *why = kind == VS_SWAP_LINK ? k_link[i]
                                                       : k_not_file[i];
                ASSERT(vs_swap(f, f->pass_name, k_children[i], kind));
                ASSERT(vs_expect(f, true, k_verdict[i], why));
            }
            ASSERT(vs_put_back(f, f->pass_name, k_children[i], &saved));
            free(saved.bytes);
            ASSERT(vs_hit(f));
        }
        /* The observation directory refuses as a symlink, and the
         * publication lock as a FIFO. */
        char dir[PATH_MAX], aside[PATH_MAX];
        ASSERT(vs_path(dir, f->key_dir, f->pass_name));
        ASSERT(vs_path(aside, f->store, "saved-observation"));
        ASSERT(rename(dir, aside) == 0);
        ASSERT(symlink(aside, dir) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_BLOCK,
                         "store_scan_incomplete"));
        ASSERT(unlink(dir) == 0);
        ASSERT(rename(aside, dir) == 0);
        ASSERT(unlink(f->lock) == 0);
        ASSERT(mkfifo(f->lock, 0644) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         "store_lock_unsafe"));
        ASSERT(unlink(f->lock) == 0);
        ASSERT(vs_write(f->lock, "", 0, 0644));
        ASSERT(vs_hit(f));
        PASS();
    } _test_next:;
    return failures;
}

/* Content addressing and the signature are independent refusals. The
 * record's last byte is a signature byte, so one flipped bit keeps the
 * frame intact: under the old name the digest refuses it, and under its
 * true digest the signature still does. */
static int vs_test_tamper(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: one flipped bit or one cut byte in any stored "
         "entry refuses by content") {
        struct vs_saved saved;
        uint8_t hash[SHA3_256_OUTPUT_SIZE];
        char digest[65], dir[PATH_MAX], moved[PATH_MAX];
        const char *receipt_bound = ZCL_FR_WHY_RECEIPT_ARTIFACT;
        ASSERT(vs_save(f, f->pass_name, "attest.bin", &saved));
        saved.bytes[saved.len - 1u] ^= 1u;
        ASSERT(vs_put_back(f, f->pass_name, "attest.bin", &saved));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         "store_record_name_mismatch"));
        zcl_sha3_256(saved.bytes, saved.len, hash);
        zcl_hex_encode(hash, sizeof(hash), digest);
        ASSERT(vs_path(dir, f->key_dir, f->pass_name));
        ASSERT(vs_path(moved, f->key_dir, digest));
        ASSERT(rename(dir, moved) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         ZCL_VERIFY_ATTEST_WHY_SIGNATURE_INVALID));
        ASSERT(rename(moved, dir) == 0);
        saved.bytes[saved.len - 1u] ^= 1u;
        ASSERT(vs_put_back(f, f->pass_name, "attest.bin", &saved));
        free(saved.bytes);
        ASSERT(vs_hit(f));

        /* The launch receipt binds the object digest before admission. */
        size_t whole;
        ASSERT(vs_save(f, f->pass_name, "object.o", &saved));
        whole = saved.len;
        saved.bytes[saved.len / 2u] ^= 1u;
        ASSERT(vs_put_back(f, f->pass_name, "object.o", &saved));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD, receipt_bound));
        saved.bytes[whole / 2u] ^= 1u;
        saved.len -= 1u;
        ASSERT(vs_put_back(f, f->pass_name, "object.o", &saved));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD, receipt_bound));
        saved.len = whole;
        ASSERT(vs_put_back(f, f->pass_name, "object.o", &saved));
        free(saved.bytes);
        ASSERT(vs_hit(f));

        ASSERT(vs_save(f, f->pass_name, "deps.d", &saved));
        whole = saved.len;
        saved.bytes[saved.len / 2u] ^= 1u;
        ASSERT(vs_put_back(f, f->pass_name, "deps.d", &saved));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD, receipt_bound));
        saved.bytes[whole / 2u] ^= 1u;
        ASSERT(vs_put_back(f, f->pass_name, "deps.d", &saved));
        free(saved.bytes);
        ASSERT(vs_hit(f));

        /* stderr.bin is empty: one appended byte is its smallest change. */
        ASSERT(vs_save(f, f->pass_name, "stderr.bin", &saved));
        ASSERT(saved.len == 0);
        saved.bytes[0] = 'x';
        saved.len = 1u;
        ASSERT(vs_put_back(f, f->pass_name, "stderr.bin", &saved));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD, receipt_bound));
        saved.len = 0u;
        ASSERT(vs_put_back(f, f->pass_name, "stderr.bin", &saved));
        free(saved.bytes);
        ASSERT(vs_hit(f));

        /* launch.bin cut in half is a truncated frame. */
        ASSERT(vs_save(f, f->pass_name, "launch.bin", &saved));
        whole = saved.len;
        saved.len /= 2u;
        ASSERT(vs_put_back(f, f->pass_name, "launch.bin", &saved));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         ZCL_FR_WHY_TRUNCATED));
        saved.len = whole;
        ASSERT(vs_put_back(f, f->pass_name, "launch.bin", &saved));
        free(saved.bytes);
        ASSERT(vs_hit(f));
        PASS();
    } _test_next:;
    return failures;
}

/* Descriptors this process holds above stderr. A refusal must not change
 * the count; a HIT holds exactly one more until release. */
static long vs_open_fds(void)
{
    long count = 0;
    for (int fd = 3; fd < 1024; ++fd)
        if (fcntl(fd, F_GETFD) >= 0) ++count;
    return count;
}

static bool vs_zeroed(const uint8_t *bytes, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (bytes[i] != 0) return false;
    return true;
}

/* A refusal hands back nothing: no bytes, no lock, no key, and a reason. */
static bool vs_refused_clean(const struct zcl_verify_store_result *r)
{
    return r->verdict != ZCL_VERIFY_STORE_HIT && r->reason &&
           r->lock_fd == -1 && r->object == NULL && r->object_len == 0 &&
           r->depfile == NULL && r->depfile_len == 0 &&
           r->stderr_bytes == NULL && r->stderr_len == 0 &&
           vs_zeroed((const uint8_t *)r->store_key, sizeof(r->store_key)) &&
           vs_zeroed((const uint8_t *)r->record_sha3, sizeof(r->record_sha3)) &&
           vs_zeroed(r->verifier_pubkey, sizeof(r->verifier_pubkey));
}

/* One refused lookup: the named verdict, nothing handed back, and the
 * same descriptor count as before (`fds`). */
static bool vs_refusal_clean(const struct vs_fixture *f,
                             enum zcl_verify_store_verdict verdict,
                             const char *reason, long fds)
{
    struct zcl_verify_store_result r = vs_lookup(f, true);
    bool ok = vs_reason(&r, verdict, reason) && vs_refused_clean(&r);
    if (!ok)
        fprintf(stderr, "refusal: %d %s\n", (int)r.verdict,
                r.reason ? r.reason : "(none)");
    zcl_verify_store_result_release(&r);
    return ok && vs_open_fds() == fds && r.object == NULL && r.lock_fd == -1;
}

static int vs_test_identity(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: stale source, compiler, policy and relocated record") {
        struct zcl_fixed_result_v2_roots pins = f->vc.pins;
        pins.source_content[0] ^= 1u;
        ASSERT(vs_expect_pins(f, &pins, ZCL_FR_WHY_PIN_MISMATCH));
        pins = f->vc.pins;
        pins.policy[31] ^= 1u;
        ASSERT(vs_expect_pins(f, &pins, ZCL_FR_WHY_PIN_MISMATCH));
        pins = f->vc.pins;
        pins.tool_image[31] ^= 1u;
        ASSERT(vs_expect_pins(f, &pins, ZCL_FR_WHY_PIN_MISMATCH));

        /* Put the old record under the new key to force a binding check. */
        char key[65], moved[PATH_MAX];
        struct zcl_verify_attest_expected *e = &f->expected;
        f->vc.toolchain_id[ZCL_FR_TOOLCHAIN_LEN - 1u] ^= 1;
        zcl_verify_attest_store_key_hex(&e->toolchain_id, &e->argv_norm,
            &e->recorded_cwd, e->pp_sha3, e->closure_sha3, key);
        ASSERT(vs_path(moved, f->store, key));
        ASSERT(rename(f->key_dir, moved) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         ZCL_FR_WHY_RECEIPT_INPUT));
        ASSERT(rename(moved, f->key_dir) == 0);
        f->vc.toolchain_id[ZCL_FR_TOOLCHAIN_LEN - 1u] ^= 1;
        memset(e->pp_sha3, 0, sizeof(e->pp_sha3));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         "store_expected_unqualified"));
        f->expected = f->vc.expected;
        ASSERT(vs_hit(f));
        PASS();
    } _test_next:;
    return failures;
}

static void vs_revoke(void *context)
{
    struct vs_fixture *f = context;
    (void)unlink(f->pubfile);
}

static void vs_change_lock(void *context)
{
    struct vs_fixture *f = context;
    if (unlink(f->lock) == 0) (void)vs_write(f->lock, "", 0, 0644);
}

static void vs_cut_receipt(void *context)
{
    struct vs_fixture *f = context;
    char path[PATH_MAX];
    if (vs_child_path(f, f->pass_name, "launch.bin", path))
        if (truncate(path, (off_t)f->vc.receipt_len - 1) != 0) return;
}

static void vs_late_fail(void *context)
{
    struct vs_fixture *f = context;
    (void)vs_publish(f, vs_seed, 9, f->fail_name);
}

static bool vs_during_hit(struct vs_fixture *f, void (*change)(void *),
                          enum zcl_verify_store_verdict verdict,
                          const char *reason)
{
    zcl_verify_store_test_before_refresh(change, f);
    bool ok = vs_refusal_clean(f, verdict, reason, vs_open_fds());
    zcl_verify_store_test_before_refresh(NULL, NULL);
    return ok;
}

static int vs_test_revocation(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: withdrawn pin and bare PASS have no authority") {
        ASSERT(vs_during_hit(f, vs_revoke, ZCL_VERIFY_STORE_COLD,
                             ZCL_VERIFY_ATTEST_WHY_NO_VERIFIER_KEY));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         ZCL_VERIFY_ATTEST_WHY_NO_VERIFIER_KEY));
        ASSERT(vs_write_pubkey(f->pubfile));
        ASSERT(vs_hit(f));
        uint8_t text[] = "PASS";
        struct vs_saved original, claim = {text, sizeof(text) - 1u};
        ASSERT(vs_save(f, f->pass_name, "attest.bin", &original));
        ASSERT(vs_put_back(f, f->pass_name, "attest.bin", &claim));
        ASSERT(vs_refusal_clean(f, ZCL_VERIFY_STORE_COLD,
                                "store_record_name_mismatch", vs_open_fds()));
        ASSERT(vs_put_back(f, f->pass_name, "attest.bin", &original));
        free(original.bytes);
        ASSERT(vs_hit(f));
        PASS();
    } _test_next:;
    return failures;
}

static int vs_test_partial(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: detached lock or torn launch invalidates pending HIT") {
        ASSERT(vs_during_hit(f, vs_change_lock, ZCL_VERIFY_STORE_BLOCK,
                             "store_scan_changed"));
        ASSERT(vs_hit(f));
        ASSERT(vs_during_hit(f, vs_cut_receipt, ZCL_VERIFY_STORE_BLOCK,
                             "store_scan_changed"));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD, ZCL_FR_WHY_TRUNCATED));
        ASSERT(vs_replace_receipt(f, f->pass_name, f->vc.receipt_bytes,
                                  f->vc.receipt_len));
        ASSERT(vs_hit(f));
        PASS();
    } _test_next:;
    return failures;
}

static void vs_overwrite_receipt(void *context)
{
    struct vs_fixture *f = context;
    char path[PATH_MAX];
    if (!vs_child_path(f, f->pass_name, "launch.bin", path)) return;
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return;
    uint8_t byte = f->vc.receipt_bytes[0] ^ 1u;
    /* Force a distinct mtime even on a coarse filesystem clock. */
    const struct timespec times[2] = {{0, UTIME_OMIT}, {1, 0}};
    if (write(fd, &byte, 1) == 1) (void)futimens(fd, times);
    (void)close(fd);
}

static int vs_test_in_place(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: same-size overwrite after first check blocks HIT") {
        char path[PATH_MAX];
        struct stat before, after, key, current;
        ASSERT(vs_child_path(f, f->pass_name, "launch.bin", path));
        ASSERT(stat(path, &before) == 0 && stat(f->key_dir, &key) == 0);
        ASSERT(vs_during_hit(f, vs_overwrite_receipt, ZCL_VERIFY_STORE_BLOCK,
                             "store_scan_changed"));
        ASSERT(stat(path, &after) == 0 && stat(f->key_dir, &current) == 0);
        ASSERT(before.st_ino == after.st_ino && before.st_size == after.st_size &&
               after.st_mtime == 1);
        ASSERT(key.st_ino == current.st_ino && key.st_mtime == current.st_mtime &&
               key.st_ctime == current.st_ctime);
        ASSERT(vs_replace_receipt(f, f->pass_name, f->vc.receipt_bytes,
                                  f->vc.receipt_len));
        ASSERT(vs_hit(f));
        PASS();
    } _test_next:;
    return failures;
}

static bool vs_record_intact(const struct vs_fixture *f, const char *name)
{
    struct vs_saved saved;
    if (!vs_save(f, name, "attest.bin", &saved)) return false;
    uint8_t hash[32];
    char hex[65];
    zcl_sha3_256(saved.bytes, saved.len, hash);
    free(saved.bytes);
    zcl_hex_encode(hash, sizeof(hash), hex);
    return strcmp(name, hex) == 0;
}

static int vs_test_late_fail(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: late FAIL blocks pending PASS and both survive") {
        ASSERT(vs_during_hit(f, vs_late_fail, ZCL_VERIFY_STORE_BLOCK,
                             "store_scan_changed"));
        for (unsigned i = 0; i < 2; ++i) {
            ASSERT(vs_refusal_clean(f, ZCL_VERIFY_STORE_BLOCK,
                ZCL_VERIFY_ATTEST_WHY_ELIGIBLE_CONFLICT, vs_open_fds()));
            ASSERT(vs_record_intact(f, f->pass_name));
            ASSERT(vs_record_intact(f, f->fail_name));
        }
        ASSERT(vs_remove_observation(f, f->fail_name));
        ASSERT(vs_hit(f));
        PASS();
    } _test_next:;
    return failures;
}

static int vs_test_warm(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: warm signed receipt lookup with release") {
        struct timespec start, end;
        const unsigned runs = 128;
        ASSERT(vs_hit(f));
        ASSERT(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
        for (unsigned i = 0; i < runs; ++i) ASSERT(vs_hit(f));
        ASSERT(clock_gettime(CLOCK_MONOTONIC, &end) == 0);
        double us = (double)(end.tv_sec - start.tv_sec) * 1e6 +
                    (double)(end.tv_nsec - start.tv_nsec) / 1e3;
        fprintf(stderr, "verify_store warm: %.2f us/lookup (%u hits)\n",
                us / runs, runs);
        PASS();
    } _test_next:;
    return failures;
}

static int vs_test_fabric(struct vs_fixture *f)
{
    int failures = vs_test_identity(f);
    if (!failures) failures += vs_test_revocation(f);
    if (!failures) failures += vs_test_partial(f);
    if (!failures) failures += vs_test_in_place(f);
    if (!failures) failures += vs_test_late_fail(f);
    if (!failures) failures += vs_test_warm(f);
    return failures;
}

static long vs_tree_entries;

static int vs_count_entry(const char *path, const struct stat *st, int type,
                          struct FTW *walk)
{
    (void)path; (void)st; (void)type; (void)walk;
    ++vs_tree_entries;
    return 0;
}

/* Every file, directory and link under root, links not followed. */
static long vs_tree_count(const char *root)
{
    vs_tree_entries = 0;
    return nftw(root, vs_count_entry, 8, FTW_PHYS) == 0 ? vs_tree_entries
                                                        : -1;
}

/* A refusal must hand back nothing and hold nothing: the caller receives
 * a cleared result, the descriptor count is unchanged, and the reader
 * leaves the store exactly as it found it. */
static int vs_test_teardown(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: every refusal returns nothing held and leaves the "
         "store untouched") {
        char aside[PATH_MAX];
        struct zcl_verify_store_result r;
        long fds = vs_open_fds(), entries = vs_tree_count(f->root);
        ASSERT(entries > 0);
        /* A HIT holds exactly the publication lock, until release. */
        r = vs_lookup(f, true);
        ASSERT(r.verdict == ZCL_VERIFY_STORE_HIT);
        ASSERT(r.lock_fd >= 0);
        ASSERT_EQ(vs_open_fds(), fds + 1);
        zcl_verify_store_result_release(&r);
        ASSERT(r.lock_fd == -1);
        ASSERT(r.object == NULL && r.object_len == 0 && r.reason != NULL);
        ASSERT_EQ(vs_open_fds(), fds);
        /* Unqualified arguments refuse before anything is opened, and a
         * NULL result pointer is refused without being touched. */
        zcl_verify_store_lookup_fixture(f->root, (unsigned)geteuid(),
                                         (unsigned)geteuid(), true, NULL,
                                         &f->vc.pins, &f->box, &r);
        ASSERT(vs_reason(&r, ZCL_VERIFY_STORE_COLD,
                         "store_expected_unqualified"));
        ASSERT(vs_refused_clean(&r));
        zcl_verify_store_result_release(&r);
        zcl_verify_store_lookup_fixture(f->root, (unsigned)geteuid(),
                                         (unsigned)geteuid(), true,
                                         &f->expected, &f->vc.pins,
                                         &f->box, NULL);
        zcl_verify_store_lookup(&f->expected, &f->box, NULL);
        zcl_verify_store_result_release(NULL);
        ASSERT_EQ(vs_open_fds(), fds);
        /* An absent key leaves ENOENT in errno. The next lookup opens a
         * key it must refuse for its mode, and must not read that stale
         * ENOENT as an absent key. */
        ASSERT(vs_path(aside, f->store, "saved-key"));
        ASSERT(rename(f->key_dir, aside) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_COLD,
                         "attest_no_observation"));
        ASSERT(errno == ENOENT);
        ASSERT(rename(aside, f->key_dir) == 0);
        ASSERT(chmod(f->key_dir, 0775) == 0);
        errno = ENOENT; /* what the lookup above left behind */
        ASSERT(vs_refusal_clean(f, ZCL_VERIFY_STORE_COLD,
                                "store_key_unsafe", fds));
        ASSERT(chmod(f->key_dir, 0755) == 0);
        /* Refused entries hand back nothing either. */
        struct vs_saved saved;
        ASSERT(vs_save(f, f->pass_name, "object.o", &saved));
        ASSERT(vs_swap(f, f->pass_name, "object.o", VS_SWAP_FIFO));
        ASSERT(vs_refusal_clean(f, ZCL_VERIFY_STORE_COLD,
                                "store_file_unsafe", fds));
        ASSERT(vs_swap(f, f->pass_name, "object.o", VS_SWAP_LINK));
        ASSERT(vs_refusal_clean(f, ZCL_VERIFY_STORE_COLD,
                                "store_file_unreadable", fds));
        ASSERT(vs_put_back(f, f->pass_name, "object.o", &saved));
        free(saved.bytes);
        /* A lock held elsewhere: a BLOCK that holds nothing. */
        int lock_fd = open(f->lock, O_RDONLY | O_CLOEXEC);
        ASSERT(lock_fd >= 0);
        ASSERT(flock(lock_fd, LOCK_EX | LOCK_NB) == 0);
        ASSERT(vs_refusal_clean(f, ZCL_VERIFY_STORE_BLOCK,
                                "store_lock_unavailable", fds + 1));
        ASSERT(close(lock_fd) == 0);
        /* Nothing was created, removed or left behind. */
        ASSERT_EQ(vs_tree_count(f->root), entries);
        ASSERT_EQ(vs_open_fds(), fds);
        ASSERT(vs_hit(f));
        PASS();
    } _test_next:;
    return failures;
}

static bool vs_restore_pass_record(const struct vs_fixture *f,
                                   const char *path)
{
    struct zcl_verify_attest_record pass_record = test_vc_record(&f->vc, 0);
    uint8_t *bytes = NULL;
    size_t len = 0;
    const char *why = NULL;
    if (!zcl_verify_attest_seal(&pass_record, vs_seed, &bytes, &len, &why))
        return false;
    bool ok = vs_write(path, bytes, len, 0644);
    free(bytes);
    return ok;
}

static int vs_test_conflicts(struct vs_fixture *f)
{
    int failures = 0;
    TEST("verify store: lock, incomplete scan, conflict, signed FAIL") {
        char dir[PATH_MAX], path[PATH_MAX], attest_path[PATH_MAX];
        ASSERT(vs_path(dir, f->key_dir, f->pass_name));
        ASSERT(vs_path(path, dir, "object.o"));
        ASSERT(vs_path(attest_path, dir, "attest.bin"));
        int lock_fd = open(f->lock, O_RDONLY | O_CLOEXEC);
        ASSERT(lock_fd >= 0);
        ASSERT(flock(lock_fd, LOCK_EX | LOCK_NB) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_BLOCK,
                         "store_lock_unavailable"));
        ASSERT(vs_publish(f, vs_seed, 7, f->fail_name));
        ASSERT(flock(lock_fd, LOCK_UN) == 0);
        ASSERT(close(lock_fd) == 0);

        ASSERT(truncate(path, 8 * 1024 * 1024 + 1) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_BLOCK,
                         "store_scan_incomplete"));
        ASSERT(unlink(path) == 0);
        ASSERT(vs_write(path, VS_OBJ, sizeof(VS_OBJ) - 1u, 0644));
        ASSERT(unlink(attest_path) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_BLOCK,
                         "store_scan_incomplete"));
        ASSERT(vs_restore_pass_record(f, attest_path));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_BLOCK,
                         "attest_eligible_conflict"));
        ASSERT(unlink(path) == 0);
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_BLOCK,
                         "attest_eligible_conflict"));
        ASSERT(vs_remove_observation(f, f->pass_name));
        ASSERT(vs_expect(f, true, ZCL_VERIFY_STORE_BLOCK,
                         "attest_exit_nonzero"));
        PASS();
    } _test_next:;
    return failures;
}

int test_verify_store(void)
{
    int failures = 0;
    struct vs_fixture f = {0};
    TEST("verify store: fixture setup") {
        ASSERT(zcl_verify_attest_test_override_compiled());
        ASSERT(vs_fixture_make(&f));
        ASSERT(vs_publish(&f, vs_seed, 0, f.pass_name));
        PASS();
    } _test_next:;
    if (!failures) failures += vs_test_artifacts(&f);
    if (!failures) failures += vs_test_receipts(&f);
    if (!failures) failures += vs_test_pins_custody(&f);
    if (!failures) failures += vs_test_site(&f);
    if (!failures) failures += vs_test_production(&f);
    if (!failures) failures += vs_test_bounds(&f);
    if (!failures) failures += vs_test_signers(&f);
    if (!failures) failures += vs_test_entry_kinds(&f);
    if (!failures) failures += vs_test_tamper(&f);
    if (!failures) failures += vs_test_teardown(&f);
    if (!failures) failures += vs_test_fabric(&f);
    if (!failures) failures += vs_test_conflicts(&f);
    (void)unsetenv(VS_KEY_ENV);
    if (f.root[0])
        (void)nftw(f.root, vs_remove_fixture_entry, 8, FTW_DEPTH | FTW_PHYS);
    if (f.key_root[0])
        (void)nftw(f.key_root, vs_remove_fixture_entry, 8,
                   FTW_DEPTH | FTW_PHYS);
    return failures;
}
#endif
