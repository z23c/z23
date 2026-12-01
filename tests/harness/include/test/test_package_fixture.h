/* Copyright 2026 Rhett Creighton.
 * Purpose: Publish and install one library package into an isolated fixture
 * datadir through the real zcode lifecycle, so a test can resolve it by
 * name afterwards. Publishing mirrors tests/harness/src/test_zcode_add.c: a
 * manifest over CAS chunks, a recipe, and a release signed by a fixture key
 * that never leaves this header. Installing is package_lifecycle_plan plus
 * package_lifecycle_commit, which runs the confined worker
 * build/bin/z23-package-verify-dev; a missing worker is a loud failure.
 * Include from exactly one translation unit. */
#ifndef ZCL_TEST_PACKAGE_FIXTURE_H
#define ZCL_TEST_PACKAGE_FIXTURE_H

#include "test/test_core.h"

#include "core/uint256.h"
#include "crypto/sha3.h"
#include "keys/key.h"
#include "keys/pubkey.h"
#include "services/package_lifecycle.h"
#include "vcs/package_install.h"
#include "vcs/package_manifest.h"
#include "vcs/package_recipe.h"
#include "vcs/package_release.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct tpf_file {
    const char *path;
    const char *content;
};

/* One installed fixture package: its name, 64-hex root and the absolute
 * install tree the lifecycle reports for it. */
#define TPF_INSTALL_DIR_MAX 1024u
struct tpf_installed {
    char name[VCS_PACKAGE_RELEASE_NAME_MAX + 1u];
    char root_hex[65];
    char install_dir[TPF_INSTALL_DIR_MAX];
};

static void tpf_hex(const uint8_t *in, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = digits[(in[i] >> 4) & 0xf];
        out[2 * i + 1] = digits[in[i] & 0xf];
    }
    out[2 * len] = '\0';
}

static bool tpf_mkdir_p(const char *path)
{
    char buf[4096];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(buf))
        return false;
    memcpy(buf, path, len + 1);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0700) != 0 && errno != EEXIST)
            return false;
        *p = '/';
    }
    return mkdir(buf, 0700) == 0 || errno == EEXIST;
}

static bool tpf_write_file(const char *path, const void *data, size_t len,
                           mode_t mode)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = len == 0 || fwrite(data, 1, len, f) == len;
    if (fclose(f) != 0)
        ok = false;
    if (ok && chmod(path, mode) != 0)
        ok = false;
    return ok;
}

static bool tpf_exists(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

static void tpf_rm_rf(const char *path)
{
    (void)test_rm_rf_recursive(path);
}

/* Store each fixture file as a CAS chunk and add it to the manifest. */
static bool tpf_publish_files(const char *zcode, const struct tpf_file *files,
                              size_t file_count,
                              struct vcs_package_manifest *m)
{
    for (size_t i = 0; i < file_count; i++) {
        size_t len = strlen(files[i].content);
        uint8_t hash[32];
        struct sha3_256_ctx c;
        sha3_256_init(&c);
        sha3_256_write(&c, (const uint8_t *)files[i].content, len);
        sha3_256_finalize(&c, hash);
        if (!vcs_package_manifest_add(m, files[i].path, VCS_PACKAGE_MODE_FILE,
                                      len, hash, 1))
            return false;
        char hex[65], cdir[4400], cpath[4500];
        tpf_hex(hash, 32, hex);
        snprintf(cdir, sizeof(cdir), "%s/cas/sha3/%.2s", zcode, hex);
        snprintf(cpath, sizeof(cpath), "%s/%s", cdir, hex);
        if (!tpf_mkdir_p(cdir) ||
            !tpf_write_file(cpath, files[i].content, len, 0600))
            return false;
    }
    return true;
}

/* Build and store the recipe (every .h is a public header, libc only). */
static bool tpf_publish_recipe(const char *zcode, const struct tpf_file *files,
                               size_t file_count, const char *header_path,
                               const char *source_path,
                               const char *test_path, const char *include_dir,
                               uint8_t recipe_root[32])
{
    struct vcs_package_recipe r;
    vcs_package_recipe_init(&r);
    bool ok = vcs_package_recipe_add_header(&r, header_path, NULL);
    for (size_t i = 0; i < file_count && ok; i++) {
        size_t path_len = strlen(files[i].path);
        if (strcmp(files[i].path, header_path) != 0 && path_len > 2u &&
            strcmp(files[i].path + path_len - 2u, ".h") == 0)
            ok = vcs_package_recipe_add_header(&r, files[i].path, NULL);
    }
    ok = ok &&
         vcs_package_recipe_add_source(&r, source_path, NULL) &&
         vcs_package_recipe_add_test_source(&r, test_path, NULL) &&
         vcs_package_recipe_add_include_dir(&r, include_dir, NULL) &&
         vcs_package_recipe_add_library(&r, VCS_PACKAGE_RECIPE_LIB_LIBC, NULL);
    vcs_package_recipe_set_test_limits(&r, 0, 60,
                                       UINT64_C(64) * 1024u * 1024u);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (ok)
        ok = vcs_package_recipe_root(&r, recipe_root) == VCS_PACKAGE_RECIPE_OK &&
             vcs_package_recipe_serialize(&r, &wire, &wire_len) ==
                 VCS_PACKAGE_RECIPE_OK;
    vcs_package_recipe_free(&r);
    if (!ok)
        return false;
    char hex[65], path[4500];
    tpf_hex(recipe_root, 32, hex);
    snprintf(path, sizeof(path), "%s/recipes/%s", zcode, hex);
    ok = tpf_write_file(path, wire, wire_len, 0600);
    free(wire);
    return ok;
}

/* Sign the release over its id with the fixture key and store it. */
static bool tpf_publish_release(const char *zcode, const char *name,
                                const char *semver, const uint8_t root[32],
                                const uint8_t recipe_root[32])
{
    struct privkey sk;
    struct pubkey pk;
    memset(sk.vch, 0x11, 32);
    sk.fValid = true;
    sk.fCompressed = true;
    if (!privkey_get_pubkey(&sk, &pk))
        return false;
    struct vcs_package_release rel;
    memset(&rel, 0, sizeof(rel));
    rel.schema_version = VCS_PACKAGE_RELEASE_VERSION;
    snprintf(rel.name, sizeof(rel.name), "%s", name);
    snprintf(rel.semver, sizeof(rel.semver), "%s", semver);
    memcpy(rel.package_root, root, 32);
    memcpy(rel.publisher_pubkey, pk.vch, VCS_PACKAGE_RELEASE_PUBKEY_BYTES);
    rel.publisher_sequence = 1;
    snprintf(rel.reward_address, sizeof(rel.reward_address), "t1fixture");
    snprintf(rel.license, sizeof(rel.license), "MIT");
    memcpy(rel.recipe_root, recipe_root, 32);
    snprintf(rel.chain_id, sizeof(rel.chain_id), "zclassic-main");
    uint8_t id[VCS_PACKAGE_RELEASE_ID_BYTES];
    if (vcs_package_release_id(&rel, id) != VCS_PACKAGE_RELEASE_OK)
        return false;
    struct uint256 h;
    memcpy(h.data, id, 32);
    unsigned char compact[COMPACT_SIGNATURE_SIZE];
    if (!privkey_sign_compact(&sk, &h, compact))
        return false;
    memcpy(rel.signature, compact + 1, VCS_PACKAGE_RELEASE_SIGNATURE_BYTES);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_package_release_serialize(&rel, &wire, &wire_len) !=
        VCS_PACKAGE_RELEASE_OK)
        return false;
    char hex[65], path[4500];
    tpf_hex(id, 32, hex);
    snprintf(path, sizeof(path), "%s/releases/%s", zcode, hex);
    bool ok = tpf_write_file(path, wire, wire_len, 0600);
    free(wire);
    return ok;
}

/* Publish one dependency-free package under <datadir>/zcode: manifest, CAS
 * chunks, recipe and the signed release. Writes its 32-byte root. */
static bool tpf_publish(const char *datadir, const char *name,
                        const char *semver, const struct tpf_file *files,
                        size_t file_count, const char *header_path,
                        const char *source_path, const char *test_path,
                        const char *include_dir, uint8_t root_out[32])
{
    char zcode[2048], dir[4400], path[4500];
    snprintf(zcode, sizeof(zcode), "%s/zcode", datadir);
    const char *subs[] = { "manifests", "releases", "recipes", "cas/sha3" };
    for (size_t i = 0; i < 4; i++) {
        snprintf(dir, sizeof(dir), "%s/%s", zcode, subs[i]);
        if (!tpf_mkdir_p(dir))
            return false;
    }
    struct vcs_package_manifest m;
    vcs_package_manifest_init(&m);
    bool ok = tpf_publish_files(zcode, files, file_count, &m);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (ok)
        ok = vcs_package_manifest_root(&m, root_out) &&
             vcs_package_manifest_serialize(&m, &wire, &wire_len);
    vcs_package_manifest_free(&m);
    if (!ok)
        return false;
    char hex[65];
    tpf_hex(root_out, 32, hex);
    snprintf(path, sizeof(path), "%s/manifests/%s", zcode, hex);
    ok = tpf_write_file(path, wire, wire_len, 0600);
    free(wire);
    if (!ok)
        return false;
    uint8_t recipe_root[32];
    if (!tpf_publish_recipe(zcode, files, file_count, header_path, source_path,
                            test_path, include_dir, recipe_root))
        return false;
    return tpf_publish_release(zcode, name, semver, root_out, recipe_root);
}

/* Publish, then plan and commit through the real lifecycle at now_unix (the
 * caller passes the clock, so expiry is deterministic). On success `out`
 * names the installed package, its root and the install tree. A missing
 * build worker or a refused commit is reported loudly, then fails. */
static bool tpf_install(const char *datadir, const char *name,
                        const char *semver, int64_t now_unix,
                        const struct tpf_file *files, size_t file_count,
                        const char *header_path, const char *source_path,
                        const char *test_path, const char *include_dir,
                        struct tpf_installed *out)
{
    memset(out, 0, sizeof(*out));
    if (!tpf_exists("build/bin/z23-package-verify-dev")) {
        printf("  package fixture: build/bin/z23-package-verify-dev is missing "
               "(make dev-bin)... FAIL\n");
        return false;
    }
    uint8_t root[32];
    if (!tpf_publish(datadir, name, semver, files, file_count, header_path,
                     source_path, test_path, include_dir, root)) {
        printf("  package fixture: publishing %s failed... FAIL\n", name);
        return false;
    }
    struct package_lifecycle_plan_report plan;
    struct package_lifecycle_commit_report commit;
    struct zcl_result planned = package_lifecycle_plan(datadir, name, now_unix, &plan);
    struct zcl_result committed = planned.ok
        ? package_lifecycle_commit(datadir, plan.plan_id, now_unix + 1, &commit)
        : planned;
    if (!planned.ok || !committed.ok || !commit.installed) {
        printf("  package fixture: installing %s failed: %s%s%s%s\n", name,
               planned.ok ? "commit " : "plan ", planned.ok ? commit.rule : plan.rule,
               (planned.ok ? commit.detail[0] : plan.detail[0]) ? ": " : "",
               planned.ok ? commit.detail : plan.detail);
        return false;
    }
    struct package_lifecycle_programs programs;
    struct zcl_result read = package_lifecycle_installed_programs(datadir, root, &programs);
    if (!read.ok) {
        printf("  package fixture: install directory of %s unreadable: %s\n",
               name, read.message);
        return false;
    }
    snprintf(out->name, sizeof(out->name), "%s", name);
    tpf_hex(root, 32, out->root_hex);
    snprintf(out->install_dir, sizeof(out->install_dir), "%s",
             programs.install_dir);
    return true;
}

/* The fixture library: a tiny counter with one public header and a test. */
#define TPF_LICENSE "MIT License\n\nPermission is hereby granted...\n"
#define TPF_COUNT_NAME "fixture/labcount"
#define TPF_COUNT_H \
    "#pragma once\n" \
    "#include <stddef.h>\n" \
    "struct labcount { size_t n; };\n" \
    "void labcount_init(struct labcount *c);\n" \
    "size_t labcount_next(struct labcount *c);\n"
#define TPF_COUNT_C \
    "#include \"labcount/labcount.h\"\n" \
    "void labcount_init(struct labcount *c){ c->n = 0; }\n" \
    "size_t labcount_next(struct labcount *c){ return ++c->n; }\n"
#define TPF_COUNT_TEST \
    "#include \"labcount/labcount.h\"\n" \
    "int main(void){ struct labcount c; labcount_init(&c);\n" \
    "  return labcount_next(&c) == 1 && labcount_next(&c) == 2 ? 0 : 1; }\n"

/* Publish and install fixture/labcount 1.0.0 into `datadir`. */
static bool tpf_install_labcount(const char *datadir, int64_t now_unix,
                                 struct tpf_installed *out)
{
    const struct tpf_file files[] = {
        { "LICENSE", TPF_LICENSE },
        { "include/labcount/labcount.h", TPF_COUNT_H },
        { "src/labcount.c", TPF_COUNT_C },
        { "tests/test_labcount.c", TPF_COUNT_TEST },
    };
    return tpf_install(datadir, TPF_COUNT_NAME, "1.0.0", now_unix, files, 4,
                       "include/labcount/labcount.h", "src/labcount.c",
                       "tests/test_labcount.c", "include", out);
}

#endif /* ZCL_TEST_PACKAGE_FIXTURE_H */
