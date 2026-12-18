/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ACCEPTANCE BAR for dev.lane.new (tools/command/native_dev_lane.c).
 *
 * THE PROPERTY THIS GROUP EXISTS FOR: an agent worktree gets the proof's
 * vendored dependencies as independent inodes (st_nlink == 1, st_ino
 * differs from ROOT). A hardlink would bump the shared inode's ctime and
 * refuse every in-flight proof whose seal covered that file.
 *
 * The handler is called DIRECTLY after registry input validation, the same
 * way the CLI does. ROOT is the process cwd's git checkout, so each case
 * chdirs into a fixture repo for the call and restores cwd afterwards.
 */

#include "test/test_core.h"

#include "command/native_command.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "util/spawn.h"
#include "proof_dependencies.h"

#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DLN_PATH "dev.lane.new"

bool zcl_test_lane_exclude_absolute(const char *path);
bool zcl_test_lane_dependencies(const char *root, const char *lane);

#if !defined(_WIN32)
static bool dln_git(const char *dir, const char *const *args)
{
    const char *argv[32];
    size_t n = 0;
    char out[8192];
    argv[n++] = "git";
    if (dir && dir[0]) {
        argv[n++] = "-C";
        argv[n++] = dir;
    }
    for (size_t i = 0; args[i]; i++) {
        if (n + 1 >= sizeof(argv) / sizeof(argv[0]))
            return false;
        argv[n++] = args[i];
    }
    argv[n] = NULL;
    return zcl_spawn_capture(argv, out, sizeof(out), 30000) == 0;
}
#endif

static bool dln_write(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    size_t len;
    bool wrote;
    if (!f)
        return false;
    len = strlen(text);
    wrote = fwrite(text, 1, len, f) == len;
    return fclose(f) == 0 && wrote;
}

#if !defined(_WIN32)
static char dln_saved_home[PATH_MAX];

/* Point HOME at a fixture home with an .ssh folder; dln_restore_home undoes
 * it. The real ~/.ssh is never read. */
static bool dln_use_home(const char *home)
{
    const char *old = getenv("HOME");
    (void)snprintf(dln_saved_home, sizeof(dln_saved_home), "%s",
                   old ? old : "");
    return setenv("HOME", home, 1) == 0;
}

static void dln_restore_home(void)
{
    (void)setenv("HOME", dln_saved_home, 1);
}
#endif

static bool dln_mkdir_p(const char *path)
{
    char buf[1400];
    size_t len = path ? strlen(path) : 0;
    char *p;
    if (!len || len >= sizeof(buf))
        return false;
    memcpy(buf, path, len + 1);
    for (p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(buf, 0700) != 0 && errno != EEXIST)
                return false;
            *p = '/';
        }
    }
    return mkdir(buf, 0700) == 0 || errno == EEXIST;
}

static bool dln_write_dep(const char *root, const char *rel, const char *body)
{
    char path[1400], dir[1400], *slash;
    if ((size_t)snprintf(path, sizeof(path), "%s/%s", root, rel) >=
        sizeof(path))
        return false;
    (void)snprintf(dir, sizeof(dir), "%s", path);
    slash = strrchr(dir, '/');
    if (slash)
        *slash = '\0';
    return dln_mkdir_p(dir) && dln_write(path, body);
}

#if !defined(_WIN32)
static bool dln_commit(const char *dir, const char *message)
{
    const char *add[] = { "add", "-A", NULL };
    const char *commit[] = { "-c", "user.name=Z23 Test",
                             "-c", "user.email=z23-test@example.invalid",
                             "-c", "commit.gpgsign=false",
                             "commit", "-q", "-m", message, NULL };
    return dln_git(dir, add) && dln_git(dir, commit);
}
#endif

static const char *const dln_check_rels[] = {
    "vendor/sqlite3.c",
    "vendor/lib/libfoo.a",
    "vendor/include/foo.h",
    "vendor/tor/libtor.a",
    "vendor/tor/.provenance",
    "vendor/tor/Makefile",
    "vendor/tor/src/ext/ed25519/donna/libed25519_donna.a",
    "vendor/tor/src/ext/ed25519/ref10/libed25519_ref10.a",
    "vendor/tor/src/ext/keccak-tiny/libkeccak-tiny.a",
    "build/githooks/pre-push",
#if defined(__linux__)
    "build/hotswap/zcl_rollback_fixture_a.so",
    "build/hotswap/zcl_rollback_fixture_b.so",
#endif
#if !defined(_WIN32)
    "build/fixtures/rlc_child_v1",
    "build/fixtures/rlc_child_broken",
    "build/fixtures/otlp_startup_probe",
#endif
    NULL,
};

enum { DLN_EXPECTED = sizeof(dln_check_rels) / sizeof(dln_check_rels[0]) - 1 };

static bool dln_plant_deps(const char *root)
{
    for (size_t i = 0; dln_check_rels[i]; i++) {
        const char *rel = dln_check_rels[i];
        const char *content = strcmp(rel, "build/githooks/pre-push") == 0
            ? "#!/bin/sh\n" : "fake\n";
        if (!dln_write_dep(root, rel, content))
            return false;
    }
    return true;
}

#if !defined(_WIN32)
static bool dln_fixture(const char *root)
{
    const char *init[] = { "-c", "init.defaultBranch=main", "init", "-q",
                           root, NULL };
    if (!dln_git(NULL, init))
        return false;
    if (!dln_write_dep(root, "Makefile",
                       "install-hooks:\n"
                       "\t@chmod u+x build/githooks/pre-push\n"
                       "\t@git config core.hooksPath build/githooks\n"
                       "\t@printf 'installed\\n' > build/hooks-installed\n") ||
        !dln_write_dep(root, "seed.txt", "seed\n") ||
        !dln_commit(root, "base"))
        return false;
    return dln_plant_deps(root);
}

/* Counts the items shown in a "; "-joined list and reads its trailing
 * "; +N more not shown" marker. False when the marker is absent. */
static bool dln_tally(const char *text, int *shown, int *hidden)
{
    const char *marker = strstr(text, "; +");
    int n = 1;
    if (!marker || sscanf(marker + 3, "%d more not shown", hidden) != 1)
        return false;
    for (const char *p = text; p < marker; p++)
        if (p[0] == ';' && p[1] == ' ')
            n++;
    *shown = n;
    return true;
}

static const char *dln_str(const struct zcl_command_reply *reply,
                           const char *key)
{
    const struct json_value *v = json_get(&reply->data, key);
    return v && v->type == JSON_STR && json_get_str(v) ? json_get_str(v)
                                                      : "";
}

static int64_t dln_int(const struct zcl_command_reply *reply, const char *key)
{
    const struct json_value *v = json_get(&reply->data, key);
    return v && v->type == JSON_INT ? json_get_int(v) : -1;
}

static bool dln_bool(const struct zcl_command_reply *reply, const char *key)
{
    const struct json_value *v = json_get(&reply->data, key);
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static void dln_call(const char *root, struct json_value *input,
                     struct zcl_command_reply *reply)
{
    char saved[PATH_MAX];
    struct zcl_command_request request;
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(zcl_command_catalog(), DLN_PATH, NULL);
    char why[256];
    memset(&request, 0, sizeof(request));
    request.input = input;
    request.spec = spec;
    zcl_command_reply_init(reply, "zcl.lane_new.v1");
    if (spec &&
        !zcl_command_registry_input_validate(spec, input, why, sizeof(why))) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "INVALID_INPUT",
                               "validate", false, false, why, "");
        return;
    }
    if (!getcwd(saved, sizeof(saved)) || chdir(root) != 0) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "TEST_CHDIR",
                               "fixture", false, false,
                               "could not chdir into fixture ROOT", "");
        return;
    }
    zcl_native_handle_dev_lane_new(&request, reply);
    if (chdir(saved) != 0)
         TEST_DISCARD(chdir("/"));
}

static int test_dev_lane_table(void)
{
    int failures = 0;
    TEST("dependency table: land set within proof set and lane set") {
        size_t n, land = 0;
        const struct zcl_dep_row *rows = zcl_dep_rows(&n);
        ASSERT(n > 0);
        for (size_t i = 0; i < n; i++) {
            if (!(rows[i].consumers & ZCL_DEP_LAND))
                continue;
            land++;
            ASSERT(rows[i].consumers & ZCL_DEP_PROOF);
            ASSERT(rows[i].consumers & ZCL_DEP_LANE);
            ASSERT(!rows[i].optional);
        }
        ASSERT(land == 9);
        ASSERT(zcl_dep_find("vendor/tor/Makefile") != NULL);
        PASS();
    }

    TEST("lane new: every land-required row is materialized or refused") {
        char parent[512], root[600], lane[600], path[800];
        struct json_value input;
        struct zcl_command_reply reply;
        struct stat st;
        size_t n;
        const struct zcl_dep_row *rows = zcl_dep_rows(&n);

        test_make_tmpdir(parent, sizeof(parent), "dev_lane", "table");
        (void)snprintf(root, sizeof(root), "%s/root", parent);
        (void)snprintf(lane, sizeof(lane), "%s/lane", parent);
        ASSERT(dln_mkdir_p(root));
        ASSERT(dln_fixture(root));

        /* Each land row, absent from the primary, must refuse the lane by
         * name before anything is copied. */
        for (size_t i = 0; i < n; i++) {
            char hide[800], keep[800];
            if (!(rows[i].consumers & ZCL_DEP_LAND))
                continue;
            ASSERT((size_t)snprintf(hide, sizeof(hide), "%s/%s", root,
                                    rows[i].path) < sizeof(hide));
            ASSERT((size_t)snprintf(keep, sizeof(keep), "%s.held", hide) <
                   sizeof(keep));
            ASSERT(rename(hide, keep) == 0);
            json_init(&input);
            json_set_object(&input);
            (void)json_push_kv_str(&input, "path", lane);
            (void)json_push_kv_str(&input, "base", "HEAD");
            dln_call(root, &input, &reply);
            ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
            ASSERT(strstr(reply.error.code,
                          "lane.dependency_unavailable:") != NULL);
            ASSERT(strstr(reply.error.evidence, rows[i].path) != NULL ||
                   strstr(reply.error.code, rows[i].path) != NULL);
            zcl_command_reply_free(&reply);
            json_free(&input);
            ASSERT(rename(keep, hide) == 0);
        }

        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "path", lane);
        (void)json_push_kv_str(&input, "base", "HEAD");
        dln_call(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        for (size_t i = 0; i < n; i++) {
            if (!(rows[i].consumers & ZCL_DEP_LAND))
                continue;
            ASSERT((size_t)snprintf(path, sizeof(path), "%s/%s", lane,
                                    rows[i].path) < sizeof(path));
            ASSERT(lstat(path, &st) == 0);
        }
        zcl_command_reply_free(&reply);
        json_free(&input);
        {
            const char *rm[] = { "worktree", "remove", "--force", lane,
                                 NULL };
            (void)dln_git(root, rm);
        }
        PASS();
    }
_test_next:;
    return failures;
}
#endif

#if !defined(_WIN32)
static int dln_checker_freshness(void)
{
    int failures = 0;
    TEST("lane new: checker builds from lane source despite future-dated donor") {
        char parent[512], root[600], lane[600], path[800], out[512], text[32];
        struct json_value input;
        struct zcl_command_reply reply;
        test_make_tmpdir(parent, sizeof(parent), "dev_lane", "checker-source");
        (void)snprintf(root, sizeof(root), "%s/root", parent);
        (void)snprintf(lane, sizeof(lane), "%s/lane", parent);
        ASSERT(dln_mkdir_p(root) && dln_fixture(root));
        ASSERT(dln_write_dep(root, "Makefile", "install-hooks:\n\t@chmod u+x build/githooks/pre-push\n\t@git config core.hooksPath build/githooks\nbuild/bin/gen_capability_inventory: seed.txt\n\t@mkdir -p build/bin\n\t@cp seed.txt build/bin/gen_capability_inventory\n"));
        ASSERT(dln_write_dep(root, ".gitignore", "build/\nvendor/\n") && dln_write_dep(root, "seed.txt", "lane-B\n") && dln_commit(root, "lane B"));
        (void)snprintf(path, sizeof(path), "%s/build/bin/gen_capability_inventory", root);
        ASSERT(dln_write_dep(root, "build/bin/gen_capability_inventory", "donor-A\n"));
        struct timespec future[2] = {{2147483000, 0}, {2147483000, 0}};
        ASSERT(utimensat(AT_FDCWD, path, future, 0) == 0);
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "path", lane) && json_push_kv_str(&input, "base", "HEAD"));
        dln_call(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const char *argv[] = {"make", "-s", "-C", lane, "build/bin/gen_capability_inventory", NULL};
        ASSERT(zcl_spawn_capture(argv, out, sizeof(out), 30000) == 0);
        (void)snprintf(path, sizeof(path), "%s/build/bin/gen_capability_inventory", lane);
        FILE *f = fopen(path, "rb");
        ASSERT(f != NULL);
        size_t n = fread(text, 1, sizeof(text) - 1, f);
        ASSERT(!ferror(f) && fclose(f) == 0);
        text[n] = 0;
        ASSERT_STR_EQ(text, "lane-B\n");
        json_free(&input); zcl_command_reply_free(&reply);
        const char *rm[] = {"worktree", "remove", "--force", lane, NULL};
        (void)dln_git(root, rm);
        PASS();
    }
_test_next:;
    return failures;
}

#endif

static int dln_host_and_path_checks(void)
{
    int failures = 0;

    TEST("lane lease: Git absolute exclude paths are never prefixed") {
        ASSERT(zcl_test_lane_exclude_absolute("C:/repo/info/exclude"));
        ASSERT(zcl_test_lane_exclude_absolute("C:\\repo\\info\\exclude"));
        ASSERT(zcl_test_lane_exclude_absolute("\\\\host\\share\\info\\exclude"));
        ASSERT(zcl_test_lane_exclude_absolute("/repo/info/exclude"));
        ASSERT(!zcl_test_lane_exclude_absolute("C:info/exclude"));
        ASSERT(!zcl_test_lane_exclude_absolute(".git/info/exclude"));
        PASS();
    }

    TEST("lane: preflight and copy need only host fixtures") {
        char parent[512], root[600], lane[600], dst[800];
        struct stat st;
        test_make_tmpdir(parent, sizeof(parent), "dev_lane", "host");
        (void)snprintf(root, sizeof(root), "%s/root", parent);
        (void)snprintf(lane, sizeof(lane), "%s/lane", parent);
        ASSERT(dln_plant_deps(root) && dln_mkdir_p(lane));
        ASSERT(zcl_test_lane_dependencies(root, lane));
        (void)snprintf(dst, sizeof(dst), "%s/build/fixtures/rlc_child_v1", lane);
#if defined(_WIN32)
        ASSERT(stat(dst, &st) != 0 && errno == ENOENT);
#else
        ASSERT(stat(dst, &st) == 0);
#endif
        PASS();
    }

    TEST("lane: the leaf is registered with path and base") {
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(zcl_command_catalog(), DLN_PATH,
                                      NULL);
        ASSERT(spec != NULL);
        ASSERT(spec->input_keys &&
               strcmp(spec->input_keys, "path,base") == 0);
        PASS();
    }

#if !defined(_WIN32)
    TEST("lane new: reject linked parent before creating missing directories") {
        char parent[512], root[600], linkpath[600], lane[700], missing[700];
        struct json_value input;
        struct zcl_command_reply reply;
        struct stat st;
        test_make_tmpdir(parent, sizeof(parent), "dev_lane", "linked-parent");
        (void)snprintf(root, sizeof(root), "%s/root", parent);
        (void)snprintf(linkpath, sizeof(linkpath), "%s/link", parent);
        (void)snprintf(lane, sizeof(lane), "%s/missing/lane", linkpath);
        (void)snprintf(missing, sizeof(missing), "%s/missing", root);
        ASSERT(dln_mkdir_p(root) && dln_fixture(root));
        ASSERT(symlink(root, linkpath) == 0);
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "path", lane);
        (void)json_push_kv_str(&input, "base", "HEAD");
        dln_call(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "INVALID_PATH");
        ASSERT(lstat(missing, &st) != 0 && errno == ENOENT);
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    }

#endif
_test_next:;
    return failures;
}

int test_dev_lane(void);
int test_dev_lane(void)
{
    int failures = dln_host_and_path_checks();
#if !defined(_WIN32)
    failures += dln_checker_freshness();

    TEST("lane new: fresh path gets independent inodes and hooks") {
        char parent[512], root[600], lane[600], check[800], srcp[800];
        struct json_value input;
        struct zcl_command_reply reply;
        struct stat src, dst;
        size_t i;

        test_make_tmpdir(parent, sizeof(parent), "dev_lane", "fresh");
        (void)snprintf(root, sizeof(root), "%s/root", parent);
        (void)snprintf(lane, sizeof(lane), "%s/lane", parent);
        ASSERT(dln_mkdir_p(root));
        ASSERT(dln_fixture(root));

        (void)snprintf(check, sizeof(check), "%s/vendor/lib/alias.a", root);
        ASSERT(symlink("libfoo.a", check) == 0);
        (void)snprintf(srcp, sizeof(srcp), "%s/vendor/lib/libfoo.a", root);
        struct timespec times[2] = {{1600000000, 0}, {1600000001, 123456789}};
        ASSERT(chmod(srcp, 0640) == 0);
        ASSERT(utimensat(AT_FDCWD, srcp, times, 0) == 0);
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "path", lane);
        (void)json_push_kv_str(&input, "base", "HEAD");
        dln_call(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(dln_bool(&reply, "ok"));
        ASSERT_STR_EQ(dln_str(&reply, "path"), lane);
        ASSERT(strlen(dln_str(&reply, "head")) == 40);
        ASSERT(dln_int(&reply, "dependencies") == DLN_EXPECTED);
        ASSERT(dln_int(&reply, "libtor_links") == 1);
        ASSERT(dln_bool(&reply, "hooks_installed"));
        (void)snprintf(check, sizeof(check), "%s/vendor/lib/alias.a", lane);
        ASSERT(lstat(check, &dst) == -1 && errno == ENOENT);
        const char *const local_tools[] = {"z23-lint", "z23-fleet-observe", "gen_capability_inventory"};
        for (size_t j = 0; j < sizeof(local_tools) / sizeof(local_tools[0]); j++) {
            ASSERT((size_t)snprintf(check, sizeof(check), "%s/build/bin/%s", lane, local_tools[j]) < sizeof(check));
            ASSERT(stat(check, &dst) != 0 && errno == ENOENT);
        }


        for (i = 0; dln_check_rels[i]; i++) {
            ASSERT((size_t)snprintf(srcp, sizeof(srcp), "%s/%s", root,
                                    dln_check_rels[i]) < sizeof(srcp));
            ASSERT((size_t)snprintf(check, sizeof(check), "%s/%s", lane,
                                    dln_check_rels[i]) < sizeof(check));
            ASSERT(stat(srcp, &src) == 0);
            ASSERT(stat(check, &dst) == 0);
            ASSERT(src.st_ino != dst.st_ino);
            ASSERT(dst.st_nlink == 1);
            if (strcmp(dln_check_rels[i], "vendor/lib/libfoo.a") == 0) {
                ASSERT((dst.st_mode & 0777) == 0640);
                ASSERT(src.st_mtime == dst.st_mtime);
                ASSERT(src.st_mtim.tv_nsec == dst.st_mtim.tv_nsec);
            }
        }
        (void)snprintf(check, sizeof(check), "%s/build/githooks", lane);
        ASSERT(stat(check, &dst) == 0);
        ASSERT(S_ISDIR(dst.st_mode));
        (void)snprintf(check, sizeof(check), "%s/build/hooks-installed", lane);
        ASSERT(stat(check, &dst) == 0);
        ASSERT(S_ISREG(dst.st_mode));
        (void)snprintf(check, sizeof(check), "%s/build/githooks/pre-push", lane);
        ASSERT(access(check, X_OK) == 0);
        const char *hooks[] = {"config", "--get", "--fixed-value",
                              "core.hooksPath", "build/githooks", NULL};
        ASSERT(dln_git(lane, hooks));

        zcl_command_reply_free(&reply);
        json_free(&input);
        {
            const char *rm[] = { "worktree", "remove", "--force", lane,
                                 NULL };
            (void)dln_git(root, rm);
        }
        PASS();
    }

    TEST("lane new: second call is idempotent and leaves mtimes") {
        char parent[512], root[600], lane[600], check[800];
        struct json_value input;
        struct zcl_command_reply reply;
        struct stat before[18], after;
        size_t i;

        test_make_tmpdir(parent, sizeof(parent), "dev_lane", "again");
        (void)snprintf(root, sizeof(root), "%s/root", parent);
        (void)snprintf(lane, sizeof(lane), "%s/lane", parent);
        ASSERT(dln_mkdir_p(root));
        ASSERT(dln_fixture(root));

        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "path", lane);
        (void)json_push_kv_str(&input, "base", "HEAD");
        dln_call(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(dln_int(&reply, "dependencies") == DLN_EXPECTED);
        zcl_command_reply_free(&reply);

        for (i = 0; dln_check_rels[i]; i++) {
            ASSERT((size_t)snprintf(check, sizeof(check), "%s/%s", lane,
                                    dln_check_rels[i]) < sizeof(check));
            ASSERT(stat(check, &before[i]) == 0);
        }

        dln_call(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(dln_bool(&reply, "ok"));
        ASSERT(dln_int(&reply, "dependencies") == 0);
        ASSERT(dln_int(&reply, "libtor_links") == 1);
        for (i = 0; dln_check_rels[i]; i++) {
            ASSERT((size_t)snprintf(check, sizeof(check), "%s/%s", lane,
                                    dln_check_rels[i]) < sizeof(check));
            ASSERT(stat(check, &after) == 0);
            ASSERT(after.st_mtime == before[i].st_mtime);
            ASSERT(after.st_mtim.tv_nsec == before[i].st_mtim.tv_nsec);
        }
        zcl_command_reply_free(&reply);
        json_free(&input);
        {
            const char *rm[] = { "worktree", "remove", "--force", lane,
                                 NULL };
            (void)dln_git(root, rm);
        }
        PASS();
    }

    TEST("lane new: missing ROOT dependency refuses and copies nothing") {
        char parent[512], root[600], lane[600], missing[800], other[800];
        struct json_value input;
        struct zcl_command_reply reply;
        struct stat st, before;
        char libtor[800];

        test_make_tmpdir(parent, sizeof(parent), "dev_lane", "missing");
        (void)snprintf(root, sizeof(root), "%s/root", parent);
        (void)snprintf(lane, sizeof(lane), "%s/lane", parent);
        ASSERT(dln_mkdir_p(root));
        ASSERT(dln_fixture(root));
        (void)snprintf(libtor, sizeof(libtor), "%s/vendor/tor/libtor.a",
                       root);
        ASSERT(stat(libtor, &before) == 0);
        (void)snprintf(missing, sizeof(missing), "%s/vendor/lib", root);
        ASSERT(test_rm_rf_recursive(missing) == 0);

        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "path", lane);
        (void)json_push_kv_str(&input, "base", "HEAD");
        dln_call(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(strstr(reply.error.code,
                      "lane.dependency_unavailable:vendor/lib") != NULL);
        ASSERT(strstr(reply.error.message,
                      "lane.dependency_unavailable:vendor/lib") != NULL);

        (void)snprintf(other, sizeof(other), "%s/vendor/tor/libtor.a",
                       lane);
        ASSERT(stat(other, &st) != 0);
        (void)snprintf(other, sizeof(other), "%s/vendor/lib", lane);
        ASSERT(stat(other, &st) != 0);
        ASSERT(stat(libtor, &st) == 0);
        ASSERT(st.st_mtime == before.st_mtime);
        ASSERT(st.st_mtim.tv_nsec == before.st_mtim.tv_nsec);

        zcl_command_reply_free(&reply);
        ASSERT(symlink("tor", missing) == 0);
        dln_call(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(strstr(reply.error.code,
                      "lane.dependency_unavailable:vendor/lib") != NULL);
        ASSERT(lstat(other, &st) != 0 && errno == ENOENT);
        zcl_command_reply_free(&reply);
        json_free(&input);
        {
            const char *rm[] = { "worktree", "remove", "--force", lane,
                                 NULL };
            (void)dln_git(root, rm);
        }
        PASS();
    }

    TEST("lane new: several missing dependencies are all named once") {
        char parent[512], root[600], lane[600], victim[800];
        static const char *const gone[] = {
            "vendor/tor/libtor.a", "build/githooks", "build/fixtures/rlc_child_v1",
        };
        static const char *const fixes[] = {
            "make tor-full", "make install-hooks",
            ("make build/fixtures/rlc_child_v1 build/fixtures/rlc_child_broken "
             "build/fixtures/otlp_startup_probe"),
        };
        struct json_value input;
        struct zcl_command_reply reply;
        struct stat st;

        test_make_tmpdir(parent, sizeof(parent), "dev_lane", "several");
        (void)snprintf(root, sizeof(root), "%s/root", parent);
        (void)snprintf(lane, sizeof(lane), "%s/lane", parent);
        ASSERT(dln_mkdir_p(root));
        ASSERT(dln_fixture(root));
        for (size_t i = 0; i < 3; i++) {
            (void)snprintf(victim, sizeof(victim), "%s/%s", root, gone[i]);
            ASSERT(test_rm_rf_recursive(victim) == 0);
        }

        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "path", lane);
        (void)json_push_kv_str(&input, "base", "HEAD");
        dln_call(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(strstr(reply.error.code,
                      "lane.dependency_unavailable:vendor/tor/libtor.a") !=
               NULL);
        ASSERT(strstr(reply.error.message, "2 more missing") != NULL);
        for (size_t i = 0; i < 3; i++) {
            ASSERT(strstr(reply.error.evidence, gone[i]) != NULL);
            ASSERT(strstr(reply.error.next_action, fixes[i]) != NULL);
        }
        (void)snprintf(victim, sizeof(victim), "%s/vendor/sqlite3.c", lane);
        ASSERT(stat(victim, &st) != 0);

        zcl_command_reply_free(&reply);
        json_free(&input);
        {
            const char *rm[] = { "worktree", "remove", "--force", lane,
                                 NULL };
            (void)dln_git(root, rm);
        }
        PASS();
    }

    TEST("lane new: overflowing lists report distinct hidden counts") {
        char parent[512], root[600], lane[600], victim[800];
        struct json_value input;
        struct zcl_command_reply reply;
        struct stat st;
        int shown, hidden;
        const char *vend;

        test_make_tmpdir(parent, sizeof(parent), "dev_lane", "allgone");
        (void)snprintf(root, sizeof(root), "%s/root", parent);
        (void)snprintf(lane, sizeof(lane), "%s/lane", parent);
        ASSERT(dln_mkdir_p(root));
        ASSERT(dln_fixture(root));
        (void)snprintf(victim, sizeof(victim), "%s/vendor", root);
        ASSERT(test_rm_rf_recursive(victim) == 0);
        (void)snprintf(victim, sizeof(victim), "%s/build", root);
        ASSERT(test_rm_rf_recursive(victim) == 0);

        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "path", lane);
        (void)json_push_kv_str(&input, "base", "HEAD");
        dln_call(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(strlen(reply.error.evidence) <= 255);
        ASSERT(strlen(reply.error.next_action) <= 255);
        ASSERT(dln_tally(reply.error.evidence, &shown, &hidden));
        ASSERT(hidden > 0 && shown + hidden == DLN_EXPECTED);
        ASSERT(!strstr(reply.error.next_action, "; +"));
        ASSERT(strstr(reply.error.next_action, "make tor-full") != NULL);
        ASSERT(strstr(reply.error.next_action, "make install-hooks") != NULL);
#if defined(__linux__)
        ASSERT(strstr(reply.error.next_action, "make test_parallel") != NULL);
#else
        ASSERT(strstr(reply.error.next_action, "make test_parallel") == NULL);
#endif
        ASSERT(strstr(reply.error.next_action, "make build/fixtures/rlc_child_v1") != NULL);
        vend = strstr(reply.error.next_action, "make vendor");
        ASSERT(vend != NULL);
        ASSERT(strstr(vend + 1, "make vendor") == NULL);
        (void)snprintf(victim, sizeof(victim), "%s/build", lane);
        ASSERT(stat(victim, &st) != 0);
        (void)snprintf(victim, sizeof(victim), "%s/vendor", lane);
        ASSERT(stat(victim, &st) != 0);

        zcl_command_reply_free(&reply);
        json_free(&input);
        {
            const char *rm[] = { "worktree", "remove", "--force", lane,
                                 NULL };
            (void)dln_git(root, rm);
        }
        PASS();
    }

    TEST("lane new: lease, signing from allowed signers, lint report") {
        char parent[512], root[600], lane[600], lease[800], body[512];
        char home[600], pubp[700], allowed[700], pubtxt[256];
        struct json_value input;
        struct zcl_command_reply reply;
        FILE *f;
        size_t got;
        const char *blob = "AAAAC3NzaC1lZDI1NTE5AAAAIleaseTestKeyBlob0123456789";
        const char *g1[] = { "config", "--worktree", "--get", "--fixed-value",
                             "gpg.format", "ssh", NULL };
        const char *g3[] = { "config", "--worktree", "--get", "--fixed-value",
                             "commit.gpgsign", "true", NULL };
        const char *g2[] = { "config", "--worktree", "--get", "--fixed-value",
                             "user.signingkey", pubp, NULL };

        test_make_tmpdir(parent, sizeof(parent), "dev_lane", "lease");
        (void)snprintf(root, sizeof(root), "%s/root", parent);
        (void)snprintf(lane, sizeof(lane), "%s/lane", parent);
        (void)snprintf(home, sizeof(home), "%s/home", parent);
        (void)snprintf(lease, sizeof(lease), "%s/.lane-lease.json", lane);
        (void)snprintf(pubp, sizeof(pubp), "%s/.ssh/id_ed25519.pub", home);
        (void)snprintf(allowed, sizeof(allowed), "%s/.ssh/allowed", home);
        (void)snprintf(pubtxt, sizeof(pubtxt), "ssh-ed25519 %s fixture\n", blob);
        ASSERT(dln_mkdir_p(root));
        ASSERT(dln_fixture(root));
        { char sd[800]; (void)snprintf(sd, sizeof(sd), "%s/.ssh", home); ASSERT(dln_mkdir_p(sd)); }
        ASSERT(dln_write(pubp, pubtxt));
        {
            char row[400];
            (void)snprintf(row, sizeof(row), "fixture ssh-ed25519 %s\n", blob);
            ASSERT(dln_write(allowed, row));
        }
        {
            const char *cfg[] = { "config", "gpg.ssh.allowedsignersfile",
                                  allowed, NULL };
            ASSERT(dln_git(root, cfg));
        }
        ASSERT(setenv("BOARD_AGENT", "lease-test", 1) == 0);
        ASSERT(dln_use_home(home));

        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "path", lane);
        (void)json_push_kv_str(&input, "base", "HEAD");
        dln_call(root, &input, &reply);
        (void)unsetenv("BOARD_AGENT");
        dln_restore_home();
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(dln_str(&reply, "lease_path"), lease);
        ASSERT(dln_bool(&reply, "signing_configured"));
        ASSERT(!dln_bool(&reply, "precheck_lint_present"));
        f = fopen(lease, "r");
        ASSERT(f != NULL);
        got = fread(body, 1, sizeof(body) - 1, f);
        (void)fclose(f);
        body[got] = '\0';
        ASSERT(strstr(body, "\"owner\":\"lease-test\"") != NULL);
        ASSERT(strstr(body, "\"created\":") != NULL);
        ASSERT(strstr(body, "\"touched\":") != NULL);
        ASSERT(strstr(body, "\"ttl_seconds\":21600") != NULL);
        ASSERT(dln_git(lane, g1) && dln_git(lane, g2) && dln_git(lane, g3));
        {
            char out[256];
            const char *argv[] = { "git", "-C", lane, "status", "--porcelain",
                                   "--", ".lane-lease.json", NULL };
            ASSERT(zcl_spawn_capture(argv, out, sizeof(out), 30000) == 0);
            ASSERT(out[0] == '\0');
        }

        zcl_command_reply_free(&reply);
        json_free(&input);
        {
            const char *rm[] = { "worktree", "remove", "--force", lane,
                                 NULL };
            (void)dln_git(root, rm);
        }
        PASS();
    }

    TEST("lane new: key not in allowed signers sets nothing") {
        char parent[512], root[600], lane[600], home[600], pubp[700];
        char allowed[700];
        struct json_value input;
        struct zcl_command_reply reply;
        const char *g1[] = { "config", "--worktree", "--get",
                             "user.signingkey", NULL };

        test_make_tmpdir(parent, sizeof(parent), "dev_lane", "nosign");
        (void)snprintf(root, sizeof(root), "%s/root", parent);
        (void)snprintf(lane, sizeof(lane), "%s/lane", parent);
        (void)snprintf(home, sizeof(home), "%s/home", parent);
        (void)snprintf(pubp, sizeof(pubp), "%s/.ssh/id_ed25519.pub", home);
        (void)snprintf(allowed, sizeof(allowed), "%s/.ssh/allowed", home);
        ASSERT(dln_mkdir_p(root));
        ASSERT(dln_fixture(root));
        { char sd[800]; (void)snprintf(sd, sizeof(sd), "%s/.ssh", home); ASSERT(dln_mkdir_p(sd)); }
        ASSERT(dln_write(pubp, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIotherKeyBlob0123456789 x\n"));
        ASSERT(dln_write(allowed, "fixture ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIsomebodyElse9876543210\n"));
        {
            const char *cfg[] = { "config", "gpg.ssh.allowedsignersfile",
                                  allowed, NULL };
            ASSERT(dln_git(root, cfg));
        }
        ASSERT(dln_use_home(home));

        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "path", lane);
        (void)json_push_kv_str(&input, "base", "HEAD");
        dln_call(root, &input, &reply);
        dln_restore_home();
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(!dln_bool(&reply, "signing_configured"));
        ASSERT(strstr(dln_str(&reply, "signing_reason"), "allowed signers") != NULL);
        ASSERT(strlen(dln_str(&reply, "lease_path")) > 0);
        ASSERT(!dln_git(lane, g1));

        zcl_command_reply_free(&reply);
        json_free(&input);
        {
            const char *rm[] = { "worktree", "remove", "--force", lane,
                                 NULL };
            (void)dln_git(root, rm);
        }
        PASS();
    }

    TEST("lane new: unresolvable base refuses") {
        char parent[512], root[600], lane[600];
        struct json_value input;
        struct zcl_command_reply reply;
        struct stat st;

        test_make_tmpdir(parent, sizeof(parent), "dev_lane", "badbase");
        (void)snprintf(root, sizeof(root), "%s/root", parent);
        (void)snprintf(lane, sizeof(lane), "%s/lane", parent);
        ASSERT(dln_mkdir_p(root));
        ASSERT(dln_fixture(root));

        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "path", lane);
        (void)json_push_kv_str(&input, "base", "definitely-not-a-ref");
        dln_call(root, &input, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "lane.base_unresolved");
        ASSERT(stat(lane, &st) != 0);

        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    }
    failures += test_dev_lane_table();

_test_next:;
#endif
    if (failures == 0)
        printf("test_dev_lane: all passed\n");
    else
        printf("test_dev_lane: %d FAILED\n", failures);
    return failures;
}
