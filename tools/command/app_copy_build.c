/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the copy derivations app.build and app.run.copy share
 * (command/app_copy_build.h). */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "command/app_copy_build.h"
#include "command/native_command.h"
#include "command/app_image.h"
#include "command/native_app_compose.h"

#include "base/hex.h"
#include "json/json.h"
#include "platform/directory_compat.h"
#include "platform/path_compat.h"
#include "platform/temp_directory.h"
#include "services/package_lifecycle.h"
#include "services/package_resident.h"
#include "sha3/sha3.h"
#include "util/file_tree_ops.h"
#include "util/path_util.h"
#include "util/write_all.h"
#include "vcs/package_deps.h"
#include "vcs/package_manifest.h"
#include "vcs/package_prepare.h"
#include "vcs/package_recipe.h"
#include "vcs/package_release.h"
#include "vcs/package_store.h"
#include "vcs/vcs.h"
#include "vcs/vcs_manifest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define ACB_STORE "app_build"

static bool acb_absolute_valid(const char *path)
{
    if (!platform_path_is_absolute(path) || strnlen(path, APP_COPY_BUILD_PATH) == APP_COPY_BUILD_PATH)
        return false;
#if defined(_WIN32)
    if (!platform_path_drive_absolute(path)) return false;
    const char *part = path + 3;
    const char *separators = "/\\";
#else
    const char *part = path + 1;
    const char *separators = "/";
#endif
    for (; *part;) {
        size_t n = strcspn(part, separators);
        if (!n || (n == 1 && part[0] == '.') ||
            (n == 2 && part[0] == '.' && part[1] == '.')) return false;
        part += n;
        if (*part && !*++part) return false;
    }
    return true;
}

static bool acb_copy_valid(const char *copy, bool named)
{
    if (!copy || !copy[0]) return false;
    if (!named) return acb_absolute_valid(copy);
    return copy[0] != '.' && vcs_package_path_valid(copy) &&
        strlen(copy) <= ZCL_PACKAGE_ADOPT_NAME_MAX;
}

bool app_copy_build_dir(const char *datadir, const char *copy, char *out,
                        size_t cap, struct zcl_command_reply *reply)
{
    char raw[APP_COPY_BUILD_PATH];
    bool named = copy && !strchr(copy, '/');
#if defined(_WIN32)
    named = named && !strchr(copy, '\\');
#endif
    if (!acb_copy_valid(copy, named)) {
        zcl_package_copy_fail(reply, "BAD_COPY", false, "copy must be an "
                              "absolute directory or a copy name under "
                              "<datadir>/copies", copy ? copy : "");
        return false;
    }
    int n = named ? snprintf(raw, sizeof(raw), "%s/copies/%s", datadir, copy)
                  : snprintf(raw, sizeof(raw), "%s", copy);
    if (n <= 0 || (size_t)n >= sizeof(raw) ||
        platform_directory_probe_real(raw) != PLATFORM_DIRECTORY_PROBE_OK ||
        !platform_directory_canonical_real(raw, out, cap)) {
        zcl_package_copy_fail(reply, "COPY_MISSING", false,
                              "no such copy directory", raw);
        return false;
    }
    return true;
}

bool app_copy_build_has_root_makefile(const char *dir)
{
    if (!dir || !dir[0]) return false;
    struct platform_directory_list files = {0};
    if (!platform_directory_list_regular_sorted(dir, &files)) return false;
    bool found = false;
    for (size_t i = 0; i < files.count && !found; ++i)
        found = files.entries[i].name &&
                strcmp(files.entries[i].name, "Makefile") == 0;
    platform_directory_list_free(&files);
    return found;
}

bool app_copy_build_recipe_form(const struct vcs_package_recipe *recipe,
                                const char *release_name,
                                char program_out[VCS_PACKAGE_PATH_MAX],
                                uint8_t root_out[32])
{
    char resolved[VCS_PACKAGE_PATH_MAX];
    uint8_t root[32];
    if (!release_name) return false;
    const char *slash = strchr(release_name, '/');
    const char *short_name = slash ? slash + 1 : release_name;
    if (!recipe || !short_name[0] ||
        recipe->programs.count == 0 ||
        !vcs_package_recipe_program_output(recipe->programs.items[0],
                                           short_name, resolved,
                                           sizeof(resolved)) ||
        vcs_package_recipe_root(recipe, root) != VCS_PACKAGE_RECIPE_OK)
        return false;
    if (program_out)
        memcpy(program_out, resolved, strlen(resolved) + 1);
    if (root_out)
        memcpy(root_out, root, 32);
    return true;
}

/* The release or the verified receipt names the recipe. Receipt outputs
 * are sorted by destination, which can put another program ahead of main. */
bool app_copy_recipe_program(const char *datadir, const char *name,
    const uint8_t recipe_root[32], char program[VCS_PACKAGE_PATH_MAX])
{
    char dir[APP_COPY_BUILD_PATH], path[APP_COPY_BUILD_PATH], hex[65];
    zcl_hex_encode(recipe_root, 32, hex);
    if (!zcl_path_join(dir, sizeof(dir), datadir, "zcode/recipes") ||
        !zcl_path_join(path, sizeof(path), dir, hex))
        return false;
    size_t len = 0;
    uint8_t *wire = zcl_native_source_bundle_read(path, &len);
    struct vcs_package_recipe recipe;
    vcs_package_recipe_init(&recipe);
    uint8_t actual[32];
    bool ok = wire && vcs_package_recipe_parse(wire, len, &recipe) == VCS_PACKAGE_RECIPE_OK &&
        app_copy_build_recipe_form(&recipe, name, program, actual) &&
        !memcmp(actual, recipe_root, 32);
    free(wire);
    vcs_package_recipe_free(&recipe);
    return ok;
}

void app_copy_recipe_plan_id(const struct zcl_package_copy *copy,
    const uint8_t package_root[32], const uint8_t recipe_root[32],
    const uint8_t dependency_root[32], const char *program, uint8_t out[32])
{
    static const char domain[] = "zcl.app_build.recipe_plan.v2";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, copy->fork_version, 32);
    sha3_256_write(&sha, copy->selected_version, 32);
    sha3_256_write(&sha, package_root, 32);
    sha3_256_write(&sha, recipe_root, 32);
    sha3_256_write(&sha, dependency_root, 32);
    sha3_256_write(&sha, (const uint8_t *)program, strlen(program) + 1);
    sha3_256_finalize(&sha, out);
}

#if !defined(_WIN32)
int app_copy_installed_program(const char *datadir, const uint8_t root[32],
    struct package_resident_artifact *out, struct zcl_command_reply *reply)
{
    struct package_lifecycle_step step;
    bool installed = false;
    struct zcl_result r = package_lifecycle_installed_inspect(datadir, root, &step, &installed);
    if (!r.ok) {
        zcl_package_copy_fail(reply, "RECIPE_OPEN_REFUSED", false,
            "the kept install could not be inspected", r.message);
        return -1;
    }
    if (!installed) return 0;

    struct vcs_package_build_receipt *receipt =
        zcl_reply_alloc(reply, sizeof(*receipt), "app.copy.receipt");
    char program[VCS_PACKAGE_PATH_MAX];
    if (!receipt || !step.has_receipt ||
        !package_lifecycle_receipt_read(datadir, step.receipt_id, receipt).ok ||
        memcmp(root, receipt->package_root, 32) ||
        !app_copy_recipe_program(datadir, step.name, receipt->recipe_root, program)) {
        zcl_package_copy_fail(reply, "RECIPE_OPEN_REFUSED", false,
            "the installed receipt and recipe do not identify a primary program", step.name);
        return -1;
    }
    r = package_resident_artifact_read(datadir, root, step.receipt_id, program, out);
    if (!r.ok || memcmp(receipt->recipe_root, out->recipe_root, 32)) {
        zcl_package_copy_fail(reply, "RECIPE_OPEN_REFUSED", false,
            "the installed program did not verify against its receipt", r.ok ? program : r.message);
        return -1;
    }
    return 1;
}
#endif

/* The build mode of a tree vcs_package_prepare already accepted, read from
 * its own manifest and recipe exactly as zpb_build_mode reads the bundle
 * wires: an exact root "Makefile" manifest entry is the makefile form;
 * otherwise a recipe declaring buildable programs is the recipe form; a
 * tree with neither has no build form. */
static const char *acb_prepared_mode(const struct vcs_package_prepared *prepared)
{
    if (vcs_package_manifest_find(&prepared->manifest, "Makefile") != NULL)
        return "makefile";
    return app_copy_build_recipe_form(&prepared->recipe,
                                      prepared->release.name, NULL, NULL)
               ? "recipe" : "none";
}

static const char *acb_classify_dir(const char *dir,
    const struct vcs_package_prepare_options *options)
{
    static const uint8_t default_pubkey[33] = {
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb,
        0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
        0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28,
        0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    };
    struct vcs_package_prepare_options o = options ? *options :
        (struct vcs_package_prepare_options){.publisher_sequence = 1,
                                             .reward_address = ""};
    if (!options) memcpy(o.publisher_pubkey, default_pubkey, sizeof(default_pubkey));
    o.dir = dir;
    struct vcs_package_prepared prepared;
    vcs_package_prepared_init(&prepared);
    char detail[256];
    const char *mode = "none";
    if (vcs_package_prepare(&o, &prepared, detail, sizeof(detail)) ==
        VCS_PACKAGE_PREPARE_OK)
        mode = acb_prepared_mode(&prepared);
    vcs_package_prepared_free(&prepared);
    return mode;
}

const char *zcl_app_copy_build_classify_dir(const char *dir)
{
    return dir && dir[0] ? acb_classify_dir(dir, NULL) : "none";
}

#if !defined(_WIN32)

/* Cut the first segment of `rel` at its next '/' into `comp` and hand the
 * remainder back through `rest`: false when the segment is empty or does
 * not fit. */
static bool acb_segment(const char *rel, const char **rest,
                        char *comp, size_t cap)
{
    const char *slash = strchr(rel, '/');
    size_t n = slash ? (size_t)(slash - rel) : strlen(rel);
    if (!n || n >= cap) return false;
    memcpy(comp, rel, n);
    comp[n] = '\0';
    *rest = slash ? slash + 1 : rel + n;
    return true;
}

/* Walk `rel`'s directory components under the borrowed `root` through
 * `step` — each step returns the next directory's fd or -1, refusing a
 * symlinked or swapped component — leaving the leaf name in `comp`.
 * Returns the leaf's parent directory fd (the root itself when the leaf
 * sits directly under it), or -1 having closed every fd it opened; the
 * borrowed root is never closed, so a caller staging many leaves keeps
 * it live for the whole run. */
static int acb_walk_dirs(int root, const char *rel, char *comp, size_t cap,
                         int (*step)(int, const char *))
{
    const char *rest = rel;
    int dir = root;
    while (acb_segment(rel, &rest, comp, cap) && rest[0]) {
        int next = step(dir, comp);
        if (dir != root) (void)close(dir);
        if (next < 0) return -1;
        dir = next;
        rel = rest;
    }
    if (rest[0] || !comp[0]) {
        if (dir != root) (void)close(dir);
        return -1;
    }
    return dir;
}

/* One copy-side directory component, opened refusing a symlink. */
static int acb_open_component(int dir, const char *comp)
{
    return openat(dir, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

/* One scratch-side directory component: created for this staging run, then
 * opened refusing a symlink, so nothing pre-existing is adopted. */
static int acb_make_component(int dir, const char *comp)
{
    (void)mkdirat(dir, comp, 0700);
    return openat(dir, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

/* Open the tracked leaf `rel` under the pinned copy root: the walk refuses
 * a symlinked or swapped ancestor, the leaf open refuses a symlink, and
 * fstat must confirm a regular file. Returns its fd and mode, or -1; the
 * borrowed root stays open for the next leaf. */
static int acb_open_leaf(int root, const char *rel, mode_t *mode)
{
    struct stat st;
    char comp[VCS_PACKAGE_PATH_SEGMENT_MAX + 1u] = {0};
    int dir = acb_walk_dirs(root, rel, comp, sizeof(comp), acb_open_component);
    int fd = dir < 0 ? -1 : openat(dir, comp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (dir >= 0 && dir != root) (void)close(dir);
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (fd >= 0) (void)close(fd);
        return -1;
    }
    *mode = st.st_mode & 07777u;
    return fd;
}

/* Create the destination leaf of `rel` under the pinned scratch root: the
 * walk mkdirat-opens each parent refusing symlinks, and the leaf itself
 * is created exclusively, so nothing pre-existing is adopted or followed.
 * Returns its fd, or -1; the borrowed root stays open for the next leaf. */
static int acb_make_leaf(int root, const char *rel)
{
    char comp[VCS_PACKAGE_PATH_SEGMENT_MAX + 1u] = {0};
    int dir = acb_walk_dirs(root, rel, comp, sizeof(comp), acb_make_component);
    int fd = dir < 0 ? -1
        : openat(dir, comp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
                           O_CLOEXEC, 0600);
    if (dir >= 0 && dir != root) (void)close(dir);
    return fd;
}

/* Copy the open source leaf into the open destination leaf through a
 * bounded stack buffer, refusing a short read or write. */
static bool acb_copy_leaf(int in, int out)
{
    char buf[16384];
    for (;;) {
        ssize_t n = read(in, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n == 0;
        if (!zcl_write_all(out, buf, (size_t)n)) return false;
    }
}

/* Copy one tracked file `rel` between the pinned roots, mode preserved:
 * the source leaf is opened through an O_NOFOLLOW ancestor walk and
 * fstat-verified regular; the destination leaf is created exclusively. */
static bool acb_stage_one(int src_fd, int dst_fd, const char *rel)
{
    mode_t mode = 0;
    if (!rel || !rel[0]) return false;
    int in = acb_open_leaf(src_fd, rel, &mode);
    int out = in < 0 ? -1 : acb_make_leaf(dst_fd, rel);
    bool ok = out >= 0 && acb_copy_leaf(in, out) && fchmod(out, mode) == 0;
    if (in >= 0) (void)close(in);
    if (out >= 0) (void)close(out);
    return ok;
}

/* Stage the tracked worktree set — the same walk a save snapshots, so an
 * unrelated symlink or ignored file is skipped identically — into dst,
 * with both roots opened once and pinned for the whole run. */
static bool acb_stage_tracked(const char *src, const char *dst)
{
    struct vcs_manifest tracked;
    int src_fd = open(src, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int dst_fd = open(dst, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    bool ok = src_fd >= 0 && dst_fd >= 0;
    vcs_manifest_init(&tracked);
    ok = ok && vcs_manifest_build(src, NULL, &tracked);
    for (size_t i = 0; ok && i < tracked.count; i++)
        ok = acb_stage_one(src_fd, dst_fd, tracked.entries[i].path);
    vcs_manifest_free(&tracked);
    if (src_fd >= 0) (void)close(src_fd);
    if (dst_fd >= 0) (void)close(dst_fd);
    return ok;
}

#endif /* !_WIN32 */

const char *app_copy_build_copy_mode(const char *datadir,
                                     const char *copy_dir,
                                     const struct zcl_package_copy *copy,
                                     bool dirty)
{
    struct vcs_package_release release;
    uint8_t release_id[32];
    const char *mode = "none";
    struct vcs_package_prepare_options o = {
        .publisher_sequence = 1, .reward_address = "",
    };
    if (!datadir || !copy_dir || !copy ||
        zcl_package_copy_find_release(datadir, copy->parent_release, &release,
                                      release_id) != ZCL_PACKAGE_COPY_FOUND)
        return mode;
    o.chain_id = release.chain_id;
    memcpy(o.publisher_pubkey, release.publisher_pubkey,
           sizeof(o.publisher_pubkey));
    /* Classify the tree the share signs, never the live directory: the
     * signer materializes a clean copy's saved tree, and a save snapshots
     * a dirty copy's tracked set. Windows has no disposable scratch —
     * zcl_tree_remove refuses there, so one would leak — and it reads the
     * copy directory itself instead. */
#if defined(_WIN32)
    (void)dirty;
    mode = acb_classify_dir(copy_dir, &o);
#else
    {
        struct vcs_package_prepared prepared;
        char detail[256] = "";
        char scratch[PLATFORM_TEMP_PATH_MAX];
        vcs_package_prepared_init(&prepared);
        scratch[0] = '\0';
        if (platform_temp_directory_create("z23-form-", scratch,
                                           sizeof(scratch)) &&
            (dirty ? acb_stage_tracked(copy_dir, scratch)
                   : vcs_tree_materialize_readonly_disposable(
                         copy_dir, copy->selected_tree, scratch,
                         VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES, 0) ==
                         VCS_OK)) {
            o.dir = scratch;
            if (vcs_package_prepare(&o, &prepared, detail, sizeof(detail)) ==
                VCS_PACKAGE_PREPARE_OK)
                mode = acb_prepared_mode(&prepared);
        }
        if (scratch[0])
            (void)zcl_tree_remove(scratch);
        vcs_package_prepared_free(&prepared);
    }
#endif
    return mode;
}

bool app_copy_build_roots(const char *datadir, const char *copy_dir,
                          const struct zcl_package_copy *copy,
                          uint8_t package_root[32],
                          uint8_t dependency_root[32],
                          struct zcl_command_reply *reply)
{
    struct vcs_package_release release;
    uint8_t release_id[32];
    struct vcs_package_prepared prepared;
    char detail[256] = "";
    if (zcl_package_copy_find_release(datadir, copy->parent_release, &release,
                                      release_id) != ZCL_PACKAGE_COPY_FOUND) {
        zcl_package_copy_fail(reply, "RELEASE_UNKNOWN", false, "the release "
                              "this copy came from is not persisted in this "
                              "datadir", datadir);
        return false;
    }
    struct vcs_package_prepare_options o = {
        .dir = copy_dir, .publisher_sequence = 1, .reward_address = "",
        .chain_id = release.chain_id,
    };
    memcpy(o.publisher_pubkey, release.publisher_pubkey,
           sizeof(o.publisher_pubkey));
    vcs_package_prepared_init(&prepared);
    bool ok = vcs_package_prepare(&o, &prepared, detail, sizeof(detail)) ==
              VCS_PACKAGE_PREPARE_OK;
    if (ok) {
        memcpy(package_root, prepared.package_root, 32);
        app_image_dependency_root(&prepared.lock, dependency_root);
    } else {
        zcl_package_copy_fail(reply, "PACKAGE_INVALID", false, "the saved "
                              "copy does not prepare as a package", detail);
    }
    vcs_package_prepared_free(&prepared);
    return ok;
}

bool app_copy_build_store(const char *datadir, const uint8_t fork[32],
                          struct app_copy_build_store *out,
                          struct zcl_command_reply *reply)
{
    char store[APP_COPY_BUILD_PATH], hex[65], work[APP_COPY_BUILD_PATH];
    zcl_hex_encode(fork, 32, hex);
    bool ok = zcl_path_join(store, sizeof(store), datadir, ACB_STORE) &&
              zcl_path_join(work, sizeof(work), store, "work") &&
              zcl_path_join(out->work, sizeof(out->work), work, hex) &&
              zcl_path_join(out->images, sizeof(out->images), store,
                            "images") &&
              zcl_path_join(out->records, sizeof(out->records), store,
                            "records");
    if (!ok)
        zcl_package_copy_fail(reply, "PATH_TOO_LONG", false,
                              "The data directory path is too long to store "
                              "this build. Use a shorter data directory path.", datadir);
    return ok;
}

bool app_copy_build_keys(const char *datadir, const char *copy_dir,
                         struct app_copy_build_keys *out,
                         struct zcl_command_reply *reply)
{
    static const char *const names[] = {"package_root", "closure_root",
                                        "env_root", "dependency_root"};
    uint8_t *roots[] = {out->package_root, out->closure_root, out->env_root,
                        out->dependency_root};
    const char *kv[] = {"copy", copy_dir, "datadir", datadir};
    struct json_value in;
    struct zcl_command_reply plan;
    memset(out, 0, sizeof(*out));
    bool ok = zcl_app_inner_call_built("app.build", &in,
                                       zcl_app_input(&in, kv, 4), &plan);
    for (size_t i = 0; ok && i < 4; i++) {
        const char *hex = zcl_app_inner_str(&plan, names[i]);
        ok = hex && strlen(hex) == 64 && zcl_hex_decode(hex, roots[i], 32);
    }
    const struct json_value *hit = ok ? json_get(&plan.data, "cache_hit")
                                      : NULL;
    out->hit = hit && hit->type == JSON_BOOL && json_get_bool(hit);
    if (!ok && plan.status == ZCL_COMMAND_STATUS_PASSED)
        zcl_package_copy_fail(reply, "PLAN_INCOMPLETE", false, "app.build's "
                              "plan named no roots", copy_dir);
    else if (!ok)
        zcl_app_inner_fail(reply, &plan, false);
    zcl_command_reply_free(&plan);
    return ok;
}

/* Carrying a record is a new publication of its image claim. Recheck the
 * exact stored inode and digest before giving that claim a new source key. */
static bool acb_carry_image(const struct app_copy_build_store *store,
                            const struct app_image_build *rec)
{
    char hex[65], path[APP_COPY_BUILD_PATH];
    zcl_hex_encode(rec->image_sha3, 32, hex);
    if (!zcl_path_join(path, sizeof(path), store->images, hex)) return false;
    struct app_image_build captured = {0};
    struct zcl_result result = app_image_capture_executable(path, &captured, rec);
    return result.ok && !memcmp(captured.image_sha3, rec->image_sha3, 32);
}

static bool acb_carry_inputs(const struct app_copy_build_keys *from,
                              const struct app_copy_build_keys *to)
{
    return from->hit && !memcmp(from->closure_root, to->closure_root, 32) &&
        !memcmp(from->env_root, to->env_root, 32) &&
        !memcmp(from->dependency_root, to->dependency_root, 32);
}

bool app_copy_build_carry(const char *datadir, const uint8_t fork[32],
                          const struct app_copy_build_keys *from,
                          const struct app_copy_build_keys *to,
                          struct zcl_command_reply *reply)
{
    struct app_copy_build_store *store;
    struct app_image_build rec;
    bool hit = false;
    if (!acb_carry_inputs(from, to)) {
        zcl_package_copy_fail(reply, "NOT_CARRIED", false, "the copy had no "
                              "current build, or a build input changed",
                              datadir);
        return false;
    }
    store = zcl_reply_alloc(reply, sizeof(*store), "app_copy_build.carry");
    if (!store) {
        zcl_package_copy_fail(reply, "ALLOC", false, "build store paths",
                              datadir);
        return false;
    }
    if (!app_copy_build_store(datadir, fork, store, reply)) return false;
    struct zcl_result r = app_image_build_load(
        store->records, from->package_root, from->env_root,
        from->dependency_root, &rec, &hit);
    bool ok = r.ok && hit &&
              memcmp(rec.closure_root, to->closure_root, 32) == 0 &&
              acb_carry_image(store, &rec);
    if (!ok)
        zcl_package_copy_fail(reply, "RECORD_INVALID", false, "the build "
                              "record to carry is missing, names another "
                              "closure or has an unverified image", r.ok ? store->records : r.message);
    if (ok) {
        memcpy(rec.package_root, to->package_root, 32);
        memcpy(rec.dependency_root, to->dependency_root, 32);
        r = app_image_build_save(store->records, &rec, NULL, 0);
        if (!r.ok)
            zcl_package_copy_fail(reply, "RECORD_SAVE_FAILED", false, "the "
                                  "carried build record could not be saved",
                                  r.message);
        ok = r.ok;
    }
    return ok;
}
