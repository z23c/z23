/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Capture trusted compile recipes and resolve warm translation-unit hints. */
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__linux__) && !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 700
#endif
#include "dev_proof_warm_tu_index.h"
#include <string.h>

#if defined(__linux__)
#include <stdlib.h>
#include "base/hex.h"
#include "json/json.h"
#include "dev_proof_rootless_confinement.h"
#include "util/log_json.h"
#include "util/spawn.h"
#include "sha3/sha3.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#if !defined(_WIN32)
#include <pthread.h>
#include <sys/file.h>
#endif
#include <sys/stat.h>
#include <unistd.h>

#define HINT_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#define HINT_NAME_SIZE 70

static bool hint_name(const uint8_t build[32], const char *output,
                      char name[HINT_NAME_SIZE])
{
    char absolute[PATH_MAX];
    if (!build || !output || !*output || output[0] == '/') return false;
    size_t len = strnlen(output, sizeof(absolute) - 1);
    if (len >= sizeof(absolute) - 1) return false;
    absolute[0] = '/';
    memcpy(absolute + 1, output, len + 1);
    if (!zcl_action_root_builtin_dir_canonical(absolute)) return false;

    uint8_t digest[32];
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, build, 32);
    sha3_256_write(&hash, (const uint8_t *)output, len);
    sha3_256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), name);
    memcpy(name + 64, ".hint", sizeof(".hint"));
    return true;
}

static int walk_directory(int dir, char *path, bool create)
{
    char *save;
    for (char *part = strtok_r(path, "/", &save); dir >= 0 && part;
         part = strtok_r(NULL, "/", &save)) {
        int next = -1;
        if (!create || mkdirat(dir, part, 0700) == 0 || errno == EEXIST)
            next = openat(dir, part, HINT_DIR_FLAGS);
        (void)close(dir);
        dir = next;
    }
    return dir;
}

static int hint_store(const char *store)
{
    if (!zcl_action_root_builtin_dir_canonical(store) || !store[1]) return -1;
    char path[PATH_MAX];
    memcpy(path, store + 1, strlen(store));
    return walk_directory(open("/", HINT_DIR_FLAGS), path, false);
}

static int hint_private_dir(int parent, const char *name, bool create)
{
    if (create && mkdirat(parent, name, 0700) != 0 && errno != EEXIST)
        return -1;
    int dir = openat(parent, name, HINT_DIR_FLAGS);
    if (dir < 0) return -1;
    struct stat st;
    if (fstat(dir, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
        (st.st_mode & 07777) == 0700 && (!create || fsync(parent) == 0))
        return dir;
    (void)close(dir);
    return -1;
}

static int hint_namespace(const char *store, const uint8_t build[32], bool create)
{
    int dir = hint_store(store);
    if (dir < 0) return -1;
    int hints = hint_private_dir(dir, "tu-hints", create);
    (void)close(dir);
    if (hints < 0) return -1;
    char hex[65];
    zcl_hex_encode(build, 32, hex);
    int result = hint_private_dir(hints, hex, create);
    (void)close(hints);
    return result;
}

static bool hint_private_file(int fd, off_t size)
{
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
        st.st_nlink == 1 && (st.st_mode & 07777) == 0600 && st.st_size == size;
}

static bool hint_read_root(int dir, const char *name, uint8_t root[32])
{
    int fd = openat(dir, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t bytes[33];
    ssize_t n = -1;
    if (hint_private_file(fd, 32)) {
        do {
            n = read(fd, bytes, sizeof(bytes));
        } while (n < 0 && errno == EINTR);
    }
    (void)close(fd);
    if (n != 32) return false;
    memcpy(root, bytes, 32);
    return true;
}

static bool hint_write_root(int dir, const char *name, const uint8_t root[32])
{
    static atomic_uint sequence;
    unsigned serial = atomic_fetch_add_explicit(&sequence, 1, memory_order_relaxed);
    char staging[64];
    (void)snprintf(staging, sizeof(staging), ".pending-%ld-%u", (long)getpid(), serial);
    int fd = openat(dir, staging, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    0600);
    if (fd < 0) return false;
    ssize_t n = -1;
    if (hint_private_file(fd, 0)) {
        do {
            n = write(fd, root, 32);
        } while (n < 0 && errno == EINTR);
    }
    bool ok = n == 32 && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    if (ok && renameat(dir, staging, dir, name) == 0)
        return fsync(dir) == 0;
    (void)unlinkat(dir, staging, 0);
    return false;
}
#endif

bool zcl_dev_warm_tu_hint_read(const char *store, const uint8_t build_system_id[32],
    const char *output_rel, uint8_t action_root_out[32])
{
#if defined(__linux__)
    char name[HINT_NAME_SIZE];
    if (!action_root_out || !hint_name(build_system_id, output_rel, name)) return false;
    int dir = hint_namespace(store, build_system_id, false);
    if (dir < 0) return false;
    bool ok = hint_read_root(dir, name, action_root_out);
    (void)close(dir);
    return ok;
#else
    (void)store; (void)build_system_id; (void)output_rel; (void)action_root_out;
    return false;
#endif
}

bool zcl_dev_warm_tu_hint_write(const char *store, const uint8_t build_system_id[32],
    const char *output_rel, const uint8_t action_root[32])
{
#if defined(__linux__)
    char name[HINT_NAME_SIZE];
    if (!action_root || !hint_name(build_system_id, output_rel, name)) return false;
    int dir = hint_namespace(store, build_system_id, true);
    if (dir < 0) return false;
    bool ok = hint_write_root(dir, name, action_root);
    (void)close(dir);
    return ok;
#else
    (void)store; (void)build_system_id; (void)output_rel; (void)action_root;
    return false;
#endif
}

/* The action request carries its output in argv, as in the warm TU verifier. */
static const char *hint_output(const struct zcl_action_root_request *action)
{
    if (!action || !action->argv) return NULL;
    const char *output = NULL;
    for (size_t i = 1; i < action->argc; ++i) {
        const char *arg = action->argv[i];
        if (!arg) return NULL;
        if (strcmp(arg, "-o") != 0) continue;
        if (output || ++i == action->argc || !action->argv[i]) return NULL;
        output = action->argv[i];
    }
    return output;
}

enum zcl_dev_warm_tu_status zcl_dev_warm_tu_seal_indexed(const char *store,
    const uint8_t build_system_id[32], const struct zcl_compile_observation *observation,
    const struct zcl_action_root_result *compiled)
{
    enum zcl_dev_warm_tu_status status =
        zcl_dev_warm_tu_seal(store, build_system_id, observation, compiled);
    if (status == ZCL_DEV_WARM_TU_HIT)
        (void)zcl_dev_warm_tu_hint_write(store, build_system_id,
            hint_output(zcl_compile_observation_request(observation)), compiled->root);
    return status;
}

enum zcl_dev_warm_tu_status zcl_dev_warm_tu_restore_indexed(const char *store,
    const uint8_t build_system_id[32], const struct zcl_action_root_request *action,
    bool install_depfile)
{
    uint8_t prior[32];
    if (!zcl_dev_warm_tu_hint_read(store, build_system_id, hint_output(action), prior))
        return ZCL_DEV_WARM_TU_MISS;
    const struct zcl_dev_warm_tu unit = {action, prior, install_depfile};
    return zcl_dev_warm_tu_restore(store, build_system_id, &unit);
}

struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_restore_indexed_dir(const char *store,
    const uint8_t build_system_id[32], const struct zcl_action_root_request *actions,
    size_t count, bool install_depfile)
{
    struct zcl_dev_warm_tu_stats stats = {0};
    if (!actions) return (struct zcl_dev_warm_tu_stats){.refused = count};
    for (size_t i = 0; i < count; ++i) {
        switch (zcl_dev_warm_tu_restore_indexed(store, build_system_id, &actions[i],
                                                install_depfile)) {
        case ZCL_DEV_WARM_TU_HIT: ++stats.hits; break;
        case ZCL_DEV_WARM_TU_MISS: ++stats.misses; break;
        case ZCL_DEV_WARM_TU_REFUSED: ++stats.refused; break;
        }
    }
    return stats;
}

#define EPOCH_PATH_CAP 4096
#define EPOCH_DEP_CAP (1024u * 1024u)

enum dep_token { DEP_INVALID, DEP_END, DEP_WORD, DEP_COLON, DEP_LINE };

struct dep_reader { // hardening-ok: stdio reads with one-byte lookahead and a fixed file cap
    FILE *file;
    int ch;
    size_t bytes;
};

static void dep_next(struct dep_reader *r)
{
    r->ch = r->bytes++ <= EPOCH_DEP_CAP ? fgetc(r->file) : 0;
}

/* Only space escapes and newline folds are admitted. Refuse Make expansion,
 * comments, alternate rule operators and all ambiguous backslash sequences. */
static enum dep_token dep_word(struct dep_reader *r, char word[EPOCH_PATH_CAP])
{
    size_t n = 0;
    while (r->ch != EOF && !strchr(" \t\n:", r->ch)) {
        int ch = r->ch;
        dep_next(r);
        if (ch == '\\') {
            ch = r->ch;
            dep_next(r);
            if (ch == '\n') {
                if (r->ch == EOF) return DEP_INVALID;
                if (n) break;
                continue;
            }
            if (ch != ' ') return DEP_INVALID;
        }
        if (ch < ' ' || ch == 127 || strchr("$#;|%*?[]=&()~", ch) ||
            n + 1 == EPOCH_PATH_CAP)
            return DEP_INVALID;
        word[n++] = (char)ch;
    }
    word[n] = 0;
    return n ? DEP_WORD : DEP_END;
}

static enum dep_token dep_token(struct dep_reader *r, char word[EPOCH_PATH_CAP])
{
    for (;;) {
        switch (r->ch) {
        case EOF: return ferror(r->file) ? DEP_INVALID : DEP_END;
        case ' ': case '\t': dep_next(r); break;
        case ':': dep_next(r); return DEP_COLON;
        case '\n': dep_next(r); return DEP_LINE;
        case 0: return DEP_INVALID;
        default: {
            enum dep_token token = dep_word(r, word);
            if (token != DEP_END) return token;
            break;
        }
        }
    }
}

static bool epoch_relative(const char *path)
{
    char absolute[EPOCH_PATH_CAP];
    if (!path || !*path || *path == '/') return false;
    int n = snprintf(absolute, sizeof(absolute), "/%s", path);
    return n > 0 && (size_t)n < sizeof(absolute) &&
           zcl_action_root_builtin_dir_canonical(absolute) &&
           strcmp(absolute, "/") != 0;
}

static const char *dep_path(const char *root, const char *path, bool external)
{
    if (strstr(path, "build/hotswap-fast/.resident-")) return NULL;
    if (*path == '/') {
        size_t len = strlen(root);
        if (strncmp(root, path, len) == 0 && path[len] == '/')
            path += len + 1;
        else
            return external && zcl_action_root_builtin_dir_canonical(path) ? path : NULL;
    }
    return epoch_relative(path) ? path : NULL;
}

static bool dep_phony_target(const char *root, const char *word, bool external)
{
    const char *path = dep_path(root, word, external);
    return path && (path[0] != '.' || strchr(path, '/'));
}

static bool dep_phony(struct dep_reader *r, const char *root, bool external)
{
    char word[EPOCH_PATH_CAP];
    for (;;) {
        if (r->ch == '\t' || r->ch == ' ' || r->ch == '\\') return false;
        enum dep_token token = dep_token(r, word);
        if (token == DEP_END) return true;
        if (token == DEP_LINE) continue;
        if (token != DEP_WORD || !dep_phony_target(root, word, external) ||
            dep_token(r, word) != DEP_COLON || dep_token(r, word) != DEP_LINE)
            return false;
    }
}

static bool dep_expected(struct dep_reader *r, const char *root, const char *expected)
{
    char word[EPOCH_PATH_CAP];
    if (dep_token(r, word) != DEP_WORD) return false;
    const char *path = dep_path(root, word, false);
    return path && strcmp(path, expected) == 0;
}

static bool dep_rule(FILE *file, const char *root, const char *object,
                     const char *source, bool external)
{
    if (!file || !zcl_action_root_builtin_dir_canonical(root) ||
        !epoch_relative(object) || !epoch_relative(source))
        return false;
    struct dep_reader r = {.file = file};
    dep_next(&r);
    char word[EPOCH_PATH_CAP];
    if (!dep_expected(&r, root, object) || dep_token(&r, word) != DEP_COLON ||
        !dep_expected(&r, root, source))
        return false;
    enum dep_token token;
    while ((token = dep_token(&r, word)) == DEP_WORD)
        if (!dep_path(root, word, external)) return false;
    return token == DEP_LINE && dep_phony(&r, root, external);
}

bool zcl_dev_warm_tu_parse_depfile(FILE *file, const char *worktree,
    const char *object, const char *source)
{
    return dep_rule(file, worktree, object, source, false);
}

#if defined(__linux__)
static const char tu_map_option[] = "-ffile-prefix-map=";
static const char tu_map_canonical[] = "-ffile-prefix-map=<WORKTREE>=/zclassic23";

static bool tu_exact_map(const char *arg, const char *root)
{
    const char *value = arg + sizeof(tu_map_option) - 1;
    size_t len = strlen(root);
    return strncmp(value, root, len) == 0 && strcmp(value + len, "=/zclassic23") == 0;
}

static bool tu_relocation_arg(const char *arg, const char *root)
{
    return arg && !strstr(arg, root) && arg[0] != '@' && arg[0] != '/' &&
        strncmp(arg, "-I/", 3) != 0 && strcmp(arg, "-grecord-gcc-switches") != 0 &&
        strncmp(arg, "-ffile-prefix-map", 17) != 0 &&
        strncmp(arg, "-fdebug-prefix-map", 18) != 0 &&
        strncmp(arg, "-fmacro-prefix-map", 18) != 0;
}

static bool tu_split_arg(const char *arg)
{
    return strcmp(arg, "-I") == 0 || strcmp(arg, "-D") == 0 ||
        strcmp(arg, "-U") == 0 || strcmp(arg, "-o") == 0 || strcmp(arg, "-MF") == 0;
}

static bool tu_relocation_flags(const struct zcl_action_root_request *action)
{
    bool mapped = false, no_switches = false;
    for (size_t i = 1; i < action->argc; ++i) {
        const char *arg = action->argv[i];
        if (arg && strncmp(arg, tu_map_option, sizeof(tu_map_option) - 1) == 0) {
            if (mapped || !tu_exact_map(arg, action->root)) return false;
            mapped = true;
            continue;
        }
        if (!tu_relocation_arg(arg, action->root)) return false;
        if (strcmp(arg, "-gno-record-gcc-switches") == 0) no_switches = true;
        if (tu_split_arg(arg) && (++i == action->argc ||
            !tu_relocation_arg(action->argv[i], action->root))) return false;
    }
    return mapped && no_switches;
}

const char *zcl_dev_warm_tu_cwd_identity(const struct zcl_action_root_request *action)
{
    char resolved[PATH_MAX];
    const char *root = action->root;
    if (!action->argc || !action->argv[0] || action->argv[0][0] != '/' ||
        strchr(root, '=') || strstr(action->argv[0], root) || !tu_relocation_flags(action))
        return root;
    return realpath(root, resolved) && strcmp(resolved, root) == 0 ?
        tu_map_canonical : root;
}

bool zcl_dev_warm_tu_depfile_relocatable(FILE *file,
    const char *physical_root)
{
    struct dep_reader reader = {.file = file};
    char word[EPOCH_PATH_CAP];
    size_t len = strlen(physical_root);
    dep_next(&reader);
    for (;;) {
        enum dep_token token = dep_token(&reader, word);
        if (token == DEP_END) return fseek(file, 0, SEEK_SET) == 0;
        if (token == DEP_INVALID) return false;
        if (token == DEP_WORD && word[0] == '/' &&
            (strncmp(word, physical_root, len) == 0 ||
             !zcl_action_root_builtin_dir_canonical(word)))
            return false;
    }
}

/* Prefix mapping canonicalizes __FILE__ and __BASE_FILE__. Synthetic line
 * markers stay refused; comments, literals and chunks share one lexer. */
bool zcl_dev_warm_tu_source_relocatable(const char *bytes, size_t count,
    struct zcl_dev_warm_tu_lexer *directive, bool system_header)
{
    unsigned policy = ZCL_DEV_WARM_TU_LEX_RELOCATE;
    if (system_header) policy |= ZCL_DEV_WARM_TU_LEX_SYSTEM;
    return zcl_dev_warm_tu_lexer_scan(directive, bytes, count, policy);
}

struct epoch_paths {
    char object[EPOCH_PATH_CAP], dep[EPOCH_PATH_CAP];
};

static bool epoch_arg_is(const struct zcl_action_root_request *action,
    const char *flag, const char *expected)
{
    const char *value = NULL;
    for (size_t i = 1; i < action->argc; ++i) {
        if (strcmp(action->argv[i], flag)) continue;
        if (value || ++i == action->argc) return false;
        value = action->argv[i];
    }
    return value && strcmp(value, expected) == 0;
}

static bool epoch_paths_format(const struct zcl_dev_warm_tu_epoch_unit *unit,
    struct epoch_paths *paths)
{
    int obj = snprintf(paths->object, sizeof(paths->object), "%s/%s",
                       unit->epoch, unit->object);
    int dep = snprintf(paths->dep, sizeof(paths->dep), "%s/%s",
                       unit->epoch, unit->depfile);
    return obj > 0 && (size_t)obj < sizeof(paths->object) &&
        dep > 0 && (size_t)dep < sizeof(paths->dep);
}

static bool epoch_paths_match(const struct zcl_action_root_request *action,
    const struct zcl_dev_warm_tu_epoch_unit *unit, struct epoch_paths *paths)
{
    size_t len = strlen(unit->object);
    return epoch_paths_format(unit, paths) && len > 2 && strlen(unit->depfile) == len &&
        strcmp(unit->object + len - 2, ".o") == 0 &&
        strcmp(unit->depfile + len - 2, ".d") == 0 &&
        memcmp(unit->object, unit->depfile, len - 2) == 0 &&
        epoch_arg_is(action, "-o", paths->object) && epoch_arg_is(action, "-MF", paths->dep);
}

static bool epoch_action(const struct zcl_action_root_request *action)
{
    if (!action || !action->argv || action->argc < 2 || action->argc > 256 ||
        !action->argv[0] || action->argv[0][0] != '/' ||
        !zcl_action_root_builtin_dir_canonical(action->root)) return false;
    bool md = false;
    for (size_t i = 0; i < action->argc; ++i) {
        const char *arg = action->argv[i];
        if (!arg || strcmp(arg, "-MMD") == 0) return false;
        if (strcmp(arg, "-MD") == 0) md = true;
    }
    return md;
}

static bool epoch_request(const struct zcl_action_root_request *action,
    const struct zcl_dev_warm_tu_epoch_unit *unit, struct epoch_paths *paths)
{
    return unit && epoch_relative(unit->epoch) && epoch_relative(unit->object) &&
        epoch_relative(unit->depfile) && epoch_relative(unit->source) &&
        epoch_action(action) && epoch_paths_match(action, unit, paths);
}

static bool epoch_depfile(const struct zcl_action_root_request *action,
    const struct zcl_dev_warm_tu_epoch_unit *unit, const struct epoch_paths *paths)
{
    char dir[EPOCH_PATH_CAP];
    const char *slash = strrchr(paths->dep, '/');
    int n = snprintf(dir, sizeof(dir), "%s/%.*s", action->root,
                     (int)(slash - paths->dep), paths->dep);
    int parent = n > 0 && (size_t)n < sizeof(dir) ? hint_store(dir) : -1;
    if (parent < 0) return false;
    int fd = openat(parent, slash + 1, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    (void)close(parent);
    if (fd < 0) return false;
    struct stat st;
    FILE *file = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? fdopen(fd, "r") : NULL;
    if (!file) {
        (void)close(fd);
        return false;
    }
    /* Native v2 rederivation admits and hashes only recognized system paths. */
    bool ok = dep_rule(file, action->root, paths->object, unit->source, true);
    return fclose(file) == 0 && ok;
}

/* Keep the hint's cwd and map spelling in step with the signed manifest. */
static bool epoch_identity(const uint8_t build[32], const char *source,
    const struct zcl_action_root_request *action, uint8_t out[32])
{
    static const uint8_t domain[] = "z23.warm-tu.epoch.v2";
    uint8_t driver[32];
    if (!zcl_action_root_file_sha3(action->argv[0], driver)) return false;
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, domain, sizeof(domain));
    sha3_256_write(&hash, build, 32);
    sha3_256_write(&hash, driver, sizeof(driver));
    sha3_256_write(&hash, (const uint8_t *)source, strlen(source) + 1);
    const char *cwd = zcl_dev_warm_tu_cwd_identity(action);
    sha3_256_write(&hash, (const uint8_t *)cwd, strlen(cwd) + 1);
    for (size_t i = 0; i < action->argc; ++i) {
        const char *arg = action->argv[i];
        if (cwd == tu_map_canonical && strncmp(arg, tu_map_option, sizeof(tu_map_option) - 1) == 0)
            arg = tu_map_canonical;
        sha3_256_write(&hash, (const uint8_t *)arg, strlen(arg) + 1);
    }
    sha3_256_finalize(&hash, out);
    return true;
}
#endif

enum zcl_dev_warm_tu_status zcl_dev_warm_tu_harvest_epoch(const char *store,
    const uint8_t build_system_id[32], const struct zcl_dev_warm_tu_epoch_unit *unit,
    const struct zcl_compile_observation *observation,
    const struct zcl_action_root_result *compiled)
{
#if defined(__linux__)
    struct epoch_paths paths;
    const struct zcl_action_root_request *action = zcl_compile_observation_request(observation);
    uint8_t identity[32];
    if (!build_system_id || !epoch_request(action, unit, &paths) ||
        !epoch_depfile(action, unit, &paths) ||
        !epoch_identity(build_system_id, unit->source, action, identity))
        return ZCL_DEV_WARM_TU_REFUSED;
    return zcl_dev_warm_tu_seal_indexed(store, identity, observation, compiled);
#else
    (void)store; (void)build_system_id; (void)unit; (void)observation; (void)compiled;
    return ZCL_DEV_WARM_TU_REFUSED;
#endif
}

enum zcl_dev_warm_tu_status zcl_dev_warm_tu_seed_epoch(const char *store,
    const uint8_t build_system_id[32], const struct zcl_dev_warm_tu_epoch_unit *unit,
    const struct zcl_action_root_request *action)
{
#if defined(__linux__)
    struct epoch_paths paths;
    uint8_t identity[32];
    if (!build_system_id || !epoch_request(action, unit, &paths) ||
        !epoch_identity(build_system_id, unit->source, action, identity))
        return ZCL_DEV_WARM_TU_REFUSED;
    struct zcl_action_root_request replay = *action;
    replay.compile_t0 = (struct zcl_action_root_t0){0};
    replay.depfile = paths.dep;
    return zcl_dev_warm_tu_restore_indexed(store, identity, &replay, true);
#else
    (void)store; (void)build_system_id; (void)unit; (void)action;
    return ZCL_DEV_WARM_TU_REFUSED;
#endif
}

static bool epoch_relocatable_row(const char *root, const char *epoch,
    const struct zcl_dev_warm_tu_epoch_unit *unit, const struct zcl_action_root_request *action)
{
#if defined(__linux__)
    return root && epoch && unit->epoch && epoch_action(action) &&
        strcmp(root, action->root) == 0 && strcmp(epoch, unit->epoch) == 0 &&
        zcl_dev_warm_tu_cwd_identity(action) == tu_map_canonical;
#else
    (void)root; (void)epoch; (void)unit; (void)action;
    return false;
#endif
}

static void epoch_count(struct zcl_dev_warm_tu_stats *stats, enum zcl_dev_warm_tu_status status)
{
    switch (status) {
    case ZCL_DEV_WARM_TU_HIT: ++stats->hits; break;
    case ZCL_DEV_WARM_TU_MISS: ++stats->misses; break;
    case ZCL_DEV_WARM_TU_REFUSED: ++stats->refused; break;
    }
}

struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_seed_epoch_dir(const char *store,
    const uint8_t build_system_id[32], const char *worktree, const char *epoch,
    const struct zcl_dev_warm_tu_epoch_seed *units, size_t count)
{
    struct zcl_dev_warm_tu_stats stats = {0};
    if (!units || count > ZCL_DEV_WARM_TU_EPOCH_MAX_UNITS)
        return (struct zcl_dev_warm_tu_stats){.refused = count};
    for (size_t i = 0; i < count; ++i) {
        const struct zcl_dev_warm_tu_epoch_seed *row = &units[i];
        epoch_count(&stats, epoch_relocatable_row(worktree, epoch, &row->unit, row->action) ?
            zcl_dev_warm_tu_seed_epoch(store, build_system_id, &row->unit, row->action) :
            ZCL_DEV_WARM_TU_REFUSED);
    }
    return stats;
}

struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_harvest_epoch_dir(const char *store,
    const uint8_t build_system_id[32], const char *worktree, const char *epoch,
    const struct zcl_dev_warm_tu_epoch_harvest *units, size_t count)
{
    struct zcl_dev_warm_tu_stats stats = {0};
    if (!units || count > ZCL_DEV_WARM_TU_EPOCH_MAX_UNITS)
        return (struct zcl_dev_warm_tu_stats){.refused = count};
    for (size_t i = 0; i < count; ++i) {
        const struct zcl_dev_warm_tu_epoch_harvest *row = &units[i];
        const struct zcl_action_root_request *action = zcl_compile_observation_request(row->observation);
        epoch_count(&stats, epoch_relocatable_row(worktree, epoch, &row->unit, action) ?
            zcl_dev_warm_tu_harvest_epoch(store, build_system_id, &row->unit,
                                         row->observation, row->compiled) :
            ZCL_DEV_WARM_TU_REFUSED);
    }
    return stats;
}

void zcl_dev_warm_tu_ledger_free(struct zcl_dev_warm_tu_ledger *ledger)
{
    if (!ledger) return;
    for (size_t i = 0; i < ledger->count; ++i)
        zcl_frame_free(&ledger->entries[i].storage);
    zcl_frame_free(&ledger->storage);
    *ledger = (struct zcl_dev_warm_tu_ledger){0};
}

#if defined(__linux__)
#define LEDGER_LINE_CAP (16u * 1024u)
#define LEDGER_FILE_CAP (64 * 1024 * 1024)
#define LEDGER_SLOTS (2u * ZCL_DEV_WARM_TU_EPOCH_MAX_UNITS)

static bool ledger_path(const char *path)
{
    return path && (path[0] == '/' ? zcl_action_root_builtin_dir_canonical(path) && path[1]
                                   : epoch_relative(path));
}

static bool ledger_paths(const struct json_value *json, struct zcl_dev_warm_tu_ledger_entry *row)
{
    const char **paths[] = {&row->cwd, &row->compiler, &row->object, &row->depfile,
        &row->source, &row->published_object, &row->published_depfile};
    static const char *const names[] = {"cwd", "compiler", "object", "depfile", "source",
        "published_object", "published_depfile"};
    const struct json_value *published = json_get(json, names[5]);
    if (!!published != !!json_get(json, names[6])) return false;
    size_t count = published ? 7u : 5u;
    for (size_t i = 0; i < count; ++i) {
        const char *path = json_get_str(json_get(json, names[i]));
        if (!ledger_path(path) || (i < 2 && path[0] != '/')) return false;
        *paths[i] = path;
    }
    return true;
}

static bool ledger_argument(const char *arg)
{
    if (!arg) return false;
    size_t len = strlen(arg);
    return strcmp(arg, "..") && strncmp(arg, "../", 3) && !strstr(arg, "/../") &&
        (len < 3 || strcmp(arg + len - 3, "/.."));
}

static bool ledger_fields(const struct json_value *json, struct zcl_dev_warm_tu_ledger_entry *row,
    const struct json_value **argv)
{
    const char *schema = json_get_str(json_get(json, "schema"));
    const struct json_value *keep = json_get(json, "keep_system_deps");
    *argv = json_get(json, "argv");
    if (!schema || strcmp(schema, "zcl.zcc_compile_obs.v1") || !keep ||
        keep->type != JSON_BOOL || !*argv || (*argv)->type != JSON_ARR ||
        !(*argv)->num_children || !ledger_paths(json, row))
        return false;
    const char *first = json_get_str(json_at(*argv, 0));
    if (!first || !*first) return false;
    row->keep_system_deps = keep->val.b;
    row->argc = (*argv)->num_children;
    for (size_t i = 1; i < row->argc; ++i) {
        const struct json_value *arg = json_at(*argv, i);
        if (arg->type != JSON_STR || !ledger_argument(arg->val.s)) return false;
    }
    return true;
}

static bool ledger_copy(struct zcl_dev_warm_tu_ledger_entry *row, const struct json_value *argv)
{
    const char **paths[] = {&row->cwd, &row->compiler, &row->object, &row->depfile,
        &row->source, &row->published_object, &row->published_depfile};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        if (!*paths[i]) continue;
        *paths[i] = zcl_frame_strndup(&row->storage, *paths[i], LEDGER_LINE_CAP, "ledger path");
        if (!*paths[i]) return false;
    }
    row->argv = zcl_frame_calloc(&row->storage, row->argc + 1, sizeof(*row->argv), "ledger argv");
    if (!row->argv) return false;
    for (size_t i = 0; i < row->argc; ++i) {
        row->argv[i] = zcl_frame_strndup(&row->storage, json_get_str(json_at(argv, i)),
                                        LEDGER_LINE_CAP, "ledger argument");
        if (!row->argv[i]) return false;
    }
    return true;
}

static const char *ledger_key(const struct zcl_dev_warm_tu_ledger_entry *row)
{
    return row->published_object ? row->published_object : row->object;
}

static size_t ledger_slot(const struct zcl_dev_warm_tu_ledger *ledger, const size_t *slots,
    const char *key)
{
    uint8_t hash[32];
    zcl_sha3_256((const uint8_t *)key, strlen(key), hash);
    size_t slot = (((size_t)hash[0] << 8) | hash[1]) % LEDGER_SLOTS;
    while (slots[slot] && strcmp(ledger_key(&ledger->entries[slots[slot] - 1]), key))
        slot = (slot + 1) % LEDGER_SLOTS;
    return slot;
}

static bool ledger_record(struct zcl_dev_warm_tu_ledger *ledger, size_t *slots,
    const char *line, size_t len)
{
    struct json_value json = {0};
    if (!json_read(&json, line, len)) {
        if (json_valid(line, len)) return false;
        ++ledger->skipped;
        return true;
    }
    struct zcl_dev_warm_tu_ledger_entry row = {0};
    const struct json_value *argv = NULL;
    bool ok = true;
    if (ledger_fields(&json, &row, &argv)) {
        size_t slot = ledger_slot(ledger, slots, ledger_key(&row));
        if (slots[slot] || ledger->count < ZCL_DEV_WARM_TU_EPOCH_MAX_UNITS) {
            ok = ledger_copy(&row, argv);
            if (ok) {
                if (!slots[slot]) slots[slot] = ++ledger->count;
                struct zcl_dev_warm_tu_ledger_entry *dest = &ledger->entries[slots[slot] - 1];
                zcl_frame_free(&dest->storage);
                *dest = row;
            } else {
                zcl_frame_free(&row.storage);
            }
            json_free(&json);
            return ok;
        }
    }
    ++ledger->skipped;
    json_free(&json);
    return true;
}

static bool ledger_read(FILE *file, off_t remaining, struct zcl_dev_warm_tu_ledger *ledger)
{
    struct zcl_frame lookup = {0};
    size_t *slots = zcl_frame_calloc(&lookup, LEDGER_SLOTS, sizeof(*slots), "ledger output index");
    ledger->entries = zcl_frame_calloc(&ledger->storage, ZCL_DEV_WARM_TU_EPOCH_MAX_UNITS,
                                      sizeof(*ledger->entries), "ledger entries");
    bool ok = slots && ledger->entries;
    char line[LEDGER_LINE_CAP];
    size_t len = 0;
    while (ok && remaining-- > 0) {
        int byte = fgetc(file);
        if (byte == EOF) {
            ok = false;
            break;
        }
        if (byte == '\n') {
            if (len < sizeof(line)) ok = ledger_record(ledger, slots, line, len);
            else ++ledger->skipped;
            len = 0;
        } else if (len < sizeof(line)) {
            line[len++] = (char)byte;
        }
    }
    if (len) ++ledger->skipped;
    if (ok) ok = fgetc(file) == EOF && !ferror(file);
    zcl_frame_free(&lookup);
    return ok;
}

static FILE *ledger_open(const char *path, off_t *size)
{
    if (!zcl_action_root_builtin_dir_canonical(path) || !path[1]) return NULL;
    const char *leaf = strrchr(path, '/');
    char parent[PATH_MAX];
    size_t len = (size_t)(leaf - path);
    if (!len) len = 1;
    memcpy(parent, path, len);
    parent[len] = 0;
    int dir = len == 1 ? open(parent, HINT_DIR_FLAGS) : hint_store(parent);
    if (dir < 0) return NULL;
    int fd = openat(dir, leaf + 1, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    (void)close(dir);
    if (fd < 0) return NULL;
    struct stat st;
    FILE *file = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size >= 0 && st.st_size <= LEDGER_FILE_CAP ? fdopen(fd, "rb") : NULL;
    if (file) *size = st.st_size;
    else (void)close(fd);
    return file;
}
#endif

bool zcl_dev_warm_tu_ledger_load(const char *path, struct zcl_dev_warm_tu_ledger *out)
{
    if (!out) return false;
    *out = (struct zcl_dev_warm_tu_ledger){0};
#if defined(__linux__)
    off_t size;
    FILE *file = ledger_open(path, &size);
    if (!file) return false;
    bool ok = ledger_read(file, size, out);
    if (fclose(file) != 0) ok = false;
    if (!ok) zcl_dev_warm_tu_ledger_free(out);
    return ok;
#else
    (void)path;
    return false;
#endif
}

#if defined(__linux__)
static const char *ledger_under(const char *path, const char *prefix)
{
    size_t len = strlen(prefix);
    if (strncmp(path, prefix, len) || path[len] != '/') return NULL;
    return epoch_relative(path + len + 1) ? path + len + 1 : NULL;
}

static const char *ledger_output(const char *path, const char *worktree, const char *epoch)
{
    if (!path) return NULL;
    if (path[0] == '/') path = ledger_under(path, worktree);
    return path ? ledger_under(path, epoch) : NULL;
}

static const char *ledger_relocate(struct zcl_frame *scratch, const char *arg,
    const char *old_root, const char *worktree)
{
    size_t map_len = sizeof(tu_map_option) - 1;
    bool map = strncmp(arg, tu_map_option, map_len) == 0 && tu_exact_map(arg, old_root);
    const char *relative = ledger_under(arg, old_root);
    if (!map && !relative && strcmp(arg, old_root)) return arg;
    size_t cap = strlen(worktree) + strlen(arg) + 2;
    char *out = zcl_frame_alloc(scratch, cap, "relocated ledger argument");
    if (!out) return NULL;
    if (map) snprintf(out, cap, "%s%s=/zclassic23", tu_map_option, worktree);
    else if (relative) snprintf(out, cap, "%s/%s", worktree, relative);
    else memcpy(out, worktree, strlen(worktree) + 1);
    return out;
}

static bool ledger_replay_argv(struct zcl_frame *scratch,
    const struct zcl_dev_warm_tu_ledger_entry *row, const char *worktree,
    struct zcl_action_root_request *action, const struct epoch_paths *paths,
    const char **argv)
{
    const struct zcl_action_root_request recorded = {.argc = row->argc, .argv = row->argv};
    if (!epoch_arg_is(&recorded, "-o", row->object) ||
        !epoch_arg_is(&recorded, "-MF", row->depfile)) return false;
    for (size_t i = 1; i < row->argc; ++i) {
        const char *previous = row->argv[i - 1];
        if (!strcmp(previous, "-o")) argv[i] = paths->object;
        else if (!strcmp(previous, "-MF")) argv[i] = paths->dep;
        else if (!strcmp(previous, "-MT") || !strcmp(previous, "-MQ")) argv[i] = row->argv[i];
        else argv[i] = ledger_relocate(scratch, row->argv[i], row->cwd, worktree);
        if (!argv[i]) return false;
    }
    *action = (struct zcl_action_root_request){.root = worktree, .argv = argv,
        .argc = row->argc, .depfile = paths->dep};
    return true;
}

static bool ledger_env_matches(const char *const *current, const char *const *expected)
{
    for (size_t i = 0; i <= ZCL_ACTION_ROOT_CHILD_ENV_MAX; ++i) {
        if (!current[i] || !expected[i]) return current[i] == expected[i];
        if (strcmp(current[i], expected[i])) return false;
    }
    return false;
}

static bool ledger_matches_replay(const struct zcl_action_root_request *action,
    const struct zcl_action_root_request *replay)
{
    if (action->argc != replay->argc || strcmp(action->root, replay->root)) return false;
    for (size_t i = 0; i < action->argc; ++i)
        if (strcmp(action->argv[i], replay->argv[i])) return false;
    return true;
}

static enum zcl_dev_warm_tu_status ledger_seed_prepared(const char *store,
    const uint8_t build[32], const struct zcl_dev_warm_tu_epoch_unit *unit,
    const struct zcl_action_root_request *action, const struct zcl_action_root_request *replay)
{
    struct zcl_compile_observation *observation = NULL;
    struct zcl_action_root_result diagnostic = {0};
    if (!replay && zcl_compile_observation_prepare_replay(action->root, action->argv,
            action->argc, action->depfile, &observation, &diagnostic))
        replay = zcl_compile_observation_request(observation);
    enum zcl_dev_warm_tu_status status = replay && ledger_matches_replay(action, replay) ?
        zcl_dev_warm_tu_seed_epoch(store, build, unit, replay) : ZCL_DEV_WARM_TU_REFUSED;
    zcl_compile_observation_close(observation);
    zcl_action_root_result_free(&diagnostic);
    return status;
}

static int ledger_open_output_parent(const char *root, const char *depfile)
{
    char parent[PATH_MAX];
    size_t len = (size_t)(strrchr(depfile, '/') - depfile);
    if (len >= sizeof(parent)) return -1;
    memcpy(parent, depfile, len);
    parent[len] = 0;
    return walk_directory(hint_store(root), parent, true);
}

static bool ledger_output_parent(const char *root, const char *depfile)
{
    int dir = ledger_open_output_parent(root, depfile);
    return dir >= 0 && close(dir) == 0;
}

static enum zcl_dev_warm_tu_status ledger_seed_row(const char *store, const uint8_t build[32],
    const char *worktree, const char *epoch,
    const struct zcl_dev_warm_tu_ledger_entry *row, const char *compiler)
{
    if (!row->keep_system_deps || row->argc < 2 || row->argc > 256 ||
        strcmp(row->compiler, compiler) || strcmp(row->argv[0], compiler))
        return ZCL_DEV_WARM_TU_REFUSED;
    struct zcl_dev_warm_tu_epoch_unit unit = {
        .epoch = epoch, .object = ledger_output(row->published_object, row->cwd, epoch),
        .depfile = ledger_output(row->published_depfile, row->cwd, epoch),
        .source = dep_path(row->cwd, row->source, false),
    };
    if (!unit.object || !unit.depfile || !unit.source) return ZCL_DEV_WARM_TU_REFUSED;
    struct epoch_paths paths;
    if (!epoch_paths_format(&unit, &paths)) return ZCL_DEV_WARM_TU_REFUSED;
    const char *argv[257] = {compiler};
    struct zcl_frame scratch = {0};
    struct zcl_action_root_request action;
    enum zcl_dev_warm_tu_status status = ZCL_DEV_WARM_TU_REFUSED;
    if (ledger_replay_argv(&scratch, row, worktree, &action, &paths, argv) &&
        epoch_relocatable_row(worktree, epoch, &unit, &action) &&
        epoch_paths_match(&action, &unit, &paths) &&
        (row->replay || ledger_output_parent(worktree, paths.dep)))
        status = ledger_seed_prepared(store, build, &unit, &action, row->replay);
    zcl_frame_free(&scratch);
    return status;
}

static enum zcl_dev_warm_tu_status ledger_seed_legacy_row(const char *store,
    const uint8_t build[32], const char *worktree, const char *epoch, const char *const *envp,
    const struct zcl_dev_warm_tu_ledger_entry *row)
{
    const struct zcl_action_root_request *replay = row->replay;
    if (!epoch_action(replay)) return ZCL_DEV_WARM_TU_REFUSED;
    if (!replay->child_env || !ledger_env_matches(replay->child_env, envp))
        return ZCL_DEV_WARM_TU_MISS;
    return ledger_seed_row(store, build, worktree, epoch, row, replay->argv[0]);
}

#endif

struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_seed_epoch_from_ledger(
    const char *store, const uint8_t build_system_id[32], const char *worktree,
    const char *epoch, const char *const *envp, const struct zcl_dev_warm_tu_ledger *ledger)
{
    struct zcl_dev_warm_tu_stats stats = {.refused = ledger ? ledger->count : 0};
#if defined(__linux__)
    if (!ledger || !ledger->entries || ledger->count > ZCL_DEV_WARM_TU_EPOCH_MAX_UNITS ||
        !build_system_id || !envp || !epoch_relative(epoch) ||
        !zcl_action_root_builtin_dir_canonical(worktree)) return stats;
    stats.refused = 0;
    for (size_t i = 0; i < ledger->count; ++i)
        epoch_count(&stats, ledger_seed_legacy_row(store, build_system_id, worktree, epoch,
                                                 envp, &ledger->entries[i]));
#else
    (void)store; (void)build_system_id; (void)worktree; (void)epoch; (void)envp;
#endif
    return stats;
}

struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_seed_epoch_from_ledger_replay(
    const char *store, const uint8_t build_system_id[32], const char *worktree,
    const char *epoch, const char *compiler, const char *ledger_path)
{
#if defined(__linux__)
    struct zcl_dev_warm_tu_ledger ledger;
    if (store && build_system_id && compiler && compiler[0] == '/' &&
        epoch_relative(epoch) && zcl_action_root_builtin_dir_canonical(worktree) &&
        zcl_dev_warm_tu_ledger_load(ledger_path, &ledger)) {
        struct zcl_dev_warm_tu_stats stats = {.refused = ledger.skipped};
        for (size_t i = 0; !ledger.skipped && i < ledger.count; ++i)
            epoch_count(&stats, ledger_seed_row(store, build_system_id, worktree, epoch,
                                              &ledger.entries[i], compiler));
        zcl_dev_warm_tu_ledger_free(&ledger);
        return stats;
    }
#else
    (void)store; (void)build_system_id; (void)worktree; (void)epoch;
    (void)compiler; (void)ledger_path;
#endif
    return (struct zcl_dev_warm_tu_stats){.refused = 1};
}

#if defined(__linux__)
#define RECIPE_NAME_SIZE (64 + sizeof(".jsonl"))

static bool recipe_name(const struct zcl_dev_warm_tu_producer *p,
    char name[RECIPE_NAME_SIZE])
{
    if (!hint_name(p->build_system_id, p->epoch, name)) return false;
    memcpy(name + 64, ".jsonl", sizeof(".jsonl"));
    return true;
}

static bool recipe_contains(const char *parent, const char *path)
{
    size_t n = strlen(parent);
    return !strcmp(parent, "/") || (!strncmp(parent, path, n) &&
        (path[n] == '/' || path[n] == 0));
}

static bool recipe_grant_safe(const char *grant, const char *store, const char *compiler)
{
    char path[PATH_MAX];
    return realpath(grant, path) && !recipe_contains(path, store) &&
        !recipe_contains(store, path) && !recipe_contains(path, compiler);
}

static bool recipe_policy_safe(const struct zcl_dev_warm_tu_producer *p)
{
    const struct zcl_dev_proof_rootless_policy *policy = p->candidate_policy;
    if (!policy || !policy->scratch_rw_dir ||
        (policy->additional_rw_count && !policy->additional_rw_dirs) ||
        !recipe_grant_safe(p->worktree, p->store, p->compiler) ||
        !recipe_grant_safe(policy->scratch_rw_dir, p->store, p->compiler))
        return false;
    if (policy->extra_rw_dir &&
        !recipe_grant_safe(policy->extra_rw_dir, p->store, p->compiler))
        return false;
    for (size_t i = 0; i < policy->additional_rw_count; ++i) {
        const char *grant = policy->additional_rw_dirs[i];
        if (!grant || !recipe_grant_safe(grant, p->store, p->compiler)) return false;
    }
    return true;
}

static int recipe_dir(const char *store, bool create)
{
    int fd = hint_store(store);
    if (fd < 0) return -1;
    struct stat st;
    int dir = fstat(fd, &st) == 0 && st.st_uid == geteuid() &&
        (st.st_mode & 07777) == 0700 ? hint_private_dir(fd, "tu-recipes", create) : -1;
    (void)close(fd);
    return dir;
}

static int recipe_lock(const char *store)
{
#if !defined(_WIN32)
    int dir = recipe_dir(store, true);
    if (dir < 0) return -1;
    int rc;
    do { rc = flock(dir, LOCK_EX); } while (rc != 0 && errno == EINTR);
    if (rc == 0) return dir;
    (void)close(dir);
#else
    (void)store;
#endif
    return -1;
}

static void recipe_unlock(int dir)
{
#if !defined(_WIN32)
    (void)flock(dir, LOCK_UN);
#endif
    (void)close(dir);
}

static bool recipe_string(FILE *file, const char *prefix, const char *value)
{
    char escaped[LEDGER_LINE_CAP];
    /* Reserve room for the worst case before calling the truncating escaper. */
    if (strlen(value) >= sizeof(escaped) / 6) return false;
    (void)log_json_escape(escaped, sizeof(escaped), value);
    return fprintf(file, "%s\"%s\"", prefix, escaped) >= 0;
}

static bool recipe_write(FILE *file, const struct zcl_action_root_request *action,
    const struct zcl_dev_warm_tu_epoch_unit *unit, const struct epoch_paths *paths)
{
    const struct { const char *prefix, *value; } fields[] = {
        {"{\"schema\":\"zcl.zcc_compile_obs.v1\",\"cwd\":", action->root},
        {",\"compiler\":", action->argv[0]}, {",\"source\":", unit->source},
        {",\"object\":", paths->object}, {",\"depfile\":", paths->dep},
        {",\"published_object\":", paths->object}, {",\"published_depfile\":", paths->dep},
    };
    off_t start = ftello(file);
    if (start < 0) return false;
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i)
        if (!recipe_string(file, fields[i].prefix, fields[i].value)) return false;
    if (fputs(",\"keep_system_deps\":true,\"argv\":[", file) < 0) return false;
    for (size_t i = 0; i < action->argc; ++i)
        if (!ledger_argument(action->argv[i]) ||
            !recipe_string(file, i ? "," : "", action->argv[i])) return false;
    if (fputs("]}\n", file) < 0) return false;
    off_t end = ftello(file);
    return end > start && end - start <= LEDGER_LINE_CAP && end <= LEDGER_FILE_CAP;
}

static const char *recipe_leaf(const char *relative)
{
    return strrchr(relative, '/') + 1;
}

static bool recipe_output_missing(int dir, const char *relative)
{
    struct stat st;
    return fstatat(dir, recipe_leaf(relative), &st, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
}

static bool recipe_ready(const struct zcl_dev_warm_tu_producer *p,
    const struct zcl_dev_warm_tu_recipe *recipe, struct epoch_paths *paths)
{
    const struct zcl_action_root_request action = {
        .root = p->worktree, .argv = recipe->argv, .argc = recipe->argc,
    };
    return epoch_request(&action, &recipe->unit, paths) &&
        epoch_relocatable_row(p->worktree, p->epoch, &recipe->unit, &action) &&
        !strcmp(recipe->argv[0], p->compiler);
}

static bool recipe_compile(const struct zcl_dev_warm_tu_producer *p,
    const struct zcl_dev_warm_tu_recipe *recipe, const struct epoch_paths *paths,
    struct zcl_compile_observation *observation, struct zcl_action_root_result *result)
{
    const char *command[2 + ZCL_ACTION_ROOT_CHILD_ENV_MAX + 256 + 1] = {
        "/usr/bin/env", "-i",
    };
    size_t n = 2;
    const char *const *env = zcl_compile_observation_env(observation);
    for (size_t i = 0; env[i]; ++i) command[n++] = env[i];
    const char *const *argv = zcl_compile_observation_argv(observation);
    for (size_t i = 0; i < recipe->argc; ++i) command[n++] = argv[i];
    char log[4096] = {0};
    int rc = zcl_spawn_capture_merged_in_dir_observed(command, p->worktree, log,
        sizeof(log), 10000, NULL);
    if (zcl_compile_observation_finish(observation, rc == 0, result)) return true;
    fprintf(stderr, "warm TU compile %s: %s %s\n%s\n", paths->object,
        result->miss, result->why, log);
    return false;
}

static bool recipe_capture(const struct zcl_dev_warm_tu_producer *p,
    const struct zcl_dev_warm_tu_recipe *recipe, FILE *file)
{
    struct epoch_paths paths;
    if (!recipe_ready(p, recipe, &paths)) return false;
    int dir = ledger_open_output_parent(p->worktree, paths.dep);
    if (dir < 0) return false;
    if (!recipe_output_missing(dir, paths.dep) || !recipe_output_missing(dir, paths.object)) {
        (void)close(dir);
        return false;
    }
    struct zcl_compile_observation *observation = NULL;
    struct zcl_action_root_result result = {0};
    bool ok = zcl_compile_observation_begin(p->worktree, recipe->argv, recipe->argc,
        paths.dep, &observation, &result);
    if (ok) ok = recipe_compile(p, recipe, &paths, observation, &result);
    if (ok) {
        const struct zcl_dev_warm_tu_epoch_harvest row = {recipe->unit, observation, &result};
        struct zcl_dev_warm_tu_stats stats = zcl_dev_warm_tu_harvest_epoch_dir(
            p->store, p->build_system_id, p->worktree, p->epoch, &row, 1);
        ok = stats.hits == 1 && recipe_write(file,
            zcl_compile_observation_request(observation), &recipe->unit, &paths);
    }
    if (!ok) {
        (void)unlinkat(dir, recipe_leaf(paths.object), 0);
        (void)unlinkat(dir, recipe_leaf(paths.dep), 0);
    }
    (void)close(dir);
    zcl_action_root_result_free(&result);
    zcl_compile_observation_close(observation);
    return ok;
}
#define RECIPE_JOBS_MAX 64u
struct recipe_row {
    const struct zcl_dev_warm_tu_producer *p;
    const struct zcl_dev_warm_tu_recipe *recipe;
    struct zcl_dev_warm_tu_epoch_unit unit;
    struct zcl_action_root_request action;
    struct epoch_paths paths;
    char bytes[LEDGER_LINE_CAP]; size_t size; bool ok;
};
static bool recipe_buffer(struct recipe_row *row, bool fresh)
{
    FILE *file = fmemopen(row->bytes, sizeof(row->bytes), "w");
    bool ok = file && (fresh ? recipe_capture(row->p, row->recipe, file) :
        recipe_write(file, &row->action, &row->unit, &row->paths));
    if (file) {
        off_t end = ftello(file);
        row->size = end > 0 ? (size_t)end : 0; ok = fclose(file) == 0 && end > 0 && ok;
    }
    row->ok = ok; return ok;
}
static void *recipe_worker(void *arg) { (void)recipe_buffer(arg, true); return NULL; }
static const char *recipe_kept_output(const char *path, const char *published,
    const char *cwd, const char *epoch)
{
    const char *object = ledger_output(path, cwd, epoch);
    const char *other = ledger_output(published, cwd, epoch);
    return object && other && !strcmp(object, other) ? object : NULL;
}
static bool recipe_kept(const struct zcl_dev_warm_tu_producer *p,
    const struct zcl_dev_warm_tu_ledger_entry *kept, struct recipe_row *row)
{
    if (!kept || !kept->keep_system_deps || !kept->cwd || !kept->compiler || !kept->source)
        return false;
    const char *object = recipe_kept_output(kept->object, kept->published_object, kept->cwd, p->epoch);
    const char *dep = recipe_kept_output(kept->depfile, kept->published_depfile, kept->cwd, p->epoch);
    const char *source = dep_path(kept->cwd, kept->source, false);
    if (!object || !dep || !source) return false;
    row->p = p;
    row->unit = (struct zcl_dev_warm_tu_epoch_unit){p->epoch, object, dep, source};
    row->action = (struct zcl_action_root_request){
        .root = kept->cwd, .argv = kept->argv, .argc = kept->argc};
    bool ok = epoch_request(&row->action, &row->unit, &row->paths) &&
        epoch_relocatable_row(kept->cwd, p->epoch, &row->unit, &row->action) &&
        !strcmp(kept->compiler, p->compiler) && !strcmp(kept->argv[0], p->compiler);
    return ok && recipe_buffer(row, false);
}
static bool recipe_prepare(const struct zcl_dev_warm_tu_producer *p,
    const struct zcl_dev_warm_tu_ledger_entry *kept, size_t kept_count,
    const struct zcl_dev_warm_tu_recipe *delta, size_t delta_count, struct recipe_row *rows)
{
    for (size_t i = 0; i < kept_count + delta_count; ++i) {
        bool ok;
        if (i < kept_count) ok = recipe_kept(p, &kept[i], &rows[i]);
        else {
            rows[i].p = p; rows[i].recipe = &delta[i - kept_count];
            ok = recipe_ready(p, rows[i].recipe, &rows[i].paths);
        }
        if (!ok) return false;
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(rows[i].paths.object, rows[j].paths.object)) return false;
    }
    return true;
}
static bool recipe_capture_rows(struct recipe_row *rows, size_t count, unsigned jobs)
{
    if (!jobs) jobs = 1;
    if (jobs > RECIPE_JOBS_MAX) jobs = RECIPE_JOBS_MAX;
    bool ok = true;
    for (size_t base = 0; base < count && ok;) {
        pthread_t threads[RECIPE_JOBS_MAX];
        size_t batch = count - base, started = 0;
        if (batch > jobs) batch = jobs;
        for (; started < batch; ++started)
            // raw-pthread-ok:bounded batch, every started worker joined before rows are freed
            if (pthread_create(&threads[started], NULL, recipe_worker,
                &rows[base + started]) != 0) {
                ok = false;
                break;
            }
        for (size_t i = 0; i < started; ++i)
            if (pthread_join(threads[i], NULL) != 0 || !rows[base + i].ok) ok = false;
        base += started; if (started != batch) ok = false;
    }
    return ok;
}
static bool recipe_destination(int dir, const char *name)
{
    struct stat st;
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) != 0) return errno == ENOENT;
    return S_ISREG(st.st_mode) && st.st_uid == geteuid() && st.st_nlink == 1 &&
        (st.st_mode & 07777) == 0600;
}
static bool recipe_finish(FILE *file, int fd, bool ok)
{
    ok = ok && fflush(file) == 0 && fsync(fd) == 0; return fclose(file) == 0 && ok;
}
static bool recipe_publish(int dir, const char *name, struct recipe_row *rows,
    size_t kept_count, size_t count, unsigned jobs)
{
    static atomic_uint sequence;
    unsigned serial = atomic_fetch_add_explicit(&sequence, 1, memory_order_relaxed);
    char staging[64];
    (void)snprintf(staging, sizeof(staging), ".pending-%ld-%u", (long)getpid(), serial);
    int fd = openat(dir, staging, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    FILE *file = hint_private_file(fd, 0) ? fdopen(fd, "w") : NULL;
    bool ok = file && recipe_destination(dir, name);
    if (ok) ok = recipe_capture_rows(rows + kept_count, count - kept_count, jobs);
    for (size_t i = 0; ok && i < count; ++i)
        if (!rows[i].ok || !rows[i].size ||
            fwrite(rows[i].bytes, 1, rows[i].size, file) != rows[i].size) ok = false;
    if (file) ok = recipe_finish(file, fd, ok);
    else (void)close(fd);
    if (ok && recipe_destination(dir, name) && renameat(dir, staging, dir, name) == 0)
        return fsync(dir) == 0;
    (void)unlinkat(dir, staging, 0); return false;
}
static bool recipe_producer_valid(const struct zcl_dev_warm_tu_producer *p)
{
    char compiler[PATH_MAX];
    return p && p->compiler && p->compiler[0] == '/' &&
        realpath(p->compiler, compiler) && !strcmp(compiler, p->compiler) &&
        zcl_action_root_builtin_dir_canonical(p->store) &&
        zcl_action_root_builtin_dir_canonical(p->worktree) && recipe_policy_safe(p);
}
#endif
bool zcl_dev_warm_tu_produce_merge(const struct zcl_dev_warm_tu_producer *p,
    const struct zcl_dev_warm_tu_ledger_entry *kept, size_t kept_count,
    const struct zcl_dev_warm_tu_recipe *delta, size_t delta_count, unsigned jobs)
{
#if defined(__linux__)
    char name[RECIPE_NAME_SIZE];
    if ((kept_count && !kept) || (delta_count && !delta) || kept_count > SIZE_MAX - delta_count)
        return false;
    size_t count = kept_count + delta_count;
    if (!count || count > LEDGER_FILE_CAP / LEDGER_LINE_CAP ||
        !recipe_producer_valid(p) || !recipe_name(p, name)) return false;
    struct zcl_frame storage = {0};
    struct recipe_row *rows = zcl_frame_calloc(&storage, count, sizeof(*rows), "warm TU merge rows");
    if (!rows) { zcl_frame_free(&storage); return false; }
    bool ok = recipe_prepare(p, kept, kept_count, delta, delta_count, rows);
    int dir = ok ? recipe_lock(p->store) : -1;
    if (dir >= 0) {
        ok = recipe_publish(dir, name, rows, kept_count, count, jobs);
        recipe_unlock(dir);
    } else ok = false;
    zcl_frame_free(&storage); return ok;
#else
    (void)p; (void)kept; (void)kept_count; (void)delta; (void)delta_count; (void)jobs;
    return false;
#endif
}
bool zcl_dev_warm_tu_produce(const struct zcl_dev_warm_tu_producer *p,
    const struct zcl_dev_warm_tu_recipe *recipes, size_t count)
{
    return zcl_dev_warm_tu_produce_merge(p, NULL, 0, recipes, count, 1);
}
#if defined(__linux__)
static bool recipe_load(int dir, const char *name, struct zcl_dev_warm_tu_ledger *ledger)
{
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    FILE *file = fstat(fd, &st) == 0 && st.st_size > 0 && st.st_size <= LEDGER_FILE_CAP &&
        hint_private_file(fd, st.st_size) ? fdopen(fd, "rb") : NULL;
    if (!file) {
        (void)close(fd);
        return false;
    }
    bool ok = ledger_read(file, st.st_size, ledger);
    return fclose(file) == 0 && ok;
}
#endif
/* Prior producer ledger for (build, epoch); the caller frees the result.
 * False when the store is not canonical private, or the ledger is absent
 * or unreadable. */
bool zcl_dev_warm_tu_producer_ledger(const char *store, const uint8_t build[32],
    const char *epoch, struct zcl_dev_warm_tu_ledger *ledger)
{
#if defined(__linux__)
    char name[RECIPE_NAME_SIZE];
    const struct zcl_dev_warm_tu_producer producer = {store, NULL, epoch, NULL, build, NULL};
    if (!ledger || !zcl_action_root_builtin_dir_canonical(store) ||
        !recipe_name(&producer, name))
        return false;
    int dir = recipe_dir(store, false);
    if (dir < 0) return false;
    bool ok = recipe_load(dir, name, ledger) && close(dir) == 0;
    if (!ok) zcl_dev_warm_tu_ledger_free(ledger);
    return ok;
#else
    (void)store; (void)build; (void)epoch; (void)ledger; return false;
#endif
}

struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_seed_produced(
    const struct zcl_dev_warm_tu_producer *p)
{
    struct zcl_dev_warm_tu_stats stats = {.refused = 1};
#if defined(__linux__)
    char name[RECIPE_NAME_SIZE];
    if (!recipe_producer_valid(p) || !recipe_name(p, name))
        return stats;
    int dir = recipe_dir(p->store, false);
    if (dir < 0) return stats;
    struct zcl_dev_warm_tu_ledger ledger = {0};
    if (recipe_load(dir, name, &ledger) && !ledger.skipped && ledger.count) {
        stats.refused = 0;
        for (size_t i = 0; i < ledger.count; ++i)
            epoch_count(&stats, ledger_seed_row(p->store, p->build_system_id, p->worktree,
                p->epoch, &ledger.entries[i], p->compiler));
    }
    zcl_dev_warm_tu_ledger_free(&ledger);
    (void)close(dir);
#else
    (void)p;
#endif
    return stats;
}
