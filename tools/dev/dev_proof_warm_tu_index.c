/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Publish and resolve untrusted warm translation-unit hints. */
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
#include "sha3/sha3.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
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

static int hint_store(const char *store)
{
    if (!zcl_action_root_builtin_dir_canonical(store) || !store[1]) return -1;
    char path[PATH_MAX];
    memcpy(path, store + 1, strlen(store));
    int dir = open("/", HINT_DIR_FLAGS);
    char *save;
    for (char *part = strtok_r(path, "/", &save); dir >= 0 && part;
         part = strtok_r(NULL, "/", &save)) {
        int next = openat(dir, part, HINT_DIR_FLAGS);
        (void)close(dir);
        dir = next;
    }
    return dir;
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

/* Synthetic filenames can make the map affect the same source differently
 * at each cwd. Refuse #line, numeric markers and comments after '#' in the
 * relocatable subset. The existing lexical policy refuses splices/digraphs. */
bool zcl_dev_warm_tu_source_relocatable(const char *bytes, size_t count,
    unsigned *directive)
{
    const char line[] = "line";
    unsigned state = *directive;
    for (size_t i = 0; i < count; ++i) {
        char ch = bytes[i];
        if (state == 1 && strchr(" \t\v\f", ch)) continue;
        if (state == 1 && strchr("/0123456789", ch)) return false;
        if (state && ch == line[state - 1]) {
            if (++state == sizeof(line)) return false;
        } else {
            state = ch == '#' ? 1u : 0u;
        }
    }
    *directive = state;
    return true;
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

static bool epoch_paths_match(const struct zcl_action_root_request *action,
    const struct zcl_dev_warm_tu_epoch_unit *unit, struct epoch_paths *paths)
{
    size_t len = strlen(unit->object);
    int obj = snprintf(paths->object, sizeof(paths->object), "%s/%s",
                       unit->epoch, unit->object);
    int dep = snprintf(paths->dep, sizeof(paths->dep), "%s/%s",
                       unit->epoch, unit->depfile);
    return obj > 0 && (size_t)obj < sizeof(paths->object) &&
        dep == obj && len > 2 && strlen(unit->depfile) == len &&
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
