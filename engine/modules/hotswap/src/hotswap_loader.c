/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Stateless native-leaf hot-swap generations. Dynamic loading is DEV-ONLY;
 * pure guards, manifest validation, status, and the release refusal stub
 * compile in every build. A generation may only stage native command leaves.
 * The caller validates the complete batch and publishes one immutable command
 * snapshot after the
 * generation self-test succeeds. No generation code runs before its exported
 * manifest has passed the host ABI/capability/provenance/state contract. */
/* realpath() is declared by <stdlib.h> only under __USE_MISC/__USE_XOPEN_EXTENDED,
 * and the build's -D_POSIX_C_SOURCE=200809L sets neither. Without this the
 * declaration reaches the TU only through the glibc fortify inline that
 * -D_FORTIFY_SOURCE=2 pulls in at -O3 — so any -O0, -U_FORTIFY_SOURCE, or
 * non-glibc build fails with "implicit declaration of realpath", which is a
 * hard error in C23. Matches core/modules/net/src/connman.c and 26 other TUs. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "hotswap/hotswap.h"
#include "hotswap/hotswap_module.h"
#include "hotswap_loader_internal.h"
#include "base/hex.h"
#include "crypto/sha256.h"
#include "json/json.h"
#include "zutf8/zutf8.h"
#include "platform/dlopen_pin.h"
#include "platform/time_compat.h"
#include "util/clientversion.h"
#include "util/log_macros.h"
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#define HOTSWAP_MAX_GENERATIONS 128
struct hotswap_generation {
    uint32_t gen;
    char so_path[512];
    void *handle;                 /* successful mappings are never closed */
    /* Keep the descriptor whose pinned path was passed to dlopen.
     * Reusing that numeric fd while an older handle remains mapped makes the
     * dynamic loader return the older cached object for a different artifact. */
    int artifact_fd;
    /* The actual path passed to dlopen. On Linux this is /proc/self/fd/<fd>;
     * on macOS it is a unique temp copy of the artifact bytes. Kept for
     * diagnostics and for cleanup of rejected macOS temp copies. */
    char mapped_path[512];
    time_t loaded_at;
    size_t replaced_count;
    bool ok;
    bool mapped;
    char rejection_stage[64];
    char error[256];
    char provider_id[96];
    char build_identity[96];
    char source_identity[256];
    char input_digest[128];
    char artifact_sha256[65];
    char mapped_tests_csv[256];
    char probe_tools_csv[256];
};
struct hotswap_rejection {
    bool present;
    uint32_t gen;
    time_t rejected_at;
    char stage[64];
    char error[256];
    char so_path[512];
    char source_identity[256];
};
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static struct hotswap_generation g_gens[HOTSWAP_MAX_GENERATIONS];
static size_t g_gen_count;
static uint32_t g_next_gen = 1;
static uint32_t g_active_gen;
static struct hotswap_rejection g_last_rejection;
static void copy_text(char *dst, size_t dst_sz, const char *src)
{
    if (!dst || dst_sz == 0)
        return;
    snprintf(dst, dst_sz, "%s", src ? src : "");
}

size_t hotswap_generation_count(void)
{
    pthread_mutex_lock(&g_lock);
    size_t n = g_gen_count;
    pthread_mutex_unlock(&g_lock);
    return n;
}

#if !defined(_WIN32)
static bool has_suffix(const char *s, const char *suffix)
{
    if (!s || !suffix)
        return false;
    size_t s_len = strlen(s), suffix_len = strlen(suffix);
    return s_len >= suffix_len &&
           memcmp(s + s_len - suffix_len, suffix, suffix_len) == 0;
}

static bool path_is_under(const char *path, const char *directory)
{
    size_t directory_len = strlen(directory);
    return directory_len > 0 &&
           strncmp(path, directory, directory_len) == 0 &&
           path[directory_len] == '/';
}

/* Lexical admission checks on a candidate artifact path: absolute, no
 * parent-directory escape, and the .so suffix. Returns 0 when every check
 * passes; nonzero with why[] set to the first failure's reason. */
static int path_lexical_check(const char *so_path, char *why, size_t why_sz)
{
    if (so_path[0] != '/') {
        if (why) snprintf(why, why_sz, "Use the full module path, starting with '/'.");
        return 1;
    }
    if (strstr(so_path, "..")) {
        if (why) snprintf(why, why_sz, "Use a module path without '..'; parent-directory references are not allowed.");
        return 1;
    }
    if (!has_suffix(so_path, ".so")) {
        if (why) snprintf(why, why_sz, "Choose a module file whose name ends in .so.");
        return 1;
    }
    return 0;
}

/* Resolves the candidate with realpath() and admits only locations under
 * /tmp or the build/hotswap staging tree. Returns 0 when the resolved
 * location is acceptable; nonzero with why[] set to the reason. */
static int path_location_check(const char *so_path, char *why, size_t why_sz)
{
    char real[PATH_MAX];
    if (!realpath(so_path, real)) {
        if (why) snprintf(why, why_sz, "Cannot resolve the module path. Check that the file exists and its folders are accessible.");
        return 1;
    }
    char real_tmp[PATH_MAX];
    const char *tmp = realpath("/tmp", real_tmp) ? real_tmp : "/tmp";
    bool under_tmp = path_is_under(real, tmp);
    bool under_build = strstr(real, "/build/hotswap/") != NULL;
    if (!under_tmp && !under_build) {
        if (why)
            snprintf(why, why_sz,
                     "The module path %s is outside the allowed staging folders. Place the module under /tmp or build/hotswap and try again.",
                     real);
        return 1;
    }
    return 0;
}
#endif

bool hotswap_path_is_acceptable(const char *so_path, char *why, size_t why_sz)
{
    if (why && why_sz)
        why[0] = '\0';
    if (!so_path || !so_path[0]) {
        if (why) snprintf(why, why_sz, "empty path");
        return false;
    }
#if defined(_WIN32)
    if (why)
        snprintf(why, why_sz,
                 "native Windows DLL hot-swap is disabled pending validated "
                 "PE imports and immutable generation loading");
    return false;
#else
    if (path_lexical_check(so_path, why, why_sz) != 0)
        return false;
    if (access(so_path, R_OK) != 0) {
        if (why) snprintf(why, why_sz, "file does not exist / unreadable");
        return false;
    }
    struct stat st;
    if (lstat(so_path, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (why) snprintf(why, why_sz, "expected a regular module file");
        return false;
    }
    return path_location_check(so_path, why, why_sz) == 0;
#endif
}

#if !defined(_WIN32)
static bool same_dir(const char *a, const char *b)
{
    if (!a || !a[0] || !b || !b[0])
        return false;
    char real_a[PATH_MAX], real_b[PATH_MAX];
    const char *path_a = realpath(a, real_a) ? real_a : a;
    const char *path_b = realpath(b, real_b) ? real_b : b;
    size_t a_len = strlen(path_a), b_len = strlen(path_b);
    if (a_len && path_a[a_len - 1] == '/') a_len--;
    if (b_len && path_b[b_len - 1] == '/') b_len--;
    return a_len == b_len && strncmp(path_a, path_b, a_len) == 0;
}
#endif

bool hotswap_datadir_is_dev(const char *resolved_datadir)
{
#if defined(_WIN32)
    (void)resolved_datadir;
    return false;
#else
    if (!resolved_datadir || !resolved_datadir[0])
        return false;
    const char *home = getenv("HOME");
    if (!home || home[0] != '/')
        return false;
    char exact_dev[PATH_MAX];
    int n = snprintf(exact_dev, sizeof(exact_dev), "%s/.zclassic-c23-dev", home);
    if (n < 0 || (size_t)n >= sizeof(exact_dev))
        return false;
    return same_dir(resolved_datadir, exact_dev);
#endif
}

#if ZCL_HOTSWAP_NATIVE_AVAILABLE
static void rejection_set_locked(uint32_t gen, const char *stage,
                                 const char *error, const char *so_path,
                                 const char *source_identity)
{
    memset(&g_last_rejection, 0, sizeof(g_last_rejection));
    g_last_rejection.present = true;
    g_last_rejection.gen = gen;
    g_last_rejection.rejected_at = platform_time_wall_time_t();
    copy_text(g_last_rejection.stage, sizeof(g_last_rejection.stage), stage);
    copy_text(g_last_rejection.error, sizeof(g_last_rejection.error), error);
    copy_text(g_last_rejection.so_path, sizeof(g_last_rejection.so_path), so_path);
    copy_text(g_last_rejection.source_identity,
              sizeof(g_last_rejection.source_identity), source_identity);
}
#endif

static const char *diagnostic_text(const char *text)
{
    return zutf8_validate_n(text, strlen(text)) ? text : "[invalid UTF-8]";
}

static void generation_json(struct json_value *obj,
                            const struct hotswap_generation *generation)
{
    json_set_object(obj);
    json_push_kv_int(obj, "gen", (int64_t)generation->gen);
    json_push_kv_str(obj, "status",
                     generation->ok
                         ? (generation->gen == g_active_gen
                                ? "active" : "retired_mapped")
                         : "rejected");
    json_push_kv_str(obj, "so_path", diagnostic_text(generation->so_path));
    if (generation->mapped_path[0])
        json_push_kv_str(obj, "mapped_path", diagnostic_text(generation->mapped_path));
    json_push_kv_int(obj, "loaded_at", (int64_t)generation->loaded_at);
    json_push_kv_int(obj, "replaced_count",
                     (int64_t)generation->replaced_count);
    json_push_kv_bool(obj, "ok", generation->ok);
    json_push_kv_bool(obj, "mapped", generation->mapped);
    json_push_kv_str(obj, "provider_id", diagnostic_text(generation->provider_id));
    json_push_kv_str(obj, "build_identity", diagnostic_text(generation->build_identity));
    json_push_kv_str(obj, "source_identity", diagnostic_text(generation->source_identity));
    json_push_kv_str(obj, "input_content_sha256", diagnostic_text(generation->input_digest));
    json_push_kv_str(obj, "artifact_sha256", diagnostic_text(generation->artifact_sha256));
    json_push_kv_bool(obj, "artifact_hash_available",
                      generation->artifact_sha256[0] != '\0');
    json_push_kv_bool(obj, "artifact_inode_pinned",
                      generation->mapped && generation->artifact_fd >= 0);
    json_push_kv_str(obj, "mapped_tests", diagnostic_text(generation->mapped_tests_csv));
    json_push_kv_str(obj, "probe_tools", diagnostic_text(generation->probe_tools_csv));
    if (generation->rejection_stage[0])
        json_push_kv_str(obj, "rejection_stage", diagnostic_text(generation->rejection_stage));
    if (generation->error[0])
        json_push_kv_str(obj, "error", diagnostic_text(generation->error));
}

bool hotswap_dump_state_json(struct json_value *out, const char *key)
{
    (void)key;
    if (!out)
        return false;
    json_set_object(out);
    json_push_kv_str(out, "schema", "zcl.hotswap_generation.v2");
    json_push_kv_bool(out, "available",
                      hotswap_native_activation_available());
    if (!hotswap_native_activation_available())
        json_push_kv_str(out, "note", hotswap_native_unavailable_reason());
    json_push_kv_bool(out, "ephemeral", true);
    json_push_kv_str(out, "mapping_policy",
                     "successful_generations_permanently_mapped");
    json_push_kv_str(out, "artifact_inode_policy",
                     "successful_generation_fd_pinned");
    json_push_kv_str(out, "admitted_provider_class", "native.leaves");
    json_push_kv_str(out, "input_hash_scope", "source_headers_flags");
    json_push_kv_str(out, "artifact_hash_scope", "shared_object_bytes");

    pthread_mutex_lock(&g_lock);
#ifdef ZCL_TESTING
    /* Synthetic telemetry is scoped to this dump and restored under g_lock. */
    bool fixture = key && strncmp(key, "test:utf8:", 10) == 0;
    struct hotswap_generation saved_generation = g_gens[0];
    struct hotswap_rejection saved_rejection = g_last_rejection;
    size_t saved_count = g_gen_count;
    if (fixture) {
        g_gens[0] = (struct hotswap_generation){0};
        g_gen_count = 1;
        g_last_rejection = (struct hotswap_rejection){.present = true};
        copy_text(g_gens[0].error, sizeof(g_gens[0].error), key + 10);
        copy_text(g_gens[0].mapped_tests_csv, sizeof(g_gens[0].mapped_tests_csv), key + 10);
        copy_text(g_last_rejection.so_path, sizeof(g_last_rejection.so_path), key + 10);
    }
#endif
    json_push_kv_int(out, "generation_count", (int64_t)g_gen_count);
    json_push_kv_int(out, "next_gen", (int64_t)g_next_gen);
    json_push_kv_int(out, "active_generation", (int64_t)g_active_gen);

    struct json_value generations = {0};
    json_set_array(&generations);
    struct json_value rejected = {0};
    json_set_array(&rejected);
    for (size_t i = 0; i < g_gen_count; i++) {
        struct json_value obj = {0};
        generation_json(&obj, &g_gens[i]);
        json_push_back(&generations, &obj);
        if (!g_gens[i].ok)
            json_push_back(&rejected, &obj);
        json_free(&obj);
    }
    json_push_kv(out, "generations", &generations);
    json_push_kv(out, "rejected_generations", &rejected);
    json_free(&generations);
    json_free(&rejected);

    struct json_value last = {0};
    json_set_object(&last);
    json_push_kv_bool(&last, "present", g_last_rejection.present);
    if (g_last_rejection.present) {
        json_push_kv_int(&last, "gen", (int64_t)g_last_rejection.gen);
        json_push_kv_int(&last, "rejected_at",
                         (int64_t)g_last_rejection.rejected_at);
        json_push_kv_str(&last, "stage", diagnostic_text(g_last_rejection.stage));
        json_push_kv_str(&last, "error", diagnostic_text(g_last_rejection.error));
        json_push_kv_str(&last, "so_path", diagnostic_text(g_last_rejection.so_path));
        json_push_kv_str(&last, "source_identity",
                         diagnostic_text(g_last_rejection.source_identity));
    }
    json_push_kv(out, "last_rejection", &last);
    json_free(&last);
#ifdef ZCL_TESTING
    if (fixture) {
        g_gens[0] = saved_generation;
        g_last_rejection = saved_rejection;
        g_gen_count = saved_count;
    }
#endif
    pthread_mutex_unlock(&g_lock);

    /* Merge module-ABI telemetry into the same `z23 dumpstate hotswap`
     * document (takes its own lock). */
    hotswap_activate_dump_json(out);
    return true;
}

#if (defined(ZCL_DEV_BUILD) && !defined(_WIN32)) || defined(ZCL_TESTING)
/* Loads are serialized under g_lock, so only the current stack transaction is
 * ever reachable. */
static thread_local struct hotswap_leaf_tx *g_active_leaf_tx;

static bool leaf_name_valid(const char *path)
{
    for (;;) {
        size_t n = strspn(path, "abcdefghijklmnopqrstuvwxyz"
                                "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-");
        if (!n) return false;
        if (!path[n]) return true;
        if (path[n] != '.') return false;
        path += n + 1;
    }
}

static bool hotswap_leaf_stage_thunk(const char *path,
                                     zcl_command_handler_fn handler)
{
    struct hotswap_leaf_tx *tx = g_active_leaf_tx;
    if (!tx)
        return false;
    if (tx->staged_count >= ZCL_HOTSWAP_GEN_MAX_REPLACED) {
        tx->stage_failed = true;
        copy_text(tx->stage_error, sizeof(tx->stage_error),
                  "generation staged too many native leaves");
        return false;
    }
    char *name = tx->names[tx->staged_count];
    size_t cap = sizeof(tx->names[0]);
    size_t n = path ? strnlen(path, cap) : cap;
    if (n < cap) memcpy(name, path, n + 1);
    if (n == cap || !leaf_name_valid(name) || !handler) {
        tx->stage_failed = true;
        copy_text(tx->stage_error, sizeof(tx->stage_error),
                  "generation staged a malformed native leaf");
        return false;
    }
    for (size_t i = 0; i < tx->staged_count; i++) {
        if (strcmp(tx->staged[i].path, name) == 0) {
            tx->stage_failed = true;
            snprintf(tx->stage_error, sizeof(tx->stage_error),
                     "generation staged duplicate leaf '%s'", name);
            return false;
        }
    }
    tx->staged[tx->staged_count++] =
        (struct zcl_hotswap_leaf_replacement){ .path = name, .handler = handler };
    return true;
}

static void snapshot_text(char *dst, size_t capacity, const char *src)
{
    size_t n = src ? strnlen(src, capacity) : 0;
    if (n == capacity) n = 0;
    if (n) memcpy(dst, src, n);
    dst[n] = '\0';
}

static void manifest_copy(struct hotswap_generation *slot,
                          struct hotswap_load_report *report,
                          const struct zcl_hotswap_manifest_v2 *manifest)
{
#define SNAPSHOT(field, limit) do {                                          \
        snapshot_text(slot->field, limit, manifest->field);                  \
        copy_text(report->field, sizeof(report->field), slot->field);        \
    } while (0)
    SNAPSHOT(provider_id, sizeof(slot->provider_id));
    SNAPSHOT(build_identity, 65);
    SNAPSHOT(source_identity, sizeof(slot->source_identity));
    SNAPSHOT(input_digest, 65);
#undef SNAPSHOT
    snapshot_text(slot->mapped_tests_csv, sizeof(slot->mapped_tests_csv),
                  manifest->mapped_tests_csv);
    snapshot_text(slot->probe_tools_csv, sizeof(slot->probe_tools_csv),
                  manifest->probe_tools_csv);
}

#ifdef ZCL_TESTING
bool hotswap_test_stage(struct hotswap_leaf_tx *tx, const char *path,
                        zcl_command_handler_fn handler)
{
    struct hotswap_leaf_tx *previous = g_active_leaf_tx;
    g_active_leaf_tx = tx;
    bool ok = hotswap_leaf_stage_thunk(path, handler);
    g_active_leaf_tx = previous;
    return ok;
}

void hotswap_test_snapshot(struct hotswap_load_report *report,
                           const struct zcl_hotswap_manifest_v2 *manifest)
{
    struct hotswap_generation slot = {0};
    manifest_copy(&slot, report, manifest);
}
#endif
#endif

/* Host exclusions nest INSIDE the plain `#ifdef ZCL_DEV_BUILD` region so a
 * dl* call site can never leave the dev-only region (check-hotswap-dev-only
 * reads that exact toggle; a release build must link zero dl* code). */
#ifdef ZCL_DEV_BUILD
#if !defined(_WIN32)

#include <dlfcn.h>

static bool artifact_sha256_fd(int fd, char hex_out[65])
{
    if (fd < 0 || !hex_out || lseek(fd, 0, SEEK_SET) < 0)
        return false;
    hex_out[0] = '\0';
    struct sha256_ctx context;
    sha256_init(&context);
    unsigned char buffer[64 * 1024];
    for (;;) {
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count > 0) {
            sha256_write(&context, buffer, (size_t)count);
            continue;
        }
        if (count == 0)
            break;
        if (errno == EINTR)
            continue;
        return false;
    }
    if (lseek(fd, 0, SEEK_SET) < 0)
        return false;
    unsigned char digest[SHA256_OUTPUT_SIZE];
    sha256_finalize(&context, digest);
    zcl_hex_encode(digest, SHA256_OUTPUT_SIZE, hex_out);
    return true;
}

/* Opens the candidate artifact, verifies it is a regular file, and hashes it
 * through the pinned descriptor. Returns the open descriptor, or -1 when any
 * step fails (an already-opened descriptor is closed before returning). */
static int artifact_open_and_hash(const char *so_path, char hex_out[65])
{
    int artifact_fd = open(so_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (artifact_fd < 0)
        return -1;
    struct stat artifact_stat;
    if (fstat(artifact_fd, &artifact_stat) != 0 ||
        !S_ISREG(artifact_stat.st_mode) ||
        !artifact_sha256_fd(artifact_fd, hex_out)) {
        close(artifact_fd);
        return -1;
    }
    return artifact_fd;
}

static struct hotswap_generation *generation_add_locked(uint32_t gen,
                                                         const char *so_path,
                                                         void *handle,
                                                         int artifact_fd)
{
    struct hotswap_generation *slot = NULL;
    if (g_gen_count < HOTSWAP_MAX_GENERATIONS) {
        slot = &g_gens[g_gen_count++];
    } else {
        /* Rejected generations are already dlclose'd and no router snapshot
         * can reference them. Reuse those diagnostic slots so malformed edit
         * attempts cannot exhaust an otherwise healthy hot-swap host. */
        for (size_t i = 0; i < g_gen_count; i++) {
            if (!g_gens[i].ok && !g_gens[i].mapped && !g_gens[i].handle) {
                slot = &g_gens[i];
                break;
            }
        }
    }
    if (!slot)
        return NULL;
    memset(slot, 0, sizeof(*slot));
    slot->gen = gen;
    slot->handle = handle;
    slot->artifact_fd = artifact_fd;
    slot->loaded_at = platform_time_wall_time_t();
    copy_text(slot->so_path, sizeof(slot->so_path), so_path);
    return slot;
}

/* Manifest-stage checks shared by every provider class: resolve the exported
 * manifest symbol, capture provenance once its schema proves every field
 * exists, validate it, and enforce the requested probe. Returns 0 with
 * *manifest_out set on success; nonzero with why[] describing the first
 * failure so the caller rejects at the "manifest" stage. g_lock is HELD. */
static int manifest_probe_check_locked(
    void *handle, const char *required_probe,
    struct hotswap_generation *slot, struct hotswap_load_report *report,
    const struct zcl_hotswap_manifest_v2 **manifest_out,
    char *why, size_t why_sz)
{
    dlerror();
    const struct zcl_hotswap_manifest_v2 *manifest =
        dlsym(handle, "zcl_hotswap_manifest_v2");
    const char *manifest_symbol_error = dlerror();
    if (!manifest || manifest_symbol_error) {
        snprintf(why, why_sz, "missing zcl_hotswap_manifest_v2: %s",
                 manifest_symbol_error ? manifest_symbol_error :
                                         "symbol not found");
        return 1;
    }
    /* Once the exported object's schema and byte size prove all fields exist,
     * capture bounded provenance even when a later ABI/capability/identity
     * check rejects it. Rejected generations must remain diagnosable. */
    if (manifest->schema_version == ZCL_HOTSWAP_MANIFEST_SCHEMA_V2 &&
        manifest->struct_size == sizeof(*manifest))
        manifest_copy(slot, report, manifest);
    if (!hotswap_manifest_v2_validate(manifest, why, why_sz))
        return 1;
    if (!required_probe || !required_probe[0] ||
        strcmp(required_probe, manifest->probe_tools_csv) != 0) {
        (void)snprintf(why, why_sz,
                       "requested probe mismatch: requested=%s manifest=%s",
                       required_probe ? required_probe : "",
                       manifest->probe_tools_csv);
        return 1;
    }
    *manifest_out = manifest;
    return 0;
}

static bool generation_reject_locked(struct hotswap_generation *slot,
                                     struct hotswap_load_report *report,
                                     const char *stage, const char *error)
{
    copy_text(report->rejection_stage, sizeof(report->rejection_stage), stage);
    copy_text(report->error, sizeof(report->error), error);
    if (slot) {
        copy_text(slot->rejection_stage, sizeof(slot->rejection_stage), stage);
        copy_text(slot->error, sizeof(slot->error), error);
        slot->ok = false;
        slot->mapped = false;
        rejection_set_locked(slot->gen, stage, error, slot->so_path,
                             slot->source_identity);
        if (slot->handle) {
            dlclose(slot->handle);
            slot->handle = NULL;
        }
        if (slot->mapped_path[0]) {
            platform_dlopen_pin_path_cleanup(slot->mapped_path);
            slot->mapped_path[0] = '\0';
        }
        if (slot->artifact_fd >= 0) {
            close(slot->artifact_fd);
            slot->artifact_fd = -1;
        }
    } else {
        rejection_set_locked(report->gen, stage, error, "",
                             report->source_identity);
    }
    LOG_WARN("hotswap", "generation rejected stage=%s: %s", stage, error);
    return false;
}

static bool load_precheck(const char *so_path, const char *resolved_datadir,
                          bool commit_cb_present,
                          struct hotswap_load_report *report)
{
    if (!report)
        return false;
    memset(report, 0, sizeof(*report));
    if (!commit_cb_present) {
        copy_text(report->rejection_stage, sizeof(report->rejection_stage),
                  "precheck");
        copy_text(report->error, sizeof(report->error),
                  "no transactional commit callback supplied");
        return false;
    }
    if (!hotswap_datadir_is_dev(resolved_datadir)) {
        copy_text(report->rejection_stage, sizeof(report->rejection_stage),
                  "precheck");
        snprintf(report->error, sizeof(report->error),
                 "refusing hot-swap outside exact dev datadir: '%s'",
                 resolved_datadir ? resolved_datadir : "");
        return false;
    }
    char why[192] = {0};
    if (!hotswap_path_is_acceptable(so_path, why, sizeof(why))) {
        copy_text(report->rejection_stage, sizeof(report->rejection_stage),
                  "precheck");
        snprintf(report->error, sizeof(report->error),
                 "rejected so_path: %s", why);
        return false;
    }
    return true;
}

/* Result of the shared load core (dlopen + hash + register + manifest
 * validation), common to every provider class. */
struct hotswap_prepared {
    struct hotswap_generation *slot;
    const struct zcl_hotswap_manifest_v2 *manifest;
    zcl_hotswap_gen_init_fn gen_init;
    uint32_t gen;
};

/* Shared dlopen/hash/register/manifest-validate/probe-match core. ASSUMES
 * g_lock is HELD and load_precheck already passed. On success returns true with
 * *out fully filled and the lock STILL HELD; on failure returns false (report
 * populated via generation_reject_locked) with the lock STILL HELD. The caller
 * unlocks in both cases. Provider-agnostic: the caller supplies the host vtable
 * and staging transaction after this returns. */
static bool load_prepare_locked(const char *so_path, const char *required_probe,
                                struct hotswap_load_report *report,
                                struct hotswap_prepared *out)
{
    memset(out, 0, sizeof(*out));
    int artifact_fd = artifact_open_and_hash(so_path, report->artifact_sha256);
    if (artifact_fd < 0)
        return generation_reject_locked(
            NULL, report, "artifact_hash",
            "could not pin and hash a regular generation artifact");
    /* Hash and dlopen the same pinned inode. Opening by the original pathname
     * after hashing creates a replacement race during rapid editor/build
     * activity; platform_dlopen_pin_path() keeps identity exact through the
     * loader call. */
    char pinned_path[512];
    if (!platform_dlopen_pin_path(artifact_fd, report->artifact_sha256,
                                  pinned_path, sizeof(pinned_path))) {
        close(artifact_fd);
        return generation_reject_locked(
            NULL, report, "artifact_pin",
            "could not produce a pinned dlopen path");
    }
    void *handle = dlopen(pinned_path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        const char *dl_error = dlerror();
        char error[256];
        snprintf(error, sizeof(error), "dlopen failed: %s",
                 dl_error ? dl_error : "(unknown)");
        platform_dlopen_pin_path_cleanup(pinned_path);
        close(artifact_fd);
        return generation_reject_locked(NULL, report, "dlopen", error);
    }

    uint32_t gen = g_next_gen++;
    report->gen = gen;
    struct hotswap_generation *slot =
        generation_add_locked(gen, so_path, handle, artifact_fd);
    if (!slot) {
        char error[128];
        snprintf(error, sizeof(error), "generation registry full (%d)",
                 HOTSWAP_MAX_GENERATIONS);
        dlclose(handle);
        platform_dlopen_pin_path_cleanup(pinned_path);
        close(artifact_fd);
        return generation_reject_locked(NULL, report, "registry", error);
    }
    copy_text(slot->mapped_path, sizeof(slot->mapped_path), pinned_path);
    copy_text(slot->artifact_sha256, sizeof(slot->artifact_sha256),
              report->artifact_sha256);

    char why[256] = {0};
    const struct zcl_hotswap_manifest_v2 *manifest = NULL;
    if (manifest_probe_check_locked(handle, required_probe, slot, report,
                                    &manifest, why, sizeof(why)) != 0)
        return generation_reject_locked(slot, report, "manifest", why);

    dlerror();
    zcl_hotswap_gen_init_fn gen_init = NULL;
    *(void **)(&gen_init) = dlsym(handle, "zcl_hotswap_gen_init");
    const char *init_symbol_error = dlerror();
    if (!gen_init || init_symbol_error) {
        snprintf(why, sizeof(why), "missing zcl_hotswap_gen_init: %s",
                 init_symbol_error ? init_symbol_error : "symbol not found");
        return generation_reject_locked(slot, report, "manifest", why);
    }

    out->slot = slot;
    out->manifest = manifest;
    out->gen_init = gen_init;
    out->gen = gen;
    return true;
}

/* Shared entry preamble: precheck + acquire g_lock + run the load core. On
 * success returns true with g_lock HELD and *prep filled; on failure returns
 * false with g_lock NOT held (report populated). */
static bool load_enter(const char *so_path, const char *resolved_datadir,
                       bool commit_cb_present, const char *required_probe,
                       struct hotswap_load_report *report,
                       struct hotswap_prepared *prep)
{
    if (!load_precheck(so_path, resolved_datadir, commit_cb_present, report)) {
        if (report) {
            pthread_mutex_lock(&g_lock);
            rejection_set_locked(0, report->rejection_stage, report->error,
                                 so_path, "");
            pthread_mutex_unlock(&g_lock);
            LOG_WARN("hotswap", "%s", report->error);
        }
        return false;
    }
    pthread_mutex_lock(&g_lock);
    if (!load_prepare_locked(so_path, required_probe, report, prep)) {
        pthread_mutex_unlock(&g_lock);
        return false;
    }
    return true;
}

bool hotswap_load_leaves(const char *so_path,
                         const char *datadir,
                         const char *probe_leaf,
                         zcl_hotswap_leaf_commit_cb commit_cb,
                         void *ctx,
                         struct hotswap_load_report *report)
{
    struct hotswap_prepared prep;
    if (!load_enter(so_path, datadir, commit_cb != NULL, probe_leaf, report,
                    &prep))
        return false;

    struct zcl_hotswap_host host = {
        .abi_version = ZCL_HOTSWAP_HOST_ABI_V4,
        .struct_size = ZCL_HOTSWAP_HOST_STRUCT_SIZE_V4,
        .gen = prep.gen,
        .capabilities = ZCL_HOTSWAP_V4_HOST_CAPABILITIES,
        .leaf_stage = hotswap_leaf_stage_thunk,
    };
    struct hotswap_leaf_tx tx = {0};
    g_active_leaf_tx = &tx;
    bool init_ok = prep.gen_init(&host);
    g_active_leaf_tx = NULL;
    if (!init_ok || tx.stage_failed || tx.staged_count == 0) {
        const char *error = tx.stage_error[0]
            ? tx.stage_error
            : (tx.staged_count == 0
                   ? "generation staged no native leaves"
                   : "generation init returned false");
        bool result = generation_reject_locked(prep.slot, report, "init", error);
        pthread_mutex_unlock(&g_lock);
        return result;
    }

    char why[256] = {0};
    if (!prep.manifest->self_test(&host, why, sizeof(why))) {
        why[sizeof(why) - 1] = '\0';
        bool result = generation_reject_locked(
            prep.slot, report, "self_test",
            why[0] ? why : "generation self-test returned false");
        pthread_mutex_unlock(&g_lock);
        return result;
    }

    why[0] = '\0';
    if (!commit_cb(ctx, prep.gen, tx.staged, tx.staged_count,
                   why, sizeof(why))) {
        why[sizeof(why) - 1] = '\0';
        bool result = generation_reject_locked(
            prep.slot, report, "commit",
            why[0] ? why : "transactional leaf commit failed");
        pthread_mutex_unlock(&g_lock);
        return result;
    }

    prep.slot->ok = true;
    prep.slot->mapped = true;
    prep.slot->replaced_count = tx.staged_count;
    g_active_gen = prep.gen;
    report->ok = true;
    report->replaced_count = tx.staged_count;
    for (size_t i = 0; i < tx.staged_count; i++)
        copy_text(report->replaced[i], sizeof(report->replaced[i]),
                  tx.staged[i].path);

    pthread_mutex_unlock(&g_lock);
    return true;
}

#else
#define ZCL_HOTSWAP_LOADER_UNAVAILABLE 1
#endif /* POSIX */
#else
#define ZCL_HOTSWAP_LOADER_UNAVAILABLE 1
#endif /* ZCL_DEV_BUILD */

#ifdef ZCL_HOTSWAP_LOADER_UNAVAILABLE
/* Unsupported platform or release build: fail closed. */

bool hotswap_load_leaves(const char *so_path,
                         const char *datadir,
                         const char *probe_leaf,
                         zcl_hotswap_leaf_commit_cb commit_cb,
                         void *ctx,
                         struct hotswap_load_report *report)
{
    (void)so_path;
    (void)datadir;
    (void)probe_leaf;
    (void)commit_cb;
    (void)ctx;
    if (!report)
        return false;
    memset(report, 0, sizeof(*report));
    copy_text(report->rejection_stage, sizeof(report->rejection_stage),
              hotswap_native_unavailable_stage());
    copy_text(report->error, sizeof(report->error),
              hotswap_native_unavailable_reason());
    return false;
}

#endif /* ZCL_HOTSWAP_LOADER_UNAVAILABLE */
#undef ZCL_HOTSWAP_LOADER_UNAVAILABLE
