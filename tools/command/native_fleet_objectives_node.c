/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The native node and host producers behind `fleet.objectives`:
 *          resident memory and tip lag from the same status brief `z23 status`
 *          prints, seconds from process start to serving from the datadir's
 *          boot_status.json beacon, and a read-only dry run of dead tmpfs test
 *          scratch. A node that is down or silent is unmeasured with the reason,
 *          never a fabricated number.
 *
 * Tests never need a live node: options->brief names a file holding a
 * status-brief document that is read instead of asking the node, and
 * options->datadir names the datadir the beacon is read from. */

#include "native_fleet_objectives.h"

#include "base/safe_alloc.h"
#include "config/cli_lane_defaults.h"
#include "controllers/native_handler_body.h"
#include "controllers/status_native_handlers.h"
#include "json/json.h"
#include "platform/time_compat.h"
#include "util/boot_phase.h"
#include "util/boot_status.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#endif

#define OBJ_NODE_DOC_MAX (256u * 1024u)

static void obj_node_reason(struct zcl_objective_value *v, const char *what,
                            const char *detail)
{
    v->measured = false;
    (void)snprintf(v->reason, sizeof(v->reason), "%s%s%s", what,
                   detail && detail[0] ? ": " : "", detail ? detail : "");
}

/* The whole fixture file, NUL-terminated, or NULL. Bounded. */
static char *obj_node_read_file(const char *path, size_t *len_out)
{
    FILE *fp = fopen(path, "rb");
    char *buf;
    size_t got;
    if (!fp)
        return NULL;
    buf = zcl_malloc(OBJ_NODE_DOC_MAX + 1u, "fleet_objectives_node_doc");
    if (!buf) {
        (void)fclose(fp);
        return NULL;
    }
    got = fread(buf, 1, OBJ_NODE_DOC_MAX + 1u, fp);
    if (ferror(fp) || got > OBJ_NODE_DOC_MAX) {
        free(buf);
        (void)fclose(fp);
        return NULL;
    }
    (void)fclose(fp);
    buf[got] = '\0';
    *len_out = got;
    return buf;
}

/* The datadir the node rows read. An explicit one (options->datadir, or the
 * process's -datadir/ZCL_DATADIR) wins. With none, the product's own default
 * stands: this binary's lane default (the dev lane's own, when no node runs
 * there, is not the canonical node) is replaced by the release default
 * `z23 status` reads, through the same cli_lane_defaults.h resolver. A
 * datadir the process resolved some other way is kept. `buf` holds the path
 * when one is built; the result is NULL when nothing resolves. */
static const char *obj_node_target(const struct zcl_objectives_options *options,
                                   char *buf, size_t cap)
{
    const char *bound = zcl_native_command_datadir();
    const char *home = getenv("HOME");
    char lane[512];
    if (options && options->datadir && options->datadir[0])
        return options->datadir;
    if (zcl_native_command_datadir_is_explicit())
        return bound;
    if (!home || !home[0])
        return bound;
    if (bound && bound[0] &&
        !(zcl_cli_lane_default_datadir(lane, sizeof(lane), home) &&
          strcmp(bound, lane) == 0))
        return bound;
    return zcl_cli_release_default_datadir(buf, cap, home) ? buf : NULL;
}

/* The status brief's raw text, a malloc'd string: from options->brief when
 * named, else from the node through the same body `z23 status` runs, within
 * options->node_budget_ms when one is set. NULL, with the reason in v, when
 * none can be had. */
static char *obj_node_fetch(const struct zcl_objectives_options *options,
                            struct zcl_objective_value *v)
{
    char *raw;
    size_t len = 0;
    if (options && options->brief) {
        raw = obj_node_read_file(options->brief, &len);
        if (!raw)
            obj_node_reason(v, "cannot read the status brief", options->brief);
    } else {
        struct zcl_native_body_err err;
        char target_buf[512], bound[512];
        const char *target = obj_node_target(options, target_buf,
                                             sizeof(target_buf));
        const char *now = zcl_native_command_datadir();
        int bound_port = zcl_native_command_rpc_port();
        bool rebind = target && target[0] && strcmp(target, now) != 0 &&
                      !(options && options->datadir);
        memset(&err, 0, sizeof(err));
        /* The call is synchronous: bind the target for it, then give the
         * process back the target it had, so no other row sees the change. */
        (void)snprintf(bound, sizeof(bound), "%s", now);
        if (rebind)
            zcl_native_bridge_bind_rpc(target, ZCL_CLI_RELEASE_RPC_PORT);
        raw = (options && options->node_budget_ms > 0)
                  ? zcl_native_status_brief_body_within(
                        options->node_budget_ms, &err)
                  : zcl_native_status_brief_body(NULL, &err);
        if (rebind)
            zcl_native_bridge_bind_rpc(bound, bound_port);
        if (!raw)
            obj_node_reason(v, "no node answered the status brief", "");
    }
    return raw;
}

void zcl_objectives_node_cache_free(struct zcl_objectives_node_cache *cache)
{
    if (!cache)
        return;
    free(cache->raw);
    cache->raw = NULL;
    cache->filled = false;
}

/* The status brief as a parsed object. With a node cache the node is asked
 * once per run and a failure is remembered too, so a down node costs one
 * wait and one log line, not one per row. False, with the reason in v, when
 * no object can be had. */
static bool obj_node_brief(const struct zcl_objectives_options *options,
                           struct json_value *doc,
                           struct zcl_objective_value *v)
{
    struct zcl_objectives_node_cache *cache =
        options ? options->node_cache : NULL;
    char *own = NULL;
    const char *raw;
    bool ok;
    if (cache) {
        if (!cache->filled) {
            cache->raw = obj_node_fetch(options, v);
            cache->filled = true;
            cache->fetches++;
        }
        raw = cache->raw;
    } else {
        own = obj_node_fetch(options, v);
        raw = own;
    }
    if (!raw) {
        if (!v->reason[0])
            obj_node_reason(v, "no node answered the status brief", "");
        return false;
    }
    json_init(doc);
    ok = json_read(doc, raw, strlen(raw)) && doc->type == JSON_OBJ;
    free(own);
    if (!ok) {
        json_free(doc);
        obj_node_reason(v, "The status brief is not a JSON object. If using a brief file, provide the complete JSON status response, then retry.", "");
    }
    return ok;
}

/* A non-negative integer field; false when absent or not an integer. */
static bool obj_node_int(const struct json_value *doc, const char *key,
                         int64_t *out)
{
    const struct json_value *f = json_get(doc, key);
    if (!f || f->type != JSON_INT || json_get_int(f) < 0)
        return false;
    *out = json_get_int(f);
    return true;
}

struct zcl_objective_value zcl_objectives_node_rss_mb(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v = {0};
    struct json_value doc;
    int64_t rss;
    if (!obj_node_brief(options, &doc, &v))
        return v;
    if (!obj_node_int(&doc, "rss_mb", &rss)) {
        obj_node_reason(&v, "the node did not report rss_mb", "");
    } else {
        v.measured = true;
        v.value = rss;
    }
    json_free(&doc);
    return v;
}

/* Blocks the served tip trails the best height the node knows: the larger of
 * its header height and the best peer's tip, minus the served height. When
 * the node names no served height or no reference, its own `gap` stands. */
static bool obj_node_lag(const struct json_value *doc, int64_t *lag)
{
    int64_t served, header = -1, peer = -1, gap, best;
    bool have_served = obj_node_int(doc, "hstar", &served);
    bool have_header = obj_node_int(doc, "header_height", &header);
    bool have_peer = obj_node_int(doc, "peer_best", &peer);
    if (have_served && (have_header || have_peer)) {
        best = header > peer ? header : peer;
        *lag = best > served ? best - served : 0;
        return true;
    }
    if (obj_node_int(doc, "gap", &gap)) {
        *lag = gap;
        return true;
    }
    return false;
}

struct zcl_objective_value zcl_objectives_node_tip_lag_blocks(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v = {0};
    struct json_value doc;
    int64_t lag;
    if (!obj_node_brief(options, &doc, &v))
        return v;
    if (!obj_node_lag(&doc, &lag)) {
        obj_node_reason(&v, "the node named no served tip to compare", "");
    } else {
        v.measured = true;
        v.value = lag;
    }
    json_free(&doc);
    return v;
}

/* The last entry runs through beacon capture and is not a completed
 * transition interval. Earlier entries name the transition they reach. */
static void obj_node_boot_interval(struct zcl_objective_value *v,
                                   const struct boot_status_snapshot *snap)
{
    int32_t best = -1;
    for (int32_t i = 0; i + 1 < snap->stages_len; i++)
        if (snap->stages[i].ms > 0 &&
            (best < 0 || snap->stages[i].ms > snap->stages[best].ms))
            best = i;
    if (best < 0) return;
    size_t used = strlen(v->note);
    (void)snprintf(v->note + used, sizeof(v->note) - used,
                   "; slowest completed interval to %s: %lld ms",
                   boot_stage_name((enum boot_stage)snap->stages[best].stage),
                   (long long)snap->stages[best].ms);
}

struct zcl_objective_value zcl_objectives_node_warm_restart_s(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v = {0};
    struct boot_status_snapshot snap;
    char why[192];
    char target_buf[512];
    const char *datadir = obj_node_target(options, target_buf,
                                          sizeof(target_buf));
    if (!datadir || !datadir[0]) {
        obj_node_reason(&v, "no datadir to read the boot beacon from", "");
        return v;
    }
    if (!boot_status_read(datadir, &snap, why, sizeof(why))) {
        obj_node_reason(&v, "no readable boot beacon", "");
        return v;
    }
    if (!snap.serving) {
        obj_node_reason(&v, "the latest boot has not reached serving; stage",
                        snap.stage);
        return v;
    }
    v.measured = true;
    v.value = snap.elapsed_s;
    char started[32], updated[32];
    if (snap.started_unix > 0)
        (void)snprintf(started, sizeof(started), "%lld", (long long)snap.started_unix);
    else
        (void)snprintf(started, sizeof(started), "unavailable");
    if (snap.updated_unix > 0)
        (void)snprintf(updated, sizeof(updated), "%lld", (long long)snap.updated_unix);
    else
        (void)snprintf(updated, sizeof(updated), "unavailable");
    if (snap.source_id_sha256[0])
        (void)snprintf(v.note, sizeof(v.note),
                       "latest boot: started_unix=%s updated_unix=%s; source_id_sha256=%s",
                       started, updated, snap.source_id_sha256);
    else
        (void)snprintf(v.note, sizeof(v.note),
                       "latest boot: started_unix=%s updated_unix=%s; source identity unavailable",
                       started, updated);
    obj_node_boot_interval(&v, &snap);
    return v;
}


#if defined(__linux__)
#define OBJ_SHM_ROOT_DEFAULT "/dev/shm/z23-scratch"
#define OBJ_SHM_ROOT_VARIABLE "ZCL_HOST_GC_RAM_SCRATCH_DIR"
#define OBJ_SHM_LOCK_NAME ".z23-runner.lock"
#define OBJ_SHM_KEEP_NAME ".z23-keep"

enum {
    OBJ_SHM_GRACE_SECONDS = 120,
    OBJ_SHM_LEGACY_SECONDS = 6 * 3600,
    OBJ_SHM_KEEP_SECONDS = 6 * 3600,
    OBJ_SHM_KEEP_PRESSURE_SECONDS = 3600,
    OBJ_SHM_PRESSURE_FREE_PCT = 25,
    OBJ_SHM_MAX_DEPTH = 200
};

struct obj_shm_proof {
    int lockfd;
    bool dir_locked;
    bool file_locked;
};

static bool obj_shm_add_bytes(const struct stat *st, uint64_t *bytes)
{
    uint64_t allocated;
    if (st->st_blocks <= 0)
        return true;
    if ((uint64_t)st->st_blocks > UINT64_MAX / 512u)
        goto overflow;
    allocated = (uint64_t)st->st_blocks * 512u;
    if (allocated > UINT64_MAX - *bytes)
        goto overflow;
    *bytes += allocated;
    return true;
overflow:
    errno = EOVERFLOW;
    return false;
}

static int obj_shm_open_dir(int parentfd, const char *name,
                            const struct stat *want)
{
    struct stat got;
    int fd = openat(parentfd, name,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, &got) != 0) {
        int saved = errno;
        (void)close(fd);
        errno = saved;
        return -1;
    }
    if (!S_ISDIR(got.st_mode) || got.st_dev != want->st_dev ||
        got.st_ino != want->st_ino) {
        (void)close(fd);
        errno = ESTALE;
        return -1;
    }
    return fd;
}

static bool obj_shm_walk_entry(int parentfd, const char *name, dev_t dev,
                               unsigned depth, uint64_t *bytes);

static bool obj_shm_walk_children(int fd, dev_t dev, unsigned depth,
                                  uint64_t *bytes)
{
    int dupfd = dup(fd);
    DIR *dir = dupfd >= 0 ? fdopendir(dupfd) : NULL;
    bool ok = true;
    int saved = 0;
    if (!dir) {
        saved = errno;
        if (dupfd >= 0)
            (void)close(dupfd);
        errno = saved;
        return false;
    }
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            saved = errno;
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;
        if (!obj_shm_walk_entry(fd, entry->d_name, dev, depth, bytes)) {
            ok = false;
            saved = errno;
            break;
        }
    }
    if (closedir(dir) != 0 && ok) {
        ok = false;
        saved = errno;
    }
    if (!ok)
        errno = saved;
    return ok;
}

static bool obj_shm_walk_entry(int parentfd, const char *name, dev_t dev,
                               unsigned depth, uint64_t *bytes)
{
    struct stat st;
    bool ok;
    int fd, saved;
    if (fstatat(parentfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT;
    if (S_ISDIR(st.st_mode) && st.st_dev != dev) {
        errno = EXDEV;
        return false;
    }
    if (!obj_shm_add_bytes(&st, bytes))
        return false;
    if (!S_ISDIR(st.st_mode))
        return true;
    if (depth >= OBJ_SHM_MAX_DEPTH) {
        errno = ELOOP;
        return false;
    }
    fd = obj_shm_open_dir(parentfd, name, &st);
    if (fd < 0)
        return errno == ENOENT;
    ok = obj_shm_walk_children(fd, dev, depth + 1, bytes);
    saved = errno;
    if (close(fd) != 0 && ok) {
        ok = false;
        saved = errno;
    }
    if (!ok)
        errno = saved;
    return ok;
}

static int64_t obj_shm_keep_seconds(int parentfd)
{
    struct statfs fs;
    if (fstatfs(parentfd, &fs) != 0 || fs.f_blocks == 0)
        return OBJ_SHM_KEEP_SECONDS;
    if ((uint64_t)fs.f_bavail * 100u <
        (uint64_t)fs.f_blocks * OBJ_SHM_PRESSURE_FREE_PCT)
        return OBJ_SHM_KEEP_PRESSURE_SECONDS;
    return OBJ_SHM_KEEP_SECONDS;
}

static bool obj_shm_keep_fresh(int rootfd, int64_t now, int64_t keep_seconds,
                               bool *fresh)
{
    struct stat st;
    *fresh = false;
    if (fstatat(rootfd, OBJ_SHM_KEEP_NAME, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT;
    if (S_ISREG(st.st_mode))
        *fresh = (int64_t)st.st_mtime > now - keep_seconds;
    return true;
}

static bool obj_shm_try_flock(int fd, bool *locked)
{
    *locked = flock(fd, LOCK_EX | LOCK_NB) == 0;
    return *locked || errno == EWOULDBLOCK || errno == EAGAIN;
}

static void obj_shm_proof_close(int rootfd, struct obj_shm_proof *proof)
{
    if (proof->file_locked)
        (void)flock(proof->lockfd, LOCK_UN);
    if (proof->dir_locked)
        (void)flock(rootfd, LOCK_UN);
    if (proof->lockfd >= 0)
        (void)close(proof->lockfd);
    (void)close(rootfd);
}

static bool obj_shm_lock_proof(int rootfd, struct obj_shm_proof *proof,
                               bool *live)
{
    *proof = (struct obj_shm_proof){.lockfd = -1};
    *live = false;
    if (!obj_shm_try_flock(rootfd, &proof->dir_locked))
        return false;
    if (!proof->dir_locked) {
        *live = true;
        return true;
    }
    proof->lockfd = openat(rootfd, OBJ_SHM_LOCK_NAME,
                           O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (proof->lockfd < 0)
        return errno == ENOENT;
    if (!obj_shm_try_flock(proof->lockfd, &proof->file_locked))
        return false;
    if (!proof->file_locked)
        *live = true;
    return true;
}

static bool obj_shm_root(int parentfd, const char *name, const struct stat *st,
                         int64_t now, int64_t keep_seconds, uint64_t *bytes,
                         bool *dead)
{
    struct obj_shm_proof proof;
    uint64_t seen = 0;
    bool live, fresh, ok;
    int rootfd;
    *dead = false;
    rootfd = obj_shm_open_dir(parentfd, name, st);
    if (rootfd < 0)
        return errno == ENOENT;
    if (!obj_shm_lock_proof(rootfd, &proof, &live)) {
        obj_shm_proof_close(rootfd, &proof);
        return false;
    }
    if (live) {
        obj_shm_proof_close(rootfd, &proof);
        return true;
    }
    if (!obj_shm_keep_fresh(rootfd, now, keep_seconds, &fresh)) {
        obj_shm_proof_close(rootfd, &proof);
        return false;
    }
    if (fresh) {
        obj_shm_proof_close(rootfd, &proof);
        return true;
    }
    int64_t floor = proof.lockfd >= 0 ? OBJ_SHM_GRACE_SECONDS
                                      : OBJ_SHM_LEGACY_SECONDS;
    if ((int64_t)st->st_mtime > now - floor) {
        obj_shm_proof_close(rootfd, &proof);
        return true;
    }
    ok = obj_shm_walk_entry(parentfd, name, st->st_dev, 0, &seen);
    obj_shm_proof_close(rootfd, &proof);
    if (ok) {
        *bytes = seen;
        *dead = true;
    }
    return ok;
}

static bool obj_shm_consider(int parentfd, const char *name, int64_t now,
                             int64_t keep_seconds, uint64_t *bytes)
{
    struct stat st;
    uint64_t seen = 0;
    bool dead;
    if (fstatat(parentfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT;
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid())
        return true;
    if (!obj_shm_root(parentfd, name, &st, now, keep_seconds, &seen, &dead))
        return false;
    if (dead && seen > UINT64_MAX - *bytes) {
        errno = EOVERFLOW;
        return false;
    }
    if (dead)
        *bytes += seen;
    return true;
}

static bool obj_shm_scan(int parentfd, int64_t now, uint64_t *bytes)
{
    int dupfd = dup(parentfd);
    DIR *dir = dupfd >= 0 ? fdopendir(dupfd) : NULL;
    int64_t keep_seconds = obj_shm_keep_seconds(parentfd);
    bool ok = true;
    int saved = 0;
    if (!dir) {
        saved = errno;
        if (dupfd >= 0)
            (void)close(dupfd);
        errno = saved;
        return false;
    }
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            saved = errno;
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;
        if (!obj_shm_consider(parentfd, entry->d_name, now, keep_seconds, bytes)) {
            ok = false;
            saved = errno;
            break;
        }
    }
    if (closedir(dir) != 0 && ok) {
        ok = false;
        saved = errno;
    }
    if (!ok)
        errno = saved;
    return ok;
}
#endif

struct zcl_objective_value zcl_objectives_shm_scratch_dead_bytes(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v = {0};
#if !defined(__linux__)
    (void)options;
    obj_node_reason(&v, "not supported on this host", "");
#else
    const char *root = getenv(OBJ_SHM_ROOT_VARIABLE);
    uint64_t bytes = 0;
    int64_t now = options && options->now > 0 ? options->now : platform_time_wall_unix();
    int parentfd, saved;
    if (!root)
        root = OBJ_SHM_ROOT_DEFAULT;
    if (!root[0]) {
        obj_node_reason(&v, "scratch root disabled by " OBJ_SHM_ROOT_VARIABLE, "");
        return v;
    }
    parentfd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (parentfd < 0 && errno == ENOENT) {
        v.measured = true;
        v.value = 0;
        return v;
    }
    if (parentfd < 0) {
        obj_node_reason(&v, "cannot read scratch root", root);
        return v;
    }
    bool ok = obj_shm_scan(parentfd, now, &bytes);
    saved = errno;
    (void)close(parentfd);
    if (!ok) {
        errno = saved;
        obj_node_reason(&v, "cannot completely measure scratch root", root);
    } else if (bytes > INT64_MAX) {
        obj_node_reason(&v, "dead scratch bytes exceed the reporting range", "");
    } else {
        v.measured = true;
        v.value = (int64_t)bytes;
        (void)snprintf(v.note, sizeof(v.note),
                       "allocated bytes in unlocked, unkept roots past the grace window");
    }
#endif
    return v;
}
