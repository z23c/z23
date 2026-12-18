/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: verify a public catalog offer before asking to receive an app. */
#include "command/native_command.h"
#include "command/native_app_compose.h"
#include "command/native_app_front_door.h"
#include "command/native_app_offer.h"
#include "command/native_app_get_stage.h"
#include "command/native_app_network_row.h"
#include "command/native_app_fetch_progress.h"
#include "command/native_dev_land_remote_shared.h"
#include "command/native_zcode_package_copy.h"
#include "command/app_image.h"
#include "base/safe_alloc.h"
#include "base/hex.h"
#include "json/json.h"
#include "vcs/bundle_carry.h"
#include "platform/time_compat.h"
#include "platform/rng.h"
#include "platform/private_directory.h"
#include "platform/directory_compat.h"
#include "platform/directory_transaction.h"
#include "platform/file_metadata.h"
#include "platform/path_compat.h"
#include "platform/toolchain.h"
#include "crypto/sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define AG_COMMAND "app.get"
#define AG_PATH 4400
#define AG_ATTEMPTS 4u
#define AG_BUDGET_MS 300000

static bool ag_hex(const char *text, size_t bytes);

static bool ag_same_identity(const struct zcl_app_offer *a, const struct zcl_app_offer *b)
{
    return !strcmp(a->name, b->name) && !strcmp(a->root, b->root) &&
           !strcmp(a->publisher, b->publisher);
}

static bool ag_copy_data(struct json_value *out, const struct json_value *in,
                         const char *key)
{
    const struct json_value *v = json_get(in, key);
    return !v || json_push_kv(out, key, v);
}

/* Forward only the exact plan generated for this received copy. */
static void ag_build_recovery(struct zcl_command_reply *out,
                              const struct zcl_command_reply *inner,
                              const char *datadir)
{
    const char *copy = zcl_package_copy_str(&inner->data, "copy");
    if (!copy || !copy[0] || !datadir || !datadir[0]) return;
    const char *kv[] = {"copy", copy, "datadir", datadir};
    struct json_value input;
    bool built = zcl_app_input(&input, kv, 4);
    char wire[sizeof(out->next[0].input_json)];
    size_t n = built ? json_write(&input, wire, sizeof(wire)) : 0;
    if (n && n < sizeof(wire)) {
        for (size_t i = 0; i < inner->next_count; ++i) {
            const struct zcl_command_next *next = &inner->next[i];
            if (!strcmp(next->command, "app.build") && !strcmp(next->input_json, wire)) {
                if (zcl_command_reply_add_next(out, "app.build", wire, next->reason))
                    (void)snprintf(out->error.next_action, sizeof(out->error.next_action),
                        "%s", inner->error.next_action);
                break;
            }
        }
    }
    json_free(&input);
}

static bool ag_hash(const char *path, const struct zcl_app_offer *offer)
{
    struct platform_file_metadata md;
    char sha[65];
    return platform_file_metadata_read(path, &md) == PLATFORM_FILE_METADATA_OK &&
           offer->size >= 0 && md.size == (uint64_t)offer->size &&
           zcl_dlr_file_sha256(path, sha) &&
           !strcmp(sha, offer->sha256);
}

static bool ag_fetch_input(const struct zcl_app_offer_row *row,
                           const struct zcl_app_offer_row *peers_rows,
                           size_t peers_count, const char *path,
                           struct json_value *in)
{
    const struct zcl_app_offer *o = &row->offer;
    char noise[72];
    const char *peer = zcl_app_offer_peer_selector(row, noise);
    const char *kv[] = {"root", o->carrier, "sha256", o->sha256,
                        "out", path, "peer", peer};
    bool built = zcl_app_input(in, kv, 8) &&
        json_push_kv_int(in, "size", o->size);
    if (built && row->has_v2 && !strcmp(row->offer_v2.route.transport, "tcp"))
        built = json_push_kv_str(in, "endpoint", row->offer_v2.route.endpoint);
    if (built)
        built = zcl_app_offer_push_swarm_peers(row, peers_rows, peers_count, in);
    return built;
}

static bool ag_fetch(const struct zcl_app_offer_row *row,
                     const struct zcl_app_offer_row *peers_rows,
                     size_t peers_count, const char *path,
                     int64_t timeout_s, struct zcl_command_reply *out)
{
    struct json_value in;
    bool built = ag_fetch_input(row, peers_rows, peers_count, path, &in) &&
                 json_push_kv_int(&in, "timeout_s", timeout_s);
    bool ok = built && zcl_app_offer_call(ZCL_APP_OFFER_BUNDLE_FETCH, &in, out);
    json_free(&in);
    if (!built) zcl_command_reply_init(out, "zcl.app_get.inner.v1");
    return ok;
}

static bool ag_list(struct zcl_command_reply *reply,
                    const struct zcl_app_offer_row *rows, size_t count)
{
    struct json_value lines;
    json_init(&lines);
    json_set_array(&lines);
    size_t identities = 0;
    for (size_t i = 0; i < count; i++) {
        bool seen = false;
        for (size_t j = 0; j < i; j++)
            if (ag_same_identity(&rows[i].offer, &rows[j].offer)) { seen = true; break; }
        if (seen) continue;
        char line[512], age[32], shortfp[20];
        zcl_app_offer_age(rows[i].created_at, platform_time_wall_unix(), age, sizeof(age));
        if (!zcl_app_short_fingerprint(rows[i].offer.publisher, shortfp)) { json_free(&lines); return false; }
        int n = snprintf(line, sizeof(line), "%s %s %.16s %s ago",
                         rows[i].offer.name, shortfp, rows[i].offer.root, age);
        struct json_value item;
        json_init(&item);
        json_set_str(&item, line);
        bool ok = n > 0 && (size_t)n < sizeof(line) && json_push_back(&lines, &item);
        json_free(&item);
        if (!ok) { json_free(&lines); return false; }
        identities++;
    }
    bool ok = json_push_kv(&reply->data, "lines", &lines) &&
              json_push_kv_int(&reply->data, "count", (int64_t)identities);
    json_free(&lines);
    return ok;
}

struct ag_one {
    const struct zcl_app_offer_row *row, *peers_rows;
    size_t peers_count;
    const char *datadir, *token;
    const struct json_value *input;
    struct zcl_command_reply *reply;
    char dir[AG_PATH], path[AG_PATH], receive_plan[65];
    uint8_t plan[32];
    struct zcl_command_reply inner;
    bool created;
    /* Set by the fetch worker so a caller that could not show the
     * download window can still use the fetch that already ran. */
    bool fetch_ran, fetch_ok;
    int64_t fetch_timeout_s;
};

struct ag_private_stage {
    struct platform_directory_transaction dir;
#if defined(_WIN32)
    struct platform_directory_path_pin pin;
    struct platform_directory_identity held_id;
    bool has_pin;
#else
    int parent;
#endif
    char anchor[AG_PATH], leaf[48];
};
static bool ag_stage_paths(struct ag_private_stage *p, struct ag_one *s,
                           const char *anchor)
{
    int n = snprintf(p->leaf, sizeof(p->leaf), ".app-get-%s", s->token);
    int d = snprintf(s->dir, sizeof(s->dir), "%s/%s", anchor, p->leaf);
    int f = snprintf(s->path, sizeof(s->path), "%s/offer.z23share", s->dir);
    return n > 0 && (size_t)n < sizeof(p->leaf) && d > 0 &&
           (size_t)d < sizeof(s->dir) && f > 0 && (size_t)f < sizeof(s->path);
}
#if defined(_WIN32)
static bool ag_same_vol_file(uint64_t vol_a, uint64_t low_a, uint64_t high_a,
                             uint64_t vol_b, uint64_t low_b, uint64_t high_b)
{
    return vol_a == vol_b && low_a == low_b && high_a == high_b;
}
static bool ag_private_bound(const struct ag_private_stage *p, const char *path)
{
    if (!p || !p->has_pin || p->dir.native == UINTPTR_MAX || !path || !path[0])
        return false;
    struct platform_directory_identity held, named, full_id;
    if (!platform_directory_transaction_identity(&p->dir, &held) ||
        !ag_same_vol_file(held.volume, held.file_low, held.file_high,
                          p->held_id.volume, p->held_id.file_low, p->held_id.file_high))
        return false;
    struct platform_directory_transaction parent =
        platform_directory_path_pin_borrow_parent(&p->pin);
    struct platform_directory_transaction check;
    platform_directory_transaction_init(&check);
    bool ok = platform_directory_transaction_open_child(
                  &parent, p->leaf, false, &check) == PLATFORM_DIRECTORY_OK &&
              platform_directory_transaction_identity(&check, &named) &&
              ag_same_vol_file(held.volume, held.file_low, held.file_high,
                               named.volume, named.file_low, named.file_high);
    platform_directory_transaction_close(&check);
    if (!ok) return false;
    char canonical[AG_PATH];
    if (!platform_directory_canonical_real(path, canonical, sizeof(canonical)))
        return false;
    struct platform_directory_transaction full;
    platform_directory_transaction_init(&full);
    ok = platform_directory_transaction_open_confined(&full, canonical) &&
         platform_directory_transaction_identity(&full, &full_id) &&
         ag_same_vol_file(held.volume, held.file_low, held.file_high,
                          full_id.volume, full_id.file_low, full_id.file_high);
    platform_directory_transaction_close(&full);
    return ok;
}
static void ag_private_close(struct ag_private_stage *p)
{
    platform_directory_transaction_close(&p->dir);
    if (p->has_pin) {
        platform_directory_path_pin_close(&p->pin);
        p->has_pin = false;
    }
}
static bool ag_private_create(struct ag_private_stage *p, struct ag_one *s, const char *anchor)
{
    memset(p, 0, sizeof(*p)); platform_directory_transaction_init(&p->dir);
    if (!platform_directory_canonical_real(anchor, p->anchor, sizeof(p->anchor)) ||
        !ag_stage_paths(p, s, p->anchor) ||
        !platform_directory_path_pin_parent(p->anchor, &p->pin))
        return false;
    p->has_pin = true;
    struct platform_directory_transaction parent =
        platform_directory_path_pin_borrow_parent(&p->pin);
    if (platform_directory_transaction_create_child_namespace(
            &parent, p->leaf, &p->dir) != PLATFORM_DIRECTORY_OK)
        return false;
    s->created = true; /* later failures can leave the exclusive child behind */
    return platform_directory_transaction_identity(&p->dir, &p->held_id) &&
           platform_directory_transaction_flush(&parent) &&
           ag_private_bound(p, s->dir);
}
static bool ag_private_cleanup(struct ag_private_stage *p, struct ag_one *s)
{
    bool ok = false;
    if (s->created && ag_private_bound(p, s->dir)) {
        struct platform_directory_transaction parent =
            platform_directory_path_pin_borrow_parent(&p->pin);
        ok = platform_directory_transaction_empty_except(&p->dir, "offer.z23share") &&
             platform_directory_child_unlink(&p->dir, "offer.z23share", true) &&
             ag_private_bound(p, s->dir) &&
             platform_directory_transaction_empty_except(&p->dir, NULL) &&
             platform_directory_transaction_remove_retained(&p->dir, 0) &&
             platform_directory_transaction_flush(&parent);
    }
    ag_private_close(p);
    return ok;
}
static bool ag_private_reopen(struct ag_private_stage *p, struct ag_one *s,
                              const char *anchor)
{
    memset(p, 0, sizeof(*p)); platform_directory_transaction_init(&p->dir);
    if (!platform_directory_canonical_real(anchor, p->anchor, sizeof(p->anchor)) ||
        !ag_stage_paths(p, s, p->anchor) ||
        !platform_directory_path_pin_parent(p->anchor, &p->pin))
        return false;
    p->has_pin = true;
    struct platform_directory_transaction parent =
        platform_directory_path_pin_borrow_parent(&p->pin);
    s->created = platform_directory_transaction_open_child_namespace(
                     &parent, p->leaf, false, &p->dir) == PLATFORM_DIRECTORY_OK &&
                 platform_directory_transaction_identity(&p->dir, &p->held_id) &&
                 ag_private_bound(p, s->dir);
    return s->created;
}
static bool ag_hash_child(struct platform_directory_child *child,
                          const struct zcl_app_offer *offer)
{
    struct sha256_ctx ctx;
    uint8_t buf[8192], digest[32];
    uint64_t off = 0, total = (uint64_t)offer->size;
    sha256_init(&ctx);
    while (off < total) {
        size_t want = (total - off) < sizeof(buf) ? (size_t)(total - off) : sizeof(buf);
        int64_t n = platform_directory_child_read(child, buf, want, off);
        if (n <= 0 || (size_t)n > want) return false;
        sha256_write(&ctx, buf, (size_t)n);
        off += (uint64_t)n;
    }
    sha256_finalize(&ctx, digest);
    char actual[65];
    zcl_hex_encode(digest, sizeof(digest), actual);
    return !strcmp(actual, offer->sha256);
}
static bool ag_child_private_size(const struct platform_directory_child_info *info,
                                  int64_t expected_size)
{
    return info->current_user_only && info->link_count == 1 &&
           expected_size >= 0 && info->size == (uint64_t)expected_size;
}
static bool ag_child_named_same(struct platform_directory_transaction *dir,
                                const struct platform_directory_child_info *expected)
{
    struct platform_directory_child named;
    struct platform_directory_child_info info;
    platform_directory_child_init(&named);
    bool ok = platform_directory_child_open(dir, "offer.z23share", &named) &&
              platform_directory_child_info(&named, &info) &&
              ag_same_vol_file(expected->volume, expected->file_low, expected->file_high,
                               info.volume, info.file_low, info.file_high);
    platform_directory_child_close(&named);
    return ok;
}
static bool ag_stage_hash(const struct ag_private_stage *p, const struct ag_one *s)
{
    if (!ag_private_bound(p, s->dir) ||
        !platform_directory_transaction_empty_except(&p->dir, "offer.z23share"))
        return false;
    struct platform_directory_transaction dir = p->dir;
    struct platform_directory_child child;
    struct platform_directory_child_info before, after;
    platform_directory_child_init(&child);
    bool ok = platform_directory_child_open(&dir, "offer.z23share", &child) &&
              platform_directory_child_info(&child, &before) &&
              ag_child_private_size(&before, s->row->offer.size) &&
              ag_hash_child(&child, &s->row->offer) &&
              platform_directory_child_info(&child, &after) &&
              ag_child_private_size(&after, s->row->offer.size) &&
              ag_same_vol_file(before.volume, before.file_low, before.file_high,
                               after.volume, after.file_low, after.file_high) &&
              ag_child_named_same(&dir, &before);
    platform_directory_child_close(&child);
    return ok && ag_private_bound(p, s->dir);
}
#else
static bool ag_same_stat(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && S_ISDIR(a->st_mode) && S_ISDIR(b->st_mode);
}
static bool ag_private_bound(const struct ag_private_stage *p, const char *path)
{
    struct stat parent, parent_path, held, named, full;
    return fstat(p->parent, &parent) == 0 && lstat(p->anchor, &parent_path) == 0 &&
        ag_same_stat(&parent, &parent_path) && fstat((int)p->dir.native, &held) == 0 &&
        fstatat(p->parent, p->leaf, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
        lstat(path, &full) == 0 && ag_same_stat(&held, &named) && ag_same_stat(&held, &full);
}
static bool ag_private_create(struct ag_private_stage *p, struct ag_one *s, const char *anchor)
{
    memset(p, 0, sizeof(*p)); p->parent = -1; platform_directory_transaction_init(&p->dir);
    if (strlen(anchor) >= sizeof(p->anchor)) return false;
    memcpy(p->anchor, anchor, strlen(anchor) + 1);
    if (!ag_stage_paths(p, s, anchor)) return false;
    p->parent = open(anchor, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    if (p->parent < 0 || fstat(p->parent, &st) || st.st_uid != geteuid() || (st.st_mode & 022)) return false;
    if (mkdirat(p->parent, p->leaf, 0700) != 0) return false;
    s->created = true; /* later failures can leave the exclusive child behind */
    return fsync(p->parent) == 0 &&
        platform_directory_transaction_bootstrap_child(anchor, p->leaf, false, &p->dir) == PLATFORM_DIRECTORY_OK &&
        ag_private_bound(p, s->dir);
}
static void ag_private_close(struct ag_private_stage *p)
{
    platform_directory_transaction_close(&p->dir);
    if (p->parent >= 0) close(p->parent);
    p->parent = -1;
}
static bool ag_private_cleanup(struct ag_private_stage *p, struct ag_one *s)
{
    bool ok = false;
    if (s->created && ag_private_bound(p, s->dir)) {
        int fd = (int)p->dir.native;
        ok = (unlinkat(fd, "offer.z23share", 0) == 0 || errno == ENOENT) &&
            ag_private_bound(p, s->dir) && unlinkat(p->parent, p->leaf, AT_REMOVEDIR) == 0 && fsync(p->parent) == 0;
    }
    ag_private_close(p);
    return ok;
}
static bool ag_private_reopen(struct ag_private_stage *p, struct ag_one *s,
                              const char *anchor)
{
    memset(p, 0, sizeof(*p)); p->parent = -1; platform_directory_transaction_init(&p->dir);
    if (strlen(anchor) >= sizeof(p->anchor)) return false;
    memcpy(p->anchor, anchor, strlen(anchor) + 1);
    if (!ag_stage_paths(p, s, anchor)) return false;
    p->parent = open(anchor, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    if (p->parent < 0 || fstat(p->parent, &st) || st.st_uid != geteuid() || (st.st_mode & 022)) return false;
    s->created = platform_directory_transaction_bootstrap_child(anchor, p->leaf, false,
        &p->dir) == PLATFORM_DIRECTORY_OK && ag_private_bound(p, s->dir);
    return s->created;
}
static bool ag_hash_open_file(int fd, const struct zcl_app_offer *offer)
{
    struct sha256_ctx ctx;
    uint8_t buf[8192], digest[32];
    size_t left = (size_t)offer->size;
    sha256_init(&ctx);
    while (left) {
        ssize_t n = read(fd, buf, left < sizeof(buf) ? left : sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        sha256_write(&ctx, buf, (size_t)n);
        left -= (size_t)n;
    }
    uint8_t extra;
    ssize_t n;
    do n = read(fd, &extra, 1); while (n < 0 && errno == EINTR);
    if (n != 0) return false;
    sha256_finalize(&ctx, digest);
    char actual[65];
    zcl_hex_encode(digest, sizeof(digest), actual);
    return !strcmp(actual, offer->sha256);
}
static bool ag_named_file(const struct ag_private_stage *p, int fd,
                          const struct stat *opened)
{
    struct stat named, held;
    return fstat(fd, &held) == 0 &&
        fstatat((int)p->dir.native, "offer.z23share", &named, AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISREG(named.st_mode) && named.st_dev == held.st_dev && named.st_ino == held.st_ino &&
        named.st_dev == opened->st_dev && named.st_ino == opened->st_ino;
}
static bool ag_stage_hash(const struct ag_private_stage *p, const struct ag_one *s)
{
    if (!ag_private_bound(p, s->dir) ||
        !platform_directory_transaction_empty_except(&p->dir, "offer.z23share")) return false;
    int fd = openat((int)p->dir.native, "offer.z23share",
                    O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    bool ok = fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_uid == geteuid() && st.st_nlink == 1 && !(st.st_mode & 077) &&
        st.st_size >= 0 && (uint64_t)st.st_size == (uint64_t)s->row->offer.size;
    if (ok) ok = ag_hash_open_file(fd, &s->row->offer);
    if (ok) ok = ag_named_file(p, fd, &st);
    if (fd >= 0 && close(fd) != 0) ok = false;
    return ok && ag_private_bound(p, s->dir);
}
#endif

struct app_private_stage {
    struct ag_private_stage private;
    struct ag_one one;
    char token[33];
};
bool app_private_stage_open(const char *anchor, struct app_private_stage **out,
                            struct zcl_command_reply *reply)
{
    if (!out || !reply) return false;
    *out = NULL;
    struct app_private_stage *s = zcl_calloc(1, sizeof(*s), "app-private-stage");
    uint8_t random[16];
    if (!s || !anchor || !rng_host_fill(random, sizeof(random))) {
        free(s); zcl_package_copy_fail(reply, "TEMP_UNAVAILABLE", false, "Cannot create private staging.", AG_COMMAND); return false;
    }
    zcl_hex_encode(random, sizeof(random), s->token);
    s->one.token = s->token;
    if (!ag_private_create(&s->private, &s->one, anchor)) {
        bool cleaned = s->one.created && ag_private_cleanup(&s->private, &s->one);
        if (!s->one.created) ag_private_close(&s->private);
        zcl_package_copy_fail(reply, "TEMP_UNAVAILABLE", s->one.created && !cleaned, "Cannot safely create private staging.", s->one.dir);
        free(s); return false;
    }
    *out = s; return true;
}
const char *app_private_stage_path(const struct app_private_stage *s)
{ return s ? s->one.path : NULL; }
bool app_private_stage_matches(const struct app_private_stage *s, const char *sha256, int64_t size)
{
    if (!s || !sha256 || strlen(sha256) != 64 || size < 0) return false;
    struct zcl_app_offer expected = {0};
    memcpy(expected.sha256, sha256, 65); expected.size = size;
    return ag_private_bound(&s->private, s->one.dir) && ag_hash(s->one.path, &expected);
}
bool app_private_stage_close(struct app_private_stage *s)
{
    if (!s) return false;
    bool ok = ag_private_cleanup(&s->private, &s->one); free(s); return ok;
}

/* An interrupted get (Ctrl-C, crash, kill) leaves its private staging
 * directory <datadir>/.app-get-<token> behind and nothing in-process ever
 * removes it. Sweep only an exact-shaped orphan: a ".app-get-" + 32-hex
 * token name, a directory owned by this euid and private (0700), holding
 * nothing beyond the staged carrier, and cold for a full day — a live get
 * (one fetch budget plus its build) can never look that old, so no
 * concurrent staging is touched. Anything else (short or non-hex names,
 * links, permissive modes, young dirs) is left alone. An old private dir
 * with content beyond its carrier is enumerated first and left fully
 * whole — carrier included — so a swept husk can never outlive its own
 * guard. Best effort: a sweep that cannot run never fails the get. */
#define AG_ORPHAN_AGE_S ((int64_t)24 * 60 * 60)
static bool ag_orphan_leaf(const char *name)
{
    return strlen(name) == 41 && strncmp(name, ".app-get-", 9) == 0 &&
           ag_hex(name + 9, 16);
}
#if defined(_WIN32)
static void ag_orphan_sweep(const char *datadir)
{
    char canonical[AG_PATH];
    struct platform_directory_path_pin pin = {0};
    struct platform_directory_list dirs = {0};
    if (!platform_directory_canonical_real(datadir, canonical, sizeof(canonical)) ||
        !platform_directory_path_pin_parent(canonical, &pin))
        return;
    if (platform_directory_list_real_sorted(canonical, &dirs)) {
        struct platform_directory_transaction parent =
            platform_directory_path_pin_borrow_parent(&pin);
        int64_t now = platform_time_wall_unix();
        for (size_t i = 0; i < dirs.count; ++i) {
            const struct platform_directory_entry *e = &dirs.entries[i];
            if (!ag_orphan_leaf(e->name) || !e->snapshot_valid ||
                now - e->modified_seconds < AG_ORPHAN_AGE_S)
                continue;
            struct platform_directory_transaction inner;
            platform_directory_transaction_init(&inner);
            if (platform_directory_transaction_open_child_namespace(
                    &parent, e->name, false, &inner) == PLATFORM_DIRECTORY_OK) {
                if (platform_directory_transaction_empty_except(&inner, "offer.z23share") &&
                    platform_directory_child_unlink(&inner, "offer.z23share", true) &&
                    platform_directory_transaction_empty_except(&inner, NULL) &&
                    platform_directory_transaction_remove_retained(&inner, 0))
                    (void)platform_directory_transaction_flush(&parent);
                platform_directory_transaction_close(&inner);
            }
        }
        platform_directory_list_free(&dirs);
    }
    platform_directory_path_pin_close(&pin);
}
#else
/* True when the open staging directory holds nothing but its carrier. */
static bool ag_orphan_sole_carrier(DIR *inner)
{
    struct dirent *e;
    while ((e = readdir(inner)) != NULL)
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0 &&
            strcmp(e->d_name, "offer.z23share") != 0)
            return false;
    return true;
}
static void ag_orphan_sweep(const char *datadir)
{
    DIR *dir = opendir(datadir);
    if (!dir) return;
    int fd = dirfd(dir);
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        struct stat st;
        char carrier[64];
        if (!ag_orphan_leaf(entry->d_name) ||
            fstatat(fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
            (st.st_mode & 07777) != 0700 ||
            platform_time_wall_unix() - (int64_t)st.st_mtime < AG_ORPHAN_AGE_S)
            continue;
        int inner_fd = openat(fd, entry->d_name,
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (inner_fd < 0) continue;
        DIR *inner = fdopendir(inner_fd);
        if (!inner) { close(inner_fd); continue; }
        bool sole = ag_orphan_sole_carrier(inner);
        closedir(inner); /* closes inner_fd with it */
        if (!sole) continue; /* extra content: the whole dir stays intact */
        (void)snprintf(carrier, sizeof(carrier), "%s/offer.z23share",
                       entry->d_name);
        (void)unlinkat(fd, carrier, 0);
        (void)unlinkat(fd, entry->d_name, AT_REMOVEDIR); /* only if empty */
    }
    closedir(dir);
}
#endif

enum ag_stage_result { AG_STAGED, AG_FAILED };

static enum ag_stage_result ag_stage(struct ag_one *s,
    struct ag_private_stage *private, int64_t timeout_s)
{
    if (!ag_private_create(private, s, s->datadir)) {
        zcl_package_copy_fail(s->reply, "TEMP_UNAVAILABLE", s->created,
            "cannot create private get directory", AG_COMMAND);
        return AG_FAILED;
    }
    if (!ag_fetch(s->row, s->peers_rows, s->peers_count, s->path, timeout_s, &s->inner)) {
        zcl_app_inner_fail(s->reply, &s->inner, false);
        zcl_command_reply_free(&s->inner);
        return AG_FAILED;
    }
    if (!ag_stage_hash(private, s)) {
        zcl_package_copy_fail(s->reply, "SHA256_MISMATCH", false,
            "fetched bytes do not match the offer", AG_COMMAND);
        return AG_FAILED;
    }
    return AG_STAGED;
}

static bool ag_min_input(const struct json_value *source, struct json_value *out)
{
    int64_t minimum;
    return app_offer_min_rebuilders(source, &minimum) &&
        (!minimum || json_push_kv_int(out, "min_rebuilders", minimum));
}

static bool ag_receive_identity(struct ag_one *s, bool ok)
{
    const char *root = ok ? zcl_app_inner_str(&s->inner, "package_root") : NULL;
    const char *pub = ok ? zcl_app_inner_str(&s->inner, "publisher_fingerprint") : NULL;
    const char *plan = ok ? zcl_app_inner_str(&s->inner, "plan_id") : NULL;
    if (!ok || !root || !pub || !plan || strlen(plan) != 64) {
        if (ok) zcl_package_copy_fail(s->reply, "MALFORMED_INNER", false, "receive plan omitted verified identity or plan id", AG_COMMAND);
        else zcl_app_inner_fail(s->reply, &s->inner, false);
        return false;
    }
    if (strcmp(root, s->row->offer.root) || strcmp(pub, s->row->offer.publisher)) {
        zcl_package_copy_fail(s->reply, strcmp(root, s->row->offer.root) ? "ROOT_MISMATCH" : "PUBLISHER_MISMATCH",
                              false, "verified app identity differs from the advertised identity", AG_COMMAND);
        return false;
    }
    (void)snprintf(s->receive_plan, sizeof(s->receive_plan), "%s", plan);
    return true;
}

static bool ag_outer_plan(struct ag_one *s)
{
    bool planned = s->row->has_v2 ?
        vcs_app_get_recurring_plan_v2(&s->row->offer_v2, s->row->post_id,
                                      s->row->host, s->receive_plan,
                                      s->datadir, s->token, s->plan) :
        vcs_app_get_recurring_plan(&s->row->offer, s->row->post_id, s->row->host,
                                   s->receive_plan, s->datadir, s->token, s->plan);
    int64_t minimum;
    if (planned && app_offer_min_rebuilders(s->input, &minimum) && minimum)
        app_offer_quorum_plan("zcl.app_get.quorum_plan.v1", s->plan, minimum, s->plan);
    return planned;
}

static bool ag_receive_plan(struct ag_one *s)
{
    struct json_value in;
    const char *kv[] = {"file", s->path, "datadir", s->datadir};
    bool built = zcl_app_input(&in, kv, 4) && ag_min_input(s->input, &in);
    bool ok = zcl_app_inner_call_built("app.receive-copy", &in, built, &s->inner);
    return ag_receive_identity(s, ok) && ag_outer_plan(s);
}

static bool ag_plan_route(struct ag_one *s)
{
    return json_push_kv_str(&s->reply->data, "offer_schema",
        s->row->has_v2 ? ZCL_APP_OFFER_V2_SCHEMA : ZCL_APP_OFFER_SCHEMA) &&
        json_push_kv_bool(&s->reply->data, "carrier_staged", true) &&
        json_push_kv_bool(&s->reply->data, "pin_received_carrier", true) &&
        json_push_kv_bool(&s->reply->data, "public_hosting_if_ready", true) &&
        json_push_kv_bool(&s->reply->data, "recurring_hosting", true);
}

static bool ag_plan_reply(struct ag_one *s)
{
    bool ok = true;
    const char *keys[] = {"name", "semver", "publisher", "publisher_fingerprint",
        "package_root", "copy", "destination", "pq_verified", "pq_signer_fingerprint"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
        ok = ag_copy_data(&s->reply->data, &s->inner.data, keys[i]) && ok;
    ok = ok && json_push_kv_str(&s->reply->data, "sha256", s->row->offer.sha256) &&
         json_push_kv_str(&s->reply->data, "offer_id", s->row->post_id) &&
         json_push_kv_str(&s->reply->data, "token", s->token) &&
         json_push_kv_bool(&s->reply->data, "public_build_reporting", true) &&
         ag_min_input(s->input, &s->reply->data) && ag_plan_route(s) &&
         json_push_kv_int(&s->reply->data, "hosting_ttl_seconds", 86400) &&
         zcl_package_copy_push_root(&s->reply->data, "plan_id", s->plan) &&
         json_push_kv_bool(&s->reply->data, "executed", false);
    if (!ok) zcl_package_copy_fail(s->reply, "ALLOC", false, "cannot describe get plan", AG_COMMAND);
    return ok;
}

static bool ag_open_matches(const struct zcl_command_reply *inner)
{
    const struct json_value *match = json_get(&inner->data, "build_matches_open");
    return match && match->type == JSON_BOOL && json_get_bool(match);
}

static bool ag_host_offer_matches(const struct zcl_command_reply *inner,
                                  const struct zcl_app_offer *o,
                                  const char *host, const char *endpoint)
{
    const char *root = zcl_app_inner_str(inner, "root"), *sha = zcl_app_inner_str(inner, "sha256");
    const char *onion = zcl_app_inner_str(inner, "onion");
    const struct json_value *size = json_get(&inner->data, "size");
    const struct json_value *pinned = json_get(&inner->data, "pinned");
    return root && sha && !strcmp(root, o->carrier) && !strcmp(sha, o->sha256) &&
        size && size->type == JSON_INT && json_get_int(size) == o->size &&
        pinned && pinned->type == JSON_BOOL && json_get_bool(pinned) &&
        (!onion || !host || !strcmp(onion, host) || !strcmp(onion, endpoint));
}

static bool ag_host_response(const struct json_value *data, const char *expected_carrier)
{
    const struct json_value *ok = json_get(data, "ok"), *enabled = json_get(data, "enabled");
    const struct json_value *generation = json_get(data, "generation");
    const char *host = json_get_str(json_get(data, "host"));
    const char *carrier = json_get_str(json_get(data, "carrier"));
    return ok && ok->type == JSON_BOOL && json_get_bool(ok) && ag_hex(host, 32) &&
        carrier && expected_carrier && !strcmp(carrier, expected_carrier) &&
        enabled && enabled->type == JSON_BOOL && json_get_bool(enabled) &&
        generation && generation->type == JSON_INT && json_get_int(generation) > 0;
}

#ifdef ZCL_TESTING
bool zcl_app_get_host_reply_valid_for_testing(const struct json_value *data, const char *carrier)
{
    return ag_host_response(data, carrier);
}
#endif

static void ag_host_report_failure(struct ag_one *s)
{
    if (s->reply->status == ZCL_COMMAND_STATUS_PASSED) {
        zcl_package_copy_fail(s->reply, "HOSTING_RESULT_UNAVAILABLE", true,
            "the received copy remains; hosting may already be enabled, so inspect hosting before retrying", AG_COMMAND);
        return;
    }
    s->reply->error.mutated = true;
    size_t n = strlen(s->reply->error.message);
    if (n < sizeof(s->reply->error.message))
        (void)snprintf(s->reply->error.message + n, sizeof(s->reply->error.message) - n,
                       "; hosting outcome could not be reported");
}
static void ag_host_failure_facts(struct zcl_command_reply *reply, const char *host,
    const char *carrier, int64_t generation)
{
    struct json_value *facts = NULL;
    for (size_t i = 0; i < reply->data.num_children; ++i)
        if (!strcmp(reply->data.keys[i], "failure_facts")) facts = &reply->data.children[i];
    if (!facts) {
        struct json_value empty; json_init(&empty); json_set_object(&empty);
        bool added = json_push_kv(&reply->data, "failure_facts", &empty); json_free(&empty);
        if (!added) return;
        facts = &reply->data.children[reply->data.num_children - 1];
    }
    if (facts->type != JSON_OBJ) return;
    (void)(json_push_kv_bool(facts, "hosting_enabled", true) &&
        json_push_kv_str(facts, "hosting_host", host) &&
        json_push_kv_str(facts, "hosting_carrier", carrier) &&
        json_push_kv_int(facts, "hosting_generation", generation));
}
void app_get_host_result_unavailable(struct zcl_command_reply *reply)
{
    if (!reply) return;
    const char *host = zcl_package_copy_str(&reply->data, "hosting_host");
    const char *carrier = zcl_package_copy_str(&reply->data, "hosting_carrier");
    const struct json_value *generation = json_get(&reply->data, "hosting_generation");
    bool enabled = ag_hex(host, 32) && ag_hex(carrier, 32) && generation &&
        generation->type == JSON_INT && json_get_int(generation) > 0;
    char saved_host[65] = {0}, saved_carrier[65] = {0}; int64_t saved_generation = 0;
    if (enabled) {
        memcpy(saved_host, host, sizeof(saved_host)); memcpy(saved_carrier, carrier, sizeof(saved_carrier));
        saved_generation = json_get_int(generation);
    }
    struct ag_one s = {.reply = reply};
    ag_host_report_failure(&s);
    if (enabled) ag_host_failure_facts(reply, saved_host, saved_carrier, saved_generation);
}

static void ag_host_enabled(struct ag_one *s, const char *host, const char *carrier,
                            const struct json_value *generation)
{
    struct json_value *data = &s->reply->data;
    char status[4600], stop[4700], h[72], c[76], g[48];
    (void)snprintf(h, sizeof(h), "--host=%s", host);
    (void)snprintf(c, sizeof(c), "--carrier=%s", carrier);
    (void)snprintf(g, sizeof(g), "--generation=%lld", (long long)json_get_int(generation));
    bool hints = zcl_app_hint(status, sizeof(status), s->datadir, "host status %s %s", h, c) &&
                 zcl_app_hint(stop, sizeof(stop), s->datadir, "host stop %s %s %s", h, c, g);
    bool reported = json_push_kv_str(data, "hosting_host", host) &&
        json_push_kv_str(data, "hosting_carrier", carrier) &&
        json_push_kv_int(data, "hosting_generation", json_get_int(generation)) &&
        json_push_kv_str(data, "hosting_status", "recurring hosting enabled; advertisement waits for node readiness");
    if (hints) {
        reported = json_push_kv_str(data, "hosting_status_command", status) && reported;
        reported = json_push_kv_str(data, "hosting_stop_command", stop) && reported;
    }
    if (!hints || !reported) {
        ag_host_report_failure(s);
        ag_host_failure_facts(s->reply, host, carrier, json_get_int(generation));
    }
}
#ifdef ZCL_TESTING
void zcl_test_app_get_host_enabled(const char *datadir, const char *host, const char *carrier,
    struct zcl_command_reply *reply)
{
    struct ag_one s = {.datadir = datadir, .reply = reply};
    struct json_value generation; json_init(&generation); json_set_int(&generation, 1);
    ag_host_enabled(&s, host, carrier, &generation); json_free(&generation);
}
#endif

static void ag_host_unconfirmed(struct ag_one *s)
{
    struct json_value *data = &s->reply->data;
    char retry[4900], root[72], publisher[80], offer[73];
    (void)snprintf(root, sizeof(root), "--root=%s", s->row->offer.root);
    (void)snprintf(publisher, sizeof(publisher), "--publisher=%s", s->row->offer.publisher);
    (void)snprintf(offer, sizeof(offer), "--offer=%s", s->row->post_id);
    bool reported = json_push_kv_str(data, "hosting_status", "carrier pinned; recurring hosting unconfirmed");
    if (zcl_app_hint(retry, sizeof(retry), s->datadir, "get %s %s %s %s",
                     s->row->offer.name, root, publisher, offer))
        reported = json_push_kv_str(data, "hosting_retry", retry) && reported;
    reported = json_push_kv_str(data, "hosting_retry_note", "a new confirmed get retries setup and fetches the carrier again") && reported;
    if (!reported) ag_host_report_failure(s);
}

static void ag_host_enable(struct ag_one *s)
{
    char text[ZCL_APP_OFFER_TEXT_MAX + 1u], plan[65];
    zcl_hex_encode(s->plan, 32, plan);
    bool formatted = s->row->has_v2
        ? zcl_app_offer_format_v2(&s->row->offer_v2, text, sizeof(text))
        : zcl_app_offer_format(&s->row->offer, text, sizeof(text));
    const char *kv[] = {"offer", text, "post_id", s->row->post_id, "post_host", s->row->host,
        "receive_plan", s->receive_plan, "datadir", s->datadir, "token", s->token, "plan_id", plan};
    struct json_value in; struct zcl_command_reply inner;
    bool built = formatted && zcl_app_input(&in, kv, 14) && json_push_kv_bool(&in, "confirm", true);
    if (!formatted) json_init(&in);
    bool ok = built && zcl_app_offer_call(ZCL_APP_HOST_ENABLE, &in, &inner);
    json_free(&in); if (!built) zcl_command_reply_init(&inner, "zcl.app_host_enable.v1");
    const char *host = ok ? zcl_app_inner_str(&inner, "host") : NULL;
    const char *carrier = ok ? zcl_app_inner_str(&inner, "carrier") : NULL;
    const struct json_value *generation = ok ? json_get(&inner.data, "generation") : NULL;
    ok = ok && ag_host_response(&inner.data, s->row->offer.carrier);
    if (ok) ag_host_enabled(s, host, carrier, generation);
    else ag_host_unconfirmed(s);
    zcl_command_reply_free(&inner);
}

static void ag_rehost(struct ag_one *s)
{
    struct json_value *data = &s->reply->data;
    if (!ag_hash(s->path, &s->row->offer)) {
        if (!json_push_kv_str(data, "hosting_status", "no pin attempted: staged carrier changed"))
            ag_host_report_failure(s);
        return;
    }
    struct json_value in; struct zcl_command_reply inner;
    const char *kv[] = {"file", s->path};
    bool built = zcl_app_input(&in, kv, 2);
    bool ok = built && zcl_app_offer_call(ZCL_APP_OFFER_BUNDLE_OFFER, &in, &inner);
    json_free(&in); if (!built) zcl_command_reply_init(&inner, "zcl.app_get.host.v1");
    if (!ok || !ag_host_offer_matches(&inner, &s->row->offer, NULL, NULL)) {
        bool reported = json_push_kv_str(data, "hosting_status", "not advertised: carrier pin was refused or unconfirmed; storage may have changed") &&
            json_push_kv_str(data, "hosting_retry", "check node hosting and get the app again to offer its carrier");
        if (!reported) ag_host_report_failure(s);
        zcl_command_reply_free(&inner); return;
    }
    zcl_command_reply_free(&inner);
    ag_host_enable(s);
}

static bool ag_result_observations(struct ag_one *s, const struct json_value *data)
{
    bool ok = true;
    const char *observations[] = {"receive_observation", "build_observation", "open_observation"};
    size_t bytes = 0;
    for (size_t i = 0; ok && i < sizeof(observations) / sizeof(observations[0]); ++i) {
        const struct json_value *v = json_get(data, observations[i]);
        size_t n = v && v->type == JSON_OBJ ? json_write(v, NULL, 0) : 0;
        ok = n && n <= 4096u - bytes && json_push_kv(&s->reply->data, observations[i], v);
        if (ok) bytes += n;
    }
    const struct json_value *receive = json_get(json_get(data, "receive_observation"), "data");
    const struct json_value *version = json_get(receive, "version");
    const char *name = zcl_package_copy_str(data, "name");
    ok = ok && name && version && version->type == JSON_STR &&
        json_push_kv_str(&s->reply->data, "name", name) &&
        json_push_kv(&s->reply->data, "version", version);
    return ok;
}
static bool ag_rebuild_forward(struct ag_one *s, const struct json_value *data)
{
    static const char *const keys[] = {
        "rebuild_report", "rebuild_post_id", "rebuild_retry_text", "rebuild_retry",
        "rebuild_count_status", "matching_rebuild_keys", "independent_rebuilders",
        "min_rebuilders", "rebuild_quorum"
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i)
        ok = ag_copy_data(&s->reply->data, data, keys[i]) && ok;
    return ok;
}

static bool ag_commit_valid(struct ag_one *s, const struct zcl_command_reply *inner)
{
    const char *copy = zcl_app_inner_str(inner, "copy");
    const char *image = zcl_app_inner_str(inner, "image_sha3");
    const struct json_value *executed = json_get(&inner->data, "executed");
    const struct json_value *pid = json_get(&inner->data, "pid");
    if (copy && ag_hex(image, 32) && executed && executed->type == JSON_BOOL &&
        json_get_bool(executed) && (!pid || pid->type == JSON_INT)) return true;
    zcl_package_copy_fail(s->reply, "MALFORMED_INNER", true,
        "receive completed without a valid copy, image or execution result", AG_COMMAND);
    return false;
}

static bool ag_commit_rebuild(struct ag_one *s, const struct zcl_command_reply *inner,
                              const char *image, bool ok)
{
    if (ok && json_get(&inner->data, "rebuild_quorum"))
        return ag_rebuild_forward(s, &inner->data);
    if (ok && ag_open_matches(inner)) {
        app_offer_rebuild_report(s->row, json_get(&inner->data, "build"), image, s->reply);
        return true;
    }
    if (ok) {
        (void)json_push_kv_str(&s->reply->data, "rebuild_report", "unavailable: opened version differs from build");
        (void)json_push_kv_str(&s->reply->data, "rebuild_count_status", "incomplete: build evidence unavailable");
    }
    return ok;
}

static bool ag_commit_result(struct ag_one *s, struct zcl_command_reply *inner)
{
    if (!ag_commit_valid(s, inner)) return false;
    const char *image = zcl_app_inner_str(inner, "image_sha3");
    bool ok = true;
    const char *keys[] = {"copy", "destination", "pid", "image_sha3", "executed",
        "open_attempted", "pq_verified", "pq_signer_fingerprint"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
        ok = ag_copy_data(&s->reply->data, &inner->data, keys[i]) && ok;
    ok = ok && ag_result_observations(s, &inner->data);
    ok = ag_commit_rebuild(s, inner, image, ok);
    if (!ok) zcl_package_copy_fail(s->reply, "ALLOC", true, "cannot describe received app", AG_COMMAND);
    return ok;
}

static void ag_commit_failure(struct ag_one *s, const struct zcl_command_reply *inner)
{
    zcl_app_inner_fail(s->reply, inner, false);
    ag_build_recovery(s->reply, inner, s->datadir);
    (void)zcl_app_copy_recovery(&s->reply->data, &inner->data);
    (void)ag_copy_data(&s->reply->data, &inner->data, "copy");
    (void)ag_copy_data(&s->reply->data, &inner->data, "destination");
    (void)ag_copy_data(&s->reply->data, &inner->data, "received");
    (void)ag_copy_data(&s->reply->data, &inner->data, "open_attempted");
    (void)ag_copy_data(&s->reply->data, &inner->data, "executed");
    (void)ag_copy_data(&s->reply->data, &inner->data, "pid");
    const struct json_value *build = json_get(&inner->data, "build");
    if (build) (void)json_push_kv(&s->reply->data, "build", build);
    if (json_get(&inner->data, "rebuild_quorum"))
        (void)ag_rebuild_forward(s, &inner->data);
    else if (build) {
        app_offer_rebuild_report(s->row, build,
            zcl_package_copy_str(build, "image_sha3"), s->reply);
    }
}

static void ag_rehost_received(struct ag_one *s, const struct json_value *inner)
{
    const struct json_value *received = json_get(inner, "received");
    if (!received || received->type != JSON_BOOL || !json_get_bool(received)) return;
    ag_rehost(s);
}

static bool ag_commit(struct ag_one *s, struct ag_private_stage *private)
{
    if (!zcl_package_copy_plan_matches(s->input, s->plan, s->reply, AG_COMMAND)) return false;
    if (!ag_stage_hash(private, s)) {
        zcl_package_copy_fail(s->reply, "SHA256_MISMATCH", false,
            "staged carrier changed before confirmation", AG_COMMAND);
        return false;
    }
    struct json_value in;
    const char *kv[] = {"file", s->path, "datadir", s->datadir};
    bool built = zcl_app_input(&in, kv, 4) && ag_min_input(s->input, &in) &&
                 ag_copy_data(&in, s->input, "trust_pq_signer") &&
                 json_push_kv_str(&in, "plan_id", s->receive_plan) &&
                 json_push_kv_bool(&in, "confirm", true);
    struct zcl_command_reply inner;
    bool ok = zcl_app_inner_call_built("app.receive-copy", &in, built, &inner);
    if (!ok) ag_commit_failure(s, &inner);
    else ok = ag_commit_result(s, &inner);
    ag_rehost_received(s, &inner.data);
    zcl_command_reply_free(&inner);
    return ok && s->reply->status == ZCL_COMMAND_STATUS_PASSED;
}

static enum ag_stage_result ag_stage_selected(struct ag_one *s,
    struct ag_private_stage *private, int64_t timeout_s)
{
    if (!zcl_package_copy_confirmed(s->input)) return ag_stage(s, private, timeout_s);
    if (!ag_private_reopen(private, s, s->datadir)) {
        zcl_package_copy_fail(s->reply, "STAGE_MISSING", false,
            "the planned carrier is missing or its private staging is unsafe; review a fresh plan", AG_COMMAND);
        return AG_FAILED;
    }
    if (!ag_stage_hash(private, s)) {
        zcl_package_copy_fail(s->reply, "SHA256_MISMATCH", false,
            "staged carrier changed before confirmation", AG_COMMAND);
        return AG_FAILED;
    }
    return AG_STAGED;
}

static bool ag_plan_metadata(struct ag_one *s)
{
    if (ag_copy_data(&s->reply->data, &s->inner.data, "build_mode") &&
        ag_copy_data(&s->reply->data, &s->inner.data, "cross_device_portable")) return true;
    zcl_package_copy_fail(s->reply, "ALLOC", false,
        "cannot describe verified build metadata", AG_COMMAND);
    return false;
}

static void ag_plan_discard(struct ag_one *s, struct ag_private_stage *private)
{
    zcl_command_reply_free(&s->inner);
    if (s->created) (void)ag_private_cleanup(private, s);
    else ag_private_close(private);
}

static bool ag_plan_finish(struct ag_one *s, struct ag_private_stage *private, bool ok)
{
    zcl_command_reply_free(&s->inner);
    if (!zcl_package_copy_confirmed(s->input)) {
        if (ok) {
            ag_private_close(private);
            return true;
        }
        if (s->created) (void)ag_private_cleanup(private, s);
        else ag_private_close(private);
        return false;
    }
    if (ag_private_cleanup(private, s)) return ok;
    zcl_package_copy_fail(s->reply, "TEMP_CLEANUP_FAILED", ok || s->reply->error.mutated,
        "private get directory could not be removed", s->dir);
    return false;
}

static bool ag_plan_one(const struct zcl_app_offer_row *row,
                        const struct zcl_app_offer_row *peers_rows, size_t peers_count,
                        const char *datadir, const struct json_value *input,
                        const char *token, int64_t timeout_s, struct zcl_command_reply *reply)
{
    struct ag_one s = {.row = row, .peers_rows = peers_rows, .peers_count = peers_count,
        .datadir = datadir, .input = input, .token = token,
        .reply = reply, .fetch_timeout_s = timeout_s};
    struct ag_private_stage private;
    if (ag_stage_selected(&s, &private, timeout_s) == AG_FAILED) {
        ag_plan_discard(&s, &private);
        return false;
    }
    bool ok = ag_receive_plan(&s) && ag_plan_metadata(&s);
    if (ok) ok = zcl_package_copy_confirmed(input) ? ag_commit(&s, &private) : ag_plan_reply(&s);
    return ag_plan_finish(&s, &private, ok);
}

static bool ag_hex(const char *text, size_t bytes)
{
    uint8_t value[33];
    return text && strlen(text) == bytes * 2u && bytes <= sizeof(value) &&
           zcl_hex_decode_lower(text, value, bytes);
}

static bool ag_v2_common(const struct zcl_app_offer_row *r)
{
    const struct zcl_app_offer *a = &r->offer;
    const struct zcl_app_offer_v2 *b = &r->offer_v2;
    return zcl_app_offer_valid_v2(b) && !strcmp(a->name, b->name) &&
        !strcmp(a->root, b->root) && !strcmp(a->publisher, b->publisher) &&
        !strcmp(a->carrier, b->carrier) && !strcmp(a->sha256, b->sha256) &&
        a->size == b->size && (strcmp(b->route.transport, "tor") ||
        !strcmp(a->onion, b->route.endpoint));
}

static bool ag_row_bounded(const struct zcl_app_offer_row *r)
{
    const struct zcl_app_offer *o = &r->offer;
    bool valid = r->has_v2 ? ag_v2_common(r) : zcl_app_offer_valid(o);
    return memchr(o->name, 0, sizeof(o->name)) && memchr(o->root, 0, sizeof(o->root)) &&
        memchr(o->publisher, 0, sizeof(o->publisher)) && memchr(o->carrier, 0, sizeof(o->carrier)) &&
        memchr(o->sha256, 0, sizeof(o->sha256)) && memchr(o->onion, 0, sizeof(o->onion)) &&
        memchr(r->post_id, 0, sizeof(r->post_id)) && memchr(r->host, 0, sizeof(r->host)) &&
        ag_hex(r->post_id, 32) && ag_hex(r->host, 32) && valid;
}
static bool ag_stage_identity(const struct ag_one *s, struct app_receive_identity *identity)
{
    const char *release = zcl_app_inner_str(&s->inner, "release_id");
    const char *root = zcl_app_inner_str(&s->inner, "package_root");
    const char *publisher = zcl_app_inner_str(&s->inner, "publisher_fingerprint");
    return ag_hex(release, 32) && ag_hex(root, 32) && ag_hex(publisher, 33) &&
        zcl_hex_decode_lower(release, identity->release_id, 32) &&
        zcl_hex_decode_lower(root, identity->package_root, 32) &&
        zcl_hex_decode_lower(publisher, identity->publisher, 33);
}
static void ag_consume_host(struct ag_one *s, struct ag_private_stage *private, bool host_original)
{
    if (!host_original || s->reply->status != ZCL_COMMAND_STATUS_PASSED) return;
    if (ag_private_bound(private, s->dir)) ag_rehost(s);
    else zcl_package_copy_fail(s->reply, "TEMP_CHANGED", s->reply->error.mutated,
        "the private staging directory changed before hosting", AG_COMMAND);
}
static bool ag_progress_fetch(void *work)
{
    struct ag_one *s = work;
    s->fetch_ran = true;
    return s->fetch_ok = ag_fetch(s->row, s->peers_rows, s->peers_count, s->path,
        s->fetch_timeout_s > 0 ? s->fetch_timeout_s : AG_BUDGET_MS / 1000, &s->inner);
}
static enum app_fetch_progress_result ag_run_fetch(struct ag_one *s, bool progress,
    app_confirm_presenter presenter, void *presenter_context)
{
    return progress ? app_fetch_progress_run(ag_progress_fetch, s, presenter, presenter_context) :
        (ag_progress_fetch(s) ? APP_FETCH_OK : APP_FETCH_FAILED);
}
static bool ag_fetch_ready(struct ag_one *s, enum app_fetch_progress_result result)
{
    if (result == APP_FETCH_CLOSED) {
        zcl_command_reply_free(&s->inner);
        if (json_push_kv_str(&s->reply->data, "status", "canceled")) return true;
        zcl_package_copy_fail(s->reply, "ALLOC", false, "Cannot report that the download was closed.", AG_COMMAND);
        return false;
    }
    if (result == APP_FETCH_UNAVAILABLE) {
        zcl_command_reply_free(&s->inner);
        zcl_package_copy_fail(s->reply, "FETCH_PROGRESS_UNAVAILABLE", false, "Cannot display download progress.", AG_COMMAND);
        return false;
    }
    return result == APP_FETCH_OK;
}
static bool ag_staged_identity(struct ag_one *s, struct ag_private_stage *private,
    struct app_receive_identity *identity)
{
    if (!ag_private_bound(private, s->dir) || !ag_hash(s->path, &s->row->offer)) {
        zcl_package_copy_fail(s->reply, "SHA256_MISMATCH", false, "fetched bytes or staging identity changed", AG_COMMAND); return false;
    }
    if (!ag_receive_plan(s)) return false;
    if (!ag_stage_identity(s, identity)) {
        zcl_package_copy_fail(s->reply, "MALFORMED_INNER", false, "verified receive identity is incomplete", AG_COMMAND); return false;
    }
    if (!ag_private_bound(private, s->dir)) {
        zcl_package_copy_fail(s->reply, "TEMP_CHANGED", false, "the private staging directory changed", AG_COMMAND); return false;
    }
    return true;
}
static bool ag_consume_staged(struct ag_one *s, struct ag_private_stage *private,
    app_get_stage_consumer consumer, void *context, bool progress, app_confirm_presenter presenter, void *presenter_context)
{
    struct zcl_command_reply *reply = s->reply;
    enum app_fetch_progress_result result = ag_run_fetch(s, progress, presenter, presenter_context);
    if (result == APP_FETCH_CLOSED || result == APP_FETCH_UNAVAILABLE) return ag_fetch_ready(s, result);
    bool ok = result == APP_FETCH_OK;
    if (!ok) zcl_app_inner_fail(reply, &s->inner, false);
    zcl_command_reply_free(&s->inner);
    struct app_receive_identity identity;
    if (ok) ok = ag_staged_identity(s, private, &identity);
    bool host_original = false;
    if (ok) ok = consumer(context, s->path, &identity, reply, &host_original);
    if (ok) ag_consume_host(s, private, host_original);
    if (!ok && reply->status == ZCL_COMMAND_STATUS_PASSED)
        zcl_package_copy_fail(reply, "CONSUMER_FAILED", reply->error.mutated, "staged carrier consumer failed", AG_COMMAND);
    if (reply->status != ZCL_COMMAND_STATUS_PASSED) ok = false;
    zcl_command_reply_free(&s->inner);
    return ok;
}
static bool ag_consume_one(const struct zcl_app_offer_row *row, const char *dir, const char *anchor,
    app_get_stage_consumer consumer, void *context, struct zcl_command_reply *reply,
    bool progress, app_confirm_presenter presenter, void *presenter_context)
{
    uint8_t random[16]; char token[33];
    if (!rng_host_fill(random, sizeof(random))) {
        zcl_package_copy_fail(reply, "BAD_TOKEN", false, "cannot create a fresh staging token", AG_COMMAND); return false;
    }
    zcl_hex_encode(random, sizeof(random), token);
    struct ag_one s = {.row = row, .datadir = dir, .token = token, .reply = reply};
    struct ag_private_stage private;
    if (!ag_private_create(&private, &s, anchor)) {
        bool cleaned = s.created && ag_private_cleanup(&private, &s);
        if (!s.created) ag_private_close(&private);
        zcl_package_copy_fail(reply, "TEMP_UNAVAILABLE", s.created && !cleaned,
            "cannot safely create private staging", s.dir);
        return false;
    }
    bool ok = ag_consume_staged(&s, &private, consumer, context, progress, presenter, presenter_context);
    if (!ag_private_cleanup(&private, &s)) {
        zcl_package_copy_fail(reply, "TEMP_CLEANUP_FAILED", true,
            "private staging could not be safely removed", s.dir); return false;
    }
    return ok;
}
/* Stage only parent-verified bytes after the network child is reaped. */
#if defined(_WIN32)
static bool ag_write_owned_bytes(struct ag_private_stage *p, struct ag_one *s,
                                 const uint8_t *bytes, size_t len)
{
    if (!bytes || !len || !ag_private_bound(p, s->dir)) return false;
    struct platform_directory_child child;
    platform_directory_child_init(&child);
    bool ok = platform_directory_child_create(&p->dir, "offer.z23share", &child) &&
              platform_directory_child_write_exact(&child, bytes, len, 0) &&
              platform_directory_child_flush(&child);
    platform_directory_child_close(&child);
    return ok && ag_private_bound(p, s->dir) && ag_hash(s->path, &s->row->offer);
}
#else
static bool ag_write_owned_bytes(struct ag_private_stage *p, struct ag_one *s,
                                 const uint8_t *bytes, size_t len)
{
    if (!bytes || !len || !ag_private_bound(p, s->dir)) return false;
    int fd = openat((int)p->dir.native, "offer.z23share",
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, bytes + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += (size_t)n;
    }
    bool ok = off == len && fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    return ok && ag_private_bound(p, s->dir) && ag_hash(s->path, &s->row->offer);
}
#endif
/* Integration must run Receive plan on the staged path, decode its independently
 * verified release/root/publisher into app_receive_identity, recheck stage binding,
 * and invoke the existing synchronous consumer. Cleanup failure remains primary
 * TEMP_CLEANUP_FAILED with mutated=true, preserving post-commit recovery facts.
 * Never accept a child-provided path, skip the plan, or launch the consumer before
 * parent-side size/SHA and the staged-file hash both match the selected offer. */

/* Receive verification and consumer use the same retained stage. */
static bool ag_consume_verified_bytes(struct ag_one *s, struct ag_private_stage *private,
    const uint8_t *bytes, size_t len, app_get_bytes_consumer consumer, void *context)
{
    struct zcl_command_reply *reply = s->reply;
    if (len != (size_t)s->row->offer.size ||
        !ag_write_owned_bytes(private, s, bytes, len)) {
        zcl_package_copy_fail(reply, "SHA256_MISMATCH", false,
            "verified carrier or private staging changed", AG_COMMAND);
        return false;
    }
    bool ok = ag_receive_plan(s);
    struct app_receive_identity identity;
    if (ok && !ag_stage_identity(s, &identity)) {
        zcl_package_copy_fail(reply, "MALFORMED_INNER", false,
            "verified receive identity is incomplete", AG_COMMAND); ok = false;
    }
    if (ok && !ag_private_bound(private, s->dir)) {
        zcl_package_copy_fail(reply, "TEMP_CHANGED", false,
            "the private staging directory changed", AG_COMMAND); ok = false;
    }
    if (ok) ok = consumer(context, s->path, &identity, reply);
    if (!ok && reply->status == ZCL_COMMAND_STATUS_PASSED)
        zcl_package_copy_fail(reply, "CONSUMER_FAILED", reply->error.mutated,
            "staged carrier consumer failed", AG_COMMAND);
    if (reply->status != ZCL_COMMAND_STATUS_PASSED) ok = false;
    zcl_command_reply_free(&s->inner);
    return ok;
}

/* Typed bytes entry does not perform RPC, rehost or implicitly confirm. */
static bool ag_bytes_valid(const struct zcl_app_offer_row *selected, const char *datadir,
    const uint8_t *bytes, size_t len, app_get_bytes_consumer consumer)
{
    return selected && consumer && platform_path_is_absolute(datadir) && ag_row_bounded(selected) && bytes &&
        selected->offer.size > 0 && len <= VCS_BUNDLE_MAX_BYTES && len == (size_t)selected->offer.size;
}
bool app_get_stage_consume_bytes(const struct zcl_app_offer_row *selected,
    const char *datadir, const uint8_t *bytes, size_t len,
    app_get_bytes_consumer consumer, void *context, struct zcl_command_reply *reply)
{
    if (!reply) return false;
    char anchor[AG_PATH];
    if (!ag_bytes_valid(selected, datadir, bytes, len, consumer)) {
        zcl_package_copy_fail(reply, "BAD_INPUT", false,
            "a selected offer, absolute profile and exact carrier are required", AG_COMMAND);
        return false;
    }
    if (!app_receive_profile_validate(datadir, anchor, sizeof(anchor), reply)) return false;
    ag_orphan_sweep(anchor); /* room staging lives beside the profile, not the datadir */
    uint8_t random[16]; char token[33];
    if (!rng_host_fill(random, sizeof(random))) {
        zcl_package_copy_fail(reply, "BAD_TOKEN", false, "cannot create a fresh staging token", AG_COMMAND);
        return false;
    }
    zcl_hex_encode(random, sizeof(random), token);
    struct ag_one s = {.row = selected, .datadir = datadir, .token = token, .reply = reply};
    struct ag_private_stage private;
    if (!ag_private_create(&private, &s, anchor)) {
        bool cleaned = s.created && ag_private_cleanup(&private, &s);
        if (!s.created) ag_private_close(&private);
        zcl_package_copy_fail(reply, "TEMP_UNAVAILABLE", s.created && !cleaned,
            "cannot safely create private staging", s.dir);
        return false;
    }
    bool ok = ag_consume_verified_bytes(&s, &private, bytes, len, consumer, context);
    if (!ag_private_cleanup(&private, &s)) {
        zcl_package_copy_fail(reply, "TEMP_CLEANUP_FAILED", true,
            "private staging could not be safely removed", s.dir); return false;
    }
    return ok;
}

static bool ag_find_selected(const struct zcl_app_offer_row *selected,
    struct zcl_app_offer_row *row, struct zcl_command_reply *reply)
{
    struct zcl_command_reply why;
    bool ok = zcl_app_offer_exact(selected->post_id, row, &why);
    if (!ok) zcl_app_inner_fail(reply, &why, false);
    zcl_command_reply_free(&why);
    if (!ok) return false;
    if (app_network_row_equal(selected, row)) return true;
    zcl_package_copy_fail(reply, "OFFER_CHANGED", false, "the selected advertisement is no longer present", AG_COMMAND);
    return false;
}
static bool ag_stage_consume(const struct zcl_app_offer_row *selected, const char *datadir,
    app_get_stage_consumer consumer, void *context, struct zcl_command_reply *reply,
    bool progress, app_confirm_presenter presenter, void *presenter_context)
{
    if (!reply) return false;
    char anchor[AG_PATH];
    if (!selected || !consumer || !platform_path_is_absolute(datadir) ||
        !ag_row_bounded(selected)) {
        zcl_package_copy_fail(reply, "BAD_INPUT", false, "a valid selected offer and absolute datadir are required", AG_COMMAND); return false;
    }
    if (!app_receive_profile_validate(datadir, anchor, sizeof(anchor), reply)) return false;
    ag_orphan_sweep(anchor); /* room staging lives beside the profile, not the datadir */
    struct zcl_app_offer_row *row = zcl_calloc(1, sizeof(*row), "app.get.offer");
    if (!row) { zcl_package_copy_fail(reply, "ALLOC", false, "offer allocation", AG_COMMAND); return false; }
    bool ok = ag_find_selected(selected, row, reply);
    if (ok) ok = ag_consume_one(row, datadir, anchor, consumer, context, reply, progress, presenter, presenter_context);
    free(row); return ok;
}
bool app_get_stage_consume(const struct zcl_app_offer_row *selected, const char *datadir,
    app_get_stage_consumer consumer, void *context, struct zcl_command_reply *reply)
{ return ag_stage_consume(selected, datadir, consumer, context, reply, false, NULL, NULL); }
bool app_get_stage_consume_progress(const struct zcl_app_offer_row *selected, const char *datadir,
    app_get_stage_consumer consumer, void *context, struct zcl_command_reply *reply, app_confirm_presenter presenter, void *presenter_context)
{ return ag_stage_consume(selected, datadir, consumer, context, reply, true, presenter, presenter_context); }

struct ag_request {
    const struct json_value *input;
    struct zcl_command_reply *reply;
    const char *name, *root, *publisher, *offer, *datadir;
    char token[33];
    struct zcl_app_offer uri_offer;
    char uri_text[ZCL_APP_OFFER_TEXT_MAX + 1u];
    struct zcl_app_offer_row *rows;
    size_t count;
};

static bool ag_no_name_fields(const struct ag_request *r)
{
    const char *keys[] = {"root", "publisher", "offer_id", "token", "plan_id", "confirm",
                          "min_rebuilders", "trust_pq_signer"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
        if (json_get(r->input, keys[i])) return true;
    return false;
}

static bool ag_validate(struct ag_request *r)
{
    if (!r->name && ag_no_name_fields(r)) {
        zcl_package_copy_fail(r->reply, "BAD_INPUT", false,
                              "an app name is required for selection or confirmation", AG_COMMAND);
        return false;
    }
    int64_t minimum;
    if (!app_offer_min_rebuilders(r->input, &minimum)) {
        zcl_package_copy_fail(r->reply, "BAD_MIN_REBUILDERS", false,
            "min_rebuilders must be an integer from 1 to 64", AG_COMMAND);
        return false;
    }
    bool confirmed = zcl_package_copy_confirmed(r->input);
    if ((confirmed && !r->uri_text[0] && !ag_hex(r->offer, 32)) ||
        (r->offer && (!ag_hex(r->offer, 32) || (!r->root && !confirmed))) ||
        !!r->root != !!r->publisher ||
        (r->root && (!ag_hex(r->root, 32) || !ag_hex(r->publisher, 33)))) {
        zcl_package_copy_fail(r->reply, "BAD_IDENTITY", false,
            "supply both full lowercase root and publisher, or neither", AG_COMMAND);
        return false;
    }
    return true;
}

static bool ag_token(struct ag_request *r)
{
    const char *given = zcl_package_copy_str(r->input, "token");
    uint8_t bytes[16];
    if (zcl_package_copy_confirmed(r->input)) {
        if (!given || !ag_hex(given, 16)) {
            zcl_package_copy_fail(r->reply, "BAD_TOKEN", false, "confirm requires its plan token", AG_COMMAND);
            return false;
        }
        (void)snprintf(r->token, sizeof(r->token), "%s", given);
    } else {
        if (given || !rng_host_fill(bytes, sizeof(bytes))) {
            zcl_package_copy_fail(r->reply, "BAD_TOKEN", false, "cannot create a fresh plan token", AG_COMMAND);
            return false;
        }
        zcl_hex_encode(bytes, sizeof(bytes), r->token);
    }
    return true;
}

static void ag_ambiguous(struct ag_request *r, const struct zcl_app_offer *a,
                         const struct zcl_app_offer *b)
{
    /* zcl_app_hint embeds -datadir, so the suggested command still works
     * when the shell is not in the node's datadir. */
    char first[4900], second[4900];
    bool x = zcl_app_hint(first, sizeof(first), r->datadir,
                          "get %s --root=%s --publisher=%s",
                          r->name, a->root, a->publisher);
    bool y = zcl_app_hint(second, sizeof(second), r->datadir,
                          "get %s --root=%s --publisher=%s",
                          r->name, b->root, b->publisher);
    zcl_package_copy_fail(r->reply, "AMBIGUOUS", false,
                          "multiple app identities match; select an exact root and publisher", AG_COMMAND);
    if (x) (void)json_push_kv_str(&r->reply->data, "choice_a", first);
    if (y) (void)json_push_kv_str(&r->reply->data, "choice_b", second);
}

static const struct zcl_app_offer *ag_identity(struct ag_request *r)
{
    const struct zcl_app_offer *identity = NULL;
    for (size_t i = 0; i < r->count; i++) {
        const struct zcl_app_offer *o = &r->rows[i].offer;
        if (strcmp(o->name, r->name) || (r->root &&
            (strcmp(o->root, r->root) || strcmp(o->publisher, r->publisher)))) continue;
        if (identity && !ag_same_identity(identity, o)) {
            ag_ambiguous(r, identity, o); return NULL;
        }
        identity = o;
    }
    if (!identity) zcl_package_copy_fail(r->reply, "NOT_IN_CATALOG", false, "no matching signed offer held by this node", AG_COMMAND);
    return identity;
}

static void ag_limit(struct ag_request *r, const struct zcl_app_offer *identity,
                     const struct zcl_app_offer_row *row)
{
    char next[4900];
    bool built = zcl_app_hint(next, sizeof(next), r->datadir,
                              "get %s --root=%s --publisher=%s --offer=%s",
                              r->name, identity->root, identity->publisher,
                              row->post_id);
    zcl_package_copy_fail(r->reply, "ATTEMPT_LIMIT", false,
                          "automatic endpoint limit reached; select another offer", AG_COMMAND);
    if (built) (void)json_push_kv_str(&r->reply->data, "next_offer", next);
}

#ifdef ZCL_TESTING
static bool (*ag_plan_hook)(const struct zcl_app_offer_row *, const char *,
    const struct json_value *, const char *, int64_t, struct zcl_command_reply *);
void zcl_test_app_get_plan_hook(bool (*hook)(const struct zcl_app_offer_row *,
    const char *, const struct json_value *, const char *, int64_t,
    struct zcl_command_reply *))
{
    ag_plan_hook = hook;
}
#endif

static bool ag_attempt(struct ag_request *r, const struct zcl_app_offer_row *row,
                       int64_t timeout_s, struct zcl_command_error *last)
{
    struct zcl_command_reply attempt;
    zcl_command_reply_init(&attempt, "zcl.app_get.v1");
    const struct zcl_app_offer_row *swarm_rows = r->offer ? NULL : r->rows;
    size_t swarm_count = r->offer ? 0u : r->count;
#ifdef ZCL_TESTING
    bool ok = ag_plan_hook ? ag_plan_hook(row, r->datadir, r->input, r->token, timeout_s, &attempt) :
        ag_plan_one(row, swarm_rows, swarm_count, r->datadir, r->input, r->token, timeout_s, &attempt);
#else
    bool ok = ag_plan_one(row, swarm_rows, swarm_count, r->datadir, r->input, r->token, timeout_s, &attempt);
#endif
    if (ok) {
        if (!json_copy_checked(&r->reply->data, &attempt.data))
            zcl_package_copy_fail(r->reply, "ALLOC", zcl_package_copy_confirmed(r->input), "copying result", AG_COMMAND);
    } else {
        *last = attempt.error;
        if (zcl_package_copy_confirmed(r->input)) {
            (void)json_copy_checked(&r->reply->data, &attempt.data);
            ag_build_recovery(r->reply, &attempt, r->datadir);
        }
    }
    zcl_command_reply_free(&attempt); return ok;
}

static bool ag_row_is_tcp(const struct zcl_app_offer_row *row)
{
    return row && row->has_v2 && !strcmp(row->offer_v2.route.transport, "tcp");
}

/* Stable-partition direct Noise/TCP rows ahead of Tor rows so automatic
 * selection prefers the fast direct route first and falls back to Tor. */
static void ag_order_direct_first(struct ag_request *r)
{
    if (!r || !r->rows || r->count < 2u || r->offer ||
        zcl_package_copy_confirmed(r->input))
        return;
    size_t write = 0;
    for (size_t i = 0; i < r->count; i++) {
        if (!ag_row_is_tcp(&r->rows[i])) continue;
        if (i != write) {
            struct zcl_app_offer_row tmp = r->rows[i];
            memmove(&r->rows[write + 1], &r->rows[write],
                    (i - write) * sizeof(*r->rows));
            r->rows[write] = tmp;
        }
        write++;
    }
}

static void ag_attempts(struct ag_request *r, const struct zcl_app_offer *selected)
{
    /* ag_identity borrows a catalog row. Route ordering moves rows in place. */
    const struct zcl_app_offer identity = *selected;
    ag_order_direct_first(r);
    size_t attempted = 0;
    int64_t deadline = platform_time_monotonic_ms() + AG_BUDGET_MS;
    struct zcl_command_error last = {0};
    for (size_t i = 0; i < r->count; i++) {
        if (!ag_same_identity(&identity, &r->rows[i].offer)) continue;
        if (r->offer && strcmp(r->offer, r->rows[i].post_id)) continue;
        int64_t remaining = deadline - platform_time_monotonic_ms();
        if (remaining <= 0) {
            zcl_package_copy_fail(r->reply, "FETCH_TIMEOUT", false, "total endpoint fetch budget expired", AG_COMMAND);
            return;
        }
        if (attempted == AG_ATTEMPTS) { ag_limit(r, &identity, &r->rows[i]); return; }
        attempted++;
        if (ag_attempt(r, &r->rows[i], (remaining + 999) / 1000, &last)) return;
        if (zcl_package_copy_confirmed(r->input) || r->offer ||
            strcmp(last.code, "TEMP_CLEANUP_FAILED") == 0) break;
    }
    if (attempted && last.code[0])
        zcl_command_reply_fail(r->reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                               last.code, "execute", last.retryable, last.mutated, last.message, last.evidence);
    else zcl_package_copy_fail(r->reply, "OFFER_UNAVAILABLE", false, "no matching endpoint could be verified", AG_COMMAND);
}

/* The saved-library alternative is optional and remains bound to this profile.
 * The terminal renderer shell-quotes action JSON, so reject apostrophes. */
static void ag_catalog_local_next(struct zcl_command_reply *reply, const char *datadir)
{
    struct json_value args;
    json_init(&args);
    const char *kv[] = {"datadir", datadir};
    bool built = datadir && datadir[0] && !strchr(datadir, '\'') &&
                 zcl_app_input(&args, kv, 2);
    if (!built) {
        json_free(&args);
        (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                       "Saved-app navigation could not be prepared for this profile.");
        return;
    }
    char wire[sizeof(reply->next[0].input_json)];
    size_t n = json_write(&args, wire, sizeof(wire));
    bool added = n && n < sizeof(wire) && n < 384 &&
        zcl_command_reply_add_next(reply, "app.library", wire,
                                   "Optionally browse saved apps in this profile.");
    json_free(&args);
    if (!added)
        (void)snprintf(reply->error.next_action, sizeof(reply->error.next_action),
                       "Saved-app navigation could not be prepared for this profile.");
}

#ifdef ZCL_TESTING
static bool (*ag_rows_hook)(struct zcl_app_offer_row *, size_t *);
void zcl_test_app_get_rows_hook(bool (*hook)(struct zcl_app_offer_row *, size_t *))
{
    ag_rows_hook = hook;
}
#endif

static bool ag_load_rows(struct ag_request *r)
{
    size_t capacity = r->offer ? 1 : ZCL_APP_OFFER_ROWS_MAX;
    r->rows = zcl_calloc(capacity, sizeof(*r->rows), "app.get.catalog");
    if (!r->rows) { zcl_package_copy_fail(r->reply, "ALLOC", false, "catalog allocation", AG_COMMAND); return false; }
#ifdef ZCL_TESTING
    if (ag_rows_hook) return ag_rows_hook(r->rows, &r->count);
#endif
    struct zcl_command_reply why;
    bool found = r->offer ? zcl_app_offer_exact(r->offer, r->rows, &why) :
        zcl_app_offer_catalog(r->rows, capacity, &r->count, &why);
    if (!found) {
        zcl_app_inner_fail(r->reply, &why, false);
        if (!strcmp(why.error.code, "BOARD_UNREADABLE"))
            ag_catalog_local_next(r->reply, r->datadir);
    }
    zcl_command_reply_free(&why);
    if (found && r->offer) r->count = 1;
    return found;
}

static bool ag_uri(struct ag_request *r, bool allow_sweep)
{
    const struct json_value *value = json_get(r->input, "uri");
    if (!value) return true;
    const char *uri = value->type == JSON_STR ? json_get_str(value) : NULL;
    bool conflict = json_get(r->input, "name") || json_get(r->input, "root") ||
        json_get(r->input, "publisher") || json_get(r->input, "offer_id") || !allow_sweep;
    size_t prefix = sizeof(ZCL_APP_OFFER_URI_PREFIX) - 1u;
    if (conflict || !uri || !uri[0] || strncmp(uri, ZCL_APP_OFFER_URI_PREFIX, prefix) ||
        !zcl_app_offer_uri_unwrap(uri, r->uri_text, sizeof(r->uri_text)) ||
        !zcl_app_offer_parse_text_or_uri(uri, strlen(uri), &r->uri_offer)) {
        zcl_package_copy_fail(r->reply, "BAD_INPUT", false,
            "uri must be one canonical app offer without other selection keys", AG_COMMAND);
        return false;
    }
    r->name = r->uri_offer.name;
    r->root = r->uri_offer.root;
    r->publisher = r->uri_offer.publisher;
    return true;
}

static bool ag_prepare(struct ag_request *r, const struct zcl_command_request *request,
                       struct zcl_command_reply *reply, bool allow_sweep)
{
    r->input = request ? request->input : NULL;
    r->reply = reply;
    r->name = zcl_package_copy_str(r->input, "name");
    r->root = zcl_package_copy_str(r->input, "root");
    r->publisher = zcl_package_copy_str(r->input, "publisher");
    r->offer = zcl_package_copy_str(r->input, "offer_id");
    if (!ag_uri(r, allow_sweep)) return false;
    if (!allow_sweep && (r->name || r->root || r->publisher || r->offer)) {
        zcl_package_copy_fail(reply, "BAD_INPUT", false,
                              "read-only catalog listing refuses selection keys", AG_COMMAND);
        return false;
    }
    r->datadir = zcl_package_copy_datadir(r->input, reply, AG_COMMAND);
    return r->datadir && ag_validate(r);
}

static void ag_run(const struct zcl_command_request *request,
                   struct zcl_command_reply *reply, bool allow_sweep)
{
    struct ag_request r = {0};
    if (!ag_prepare(&r, request, reply, allow_sweep)) return;
    if (allow_sweep) ag_orphan_sweep(r.datadir);
    if (!ag_load_rows(&r)) { free(r.rows); return; }
    if (!r.name) {
        if (!ag_list(reply, r.rows, r.count)) zcl_package_copy_fail(reply, "ALLOC", false, "catalog output", AG_COMMAND);
    } else if (ag_token(&r)) {
        const struct zcl_app_offer *identity = ag_identity(&r);
        if (identity) ag_attempts(&r, identity);
    }
    free(r.rows);
    if (allow_sweep && zcl_package_copy_confirmed(request->input) &&
        (reply->status == ZCL_COMMAND_STATUS_PASSED || reply->error.mutated))
        zcl_app_bound_committed_result(request, reply, AG_COMMAND);
}

void zcl_native_handle_app_get(const struct zcl_command_request *request,
                               struct zcl_command_reply *reply)
{
    ag_run(request, reply, true);
}

void zcl_native_handle_app_get_readonly(const struct zcl_command_request *request,
                                        struct zcl_command_reply *reply)
{
    ag_run(request, reply, false);
}
