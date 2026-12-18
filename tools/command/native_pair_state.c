/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: ops.mesh.device.pair.status and the shared epoch reader: every
 * hash-PSK pairing epoch under the fleet state directory with its expiry,
 * revocation, credential and PSK fingerprint. Read-only; public facts only. */
#include "command/native_pair_common.h"
#include "services/device_identity.h"
#include "services/device_host_runtime_entry.h"
#include "platform/clock.h"
#include "base/hex.h"
#include "util/log_macros.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include "platform/directory_compat.h"
#include "platform/directory_transaction.h"
#include "platform/path_compat.h"
#include "platform/positioned_file.h"
#include "platform/windows_path.h"
#define PAIR_SEPARATOR "\\"
#else
#include <dirent.h>
#include <errno.h>
#include <unistd.h>
#define PAIR_SEPARATOR "/"
#endif

#define PAIR_TAG "native.pair_state"
#define PAIR_ROUTE_TEXT_MAX 4096

bool pair_name_ok(const char *text)
{
    if (!text || !text[0] || strlen(text) >= PAIR_NAME_MAX || text[0] < 'a' || text[0] > 'z') return false;
    for (const char *p = text; *p; ++p)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9'))) return false;
    return true;
}

#if defined(_WIN32)
static bool pair_windows_path_byte(const unsigned char *p)
{
    return *p >= 0x20 && *p != 0x7f &&
           !(*p == 0xc2 && p[1] >= 0x80 && p[1] <= 0x9f) &&
           !strchr(":*?\"<>|", *p);
}

bool pair_windows_path_ok(const char *text, size_t limit)
{
    if (!text || !platform_path_drive_absolute(text) || strlen(text) >= limit ||
        !zcl_windows_path_utf8_valid(text)) return false;
    for (const char *p = text + 3; *p; ++p) {
        if (!pair_windows_path_byte((const unsigned char *)p)) return false;
        if (!platform_path_separator(p[1]) && p[1]) continue;
        /* Win32 can normalize trailing dots and spaces, including dot components. */
        if (*p == '.' || *p == ' ') return false;
    }
    return true;
}

static bool pair_path_ok_platform(const char *text)
{
    return pair_windows_path_ok(text, PAIR_PATH_MAX - 64);
}

static const char *pair_windows_separator(const char *path)
{
    return platform_path_separator(path[strlen(path) - 1]) ? "" : PAIR_SEPARATOR;
}

static bool pair_default_state_dir_platform(char out[PAIR_PATH_MAX])
{
    wchar_t wide[PAIR_PATH_MAX];
    DWORD length = GetEnvironmentVariableW(L"ZCL_STATE_ROOT", wide, PAIR_PATH_MAX);
    if (!length) length = GetEnvironmentVariableW(L"LOCALAPPDATA", wide, PAIR_PATH_MAX);
    char base[PAIR_PATH_MAX];
    if (!length || length >= PAIR_PATH_MAX ||
        !platform_windows_copy_utf8(wide, base, sizeof(base)) || !pair_path_ok(base)) return false;
    int n = snprintf(out, PAIR_PATH_MAX, "%s%sz23-tunnel", base, pair_windows_separator(base));
    if (n > 0 && n < PAIR_PATH_MAX && pair_path_ok(out)) return true;
    out[0] = '\0';
    return false;
}

bool pair_windows_open_regular(struct platform_positioned_file *file, const char *path)
{
    if (!pair_windows_path_ok(path, PAIR_PATH_MAX)) return false;
    char root[] = {path[0], ':', '\\', '\0'}, relative[PAIR_PATH_MAX];
    size_t n = 0;
    for (const char *p = path + 3; *p; ++p) {
        if (!platform_path_separator(*p)) relative[n++] = *p;
        else if (n && relative[n - 1] != '/') relative[n++] = '/';
    }
    relative[n] = '\0';
    /* The drive root is the only absolute open; each remaining component is
     * opened without following reparse points, relative to its parent handle. */
    return platform_positioned_file_open_beneath(file, root, relative);
}

static bool pair_windows_list(const char *dir, struct platform_directory_list *list)
{
    char canonical[PAIR_PATH_MAX];
    return pair_path_ok(dir) && platform_directory_canonical_real(dir, canonical, sizeof(canonical)) &&
           platform_directory_list_real_sorted(canonical, list);
}

static bool pair_windows_input_read(const char *path, char text[PAIR_ROUTE_TEXT_MAX], size_t *length)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&file);
    bool ok = pair_windows_open_regular(&file, path) && platform_positioned_file_is_current_user_only(&file) &&
              platform_positioned_file_snapshot(&file, &before) && before.size > 0 && before.size < PAIR_ROUTE_TEXT_MAX &&
              platform_positioned_file_read(&file, text, (size_t)before.size, 0) == (int64_t)before.size &&
              platform_positioned_file_snapshot(&file, &after) && platform_positioned_file_snapshot_equal(&before, &after) &&
              !memchr(text, '\0', (size_t)before.size);
    platform_positioned_file_close(&file);
    if (ok) {
        *length = (size_t)before.size;
        text[*length] = '\0';
    }
    return ok;
}
#else
static bool pair_path_byte(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strchr("/._-", c) != NULL;
}

static bool pair_path_ok_platform(const char *text)
{
    if (!text || text[0] != '/' || strlen(text) >= PAIR_PATH_MAX - 64) return false;
    for (const char *p = text; *p; ++p)
        if (!pair_path_byte(*p) || (p[0] == '.' && p[1] == '.')) return false;
    return true;
}

static bool pair_default_state_dir_platform(char out[PAIR_PATH_MAX])
{
    const char *home = getenv("HOME");
    int n = home ? snprintf(out, PAIR_PATH_MAX, "%s/.local/state/z23-tunnel", home) : -1;
    if (n >= 0 && (size_t)n < PAIR_PATH_MAX && pair_path_ok(out)) return true;
    out[0] = '\0';
    return false;
}
#endif

bool pair_path_ok(const char *text)
{
    return pair_path_ok_platform(text);
}

bool pair_default_state_dir(char out[PAIR_PATH_MAX])
{
    if (!out) return false;
    out[0] = '\0';
    return pair_default_state_dir_platform(out);
}

uint64_t pair_now(void)
{
    int64_t wall = clock_now_wall_ms();
    return wall > 0 ? (uint64_t)wall / 1000 : 0;
}

static bool pair_epoch_name(const char *name, const char *prefix, uint32_t *epoch)
{
    size_t length = strlen(prefix);
    if (strncmp(name, prefix, length) || name[length] != '-' || name[length + 1] != 'e') return false;
    const char *digits = name + length + 2;
    if (!*digits || *digits == '0' || strlen(digits) > 6) return false;
    for (const char *p = digits; *p; ++p)
        if (*p < '0' || *p > '9') return false;
    *epoch = (uint32_t)strtoul(digits, NULL, 10);
    return true;
}

uint32_t pair_dir_max(const char *dir, const char *prefix)
{
#if defined(_WIN32)
    struct platform_directory_list list;
    if (!pair_windows_list(dir, &list)) return 0;
    uint32_t best = 0;
    for (size_t i = 0; i < list.count; ++i) {
        uint32_t epoch;
        if (pair_epoch_name(list.entries[i].name, prefix, &epoch) && epoch > best) best = epoch;
    }
    platform_directory_list_free(&list);
#else
    DIR *handle = opendir(dir);
    if (!handle) return 0;
    uint32_t best = 0;
    for (const struct dirent *entry = readdir(handle); entry; entry = readdir(handle)) {
        uint32_t epoch;
        if (pair_epoch_name(entry->d_name, prefix, &epoch) && epoch > best) best = epoch;
    }
    closedir(handle);
#endif
    return best;
}

static int pair_epoch_cmp(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

#if defined(_WIN32)
static bool pair_windows_have_route(const char *state, const char *name)
{
    char path[PAIR_PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s%s%s\\client.json", state, pair_windows_separator(state), name);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    bool ok = pair_windows_open_regular(&file, path);
    platform_positioned_file_close(&file);
    return ok;
}
#endif

/* Keep the highest epochs when the caller's bounded list fills up. */
static void pair_add_epoch(uint32_t *epochs, size_t *count, size_t cap, uint32_t epoch)
{
    if (*count < cap) {
        epochs[(*count)++] = epoch;
        return;
    }
    size_t oldest = 0;
    for (size_t i = 1; i < cap; ++i)
        if (epochs[i] < epochs[oldest]) oldest = i;
    if (epoch > epochs[oldest]) epochs[oldest] = epoch;
}

size_t pair_epoch_list(const char *state, const char *peer, uint32_t *epochs, size_t cap)
{
    if (!state || !epochs || !cap || !pair_name_ok(peer)) return 0;
    size_t count = 0;
#if defined(_WIN32)
    struct platform_directory_list list;
    if (!pair_windows_list(state, &list)) return 0;
    for (size_t i = 0; i < list.count; ++i) {
        const char *name = list.entries[i].name;
        uint32_t epoch;
        if (pair_epoch_name(name, peer, &epoch) && pair_windows_have_route(state, name))
            pair_add_epoch(epochs, &count, cap, epoch);
    }
    platform_directory_list_free(&list);
#else
    DIR *handle = opendir(state);
    if (!handle) return 0;
    for (const struct dirent *entry = readdir(handle); entry; entry = readdir(handle)) {
        uint32_t epoch;
        char path[PAIR_PATH_MAX + 32];
        if (!pair_epoch_name(entry->d_name, peer, &epoch)) continue;
        if (snprintf(path, sizeof(path), "%s/%s/client.json", state, entry->d_name) >= (int)sizeof(path)) continue;
        if (access(path, F_OK) == 0) pair_add_epoch(epochs, &count, cap, epoch);
    }
    closedir(handle);
#endif
    qsort(epochs, count, sizeof(epochs[0]), pair_epoch_cmp);
    return count;
}

static bool pair_hex_field(const struct json_value *object, const char *key, uint8_t out[32])
{
    const char *text = json_get_str(json_get(object, key));
    return text && strlen(text) == 64 && zcl_hex_decode(text, out, 32);
}

static bool pair_int_field(const struct json_value *object, const char *key, int64_t max, int64_t *out)
{
    const struct json_value *value = json_get(object, key);
    if (!value || value->type != JSON_INT || json_get_int(value) < 1 || json_get_int(value) > max) return false;
    *out = json_get_int(value);
    return true;
}

/* route_id is <client>-<peer>-e<epoch>; the client name is the part before the peer. */
static bool pair_route_client(const char *route, const char *peer, uint32_t epoch, char client[PAIR_NAME_MAX])
{
    char tail[48];
    int n = snprintf(tail, sizeof(tail), "-%s-e%u", peer, (unsigned)epoch);
    size_t length = strlen(route);
    if (n <= 0 || (size_t)n >= sizeof(tail) || length <= (size_t)n || length - (size_t)n >= PAIR_NAME_MAX) return false;
    if (strcmp(route + length - (size_t)n, tail)) return false;
    memcpy(client, route, length - (size_t)n);
    client[length - (size_t)n] = 0;
    return pair_name_ok(client);
}

#if defined(_WIN32)
static bool pair_windows_same_path(const char *a, const char *b)
{
    for (; *a && *b; ++a, ++b)
        if (*a != *b && !(platform_path_separator(*a) && platform_path_separator(*b))) return false;
    return *a == *b;
}
#endif

static bool pair_route_fields(const struct json_value *route, const char *peer, struct pair_epoch *out)
{
    int64_t target, port;
    const char *id = json_get_str(json_get(route, "route_id"));
    const char *address = json_get_str(json_get(route, "route_address"));
    const char *directory = json_get_str(json_get(route, "directory"));
    char want[PAIR_PATH_MAX + 16];
    if (!id || !address || !directory || strlen(id) >= sizeof(out->route_id) || strlen(address) >= sizeof(out->route_address) ||
        !pair_hex_field(route, "peer_key", out->peer_key) || !pair_hex_field(route, "expected_root", out->cfg_root) ||
        !pair_int_field(route, "target_port", UINT16_MAX, &target) || !pair_int_field(route, "route_port", UINT16_MAX, &port) ||
        !pair_route_client(id, peer, out->epoch, out->client)) return false;
#if defined(_WIN32)
    int n = snprintf(want, sizeof(want), "%s\\profile", out->dir);
    if (n < 0 || (size_t)n >= sizeof(out->profile) || !pair_windows_same_path(directory, want)) return false;
#else
    snprintf(want, sizeof(want), "%s/profile", out->dir);
    if (strcmp(directory, want)) return false;
#endif
    memcpy(out->route_id, id, strlen(id) + 1);
    memcpy(out->route_address, address, strlen(address) + 1);
    memcpy(out->profile, directory, strlen(directory) + 1);
    out->target_port = (uint16_t)target;
    out->route_port = (uint16_t)port;
    return true;
}

bool pair_psk_fingerprint(const char *profile, const uint8_t peer[32], const uint8_t root[32],
                          uint16_t port, enum device_pairing_host_direction direction,
                          uint64_t now, char out[17])
{
    struct device_identity identity = {0};
    struct device_identity_publication_report report;
    struct device_pairing_store store;
    struct device_pairing_guard guard = {0};
    struct device_pairing_psk_snapshot snapshot = {0};
    out[0] = 0;
    if (!device_identity_open(&identity, profile, false, &report).ok) return false;
    bool ok = device_identity_pair_store(&identity, peer, &store).ok &&
              device_pairing_psk_snapshot_acquire(&store, peer, root, now, direction, port, &guard, &snapshot);
    device_pairing_guard_release(&guard);
    if (ok) zcl_native_device_psk_fingerprint(snapshot.secret, out);
    device_pairing_psk_snapshot_destroy(&snapshot);
    device_identity_close(&identity);
    return ok;
}

static bool pair_grant_read(struct pair_epoch *out, uint64_t now, bool fingerprint)
{
    struct device_identity identity = {0};
    struct device_identity_publication_report report;
    struct device_pairing_store store;
    if (!device_identity_open(&identity, out->profile, false, &report).ok) return false;
    bool ok = device_identity_pair_store(&identity, out->peer_key, &store).ok &&
              db_device_pairing_inspect(&store, out->peer_key, &out->row, out->root);
    device_identity_close(&identity);
    if (!ok) return false;
    zcl_hex_encode(out->row.host_scope.binding.psk.credential_id, 32, out->credential);
    out->psk_fp[0] = 0;
    if (fingerprint && !out->row.revoked_at && out->row.expires_at > now)
        (void)pair_psk_fingerprint(out->profile, out->peer_key, out->root, out->target_port,
                                   DEVICE_PAIRING_HOST_OUTBOUND, now, out->psk_fp);
    return true;
}

static bool pair_epoch_read(const char *path, const char *peer, struct pair_epoch *out, bool fingerprint)
{
    char text[PAIR_ROUTE_TEXT_MAX];
    size_t length = 0;
    struct json_value route = {0};
#if defined(_WIN32)
    bool read_ok = pair_windows_input_read(path, text, &length);
#else
    bool read_ok = zcl_native_device_host_input_file_read(path, text, sizeof(text), &length);
#endif
    if (!read_ok) {
        LOG_WARN(PAIR_TAG, "epoch %u: route file unreadable or not an owner-only regular file", (unsigned)out->epoch);
        return false;
    }
    bool ok = json_read(&route, text, length) && route.type == JSON_OBJ && pair_route_fields(&route, peer, out);
    json_free(&route);
    if (!ok) {
        LOG_WARN(PAIR_TAG, "epoch %u: route file is not a valid client route for this peer", (unsigned)out->epoch);
        return false;
    }
    return pair_grant_read(out, pair_now(), fingerprint);
}

static bool pair_epoch_load_with(const char *state, const char *peer, uint32_t epoch, struct pair_epoch *out,
                                bool fingerprint)
{
    char path[PAIR_PATH_MAX + 32];
    memset(out, 0, sizeof(*out));
    out->epoch = epoch;
#if defined(_WIN32)
    if (!pair_path_ok(state) || !pair_name_ok(peer)) return false;
    int dir_n = snprintf(out->dir, sizeof(out->dir), "%s%s%s-e%u", state,
                         pair_windows_separator(state), peer, (unsigned)epoch);
    if (dir_n < 0 || (size_t)dir_n >= sizeof(out->dir)) return false;
    char lock[PAIR_PATH_MAX + 32];
    int n = snprintf(lock, sizeof(lock), "%s\\profile\\authority.lock", out->dir);
    if (n < 0 || (size_t)n >= sizeof(lock)) return false;
    int path_n = snprintf(path, sizeof(path), "%s\\client.json", out->dir);
    if (path_n < 0 || (size_t)path_n >= sizeof(path)) return false;
    struct platform_directory_path_pin pin = {0};
    /* The route must name this exact profile. Pin its authority lock too,
     * so the directory cannot become empty while we read the route and grant.
     * The grant reader checks the handle it opens for the grant itself. */
    if (!platform_directory_path_pin_observe_file(lock, &pin)) {
        LOG_WARN(PAIR_TAG, "epoch %u: unable to pin the profile directory chain", (unsigned)epoch);
        return false;
    }
    bool ok = pair_epoch_read(path, peer, out, fingerprint);
    platform_directory_path_pin_close(&pin);
    return ok;
#else
    if (snprintf(out->dir, sizeof(out->dir), "%s/%s-e%u", state, peer, (unsigned)epoch) >= (int)sizeof(out->dir) ||
        snprintf(path, sizeof(path), "%s/client.json", out->dir) >= (int)sizeof(path)) return false;
    return pair_epoch_read(path, peer, out, fingerprint);
#endif
}

bool pair_epoch_load(const char *state, const char *peer, uint32_t epoch, struct pair_epoch *out)
{
    return pair_epoch_load_with(state, peer, epoch, out, true);
}

/* Same route and grant-row read without the PSK fingerprint: never acquires the key. */
bool pair_epoch_load_meta(const char *state, const char *peer, uint32_t epoch, struct pair_epoch *out)
{
    return pair_epoch_load_with(state, peer, epoch, out, false);
}

enum pair_state pair_epoch_state(const struct pair_epoch *epoch, uint64_t now)
{
    if (epoch->row.revoked_at) return PAIR_REVOKED;
    return epoch->row.expires_at <= now ? PAIR_EXPIRED : PAIR_ACTIVE;
}

bool pair_active_route_find(const char *state_dir, const char *peer,
                            uint64_t now, struct pair_active_route *out)
{
    return pair_route_lookup(state_dir, peer, now, out) == PAIR_ROUTE_READY;
}

enum pair_route_status pair_route_lookup(const char *state_dir, const char *peer,
                                         uint64_t now, struct pair_active_route *out)
{
    if (!out) return PAIR_ROUTE_NONE;
    memset(out, 0, sizeof(*out));
    if (!pair_path_ok(state_dir) || !pair_name_ok(peer)) return PAIR_ROUTE_NONE;

    uint32_t epochs[PAIR_EPOCH_LIST_MAX];
    size_t count = pair_epoch_list(state_dir, peer, epochs, PAIR_EPOCH_LIST_MAX);
    enum pair_route_status reason = count ? PAIR_ROUTE_UNREADABLE : PAIR_ROUTE_NONE;
    for (size_t i = count; i > 0; --i) {
        struct pair_epoch ep;
        if (!pair_epoch_load_meta(state_dir, peer, epochs[i - 1], &ep)) continue;
        enum pair_state state = pair_epoch_state(&ep, now);
        if (state != PAIR_ACTIVE) {
            if (i == count)
                reason = state == PAIR_REVOKED ? PAIR_ROUTE_REVOKED : PAIR_ROUTE_EXPIRED;
            continue;
        }
        char path[PAIR_PATH_MAX];
        int n = snprintf(path, sizeof(path), "%s" PAIR_SEPARATOR "client.json", ep.dir);
        if (n < 0 || (size_t)n >= sizeof(path)) continue;

        out->epoch = ep.epoch;
        memcpy(out->route_file, path, (size_t)n + 1);
        memcpy(out->route_id, ep.route_id, sizeof(out->route_id));
        memcpy(out->route_address, ep.route_address, sizeof(out->route_address));
        out->route_port = ep.route_port;
        out->target_port = ep.target_port;
        memcpy(out->peer_key, ep.peer_key, sizeof(out->peer_key));
        return PAIR_ROUTE_READY;
    }
    return reason;
}

const char *pair_state_name(enum pair_state state)
{
    return state == PAIR_ACTIVE ? "active" : state == PAIR_EXPIRED ? "expired" : "revoked";
}

bool pair_renew_due(const struct pair_epoch *epoch, uint64_t now, uint64_t before_s)
{
    return pair_epoch_state(epoch, now) != PAIR_REVOKED && epoch->row.expires_at <= now + before_s;
}

bool pair_epoch_emit(struct json_value *object, const struct pair_epoch *epoch, uint64_t now,
                     uint64_t before_s, bool current)
{
    int64_t left = (int64_t)epoch->row.expires_at - (int64_t)now;
    json_set_object(object);
    return json_push_kv_int(object, "epoch", epoch->epoch) && json_push_kv_str(object, "client", epoch->client) &&
           json_push_kv_str(object, "route_id", epoch->route_id) &&
           json_push_kv_str(object, "state", pair_state_name(pair_epoch_state(epoch, now))) &&
           json_push_kv_int(object, "expires_at", (int64_t)epoch->row.expires_at) &&
           json_push_kv_int(object, "expires_in_s", left) &&
           json_push_kv_int(object, "revoked_at", (int64_t)epoch->row.revoked_at) &&
           json_push_kv_bool(object, "renew_due", pair_renew_due(epoch, now, before_s)) &&
           json_push_kv_bool(object, "current", current) &&
           json_push_kv_str(object, "credential_id", epoch->credential) &&
           json_push_kv_int(object, "key_epoch", (int64_t)epoch->row.host_scope.binding.psk.key_epoch) &&
           json_push_kv_str(object, "psk_fingerprint", epoch->psk_fp) &&
           json_push_kv_int(object, "route_port", epoch->route_port) &&
           json_push_kv_int(object, "target_port", epoch->target_port);
}

/* ── ops.mesh.device.pair.status ─────────────────────────────────────── */

static void pair_status_fail(struct zcl_command_reply *reply, const char *code, const char *message)
{
    LOG_ERROR(PAIR_TAG, "%s: %s", code, message);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID, code, "normalize", false,
                           false, message, "state_dir peer renew_before_s");
}

static bool pair_status_inputs(const struct json_value *in, char state[PAIR_PATH_MAX], char peer[PAIR_NAME_MAX],
                               uint64_t *before_s)
{
    const struct json_value *dir_value = json_get(in, "state_dir");
    const struct json_value *name_value = json_get(in, "peer");
    const char *dir = dir_value ? json_get_str(dir_value) : NULL;
    const char *name = name_value ? json_get_str(name_value) : NULL;
    const struct json_value *before = json_get(in, "renew_before_s");
    if (!pair_name_ok(name ? name : "r2")) return false;
    if (dir) {
        if (!pair_path_ok(dir)) return false;
        snprintf(state, PAIR_PATH_MAX, "%s", dir);
    } else if (!pair_default_state_dir(state)) return false;
    snprintf(peer, PAIR_NAME_MAX, "%s", name ? name : "r2");
    *before_s = PAIR_RENEW_BEFORE_DEFAULT_S;
    if (!before) return true;
    if (before->type != JSON_INT || json_get_int(before) < (int64_t)PAIR_RENEW_BEFORE_MIN_S ||
        json_get_int(before) > (int64_t)PAIR_RENEW_BEFORE_MAX_S) return false;
    *before_s = (uint64_t)json_get_int(before);
    return true;
}

struct pair_status_scan {
    uint64_t now, before_s, soonest;
    uint32_t current;
    size_t active;
};

static bool pair_status_push(struct json_value *list, struct pair_status_scan *scan, const char *state,
                             const char *peer, uint32_t epoch, uint32_t newest)
{
    struct pair_epoch loaded;
    struct json_value item = {0};
    if (!pair_epoch_load(state, peer, epoch, &loaded)) return true; /* unreadable epochs are skipped, never guessed at */
    bool ok = pair_epoch_emit(&item, &loaded, scan->now, scan->before_s, epoch == newest) && json_push_back(list, &item);
    json_free(&item);
    if (ok && pair_epoch_state(&loaded, scan->now) == PAIR_ACTIVE) {
        ++scan->active;
        if (!scan->soonest || loaded.row.expires_at < scan->soonest) scan->soonest = loaded.row.expires_at;
        if (epoch > scan->current) scan->current = epoch;
    }
    return ok;
}

static bool pair_status_emit(struct zcl_command_reply *reply, const char *peer, const struct pair_status_scan *scan,
                             size_t count, struct json_value *list)
{
    json_set_object(&reply->data);
    return json_push_kv_str(&reply->data, "schema", "zcl.device.pair.status.v1") &&
           json_push_kv_str(&reply->data, "peer", peer) && json_push_kv_int(&reply->data, "now", (int64_t)scan->now) &&
           json_push_kv_int(&reply->data, "renew_before_s", (int64_t)scan->before_s) &&
           json_push_kv_int(&reply->data, "count", (int64_t)count) &&
           json_push_kv_int(&reply->data, "active_count", (int64_t)scan->active) &&
           json_push_kv_int(&reply->data, "current_epoch", scan->current) &&
           json_push_kv_int(&reply->data, "soonest_expiry", (int64_t)scan->soonest) &&
           json_push_kv_bool(&reply->data, "renew_due", scan->active == 0 || scan->soonest <= scan->now + scan->before_s) &&
           json_push_kv(&reply->data, "pairings", list);
}

void zcl_native_handle_ops_mesh_device_pair_status(const struct zcl_command_request *request,
                                                   struct zcl_command_reply *reply)
{
    char state[PAIR_PATH_MAX], peer[PAIR_NAME_MAX];
    struct pair_status_scan scan = {.now = pair_now()};
    uint32_t epochs[PAIR_EPOCH_LIST_MAX];
    if (!reply) return;
    if (!request || !request->input || !pair_status_inputs(request->input, state, peer, &scan.before_s)) {
        pair_status_fail(reply, "PAIR_STATUS_INPUT_REFUSED", "Check the pairing inputs: use an absolute state_dir path, a short lowercase peer name, and renew_before_s between 3600 and 2592000 seconds (1 hour to 30 days).");
        return;
    }
    size_t count = pair_epoch_list(state, peer, epochs, PAIR_EPOCH_LIST_MAX);
    uint32_t newest = count ? epochs[count - 1] : 0;
    struct json_value list = {0};
    json_set_array(&list);
    bool ok = true;
    for (size_t i = 0; ok && i < count; ++i) ok = pair_status_push(&list, &scan, state, peer, epochs[i], newest);
    ok = ok && pair_status_emit(reply, peer, &scan, count, &list);
    json_free(&list);
    if (!ok) pair_status_fail(reply, "PAIR_STATUS_SERIALIZE_FAILED", "the pairing list did not fit the bounded reply");
}
