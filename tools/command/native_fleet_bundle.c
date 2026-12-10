/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The in-node core of `fleet bundle offer` and `fleet bundle fetch`.
 *          See native_fleet_bundle.h. The carrier is the package store plus
 *          the swarm (vcs/bundle_carry.h); the land identity is the file's
 *          sha256, which the fetching side recomputes. */

#include "command/native_fleet_bundle.h"
#include "vcs/app_offer.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "crypto/sha256.h"
#include "json/json.h"
#include "platform/file_metadata.h"
#include "platform/path_compat.h"
#include "platform/private_file.h"
#include "vcs/blob_store.h"
#include "vcs/bundle_carry.h"
#include "vcs/package_store.h"
#include "vcs/package_swarm_node.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZFB_ONION_LABEL 56u

static enum zcl_fleet_bundle_status zfb_refuse(
    struct zcl_fleet_bundle_outcome *out, const char *code,
    const char *message, bool retryable, bool mutated)
{
    out->status = ZCL_FLEET_BUNDLE_REFUSED;
    (void)snprintf(out->code, sizeof(out->code), "%s", code);
    (void)snprintf(out->message, sizeof(out->message), "%s", message);
    out->retryable = retryable;
    out->mutated = mutated;
    return ZCL_FLEET_BUNDLE_REFUSED;
}

bool zcl_fleet_bundle_peer_is_onion(const char *peer)
{
    return vcs_app_offer_peer_is_onion(peer);
}

bool zcl_fleet_bundle_peer_is_noise(const char *peer, uint8_t out[32])
{
    uint8_t decoded[32];
    if (!peer || strncmp(peer, "noise:", 6) != 0 || strlen(peer) != 70u ||
        !zcl_hex_decode_lower(peer + 6, decoded, 32))
        return false;
    if (out)
        memcpy(out, decoded, 32);
    return true;
}

static void zfb_sha256(const uint8_t *bytes, size_t len, uint8_t out[32])
{
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_write(&ctx, bytes, len);
    sha256_finalize(&ctx, out);
}


/* ── offer ───────────────────────────────────────────────────────── */

/* Read the whole regular file into a heap buffer, refusing a symlink, a
 * non-regular file, an empty one and one over the cap before reading. */
static enum zcl_fleet_bundle_status zfb_read_file(
    const char *path, uint8_t **buf, size_t *len,
    struct zcl_fleet_bundle_outcome *out)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(path, &file)) {
        if (platform_file_shape_read(path) == PLATFORM_FILE_SHAPE_OTHER)
            return zfb_refuse(out, "FILE_NOT_REGULAR",
                              "the path is not a regular file", false, false);
        return zfb_refuse(out, "FILE_UNREADABLE",
                          "the file cannot be opened (missing, a symlink, "
                          "or not readable)", false, false);
    }
    uint64_t size = 0;
    if (!platform_private_file_size(&file, &size)) {
        platform_private_file_close(&file);
        return zfb_refuse(out, "FILE_NOT_REGULAR",
                          "the path is not a regular file", false, false);
    }
    if (size == 0) {
        platform_private_file_close(&file);
        return zfb_refuse(out, "FILE_EMPTY", "the file is empty", false,
                          false);
    }
    if (size > (uint64_t)VCS_BUNDLE_MAX_BYTES) {
        platform_private_file_close(&file);
        return zfb_refuse(out, "FILE_TOO_LARGE",
                          "the file is over the 5 MiB bundle cap", false,
                          false);
    }
    size_t want = (size_t)size;
    uint8_t *data = zcl_malloc(want, "fleet-bundle-offer");
    if (!data) {
        platform_private_file_close(&file);
        return zfb_refuse(out, "NO_MEMORY", "allocation failed", true,
                          false);
    }
    uint64_t after = 0;
    bool read_ok = platform_private_file_read_at(&file, data, want, 0) &&
                   platform_private_file_size(&file, &after) && after == size;
    platform_private_file_close(&file);
    if (!read_ok) {
        free(data);
        return zfb_refuse(out, "FILE_UNREADABLE",
                          "the file changed or could not be read in full",
                          true, false);
    }
    *buf = data;
    *len = want;
    return ZCL_FLEET_BUNDLE_DONE;
}

static enum zcl_fleet_bundle_status zfb_put_refused(
    struct zcl_fleet_bundle_outcome *out, enum vcs_bundle_result vr)
{
    if (vr == VCS_BUNDLE_ERR_STORE)
        return zfb_refuse(out, "STORE_REFUSED",
                          "the package store refused the bundle (quota or "
                          "eviction pressure; nothing was evicted)", true,
                          true);
    if (vr == VCS_BUNDLE_ERR_NO_STORE)
        return zfb_refuse(out, "HOSTING_DISABLED",
                          "package hosting is disabled on this node "
                          "(start it with -packagehost=1)", false, false);
    return zfb_refuse(out, "BUNDLE_REFUSED", vcs_bundle_result_string(vr),
                      false, false);
}

static enum zcl_fleet_bundle_status zfb_offer_put(
    struct vcs_package_store *store, const uint8_t *buf, size_t len,
    const uint8_t *expected, struct zcl_fleet_bundle_outcome *out)
{
    zfb_sha256(buf, len, out->sha256);
    if (expected && memcmp(expected, out->sha256, sizeof(out->sha256)))
        return zfb_refuse(out, "BUNDLE_CHANGED",
                          "bundle bytes changed after submission preflight", false, false);
    /* Another process may have committed a package since this resident
     * handle opened. Reconcile its catalog before any bundle admission;
     * later generation checks still refuse a concurrent writer. */
    if (!vcs_package_store_refresh(store))
        return zfb_refuse(out, "STORE_REFRESH_REFUSED",
                          "the package store could not be reconciled; "
                          "inspect the store before retrying", true, true);
    enum vcs_bundle_result vr =
        vcs_bundle_put_to_no_evict(store, buf, len, out->root);
    if (vr != VCS_BUNDLE_OK) {
        enum zcl_fleet_bundle_status refused = zfb_put_refused(out, vr);
        /* Refresh may have performed recovery before this later failure. */
        out->mutated = true;
        return refused;
    }
    return ZCL_FLEET_BUNDLE_DONE;
}

enum zcl_fleet_bundle_status zcl_fleet_bundle_offer_checked(
    struct vcs_package_store *store, struct vcs_swarm_engine *engine,
    const char *path, const uint8_t *expected, struct zcl_fleet_bundle_outcome *out)
{
    memset(out, 0, sizeof(*out));
    if (!store)
        return zfb_put_refused(out, VCS_BUNDLE_ERR_NO_STORE);
    if (!platform_path_is_absolute(path))
        return zfb_refuse(out, "BAD_FILE", "file must be an absolute path",
                          false, false);
    uint8_t *buf = NULL;
    size_t len = 0;
    if (zfb_read_file(path, &buf, &len, out) != ZCL_FLEET_BUNDLE_DONE)
        return ZCL_FLEET_BUNDLE_REFUSED;
    enum zcl_fleet_bundle_status status = zfb_offer_put(store, buf, len, expected, out);
    free(buf);
    if (status != ZCL_FLEET_BUNDLE_DONE)
        return status;
    out->size = len;
    if (vcs_package_store_pin(store, out->root, true) !=
        VCS_PACKAGE_STORE_OK)
        return zfb_refuse(out, "PIN_REFUSED",
                          "the bundle is stored but the pins pool has no "
                          "room to keep it from eviction", true, true);
    if (engine)
        out->announced = vcs_swarm_engine_announce_root(engine, out->root);
    out->status = ZCL_FLEET_BUNDLE_DONE;
    return ZCL_FLEET_BUNDLE_DONE;
}

enum zcl_fleet_bundle_status zcl_fleet_bundle_offer(
    struct vcs_package_store *store, struct vcs_swarm_engine *engine,
    const char *path, struct zcl_fleet_bundle_outcome *out)
{
    return zcl_fleet_bundle_offer_checked(store, engine, path, NULL, out);
}

/* ── fetch ───────────────────────────────────────────────────────── */

/* Create out_path exclusively with 0600 and write the verified bytes. */
static enum zcl_fleet_bundle_status zfb_write_out(
    const char *path, const uint8_t *bytes, size_t len,
    struct zcl_fleet_bundle_outcome *out)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_create(path, &file))
        return zfb_refuse(out,
                          platform_file_shape_read(path) != PLATFORM_FILE_SHAPE_MISSING
                              ? "OUT_EXISTS" : "OUT_UNWRITABLE",
                          "The output file could not be created without replacing an existing file. Choose an unused path in a writable directory, then retry.",
                          false, false);
    bool written = platform_private_file_write_at(&file, bytes, len, 0) &&
                   platform_private_file_flush(&file);
    if (!written) {
        if (!platform_private_file_retire(&file, path))
            fprintf(stderr, "fleet bundle: could not retire incomplete output %s\n", path);
        platform_private_file_close(&file);
        return zfb_refuse(out, "OUT_UNWRITABLE",
                          "the output file could not be written in full",
                          true, false);
    }
    platform_private_file_close(&file);
    return ZCL_FLEET_BUNDLE_DONE;
}

/* The package is complete in the store: shape, size, sha256, then write. */
static enum zcl_fleet_bundle_status zfb_finish(
    struct vcs_package_store *store,
    const struct zcl_fleet_bundle_fetch_args *args,
    struct zcl_fleet_bundle_outcome *out)
{
    size_t size = 0;
    enum vcs_bundle_result vr = vcs_bundle_size_of(store, args->root, &size);
    if (vr != VCS_BUNDLE_OK)
        return zfb_refuse(out, "NOT_A_BUNDLE",
                          "the root is not a one-file bundle package", false,
                          false);
    if ((uint64_t)size != args->size)
        return zfb_refuse(out, "SIZE_MISMATCH",
                          "the bundle size differs from the size named",
                          false, false);
    uint8_t *buf = zcl_malloc(size, "fleet-bundle-fetch");
    if (!buf)
        return zfb_refuse(out, "NO_MEMORY", "allocation failed", true,
                          false);
    size_t got = 0;
    vr = vcs_bundle_get_from(store, args->root, buf, size, &got);
    if (vr != VCS_BUNDLE_OK || got != size) {
        free(buf);
        return zfb_refuse(out, "BUNDLE_UNREADABLE",
                          vcs_bundle_result_string(vr), true, false);
    }
    uint8_t digest[32];
    zfb_sha256(buf, size, digest);
    enum zcl_fleet_bundle_status st = ZCL_FLEET_BUNDLE_DONE;
    if (memcmp(digest, args->sha256, 32) != 0)
        st = zfb_refuse(out, "SHA256_MISMATCH",
                        "the bundle sha256 differs from the one named; "
                        "nothing was written", false, false);
    else
        st = zfb_write_out(args->out_path, buf, size, out);
    free(buf);
    if (st != ZCL_FLEET_BUNDLE_DONE)
        return st;
    memcpy(out->root, args->root, 32);
    memcpy(out->sha256, digest, 32);
    out->size = size;
    out->status = ZCL_FLEET_BUNDLE_DONE;
    return ZCL_FLEET_BUNDLE_DONE;
}

enum zcl_fleet_bundle_status zcl_fleet_bundle_write_inline(
    const struct zcl_fleet_bundle_fetch_args *args, const uint8_t *bytes,
    size_t len, struct zcl_fleet_bundle_outcome *out)
{
    memset(out, 0, sizeof(*out));
    if (!args || !bytes || !platform_path_is_absolute(args->out_path))
        return zfb_refuse(out, "BAD_OUT", "out must be an absolute path",
                          false, false);
    if ((uint64_t)len != args->size)
        return zfb_refuse(out, "SIZE_MISMATCH",
                          "the bundle size differs from the size named",
                          false, false);
    uint8_t digest[32];
    zfb_sha256(bytes, len, digest);
    if (memcmp(digest, args->sha256, 32) != 0)
        return zfb_refuse(out, "SHA256_MISMATCH",
                          "the bundle sha256 differs from the one named; "
                          "nothing was written", false, false);
    enum zcl_fleet_bundle_status st =
        zfb_write_out(args->out_path, bytes, len, out);
    if (st != ZCL_FLEET_BUNDLE_DONE)
        return st;
    memcpy(out->root, args->root, 32);
    memcpy(out->sha256, digest, 32);
    out->size = len;
    out->status = ZCL_FLEET_BUNDLE_DONE;
    return ZCL_FLEET_BUNDLE_DONE;
}

static bool zfb_store_complete(struct vcs_package_store *store,
                               const uint8_t root[32])
{
    struct vcs_package_store_status ps;
    return vcs_package_store_package_status(store, root, &ps) && ps.tracked &&
           ps.complete;
}

static const char *zfb_fetch_code(enum vcs_swarm_fetch_result r)
{
    switch (r) {
    case VCS_SWARM_FETCH_NO_STORE:  return "NO_STORE";
    case VCS_SWARM_FETCH_FULL:      return "DOWNLOAD_SLOTS_FULL";
    case VCS_SWARM_FETCH_RECORD_IO: return "RECORD_IO";
    case VCS_SWARM_FETCH_BAD_INPUT: return "BAD_ROOT";
    default:                        return "FETCH_REFUSED";
    }
}

/* Register or continue without allowing a poll to restart failed work. */
static enum zcl_fleet_bundle_status zfb_start_or_continue(
    struct vcs_package_store *store, struct vcs_swarm_engine *engine,
    const struct zcl_fleet_bundle_fetch_args *args,
    struct zcl_fleet_bundle_outcome *out)
{
    if (args->providers_required && args->provider_count == 0u)
        return zfb_refuse(out, "NO_NOISE_PEER",
                          "the named Noise peer is not connected", true, false);
    const char *rule = NULL;
    enum vcs_swarm_fetch_result r = args->continuation
        ? vcs_swarm_engine_fetch_continue(engine, args->root, args->day,
                                          args->now, args->providers, args->provider_count, &rule)
        : args->provider_count ? vcs_swarm_engine_fetch_from(engine, args->root, args->day,
                                      args->now, args->providers,
                                      args->provider_count)
        : vcs_swarm_engine_fetch(engine, args->root, args->day, args->now);
    if (r == VCS_SWARM_FETCH_TERMINAL)
        return zfb_refuse(out, "DOWNLOAD_FAILED", rule ? rule : "the swarm download failed", false, true);
    if (r == VCS_SWARM_FETCH_NOT_FOUND) {
        if (zfb_store_complete(store, args->root)) return ZCL_FLEET_BUNDLE_DONE;
        return zfb_refuse(out, "DOWNLOAD_GONE", "the in-progress download is no longer present", true, false);
    }
    if (r != VCS_SWARM_FETCH_OK && r != VCS_SWARM_FETCH_ALREADY_COMPLETE)
        return zfb_refuse(out, zfb_fetch_code(r),
                          vcs_swarm_fetch_result_string(r), true, false);
    return ZCL_FLEET_BUNDLE_PENDING;
}

/* Start or continue the download. DONE: complete in the store. PENDING:
 * still arriving. REFUSED: a rule failed (a lying size cancels the work). */
static enum zcl_fleet_bundle_status zfb_progress(
    struct vcs_package_store *store, struct vcs_swarm_engine *engine,
    const struct zcl_fleet_bundle_fetch_args *args,
    struct zcl_fleet_bundle_outcome *out)
{
    if (zfb_store_complete(store, args->root))
        return ZCL_FLEET_BUNDLE_DONE;
    if (args->local_only)
        return zfb_refuse(out, "LOCAL_MISS", "bundle is not complete locally", false, false);
    if (!engine)
        return zfb_refuse(out, "NO_ENGINE",
                          "no swarm engine is running (package hosting "
                          "disabled)", false, false);
    enum zcl_fleet_bundle_status started = zfb_start_or_continue(store, engine, args, out);
    if (started != ZCL_FLEET_BUNDLE_PENDING) return started;
    if (zfb_store_complete(store, args->root))
        return ZCL_FLEET_BUNDLE_DONE;
    struct vcs_swarm_download_status ds;
    memset(&ds, 0, sizeof(ds));
    (void)vcs_swarm_engine_download_status(engine, args->root, &ds);
    if (ds.state == VCS_SWARM_DL_FAILED)
        return zfb_refuse(out, "DOWNLOAD_FAILED",
                          ds.rule ? ds.rule : "the swarm download failed",
                          false, true);
    if (ds.total_bytes != 0 && ds.total_bytes != args->size) {
        (void)vcs_swarm_engine_cancel(engine, args->root, args->now);
        return zfb_refuse(out, "SIZE_MISMATCH",
                          "the root's manifest size differs from the size "
                          "named; the download was cancelled", false, true);
    }
    out->present_chunks = ds.present_chunks;
    out->total_chunks = ds.total_chunks;
    out->status = ZCL_FLEET_BUNDLE_PENDING;
    return ZCL_FLEET_BUNDLE_PENDING;
}

enum zcl_fleet_bundle_status zcl_fleet_bundle_fetch_step(
    struct vcs_package_store *store, struct vcs_swarm_engine *engine,
    const struct zcl_fleet_bundle_fetch_args *args,
    struct zcl_fleet_bundle_outcome *out)
{
    memset(out, 0, sizeof(*out));
    if (!store)
        return zfb_put_refused(out, VCS_BUNDLE_ERR_NO_STORE);
    if (!args || !platform_path_is_absolute(args->out_path))
        return zfb_refuse(out, "BAD_OUT", "out must be an absolute path",
                          false, false);
    if (args->size < 1u || args->size > (uint64_t)VCS_BUNDLE_MAX_BYTES)
        return zfb_refuse(out, "BAD_SIZE",
                          "size must be 1 to 5242880 bytes: the bundle "
                          "file's exact byte count the offer reports "
                          "(fleet bundle offer)", false, false);
    if (!platform_private_path_absent(args->out_path))
        return zfb_refuse(out, "OUT_EXISTS",
                          "out already exists (or cannot be checked); pick "
                          "a path that does not exist", false, false);
    enum zcl_fleet_bundle_status s = zfb_progress(store, engine, args, out);
    if (s != ZCL_FLEET_BUNDLE_DONE)
        return s;
    return zfb_finish(store, args, out);
}

/* ── fetch timeout ───────────────────────────────────────────────── */

#define ZFB_TIMEOUT_NO_PEER                                                \
    "the bundle did not arrive within timeout_s; no peer may be "          \
    "advertising the root yet (retry, or pass --peer=<name>.onion)"

bool zcl_fleet_bundle_addr_is_peer(const char *peer, const char *addr)
{
    if (!addr || !zcl_fleet_bundle_peer_is_onion(peer))
        return false;
    char host[ZFB_ONION_LABEL + 7u];
    memcpy(host, peer, ZFB_ONION_LABEL + 6u);
    host[ZFB_ONION_LABEL + 6u] = '\0';
    return strstr(addr, host) != NULL;
}

bool zcl_fleet_bundle_noise_fp_is_peer(const char *peer,
                                       const char *fingerprint_hex)
{
    if (!fingerprint_hex || !zcl_fleet_bundle_peer_is_noise(peer, NULL))
        return false;
    return strcmp(peer + 6, fingerprint_hex) == 0;
}

bool zcl_fleet_bundle_timeout_message(char *out, size_t cap, const char *peer,
                                      enum zcl_fleet_bundle_peer_state state,
                                      const char *root)
{
    if (!out || cap == 0 || !root)
        return false;
    int n = -1;
    if (!peer)
        n = snprintf(out, cap, "%s", ZFB_TIMEOUT_NO_PEER);
    else if (state == ZCL_FLEET_PEER_CONNECTED)
        n = snprintf(out, cap,
                     "peer %s network address was observed at timeout; "
                     "bundle root %s is incomplete. Address visibility does "
                     "not establish swarm selection or request delivery; "
                     "inspect swarm selection facts", peer, root);
    else if (state == ZCL_FLEET_PEER_ABSENT)
        n = snprintf(out, cap,
                     zcl_fleet_bundle_peer_is_noise(peer, NULL)
                         ? "the named peer %s was not connected after "
                           "timeout_s expired (it may be offline or not "
                           "directly connected over Noise); ask its operator "
                           "to keep the node up, then retry"
                         : "the named peer %s was not connected after "
                           "timeout_s expired (it may be offline or still "
                           "dialing over Tor); ask its operator to keep the "
                           "node up, then retry", peer);
    else
        n = snprintf(out, cap,
                     "the named peer %s state is unknown: the node's peer "
                     "list could not be read, so whether it connected within "
                     "timeout_s is not known; retry", peer);
    return n > 0 && (size_t)n < cap;
}

bool zcl_fleet_bundle_timeout_summary(char *out, size_t cap, const char *peer,
                                      enum zcl_fleet_bundle_peer_state state)
{
    if (!out || cap == 0)
        return false;
    int n = -1;
    if (!peer)
        n = snprintf(out, cap, "%s", ZFB_TIMEOUT_NO_PEER);
    else if (state == ZCL_FLEET_PEER_CONNECTED)
        n = snprintf(out, cap,
                     "peer %s network address was observed; bundle incomplete "
                     "at timeout; inspect swarm selection facts", peer);
    else if (state == ZCL_FLEET_PEER_ABSENT)
        n = snprintf(out, cap,
                     "the named peer %s was not connected after timeout_s "
                     "expired; ask its operator to keep the node up, then "
                     "retry", peer);
    else
        n = snprintf(out, cap,
                     "the named peer %s: peer state is unknown (the node's "
                     "peer list could not be read); retry", peer);
    return n > 0 && (size_t)n < cap;
}

static bool zfb_peer_list_has(const struct zcl_fleet_bundle_peer_list *list,
                              const char *peer)
{
    for (size_t i = 0; i < list->count; i++) {
        if (strcmp(list->raw[i], peer) == 0)
            return true;
    }
    return false;
}

static bool zfb_parse_peer_item(const struct json_value *item,
                                struct zcl_fleet_bundle_peer_list *out)
{
    const char *peer =
        (item && item->type == JSON_STR) ? json_get_str(item) : NULL;
    if (!peer || !peer[0])
        return false;
    uint8_t fp[32];
    bool is_noise = zcl_fleet_bundle_peer_is_noise(peer, fp);
    if (!is_noise && !zcl_fleet_bundle_peer_is_onion(peer))
        return false;
    if (zfb_peer_list_has(out, peer))
        return true;
    size_t idx = out->count++;
    out->raw[idx] = peer;
    out->is_noise[idx] = is_noise;
    if (is_noise)
        memcpy(out->noise_fp[idx], fp, sizeof(fp));
    return true;
}

bool zcl_fleet_bundle_parse_peers(const struct json_value *input,
                                  struct zcl_fleet_bundle_peer_list *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    const struct json_value *arr = input ? json_get(input, "peers") : NULL;
    if (!arr)
        return true;
    if (arr->type != JSON_ARR)
        return false;
    size_t n = json_size(arr);
    if (n == 0 || n > ZCL_FLEET_BUNDLE_PEERS_MAX)
        return false;
    for (size_t i = 0; i < n; i++) {
        if (!zfb_parse_peer_item(json_at(arr, i), out))
            return false;
    }
    return out->count > 0;
}

size_t zcl_fleet_bundle_append_providers(uint64_t *bound, size_t count,
                                         size_t cap, const uint64_t *add,
                                         size_t add_count)
{
    if (!bound || !add)
        return count;
    for (size_t i = 0; i < add_count && count < cap; i++) {
        bool dup = false;
        for (size_t j = 0; j < count; j++) {
            if (bound[j] == add[i]) {
                dup = true;
                break;
            }
        }
        if (!dup)
            bound[count++] = add[i];
    }
    return count;
}

bool zcl_fleet_bundle_push_peers_json(
    struct json_value *dst, const struct zcl_fleet_bundle_peer_list *list)
{
    if (!dst || !list || list->count == 0)
        return true;
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    bool ok = true;
    for (size_t i = 0; ok && i < list->count; i++) {
        struct json_value s;
        json_init(&s);
        json_set_str(&s, list->raw[i]);
        ok = json_push_back(&arr, &s);
        json_free(&s);
    }
    ok = ok && json_push_kv(dst, "peers", &arr);
    json_free(&arr);
    return ok;
}
