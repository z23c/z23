/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zcode.package.share — publish a personal copy's saved head as a
 * new release whose envelope parent is the forked release — plus the
 * persisted-release lookup and the lineage rows zcode.commons.lineage shows.
 *
 * Share never reads the live worktree for publication: the selected saved tree
 * is materialized from the copy's ZVCS store into private scratch and the
 * existing vcs_package_prepare derives the manifest, recipe and unsigned
 * release there. The fork record is checked first: the recorded fork tree
 * must prepare to the parent release's own package root. The publisher
 * secret never enters share; the caller signs the returned digest offline and
 * the signed envelope goes through zcl_native_zcode_local_publication_commit,
 * the same lifecycle zcode.package.publish.commit uses.
 *
 * zcode.package.bundle.sign is the same flow for an owner with no offline signer:
 * an AUTH_OWNER leaf (MCP refuses it, so an agent never signs) that signs
 * with the owner's own release key file, the format plugin publish
 * --release-key reads, kept at ~/.z23/zcode_publisher.key and made 0600 on
 * first use. The classical secret stays inside plugin_dist_release_key_sign.
 * The owner can add a separate SLH-DSA seal with pq_key_file. Either confirm
 * can also write one .z23share file
 * (native_zcode_package_bundle.h) that a friend receives with no node. Both
 * the plan and the confirm reply carry the prepared tree's build form
 * (build_mode: makefile, recipe or none) and cross_device_portable (true
 * exactly for recipe), classified exactly as zcode.package.bundle.verify
 * classifies the same wires, so a caller
 * (app.share-copy) reports the form of the exact tree that was signed. */

#include "command/native_command.h"
#include "command/app_copy_build.h"
#include "command/native_zcode_package_bundle.h"
#include "command/native_zcode_package_copy.h"
#include "command/native_app_personalize_command.h"

#include "base/hex.h"
#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "json/json.h"
#include "sha3/sha3.h"
#include "platform/temp_directory.h"
#include "platform/private_file.h"
#if defined(_WIN32)
#include "platform/directory_compat.h"
#include "platform/directory_transaction.h"
#include "platform/file_metadata.h"
#include "platform/path_compat.h"
#include "platform/private_directory.h"
#endif
#include "plugin/plugin_dist.h"
#include "plugin/plugin_pack.h"
#include "util/file_tree_ops.h"
#include "util/path_util.h"
#include "vcs/package_accept.h"
#include "vcs/package_manifest.h"
#include "vcs/package_prepare.h"
#include "vcs/package_publish.h"
#include "vcs/package_release.h"
#include "vcs/package_store.h"
#include "vcs/vcs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define ZPS_PATH_MAX 4400
#define ZPS_KEY_LEAF "zcode_publisher.key"

/* ── persisted releases ─────────────────────────────────────────────── */

struct zps_releases {
    struct vcs_package_release *items;
    size_t count;
};

static bool zps_releases_load(const char *datadir, struct zps_releases *out)
{
    char zcode_dir[ZPS_PATH_MAX];
    size_t skipped = 0;
    int n = snprintf(zcode_dir, sizeof(zcode_dir), "%s/zcode", datadir);
    out->count = 0;
    out->items = NULL;
    if (n <= 0 || (size_t)n >= sizeof(zcode_dir))
        return false;
    out->items = zcl_calloc(VCS_PACKAGE_PUBLISH_MAX_RELEASES,
                            sizeof(*out->items), "zcode.package.releases");
    if (!out->items)
        return false;
    if (vcs_package_publish_load_releases(zcode_dir, out->items,
                                          VCS_PACKAGE_PUBLISH_MAX_RELEASES,
                                          &out->count, &skipped))
        return true;
    free(out->items);
    out->items = NULL;
    return false;
}

static bool zps_release_id(const struct vcs_package_release *r,
                           uint8_t id[32])
{
    return vcs_package_release_id(r, id) == VCS_PACKAGE_RELEASE_OK;
}

enum zcl_package_copy_lookup zcl_package_copy_find_release(
    const char *datadir, const uint8_t root[32],
    struct vcs_package_release *release_out, uint8_t release_id_out[32])
{
    struct zps_releases all;
    size_t by_package = 0;
    uint8_t id[32];
    if (!zps_releases_load(datadir, &all))
        return ZCL_PACKAGE_COPY_IO;
    for (size_t i = 0; i < all.count; i++) {
        const struct vcs_package_release *r = &all.items[i];
        if (!zps_release_id(r, id))
            continue;
        if (memcmp(id, root, 32) == 0) {
            *release_out = *r;
            memcpy(release_id_out, id, 32);
            free(all.items);
            return ZCL_PACKAGE_COPY_FOUND;
        }
        if (memcmp(r->package_root, root, 32) == 0 && by_package++ == 0) {
            *release_out = *r;
            memcpy(release_id_out, id, 32);
        }
    }
    free(all.items);
    if (by_package == 1)
        return ZCL_PACKAGE_COPY_FOUND;
    return by_package ? ZCL_PACKAGE_COPY_AMBIGUOUS : ZCL_PACKAGE_COPY_UNKNOWN;
}

static void zps_lineage_row(struct json_value *rows,
                            const struct vcs_package_release *r,
                            const uint8_t id[32],
                            const struct zps_releases *all)
{
    struct json_value row;
    uint8_t other[32];
    json_init(&row);
    json_set_object(&row);
    zcl_package_copy_push_root(&row, "release_root", id);
    (void)json_push_kv_str(&row, "name", r->name);
    (void)json_push_kv_str(&row, "semver", r->semver);
    (void)json_push_kv_int(&row, "publisher_sequence",
                           (int64_t)r->publisher_sequence);
    (void)json_push_kv_bool(&row, "has_parent", r->has_parent);
    if (r->has_parent)
        zcl_package_copy_push_root(&row, "parent_release_root",
                                   r->parent_root);
    for (size_t i = 0; r->has_parent && i < all->count; i++) {
        if (zps_release_id(&all->items[i], other) &&
            memcmp(other, r->parent_root, 32) == 0) {
            zcl_package_copy_push_root(&row, "parent_package_root",
                                       all->items[i].package_root);
            break;
        }
    }
    (void)json_push_back(rows, &row);
    json_free(&row);
}

bool zcl_package_copy_lineage_releases(const char *datadir,
                                       const uint8_t package_root[32],
                                       struct json_value *data)
{
    struct zps_releases all;
    struct json_value rows;
    uint8_t id[32];
    if (!zps_releases_load(datadir, &all))
        return false;
    json_init(&rows);
    json_set_array(&rows);
    for (size_t i = 0; i < all.count; i++) {
        const struct vcs_package_release *r = &all.items[i];
        if (memcmp(r->package_root, package_root, 32) == 0 &&
            zps_release_id(r, id))
            zps_lineage_row(&rows, r, id, &all);
    }
    (void)json_push_kv_int(data, "release_count", (int64_t)json_size(&rows));
    (void)json_push_kv(data, "releases", &rows);
    json_free(&rows);
    free(all.items);
    return true;
}

/* ── zcode package share ────────────────────────────────────────────── */

/* The offline signer's inputs; only zcode.package.share reads them, so the
 * owner's sign leaf neither declares nor accepts them. */
struct zps_offline {
    const char *publisher_pubkey;
    const char *signature_hex;
};

struct zps_share {
    struct zps_offline offline;
    const struct json_value *input;
    const struct json_value *expected_key_value;
    const struct json_value *pq_key_value;
    struct zcl_command_reply *reply;
    const char *command;
    bool local_key;
    bool key_created;
    bool expected_key_cas_may_change;
    char key_path[ZPS_PATH_MAX];
    const char *output;
    char output_buf[ZPS_PATH_MAX];
    const char *dir;
    const char *datadir;
    struct zcl_package_copy copy;
    struct vcs_package_release parent;
    uint8_t parent_id[32];
    struct vcs_package_prepare_options options;
    char chain_id[VCS_PACKAGE_RELEASE_CHAIN_ID_MAX + 1u];
    char scratch[PLATFORM_TEMP_PATH_MAX];
    struct vcs_package_prepared prepared;
    bool prepared_live;
    uint8_t release_id[32], plan_id[32];
    bool pq_sign;
    uint8_t pq_secret[appb_secret_size], pq_fingerprint[32];
    bool explicit_version;
};

static const char k_zps_command[] = "zcode.package.share";
static const char k_zps_sign[] = "zcode.package.bundle.sign";

static void zps_scratch_remove(char scratch[PLATFORM_TEMP_PATH_MAX])
{
    if (scratch[0]) {
#if defined(_WIN32)
        (void)platform_directory_transaction_remove_tree(scratch);
#else
        (void)zcl_tree_remove(scratch);
#endif
    }
    scratch[0] = '\0';
}

/* Keep legacy local-key signing unchanged; the native-share path and
 * offline selected-version plan read only canonical copy objects. */
static bool zps_strict_source(const struct zps_share *s)
{
#if defined(_WIN32)
    /* The native read-only comparison understands Windows snapshot modes. */
    (void)s;
    return true;
#else
    return !zcl_package_copy_confirmed(s->input) ||
        (s->explicit_version && s->local_key && s->expected_key_value != NULL);
#endif
}

/* Materialize one saved tree into fresh private scratch and prepare it.
 * Strict-source staging is disposable: CAS remains the retained authority.
 * Package publication and carrier persistence keep their own durability. */
static bool zps_prepare_tree(struct zps_share *s, const uint8_t tree[32],
                             struct vcs_package_prepared *out)
{
    char detail[256] = {0};
    vcs_package_prepared_init(out);
    if (!platform_temp_directory_create("z23-share-", s->scratch,
                                        sizeof(s->scratch)) ||
        (zps_strict_source(s) ?
            vcs_tree_materialize_readonly_disposable(s->dir, tree, s->scratch, VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES, 0) :
            vcs_tree_materialize(s->dir, tree, s->scratch, VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES, 0)) != VCS_OK) {
        zcl_package_copy_fail(s->reply, "SHARE_MATERIALIZE_FAILED", false,
                              "a saved version could not be rebuilt from "
                              "the copy's store", s->dir);
        return false;
    }
    s->options.dir = s->scratch;
    if (vcs_package_prepare(&s->options, out, detail, sizeof(detail)) !=
        VCS_PACKAGE_PREPARE_OK) {
        zcl_package_copy_fail(s->reply, "SHARE_PREPARE_REFUSED", false,
                              "the saved version is not a valid package",
                              detail);
        return false;
    }
    return true;
}

static bool zps_pubkey_input(struct zps_share *s)
{
    const char *pubkey = s->offline.publisher_pubkey;
    if (pubkey && zcl_hex_decode(pubkey, s->options.publisher_pubkey,
                                 VCS_PACKAGE_RELEASE_PUBKEY_BYTES))
        return true;
    zcl_package_copy_fail(s->reply, "BAD_PUBLISHER_PUBKEY", false,
                          "publisher_pubkey must be 66 hex characters",
                          s->command);
    return false;
}

static const char *zps_default_output(struct zps_share *s)
{
    size_t len = strlen(s->dir);
#if defined(_WIN32)
    while (len > 3 && platform_path_separator(s->dir[len - 1]))
        len--;
#else
    while (len > 1 && s->dir[len - 1] == '/')
        len--;
#endif
    int n = snprintf(s->output_buf, sizeof(s->output_buf), "%.*s%s",
                     (int)len, s->dir, ZCL_PACKAGE_BUNDLE_SUFFIX);
    return n > 0 && (size_t)n < sizeof(s->output_buf) ? s->output_buf : NULL;
}

/* The share file goes to output, or for sign to <dir>.z23share beside the
 * copy; an existing path is refused before anything is signed. */
static bool zps_output(struct zps_share *s)
{
    s->output = zcl_package_copy_str(s->input, "output");
    if (!s->output && s->local_key)
        s->output = zps_default_output(s);
    if (s->local_key && !s->output) {
        zcl_package_copy_fail(s->reply, "BAD_OUTPUT", false,
                              "name the share file with output", s->dir);
        return false;
    }
    bool exists = false;
#if defined(_WIN32)
    if (s->output && !zcl_native_source_bundle_output_probe(s->output, &exists)) {
        zcl_package_copy_fail(s->reply, "OUTPUT_UNAVAILABLE", false,
                              "Choose an output in a private directory with no junctions.", s->output);
        return false;
    }
    exists = s->output && !exists;
#else
    struct stat st;
    exists = s->output && stat(s->output, &st) == 0;
#endif
    if (exists) {
        zcl_package_copy_fail(s->reply, "OUTPUT_EXISTS", false,
                              "the share file is written to a new path; "
                              "name another output", s->output);
        return false;
    }
    return true;
}

static bool zps_inputs(struct zps_share *s)
{
    s->dir = zcl_package_copy_str(s->input, "dir");
    s->datadir = zcl_package_copy_datadir(s->input, s->reply, s->command);
    if (!s->datadir || (!s->local_key && !zps_pubkey_input(s)))
        return false;
    if (!vcs_package_accept_chain_id(s->chain_id, sizeof(s->chain_id))) {
        zcl_package_copy_fail(s->reply, "NO_CHAIN", false,
                              "no active chain is selected", s->command);
        return false;
    }
    s->options.chain_id = s->chain_id;
    s->options.reward_address =
        zcl_package_copy_str(s->input, "reward_address");
    const struct json_value *value = json_get(s->input, "version");
    s->explicit_version = value != NULL;
    const char *version = value && value->type == JSON_STR ? json_get_str(value) : "";
    bool expected_key = s->local_key && s->expected_key_value != NULL;
    if (expected_key && !s->explicit_version) {
        zcl_package_copy_fail(s->reply, "VERSION_REQUIRED", false,
            "expected-key signing requires an explicit saved version", s->command);
        return false;
    }
    enum zcl_package_copy_access access = zps_strict_source(s) ? ZCL_PACKAGE_COPY_READ : ZCL_PACKAGE_COPY_CHECKED;
    return zcl_package_copy_open_selected_as(s->dir, access, &s->copy, s->reply, s->command,
                                             value ? version : NULL) && zps_output(s);
}

#if defined(_WIN32)
bool zcl_package_copy_owner_key_path(char *store, size_t store_cap,
    char *path, size_t path_cap, struct zcl_command_reply *reply, const char *command)
{
    const char *home = getenv("HOME");
    char canonical[ZPS_PATH_MAX];
    if (!home || !home[0]) home = getenv("USERPROFILE");
    if (platform_path_is_native_local_absolute(home) &&
        platform_directory_canonical_real(home, canonical, sizeof(canonical)) &&
        zcl_path_join(store, store_cap, canonical, ".z23") &&
        zcl_path_join(path, path_cap, store, ZPS_KEY_LEAF)) return true;
    zcl_package_copy_fail(reply, "PUBLISHER_KEY_UNAVAILABLE", false,
                          "HOME or USERPROFILE must name an absolute directory where .z23 can hold the owner's key.",
                          command);
    return false;
}

bool zcl_package_copy_owner_key_probe(char *store, size_t store_cap,
    char *path, size_t path_cap, uint8_t pubkey[VCS_PACKAGE_RELEASE_PUBKEY_BYTES],
    bool *exists, struct zcl_command_reply *reply, const char *command)
{
    *exists = false;
    if (!zcl_package_copy_owner_key_path(store, store_cap, path, path_cap, reply, command))
        return false;
    enum platform_directory_probe_result directory = platform_directory_probe_real(store);
    if (directory == PLATFORM_DIRECTORY_PROBE_MISSING) return true;
    if (directory == PLATFORM_DIRECTORY_PROBE_OK) {
        enum platform_file_shape key = platform_file_shape_read(path);
        if (key == PLATFORM_FILE_SHAPE_MISSING) return true;
        struct plugin_dist_published why;
        *exists = key == PLATFORM_FILE_SHAPE_REGULAR &&
            plugin_dist_release_key_sign(path, NULL, pubkey, NULL, &why) == PLUGIN_DIST_OK;
    }
    if (!*exists)
        zcl_package_copy_fail(reply, "PUBLISHER_KEY_REFUSED", false,
                              "The owner's publisher key must be a private 32-byte key file with an owner-only ACL.",
                              path);
    return *exists;
}
#endif

/* The owner's publisher key: the release key file plugin publish
 * --release-key reads, under ~/.z23 and made 0600 on first use the way
 * plugin dev makes its key. Only its public key is read here. */
bool zcl_package_copy_owner_key(
    char *key_path, size_t key_path_cap,
    uint8_t pubkey[VCS_PACKAGE_RELEASE_PUBKEY_BYTES], bool *created,
    struct zcl_command_reply *reply, const char *command)
{
    char store[ZPS_PATH_MAX], made_hex[PLUGIN_HEX_PUBLIC_KEY + 1];
    struct plugin_dist_published why;
#if defined(_WIN32)
    if (!zcl_package_copy_owner_key_path(store, sizeof(store), key_path,
                                         key_path_cap, reply, command)) return false;
    if (!platform_private_directory_ensure(store)) {
        zcl_package_copy_fail(reply, "PUBLISHER_KEY_REFUSED", false,
                              "The publisher key directory must be owner-private.", store);
        return false;
    }
#else
    const char *home = getenv("HOME");
    int n = home && home[0] == '/'
                ? snprintf(store, sizeof(store), "%s/.z23", home) : -1;
    int m = n > 0 && (size_t)n < sizeof(store)
                ? snprintf(key_path, key_path_cap, "%s/%s", store,
                           ZPS_KEY_LEAF)
                : -1;
    if (m <= 0 || (size_t)m >= key_path_cap || !zcl_mkdir_p(store, 0700).ok) {
        zcl_package_copy_fail(reply, "PUBLISHER_KEY_UNAVAILABLE", false,
                              "HOME must be an absolute directory where "
                              "~/.z23 can hold the owner's key", command);
        return false;
    }
#endif
    enum plugin_status made = plugin_keygen(key_path, made_hex);
    *created = made == PLUGIN_OK;
    if ((made == PLUGIN_OK || made == PLUGIN_ERR_KEY_EXISTS) &&
        plugin_dist_release_key_sign(key_path, NULL, pubkey, NULL, &why) ==
            PLUGIN_DIST_OK)
        return true;
    zcl_package_copy_fail(reply, "PUBLISHER_KEY_REFUSED", false,
#if defined(_WIN32)
                          "The owner's publisher key must be a private 32-byte key file with an owner-only ACL.",
#else
                          "the owner's publisher key must be a private "
                          "(0600) 32-byte key file",
#endif
                          key_path);
    return false;
}

/* Optional expected key mode is read-only and never creates a key. */
static bool zps_expected_key(struct zps_share *s, const char *expected)
{
    char actual[67]; bool exists = false;
    if (strlen(expected) != 66) {
        zcl_package_copy_fail(s->reply, "PUBLISHER_KEY_CHANGED", false,
            "the expected publisher key must be 66 lowercase hex characters", s->command);
        return false;
    }
    if (!app_personalize_key_probe(s->reply, s->key_path, sizeof(s->key_path), actual, &exists))
        return false;
    if (!exists || strcmp(actual, expected) ||
        !zcl_hex_decode_lower(expected, s->options.publisher_pubkey, sizeof(s->options.publisher_pubkey))) {
        zcl_package_copy_fail(s->reply, "PUBLISHER_KEY_CHANGED", false,
            "the expected existing publisher key is unavailable or changed", s->command);
        return false;
    }
    return true;
}
static bool zps_local_key(struct zps_share *s)
{
    const struct json_value *expected_value = s->expected_key_value;
    if (expected_value) {
        const char *expected = expected_value->type == JSON_STR ? json_get_str(expected_value) : NULL;
        if (!expected) {
            zcl_package_copy_fail(s->reply, "PUBLISHER_KEY_CHANGED", false,
                                  "expected publisher key must be a lowercase public key", s->command);
            return false;
        }
        return zps_expected_key(s, expected);
    }
    return zcl_package_copy_owner_key(s->key_path, sizeof(s->key_path),
                                      s->options.publisher_pubkey,
                                      &s->key_created, s->reply, s->command);
}

static void zps_no_changes(struct zps_share *s, bool source_unchanged)
{
    zcl_package_copy_fail(s->reply, "SHARE_NO_CHANGES", false,
        source_unchanged ? "Source unchanged. Send the original verified .z23share if you have it." :
        "Same package contents. Send the original verified .z23share if you have it.", s->dir);
    (void)snprintf(s->reply->error.next_action, sizeof(s->reply->error.next_action),
        "Choose a changed saved version. For an app, preview that version and choose Keep before sharing.");
}

/* Saved, changed, and the recorded parent is a persisted, valid release. */
static bool zps_admit(struct zps_share *s)
{
    size_t changes = 0;
    if (!s->explicit_version && (!(zps_strict_source(s) ?
        zcl_package_copy_unsaved_readonly(&s->copy, &changes) :
        zcl_package_copy_unsaved(&s->copy, &changes)) || changes > 0)) {
        zcl_package_copy_fail(s->reply, "SHARE_UNSAVED_CHANGES", false,
                              "save the copy's changes with zcode package "
                              "version save before sharing", s->dir);
        return false;
    }
    if (memcmp(s->copy.selected_tree, s->copy.fork_tree, 32) == 0) {
        zps_no_changes(s, true);
        return false;
    }
    if (zcl_package_copy_find_release(s->datadir, s->copy.parent_release,
                                      &s->parent, s->parent_id) !=
            ZCL_PACKAGE_COPY_FOUND ||
        memcmp(s->parent_id, s->copy.parent_release, 32) != 0 ||
        vcs_package_release_verify(&s->parent) != VCS_PACKAGE_RELEASE_OK) {
        zcl_package_copy_fail(s->reply, "SHARE_PARENT_UNKNOWN", false,
                              "the forked release is not persisted here or "
                              "does not verify", s->datadir);
        return false;
    }
    return true;
}

/* The recorded fork tree must still be exactly the parent's package. */
static bool zps_fork_untampered(struct zps_share *s)
{
    struct vcs_package_prepared fork;
    s->options.publisher_sequence = 1;
    bool prepared = zps_prepare_tree(s, s->copy.fork_tree, &fork);
    bool same = prepared &&
                memcmp(fork.package_root, s->parent.package_root, 32) == 0;
    vcs_package_prepared_free(&fork);
    zps_scratch_remove(s->scratch);
    if (prepared && !same)
        zcl_package_copy_fail(s->reply, "COPY_TAMPERED", false,
                              "the copy's fork record does not match the "
                              "package of the release it names", s->dir);
    return same;
}

bool zcl_package_copy_next_sequence(
    const char *datadir, const uint8_t pubkey[VCS_PACKAGE_RELEASE_PUBKEY_BYTES],
    uint64_t *sequence, struct zcl_command_reply *reply)
{
    char zcode_dir[ZPS_PATH_MAX];
    size_t replayed = 0;
    uint64_t latest = 0;
    uint8_t latest_id[32];
    struct vcs_package_accept *accept = vcs_package_accept_new();
    (void)snprintf(zcode_dir, sizeof(zcode_dir), "%s/zcode", datadir);
    bool ok = accept && vcs_package_publish_replay(zcode_dir, accept,
                                                   &replayed);
    if (ok && !vcs_package_accept_lookup(accept, pubkey, &latest, latest_id))
        latest = 0;
    vcs_package_accept_free(accept);
    *sequence = latest + 1u;
    if (!ok)
        zcl_package_copy_fail(reply, "RELEASES_UNREADABLE", false,
                              "persisted releases could not be replayed",
                              datadir);
    return ok;
}

static bool zps_next_sequence(struct zps_share *s)
{
    return zcl_package_copy_next_sequence(s->datadir,
                                          s->options.publisher_pubkey,
                                          &s->options.publisher_sequence,
                                          s->reply);
}

/* Prepare the selected version and point its envelope at the forked release. */
static bool zps_prepare_head(struct zps_share *s)
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    s->prepared_live = true;
    if (!zps_prepare_tree(s, s->copy.selected_tree, &s->prepared))
        return false;
    struct vcs_package_release *r = &s->prepared.release;
    r->has_parent = true;
    memcpy(r->parent_root, s->parent_id, 32);
    bool ok = zps_release_id(r, s->release_id) &&
              vcs_package_release_serialize(r, &wire, &wire_len) ==
                  VCS_PACKAGE_RELEASE_OK &&
              wire_len > VCS_PACKAGE_RELEASE_SIGNATURE_BYTES;
    free(s->prepared.release_body);
    s->prepared.release_body = wire;
    s->prepared.release_body_len =
        ok ? wire_len - VCS_PACKAGE_RELEASE_SIGNATURE_BYTES : 0;
    memcpy(s->prepared.signing_digest, s->release_id, 32);
    memcpy(s->plan_id, s->release_id, 32);
    if (s->explicit_version && ok) {
        struct sha3_256_ctx ctx;
        static const char domain[] = "zcl.zcode.share.selected.v1";
        sha3_256_init(&ctx);
        sha3_256_write(&ctx, (const unsigned char *)domain, sizeof(domain));
        sha3_256_write(&ctx, s->copy.selected_version, 32);
        sha3_256_write(&ctx, s->release_id, 32);
        sha3_256_finalize(&ctx, s->plan_id);
    }
    if (!ok)
        zcl_package_copy_fail(s->reply, "SHARE_RELEASE_INVALID", false,
                              "the release envelope did not validate",
                              s->dir);
    else if (memcmp(s->prepared.package_root, s->parent.package_root, 32) == 0) {
        zps_no_changes(s, false);
        ok = false;
    }
    return ok;
}

/* The build form of the prepared tree (the materialized saved tree this
 * command signs), classified exactly as zpb_build_mode classifies the same
 * wires once they are verified from a share file: an exact root "Makefile"
 * manifest entry is the makefile form; otherwise a recipe declaring
 * buildable programs is the recipe form; a tree with neither has no build
 * form. Descriptive metadata only, never a trust decision. */
static const char *zps_build_mode(const struct zps_share *s)
{
    if (vcs_package_manifest_find(&s->prepared.manifest, "Makefile") != NULL)
        return "makefile";
    return app_copy_build_recipe_form(&s->prepared.recipe,
                                      s->prepared.release.name, NULL, NULL)
               ? "recipe" : "none";
}

static void zps_describe(struct zps_share *s, const char *stage)
{
    struct json_value *data = &s->reply->data;
    (void)json_push_kv_str(data, "stage", stage);
    zcl_package_copy_push_root(data, "plan_id", s->plan_id);
    zcl_package_copy_push_root(data, "parent_release_root", s->parent_id);
    zcl_package_copy_push_root(data, "parent_package_root",
                               s->parent.package_root);
    zcl_package_copy_push_root(data, "version", s->copy.selected_version);
    (void)json_push_kv_str(data, "name", s->prepared.release.name);
    (void)json_push_kv_str(data, "semver", s->prepared.release.semver);
    (void)json_push_kv_int(data, "publisher_sequence",
                           (int64_t)s->prepared.release.publisher_sequence);
    const char *mode = zps_build_mode(s);
    (void)json_push_kv_str(data, "build_mode", mode);
    (void)json_push_kv_bool(data, "cross_device_portable",
                            strcmp(mode, "recipe") == 0);
}

/* The one command the owner runs next: sign confirms its own plan; a share
 * plan (which an agent may run) names the owner's local signer. */
static void zps_next(struct zps_share *s)
{
    char next[ZPS_PATH_MAX * 2u + 512u], plan[65], version[128] = {0};
    if (s->explicit_version) {
        char selected[65];
        zcl_hex_encode(s->copy.selected_version, 32, selected);
        (void)snprintf(version, sizeof(version), ",\"version\":\"%s\"", selected);
    }
    zcl_hex_encode(s->plan_id, 32, plan);
    if (s->pq_sign)
        (void)snprintf(next, sizeof(next),
                       "Check both publisher fingerprints, then repeat the "
                       "same inputs with plan_id %s and confirm:true.", plan);
    else if (s->local_key)
        (void)snprintf(next, sizeof(next),
                       "check the name, version and publisher fingerprint, "
                       "then: z23 zcode package bundle sign --input='{\"dir\":\"%s\","
                       "\"output\":\"%s\",\"plan_id\":\"%s\"%s,"
                       "\"confirm\":true}'", s->dir, s->output, plan, version);
    else
        (void)snprintf(next, sizeof(next),
                       "sign signing_digest offline, then repeat with "
                       "plan_id, signature_hex and confirm:true; or the "
                       "owner (never an agent) signs with their own local "
                       "key: z23 zcode package bundle sign --input='{\"dir\":\"%s\"%s}'",
                       s->dir, version);
    (void)json_push_kv_str(&s->reply->data, "next", next);
}

static void zps_push_fingerprint(struct zps_share *s)
{
    char fingerprint[VCS_PACKAGE_RELEASE_PUBKEY_BYTES * 2u + 1u];
    zcl_hex_encode(s->options.publisher_pubkey,
                   VCS_PACKAGE_RELEASE_PUBKEY_BYTES, fingerprint);
    (void)json_push_kv_str(&s->reply->data, "publisher_fingerprint",
                           fingerprint);
}

static void zps_plan_reply(struct zps_share *s)
{
    char *body = zcl_malloc(s->prepared.release_body_len * 2u + 1u,
                            "zcode.package.share.body");
    if (!body) {
        zcl_package_copy_fail(s->reply, "ALLOC", false,
                              "release body buffer", s->command);
        return;
    }
    zcl_hex_encode(s->prepared.release_body, s->prepared.release_body_len,
                   body);
    zps_describe(s, "plan");
    zcl_package_copy_push_root(&s->reply->data, "package_root",
                               s->prepared.package_root);
    zcl_package_copy_push_root(&s->reply->data, "signing_digest",
                               s->release_id);
    (void)json_push_kv_str(&s->reply->data, "release_body_hex", body);
    zps_push_fingerprint(s);
    if (s->local_key) {
        (void)json_push_kv_str(&s->reply->data, "key_path", s->key_path);
        (void)json_push_kv_bool(&s->reply->data, "key_created",
                                s->key_created);
    }
    if (s->output)
        (void)json_push_kv_str(&s->reply->data, "output", s->output);
    zps_next(s);
    free(body);
}

/* A local signature from the owner's key, or the offline signature_hex. */
static bool zps_signature(struct zps_share *s, uint8_t *signature)
{
    uint8_t pubkey[VCS_PACKAGE_RELEASE_PUBKEY_BYTES];
    struct plugin_dist_published why;
    if (!s->local_key) {
        const char *hex = s->offline.signature_hex;
        return hex && zcl_hex_decode(hex, signature,
                                     VCS_PACKAGE_RELEASE_SIGNATURE_BYTES);
    }
    return plugin_dist_release_key_sign(s->key_path, s->release_id, pubkey,
                                        signature, &why) == PLUGIN_DIST_OK &&
           memcmp(pubkey, s->options.publisher_pubkey, sizeof(pubkey)) == 0;
}

static bool zps_signed_wire(struct zps_share *s, uint8_t **wire,
                            size_t *wire_len)
{
    struct vcs_package_release *r = &s->prepared.release;
    if (!zps_signature(s, r->signature) ||
        vcs_package_release_verify(r) != VCS_PACKAGE_RELEASE_OK ||
        vcs_package_release_serialize(r, wire, wire_len) !=
            VCS_PACKAGE_RELEASE_OK) {
        zcl_package_copy_fail(s->reply, "SHARE_SIGNATURE_INVALID", false,
                              s->local_key
                                  ? "the owner's local key did not give a "
                                    "valid signature over signing_digest"
                                  : "signature_hex must be the publisher's "
                                    "compact low-S signature over "
                                    "signing_digest",
                              s->local_key ? s->key_path : s->command);
        return false;
    }
    return true;
}

/* One .z23share file and the one share line a friend needs. */
static void zps_share_file(struct zps_share *s, const uint8_t *wire,
                           size_t wire_len)
{
    const struct zcl_package_bundle_wires wires = {
        .release = wire, .release_len = wire_len,
        .manifest = s->prepared.manifest_wire,
        .manifest_len = s->prepared.manifest_wire_len,
        .recipe = s->prepared.recipe_wire,
        .recipe_len = s->prepared.recipe_wire_len,
    };
    char line[ZPS_PATH_MAX + 512u], root[65], fingerprint[67];
    bool wrote = s->pq_sign ?
        zcl_package_bundle_write_pq(s->output, s->dir, s->copy.selected_tree,
                                   &wires, s->pq_secret, s->reply) :
        zcl_package_bundle_write(s->output, s->dir, s->copy.selected_tree,
                                 &wires, s->reply);
    if (!wrote)
        return;
    zcl_hex_encode(s->prepared.package_root, 32, root);
    zcl_hex_encode(s->options.publisher_pubkey,
                   VCS_PACKAGE_RELEASE_PUBKEY_BYTES, fingerprint);
    (void)snprintf(line, sizeof(line),
                   "share %s %s root=%s publisher=%s file=%s",
                   s->prepared.release.name, s->prepared.release.semver,
                   root, fingerprint, s->output);
    (void)json_push_kv_str(&s->reply->data, "share_file", s->output);
    (void)json_push_kv_str(&s->reply->data, "share_line", line);
}

static void zps_commit(struct zps_share *s)
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (!zcl_package_copy_plan_matches(s->input, s->plan_id, s->reply,
                                       s->command) ||
        !zps_signed_wire(s, &wire, &wire_len))
        return;
    const struct json_value *day = json_get(s->input, "day");
    const struct zcl_native_local_publication publication = {
        .datadir = s->datadir, .source_directory = s->scratch,
        .release_wire = wire, .release_wire_len = wire_len,
        .manifest_wire = s->prepared.manifest_wire,
        .manifest_wire_len = s->prepared.manifest_wire_len,
        .recipe_wire = s->prepared.recipe_wire,
        .recipe_wire_len = s->prepared.recipe_wire_len,
        /* Only the local-key signer is the owner's local publication. */
        .owner_local = s->local_key,
        .has_day = day != NULL, .day = day ? json_get_int(day) : 0,
    };
    zcl_native_zcode_local_publication_commit(&publication, s->reply);
    if (s->reply->status == ZCL_COMMAND_STATUS_PASSED) {
        zcl_package_copy_push_root(&s->reply->data, "parent_release_root",
                                   s->parent_id);
        zcl_package_copy_push_root(&s->reply->data, "parent_package_root",
                                   s->parent.package_root);
        zcl_package_copy_push_root(&s->reply->data, "version",
                                   s->copy.selected_version);
        zps_push_fingerprint(s);
        const char *mode = zps_build_mode(s);
        (void)json_push_kv_str(&s->reply->data, "build_mode", mode);
        (void)json_push_kv_bool(&s->reply->data, "cross_device_portable",
                                strcmp(mode, "recipe") == 0);
        if (s->output)
            zps_share_file(s, wire, wire_len);
    }
    free(wire);
}

static bool zps_pq_key(struct zps_share *s)
{
    const struct json_value *value = s->pq_key_value;
    if (!value) return true;
    const char *path = json_get_str(value);
    struct platform_private_file file;
    uint64_t size = 0;
    platform_private_file_init(&file);
    bool ok = path && path[0] && platform_private_file_open_observation(path, &file) &&
        platform_private_file_validate_owner_private(&file) &&
        platform_private_file_size(&file, &size) && size == sizeof s->pq_secret &&
        platform_private_file_read_at(&file, s->pq_secret, sizeof s->pq_secret, 0);
    platform_private_file_close(&file);
    if (!ok) {
        zcl_package_copy_fail(s->reply, "SHARE_PQ_KEY", false,
                              "pq_key_file must hold a private raw SHAKE-192s secret key",
                              s->command);
        return false;
    }
    appb_publisher_fingerprint(s->pq_secret + appb_secret_size - appb_key_size,
                               s->pq_fingerprint);
    s->pq_sign = true;
    return true;
}

static void zps_pq_plan(struct zps_share *s)
{
    static const uint8_t domain[] = "zcl.zcode.share.pq.plan.v1";
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, domain, sizeof(domain));
    sha3_256_write(&ctx, s->plan_id, sizeof s->plan_id);
    sha3_256_write(&ctx, s->copy.selected_tree, 32);
    sha3_256_write(&ctx, s->pq_fingerprint, sizeof s->pq_fingerprint);
    sha3_256_finalize(&ctx, s->plan_id);
}

/* Everything both plan and confirm re-derive, in order. */
static bool zps_ready(struct zps_share *s)
{
    if (!zps_pq_key(s) || !zps_inputs(s) || !zps_admit(s) ||
        (s->local_key && !zps_local_key(s))) return false;
    /* Bundle encoding after approval may repair source CAS aliases. */
    s->expected_key_cas_may_change = s->local_key &&
        zcl_package_copy_confirmed(s->input) && s->expected_key_value != NULL;
    if (!zps_fork_untampered(s) || !zps_next_sequence(s) || !zps_prepare_head(s))
        return false;
    if (s->pq_sign) zps_pq_plan(s);
    return true;
}

/* share (offline signature) and sign (the owner's local key, offline NULL)
 * differ only in where the publisher key and signature come from. */
/* Content-addressed reads can recover legacy aliases before a later refusal.
 * Retain existing failure facts; add a fact only when none exists. */
static void zps_expected_failure_mutation(struct zps_share *s)
{
    if (!s->expected_key_cas_may_change || s->reply->status == ZCL_COMMAND_STATUS_PASSED) return;
    s->reply->error.mutated = true;
    if (json_get(&s->reply->data, "failure_facts")) return;
    struct json_value facts; json_init(&facts); json_set_object(&facts);
    if (json_push_kv_bool(&facts, "copy_cas_may_have_repaired", true))
        (void)json_push_kv(&s->reply->data, "failure_facts", &facts);
    json_free(&facts);
}
static void zps_run(const struct zcl_command_request *request,
                    struct zcl_command_reply *reply, const char *command,
                    const struct zps_offline *offline,
                    const struct json_value *expected_key_value,
                    const struct json_value *pq_key_value)
{
    if (!request || !reply)
        return;
    struct zps_share *s = zcl_calloc(1, sizeof(*s), command);
    if (!s) {
        zcl_package_copy_fail(reply, "ALLOC", false, "share state", command);
        return;
    }
    s->input = request->input;
    s->expected_key_value = expected_key_value;
    s->pq_key_value = pq_key_value;
    s->reply = reply;
    s->command = command;
    s->local_key = offline == NULL;
    if (offline)
        s->offline = *offline;
    if (zps_ready(s)) {
        if (zcl_package_copy_confirmed(s->input))
            zps_commit(s);
        else
            zps_plan_reply(s);
        if (s->pq_sign && reply->status == ZCL_COMMAND_STATUS_PASSED)
            zcl_package_copy_push_root(&reply->data, "pq_signer_fingerprint", s->pq_fingerprint);
    }
    zps_expected_failure_mutation(s);
    if (s->prepared_live)
        vcs_package_prepared_free(&s->prepared);
    zps_scratch_remove(s->scratch);
    zcl_package_copy_close(&s->copy);
    memory_cleanse(s->pq_secret, sizeof s->pq_secret);
    free(s);
}

void zcl_native_handle_zcode_package_share(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const struct json_value *input = request ? request->input : NULL;
    const struct zps_offline offline = {
        .publisher_pubkey = zcl_package_copy_str(input, "publisher_pubkey"),
        .signature_hex = zcl_package_copy_str(input, "signature_hex"),
    };
    zps_run(request, reply, k_zps_command, &offline, NULL, NULL);
}

void zcl_native_handle_zcode_package_bundle_sign(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const struct json_value *input = request ? request->input : NULL;
    const struct json_value *expected_key_value = json_get(input, "expected_publisher_pubkey");
    zps_run(request, reply, k_zps_sign, NULL, expected_key_value,
            json_get(input, "pq_key_file"));
}
