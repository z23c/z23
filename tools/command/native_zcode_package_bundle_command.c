/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: share a personal package copy by one file — the .z23share writer,
 * zcode.package.bundle.verify and the owner-only zcode.package.bundle.receive,
 * plus the receive trust record. Layout and record: native_zcode_package_bundle.h.
 *
 * Nothing here builds or executes. Verify and the receive plan write
 * only private scratch they remove. The verify's single read also answers
 * the tree's build form (build_mode: makefile, recipe or none), so callers
 * like app.receive-copy describe what building the kept copy needs without
 * ever opening the file a second time. The receive confirm keeps the package
 * through zcl_native_zcode_local_publication_commit (the publish.commit
 * lifecycle), makes the copy through the zcode.package.fork leaf itself, and
 * only then writes the owner's trust record. */

#include "command/native_zcode_package_bundle.h"
#include "command/native_zcode_package_copy.h"

#include "command/app_copy_build.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "codec/cursor.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "platform/directory_transaction.h"
#include "platform/temp_directory.h"
#include "platform/file_metadata.h"
#include "platform/rng.h"
#include "sha3/sha3.h"
#include "util/file_io.h"
#include "util/file_tree_ops.h"
#include "vcs/package_manifest.h"
#include "vcs/package_publish.h"
#include "vcs/package_recipe.h"
#include "vcs/package_release.h"
#include "vcs/source_bundle.h"
#include "vcs/vcs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif

#define ZPB_PATH_MAX 4400
#define ZPB_RECORD_MAX 1024u
#define ZPB_MAGIC_BYTES 8u

static const char k_zpb_verify[] = "zcode.package.bundle.verify";
static const char k_zpb_receive[] = "zcode.package.bundle.receive";

/* ── receive trust record ───────────────────────────────────────────── */

static bool zpb_record_name(const uint8_t copy_root[32],
                            const uint8_t release_id[32], char *out,
                            size_t cap)
{
    char copy_hex[65], release_hex[65];
    zcl_hex_encode(copy_root, 32, copy_hex);
    zcl_hex_encode(release_id, 32, release_hex);
    int n = snprintf(out, cap, "%s.%s.trust", copy_hex, release_hex);
    return n > 0 && (size_t)n < cap;
}

/* The one canonical text of a record; the reader re-renders and compares. */
static bool zpb_record_render(const struct zcl_package_receive_trust *t,
                              char *out, size_t cap)
{
    char copy[65], release[65], publisher[67], package[65], parent[65];
    zcl_hex_encode(t->copy_root, 32, copy);
    zcl_hex_encode(t->release_id, 32, release);
    zcl_hex_encode(t->publisher, 33, publisher);
    zcl_hex_encode(t->package_root, 32, package);
    if (t->has_parent)
        zcl_hex_encode(t->parent_release, 32, parent);
    else
        (void)snprintf(parent, sizeof(parent), "none");
    int n = snprintf(out, cap,
                     "%s\ncopy_root %s\nrelease_id %s\npublisher %s\n"
                     "package_root %s\nparent_release_root %s\n"
                     "confirmed owner\n",
                     ZCL_PACKAGE_RECEIVE_TRUST_SCHEMA, copy, release,
                     publisher, package, parent);
    return n > 0 && (size_t)n < cap;
}

/* Field values of a record, decoded; the caller re-renders to prove shape. */
static bool zpb_record_parse(const char *text,
                             struct zcl_package_receive_trust *t)
{
    char copy[65], release[65], publisher[67], package[65], parent[65];
    int n = sscanf(text,
                   ZCL_PACKAGE_RECEIVE_TRUST_SCHEMA
                   " copy_root %64s release_id %64s publisher %66s"
                   " package_root %64s parent_release_root %64s",
                   copy, release, publisher, package, parent);
    memset(t, 0, sizeof(*t));
    t->has_parent = n == 5 && strcmp(parent, "none") != 0;
    return n == 5 && zcl_hex_decode_lower(copy, t->copy_root, 32) &&
           zcl_hex_decode_lower(release, t->release_id, 32) &&
           zcl_hex_decode_lower(publisher, t->publisher, 33) &&
           zcl_hex_decode_lower(package, t->package_root, 32) &&
           (!t->has_parent ||
            zcl_hex_decode_lower(parent, t->parent_release, 32));
}

bool zcl_package_receive_trust_read(const char *datadir,
                                    const uint8_t copy_root[32],
                                    const uint8_t release_id[32],
                                    struct zcl_package_receive_trust *out)
{
    char name[160], path[ZPB_PATH_MAX], canonical[ZPB_RECORD_MAX];
    char *text = NULL;
    size_t len = 0;
    if (!datadir || !copy_root || !release_id || !out ||
        !zpb_record_name(copy_root, release_id, name, sizeof(name)))
        return false;
    int n = snprintf(path, sizeof(path), "%s/%s/%s", datadir,
                     ZCL_PACKAGE_RECEIVE_TRUST_DIR, name);
    /* No record is the ordinary "never confirmed" answer: no error log. */
    if (n <= 0 || (size_t)n >= sizeof(path) ||
        platform_file_shape_read(path) != PLATFORM_FILE_SHAPE_REGULAR ||
        !zcl_read_whole_file_text(path, ZPB_RECORD_MAX, &text, &len,
                                  "zcode.package.receive_trust"))
        return false;
    bool ok = zpb_record_parse(text, out) &&
              zpb_record_render(out, canonical, sizeof(canonical)) &&
              strcmp(canonical, text) == 0 &&
              memcmp(out->copy_root, copy_root, 32) == 0 &&
              memcmp(out->release_id, release_id, 32) == 0;
    free(text);
    return ok;
}

/* ── the share file ─────────────────────────────────────────────────── */

struct zpb_file {
    uint8_t *bytes;
    size_t len;
    struct zcl_package_bundle_wires wires;
    uint8_t tree[32];
    const uint8_t *source;
    size_t source_len;
};

static bool zpb_put_wire(struct zcl_codec_writer *w, const uint8_t *bytes,
                         size_t len)
{
    return len <= UINT32_MAX && zcl_codec_write_u32le(w, (uint32_t)len) &&
           zcl_codec_write_bytes(w, bytes, len);
}

/* Bound each add before computing the allocation size, including on 32-bit
 * hosts. The file budget is also stricter than every u32 wire length. */
static bool zpb_size(const struct zcl_package_bundle_wires *wires,
                     size_t source_len, size_t seal_len, size_t *total)
{
    size_t size = ZPB_MAGIC_BYTES + 4u * 5u + 32u;
    const size_t lengths[] = {wires->release_len, wires->manifest_len,
                              wires->recipe_len, source_len, seal_len};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        if (lengths[i] > UINT32_MAX ||
            lengths[i] > VCS_SOURCE_BUNDLE_MAX_WIRE_BYTES - size)
            return false;
        size += lengths[i];
    }
    *total = size;
    return true;
}

static bool zpb_encode(const struct zcl_package_bundle_wires *wires,
                       const uint8_t tree[32], const uint8_t *source,
                       size_t source_len, const uint8_t *secret,
                       struct zpb_file *out)
{
    size_t total = 0, seal_len = 0;
    uint32_t version = ZCL_PACKAGE_BUNDLE_VERSION;
    if (secret) {
        seal_len = appb_share_seal_size;
        version = ZCL_PACKAGE_BUNDLE_PQ_VERSION;
    }
    if (!zpb_size(wires, source_len, seal_len, &total))
        return false;
    struct zcl_codec_writer w;
    size_t written = 0;
    out->bytes = zcl_malloc(total, "zcode.package.bundle.file");
    if (!out->bytes)
        return false;
    size_t prefix = total - seal_len;
    zcl_codec_writer_init(&w, out->bytes, prefix);
    out->len = total;
    return zcl_codec_write_bytes(&w, ZCL_PACKAGE_BUNDLE_MAGIC,
                                 ZPB_MAGIC_BYTES) &&
           zcl_codec_write_u32le(&w, version) &&
           zpb_put_wire(&w, wires->release, wires->release_len) &&
           zpb_put_wire(&w, wires->manifest, wires->manifest_len) &&
           zpb_put_wire(&w, wires->recipe, wires->recipe_len) &&
           zcl_codec_write_bytes(&w, tree, 32) &&
           zpb_put_wire(&w, source, source_len) &&
           zcl_codec_writer_finish(&w, &written) && written == prefix &&
           (!secret || appb_share_seal(out->bytes, total, secret));
}

static bool zpb_inputs_valid(const char *output, const char *copy_dir,
                              const uint8_t *tree,
                              const struct zcl_package_bundle_wires *wires)
{
    size_t minimum = 0;
    return output && output[0] && copy_dir && copy_dir[0] && tree && wires &&
           wires->release && wires->manifest && wires->recipe &&
           zpb_size(wires, 0, 0, &minimum);
}

static bool zpb_write(const char *output, const char *copy_dir,
                      const uint8_t tree[32],
                      const struct zcl_package_bundle_wires *wires,
                      const uint8_t *secret, struct zcl_command_reply *reply)
{
    if (!reply)
        return false;
    if (!zpb_inputs_valid(output, copy_dir, tree, wires)) {
        zcl_package_copy_fail(reply, "SHARE_FILE_INPUT", true,
                              "supply output, copy directory, tree and "
                              "bounded release, manifest and recipe wires",
                              "zcode.package.bundle.write");
        return false;
    }
    uint8_t *source = NULL;
    size_t source_len = 0;
    struct vcs_source_bundle_metrics metrics;
    struct zpb_file file = {0};
    bool ok = vcs_source_bundle_create(copy_dir, tree, &source, &source_len,
                                       &metrics) == VCS_SOURCE_BUNDLE_OK &&
              zpb_encode(wires, tree, source, source_len, secret, &file) &&
              file.len <= VCS_SOURCE_BUNDLE_MAX_WIRE_BYTES;
    if (!ok)
        zcl_package_copy_fail(reply, "SHARE_FILE_ENCODE", true,
                              "the release is kept, but its saved tree "
                              "could not be packed into one share file",
                              copy_dir);
    else {
        enum platform_directory_result written =
            zcl_native_source_bundle_write_exclusive(output, file.bytes, file.len);
        if (written == PLATFORM_DIRECTORY_OUTCOME_UNKNOWN)
            zcl_package_copy_fail(reply, "SHARE_FILE_OUTCOME_UNKNOWN", true,
                "The share file may already exist. Reconcile the output before retrying.",
                output);
        else if (written != PLATFORM_DIRECTORY_OK)
            zcl_package_copy_fail(reply, "SHARE_FILE_WRITE", true,
                "the release is kept, but the share file could "
                "not be created; name a new path as output", output);
        ok = written == PLATFORM_DIRECTORY_OK;
    }
    free(source);
    free(file.bytes);
    return ok;
}

bool zcl_package_bundle_write(const char *output, const char *copy_dir,
                              const uint8_t tree[32],
                              const struct zcl_package_bundle_wires *wires,
                              struct zcl_command_reply *reply)
{
    return zpb_write(output, copy_dir, tree, wires, NULL, reply);
}

bool zcl_package_bundle_write_pq(const char *output, const char *copy_dir,
                                const uint8_t tree[32],
                                const struct zcl_package_bundle_wires *wires,
                                const uint8_t secret[appb_secret_size],
                                struct zcl_command_reply *reply)
{
    if (secret) return zpb_write(output, copy_dir, tree, wires, secret, reply);
    if (reply)
        zcl_package_copy_fail(reply, "SHARE_FILE_INPUT", false,
                              "an SLH-DSA secret is required", "bundle.sign");
    return false;
}

/* ── verify ─────────────────────────────────────────────────────────── */

struct zpb_receive {
    const struct json_value *input;
    struct zcl_command_reply *reply;
    const char *path;
    struct zpb_file file;
    struct vcs_package_share share;
    char fingerprint[67];
    char pq_fingerprint[65];
    char package_hex[65];
    char release_hex[65];
};

/* A ZIP-like prefix is only guidance after share verification refuses. */
static bool zpb_zip_prefix(const struct zpb_file *file)
{
    static const uint8_t local[] = {'P', 'K', 3, 4};
    static const uint8_t empty[] = {'P', 'K', 5, 6};
    return file->len >= sizeof(local) &&
        (!memcmp(file->bytes, local, sizeof(local)) || !memcmp(file->bytes, empty, sizeof(empty)));
}
static bool zpb_refuse(struct zpb_receive *s, const char *why, bool zip)
{
    zcl_package_copy_fail(s->reply, "BUNDLE_REFUSED", false,
        zip ? "This file may be a ZIP archive. Extract it, then open the .z23share file inside if present." :
              "the share file does not verify; nothing was kept. Ask the sender for the file again", why);
    return false;
}

static bool zpb_load(struct zpb_receive *s, bool pin_supplied)
{
    const char *reason = NULL;
    s->path = zcl_package_copy_str(s->input, "file");
    s->file.bytes = s->path ? zcl_native_source_bundle_read(s->path, &s->file.len) : NULL;
    if (!s->file.bytes) {
        zcl_package_copy_fail(s->reply, "BUNDLE_UNREADABLE", false, "Set file to a share file you can read, no larger than 64 MiB.", s->path ? s->path : k_zpb_verify);
        return false;
    }
    if (!vcs_package_share_load(&s->share, s->file.bytes, s->file.len, &reason)) return zpb_refuse(s, reason, zpb_zip_prefix(&s->file));
    const struct json_value *require = json_get(s->input, "require_pq");
    if (require && require->type != JSON_BOOL)
        return zpb_refuse(s, "require_pq must be a boolean", false);
    if (!s->share.pq_verified &&
        ((require && json_get_bool(require)) || pin_supplied))
        return zpb_refuse(s, "this share has no SLH-DSA envelope", false);
    if (s->share.pq_verified)
        zcl_hex_encode(s->share.pq_fingerprint, 32, s->pq_fingerprint);
    zcl_hex_encode(s->share.release.publisher_pubkey, VCS_PACKAGE_RELEASE_PUBKEY_BYTES, s->fingerprint);
    zcl_hex_encode(s->share.release.package_root, 32, s->package_hex);
    zcl_hex_encode(s->share.release_id, 32, s->release_hex);
    return true;
}
static bool zpb_check_source(struct zpb_receive *s)
{
    const char *reason = NULL;
    return vcs_package_share_check_source(&s->share, &reason) || zpb_refuse(s, reason, false);
}
static void zpb_free(struct zpb_receive *s)
{
    vcs_package_share_cleanup(&s->share);
    free(s->file.bytes);
    free(s);
}

/* ── the verified build form ────────────────────────────────────────── */

/* The build form of the tree the ONE verified read of the file carries,
 * classified identically to app.build and app.share-copy: an exact root
 * "Makefile" entry is the makefile form; otherwise a recipe declaring
 * buildable programs is the recipe form; a tree with neither has no build
 * form (app.build refuses NO_BUILD_FORM). Descriptive metadata only, never
 * a trust decision. */
static const char *zpb_build_mode(const struct zpb_receive *s)
{
    if (vcs_package_manifest_find(&s->share.manifest, "Makefile") != NULL)
        return "makefile";
    return app_copy_build_recipe_form(&s->share.recipe,
                                      s->share.release.name, NULL, NULL)
               ? "recipe" : "none";
}

static struct zpb_receive *zpb_new(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply,
                                   const char *command)
{
    struct zpb_receive *s =
        request && reply ? zcl_calloc(1, sizeof(*s), command) : NULL;
    if (!s && reply)
        zcl_package_copy_fail(reply, "ALLOC", false, "There is not enough memory to prepare the share file. Try again after closing other apps.",
                              command);
    if (s) {
        s->input = request->input;
        s->reply = reply;
    }
    return s;
}

static void zpb_describe(struct zpb_receive *s, const char *stage)
{
    struct json_value *d = &s->reply->data;
    const char *mode = zpb_build_mode(s);
    (void)json_push_kv_str(d, "stage", stage);
    (void)json_push_kv_str(d, "name", s->share.release.name);
    (void)json_push_kv_str(d, "semver", s->share.release.semver);
    (void)json_push_kv_str(d, "release_id", s->release_hex);
    (void)json_push_kv_str(d, "package_root", s->package_hex);
    zcl_package_copy_push_root(d, "recipe_root", s->share.release.recipe_root);
    (void)json_push_kv_str(d, "publisher_fingerprint", s->fingerprint);
    (void)json_push_kv_bool(d, "pq_verified", s->share.pq_verified);
    if (s->share.pq_verified)
        (void)json_push_kv_str(d, "pq_signer_fingerprint", s->pq_fingerprint);
    (void)json_push_kv_int(d, "publisher_sequence",
                           (int64_t)s->share.release.publisher_sequence);
    if (s->share.release.has_parent)
        zcl_package_copy_push_root(d, "parent_release_root",
                                   s->share.release.parent_root);
    (void)json_push_kv_int(d, "files", (int64_t)s->share.report.file_count);
    (void)json_push_kv_int(d, "bytes", (int64_t)s->share.report.total_bytes);
    (void)json_push_kv_str(d, "build_mode", mode);
    (void)json_push_kv_bool(d, "cross_device_portable", strcmp(mode, "recipe") == 0);
    (void)json_push_kv_bool(d, "verified", true);
    (void)json_push_kv_bool(d, "executed", false);
}

void zcl_native_handle_zcode_package_bundle_verify(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct zpb_receive *s = zpb_new(request, reply, k_zpb_verify);
    if (!s)
        return;
    if (zpb_load(s, false) && zpb_check_source(s)) {
        char next[1024];
        zpb_describe(s, "verify");
        if (s->share.pq_verified)
            (void)snprintf(next, sizeof(next),
                           "Check publisher %s, PQ signer %s and the package "
                           "root with the sender, then use zcode.package.bundle.receive.",
                           s->fingerprint, s->pq_fingerprint);
        else
            (void)snprintf(next, sizeof(next),
                       "Check publisher %s and the package root with the sender. "
                       "For an app, open the share file in Z23, review Receive, "
                       "then preview and choose Keep. For other packages, use "
                       "zcode.package.bundle.receive to plan and confirm an import.",
                       s->fingerprint);
        (void)json_push_kv_str(&reply->data, "next", next);
    }
    zpb_free(s);
}

/* ── receive ────────────────────────────────────────────────────────── */

struct zpb_keep {
    const char *datadir;
    const char *destination;
    uint8_t plan_id[32];
    uint8_t version[32];
    char record[ZPB_PATH_MAX];
};

/* Bound to the exact file contents, destination and datadir; each string is
 * hashed with its NUL so adjacent fields cannot run together. */
static void zpb_plan_id(const struct zpb_receive *s, struct zpb_keep *k)
{
    static const char domain[] = "zcl.zcode_package_bundle_receive.plan.v1";
    const char *const texts[] = {k->destination, k->datadir};
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)domain, sizeof(domain));
    sha3_256_write(&ctx, s->share.release_id, 32);
    sha3_256_write(&ctx, s->share.tree, 32);
    for (size_t i = 0; i < 2; i++)
        sha3_256_write(&ctx, (const unsigned char *)texts[i],
                       strlen(texts[i]) + 1u);
    if (s->share.pq_verified)
        sha3_256_write(&ctx, s->file.bytes, s->file.len);
    sha3_256_finalize(&ctx, k->plan_id);
}

static bool zpb_receive_inputs(struct zpb_receive *s, struct zpb_keep *k)
{
    struct stat st;
    k->datadir = zcl_package_copy_datadir(s->input, s->reply, k_zpb_receive);
    k->destination = zcl_package_copy_str(s->input, "destination");
    if (!k->datadir)
        return false;
    if (!k->destination) {
        zcl_package_copy_fail(s->reply, "MISSING_DESTINATION", false,
                              "destination names the new folder for the "
                              "copy", k_zpb_receive);
        return false;
    }
    if (stat(k->destination, &st) == 0) {
        zcl_package_copy_fail(s->reply, "DESTINATION_EXISTS", false,
                              "a received copy is made in a new folder",
                              k->destination);
        return false;
    }
    return true;
}

/* The owner names the publisher and root they checked with the sender. */
static bool zpb_trusted(struct zpb_receive *s)
{
    const char *publisher = zcl_package_copy_str(s->input, "trust_publisher");
    const char *root = zcl_package_copy_str(s->input, "trust_root");
    if (!publisher || !root) {
        zcl_package_copy_fail(s->reply, "TRUST_REQUIRED", false,
                              "confirm the publisher fingerprint and package "
                              "root you checked with the sender as "
                              "trust_publisher and trust_root", s->fingerprint);
        return false;
    }
    if (strcmp(publisher, s->fingerprint) != 0 ||
        strcmp(root, s->package_hex) != 0) {
        zcl_package_copy_fail(s->reply, "TRUST_MISMATCH", false,
                              "trust_publisher and trust_root must equal this "
                              "file's publisher fingerprint and package root",
                              s->fingerprint);
        return false;
    }
    const char *pq = zcl_package_copy_str(s->input, "trust_pq_signer");
    if (s->share.pq_verified && (!pq || strcmp(pq, s->pq_fingerprint) != 0)) {
        zcl_package_copy_fail(s->reply, "TRUST_MISMATCH", false,
                              "confirm the checked PQ fingerprint as trust_pq_signer",
                              s->pq_fingerprint);
        return false;
    }
    return true;
}

/* Keep the verified package through the publish.commit lifecycle. */
static bool zpb_store(struct zpb_receive *s, const struct zpb_keep *k)
{
    struct zcl_command_reply sub;
    enum zcl_local_publication_failure failure = ZCL_LOCAL_PUBLICATION_OTHER;
    const struct json_value *day = json_get(s->input, "day");
    const struct zcl_native_local_publication publication = {
        .datadir = k->datadir, .source_directory = s->share.src,
        .release_wire = s->share.wires.release,
        .release_wire_len = s->share.wires.release_len,
        .manifest_wire = s->share.wires.manifest,
        .manifest_wire_len = s->share.wires.manifest_len,
        .recipe_wire = s->share.wires.recipe,
        .recipe_wire_len = s->share.wires.recipe_len,
        .has_day = day != NULL, .day = day ? json_get_int(day) : 0,
        /* The friend runs this (AUTH_OWNER) on a file after confirming the
         * fingerprint and root: a deliberate local step, so a second
         * version from the same sender in one week is not throttled. No
         * input key reaches this; network paths leave it unset. */
        .owner_local = true,
    };
    zcl_command_reply_init(&sub, "zcl.zcode_package_publish_commit.v1");
    zcl_native_zcode_local_publication_commit_classified(&publication, &sub, &failure);
    bool ok = sub.status == ZCL_COMMAND_STATUS_PASSED;
    if (!ok) {
        zcl_package_copy_fail(s->reply, "RECEIVE_STORE_REFUSED", sub.error.mutated,
            failure == ZCL_LOCAL_PUBLICATION_STALE ? "This profile already knows a newer release from this publisher. Ask the sender for an updated share." :
            failure == ZCL_LOCAL_PUBLICATION_WRONG_NETWORK ? "This share is for a different network. Use a matching profile or ask for a share for this network." :
                "the local package store refused the verified release",
            sub.error.evidence[0] ? sub.error.evidence : sub.error.message);
        if (failure == ZCL_LOCAL_PUBLICATION_STALE)
            (void)json_push_kv_bool(&s->reply->data, "stale_publisher_sequence", true);
    }
    zcl_command_reply_free(&sub);
    return ok;
}

/* One zcode.package.fork call, plan or confirm, through the registered leaf.
 * Its input (root, destination, datadir) is built here from the verified
 * file, never taken from the receive caller. */
static bool zpb_fork_call(struct json_value *in, struct zcl_command_reply *out)
{
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "zcode.package.fork", NULL);
    const struct zcl_command_request request = {
        .input = in, .spec = spec, .invoked_name = "zcode.package.fork",
    };
    zcl_command_reply_init(out, "zcl.zcode_package_fork.v1");
    if (!spec || !spec->handler)
        return false;
    spec->handler(&request, out);
    return out->status == ZCL_COMMAND_STATUS_PASSED;
}

/* The copy is an ordinary fork of the received release. */
static bool zpb_fork(struct zpb_receive *s, struct zpb_keep *k)
{
    struct json_value in;
    struct zcl_command_reply out;
    json_init(&in);
    json_set_object(&in);
    (void)json_push_kv_str(&in, "root", s->release_hex);
    (void)json_push_kv_str(&in, "destination", k->destination);
    (void)json_push_kv_str(&in, "datadir", k->datadir);
    bool ok = zpb_fork_call(&in, &out);
    const char *plan = ok ? json_get_str(json_get(&out.data, "plan_id"))
                          : NULL;
    ok = plan && json_push_kv_str(&in, "plan_id", plan) &&
         json_push_kv_bool(&in, "confirm", true);
    if (ok) {
        zcl_command_reply_free(&out);
        ok = zpb_fork_call(&in, &out) &&
             zcl_hex_decode(json_get_str(json_get(&out.data, "version")),
                            k->version, 32);
    }
    if (!ok)
        zcl_package_copy_fail(s->reply, "RECEIVE_FORK_REFUSED", true,
                              "the release is kept, but the copy could not "
                              "be made", out.error.message);
    zcl_command_reply_free(&out);
    json_free(&in);
    return ok;
}

/* Create the child only after a missing lookup, then flush the parent so the
 * new directory entry is durable. An existing child is opened and not flushed. */
static bool zpb_record_child(struct platform_directory_transaction *parent,
                             const char *leaf,
                             struct platform_directory_transaction *child)
{
    enum platform_directory_result have =
        platform_directory_transaction_open_child(parent, leaf, false, child);
    if (have == PLATFORM_DIRECTORY_OK) return true;
    if (have != PLATFORM_DIRECTORY_MISSING) return false;
    if (platform_directory_transaction_open_child(parent, leaf, true, child) !=
        PLATFORM_DIRECTORY_OK)
        return false;
    if (platform_directory_transaction_flush(parent)) return true;
    platform_directory_transaction_close(child);
    return false;
}

#if !defined(_WIN32)
/* glibc hides S_ISVTX under _POSIX_C_SOURCE. The sticky bit is 01000. */
#ifndef S_ISVTX
#define S_ISVTX 01000
#endif
/* Ancestor of the datadir: directory owned by root or the caller, and not
 * group/other writable unless it is the sticky root-owned case (for example /tmp). */
static bool zpb_walk_ancestor(int fd)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
    if (st.st_uid != 0 && st.st_uid != geteuid()) return false;
    if ((st.st_mode & 0022) != 0 &&
        ((st.st_mode & S_ISVTX) == 0 || st.st_uid != 0))
        return false;
    return true;
}

static bool zpb_walk_private(int fd)
{
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
           st.st_uid == geteuid() && (st.st_mode & 0777) == 0700;
}

static bool zpb_walk_component(const char *comp, size_t n)
{
    if (n == 0 || n > 255) return false;
    if (n == 1 && comp[0] == '.') return false;
    if (n == 2 && comp[0] == '.' && comp[1] == '.') return false;
    return true;
}

static int zpb_walk_root(bool absolute)
{
    int cur = open(absolute ? "/" : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cur < 0 || !zpb_walk_ancestor(cur)) {
        if (cur >= 0) close(cur);
        return -1;
    }
    return cur;
}

/* One O_NOFOLLOW step. Closes cur. missing is set only for a final ENOENT. */
static int zpb_walk_step(int cur, const char *comp, bool last, bool *missing)
{
    int next = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int open_err = errno;
    close(cur);
    if (missing) *missing = false;
    if (next < 0) {
        if (missing) *missing = last && open_err == ENOENT;
        return -1;
    }
    if (!(last ? zpb_walk_private(next) : zpb_walk_ancestor(next))) {
        close(next);
        return -1;
    }
    return next;
}

static bool zpb_walk_copy(const char *p, size_t n, char comp[256])
{
    if (!zpb_walk_component(p, n)) return false;
    memcpy(comp, p, n);
    comp[n] = '\0';
    return true;
}

static int zpb_walk_components(int cur, const char *p, bool *leaf_missing)
{
    bool saw_leaf = false;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *slash = strchr(p, '/');
        size_t n = slash ? (size_t)(slash - p) : strlen(p);
        char comp[256];
        if (!zpb_walk_copy(p, n, comp)) {
            close(cur);
            return -1;
        }
        const char *rest = slash ? slash + 1 : p + n;
        while (*rest == '/') rest++;
        bool missing = false;
        cur = zpb_walk_step(cur, comp, *rest == '\0', &missing);
        if (cur < 0) {
            if (missing && leaf_missing) *leaf_missing = true;
            return -1;
        }
        saw_leaf = *rest == '\0';
        p = rest;
    }
    if (!saw_leaf) {
        close(cur);
        return -1;
    }
    return cur;
}

/* Hold each directory from / or . through datadir. O_NOFOLLOW on every
 * openat so a symlink swapped into an intermediate component cannot be
 * followed. The returned fd is the private datadir, or -1. *leaf_missing
 * is set when only the final component is absent. */
static int zpb_walk_datadir(const char *datadir, bool *leaf_missing)
{
    if (leaf_missing) *leaf_missing = false;
    if (!datadir || !datadir[0] || strlen(datadir) >= 4096) return -1;
    int cur = zpb_walk_root(datadir[0] == '/');
    if (cur < 0) return -1;
    const char *rest = datadir[0] == '/' ? datadir + 1 : datadir;
    return zpb_walk_components(cur, rest, leaf_missing);
}
#endif

static bool zpb_record_open(const char *datadir,
                            struct platform_directory_transaction *received)
{
    struct platform_directory_transaction root, zcode;
    platform_directory_transaction_init(&root);
    platform_directory_transaction_init(&zcode);
#if defined(_WIN32)
    bool ok = platform_directory_transaction_open_confined(&root, datadir);
#else
    int fd = zpb_walk_datadir(datadir, NULL);
    bool ok = fd >= 0;
    if (ok) root.native = (uintptr_t)fd;
#endif
    /* The package store may have created zcode in this datadir immediately
     * before this open. Opening an existing child does not flush its parent,
     * so both directory handles are flushed here on POSIX and Windows. That
     * makes the zcode name in datadir and the received name in zcode durable
     * even when neither call created its child. */
    ok = ok && zpb_record_child(&root, "zcode", &zcode) &&
         zpb_record_child(&zcode, "received", received) &&
         platform_directory_transaction_flush(&zcode) &&
         platform_directory_transaction_flush(&root);
    platform_directory_transaction_close(&zcode);
    platform_directory_transaction_close(&root);
    return ok;
}

static bool zpb_record_publish(struct platform_directory_transaction *directory,
                               const char *name, const char *text)
{
    uint8_t nonce[12];
    char temporary[sizeof(".z23-trust-") + 2 * sizeof(nonce)] = ".z23-trust-";
    if (!rng_host_fill(nonce, sizeof(nonce))) return false;
    zcl_hex_encode(nonce, sizeof(nonce), temporary + sizeof(".z23-trust-") - 1);
    struct platform_directory_child staged;
    platform_directory_child_init(&staged);
    if (!platform_directory_child_create(directory, temporary, &staged))
        return false;
    enum platform_directory_result result = PLATFORM_DIRECTORY_IO;
    if (platform_directory_child_write_exact(&staged, text, strlen(text), 0) &&
        platform_directory_child_flush(&staged))
        result = platform_directory_child_move_between(directory, &staged,
                                                       directory, name, false);
    if (result != PLATFORM_DIRECTORY_OK &&
        result != PLATFORM_DIRECTORY_OUTCOME_UNKNOWN) {
#if defined(_WIN32)
        (void)platform_directory_child_remove_retained(directory, &staged);
#else
        (void)platform_directory_child_unlink(directory, temporary, true);
#endif
    }
    platform_directory_child_close(&staged);
    return result == PLATFORM_DIRECTORY_OK;
}

static bool zpb_record_write(struct zpb_receive *s, struct zpb_keep *k)
{
    struct zcl_package_receive_trust t = {.has_parent = s->share.release.has_parent};
    struct platform_directory_transaction received;
    platform_directory_transaction_init(&received);
    char dir[ZPB_PATH_MAX], name[160], text[ZPB_RECORD_MAX];
    memcpy(t.copy_root, k->version, 32);
    memcpy(t.release_id, s->share.release_id, 32);
    memcpy(t.publisher, s->share.release.publisher_pubkey, 33);
    memcpy(t.package_root, s->share.release.package_root, 32);
    if (t.has_parent)
        memcpy(t.parent_release, s->share.release.parent_root, 32);
    int n = snprintf(dir, sizeof(dir), "%s/%s", k->datadir,
                     ZCL_PACKAGE_RECEIVE_TRUST_DIR);
    bool ok = n > 0 && (size_t)n < sizeof(dir) &&
              zpb_record_name(k->version, s->share.release_id, name,
                              sizeof(name)) &&
              zpb_record_render(&t, text, sizeof(text)) &&
              zpb_record_open(k->datadir, &received) &&
              zpb_record_publish(&received, name, text);
    platform_directory_transaction_close(&received);
    if (ok) {
        n = snprintf(k->record, sizeof(k->record), "%s/%s", dir, name);
        ok = n > 0 && (size_t)n < sizeof(k->record);
    }
    if (!ok)
        zcl_package_copy_fail(s->reply, "TRUST_RECORD_FAILED", true,
                              "the copy was made, but the trust confirmation "
                              "was not recorded; receive again into a new "
                              "folder", dir);
    return ok;
}

static void zpb_keep_reply(struct zpb_receive *s, const struct zpb_keep *k)
{
    char next[512];
    zpb_describe(s, "commit");
    (void)json_push_kv_str(&s->reply->data, "destination", k->destination);
    zcl_package_copy_push_root(&s->reply->data, "version", k->version);
    (void)json_push_kv_str(&s->reply->data, "trust_record", k->record);
    (void)snprintf(next, sizeof(next),
                   "the copy in %s is yours to build and open; this "
                   "confirmation covers only publisher %s and root %s",
                   k->destination, s->fingerprint, s->package_hex);
    (void)json_push_kv_str(&s->reply->data, "next", next);
    s->reply->error.mutated = true;
}

static void zpb_receive_plan(struct zpb_receive *s, const struct zpb_keep *k)
{
    char next[1536], pq[128] = {0};
    if (s->share.pq_verified)
        (void)snprintf(pq, sizeof(pq),
                       ",\"require_pq\":true,\"trust_pq_signer\":\"%s\"",
                       s->pq_fingerprint);
    zpb_describe(s, "plan");
    zcl_package_copy_push_root(&s->reply->data, "plan_id", k->plan_id);
    char plan[65];
    zcl_hex_encode(k->plan_id, 32, plan);
    (void)snprintf(next, sizeof(next),
                   "check publisher %s and root %s with the sender, then: "
                   "z23 zcode package bundle receive --input='{\"file\":\"%s\","
                   "\"destination\":\"%s\",\"plan_id\":\"%s\","
                   "\"trust_publisher\":\"%s\",\"trust_root\":\"%s\","
                   "\"confirm\":true%s}'",
                   s->fingerprint, s->package_hex, s->path, k->destination,
                   plan, s->fingerprint, s->package_hex, pq);
    (void)json_push_kv_str(&s->reply->data, "next", next);
}

/* When the datadir is already present, refuse a symlinked zcode or received
 * directory before the package store writes. A missing datadir is left for
 * the store to create; the trust open checks it again. */
static bool zpb_record_ready(struct zpb_receive *s, const struct zpb_keep *k)
{
#if defined(_WIN32)
    (void)s;
    (void)k;
    return true;
#else
    bool missing = false;
    int fd = zpb_walk_datadir(k->datadir, &missing);
    if (missing) return true;
    if (fd < 0) {
        zcl_package_copy_fail(s->reply, "TRUST_RECORD_FAILED", true,
                              "the trust confirmation could not be recorded; "
                              "receive again into a new folder", k->datadir);
        return false;
    }
    struct platform_directory_transaction root, zcode, received;
    platform_directory_transaction_init(&root);
    platform_directory_transaction_init(&zcode);
    platform_directory_transaction_init(&received);
    root.native = (uintptr_t)fd;
    bool ok = zpb_record_child(&root, "zcode", &zcode) &&
              zpb_record_child(&zcode, "received", &received);
    platform_directory_transaction_close(&received);
    platform_directory_transaction_close(&zcode);
    platform_directory_transaction_close(&root);
    if (!ok)
        zcl_package_copy_fail(s->reply, "TRUST_RECORD_FAILED", true,
                              "the trust confirmation could not be recorded; "
                              "receive again into a new folder", k->datadir);
    return ok;
#endif
}

void zcl_native_handle_zcode_package_bundle_receive(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct zpb_receive *s = zpb_new(request, reply, k_zpb_receive);
    struct zpb_keep k = {0};
    if (!s)
        return;
    /* Trust is checked against the signed envelope before the source is
     * rebuilt; nothing is kept until the whole file verifies. */
    if (zpb_receive_inputs(s, &k) &&
        zpb_load(s, json_get(s->input, "trust_pq_signer") != NULL)) {
        zpb_plan_id(s, &k);
        if (!zcl_package_copy_confirmed(s->input)) {
            if (zpb_check_source(s))
                zpb_receive_plan(s, &k);
        } else if (zcl_package_copy_plan_matches(s->input, k.plan_id, reply,
                                                 k_zpb_receive) &&
                   zpb_trusted(s) && zpb_check_source(s) &&
                   zpb_record_ready(s, &k) &&
                   zpb_store(s, &k) && zpb_fork(s, &k) &&
                   zpb_record_write(s, &k))
            zpb_keep_reply(s, &k);
    }
    zpb_free(s);
}
