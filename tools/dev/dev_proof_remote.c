/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: bind native proof receipt admission to a caller's pinned request. */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#define _XOPEN_SOURCE 700
#endif
#include "dev_proof_remote.h"
#include "dev_proof_signer.h"
#include "base/bytes.h"
#include "base/hex.h"
#include "platform/clock.h"
#include "platform/positioned_file.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static bool remote_refuse(char *why, size_t size, const char *reason)
{
    if (why && size) (void)snprintf(why, size, "%s", reason);
    return false;
}

static bool remote_current_signer(const uint8_t pubkey[32], char *why, size_t size)
{
    struct zcl_dev_proof_signer_check check = {0};
    const char *cause = NULL;
    memcpy(check.pubkey, pubkey, sizeof(check.pubkey));
    if (!zcl_dev_proof_signer_recheck(&check, 1, &cause))
        return remote_refuse(why, size, cause ? cause : ZCL_DEV_PROOF_SIGNER_WHY_KEY_UNREADABLE);
    return check.trusted || remote_refuse(why, size, ZCL_DEV_PROOF_SIGNER_WHY_SIGNER_UNKNOWN);
}

static bool remote_bytes_equal(const void *left, const void *right, size_t len)
{
    const uint8_t *a = left, *b = right;
    if (!a || !b) return false;
    volatile uint8_t different = 0;
    for (size_t i = 0; i < len; i++) different |= a[i] ^ b[i];
    return different == 0;
}

static bool remote_expectation_valid(
    const struct zcl_dev_proof_remote_expectation *expected)
{
    uint8_t oid[ZCL_DEV_PROOF_OID_MAX], length;
    return expected &&
        zcl_dev_proof_oid_decode(expected->local_commit, oid, &length) &&
        zcl_dev_proof_oid_decode(expected->remote_base, oid, &length) &&
        zcl_bytes_any_set(expected->signer_pubkey, 32) &&
        zcl_bytes_any_set(expected->source_root, 32) &&
        zcl_bytes_any_set(expected->source_cas_root, 32) &&
        zcl_bytes_any_set(expected->changed_set_root, 32) &&
        zcl_bytes_any_set(expected->impact_policy_root, 32);
}

static bool remote_hex(const char *value, size_t bytes)
{
    uint8_t decoded[32];
    return value && bytes <= sizeof(decoded) && strlen(value) == bytes * 2u &&
        zcl_hex_decode_lower(value, decoded, bytes);
}

static bool remote_hex_equal(const char *left, const char *right, size_t bytes)
{
    return remote_hex(left, bytes) && remote_hex(right, bytes) &&
        remote_bytes_equal(left, right, bytes * 2u);
}

static bool remote_oid_equal(const char *left, const char *right)
{
    if (!left || !right) return false;
    size_t len = strlen(left);
    return (len == 40u || len == 64u) && strlen(right) == len &&
        remote_hex_equal(left, right, len / 2u);
}

static bool remote_receipt_pair_match(
    const struct zcl_dev_acceptance_receipt_v1 *receipt,
    const struct zcl_dev_proof_remote_expectation *expected)
{
    char local[ZCL_DEV_PROOF_OID_MAX * 2u + 1u];
    char base[ZCL_DEV_PROOF_OID_MAX * 2u + 1u];
    if ((receipt->local_commit_len != 20u && receipt->local_commit_len != 32u) ||
        (receipt->remote_base_len != 20u && receipt->remote_base_len != 32u))
        return false;
    zcl_hex_encode(receipt->local_commit, receipt->local_commit_len, local);
    zcl_hex_encode(receipt->remote_base, receipt->remote_base_len, base);
    return remote_oid_equal(local, expected->local_commit) &&
        remote_oid_equal(base, expected->remote_base);
}

static bool remote_bindings_match(
    const struct zcl_dev_acceptance_receipt_v1 *receipt,
    const struct zcl_dev_proof_remote_expectation *expected,
    char *why, size_t size)
{
    const struct { const uint8_t *actual, *pinned; const char *reason; } fields[] = {
        {receipt->signer_pubkey, expected->signer_pubkey, "remote_signer_mismatch"},
        {receipt->source_root, expected->source_root, "remote_source_root_mismatch"},
        {receipt->source_cas_root, expected->source_cas_root, "remote_source_cas_root_mismatch"},
        {receipt->changed_set_root, expected->changed_set_root, "remote_changed_set_root_mismatch"},
        {receipt->impact_policy_root, expected->impact_policy_root, "remote_impact_policy_root_mismatch"},
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        if (!remote_bytes_equal(fields[i].actual, fields[i].pinned, 32))
            return remote_refuse(why, size, fields[i].reason);
    return true;
}

#if !defined(_WIN32)
#include "command/native_command.h"
#include "command/native_dev_land_remote_shared.h"
#include "platform/positioned_file.h"
#include "platform/private_file.h"
#include "platform/temp_directory.h"
#include "util/spawn.h"
#include "util/write_all.h"
#include <fcntl.h>
#include <unistd.h>

extern char **environ;
#define REMOTE_GIT_MS 600000

static bool remote_host_admitted(char *why, size_t size)
{
    const char *admission = getenv("DEVBUILD_ACTIVE");
    return admission && strcmp(admission, "z23") == 0
        ? true : remote_refuse(why, size, "remote_host_admission_required");
}

/* The existing runner uses execvp("git"). Qualify its executable search and
 * refuse Git redirection/config injection rather than changing process-wide
 * environment (which would race other callers). The receiver owns this env. */
static bool remote_git_environment(char *why, size_t size)
{
    const char *path = getenv("PATH");
    if (!path || strcmp(path, "/usr/bin:/bin") != 0)
        return remote_refuse(why, size, "remote_git_path_unqualified");
    for (char **at = environ; at && *at; at++) {
        if (strncmp(*at, "GIT_", 4) == 0 ||
            strncmp(*at, "LD_", 3) == 0 ||
            strncmp(*at, "DYLD_", 5) == 0 ||
            strncmp(*at, "BASH_ENV=", 9) == 0 ||
            strncmp(*at, "ENV=", 4) == 0 ||
            strncmp(*at, "ZCL_SOVEREIGN_SOURCE_ROOT=", 26) == 0 ||
            strncmp(*at, "ZCL_SOURCE_IDENTITY_", 20) == 0)
            return remote_refuse(why, size, "remote_git_environment_redirected");
    }
    return true;
}

/* No shell, external filters, hooks, fsmonitor or recursive submodule work.
 * Exact evidence capture distinguishes expected nonzero exits from truncation,
 * timeout, transport failure and output that cannot be valid Git text. */
static bool remote_git_capture_complete(int rc,
    const struct zcl_spawn_evidence *observed, size_t size)
{
    return (rc == 0 || rc == 1) && observed->exit_observed &&
        observed->exit_code == rc && observed->stdout_complete &&
        observed->stderr_complete && !observed->stdout_truncated &&
        !observed->timed_out && observed->stdout_observed < (uint64_t)size;
}

static int remote_git(const char *root, const char *const *args,
                       char *out, size_t size)
{
    const char *argv[24] = {
        "git", "-C", root, "--no-replace-objects", "--no-pager",
        "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
        "-c", "core.autocrlf=false", "-c", "core.attributesFile=/dev/null",
        "-c", "submodule.recurse=false", "-c", "gc.auto=0",
    };
    size_t used = 17;
    if (!out || size < 2u) return -1;
    out[0] = '\0';
    for (size_t i = 0; args[i]; i++) {
        if (used == 23u) return -1;
        argv[used++] = args[i];
    }
    argv[used] = NULL;
    struct zcl_spawn_evidence observed = {0};
    int rc = zcl_spawn_capture_evidence(argv, out, size, REMOTE_GIT_MS, &observed);
    if (!remote_git_capture_complete(rc, &observed, size) ||
        memchr(out, '\0', (size_t)observed.stdout_observed)) {
        out[0] = '\0';
        return -1;
    }
    out[observed.stdout_observed] = '\0';
    return rc;
}

static bool remote_canonical(const char *input, char out[4096])
{
    return input && input[0] == '/' && zcl_dlr_arg_ok(input, true) &&
        realpath(input, out) && strcmp(input, out) == 0;
}

static bool remote_git_text(const char *root, const char *const *args,
                            char *out, size_t size)
{
    char captured[4098];
    if (size > sizeof(captured) - 2u ||
        remote_git(root, args, captured, size + 2u) != 0) return false;
    size_t len = strlen(captured);
    if (!len || captured[len - 1u] != '\n') return false;
    captured[--len] = '\0';
    if (!len || len >= size || strchr(captured, '\n') || strchr(captured, '\r')) return false;
    memcpy(out, captured, len + 1u);
    return true;
}

static bool remote_assignment_valid(
    const struct zcl_dev_proof_remote_assignment *a)
{
    uint8_t oid[ZCL_DEV_PROOF_OID_MAX], len;
    return a && remote_expectation_valid(&a->expected) &&
        memchr(a->bundle_sha256, 0, sizeof(a->bundle_sha256)) &&
        memchr(a->source_id, 0, sizeof(a->source_id)) &&
        memchr(a->git_tree, 0, sizeof(a->git_tree)) &&
        remote_hex(a->bundle_sha256, 32) && remote_hex(a->source_id, 32) &&
        zcl_dev_proof_oid_decode(a->git_tree, oid, &len);
}

bool zcl_dev_proof_remote_git_policy_check(const char *root, char *why, size_t size)
{
    if (!remote_git_environment(why, size)) return false;
    char output[16384];
    /* Refuse lazy-fetch configuration before status or any object reads. */
    const char *promisor[] = {"config", "--get-regexp",
        "^(extensions\\.partialclone$|remote\\..*\\.promisor$)", NULL};
    int rc = remote_git(root, promisor, output, sizeof(output));
    if (rc != 1 || output[0])
        return remote_refuse(why, size, "remote_git_lazy_fetch_config");
    const char *config[] = {"config", "--get-regexp",
        "^(filter\\.|core\\.alternateRefsCommand$)", NULL};
    rc = remote_git(root, config, output, sizeof(output));
    if (rc != 1 || output[0])
        return remote_refuse(why, size, "remote_git_external_filter_or_config");
    return true;
}

static bool remote_clean(const char *root, char *why, size_t size)
{
    char output[16384];
    if (!zcl_dev_proof_remote_git_policy_check(root, why, size)) return false;
    const char *status[] = {"status", "--porcelain=v1", "--untracked-files=all", NULL};
    if (remote_git(root, status, output, sizeof(output)) != 0 || output[0])
        return remote_refuse(why, size, "remote_destination_dirty_or_unreadable");
    return true;
}

static bool remote_workspace(const struct zcl_dev_proof_remote_assignment *a,
    zcl_dev_proof_remote_owner_check owner, void *ctx,
    struct zcl_dev_proof_remote_placement *out, char *why, size_t size)
{
    char repository[4096], destination[4096], common[4096], top[4096];
    const char *common_args[] = {"rev-parse", "--path-format=absolute", "--git-common-dir", NULL};
    const char *top_args[] = {"rev-parse", "--show-toplevel", NULL};
    const char *head_args[] = {"rev-parse", "--verify", "HEAD", NULL};
    if (!remote_canonical(a->repository, repository) ||
        !remote_canonical(a->destination, destination) || !owner ||
        !owner(ctx, destination, why, size))
        return remote_refuse(why, size, "remote_destination_not_owned");
    if (!remote_git_text(destination, top_args, top, sizeof(top)) ||
        strcmp(top, destination) != 0 ||
        !remote_git_text(repository, common_args, common, sizeof(common)) ||
        !remote_git_text(destination, common_args, out->common_git_dir,
                          sizeof(out->common_git_dir)) ||
        strcmp(common, out->common_git_dir) != 0)
        return remote_refuse(why, size, "remote_destination_repository_mismatch");
    if (!remote_clean(destination, why, size)) return false;
    if (!remote_git_text(destination, head_args, out->previous_head,
                          sizeof(out->previous_head)))
        return remote_refuse(why, size, "remote_destination_head_unavailable");
    memcpy(out->canonical_root, destination, strlen(destination) + 1u);
    return true;
}

static bool remote_copy_bytes(struct platform_positioned_file *file, int fd,
    uint64_t size)
{
    uint64_t offset = 0;
    uint8_t buffer[16384];
    while (offset < size) {
        uint64_t left = size - offset;
        size_t count = left < sizeof(buffer) ? (size_t)left : sizeof(buffer);
        int64_t n = platform_positioned_file_read(file, buffer, count, offset);
        if (n != (int64_t)count || !zcl_write_all(fd, buffer, count))
            return false;
        offset += (uint64_t)count;
    }
    return true;
}

static bool remote_input_stable(struct platform_positioned_file *file,
    const struct platform_positioned_file_snapshot *before)
{
    struct platform_positioned_file_snapshot after;
    return platform_positioned_file_snapshot(file, &after) &&
        platform_positioned_file_snapshot_equal(before, &after);
}

static bool remote_input_close(struct platform_positioned_file *file)
{
    int fd = (int)platform_positioned_file_native_fd(file);
    platform_positioned_file_init(file);
    return fd >= 0 && close(fd) == 0;
}

static bool remote_copy_cleanup(struct platform_positioned_file *file, int fd,
    const char *output, bool ok, char *why, size_t size)
{
    if (close(fd) != 0) ok = false;
    if (!remote_input_close(file)) ok = false;
    if (ok) return true;
    if (!platform_private_file_unlink_missing_ok(output))
        return remote_refuse(why, size, "remote_transport_cleanup_failed");
    return remote_refuse(why, size, "remote_transport_io_failed");
}

/* Pin transport bytes before any Git import. Successful private copies remain
 * as diagnostic evidence; a failed copy retires only its own partial output. */
static bool remote_copy_input(const char *input, const char *output, uint64_t limit,
    char *why, size_t size)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before;
    platform_positioned_file_init(&file);
    if (!input || !platform_positioned_file_open(&file, input))
        return remote_refuse(why, size, "remote_transport_path_unsafe");
    if (!platform_positioned_file_snapshot(&file, &before)) {
        (void)remote_input_close(&file);
        return remote_refuse(why, size, "remote_transport_io_failed");
    }
    if (before.size > limit) {
        (void)remote_input_close(&file);
        return remote_refuse(why, size, "remote_transport_bytes_mismatch");
    }
    int fd = open(output, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0400);
    if (fd < 0) {
        (void)remote_input_close(&file);
        return remote_refuse(why, size, "remote_transport_io_failed");
    }
    bool ok = remote_copy_bytes(&file, fd, before.size);
    if (ok) ok = remote_input_stable(&file, &before);
    return remote_copy_cleanup(&file, fd, output, ok, why, size);
}

static bool remote_offer_read(const char *path, uint8_t *wire, size_t cap,
    size_t *len)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path)) return false;
    bool ok = platform_positioned_file_snapshot(&file, &before) && before.size <= cap;
    uint64_t offset = 0;
    while (ok && offset < before.size) {
        uint64_t left = before.size - offset;
        size_t count = left < cap ? (size_t)left : cap;
        int64_t n = platform_positioned_file_read(&file, wire + offset, count, offset);
        if (n != (int64_t)count) ok = false;
        else offset += (uint64_t)count;
    }
    if (ok && (!platform_positioned_file_snapshot(&file, &after) ||
        !platform_positioned_file_snapshot_equal(&before, &after))) ok = false;
    if (!remote_input_close(&file)) ok = false;
    if (ok) *len = (size_t)offset;
    return ok;
}

static bool remote_offer_pin(const char *path, const char *key, const char *pin)
{
    size_t pin_len = pin ? strlen(pin) : 0;
    if ((pin_len != 40u && pin_len != 64u) || !remote_hex(pin, pin_len / 2u))
        return false;
    uint8_t wire[ZCL_DEV_PROOF_REMOTE_OFFER_MAX_BYTES];
    size_t len = 0, matches = 0;
    struct json_value doc = {0};
    bool ok = remote_offer_read(path, wire, sizeof(wire), &len) &&
        json_read(&doc, (const char *)wire, len) && doc.type == JSON_OBJ;
    for (size_t i = 0; ok && i < json_size(&doc); i++) {
        if (strcmp(doc.keys[i], key) != 0) continue;
        matches++;
        const struct json_value *v = json_at(&doc, i);
        ok = v && v->type == JSON_STR &&
            remote_hex_equal(json_get_str(v), pin, pin_len / 2u);
    }
    json_free(&doc);
    return ok && matches == 1u;
}

static bool remote_transport_snapshot(const struct zcl_dev_proof_remote_assignment *a,
    struct zcl_dev_proof_remote_placement *out, char bundle[4096], char offer[4096],
    char *why, size_t size)
{
    char sha[65], cache[4096];
    int cn = snprintf(cache, sizeof(cache), "%s/.cache/zcl-dev-proof", out->canonical_root);
    /* The execution guard established this private cache. Keep inputs with
     * the owned checkout: successful devbuild jobs retire their TMPDIR. */
    if (cn < 0 || (size_t)cn >= sizeof(cache) ||
        !platform_temp_directory_create_under(cache, "remote-proof-inputs-",
            out->evidence_dir, sizeof(out->evidence_dir)))
        return remote_refuse(why, size, "remote_transport_snapshot_unavailable");
    int bn = snprintf(bundle, 4096, "%s/source.bundle", out->evidence_dir);
    int on = snprintf(offer, 4096, "%s/source.offer.json", out->evidence_dir);
    if (bn < 0 || bn >= 4096 || on < 0 || on >= 4096)
        return remote_refuse(why, size, "remote_transport_bytes_mismatch");
    if (!remote_copy_input(a->offer, offer, ZCL_DEV_PROOF_REMOTE_OFFER_MAX_BYTES,
        why, size)) return false;
    if (!remote_copy_input(a->bundle, bundle, ZCL_DEV_PROOF_REMOTE_BUNDLE_MAX_BYTES,
        why, size)) return false;
    if (!zcl_dlr_file_sha256(bundle, sha) ||
        !remote_hex_equal(sha, a->bundle_sha256, 32))
        return remote_refuse(why, size, "remote_transport_bytes_mismatch");
    return true;
}

static bool remote_offer_assignment(const struct zcl_dev_proof_remote_assignment *a,
    const char *offer)
{
    return remote_offer_pin(offer, "commit", a->expected.local_commit) &&
        remote_offer_pin(offer, "base", a->expected.remote_base) &&
        remote_offer_pin(offer, "bundle_sha256", a->bundle_sha256);
}

static bool remote_transport(const struct zcl_dev_proof_remote_assignment *a,
    struct zcl_dev_proof_remote_placement *out, char bundle[4096],
    char *why, size_t size)
{
    char offer[4096];
    if (!remote_transport_snapshot(a, out, bundle, offer, why, size)) return false;
    if (!remote_offer_assignment(a, offer))
        return remote_refuse(why, size, "remote_offer_assignment_mismatch");
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "remote-proof-prepare");
    bool ok = zcl_dlr_check_offer_at(out->canonical_root, bundle, offer,
        "dev.proof.remote.prepare", &reply);
    if (!ok) (void)remote_refuse(why, size, reply.error.code[0]
        ? reply.error.code : "remote_bundle_offer_refused");
    zcl_command_reply_free(&reply);
    if (!ok) return false;
    if (!remote_offer_assignment(a, offer))
        return remote_refuse(why, size, "remote_offer_assignment_mismatch");
    return true;
}

static bool remote_pair_tree(const struct zcl_dev_proof_remote_assignment *a,
    const char *root, char tree[65], char *why, size_t size)
{
    char output[128], expression[80];
    const char *base[] = {"cat-file", "-t", a->expected.remote_base, NULL};
    const char *local[] = {"cat-file", "-t", a->expected.local_commit, NULL};
    const char *ancestor[] = {"merge-base", "--is-ancestor",
        a->expected.remote_base, a->expected.local_commit, NULL};
    if (!remote_git_text(root, base, output, sizeof(output)) || strcmp(output, "commit") != 0 ||
        !remote_git_text(root, local, output, sizeof(output)) || strcmp(output, "commit") != 0 ||
        remote_git(root, ancestor, output, sizeof(output)) != 0)
        return remote_refuse(why, size, "remote_pair_objects_or_ancestry_invalid");
    int n = snprintf(expression, sizeof(expression), "%s^{tree}", a->expected.local_commit);
    const char *args[] = {"rev-parse", "--verify", expression, NULL};
    if (n < 0 || (size_t)n >= sizeof(expression) ||
        !remote_git_text(root, args, tree, 65) || !remote_oid_equal(tree, a->git_tree))
        return remote_refuse(why, size, "remote_git_tree_mismatch");
    return true;
}

/* Trusted native Merkle capture must bind source bytes BEFORE invoking the
 * placed helper (which may compile its native batch). Capture again afterward;
 * that helper is never the first authority for fetched source. */
static bool remote_native_cas(const struct zcl_dev_proof_remote_assignment *a,
    const char *root, struct dev_source_record *source, char *why, size_t size)
{
    uint8_t cas[32];
    if (!zcl_dev_source_cas_capture(root, source) || !source->cas_present ||
        !zcl_hex_decode_lower(source->cas_root_sha3, cas, 32) ||
        !remote_bytes_equal(cas, a->expected.source_cas_root, 32))
        return remote_refuse(why, size, "remote_native_source_cas_mismatch");
    return true;
}

static bool remote_source(const struct zcl_dev_proof_remote_assignment *a,
    const char *root, struct dev_source_record *source, char *why, size_t size)
{
    struct dev_source_record native = {0};
    if (!remote_native_cas(a, root, &native, why, size) ||
        !zcl_dev_source_identity_capture(root, source, why, size)) return false;
    memset(&native, 0, sizeof(native));
    if (!remote_native_cas(a, root, &native, why, size)) return false;
    if (!source->cas_present || !remote_hex_equal(source->source_id, a->source_id, 32) ||
        !remote_hex_equal(native.cas_root_sha3, source->cas_root_sha3, 32))
        return remote_refuse(why, size, "remote_placed_source_identity_mismatch");
    return true;
}

static bool remote_import_checkout(const struct zcl_dev_proof_remote_assignment *a,
    const char *bundle, struct zcl_dev_proof_remote_placement *out,
    char *why, size_t size)
{
    char output[16384];
    const char *import[] = {"bundle", "unbundle", bundle, NULL};
    if (remote_git(out->canonical_root, import, output, sizeof(output)) != 0)
        return remote_refuse(why, size, "remote_bundle_import_failed");
    out->objects_imported = true;
    if (!remote_pair_tree(a, out->canonical_root, out->git_tree, why, size)) return false;
    const char *checkout[] = {"checkout", "--quiet", "--detach",
        "--no-overwrite-ignore", "--no-recurse-submodules", a->expected.local_commit, NULL};
    if (remote_git(out->canonical_root, checkout, output, sizeof(output)) != 0)
        return remote_refuse(why, size, "remote_detached_checkout_failed");
    out->placed = true;
    return true;
}

static bool remote_prepare_finish(const struct zcl_dev_proof_remote_assignment *a,
    const char *bundle, zcl_dev_proof_remote_owner_check owner, void *ctx,
    struct zcl_dev_proof_remote_placement *out, char *why, size_t size)
{
    struct zcl_dev_proof_remote_placement recheck = {0};
    if (!remote_workspace(a, owner, ctx, &recheck, why, size) ||
        !remote_oid_equal(recheck.previous_head, out->previous_head) ||
        strcmp(recheck.common_git_dir, out->common_git_dir) != 0)
        return remote_refuse(why, size, "remote_destination_changed_before_import");
    if (!remote_import_checkout(a, bundle, out, why, size) ||
        !remote_clean(out->canonical_root, why, size) ||
        !remote_source(a, out->canonical_root, &out->source, why, size)) return false;
    if (!remote_workspace(a, owner, ctx, &recheck, why, size) ||
        !remote_oid_equal(recheck.previous_head, a->expected.local_commit) ||
        strcmp(recheck.common_git_dir, out->common_git_dir) != 0)
        return remote_refuse(why, size, "remote_destination_changed_after_placement");
    memcpy(out->local_commit, a->expected.local_commit, strlen(a->expected.local_commit) + 1u);
    memcpy(out->remote_base, a->expected.remote_base, strlen(a->expected.remote_base) + 1u);
    if (why && size) why[0] = '\0';
    return true;
}
#endif

bool zcl_dev_proof_remote_prepare(
    const struct zcl_dev_proof_remote_assignment *assignment,
    zcl_dev_proof_remote_owner_check owner_check, void *owner_ctx,
    struct zcl_dev_proof_remote_placement *out, char *why, size_t why_len)
{
    if (!out) return remote_refuse(why, why_len, "remote_arguments_invalid");
    memset(out, 0, sizeof(*out));
#if defined(_WIN32)
    (void)assignment; (void)owner_check; (void)owner_ctx;
    return remote_refuse(why, why_len, "remote_placement_platform_unavailable");
#else
    if (!remote_host_admitted(why, why_len)) return false;
    if (!remote_assignment_valid(assignment))
        return remote_refuse(why, why_len, "remote_assignment_invalid");
    if (!remote_git_environment(why, why_len) ||
        !remote_workspace(assignment, owner_check, owner_ctx, out, why, why_len)) return false;
    int guard = -1;
    int acquired = zcl_dev_proof_execution_acquire(out->canonical_root, &guard,
                                                   why, why_len);
    if (acquired != 1) {
        if (acquired == 0) (void)remote_refuse(why, why_len, "remote_execution_busy");
        return false;
    }
    char bundle[4096];
    bool ok = remote_transport(assignment, out, bundle, why, why_len) &&
        remote_prepare_finish(assignment, bundle, owner_check, owner_ctx, out, why, why_len);
    zcl_dev_proof_execution_release(guard);
    return ok;
#endif
}

#if !defined(_WIN32)
static bool remote_execution_recheck(
    const struct zcl_dev_proof_remote_assignment *a,
    const struct zcl_dev_proof_remote_placement *observed,
    struct zcl_dev_proof_remote_placement *current, char *why, size_t size)
{
    if (strcmp(current->canonical_root, observed->canonical_root) != 0 ||
        strcmp(current->common_git_dir, observed->common_git_dir) != 0 ||
        !remote_oid_equal(current->previous_head, a->expected.local_commit) ||
        !remote_oid_equal(observed->local_commit, a->expected.local_commit) ||
        !remote_oid_equal(observed->remote_base, a->expected.remote_base) ||
        !remote_oid_equal(observed->git_tree, a->git_tree))
        return remote_refuse(why, size, "remote_placement_assignment_mismatch");
    if (!remote_pair_tree(a, current->canonical_root, current->git_tree, why, size) ||
        !remote_source(a, current->canonical_root, &current->source, why, size)) return false;
    if (!remote_hex_equal(current->source.mutation_id, observed->source.mutation_id, 32))
        return remote_refuse(why, size, "remote_local_mutation_changed");
    return true;
}

static int remote_settlement_recheck(
    const struct zcl_dev_proof_remote_assignment *assignment,
    const struct zcl_dev_proof_remote_placement *observed,
    zcl_dev_proof_remote_owner_check owner_check, void *owner_ctx,
    struct zcl_dev_proof_status *out, int result)
{
    if (out->state != ZCL_DEV_PROOF_STATE_PASSED) return result;
    /* The native receipt proves its generation, not the current destination.
     * Preserve that evidence while withholding remote PASS until recaptured. */
    out->state = ZCL_DEV_PROOF_STATE_NO_VERDICT;
    if (result <= 0) return result;
    int guard = -1;
    int acquired = zcl_dev_proof_execution_acquire(observed->canonical_root, &guard,
        out->detail, sizeof(out->detail));
    if (acquired != 1) {
        if (acquired == 0)
            (void)remote_refuse(out->detail, sizeof(out->detail), "remote_settlement_busy");
        return acquired == 0 ? 0 : -1;
    }
    struct zcl_dev_proof_remote_placement current = {0};
    bool checked = remote_git_environment(out->detail, sizeof(out->detail)) &&
        remote_workspace(assignment, owner_check, owner_ctx, &current,
            out->detail, sizeof(out->detail)) &&
        remote_execution_recheck(assignment, observed, &current,
            out->detail, sizeof(out->detail)) &&
        remote_current_signer(assignment->expected.signer_pubkey,
            out->detail, sizeof(out->detail));
    zcl_dev_proof_execution_release(guard);
    if (!checked) return -1;
    out->state = ZCL_DEV_PROOF_STATE_PASSED;
    return result;
}

#if defined(ZCL_TESTING)
/* Supply only the successful native step result. The guard, workspace,
 * source and signer checks all run against the actual placement. */
int zcl_dev_proof_remote_test_settle_pass(
    const struct zcl_dev_proof_remote_assignment *assignment,
    const struct zcl_dev_proof_remote_placement *observed,
    zcl_dev_proof_remote_owner_check owner_check, void *owner_ctx,
    struct zcl_dev_proof_status *out);
int zcl_dev_proof_remote_test_settle_pass(
    const struct zcl_dev_proof_remote_assignment *assignment,
    const struct zcl_dev_proof_remote_placement *observed,
    zcl_dev_proof_remote_owner_check owner_check, void *owner_ctx,
    struct zcl_dev_proof_status *out)
{
    *out = (struct zcl_dev_proof_status){.state = ZCL_DEV_PROOF_STATE_PASSED};
    return remote_settlement_recheck(assignment, observed, owner_check, owner_ctx, out, 1);
}
#endif
#endif

int zcl_dev_proof_remote_execute(
    const struct zcl_dev_proof_remote_assignment *assignment,
    const struct zcl_dev_proof_remote_placement *observed,
    zcl_dev_proof_remote_owner_check owner_check, void *owner_ctx,
    struct zcl_dev_proof_status *out)
{
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    out->state = ZCL_DEV_PROOF_STATE_NO_VERDICT;
#if defined(_WIN32)
    (void)assignment; (void)observed; (void)owner_check; (void)owner_ctx;
    (void)remote_refuse(out->detail, sizeof(out->detail), "remote_execution_platform_unavailable");
    return -1;
#else
    if (!remote_host_admitted(out->detail, sizeof(out->detail))) return -1;
    if (!observed || !observed->placed || !remote_assignment_valid(assignment)) {
        (void)remote_refuse(out->detail, sizeof(out->detail), "remote_placement_observation_invalid");
        return -1;
    }
    struct zcl_dev_proof_remote_placement current = {0};
    if (!remote_git_environment(out->detail, sizeof(out->detail)) ||
        !remote_workspace(assignment, owner_check, owner_ctx, &current,
                           out->detail, sizeof(out->detail))) return -1;
    int guard = -1;
    int acquired = zcl_dev_proof_execution_acquire(current.canonical_root, &guard,
        out->detail, sizeof(out->detail));
    if (acquired != 1) {
        if (acquired == 0)
            (void)remote_refuse(out->detail, sizeof(out->detail), "remote_execution_busy");
        return acquired == 0 ? 0 : -1;
    }
    bool checked = remote_workspace(assignment, owner_check, owner_ctx, &current,
        out->detail, sizeof(out->detail)) &&
        remote_execution_recheck(assignment, observed, &current,
                                  out->detail, sizeof(out->detail));
    /* step acquires this same guard and rechecks/seals its exact source.
     * Never nest the guard or treat this observation as future authority. */
    zcl_dev_proof_execution_release(guard);
    if (!checked) return -1;
    int result = zcl_dev_proof_step(current.canonical_root,
        assignment->expected.local_commit, assignment->expected.remote_base, out);
    return remote_settlement_recheck(assignment, observed, owner_check, owner_ctx,
        out, result);
#endif
}

struct remote_capture {
    zcl_dev_proof_host_toolchain_fn fn;
    void *ctx;
    bool measured;
};

/* Do not echo arbitrary callback diagnostics. Preserve known reason codes
 * and the native missing-plan diagnostic for the receiver's own workspace. */
static bool remote_measure(void *ctx, uint8_t roots[4][32], char *why, size_t cap)
{
    struct remote_capture *host = ctx;
    memset(roots, 0, 4u * 32u);
    host->measured = host->fn(host->ctx, roots, why, cap);
    if (host->measured || !why || !cap) return host->measured;
    why[cap - 1] = 0;
    if (host->fn == zcl_dev_proof_host_toolchain_capture &&
        (!why[0] || !strncmp(why, "proof_plan_missing:/", 20))) return false;
    static const char *const allowed[] = {"capture_failed", "fixture_capture_failed"};
    for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++)
        if (!strcmp(why, allowed[i])) return false;
    return remote_refuse(why, cap, "capture_failed");
}

/* Native policy retains its historical local-signer exception. This remote
 * return contract also binds a local return to the CURRENT requested build. */
static bool remote_local_identity(
    const struct zcl_dev_acceptance_receipt_v1 *receipt,
    zcl_dev_proof_host_toolchain_fn capture, void *ctx,
    char *why, size_t size)
{
    uint8_t roots[4][32];
    char cause[96] = "capture_failed";
    bool captured = capture(ctx, roots, cause, sizeof(cause));
    cause[sizeof(cause) - 1u] = '\0';
    if (!captured) {
        if (why && size) (void)snprintf(why, size,
            "remote_toolchain_unverifiable:%.95s", cause);
        return false;
    }
    const struct { const uint8_t *root; const char *name; } fields[] = {
        {receipt->compiler_root, "compiler_root"},
        {receipt->flags_root, "flags_root"},
        {receipt->environment_root, "environment_root"},
        {receipt->build_graph_root, "build_graph_root"},
    };
    for (size_t i = 0; i < 4u; i++) {
        if (remote_bytes_equal(fields[i].root, roots[i], 32)) continue;
        if (why && size) (void)snprintf(why, size,
            "remote_toolchain_mismatch:%s", fields[i].name);
        return false;
    }
    return true;
}

bool zcl_dev_proof_remote_verify(
    const uint8_t *wire, size_t wire_len,
    const struct zcl_dev_proof_remote_expectation *expected,
    zcl_dev_proof_host_toolchain_fn capture, void *capture_ctx,
    struct zcl_dev_acceptance_receipt_v1 *out,
    char *why, size_t why_len)
{
    if (!wire || !out || !capture || !remote_expectation_valid(expected))
        return remote_refuse(why, why_len, "remote_arguments_invalid");
    struct zcl_dev_acceptance_receipt_v1 receipt;
    if (wire_len != ZCL_DEV_PROOF_WIRE_BYTES ||
        !zcl_dev_proof_receipt_parse(wire, wire_len, &receipt))
        return remote_refuse(why, why_len, "remote_receipt_parse_failed");
    struct remote_capture host = {.fn = capture, .ctx = capture_ctx};
    if (!zcl_dev_proof_receipt_admit(&receipt, expected->local_commit,
            expected->remote_base, remote_measure, &host, why, why_len))
        return false;
    if (!remote_receipt_pair_match(&receipt, expected))
        return remote_refuse(why, why_len, "receipt_commit_or_base_mismatch");
    /* Follow the actual admission path even if local key ownership changed. */
    if ((!host.measured && !remote_local_identity(&receipt, remote_measure, &host, why, why_len)) ||
        !remote_bindings_match(&receipt, expected, why, why_len))
        return false;
    /* Host capture can outlast a trust grant. Revalidate after the last
     * callback, including the current local key and foreign allowlist. */
    if (!remote_current_signer(receipt.signer_pubkey, why, why_len)) return false;
    *out = receipt;
    if (why && why_len) why[0] = '\0';
    return true;
}

static bool remote_run_live(const struct zcl_dev_proof_remote_run *run, int64_t now)
{
    return run && run->peers && run->generation && !run->settled &&
        run->selected < run->count && run->peers[run->selected].eligible &&
        now >= run->started_ms && now < run->deadline_ms;
}

static bool remote_tried(const struct zcl_dev_proof_remote_run *run, const uint8_t key[32])
{
    for (size_t i = 0; i < run->count; i++)
        if ((run->attempted & (UINT64_C(1) << i)) &&
            remote_bytes_equal(key, run->peers[i].signer_pubkey, 32)) return true;
    return false;
}

static size_t remote_fastest(const struct zcl_dev_proof_remote_run *run, uint32_t lease,
                             uint64_t *best)
{
    size_t choice = run->count;
    *best = lease;
    for (size_t i = 0; i < run->count; i++) {
        const struct zcl_dev_proof_remote_peer *p = &run->peers[i];
        uint64_t total = (uint64_t)p->queue_ms + p->missing_input_ms +
                         p->execution_ms + p->result_ms;
        if (!p->eligible || !p->execution_ms || total >= *best ||
            !zcl_bytes_any_set(p->signer_pubkey, 32) || remote_tried(run, p->signer_pubkey))
            continue;
        choice = i;
        *best = total;
    }
    return choice;
}

static bool remote_snapshot_wire(struct zcl_dev_proof_remote_run *run, const char *path)
{
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    errno = 0;
    if (!platform_positioned_file_open_beneath(&file, run->store_root, path))
        return errno == ENOENT;
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    struct platform_positioned_file_snapshot before, after;
    bool ok = platform_positioned_file_snapshot(&file, &before) &&
        before.size == sizeof(wire) &&
        platform_positioned_file_read(&file, wire, sizeof(wire), 0) == sizeof(wire) &&
        platform_positioned_file_snapshot(&file, &after) &&
        platform_positioned_file_snapshot_equal(&before, &after);
    platform_positioned_file_close(&file);
    if (!ok) return false;
    zcl_sha3_256(wire, sizeof(wire), run->prior_receipt_sha3);
    run->has_prior_receipt = true;
    return true;
}

/* Replay reads one signed wire per commit/base. Snapshot it once per new
 * assignment, even if its creation time is ahead of the receiver clock. */
static bool remote_snapshot_pair(struct zcl_dev_proof_remote_run *run)
{
    run->has_prior_receipt = false;
    run->snapshot_root = NULL;
    if (run->reuse_wire || !run->policy) return true;
    if (!run->store_root || !*run->store_root) return false;
    const struct zcl_dev_proof_remote_expectation *e =
        run->policy->expected;
    uint8_t oid[ZCL_DEV_PROOF_OID_MAX], len;
    if (!e || !zcl_dev_proof_oid_decode(e->local_commit, oid, &len) ||
        !zcl_dev_proof_oid_decode(e->remote_base, oid, &len)) return false;
    char path[192];
    int n = snprintf(path, sizeof(path), ".cache/zcl-dev-proof/receipts/%s-%s.receipt",
                     e->local_commit, e->remote_base);
    if (n <= 0 || (size_t)n >= sizeof(path) || !remote_snapshot_wire(run, path))
        return false;
    run->snapshot_root = run->store_root;
    return true;
}

static bool remote_snapshot_ready(const struct zcl_dev_proof_remote_run *run)
{
    return run->reuse_wire || (run->store_root && *run->store_root &&
        run->snapshot_root && !strcmp(run->snapshot_root, run->store_root));
}

bool zcl_dev_proof_remote_select(struct zcl_dev_proof_remote_run *run,
    int64_t now_ms, uint32_t lease_ms)
{
    if (!run || !run->peers || !run->count || run->count > 64 || run->settled ||
        now_ms < run->started_ms || !lease_ms || now_ms > INT64_MAX - lease_ms)
        return false;
    if (remote_run_live(run, now_ms)) return !run->policy || remote_snapshot_ready(run);
    run->deadline_ms = 0;
    uint64_t best;
    size_t i = remote_fastest(run, lease_ms, &best);
    if (i == run->count || run->generation == UINT64_MAX) return false;
    int64_t wall = platform_time_wall_unix();
    if (wall <= 0 || !remote_snapshot_pair(run)) return false;
    run->selected_unix = (uint64_t)wall;
    run->selected = i;
    run->attempted |= UINT64_C(1) << i;
    run->generation++;
    run->predicted_ms = best;
    run->started_ms = now_ms;
    run->deadline_ms = now_ms + lease_ms;
    return true;
}

static bool remote_generation_live(const struct zcl_dev_proof_remote_run *run,
                                   uint64_t generation)
{
    int64_t ns = clock_now_monotonic_ns();
    return ns >= 0 && remote_run_live(run, ns / 1000000) && generation == run->generation;
}

static bool remote_fresh(const struct zcl_dev_acceptance_receipt_v1 *receipt,
                         const struct zcl_dev_proof_replay_policy *policy)
{
    int64_t wall = platform_time_wall_unix();
    if (wall <= 0 || !receipt->created_unix) return false;
    uint64_t now = (uint64_t)wall;
    return receipt->created_unix > now
        ? receipt->created_unix - now <= policy->max_future_seconds
        : now - receipt->created_unix <= policy->max_age_seconds;
}

static bool remote_policy_ready(const struct zcl_dev_proof_remote_run *run, const char *root)
{
    const struct zcl_dev_proof_replay_policy *policy = run->policy;
    if (!*root || !remote_snapshot_ready(run)) return false;
    if (run->store_root && *run->store_root && strcmp(root, run->store_root)) return false;
    return policy && policy->expected && policy->required && policy->required_count &&
        policy->required_independent_domains && policy->max_age_seconds;
}

/* Convert the absolute floor to the replay API's relative window before
 * lookup. A later lookup can only tighten it. Zero means this second only. */
static bool remote_attempt_window(const struct zcl_dev_proof_remote_run *run,
                                  struct zcl_dev_proof_replay_policy *policy)
{
    if (run->reuse_wire) return true;
    int64_t wall = platform_time_wall_unix();
    if (!run->selected_unix || wall <= 0 || (uint64_t)wall < run->selected_unix) return false;
    uint64_t age = (uint64_t)wall - run->selected_unix;
    if (age < policy->max_age_seconds) policy->max_age_seconds = age;
    return true;
}

static bool remote_attempt_matches(const struct zcl_dev_proof_remote_run *run,
    const struct zcl_dev_acceptance_receipt_v1 *receipt)
{
    if (!run->reuse_wire && receipt->created_unix < run->selected_unix) return false;
    if (!run->reuse_wire && !run->has_prior_receipt) return true;
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    if (!zcl_dev_proof_receipt_serialize(receipt, wire)) return false;
    if (run->reuse_wire) return zcl_dev_proof_ct_equal(wire, run->reuse_wire, sizeof(wire));
    uint8_t digest[32];
    zcl_sha3_256(wire, sizeof(wire), digest);
    return !zcl_dev_proof_ct_equal(digest, run->prior_receipt_sha3, sizeof(digest));
}

bool zcl_dev_proof_remote_settle(struct zcl_dev_proof_remote_run *run,
    uint64_t generation, const char *root,
    zcl_dev_proof_host_toolchain_fn capture, void *ctx,
    struct zcl_dev_acceptance_receipt_v1 *out, char *why, size_t cap)
{
    if (!remote_generation_live(run, generation))
        return remote_refuse(why, cap, "remote_generation_inactive");
    if (!root || !out || !capture || !remote_policy_ready(run, root))
        return remote_refuse(why, cap, "coverage_receiver_policy_invalid");
    struct zcl_dev_proof_replay_policy policy = *run->policy;
    struct zcl_dev_proof_remote_expectation expected = *policy.expected;
    memcpy(expected.signer_pubkey, run->peers[run->selected].signer_pubkey, 32);
    policy.expected = &expected;
    struct zcl_dev_acceptance_receipt_v1 receipt;
    if (!remote_attempt_window(run, &policy))
        return remote_refuse(why, cap, "remote_receipt_outside_window");
    if (!zcl_dev_proof_replay_required(root, &policy, capture, ctx, &receipt, why, cap))
        return false;
    if (!remote_fresh(&receipt, run->policy))
        return remote_refuse(why, cap, "remote_receipt_outside_window");
    if (!remote_generation_live(run, generation))
        return remote_refuse(why, cap, "remote_generation_inactive");
    if (!remote_attempt_matches(run, &receipt))
        return remote_refuse(why, cap, run->reuse_wire ? "remote_receipt_changed" :
                                                       "remote_receipt_before_selection");
    run->settled = true;
    *out = receipt;
    if (why && cap) why[0] = 0;
    return true;
}
