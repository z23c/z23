/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_publish — implementation of the ZCODE publication validation
 * rules declared in vcs/package_publish.h. Pure validation plus bounded
 * read-only loading of persisted releases; persistence is the store's job
 * (the commit command drives vcs_package_store_put_* after these checks
 * pass). */

#include "vcs/package_publish.h"

#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "platform/directory_compat.h"
#include "platform/positioned_file.h"
#include "util/path_util.h"

#include <dirent.h>
#include <errno.h>
#if !defined(_WIN32)
#include <fcntl.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

#define PUBLISH_LOG "vcs.publish"

/* Rule strings for the ok, release-envelope and manifest rules. Returns
 * NULL for rules of the other families so the caller keeps looking. */
static const char *publish_envelope_manifest_rule_string(
    enum vcs_package_publish_rule rule)
{
    switch (rule) {
    case VCS_PACKAGE_PUBLISH_OK: return "ok";
    case VCS_PACKAGE_PUBLISH_RULE_RELEASE_PARSE:
        return "release-wire-not-canonical";
    case VCS_PACKAGE_PUBLISH_RULE_RELEASE_VERIFY:
        return "release-envelope-invalid";
    case VCS_PACKAGE_PUBLISH_RULE_MANIFEST_PARSE:
        return "manifest-grammar";
    case VCS_PACKAGE_PUBLISH_RULE_ROOT_MATCH:
        return "release-root-mismatch";
    case VCS_PACKAGE_PUBLISH_RULE_PACKAGE_CAP:
        return "package-exceeds-64mib-cap";
    case VCS_PACKAGE_PUBLISH_RULE_LICENSE_TEXT:
        return "license-text-missing";
    case VCS_PACKAGE_PUBLISH_RULE_HIDDEN_EXECUTABLE:
        return "hidden-executable-payload";
    default:
        return NULL;
    }
}

/* Rule strings for the chunk-source checks. Returns NULL for rules of the
 * other families so the caller keeps looking. */
static const char *publish_chunk_rule_string(
    enum vcs_package_publish_rule rule)
{
    switch (rule) {
    case VCS_PACKAGE_PUBLISH_RULE_CHUNK_MISSING:
        return "chunk-source-missing";
    case VCS_PACKAGE_PUBLISH_RULE_CHUNK_SIZE:
        return "chunk-source-size-mismatch";
    case VCS_PACKAGE_PUBLISH_RULE_CHUNK_HASH:
        return "chunk-hash-mismatch";
    default:
        return NULL;
    }
}

/* Rule strings for the acceptance and recipe rules. Returns NULL for rules
 * of the other families so the caller keeps looking. */
static const char *publish_accept_recipe_rule_string(
    enum vcs_package_publish_rule rule)
{
    switch (rule) {
    case VCS_PACKAGE_PUBLISH_RULE_ACCEPT:
        return "release-acceptance-failed";
    case VCS_PACKAGE_PUBLISH_RULE_RECIPE_MISSING:
        return "recipe-missing";
    case VCS_PACKAGE_PUBLISH_RULE_RECIPE_PARSE:
        return "recipe-wire-not-canonical";
    case VCS_PACKAGE_PUBLISH_RULE_RECIPE_VALIDATE:
        return "recipe-field-invalid";
    case VCS_PACKAGE_PUBLISH_RULE_RECIPE_ROOT_MATCH:
        return "recipe-root-mismatch";
    case VCS_PACKAGE_PUBLISH_RULE_RECIPE_PATH:
        return "recipe-path-not-in-manifest";
    default:
        return NULL;
    }
}

const char *vcs_package_publish_rule_string(
    enum vcs_package_publish_rule rule)
{
    const char *s = publish_envelope_manifest_rule_string(rule);
    if (s)
        return s;
    s = publish_chunk_rule_string(rule);
    if (s)
        return s;
    s = publish_accept_recipe_rule_string(rule);
    if (s)
        return s;
    if (rule == VCS_PACKAGE_PUBLISH_RULE_IO)
        return "io-failure";
    if (rule == VCS_PACKAGE_PUBLISH_RULE_ALLOC)
        return "allocation-failure";
    return "unknown-rule";
}

void vcs_package_publish_report_init(struct vcs_package_publish_report *r)
{
    if (r)
        memset(r, 0, sizeof(*r));
}

void vcs_package_publish_fail(struct vcs_package_publish_report *r,
                              enum vcs_package_publish_rule rule,
                              const char *detail)
{
    if (!r)
        return;
    if (r->failure_count >= VCS_PACKAGE_PUBLISH_MAX_FAILURES) {
        r->failures_truncated = true;
        return;
    }
    struct vcs_package_publish_failure *f =
        &r->failures[r->failure_count++];
    f->rule = rule;
    snprintf(f->detail, sizeof(f->detail), "%s", detail ? detail : "");
}

/* True when any '/'-separated segment of the (already canonical) path
 * starts with '.', e.g. ".git/hooks/x" or "src/.tools/y". */
static bool publish_path_hidden(const char *path)
{
    if (!path)
        return false;
    if (path[0] == '.')
        return true;
    return strstr(path, "/.") != NULL;
}

void vcs_package_publish_validate(
    const struct vcs_package_release *release,
    const struct vcs_package_manifest *manifest,
    struct vcs_package_publish_report *report)
{
    if (!release || !manifest || !report) {
        vcs_package_publish_fail(report, VCS_PACKAGE_PUBLISH_RULE_ALLOC,
                                 "null release/manifest/report");
        return;
    }

    /* Rule 1: the envelope (field grammars incl. the v1 SPDX license
     * allowlist, release id, low-S, ECDSA over the publisher key). */
    enum vcs_package_release_error err = vcs_package_release_verify(release);
    if (err != VCS_PACKAGE_RELEASE_OK) {
        vcs_package_publish_fail(
            report, VCS_PACKAGE_PUBLISH_RULE_RELEASE_VERIFY,
            vcs_package_release_error_string(err));
        return;
    }
    report->release_ok = true;
    if (vcs_package_release_id(release, report->release_id) !=
        VCS_PACKAGE_RELEASE_OK) {
        vcs_package_publish_fail(report, VCS_PACKAGE_PUBLISH_RULE_ALLOC,
                                 "release id unavailable after verify");
        return;
    }

    /* Rules 3-6 over the manifest. */
    report->manifest_ok = true;
    uint64_t total_bytes = 0;
    uint32_t chunk_count = 0;
    bool license_present = false;
    for (size_t i = 0; i < manifest->count; i++) {
        const struct vcs_package_file *f = &manifest->files[i];
        total_bytes += f->size;
        chunk_count += f->chunk_count;
        if (strcmp(f->path, VCS_PACKAGE_PUBLISH_LICENSE_PATH) == 0)
            license_present = true;
        if (f->mode == VCS_PACKAGE_MODE_EXECUTABLE &&
            publish_path_hidden(f->path)) {
            vcs_package_publish_fail(
                report, VCS_PACKAGE_PUBLISH_RULE_HIDDEN_EXECUTABLE, f->path);
        }
    }
    report->total_bytes = total_bytes;
    report->file_count = (uint32_t)manifest->count;
    report->chunk_count = chunk_count;

    uint8_t root[32];
    if (!vcs_package_manifest_root(manifest, root)) {
        vcs_package_publish_fail(report, VCS_PACKAGE_PUBLISH_RULE_ALLOC,
                                 "manifest root unavailable after parse");
        return;
    }
    if (memcmp(root, release->package_root, 32) != 0)
        vcs_package_publish_fail(report, VCS_PACKAGE_PUBLISH_RULE_ROOT_MATCH,
                                 "release.package_root != manifest root");
    if (total_bytes > VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES)
        vcs_package_publish_fail(report, VCS_PACKAGE_PUBLISH_RULE_PACKAGE_CAP,
                                 "package total exceeds 64 MiB");
    if (!license_present)
        vcs_package_publish_fail(report,
                                 VCS_PACKAGE_PUBLISH_RULE_LICENSE_TEXT,
                                 "manifest has no top-level LICENSE file");
}

void vcs_package_publish_validate_recipe(
    const struct vcs_package_release *release,
    const struct vcs_package_manifest *manifest,
    const struct vcs_package_recipe *recipe,
    struct vcs_package_publish_report *report)
{
    if (!release || !manifest || !recipe || !report) {
        vcs_package_publish_fail(report, VCS_PACKAGE_PUBLISH_RULE_ALLOC,
                                 "null release/manifest/recipe/report");
        return;
    }

    /* Field grammars and bounds (the closed declarative grammar). */
    enum vcs_package_recipe_error rerr =
        vcs_package_recipe_validate(recipe);
    if (rerr != VCS_PACKAGE_RECIPE_OK) {
        vcs_package_publish_fail(report,
                                 VCS_PACKAGE_PUBLISH_RULE_RECIPE_VALIDATE,
                                 vcs_package_recipe_error_string(rerr));
        return;
    }

    /* The envelope commits the recipe by root. */
    uint8_t root[32];
    rerr = vcs_package_recipe_root(recipe, root);
    if (rerr != VCS_PACKAGE_RECIPE_OK) {
        vcs_package_publish_fail(report, VCS_PACKAGE_PUBLISH_RULE_ALLOC,
                                 "recipe root unavailable after validate");
        return;
    }
    if (memcmp(root, release->recipe_root, 32) != 0) {
        vcs_package_publish_fail(
            report, VCS_PACKAGE_PUBLISH_RULE_RECIPE_ROOT_MATCH,
            "recipe root != release.recipe_root");
        return;
    }

    /* Every referenced path resolves in the manifest. */
    char detail[160];
    if (!vcs_package_recipe_files_in_manifest(recipe, manifest, detail,
                                              sizeof(detail))) {
        vcs_package_publish_fail(report, VCS_PACKAGE_PUBLISH_RULE_RECIPE_PATH,
                                 detail);
        return;
    }
    memcpy(report->recipe_root, root, 32);
    report->recipe_ok = true;
}

bool vcs_package_publish_read_chunk(
    const char *dir, const struct vcs_package_file *file,
    uint32_t chunk_index, uint8_t *buf, size_t *len_out,
    enum vcs_package_publish_rule *rule_out)
{
    if (!dir || !file || !buf || !len_out || !rule_out) {
        LOG_FAIL(PUBLISH_LOG, "null read_chunk argument");
        return false;
    }
    *rule_out = VCS_PACKAGE_PUBLISH_OK;
    char path[4400];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, file->path);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        LOG_ERROR(PUBLISH_LOG, "chunk path too long: %s", file->path);
        *rule_out = VCS_PACKAGE_PUBLISH_RULE_IO;
        return false;
    }
    struct platform_positioned_file source;
    platform_positioned_file_init(&source);
    if (!platform_positioned_file_open_beneath(&source, dir, file->path)) {
        LOG_ERROR(PUBLISH_LOG, "chunk source unavailable: %s", path);
        *rule_out = VCS_PACKAGE_PUBLISH_RULE_CHUNK_MISSING;
        return false;
    }
    uint64_t size = 0;
    if (!platform_positioned_file_size(&source, &size)) {
        platform_positioned_file_close(&source);
        LOG_ERROR(PUBLISH_LOG, "size %s", path);
        *rule_out = VCS_PACKAGE_PUBLISH_RULE_IO;
        return false;
    }
    if (size != file->size) {
        platform_positioned_file_close(&source);
        LOG_ERROR(PUBLISH_LOG, "chunk source size mismatch: %s", path);
        *rule_out = VCS_PACKAGE_PUBLISH_RULE_CHUNK_SIZE;
        return false;
    }
    uint64_t offset = (uint64_t)chunk_index * VCS_PACKAGE_CHUNK_BYTES;
    if (offset > file->size) {
        platform_positioned_file_close(&source);
        LOG_ERROR(PUBLISH_LOG, "chunk %u exceeds source %s", chunk_index,
                  path);
        *rule_out = VCS_PACKAGE_PUBLISH_RULE_IO;
        return false;
    }
    size_t want = (size_t)(file->size - offset);
    if (want > VCS_PACKAGE_CHUNK_BYTES)
        want = VCS_PACKAGE_CHUNK_BYTES;
    if (want > 0 &&
        platform_positioned_file_read(&source, buf, want, offset) !=
            (int64_t)want) {
        platform_positioned_file_close(&source);
        LOG_ERROR(PUBLISH_LOG, "read %s chunk %u", path, chunk_index);
        *rule_out = VCS_PACKAGE_PUBLISH_RULE_IO;
        return false;
    }
    platform_positioned_file_close(&source);
    *len_out = want;
    return true;
}

void vcs_package_publish_verify_chunks(
    const struct vcs_package_manifest *manifest, const char *dir,
    struct vcs_package_publish_report *report)
{
    if (!manifest || !dir || !report) {
        vcs_package_publish_fail(report, VCS_PACKAGE_PUBLISH_RULE_ALLOC,
                                 "null manifest/dir/report");
        return;
    }
    uint8_t *buf = zcl_malloc(VCS_PACKAGE_CHUNK_BYTES, "publish_chunk_buf");
    if (!buf) {
        vcs_package_publish_fail(report, VCS_PACKAGE_PUBLISH_RULE_ALLOC,
                                 "chunk buffer");
        return;
    }
    uint32_t verified = 0;
    for (size_t i = 0; i < manifest->count; i++) {
        const struct vcs_package_file *f = &manifest->files[i];
        for (uint32_t c = 0; c < f->chunk_count; c++) {
            size_t len = 0;
            enum vcs_package_publish_rule rule;
            if (!vcs_package_publish_read_chunk(dir, f, c, buf, &len,
                                                &rule)) {
                char detail[160];
                snprintf(detail, sizeof(detail), "%s#%u", f->path, c);
                vcs_package_publish_fail(report, rule, detail);
                break; /* one named failure per file is enough */
            }
            if (!vcs_package_verify_chunk(f, c, buf, len)) {
                char detail[160];
                snprintf(detail, sizeof(detail), "%s#%u", f->path, c);
                vcs_package_publish_fail(
                    report, VCS_PACKAGE_PUBLISH_RULE_CHUNK_HASH, detail);
                break;
            }
            verified++;
        }
    }
    free(buf);
    report->chunks_verified = verified;
    report->chunks_checked = true;
}

/* qsort order: publisher pubkey, then sequence, then release id — the
 * deterministic replay order a stateless process classifies against. */
static int publish_release_cmp(const void *a, const void *b)
{
    const struct vcs_package_release *ra = a;
    const struct vcs_package_release *rb = b;
    int c = memcmp(ra->publisher_pubkey, rb->publisher_pubkey,
                   VCS_PACKAGE_RELEASE_PUBKEY_BYTES);
    if (c != 0)
        return c;
    if (ra->publisher_sequence != rb->publisher_sequence)
        return ra->publisher_sequence < rb->publisher_sequence ? -1 : 1;
    uint8_t ida[VCS_PACKAGE_RELEASE_ID_BYTES];
    uint8_t idb[VCS_PACKAGE_RELEASE_ID_BYTES];
    if (vcs_package_release_id(ra, ida) != VCS_PACKAGE_RELEASE_OK ||
        vcs_package_release_id(rb, idb) != VCS_PACKAGE_RELEASE_OK)
        return 0;
    return memcmp(ida, idb, 32);
}

static DIR *publish_open_releases(const char *path, bool *missing_out)
{
    *missing_out = false;
#if defined(_WIN32)
    enum platform_directory_probe_result probe =
        platform_directory_probe_real(path);
    if (probe == PLATFORM_DIRECTORY_PROBE_MISSING) {
        *missing_out = true;
        return NULL;
    }
    if (probe != PLATFORM_DIRECTORY_PROBE_OK) {
        LOG_ERROR(PUBLISH_LOG, "The releases directory is linked or unreadable: %s. "
                  "Use a real directory with read access.",
                  path);
        return NULL;
    }
    DIR *d = opendir(path);
    if (d)
        return d;
    LOG_ERROR(PUBLISH_LOG, "Could not open the releases directory %s: %s. "
              "Check that the directory is readable and try again.", path,
              strerror(errno));
    return NULL;
#else
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            *missing_out = true;
            return NULL;
        }
        LOG_ERROR(PUBLISH_LOG, "Could not open the releases directory %s: %s. "
                  "Check that the directory is readable and try again.", path,
                  strerror(errno));
        return NULL;
    }
    DIR *d = fdopendir(fd);
    if (d)
        return d;
    int saved_errno = errno;
    close(fd);
    LOG_ERROR(PUBLISH_LOG, "Could not open the releases directory %s: %s. "
              "Check that the directory is readable and try again.", path,
              strerror(saved_errno));
    return NULL;
#endif
}

/* Read only a regular leaf of the pinned release directory. */
static bool publish_read_release_wire(DIR *d, const char *dir,
                                      const char *name, uint8_t *wire,
                                      size_t *len)
{
#if defined(_WIN32)
    (void)d;
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open_beneath(&file, dir, name))
        return false;
    uint64_t size = 0;
    bool complete = platform_positioned_file_size(&file, &size) &&
                    size < VCS_PACKAGE_RELEASE_MAX_WIRE_BYTES &&
                    platform_positioned_file_read(&file, wire, (size_t)size,
                                                  0) == (int64_t)size;
    platform_positioned_file_close(&file);
    if (complete)
        *len = (size_t)size;
    return complete;
#else
    (void)dir;
    int fd = openat(dirfd(d), name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) {
        close(fd);
        return false;
    }
    *len = fread(wire, 1, VCS_PACKAGE_RELEASE_MAX_WIRE_BYTES, f);
    bool complete = feof(f) && !ferror(f);
    if (fclose(f) != 0)
        complete = false;
    return complete;
#endif
}

static bool publish_load_release(DIR *d, const char *dir, const char *name,
                                 uint8_t *wire, struct vcs_package_release *out)
{
    size_t len = 0;
    if (!publish_read_release_wire(d, dir, name, wire, &len)) {
        LOG_ERROR(PUBLISH_LOG, "skipping unreadable or linked release %s", name);
        return false;
    }
    if (vcs_package_release_parse(wire, len, out) != VCS_PACKAGE_RELEASE_OK) {
        LOG_ERROR(PUBLISH_LOG, "skipping unparseable release %s", name);
        return false;
    }
    return true;
}

static bool publish_scan_releases(DIR *d, const char *dir, uint8_t *wire,
                                  struct vcs_package_release *out, size_t out_cap,
                                  size_t *count_out, size_t *skipped_out)
{
    for (;;) {
        errno = 0;
        struct dirent *de = readdir(d);
        if (!de) return errno == 0;
        if (!zcl_is_lower_hex(de->d_name, 64)) continue;
        if (*count_out >= out_cap) {
            (*skipped_out)++;
            continue;
        }
        if (publish_load_release(d, dir, de->d_name, wire, &out[*count_out]))
            (*count_out)++;
        else
            (*skipped_out)++;
    }
}

bool vcs_package_publish_load_releases(const char *zcode_dir,
                                       struct vcs_package_release *out,
                                       size_t out_cap, size_t *count_out,
                                       size_t *skipped_out)
{
    if (!zcode_dir || !out || !count_out || !skipped_out)
        LOG_RETURN(false, PUBLISH_LOG, "null load_releases argument");
    *count_out = 0;
    *skipped_out = 0;
    char dir[4400];
    int n = snprintf(dir, sizeof(dir), "%s/releases", zcode_dir);
    if (n < 0 || (size_t)n >= sizeof(dir))
        LOG_RETURN(false, PUBLISH_LOG, "releases path too long");
    bool missing = false;
    DIR *d = publish_open_releases(dir, &missing);
    if (!d)
        return missing; /* only ENOENT is an empty load */
    uint8_t *wire = zcl_malloc(VCS_PACKAGE_RELEASE_MAX_WIRE_BYTES,
                               "publish_release_wire");
    if (!wire) {
        closedir(d);
        LOG_RETURN(false, PUBLISH_LOG, "release wire buffer");
    }
    bool complete = publish_scan_releases(d, dir, wire, out, out_cap,
                                          count_out, skipped_out);
    free(wire);
    if (closedir(d) != 0) complete = false;
    if (!complete) { *count_out = 0; *skipped_out = 0; return false; }
    qsort(out, *count_out, sizeof(*out), publish_release_cmp);
    return true;
}

bool vcs_package_publish_replay(const char *zcode_dir,
                                struct vcs_package_accept *accept,
                                size_t *replayed_out)
{
    if (!zcode_dir || !accept)
        LOG_RETURN(false, PUBLISH_LOG, "null replay argument");
    struct vcs_package_release *releases =
        zcl_malloc(sizeof(*releases) * VCS_PACKAGE_PUBLISH_MAX_RELEASES,
                   "publish_replay");
    if (!releases)
        LOG_RETURN(false, PUBLISH_LOG, "replay array");
    size_t count = 0;
    size_t skipped = 0;
    bool ok = vcs_package_publish_load_releases(
        zcode_dir, releases, VCS_PACKAGE_PUBLISH_MAX_RELEASES, &count,
        &skipped);
    if (ok) {
        size_t replayed = 0;
        for (size_t i = 0; i < count; i++) {
            enum vcs_package_accept_result ar =
                vcs_package_accept(accept, &releases[i]);
            if (ar == VCS_PACKAGE_ACCEPT_OK ||
                ar == VCS_PACKAGE_ACCEPT_DUPLICATE)
                replayed++;
            else
                LOG_ERROR(PUBLISH_LOG,
                          "persisted release %zu reclassifies as %s", i,
                          vcs_package_accept_result_string(ar));
        }
        if (replayed_out)
            *replayed_out = replayed;
    }
    free(releases);
    return ok;
}
