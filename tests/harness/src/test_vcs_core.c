/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_vcs_core — the ZVCS v1 foundation gate (contexts/commons/modules/vcs/).
 *
 * Coverage:
 *   1. serialize -> parse -> hash fixed-point (manifest wire + tree_hash),
 *      including tree_hash order-independence.
 *   2. object store dedup (identical content => one object, no new file).
 *   3. object store verify-on-read (a corrupted object file is rejected).
 *   4. deterministic edit/snapshot/status vs a brute-force reference.
 *   5. roundtrip revert byte-identity.
 *   6. index delete -> rebuild identity (HEAD + seal_pin + status).
 *   7. torn commits.log tail -> rebuild recovers the last complete commit.
 *   8. seal refusal + one-shot token accept + forged/mismatched token reject.
 *   9. timing: warm status < 20 ms, 1-file snapshot < 50 ms.
 *  10. owner-ritual primitives: grant, non-consuming peek, snapshot consumes.
 *  11. revert atomicity: a forced mid-restore failure leaves the worktree
 *      byte-identical to its pre-revert state and leaves no staging temps.
 *  12. content.v2 package manifests: canonical paths/modes/sizes, ordered
 *      1 MiB SHA3 chunks, deterministic roots, and fail-closed parsing.
 *  13. content.v2 swarm codec: bounded announce/want/data/cancel frames and
 *      manifest/chunk verification tied to the exact package root.
 *  14. cached and uncached manifests have identical bytes and tree roots,
 *      including a same-size, restored-mtime edit invalidated by changed
 *      ctime.
 *
 * All work happens under ./test-tmp/ (project no-/tmp convention). */

#include "test/test_core.h"
#include "test/public_shape_fixture.h"

#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "vcs/vcs.h"
#include "vcs/vcs_commit.h"
#include "vcs/vcs_index.h"
#include "vcs/vcs_manifest.h"
#include "vcs/vcs_object.h"
#include "vcs/package_content.h"
#include "vcs/package_manifest_pq.h"
#include "base/cleanse.h"
#include "slhdsa/slhdsa_kat.h"
#include "slhdsa/slhdsa_envelope.h"
#include "vcs/package_recipe.h"
#include "vcs/package_prepare.h"
#include "../../../contexts/commons/modules/vcs/src/package_manifest_internal.h"
#include "util/file_tree_ops.h"
#include "vcs/package_swarm.h"
#include "vcs/source_bundle.h"
#include "base/cleanse.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa_kat.h"
#include "vcs/source_package_checkout.h"
#include "vcs/source_package_transport.h"
#include "vcs/zcode_lane.h"
#include "vcs/vcs_seal.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "platform/time_compat.h"
#if defined(_WIN32)
#include <windows.h>
#include "platform/windows_path.h"
#endif

#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <wchar.h>
#endif
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if !defined(_WIN32)
#include <sqlite3.h>
#endif


#if !defined(_WIN32)
/* Compile the maintained implementation with TU-local syscall observation.
 * No production hook, global override or copied materialization loop. */
static unsigned vcm_flushes, vcm_closes;
static bool vcm_fail_flush, vcm_fail_close, vcm_fail_write;
static int vcm_fsync(int fd)
{
    ++vcm_flushes;
    if (vcm_fail_flush) { errno = EIO; return -1; }
    return fsync(fd);
}
static int vcm_close(int fd)
{
    struct stat st;
    bool file = fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
    if (file) ++vcm_closes;
    int rc = close(fd);
    if (file && vcm_fail_close) { errno = EIO; return -1; }
    return rc;
}
static ssize_t vcm_write(int fd, const void *bytes, size_t len)
{
    if (vcm_fail_write) { errno = ENOSPC; return -1; }
    return write(fd, bytes, len);
}
#define fsync vcm_fsync
#define close vcm_close
#define write vcm_write
#define vcs_tree_materialize vcm_durable
#define vcs_tree_materialize_disposable vcm_recovering_disposable
#define vcs_tree_materialize_readonly vcm_readonly
#define vcs_tree_materialize_readonly_disposable vcm_disposable
#define vcs_materialize_verified_bytes_disposable vcm_bytes
int vcm_durable(const char *, const uint8_t[32], const char *, uint64_t, uint32_t);
int vcm_recovering_disposable(const char *, const uint8_t[32], const char *, uint64_t, uint32_t);
int vcm_readonly(const char *, const uint8_t[32], const char *, uint64_t, uint32_t);
int vcm_disposable(const char *, const uint8_t[32], const char *, uint64_t, uint32_t);
#include "../../../contexts/commons/modules/vcs/src/vcs_materialize.c"
/* Same production decoder -> shared writer under the existing local syscall
 * observations, not a copied materialization loop or a production override. */
#define vcs_source_bundle_result_string vcm_bundle_result
#define vcs_source_bundle_create vcm_bundle_create
#define vcs_source_bundle_verify vcm_bundle_verify
#define vcs_source_bundle_visit_verified vcm_bundle_visit
#define vcs_source_bundle_consume_verified vcm_bundle_consume
#define vcs_source_bundle_import vcm_bundle_import
#define vcs_source_bundle_materialize_disposable vcm_bundle_direct
#define vcs_source_bundle_pq_sign vcm_bundle_pq_sign
#define vcs_source_bundle_pq_verify vcm_bundle_pq_verify
#define vcs_source_bundle_pq_matches_source vcm_bundle_pq_matches_source
const char *vcm_bundle_result(enum vcs_source_bundle_result);
enum vcs_source_bundle_result vcm_bundle_create(const char *, const uint8_t[32],
    uint8_t **, size_t *, struct vcs_source_bundle_metrics *);
enum vcs_source_bundle_result vcm_bundle_verify(const uint8_t *, size_t,
    const uint8_t[32], struct vcs_source_bundle_metrics *);
enum vcs_source_bundle_result vcm_bundle_visit(const uint8_t *, size_t,
    const uint8_t[32],
    bool (*)(void *, const struct vcs_entry *, const uint8_t *, size_t),
    void *, struct vcs_source_bundle_metrics *);
enum vcs_source_bundle_result vcm_bundle_consume(const uint8_t *, size_t,
    const uint8_t[32], bool (*)(void *, const struct vcs_manifest *, const uint8_t *, size_t),
    void *, struct vcs_source_bundle_metrics *);
enum vcs_source_bundle_result vcm_bundle_import(const uint8_t *, size_t,
    const uint8_t[32], const char *, struct vcs_source_bundle_metrics *);
enum vcs_source_bundle_result vcm_bundle_direct(const uint8_t *, size_t,
    const uint8_t[32], const char *, struct vcs_source_bundle_metrics *);
bool vcm_bundle_pq_sign(const struct vcs_source_bundle_pq *, const uint8_t *,
                        size_t, uint8_t *, size_t, size_t *);
bool vcm_bundle_pq_verify(const struct vcs_source_bundle_pq *, const uint8_t *,
                          size_t, const uint8_t *, size_t);
bool vcm_bundle_pq_matches_source(
    const struct vcs_source_bundle_pq *,
    const uint8_t[VCS_SOURCE_BUNDLE_PQ_DIGEST], const uint8_t *, size_t,
    const uint8_t[VCS_SOURCE_BUNDLE_PQ_DIGEST], uint32_t);
#include "../../../contexts/commons/modules/vcs/src/source_bundle.c"
#undef vcs_source_bundle_pq_matches_source
#undef vcs_source_bundle_pq_verify
#undef vcs_source_bundle_pq_sign
#undef vcs_source_bundle_materialize_disposable
#undef vcs_source_bundle_import
#undef vcs_source_bundle_verify
#undef vcs_source_bundle_visit_verified
#undef vcs_source_bundle_consume_verified
#undef vcs_source_bundle_create
#undef vcs_source_bundle_result_string
#undef vcs_materialize_verified_bytes_disposable
#undef vcs_tree_materialize_readonly_disposable
#undef vcs_tree_materialize_readonly
#undef vcs_tree_materialize_disposable
#undef vcs_tree_materialize
#undef write
#undef close
#undef fsync
#endif

#define VC_CHECK(name, expr) do {                                     \
    if (expr) { printf("  vcs_core: %s... OK\n", (name)); }           \
    else { printf("  vcs_core: %s... FAIL\n", (name)); failures++; }  \
} while (0)

/* Write content to <dir>/<rel>, creating parent dirs. */
static bool vc_write(const char *dir, const char *rel, const char *content)
{
    char full[4096];
    snprintf(full, sizeof(full), "%s/%s", dir, rel);
    /* mkdir parents */
    for (char *p = full + strlen(dir) + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            /* 0700: the object store verifies its own directories are
             * owner-only, so a fixture that pre-creates .zvcs at the
             * ordinary 0755 makes vcs_open refuse the repo outright. */
            mkdir(full, 0700);
            *p = '/';
        }
    }
    FILE *f = fopen(full, "wb");
    if (!f) return false;
    size_t n = content ? strlen(content) : 0;
    if (n) fwrite(content, 1, n, f);
    fclose(f);
    /* fopen()'s default 0666 request passes through the calling process's
     * umask, so the on-disk mode this fixture ends up with depends on
     * whatever umask happens to be set when the test runs. Pin it to the
     * canonical 0644 explicitly so a captured tree's mode bits are
     * reproducible across hosts; callers that need the executable bit
     * (run.sh) chmod it up afterward. */
    chmod(full, 0644);
    return true;
}

/* Read <dir>/<rel> fully into a heap buffer (NUL-terminated). NULL on error. */
static char *vc_read(const char *dir, const char *rel, size_t *out_len)
{
    char full[4096];
    snprintf(full, sizeof(full), "%s/%s", dir, rel);
    FILE *f = fopen(full, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    char *buf = malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rd] = '\0';
    if (out_len) *out_len = rd;
    return buf;
}

static bool vc_write_bytes(const char *path, const uint8_t *bytes, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = len == 0 || fwrite(bytes, 1, len, f) == len;
    return fclose(f) == 0 && ok;
}

static bool vc_corrupt_object(const char *workspace, const uint8_t root[32])
{
    char hex[65], path[4096];
    zcl_hex_encode(root, 32, hex);
    int n = snprintf(path, sizeof(path), "%s/.zvcs/objects/%c%c/%s",
                     workspace, hex[0], hex[1], hex + 2);
    static const uint8_t corrupt[] = {0xde, 0xad, 0xbe, 0xef};
    return n > 0 && (size_t)n < sizeof(path) &&
        vc_write_bytes(path, corrupt, sizeof(corrupt));
}

static bool vc_package_has_path(const struct vcs_package_manifest *manifest,
                                const char *path)
{
    for (size_t i = 0; manifest && i < manifest->count; i++)
        if (strcmp(manifest->files[i].path, path) == 0) return true;
    return false;
}

static const struct vcs_source_bundle_shard *vc_source_shard(
    const struct vcs_source_bundle_sharded *bundle, uint16_t index)
{
    for (size_t i = 0; bundle && i < bundle->shard_count; i++)
        if (bundle->shards[i].index == index) return &bundle->shards[i];
    return NULL;
}

static bool vc_transport_file(
    const struct vcs_source_package_transport *transport, const char *wanted,
    const uint8_t **bytes_out, size_t *len_out)
{
    size_t count = vcs_source_package_transport_file_count(transport);
    for (size_t i = 0; i < count; i++) {
        const char *path = NULL;
        const uint8_t *bytes = NULL;
        size_t len = 0;
        if (vcs_source_package_transport_file_at(
                transport, i, &path, &bytes, &len) &&
            strcmp(path, wanted) == 0) {
            *bytes_out = bytes;
            *len_out = len;
            return true;
        }
    }
    return false;
}

static bool vc_store_put_file_chunks(struct vcs_package_store *store,
    const uint8_t root[32], const struct vcs_package_file *file,
    const uint8_t *bytes, size_t len, bool ok)
{
    for (uint32_t chunk = 0; ok && chunk < file->chunk_count; chunk++) {
        size_t off = (size_t)chunk * VCS_PACKAGE_CHUNK_BYTES;
        size_t take = len - off;
        if (take > VCS_PACKAGE_CHUNK_BYTES)
            take = VCS_PACKAGE_CHUNK_BYTES;
        ok = vcs_package_store_put_chunk(
                 store, root, file->path, chunk, bytes + off, take) ==
             VCS_PACKAGE_STORE_OK;
    }
    return ok;
}

/* Store the same carrier with only its root-committed LICENSE bytes replaced.
 * This constructs a hostile-but-content-valid download that creation now
 * refuses, so checkout must independently enforce local license policy. */
static bool vc_store_transport_with_license(
    struct vcs_package_store *store,
    const struct vcs_source_package_transport *transport,
    const uint8_t *license, size_t license_len, uint8_t root_out[32])
{
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    size_t count = vcs_source_package_transport_file_count(transport);
    bool ok = true;
    for (size_t i = 0; ok && i < count; i++) {
        const char *path = NULL;
        const uint8_t *bytes = NULL;
        size_t len = 0;
        ok = vcs_source_package_transport_file_at(
            transport, i, &path, &bytes, &len);
        if (ok && strcmp(path, VCS_SOURCE_PACKAGE_LICENSE_PATH) == 0) {
            bytes = license;
            len = license_len;
        }
        if (ok)
            ok = vcs_package_content_add_file(
                &manifest, path, VCS_PACKAGE_MODE_FILE, bytes, len);
    }
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    uint8_t admitted[32];
    ok = ok && vcs_package_manifest_root(&manifest, root_out) &&
         vcs_package_manifest_serialize(&manifest, &wire, &wire_len) &&
         vcs_package_store_put_manifest(store, wire, wire_len, admitted) ==
             VCS_PACKAGE_STORE_OK &&
         memcmp(admitted, root_out, 32) == 0;
    free(wire);
    for (size_t i = 0; ok && i < manifest.count; i++) {
        const struct vcs_package_file *file = &manifest.files[i];
        const uint8_t *bytes = NULL;
        size_t len = 0;
        if (strcmp(file->path, VCS_SOURCE_PACKAGE_LICENSE_PATH) == 0) {
            bytes = license;
            len = license_len;
        } else {
            ok = vc_transport_file(transport, file->path, &bytes, &len);
        }
        ok = vc_store_put_file_chunks(store, root_out, file, bytes, len, ok);
    }
    vcs_package_manifest_free(&manifest);
    return ok;
}

static bool vc_store_legacy_sqlite(struct vcs_package_store *store,
    const struct vcs_source_package_transport *transport, bool duplicate,
    uint8_t root[32])
{
    static const char old[] = "vendor/.cache/sqlite-amalgamation-3490000.zip";
    static const char current[] = "vendor/.cache/sqlite-amalgamation-3510300.zip";
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    bool ok = true;
    size_t count = vcs_source_package_transport_file_count(transport);
    for (size_t i = 0; ok && i < count; i++) {
        const char *path = NULL;
        const uint8_t *bytes = NULL;
        size_t len = 0;
        ok = vcs_source_package_transport_file_at(transport, i, &path, &bytes, &len);
        if (ok && strcmp(path, current) == 0) {
            if (duplicate)
                ok = vcs_package_content_add_file(&manifest, current, VCS_PACKAGE_MODE_FILE, bytes, len);
            path = old;
        }
        if (ok) ok = vcs_package_content_add_file(&manifest, path, VCS_PACKAGE_MODE_FILE, bytes, len);
    }
    uint8_t *wire = NULL, admitted[32];
    size_t wire_len = 0;
    ok = ok && vcs_package_manifest_root(&manifest, root) &&
         vcs_package_manifest_serialize(&manifest, &wire, &wire_len) &&
         vcs_package_store_put_manifest(store, wire, wire_len, admitted) == VCS_PACKAGE_STORE_OK &&
         memcmp(root, admitted, 32) == 0;
    free(wire);
    for (size_t i = 0; ok && i < manifest.count; i++) {
        const struct vcs_package_file *file = &manifest.files[i];
        const uint8_t *bytes = NULL;
        size_t len = 0;
        const char *lookup = strcmp(file->path, old) == 0 ? current : file->path;
        ok = vc_transport_file(transport, lookup, &bytes, &len);
        ok = vc_store_put_file_chunks(store, root, file, bytes, len, ok);
    }
    vcs_package_manifest_free(&manifest);
    return ok;
}


static bool vc_file_matches(const char *dir, const char *rel,
                            const char *expect);

/* Publish an explicitly declared canonical source tree. This gives the
 * transport tests one exact mode authority on every host without pretending
 * that Windows can discover a POSIX executable bit from NT file metadata. */
static bool vc_publish_declared_source_tree(const char *workspace, bool full,
                                            uint8_t root[32])
{
    static const struct {
        const char *path;
        uint32_t mode;
    } files[] = {
        {"LICENSE", 0100644u},
        {"include/a.h", 0100644u},
        {"run.sh", 0100755u},
        {"src/a.c", 0100644u},
    };
    struct vcs_manifest manifest;
    vcs_manifest_init(&manifest);
    bool ok = vcs_object_store_init(workspace);
    for (size_t i = 0; ok && i < sizeof(files) / sizeof(files[0]); i++) {
        if (!full && strcmp(files[i].path, "LICENSE") != 0 &&
            strcmp(files[i].path, "src/a.c") != 0)
            continue;
        size_t len = 0;
        char *bytes = vc_read(workspace, files[i].path, &len);
        uint8_t blob[32];
        ok = bytes != NULL &&
             vcs_object_put(workspace, (const uint8_t *)bytes, len,
                            VCS_TAG_BLOB, blob) &&
             vcs_manifest_add(&manifest, files[i].path, files[i].mode,
                              (uint64_t)len, blob);
        free(bytes);
    }
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    ok = ok && vcs_manifest_tree_hash(&manifest, root) &&
         vcs_manifest_serialize(&manifest, &wire, &wire_len) &&
         vcs_object_put_addressed(workspace, root, wire, wire_len);
    free(wire);
    vcs_manifest_free(&manifest);
    return ok;
}

/* Shared fixture state for t_source_bundle()'s phase functions below. Kept
 * as one struct (rather than a long parameter list per phase) because most
 * phases both read and extend what earlier phases built: the declared
 * source root, the whole-tree bundle wire, the sharded bundle, the signed
 * lane receipt, and the built content.v2 transport. */
struct tsb_ctx {
    char source[512], unlicensed_source[512], consumer[512];
    char sharded_consumer[512];
    char package_datadir[512], incomplete_datadir[512];
    char package_workspace[512];
    char package_destination[512], refused_destination[512];
    char incomplete_destination[512];
    char materialized[512], marker[512];

    uint8_t first_root[32];
    uint8_t *first_wire;
    size_t first_wire_len;
    struct vcs_source_bundle_metrics created;
    struct vcs_source_bundle_sharded first_sharded;

    uint8_t lane_wire[VCS_ZCODE_LANE_WIRE_BYTES];
    uint8_t lane_pubkey[32];
    bool lane_ok;
    struct vcs_zcode_lane_receipt_v1 lane;
    struct vcs_source_package_transport transport;
};

static void tsb_setup(struct tsb_ctx *ctx)
{
    test_make_tmpdir(ctx->source, sizeof(ctx->source), "vcs_core",
                     "bundle-source");
    test_make_tmpdir(ctx->unlicensed_source, sizeof(ctx->unlicensed_source),
                     "vcs_core", "bundle-unlicensed-source");
    test_make_tmpdir(ctx->consumer, sizeof(ctx->consumer), "vcs_core",
                     "bundle-consumer");
    test_make_tmpdir(ctx->sharded_consumer, sizeof(ctx->sharded_consumer),
                     "vcs_core", "bundle-sharded-consumer");
    test_make_tmpdir(ctx->package_datadir, sizeof(ctx->package_datadir),
                     "vcs_core", "bundle-package-store");
    test_make_tmpdir(ctx->incomplete_datadir, sizeof(ctx->incomplete_datadir),
                     "vcs_core", "bundle-incomplete-store");
    test_make_tmpdir(ctx->package_workspace, sizeof(ctx->package_workspace),
                     "vcs_core", "bundle-package-workspace");
    test_make_tmpdir(ctx->package_destination,
                     sizeof(ctx->package_destination), "vcs_core",
                     "bundle-package-destination");
    test_make_tmpdir(ctx->refused_destination,
                     sizeof(ctx->refused_destination), "vcs_core",
                     "bundle-refused-destination");
    test_make_tmpdir(ctx->incomplete_destination,
                     sizeof(ctx->incomplete_destination), "vcs_core",
                     "bundle-incomplete-destination");
    test_make_tmpdir(ctx->materialized, sizeof(ctx->materialized),
                     "vcs_core", "bundle-materialized");
    (void)snprintf(ctx->marker, sizeof(ctx->marker), "%s/should-not-exist",
                   ctx->package_destination);
}

static int tsb_write_fixture_files(struct tsb_ctx *ctx)
{
    int failures = 0;
    VC_CHECK("source bundle fixture files",
             vc_write(ctx->source, "LICENSE", TEST_LICENSE_TEXT_MIT) &&
             vc_write(ctx->source, "src/a.c", "int a(void) { return 1; }\n") &&
             vc_write(ctx->source, "include/a.h", "int a(void);\n") &&
             vc_write(ctx->source, "run.sh",
                      "#!/bin/sh\ntouch should-not-exist\n") &&
             vc_write(ctx->source, "vendor/sqlite3.c",
                      "generated amalgamation") &&
             vc_write(ctx->source, "vendor/include/zlib.h",
                      "generated zlib header") &&
             vc_write(ctx->source, "vendor/include/zconf.h",
                      "generated config") &&
             vc_write(ctx->source, "vendor/.cache/leveldb-1.23.tar.gz",
                      "leveldb") &&
             vc_write(ctx->source, "vendor/.cache/libevent-2.1.12.tar.gz",
                      "libevent") &&
             vc_write(ctx->source, "vendor/.cache/openssl-3.0.16.tar.gz",
                      "openssl") &&
             vc_write(ctx->source,
                      "vendor/.cache/sqlite-amalgamation-3510300.zip",
                      "sqlite") &&
             vc_write(ctx->source, "vendor/.cache/zlib-1.3.1.tar.gz", "zlib"));
    char executable[1024];
    (void)snprintf(executable, sizeof(executable), "%s/run.sh", ctx->source);
    VC_CHECK("source bundle executable mode fixture",
             chmod(executable, 0755) == 0);
    return failures;
}

#if defined(_WIN32)
/* This lane proves transport of the declared canonical 0644/0755 tree. It
 * does not claim filesystem executable-bit discovery or capture-time
 * exclusion, both of which remain unavailable without a mode authority. */
static int tsb_capture_check_windows(struct tsb_ctx *ctx,
                                     const uint8_t declared_root[32],
                                     bool declared)
{
    int failures = 0;
    uint8_t refused_capture[32];
    memset(refused_capture, 0xa5, sizeof(refused_capture));
    bool capture_refused =
        vcs_tree_capture_path(ctx->source, refused_capture) == VCS_REFUSED;
    uint8_t zero_root[32] = {0};
    VC_CHECK("source bundle Windows local mode capture remains explicit refusal",
             capture_refused &&
             memcmp(refused_capture, zero_root, sizeof(zero_root)) == 0);
    if (declared)
        memcpy(ctx->first_root, declared_root, sizeof(ctx->first_root));
    else
        memset(ctx->first_root, 0, sizeof(ctx->first_root));
    return failures;
}
#else
static int tsb_capture_check_posix(struct tsb_ctx *ctx,
                                   const uint8_t declared_root[32],
                                   bool declared)
{
    int failures = 0;
    VC_CHECK("source bundle captures authoritative tree equal to declaration",
             declared &&
             vcs_tree_capture_path(ctx->source, ctx->first_root) == VCS_OK &&
             memcmp(ctx->first_root, declared_root,
                    sizeof(ctx->first_root)) == 0);
    return failures;
}
#endif

static int tsb_fixture_and_capture(struct tsb_ctx *ctx)
{
    int failures = tsb_write_fixture_files(ctx);

    uint8_t declared_root[32] = {0};
    bool declared = vc_publish_declared_source_tree(ctx->source, true,
                                                     declared_root);
    VC_CHECK("source bundle publishes declared canonical-mode tree", declared);
#if defined(_WIN32)
    failures += tsb_capture_check_windows(ctx, declared_root, declared);
#else
    failures += tsb_capture_check_posix(ctx, declared_root, declared);
#endif
    return failures;
}

static int tsb_bundle_create_and_verify(struct tsb_ctx *ctx)
{
    int failures = 0;
    VC_CHECK("source bundle transports only declared tree, excluding generated outputs",
             vcs_source_bundle_create(ctx->source, ctx->first_root,
                                      &ctx->first_wire, &ctx->first_wire_len,
                                      &ctx->created) == VCS_SOURCE_BUNDLE_OK &&
             ctx->first_wire &&
             ctx->first_wire_len > VCS_SOURCE_BUNDLE_HEADER_BYTES &&
             ctx->created.file_count == 4 && ctx->created.source_bytes > 0);
    struct vcs_source_bundle_metrics verified;
    VC_CHECK("source bundle verifies without writes",
             vcs_source_bundle_verify(ctx->first_wire, ctx->first_wire_len,
                                      ctx->first_root, &verified) ==
                 VCS_SOURCE_BUNDLE_OK &&
             verified.file_count == ctx->created.file_count &&
             !vcs_object_store_initialized(ctx->consumer));
    return failures;
}

static int tsb_sharded_create_verify_and_tamper(struct tsb_ctx *ctx)
{
    int failures = 0;
    vcs_source_bundle_sharded_init(&ctx->first_sharded);
    VC_CHECK("source bundle v2 creates independently compressed path shards",
             vcs_source_bundle_sharded_create(
                 ctx->source, ctx->first_root, &ctx->first_sharded) ==
                 VCS_SOURCE_BUNDLE_OK &&
             ctx->first_sharded.shard_count > 0 &&
             ctx->first_sharded.metrics.file_count == ctx->created.file_count);
    struct vcs_source_bundle_metrics sharded_verified;
    VC_CHECK("source bundle v2 rederives complete tree and every blob",
             vcs_source_bundle_sharded_verify(
                 &ctx->first_sharded, ctx->first_root, &sharded_verified) ==
                 VCS_SOURCE_BUNDLE_OK &&
             sharded_verified.source_bytes == ctx->created.source_bytes);
    size_t complete_shards = ctx->first_sharded.shard_count;
    bool shard_fixture_ready = complete_shards > 0 &&
        ctx->first_sharded.shards[0].wire != NULL &&
        ctx->first_sharded.shards[0].wire_len > 0;
    if (complete_shards > 0) ctx->first_sharded.shard_count--;
    VC_CHECK("source bundle v2 missing shard is refused",
             complete_shards > 0 &&
             vcs_source_bundle_sharded_verify(&ctx->first_sharded,
                                              ctx->first_root, NULL) !=
                 VCS_SOURCE_BUNDLE_OK);
    ctx->first_sharded.shard_count = complete_shards;
    if (shard_fixture_ready) {
        uint8_t saved_shard_tail =
            ctx->first_sharded.shards[0]
                .wire[ctx->first_sharded.shards[0].wire_len - 1u];
        ctx->first_sharded.shards[0]
            .wire[ctx->first_sharded.shards[0].wire_len - 1u] ^= 0x80u;
        VC_CHECK("source bundle v2 corrupt shard is refused",
                 vcs_source_bundle_sharded_verify(&ctx->first_sharded,
                                                  ctx->first_root, NULL) !=
                     VCS_SOURCE_BUNDLE_OK);
        ctx->first_sharded.shards[0]
            .wire[ctx->first_sharded.shards[0].wire_len - 1u] =
            saved_shard_tail;
        uint16_t saved_shard_index = ctx->first_sharded.shards[0].index;
        ctx->first_sharded.shards[0].index =
            (uint16_t)(saved_shard_index ^ 1u);
        VC_CHECK("source bundle v2 misplaced shard is refused",
                 vcs_source_bundle_sharded_verify(&ctx->first_sharded,
                                                  ctx->first_root, NULL) !=
                     VCS_SOURCE_BUNDLE_OK);
        ctx->first_sharded.shards[0].index = saved_shard_index;
    } else {
        VC_CHECK("source bundle v2 corrupt shard is refused", false);
        VC_CHECK("source bundle v2 misplaced shard is refused", false);
    }
    return failures;
}

/* An empty-only shard has no compressed part. A self-consistent tree root
 * must still bind its zero-byte entry to the actual empty blob. */
static int tsb_invalid_empty_blob(struct vcs_manifest *manifest, const char *receiver)
{
    int failures = 0;
    struct vcs_source_bundle_sharded bad = {0};
    uint8_t root[32];
    manifest->entries[0].blob[0] ^= 1u;
    bool made = vcs_manifest_tree_hash(manifest, root) &&
        vcs_manifest_serialize(manifest, &bad.manifest_wire, &bad.manifest_wire_len);
    manifest->entries[0].blob[0] ^= 1u;
    VC_CHECK("source bundle v2 checks empty blob identity before receiver writes",
             made && vcs_source_bundle_sharded_verify(&bad, root, NULL) ==
                         VCS_SOURCE_BUNDLE_ERR_BLOB &&
             vcs_source_bundle_sharded_import(&bad, root, receiver, NULL) ==
                         VCS_SOURCE_BUNDLE_ERR_BLOB &&
             !vcs_object_store_initialized(receiver));
    vcs_source_bundle_sharded_free(&bad);
    return failures;
}

static int tsb_empty_imports(const struct vcs_source_bundle_sharded *bundle,
                             const uint8_t root[32], const char *receiver, bool mixed)
{
    int failures = 0;
    struct vcs_source_bundle_metrics m;
    VC_CHECK("source bundle v2 omits payloads only for empty shards",
             bundle->shard_count == (mixed ? 1u : 0u) &&
             (!mixed || bundle->shards[0].index == 123u));
    VC_CHECK("source bundle v2 admits empty content on first import",
             vcs_source_bundle_sharded_import(bundle, root, receiver, &m) ==
                 VCS_SOURCE_BUNDLE_OK &&
             m.file_count == (mixed ? 3u : 1u) && m.new_blobs == (mixed ? 2u : 1u) &&
             m.reused_blobs == (mixed ? 1u : 0u) && m.new_bytes == (mixed ? 3u : 0u));
    return failures;
}

static int tsb_empty_replay(const struct vcs_source_bundle_sharded *bundle,
                            const uint8_t root[32], const char *receiver,
                            const char *destination, bool mixed)
{
    int failures = 0;
    struct vcs_source_bundle_metrics m;
    VC_CHECK("source bundle v2 materializes all empty and nonempty files",
             vcs_tree_materialize(receiver, root, destination,
                                  VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0) == VCS_OK &&
             vc_file_matches(destination, "empty.bin", "") &&
             (!mixed || (vc_file_matches(destination, "src/data.c", "abc") &&
                         vc_file_matches(destination, "src/empty-562.h", ""))));
    VC_CHECK("source bundle v2 counts reused empty blobs on repeat",
             vcs_source_bundle_sharded_import(bundle, root, receiver, &m) ==
                 VCS_SOURCE_BUNDLE_OK &&
             m.manifest_reused && !m.new_blobs && m.reused_blobs == (mixed ? 3u : 1u) &&
             m.reused_bytes == (mixed ? 3u : 0u));
    return failures;
}

static int tsb_empty_shards(const char *source, bool mixed)
{
    int failures = 0;
    char receiver[1024], destination[1024];
    test_make_tmpdir(receiver, sizeof(receiver), "vcs_core", "empty-receiver");
    test_make_tmpdir(destination, sizeof(destination), "vcs_core", "empty-checkout");
    struct vcs_manifest tree;
    vcs_manifest_init(&tree);
    uint8_t empty[32], data[32], root[32], *wire = NULL;
    size_t len = 0;
    bool ready = vcs_object_put(source, (const uint8_t *)"", 0, VCS_TAG_BLOB, empty) &&
        vcs_manifest_add(&tree, "empty.bin", 0100644u, 0, empty);
    if (ready && !mixed)
        failures += tsb_invalid_empty_blob(&tree, receiver);
    /* The two src/ paths share shard 123. empty.bin is alone in shard 109. */
    if (mixed)
        ready = ready && vcs_object_put(source, (const uint8_t *)"abc", 3,
                                        VCS_TAG_BLOB, data) &&
            vcs_manifest_add(&tree, "src/data.c", 0100644u, 3, data) &&
            vcs_manifest_add(&tree, "src/empty-562.h", 0100644u, 0, empty);
    struct vcs_source_bundle_sharded bundle = {0};
    ready = ready && vcs_manifest_tree_hash(&tree, root) &&
        vcs_manifest_serialize(&tree, &wire, &len) &&
        vcs_object_put_addressed(source, root, wire, len) &&
        vcs_source_bundle_sharded_create(source, root, &bundle) == VCS_SOURCE_BUNDLE_OK;
    VC_CHECK("source bundle v2 builds the empty file fixture", ready);
    if (ready) {
        failures += tsb_empty_imports(&bundle, root, receiver, mixed);
        failures += tsb_empty_replay(&bundle, root, receiver, destination, mixed);
    }
    vcs_source_bundle_sharded_free(&bundle);
    vcs_manifest_free(&tree);
    free(wire);
    test_rm_rf_recursive(destination);
    test_rm_rf_recursive(receiver);
    return failures;
}

static int tsb_sharded_import(struct tsb_ctx *ctx)
{
    int failures = 0;
    struct vcs_source_bundle_sharded *bundle = &ctx->first_sharded;
    zcl_alloc_fault_fail_next("vcs.source_shard.links");
    enum vcs_source_bundle_result result = vcs_source_bundle_sharded_import(
        bundle, ctx->first_root, ctx->sharded_consumer, NULL);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    VC_CHECK("source bundle v2 allocation failure leaves receiver untouched",
             fired && result == VCS_SOURCE_BUNDLE_ERR_ALLOC &&
             !vcs_object_store_initialized(ctx->sharded_consumer));
    bool refused = false;
    if (bundle->shard_count > 1) {
        struct vcs_source_bundle_shard *last = &bundle->shards[bundle->shard_count - 1];
        if (last->wire && last->wire_len) {
            last->wire[last->wire_len - 1] ^= 1u;
            refused = vcs_source_bundle_sharded_import(
                bundle, ctx->first_root, ctx->sharded_consumer, NULL) != VCS_SOURCE_BUNDLE_OK;
            last->wire[last->wire_len - 1] ^= 1u;
        }
    }
    VC_CHECK("source bundle v2 corrupt last shard prevents earlier writes",
             refused && !vcs_object_store_initialized(ctx->sharded_consumer));
    struct vcs_source_bundle_metrics sharded_imported;
    VC_CHECK("source bundle v2 verifies fully before CAS import",
             vcs_source_bundle_sharded_import(
                 &ctx->first_sharded, ctx->first_root, ctx->sharded_consumer,
                 &sharded_imported) == VCS_SOURCE_BUNDLE_OK &&
             sharded_imported.new_blobs == 4 &&
             sharded_imported.reused_blobs == 0);
    return failures;
}

/* The three paths in shard 11 straddle a path in shard 143. Use distinct
 * existing blobs so a reversed chain or a skipped entry cannot verify. */
static bool tsb_order_fixture(struct tsb_ctx *ctx, uint8_t root[32],
                              struct vcs_source_bundle_sharded *bundle)
{
    static const char *const paths[] = {
        "src/p006.c", "src/p007.c", "src/p017.c", "src/p088.c"
    };
    struct vcs_manifest source, ordered;
    if (!vcs_tree_load(ctx->sharded_consumer, ctx->first_root, &source))
        return false;
    vcs_manifest_init(&ordered);
    bool ok = source.count == sizeof(paths) / sizeof(paths[0]);
    for (size_t i = 0; ok && i < source.count; ++i) {
        const struct vcs_entry *entry = &source.entries[i];
        ok = vcs_manifest_add(&ordered, paths[i], entry->mode,
                              entry->size, entry->blob);
    }
    uint8_t *wire = NULL;
    size_t len = 0;
    ok = ok && vcs_manifest_tree_hash(&ordered, root) &&
         vcs_manifest_serialize(&ordered, &wire, &len) &&
         vcs_object_put_addressed(ctx->sharded_consumer, root, wire, len) &&
         vcs_source_bundle_sharded_create(ctx->sharded_consumer, root,
             bundle) == VCS_SOURCE_BUNDLE_OK;
    free(wire);
    vcs_manifest_free(&ordered);
    vcs_manifest_free(&source);
    return ok;
}

static int tsb_order_refusals(struct vcs_source_bundle_sharded *bundle,
                              const uint8_t root[32], const char *store)
{
    int failures = 0;
    struct vcs_source_bundle_shard *last = &bundle->shards[1];
    last->wire[last->wire_len - 1u] ^= 1u;
    VC_CHECK("corrupt final shard refuses before admitting earlier blobs",
        vcs_source_bundle_sharded_import(bundle, root, store, NULL) ==
            VCS_SOURCE_BUNDLE_ERR_CODEC && !vcs_object_store_initialized(store));
    last->wire[last->wire_len - 1u] ^= 1u;
    zcl_alloc_fault_fail_next("vcs.source_shard.links");
    enum vcs_source_bundle_result result =
        vcs_source_bundle_sharded_import(bundle, root, store, NULL);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    VC_CHECK("shard order allocation failure refuses before opening the store",
        fired && result == VCS_SOURCE_BUNDLE_ERR_ALLOC &&
        !vcs_object_store_initialized(store));
    return failures;
}

static int tsb_sharded_order(struct tsb_ctx *ctx)
{
    int failures = 0;
    uint8_t root[32];
    struct vcs_source_bundle_sharded bundle = {0};
    bool ready = tsb_order_fixture(ctx, root, &bundle) &&
        bundle.shard_count == 2 && bundle.shards[0].index == 11 &&
        bundle.shards[1].index == 143 && bundle.shards[1].wire &&
        bundle.shards[1].wire_len > VCS_SOURCE_BUNDLE_SHARD_HEADER_BYTES;
    VC_CHECK("interleaved manifest paths share one shard", ready);
    if (ready) {
        char store[512];
        test_make_tmpdir(store, sizeof(store), "vcs_core", "shard-order");
        failures += tsb_order_refusals(&bundle, root, store);
        struct vcs_source_bundle_shard swap = bundle.shards[0];
        bundle.shards[0] = bundle.shards[1];
        bundle.shards[1] = swap;
        struct vcs_source_bundle_metrics metrics;
        VC_CHECK("shuffled shards import blobs in canonical manifest order",
            vcs_source_bundle_sharded_import(&bundle, root, store, &metrics) ==
                VCS_SOURCE_BUNDLE_OK && metrics.new_blobs == 4 &&
            metrics.new_bytes == ctx->created.source_bytes);
        VC_CHECK("replaying a shuffled bundle reuses the exact tree",
            vcs_source_bundle_sharded_import(&bundle, root, store, &metrics) ==
                VCS_SOURCE_BUNDLE_OK && metrics.manifest_reused &&
            metrics.reused_blobs == 4 && metrics.reused_bytes == ctx->created.source_bytes);
        test_rm_rf_recursive(store);
    }
    vcs_source_bundle_sharded_free(&bundle);
    return failures;
}

/* Builds ctx->lane_wire/lane_pubkey (a sealed PROVEN lane receipt over
 * ctx->first_root). No VC_CHECK of its own: later phases prove the receipt
 * is usable by using it. */
static void tsb_seal_lane_receipt(struct tsb_ctx *ctx)
{
    ctx->lane = (struct vcs_zcode_lane_receipt_v1){
        .schema_version = VCS_ZCODE_DEV_VERSION,
        .lane = VCS_ZCODE_LANE_PROVEN,
        .created_unix = 1,
    };
    memcpy(ctx->lane.source_root, ctx->first_root, 32);
    memset(ctx->lane.task_root, 0x11, 32);
    memset(ctx->lane.candidate_root, 0x22, 32);
    memset(ctx->lane.proof_policy_root, 0x33, 32);
    memset(ctx->lane.proof_set_root, 0x44, 32);
    memset(ctx->lane.prior_receipt_root, 0x55, 32);
    uint8_t lane_seed[32], lane_secret[32];
    memset(lane_seed, 0x66, sizeof(lane_seed));
    ed25519_keypair(ctx->lane_pubkey, lane_secret, lane_seed);
    ctx->lane_ok =
        vcs_zcode_lane_receipt_seal(&ctx->lane, lane_secret,
                                    ctx->lane_pubkey) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_lane_receipt_serialize(&ctx->lane, ctx->lane_wire) ==
            VCS_ZCODE_DEV_OK;
    memset(lane_secret, 0, sizeof(lane_secret));
}

static int tsb_unlicensed_and_forged_refusals(struct tsb_ctx *ctx)
{
    int failures = 0;
    uint8_t unlicensed_root[32] = {0};
    bool unlicensed_files =
        vc_write(ctx->unlicensed_source, "LICENSE",
                 "Copyright 2026. All rights reserved.\n") &&
        vc_write(ctx->unlicensed_source, "src/a.c",
                 "int a(void) { return 9; }\n");
    VC_CHECK("source package proprietary-license fixture publishes declared tree",
             unlicensed_files && vc_publish_declared_source_tree(
                 ctx->unlicensed_source, false, unlicensed_root));
    struct vcs_zcode_lane_receipt_v1 unlicensed_lane = ctx->lane;
    memcpy(unlicensed_lane.source_root, unlicensed_root, 32);
    unlicensed_lane.created_unix = 2;
    uint8_t unlicensed_seed[32], unlicensed_secret[32];
    uint8_t unlicensed_pubkey[32],
        unlicensed_lane_wire[VCS_ZCODE_LANE_WIRE_BYTES];
    memset(unlicensed_seed, 0x67, sizeof(unlicensed_seed));
    ed25519_keypair(unlicensed_pubkey, unlicensed_secret, unlicensed_seed);
    bool unlicensed_lane_ok =
        vcs_zcode_lane_receipt_seal(&unlicensed_lane, unlicensed_secret,
                                    unlicensed_pubkey) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_lane_receipt_serialize(&unlicensed_lane,
                                         unlicensed_lane_wire) ==
            VCS_ZCODE_DEV_OK;
    memset(unlicensed_secret, 0, sizeof(unlicensed_secret));
    struct vcs_source_package_transport unlicensed_transport;
    vcs_source_package_transport_init(&unlicensed_transport);
    VC_CHECK("source package creation refuses proprietary LICENSE text",
             unlicensed_lane_ok &&
             !vcs_source_package_transport_build(
                 ctx->unlicensed_source, unlicensed_root, unlicensed_pubkey,
                 unlicensed_lane_wire, sizeof(unlicensed_lane_wire),
                 &unlicensed_transport));
    vcs_source_package_transport_free(&unlicensed_transport);

    uint8_t wrong_signer[32];
    memset(wrong_signer, 0x77, sizeof(wrong_signer));
    struct vcs_source_package_transport unauthorized_transport;
    vcs_source_package_transport_init(&unauthorized_transport);
    VC_CHECK("source package refuses a receipt outside accepted authority",
             !vcs_source_package_transport_build(
                 ctx->source, ctx->first_root, wrong_signer, ctx->lane_wire,
                 sizeof(ctx->lane_wire), &unauthorized_transport));
    vcs_source_package_transport_free(&unauthorized_transport);

    uint8_t refused_lane[VCS_ZCODE_LANE_WIRE_BYTES];
    memcpy(refused_lane, ctx->lane_wire, sizeof(refused_lane));
    refused_lane[sizeof(refused_lane) - 1u] ^= 1u;
    struct vcs_source_package_transport refused_transport;
    vcs_source_package_transport_init(&refused_transport);
    VC_CHECK("source package refuses a forged PROVEN receipt",
             !vcs_source_package_transport_build(
                 ctx->source, ctx->first_root, ctx->lane_pubkey, refused_lane,
                 sizeof(refused_lane), &refused_transport));
    vcs_source_package_transport_free(&refused_transport);
    return failures;
}

static int tsb_transport_build(struct tsb_ctx *ctx)
{
    int failures = 0;
    vcs_source_package_transport_init(&ctx->transport);
    VC_CHECK("source package carries verified tree through content.v2",
             ctx->lane_ok &&
             vcs_source_package_transport_build(
                 ctx->source, ctx->first_root, ctx->lane_pubkey,
                 ctx->lane_wire, sizeof(ctx->lane_wire), &ctx->transport) &&
             ctx->transport.source.shard_count > 0 &&
             ctx->transport.offline_input_count == 5 &&
             ctx->transport.bundle_metrics.file_count == ctx->created.file_count);
    return failures;
}

static int tsb_transport_manifest_check(struct tsb_ctx *ctx)
{
    int failures = 0;
    struct vcs_package_manifest carrier;
    char first_shard_path[VCS_SOURCE_BUNDLE_SHARD_PATH_MAX];
    bool have_shard_path =
        ctx->transport.source.shard_count > 0 &&
        vcs_source_bundle_shard_path(ctx->transport.source.shards[0].index,
                                     first_shard_path,
                                     sizeof(first_shard_path));
    VC_CHECK("source package manifest is canonical sharded carrier",
             vcs_package_manifest_parse(ctx->transport.manifest_wire,
                                        ctx->transport.manifest_wire_len,
                                        &carrier) &&
             carrier.count ==
                 vcs_source_package_transport_file_count(&ctx->transport) &&
             vc_package_has_path(&carrier,
                                 VCS_SOURCE_PACKAGE_MANIFEST_PATH) &&
             have_shard_path &&
             vc_package_has_path(&carrier, first_shard_path) &&
             vc_package_has_path(&carrier, VCS_SOURCE_PACKAGE_LANE_PATH) &&
             vc_package_has_path(&carrier, VCS_SOURCE_PACKAGE_MARKER_PATH) &&
             vc_package_has_path(&carrier,
                                 VCS_SOURCE_PACKAGE_LICENSE_PATH) &&
             vc_package_has_path(&carrier,
                                 "vendor/.cache/openssl-3.0.16.tar.gz"));
    vcs_package_manifest_free(&carrier);
    return failures;
}

static int tsb_transport_recipe_check(struct tsb_ctx *ctx)
{
    int failures = 0;
    struct vcs_package_recipe carrier_recipe;
    uint8_t carrier_recipe_root[32];
    VC_CHECK("source package recipe builds only inert carrier marker",
             vcs_package_recipe_parse(ctx->transport.recipe_wire,
                                      ctx->transport.recipe_wire_len,
                                      &carrier_recipe) ==
                 VCS_PACKAGE_RECIPE_OK &&
             carrier_recipe.sources.count == 1 &&
             strcmp(carrier_recipe.sources.items[0],
                    VCS_SOURCE_PACKAGE_MARKER_PATH) == 0 &&
             vcs_package_recipe_root(&carrier_recipe, carrier_recipe_root) ==
                 VCS_PACKAGE_RECIPE_OK &&
             memcmp(carrier_recipe_root, ctx->transport.recipe_root, 32) ==
                 0);
    vcs_package_recipe_free(&carrier_recipe);
    return failures;
}

static int tsb_transport_build_and_manifest(struct tsb_ctx *ctx)
{
    int failures = tsb_transport_build(ctx);
    failures += tsb_transport_manifest_check(ctx);
    failures += tsb_transport_recipe_check(ctx);
    return failures;
}

static int tsb_carrier_store_admits_and_leaves_incomplete(
    struct tsb_ctx *ctx, struct vcs_package_store **out_carrier_store)
{
    int failures = 0;
    struct vcs_package_store *carrier_store = vcs_package_store_open(
        ctx->package_datadir, UINT64_C(256) * 1024u * 1024u);
    uint8_t admitted_root[32];
    VC_CHECK("source carrier enters the ordinary content.v2 store",
             carrier_store &&
             vcs_package_store_put_manifest(
                 carrier_store, ctx->transport.manifest_wire,
                 ctx->transport.manifest_wire_len, admitted_root) ==
                 VCS_PACKAGE_STORE_OK &&
             memcmp(admitted_root, ctx->transport.package_root, 32) == 0);
    struct vcs_package_store *incomplete_store = vcs_package_store_open(
        ctx->incomplete_datadir, UINT64_C(256) * 1024u * 1024u);
    uint8_t incomplete_root[32];
    VC_CHECK("source carrier interrupted transfer remains incomplete",
             incomplete_store &&
             vcs_package_store_put_manifest(
                 incomplete_store, ctx->transport.manifest_wire,
                 ctx->transport.manifest_wire_len, incomplete_root) ==
                 VCS_PACKAGE_STORE_OK &&
             vcs_source_package_checkout(
                 incomplete_store, incomplete_root, ctx->first_root,
                 ctx->lane_pubkey, ctx->package_workspace,
                 ctx->incomplete_destination, NULL) ==
                 VCS_SOURCE_PACKAGE_CHECKOUT_INCOMPLETE);
    if (incomplete_store) vcs_package_store_close(incomplete_store);
    *out_carrier_store = carrier_store;
    return failures;
}

static int tsb_carrier_chunks_and_hostile_license(
    struct tsb_ctx *ctx, struct vcs_package_store *carrier_store,
    uint8_t proprietary_root[32])
{
    int failures = 0;
    struct vcs_package_manifest stored_carrier;
    bool stored_parsed = vcs_package_manifest_parse(
        ctx->transport.manifest_wire, ctx->transport.manifest_wire_len,
        &stored_carrier);
    bool stored = stored_parsed;
    for (size_t i = 0; stored && i < stored_carrier.count; i++) {
        const struct vcs_package_file *file = &stored_carrier.files[i];
        const uint8_t *bytes = NULL;
        size_t len = 0;
        stored = vc_transport_file(&ctx->transport, file->path, &bytes,
                                   &len) &&
            len == file->size;
        for (uint32_t j = 0; stored && j < file->chunk_count; j++) {
            size_t off = (size_t)j * VCS_PACKAGE_CHUNK_BYTES;
            size_t take = len - off;
            if (take > VCS_PACKAGE_CHUNK_BYTES)
                take = VCS_PACKAGE_CHUNK_BYTES;
            stored = vcs_package_store_put_chunk(
                carrier_store, ctx->transport.package_root, file->path, j,
                bytes + off, take) == VCS_PACKAGE_STORE_OK;
        }
    }
    VC_CHECK("source carrier chunks complete through the ordinary store",
             stored);
    if (stored_parsed) vcs_package_manifest_free(&stored_carrier);

    static const uint8_t proprietary_license[] =
        "Copyright 2026. All rights reserved.\n";
    VC_CHECK("source carrier hostile license fixture enters inert CAS",
             vc_store_transport_with_license(
                 carrier_store, &ctx->transport, proprietary_license,
                 sizeof(proprietary_license) - 1u, proprietary_root));
    return failures;
}

static int tsb_checkout_success_and_refusals(
    struct tsb_ctx *ctx, struct vcs_package_store *carrier_store,
    const uint8_t proprietary_root[32])
{
    int failures = 0;
    VC_CHECK("source carrier checkout independently refuses proprietary text",
             vcs_source_package_checkout(
                 carrier_store, proprietary_root, ctx->first_root,
                 ctx->lane_pubkey, ctx->package_workspace,
                 ctx->refused_destination, NULL) ==
                 VCS_SOURCE_PACKAGE_CHECKOUT_SHAPE);
    struct vcs_source_package_checkout_metrics checkout_metrics;
    /* One full verification pass and one import pass. A separate checkout
     * pre-verification would consume the armed third-pass allocation. */
    zcl_alloc_fault_fail_nth("vcs.source_shard.inflate",
        2u * (unsigned)ctx->transport.source.shard_count + 1u);
    VC_CHECK("source carrier reconstructs source and offline inputs without Git",
             vcs_source_package_checkout(
                 carrier_store, ctx->transport.package_root, ctx->first_root,
                 ctx->lane_pubkey, ctx->package_workspace,
                 ctx->package_destination, &checkout_metrics) ==
                 VCS_SOURCE_PACKAGE_CHECKOUT_OK &&
             checkout_metrics.source.file_count == ctx->created.file_count &&
             checkout_metrics.offline_input_files == 5 &&
             vc_file_matches(ctx->package_destination, "src/a.c",
                             "int a(void) { return 1; }\n") &&
             vc_file_matches(ctx->package_destination,
                             "vendor/.cache/openssl-3.0.16.tar.gz",
                             "openssl") &&
             access(ctx->marker, F_OK) != 0);
    bool unused = zcl_alloc_fault_armed_label() != NULL;
    zcl_alloc_fault_clear();
    VC_CHECK("source checkout performs at most two inflates per shard", unused);
    uint8_t refused_root[32];
    memcpy(refused_root, ctx->first_root, sizeof(refused_root));
    refused_root[0] ^= 1u;
    VC_CHECK("source carrier refuses wrong source authority before checkout",
             vcs_source_package_checkout(
                 carrier_store, ctx->transport.package_root, refused_root,
                 ctx->lane_pubkey, ctx->package_workspace,
                 ctx->refused_destination, NULL) ==
                 VCS_SOURCE_PACKAGE_CHECKOUT_SOURCE);
    return failures;
}

static int tsb_checkout_legacy_sqlite(struct tsb_ctx *ctx,
                                      struct vcs_package_store *store)
{
    int failures = 0;
    char legacy[4096], duplicate[4096];
    uint8_t legacy_root[32] = {0}, duplicate_root[32] = {0};
    test_make_tmpdir(legacy, sizeof(legacy), "vcs_core", "legacy-sqlite");
    test_make_tmpdir(duplicate, sizeof(duplicate), "vcs_core", "duplicate-sqlite");
    VC_CHECK("historical SQLite input keeps its manifest filename",
             vc_store_legacy_sqlite(store, &ctx->transport, false, legacy_root) &&
             vcs_source_package_checkout(store, legacy_root, ctx->first_root,
                 ctx->lane_pubkey, ctx->package_workspace, legacy, NULL) ==
                 VCS_SOURCE_PACKAGE_CHECKOUT_OK &&
             vc_file_matches(legacy, "vendor/.cache/sqlite-amalgamation-3490000.zip", "sqlite") &&
             !vc_file_matches(legacy, "vendor/.cache/sqlite-amalgamation-3510300.zip", "sqlite"));
    VC_CHECK("both SQLite input names are refused",
             vc_store_legacy_sqlite(store, &ctx->transport, true, duplicate_root) &&
             vcs_source_package_checkout(store, duplicate_root, ctx->first_root,
                 ctx->lane_pubkey, ctx->package_workspace, duplicate, NULL) !=
                 VCS_SOURCE_PACKAGE_CHECKOUT_OK);
    test_rm_rf(legacy);
    test_rm_rf(duplicate);
    return failures;
}


static int tsb_package_store_and_checkout(struct tsb_ctx *ctx)
{
    int failures = 0;
    struct vcs_package_store *carrier_store = NULL;
    failures += tsb_carrier_store_admits_and_leaves_incomplete(
        ctx, &carrier_store);
    uint8_t proprietary_root[32] = {0};
    failures += tsb_carrier_chunks_and_hostile_license(ctx, carrier_store,
                                                       proprietary_root);
    failures += tsb_checkout_success_and_refusals(ctx, carrier_store,
                                                  proprietary_root);
    failures += tsb_checkout_legacy_sqlite(ctx, carrier_store);
    vcs_package_store_close(carrier_store);
    vcs_source_package_transport_free(&ctx->transport);
    return failures;
}

static int tsb_standalone_package(struct tsb_ctx *ctx)
{
    int failures = 0;
    char offline_cache[4096], held_cache[4096];
    (void)snprintf(offline_cache, sizeof(offline_cache), "%s/vendor/.cache",
                   ctx->source);
    (void)snprintf(held_cache, sizeof(held_cache), "%s/vendor/.cache-held",
                   ctx->source);
    struct vcs_source_package_transport standalone_transport;
    vcs_source_package_transport_init(&standalone_transport);
    bool cache_held = rename(offline_cache, held_cache) == 0;
    bool standalone_ok =
        cache_held &&
        vcs_source_package_transport_build(
            ctx->source, ctx->first_root, ctx->lane_pubkey, ctx->lane_wire,
            sizeof(ctx->lane_wire), &standalone_transport) &&
        standalone_transport.offline_input_count == 0;
    bool cache_restored =
        cache_held && rename(held_cache, offline_cache) == 0;
    VC_CHECK("standalone source package uses its declared package DAG",
             standalone_ok && cache_restored);
    vcs_source_package_transport_free(&standalone_transport);
    return failures;
}

static int tsb_bundle_root_and_truncation_refusals(struct tsb_ctx *ctx)
{
    int failures = 0;
    uint8_t wrong_root[32];
    memcpy(wrong_root, ctx->first_root, sizeof(wrong_root));
    wrong_root[0] ^= 1u;
    VC_CHECK("source bundle wrong immutable root refused",
             vcs_source_bundle_verify(ctx->first_wire, ctx->first_wire_len,
                                      wrong_root, NULL) ==
                 VCS_SOURCE_BUNDLE_ERR_ROOT);
    VC_CHECK("source bundle interrupted wire refused before CAS writes",
             ctx->first_wire && ctx->first_wire_len > 0 &&
             vcs_source_bundle_import(ctx->first_wire,
                                      ctx->first_wire_len - 1u,
                                      ctx->first_root, ctx->consumer,
                                      NULL) != VCS_SOURCE_BUNDLE_OK &&
             !vcs_object_store_initialized(ctx->consumer));
    return failures;
}

static int tsb_corrupt_bytes_and_retry(struct tsb_ctx *ctx)
{
    int failures = 0;
    uint8_t *corrupt_wire = ctx->first_wire && ctx->first_wire_len > 0
        ? malloc(ctx->first_wire_len) : NULL;
    VC_CHECK("source bundle corruption fixture allocated",
             corrupt_wire != NULL);
    if (corrupt_wire) {
        memcpy(corrupt_wire, ctx->first_wire, ctx->first_wire_len);
        corrupt_wire[ctx->first_wire_len - 1u] ^= 0x80u;
        VC_CHECK("source bundle corrupt compressed bytes refused",
                 vcs_source_bundle_verify(corrupt_wire, ctx->first_wire_len,
                                          ctx->first_root, NULL) !=
                     VCS_SOURCE_BUNDLE_OK);
    }
    free(corrupt_wire);

    struct vcs_source_bundle_metrics imported;
    VC_CHECK("source bundle complete retry imports verified CAS",
             vcs_source_bundle_import(ctx->first_wire, ctx->first_wire_len,
                                      ctx->first_root, ctx->consumer,
                                      &imported) == VCS_SOURCE_BUNDLE_OK &&
             imported.new_blobs == 4 && imported.reused_blobs == 0 &&
             !imported.repaired && access(ctx->marker, F_OK) != 0);
    return failures;
}

static int tsb_materialize_and_compare(struct tsb_ctx *ctx)
{
    int failures = 0;
    VC_CHECK("source bundle materializes without Git",
             vcs_tree_materialize(ctx->consumer, ctx->first_root,
                                  ctx->materialized,
                                  VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0) ==
                 VCS_OK);
    size_t source_len = 0, materialized_len = 0;
    char *source_a = vc_read(ctx->source, "src/a.c", &source_len);
    char *materialized_a =
        vc_read(ctx->materialized, "src/a.c", &materialized_len);
    VC_CHECK("source bundle reconstructed bytes match",
             source_a && materialized_a && source_len == materialized_len &&
             memcmp(source_a, materialized_a, source_len) == 0);
    free(materialized_a);
    free(source_a);
    return failures;
}

#if defined(_WIN32)
/* POSIX permission bits have no Windows round-trip authority; the mode
 * stability below is a POSIX-only claim. */
static int tsb_materialize_mode_roundtrip(struct tsb_ctx *ctx)
{
    (void)ctx;
    return 0;
}
#else
static bool tsb_mode_is(const char *dir, const char *rel, mode_t want)
{
    char full[4096];
    struct stat st;
    (void)snprintf(full, sizeof(full), "%s/%s", dir, rel);
    return stat(full, &st) == 0 && S_ISREG(st.st_mode) &&
           (st.st_mode & 0777u) == want;
}

/* A materialized tree must re-capture to its declared root even when the
 * materializing process runs under a restrictive umask: open() filters
 * the manifest mode through the umask, so materialize restores the exact
 * bits explicitly. A mode-only drift otherwise surfaces downstream as a
 * phantom out-of-scope change on a byte-identical tree. */
static int tsb_materialize_mode_roundtrip(struct tsb_ctx *ctx)
{
    int failures = 0;
    char dir[512];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "bundle-modes");
    mode_t saved = umask(0077);
    int rc = vcs_tree_materialize(ctx->consumer, ctx->first_root, dir,
                                  VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0);
    (void)umask(saved);
    VC_CHECK("source bundle materializes under restrictive umask",
             rc == VCS_OK);
    VC_CHECK("source bundle materialized modes match manifest",
             tsb_mode_is(dir, "LICENSE", 0644) &&
             tsb_mode_is(dir, "src/a.c", 0644) &&
             tsb_mode_is(dir, "run.sh", 0755));
    uint8_t recaptured[32];
    VC_CHECK("source bundle materialized tree re-captures declared root",
             vcs_tree_capture_path(dir, recaptured) == VCS_OK &&
             memcmp(recaptured, ctx->first_root,
                    sizeof(ctx->first_root)) == 0);
    test_rm_rf_recursive(dir);
    return failures;
}
#endif


#if !defined(_WIN32)
typedef int (*vcm_call)(const char *, const uint8_t *, const char *, uint64_t, uint32_t);
static void vcm_reset(void)
{
    vcm_flushes = vcm_closes = 0;
    vcm_fail_flush = vcm_fail_close = vcm_fail_write = false;
}
static int tsb_materialize_observed(struct tsb_ctx *ctx, vcm_call call, bool durable)
{
    int failures = 0; char dir[512];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "materialize-observed");
    vcm_reset();
    vcm_fail_flush = !durable; /* Disposable succeeds even when a flush would fail. */
    mode_t saved = umask(0077);
    int rc = call(ctx->consumer, ctx->first_root, dir,
                  VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0);
    (void)umask(saved);
    VC_CHECK("materialization succeeds and closes every file", rc == VCS_OK && vcm_closes == 4);
    VC_CHECK("only durable materialization flushes files",
             vcm_flushes == (durable ? 4u : 0u));
    VC_CHECK("disposable and durable preserve exact modes",
             tsb_mode_is(dir, "LICENSE", 0644) && tsb_mode_is(dir, "src/a.c", 0644) &&
             tsb_mode_is(dir, "run.sh", 0755));
    uint8_t root[32];
    VC_CHECK("materialization preserves exact tree",
             vcs_tree_capture_path(dir, root) == VCS_OK && !memcmp(root, ctx->first_root, 32));
    test_rm_rf_recursive(dir); vcm_reset(); return failures;
}
static bool vcm_package_identity(const char *dir, uint8_t package[32], uint8_t recipe[32])
{
    struct vcs_package_prepared p; vcs_package_prepared_init(&p);
    bool config = false; char why[256];
    bool ok = vcs_package_scan_layout(dir, &p, &config, why, sizeof(why)) == VCS_PACKAGE_PREPARE_OK &&
        vcs_package_manifest_root(&p.manifest, package) &&
        vcs_package_recipe_root(&p.recipe, recipe) == VCS_PACKAGE_RECIPE_OK;
    vcs_package_prepared_free(&p); return ok;
}
static int tsb_disposable_public(struct tsb_ctx *ctx, vcm_call call)
{
    int failures = 0; char dir[512]; uint8_t root[32], a[32], b[32], ar[32], br[32];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "materialize-public");
    VC_CHECK("public disposable API materializes exact verified tree",
        call(ctx->consumer, ctx->first_root, dir,
            VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0) == VCS_OK &&
        vcs_tree_capture_path(dir, root) == VCS_OK && !memcmp(root, ctx->first_root, 32));
    VC_CHECK("package and recipe identity match durable output",
        vcm_package_identity(ctx->materialized, a, ar) && vcm_package_identity(dir, b, br) &&
        !memcmp(a, b, 32) && !memcmp(ar, br, 32));
    VC_CHECK("existing files cannot be overwritten",
        call(ctx->consumer, ctx->first_root, dir,
            VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0) != VCS_OK);
    VC_CHECK("refused overwrite preserves existing bytes and modes",
        vcs_tree_capture_path(dir, root) == VCS_OK && !memcmp(root, ctx->first_root, 32));
    test_rm_rf_recursive(dir); return failures;
}
static int tsb_materialize_io_failure(struct tsb_ctx *ctx, vcm_call call, bool durable, unsigned failure)
{
    int failures = 0; char dir[512], file[1024];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "materialize-io");
    vcm_reset();
    vcm_fail_flush = failure == 0; vcm_fail_close = failure == 1; vcm_fail_write = failure == 2;
    int rc = call(ctx->consumer, ctx->first_root,
        dir, VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0);
    (void)snprintf(file, sizeof(file), "%s/LICENSE", dir);
    VC_CHECK("write flush or close error refuses and removes failed file",
        rc == VCS_ERR && vcm_closes == 1 && access(file, F_OK) != 0);
    VC_CHECK("failure path flush policy retained",
        vcm_flushes == (durable && failure != 2 ? 1u : 0u));
    vcm_reset(); test_rm_rf_recursive(dir); return failures;
}
static bool tsb_direct_empty(const char *path)
{
    DIR *d = opendir(path);
    if (!d) return false;
    bool empty = true; struct dirent *entry;
    errno = 0;
    while ((entry = readdir(d))) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) { empty = false; break; }
    }
    if (errno) empty = false;
    return closedir(d) == 0 && empty;
}
static int tsb_materialize_budget(struct tsb_ctx *ctx, vcm_call call)
{
    int failures = 0; char dir[512];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "materialize-budget");
    VC_CHECK("byte ceiling refuses before creating first oversized file",
        call(ctx->consumer, ctx->first_root, dir, 1, 0) != VCS_OK &&
        tsb_direct_empty(dir));
    test_rm_rf_recursive(dir); return failures;
}
static int tsb_direct_identity(struct tsb_ctx *ctx)
{
    int failures = 0; char dir[512], cas[1024]; uint8_t root[32], a[32], b[32], ar[32], br[32];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "bundle-direct");
    struct vcs_source_bundle_metrics metrics;
    mode_t saved = umask(0077);
    vcm_reset();
    int rc = vcm_bundle_direct(ctx->first_wire, ctx->first_wire_len, ctx->first_root, dir, &metrics);
    (void)umask(saved);
    VC_CHECK("direct verified bundle writes and closes files without flushing",
        rc == VCS_SOURCE_BUNDLE_OK && vcm_flushes == 0 && vcm_closes == 4);
    VC_CHECK("direct bundle preserves declared modes under restrictive umask",
        tsb_mode_is(dir, "LICENSE", 0644) && tsb_mode_is(dir, "src/a.c", 0644) && tsb_mode_is(dir, "run.sh", 0755));
    snprintf(cas, sizeof(cas), "%s/.zvcs", dir);
    VC_CHECK("direct bundle creates no CAS and reports no CAS admissions",
        access(cas, F_OK) != 0 && errno == ENOENT && metrics.new_blobs == 0 && metrics.reused_blobs == 0);
    VC_CHECK("direct source re-captures the exact tree",
        vcs_tree_capture_path(dir, root) == VCS_OK && !memcmp(root, ctx->first_root, 32));
    VC_CHECK("direct package and recipe match durable source",
        vcm_package_identity(ctx->materialized, a, ar) && vcm_package_identity(dir, b, br) &&
        !memcmp(a, b, 32) && !memcmp(ar, br, 32));
    VC_CHECK("direct public API refuses existing output without overwriting",
        vcs_source_bundle_materialize_disposable(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, dir, NULL) == VCS_SOURCE_BUNDLE_ERR_OUTPUT);
    test_rm_rf_recursive(dir); return failures;
}
static int tsb_direct_public(struct tsb_ctx *ctx)
{
    int failures = 0; char dir[512]; uint8_t root[32];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "bundle-direct-public");
    VC_CHECK("public direct API reconstructs the same source without import",
        vcs_source_bundle_materialize_disposable(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, dir, NULL) == VCS_SOURCE_BUNDLE_OK &&
        vcs_tree_capture_path(dir, root) == VCS_OK && !memcmp(root, ctx->first_root, 32));
    test_rm_rf_recursive(dir); return failures;
}
static int tsb_direct_io(struct tsb_ctx *ctx, bool close_failure)
{
    int failures = 0; char dir[512], file[1024];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "bundle-direct-io");
    vcm_reset(); vcm_fail_close = close_failure; vcm_fail_write = !close_failure;
    int rc = vcm_bundle_direct(ctx->first_wire, ctx->first_wire_len, ctx->first_root, dir, NULL);
    snprintf(file, sizeof(file), "%s/LICENSE", dir);
    VC_CHECK("direct output write/close failure is not success and removes failed file",
        rc == VCS_SOURCE_BUNDLE_ERR_OUTPUT && vcm_flushes == 0 && vcm_closes == 1 && access(file, F_OK) != 0);
    vcm_reset(); test_rm_rf_recursive(dir); return failures;
}
static int tsb_direct_refusals(struct tsb_ctx *ctx)
{
    int failures = 0; char dir[512]; uint8_t wrong[32];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "bundle-direct-refuse");
    memcpy(wrong, ctx->first_root, 32); wrong[0] ^= 1;
    VC_CHECK("wrong bundle root refuses before any output",
        vcs_source_bundle_materialize_disposable(ctx->first_wire, ctx->first_wire_len,
            wrong, dir, NULL) == VCS_SOURCE_BUNDLE_ERR_ROOT && tsb_direct_empty(dir));
    VC_CHECK("truncated bundle refuses before any output",
        vcs_source_bundle_materialize_disposable(ctx->first_wire, ctx->first_wire_len - 1,
            ctx->first_root, dir, NULL) != VCS_SOURCE_BUNDLE_OK && tsb_direct_empty(dir));
    VC_CHECK("nonprivate destination refuses before output", chmod(dir, 0755) == 0 &&
        vcs_source_bundle_materialize_disposable(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, dir, NULL) == VCS_SOURCE_BUNDLE_ERR_OUTPUT && tsb_direct_empty(dir));
    VC_CHECK("restore private fixture", chmod(dir, 0700) == 0);
    test_rm_rf_recursive(dir); return failures;
}
struct tsbv_state {
    const char *source;
    size_t calls;
    uint64_t bytes;
    bool valid, refuse;
};

static bool tsbv_visit(void *context, const struct vcs_entry *entry,
                       const uint8_t *bytes, size_t length)
{
    struct tsbv_state *state = context;
    ++state->calls;
    state->bytes += length;
    uint8_t hash[32];
    vcs_sha3_tag(VCS_TAG_BLOB, bytes, length, hash);
    size_t original_len = 0;
    char *original = vc_read(state->source, entry->path, &original_len);
    bool same = original && original_len == length &&
        memcmp(original, bytes, length) == 0;
    state->valid = state->valid && same && length == entry->size &&
        memcmp(hash, entry->blob, sizeof(hash)) == 0;
    free(original);
    return !state->refuse;
}

struct tsbc_state { struct tsbv_state visit; size_t calls; };
static bool tsbc_consume(void *context, const struct vcs_manifest *manifest,
                         const uint8_t *bytes, size_t length)
{
    struct tsbc_state *state = context; size_t at = 0; ++state->calls;
    for (size_t i = 0; i < manifest->count; ++i) {
        const struct vcs_entry *entry = &manifest->entries[i];
        if (entry->size > length - at || !tsbv_visit(&state->visit, entry, bytes + at, (size_t)entry->size)) return false;
        at += (size_t)entry->size;
    }
    return at == length;
}

static int tsbv_controls(struct tsb_ctx *ctx)
{
    int failures = 0;
    struct tsbv_state state = {.source = ctx->source, .valid = true};
    struct vcs_source_bundle_metrics metrics;
    uint8_t wrong[32]; memcpy(wrong, ctx->first_root, sizeof(wrong)); wrong[0] ^= 1;
    struct tsbc_state batch = {.visit = {.source = ctx->source, .valid = true}};
    VC_CHECK("consumer wrong root has zero callbacks",
        vcs_source_bundle_consume_verified(ctx->first_wire, ctx->first_wire_len,
            wrong, tsbc_consume, &batch, NULL) == VCS_SOURCE_BUNDLE_ERR_ROOT && batch.calls == 0);
    VC_CHECK("consumer receives all exact authenticated files once",
        vcs_source_bundle_consume_verified(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, tsbc_consume, &batch, NULL) == VCS_SOURCE_BUNDLE_OK && batch.calls == 1 &&
        batch.visit.valid && batch.visit.calls == ctx->created.file_count && batch.visit.bytes == ctx->created.source_bytes);
    batch = (struct tsbc_state){.visit = {.source = ctx->source, .valid = true, .refuse = true}};
    VC_CHECK("consumer refusal is reported once",
        vcs_source_bundle_consume_verified(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, tsbc_consume, &batch, NULL) == VCS_SOURCE_BUNDLE_ERR_OUTPUT && batch.calls == 1);
    VC_CHECK("visitor wrong root has zero callbacks",
        vcs_source_bundle_visit_verified(ctx->first_wire, ctx->first_wire_len,
            wrong, tsbv_visit, &state, &metrics) == VCS_SOURCE_BUNDLE_ERR_ROOT && state.calls == 0);
    VC_CHECK("visitor truncated wire has zero callbacks",
        vcs_source_bundle_visit_verified(ctx->first_wire, ctx->first_wire_len - 1,
            ctx->first_root, tsbv_visit, &state, NULL) != VCS_SOURCE_BUNDLE_OK && state.calls == 0);
    VC_CHECK("visitor required",
        vcs_source_bundle_visit_verified(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, NULL, NULL, &metrics) == VCS_SOURCE_BUNDLE_ERR_NULL);
    state.refuse = true;
    VC_CHECK("visitor refusal stops after first callback",
        vcs_source_bundle_visit_verified(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, tsbv_visit, &state, &metrics) == VCS_SOURCE_BUNDLE_ERR_OUTPUT &&
        state.calls == 1 && state.valid);
    VC_CHECK("verify succeeds after visitor refusal",
        vcs_source_bundle_verify(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, NULL) == VCS_SOURCE_BUNDLE_OK);
    state = (struct tsbv_state){.source = ctx->source, .valid = true};
    VC_CHECK("visitor returns every exact authenticated file",
        vcs_source_bundle_visit_verified(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, tsbv_visit, &state, &metrics) == VCS_SOURCE_BUNDLE_OK &&
        state.valid && state.calls == ctx->created.file_count &&
        state.bytes == ctx->created.source_bytes);
    return failures;
}

static int tsbv_late_corruption(struct tsb_ctx *ctx)
{
    int failures = 0;
    struct source_bundle_decoded decoded;
    enum vcs_source_bundle_result parsed = source_bundle_decode(ctx->first_wire,
        ctx->first_wire_len, ctx->first_root, &decoded, NULL);
    bool ready = parsed == VCS_SOURCE_BUNDLE_OK && decoded.manifest.count > 1;
    if (ready) ready = decoded.manifest.entries[decoded.manifest.count - 1].size > 0;
    VC_CHECK("late visitor corruption fixture has preceding valid blobs", ready);
    if (!ready) { source_bundle_decoded_free(&decoded); return failures; }
    decoded.payload[decoded.payload_len - 1] ^= 1;
    uLongf compressed = compressBound((uLong)decoded.payload_len);
    uint8_t *wire = malloc(VCS_SOURCE_BUNDLE_HEADER_BYTES + compressed);
    bool ok = wire != NULL;
    if (ok) {
        memcpy(wire, ctx->first_wire, VCS_SOURCE_BUNDLE_HEADER_BYTES);
        ok = compress2(wire + VCS_SOURCE_BUNDLE_HEADER_BYTES, &compressed,
            decoded.payload, (uLong)decoded.payload_len, Z_BEST_COMPRESSION) == Z_OK;
        vcs_wr_u64le(wire + 60, compressed);
    }
    struct tsbv_state state = {.source = ctx->source, .valid = true};
    struct tsbc_state batch = {.visit = {.source = ctx->source, .valid = true}};
    VC_CHECK("late blob corruption refuses before consumer", ok &&
        vcs_source_bundle_consume_verified(wire, VCS_SOURCE_BUNDLE_HEADER_BYTES + compressed,
            ctx->first_root, tsbc_consume, &batch, NULL) == VCS_SOURCE_BUNDLE_ERR_BLOB && batch.calls == 0);
    VC_CHECK("late blob corruption refuses before ANY visitor callback", ok &&
        vcs_source_bundle_visit_verified(wire, VCS_SOURCE_BUNDLE_HEADER_BYTES + compressed,
            ctx->first_root, tsbv_visit, &state, NULL) == VCS_SOURCE_BUNDLE_ERR_BLOB && state.calls == 0);
    free(wire); source_bundle_decoded_free(&decoded);
    VC_CHECK("verify succeeds after late blob refusal",
        vcs_source_bundle_verify(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, NULL) == VCS_SOURCE_BUNDLE_OK);
    return failures;
}

/* Recompress valid transport with one bad blob: proves hash validation, not
 * merely zlib rejection. Production decode and output path remain actual. */
static int tsb_direct_bad_blob(struct tsb_ctx *ctx)
{
    int failures = 0; char dir[512];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "bundle-direct-blob");
    struct source_bundle_decoded decoded;
    enum vcs_source_bundle_result parsed = source_bundle_decode(ctx->first_wire,
        ctx->first_wire_len, ctx->first_root, &decoded, NULL);
    VC_CHECK("corruption fixture decodes", parsed == VCS_SOURCE_BUNDLE_OK);
    if (parsed != VCS_SOURCE_BUNDLE_OK) { test_rm_rf_recursive(dir); return failures; }
    if (decoded.payload_len <= decoded.manifest_len) {
        source_bundle_decoded_free(&decoded); test_rm_rf_recursive(dir); return failures + 1;
    }
    decoded.payload[decoded.manifest_len] ^= 1;
    uLongf compressed = compressBound((uLong)decoded.payload_len);
    uint8_t *wire = malloc(VCS_SOURCE_BUNDLE_HEADER_BYTES + compressed);
    bool ok = wire != NULL;
    if (ok) {
        memcpy(wire, ctx->first_wire, VCS_SOURCE_BUNDLE_HEADER_BYTES);
        ok = compress2(wire + VCS_SOURCE_BUNDLE_HEADER_BYTES, &compressed,
            decoded.payload, (uLong)decoded.payload_len, Z_BEST_COMPRESSION) == Z_OK;
        vcs_wr_u64le(wire + 60, compressed);
    }
    VC_CHECK("bad blob refuses before output despite valid compression", ok &&
        vcs_source_bundle_materialize_disposable(wire, VCS_SOURCE_BUNDLE_HEADER_BYTES + compressed,
            ctx->first_root, dir, NULL) == VCS_SOURCE_BUNDLE_ERR_BLOB && tsb_direct_empty(dir));
    free(wire); source_bundle_decoded_free(&decoded); test_rm_rf_recursive(dir); return failures;
}
static int tsb_materialize_noescape(struct tsb_ctx *ctx, bool leaf)
{
    int failures = 0;
    char dir[512], dest[1024], outside[1024], sub[1024], file[1024];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "materialize-nofollow");
    snprintf(dest, sizeof(dest), "%s/dest", dir);
    snprintf(outside, sizeof(outside), "%s/outside", dir);
    snprintf(sub, sizeof(sub), "%s/dest/src", dir);
    snprintf(file, sizeof(file), "%s/dest/src/a.c", dir);
    bool ready = mkdir(dest, 0700) == 0 && mkdir(outside, 0700) == 0;
    if (ready && leaf)
        ready = mkdir(sub, 0700) == 0 && symlink("../../outside/target", file) == 0;
    else if (ready)
        ready = symlink("../outside", sub) == 0;
    VC_CHECK("materialize symlink fixture staged", ready);
    if (ready) {
        int rc = vcs_tree_materialize(ctx->consumer, ctx->first_root, dest,
                                       VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0);
        VC_CHECK("materialize refuses symlink", rc != VCS_OK);
        VC_CHECK("materialize leaves outside directory empty", tsb_direct_empty(outside));
    }
    VC_CHECK("materialize symlink fixture removed", test_rm_rf_recursive(dir) == 0);
    return failures;
}

static int tsb_materialize_root_and_sentinel(struct tsb_ctx *ctx)
{
    int failures = 0;
    char dir[512], dest[1024], outside[1024], sub[1024], file[1024], sentinel[1024], dlink[1024], dlink_slash[1028];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "materialize-sentinel");
    snprintf(dest, sizeof(dest), "%s/dest", dir);
    snprintf(outside, sizeof(outside), "%s/outside", dir);
    snprintf(sub, sizeof(sub), "%s/dest/src", dir);
    snprintf(file, sizeof(file), "%s/dest/src/a.c", dir);
    snprintf(sentinel, sizeof(sentinel), "%s/target", outside);
    snprintf(dlink, sizeof(dlink), "%s/dest-link", dir);
    snprintf(dlink_slash, sizeof(dlink_slash), "%s/", dlink);
    bool ready = mkdir(dest, 0700) == 0 && mkdir(outside, 0700) == 0 && mkdir(sub, 0700) == 0;
    FILE *f = ready ? fopen(sentinel, "wx") : NULL;
    ready = f != NULL && fwrite("untouched", 1, 9, f) == 9;
    if (f && fclose(f) != 0) ready = false;
    ready = ready && symlink("../../outside/target", file) == 0 && symlink("outside", dlink) == 0;
    VC_CHECK("materialize sentinel fixture staged", ready);
    if (ready) {
        VC_CHECK("materialize refuses leaf symlink to existing file",
                 vcs_tree_materialize(ctx->consumer, ctx->first_root, dest,
                                      VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0) != VCS_OK);
        VC_CHECK("materialize refuses trailing-slash root symlink",
                 vcs_tree_materialize(ctx->consumer, ctx->first_root, dlink_slash,
                                      VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0) != VCS_OK);
        size_t len = 0;
        char *bytes = vc_read(outside, "target", &len);
        VC_CHECK("materialize outside sentinel unchanged", bytes && len == 9 && !memcmp(bytes, "untouched", 9));
        free(bytes);
    }
    VC_CHECK("materialize sentinel fixture removed", test_rm_rf_recursive(dir) == 0);
    return failures;
}

static int tsb_direct_noescape(struct tsb_ctx *ctx)
{
    int failures = 0; char dir[512], outside[512], link[1024], sentinel[1024];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "bundle-direct-link");
    test_make_tmpdir(outside, sizeof(outside), "vcs_core", "bundle-direct-outside");
    snprintf(link, sizeof(link), "%s/src", dir);
    snprintf(sentinel, sizeof(sentinel), "%s/a.c", outside);
    FILE *f = fopen(sentinel, "wx");
    bool saved = f != NULL;
    if (f) { saved = fwrite("untouched", 1, 9, f) == 9; if (fclose(f) != 0) saved = false; }
    VC_CHECK("external sentinel and intermediate symlink fixture", saved && symlink(outside, link) == 0);
    VC_CHECK("preexisting intermediate symlink refuses without output",
        vcs_source_bundle_materialize_disposable(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, dir, NULL) == VCS_SOURCE_BUNDLE_ERR_OUTPUT);
    size_t len = 0; char *bytes = vc_read(outside, "a.c", &len);
    VC_CHECK("outside sentinel unchanged", bytes && len == 9 && !memcmp(bytes, "untouched", 9));
    free(bytes);
    VC_CHECK("destination symlink also refuses",
        vcs_source_bundle_materialize_disposable(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, link, NULL) == VCS_SOURCE_BUNDLE_ERR_OUTPUT);
    test_rm_rf_recursive(dir); test_rm_rf_recursive(outside); return failures;
}
/* Build a tiny correctly hashed/encoded transport with a chosen manifest
 * path/type. The negative must reach the maintained path/type guard, not fail
 * merely because its expected root or compression is wrong. */
static bool tsb_direct_wire(const char *path, uint32_t mode,
    uint8_t **wire, size_t *length, uint8_t root[32])
{
    *wire = NULL; *length = 0; memset(root, 0, 32);
    struct vcs_manifest m; vcs_manifest_init(&m);
    uint8_t blob[32], *manifest = NULL, *payload = NULL; size_t size = 0;
    vcs_sha3_tag(VCS_TAG_BLOB, (const uint8_t *)"x", 1, blob);
    bool ok = vcs_manifest_add(&m, path, mode, 1, blob) &&
        vcs_manifest_serialize(&m, &manifest, &size) && vcs_manifest_tree_hash(&m, root);
    if (ok) { payload = malloc(size + 1); ok = payload != NULL; }
    if (!ok) { free(manifest); vcs_manifest_free(&m); return false; }
    memcpy(payload, manifest, size); payload[size] = 'x';
    return source_bundle_finish_create(root, &m, manifest, size, payload, size + 1,
        wire, length, NULL, VCS_SOURCE_BUNDLE_OK) == VCS_SOURCE_BUNDLE_OK;
}
static int tsb_direct_path_control(const char *path, uint32_t mode, bool accepted)
{
    int failures = 0; char dir[512]; uint8_t *wire = NULL, root[32]; size_t length = 0;
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "bundle-direct-path");
    bool made = tsb_direct_wire(path, mode, &wire, &length, root);
    VC_CHECK("path/type control has exact encoded tree identity", made);
    if (made) {
        int rc = vcs_source_bundle_materialize_disposable(wire, length, root, dir, NULL);
        if (accepted) VC_CHECK("well-formed control writes", rc == VCS_SOURCE_BUNDLE_OK);
        else VC_CHECK("escape or nonregular path refuses before any file", rc == VCS_SOURCE_BUNDLE_ERR_WIRE && tsb_direct_empty(dir));
    }
    free(wire); test_rm_rf_recursive(dir); return failures;
}
static int tsb_direct_paths(void)
{
    int failures = tsb_direct_path_control("safe.c", 0100644u, true);
    failures += tsb_direct_path_control("../escape", 0100644u, false);
    failures += tsb_direct_path_control("/absolute", 0100644u, false);
    failures += tsb_direct_path_control("link", 0120777u, false);
    return failures;
}
static int tsb_direct_occupied(struct tsb_ctx *ctx)
{
    int failures = 0; char dir[512];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "bundle-direct-occupied");
    VC_CHECK("occupied output fixture", vc_write(dir, "LICENSE", "occupied"));
    VC_CHECK("nonempty output refuses", vcs_source_bundle_materialize_disposable(
        ctx->first_wire, ctx->first_wire_len, ctx->first_root, dir, NULL) == VCS_SOURCE_BUNDLE_ERR_OUTPUT);
    size_t length = 0; char *bytes = vc_read(dir, "LICENSE", &length);
    VC_CHECK("existing leaf bytes never overwritten", bytes && length == 8 && !memcmp(bytes, "occupied", 8));
    free(bytes); test_rm_rf_recursive(dir); return failures;
}
static int tsb_direct_limits(struct tsb_ctx *ctx)
{
    int failures = 0; char dir[512]; uint8_t wire[VCS_SOURCE_BUNDLE_HEADER_BYTES];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "bundle-direct-limits");
    memcpy(wire, ctx->first_wire, sizeof(wire));
    vcs_wr_u64le(wire + 52, VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES + 1);
    VC_CHECK("oversized decoded payload refuses before allocation/output",
        vcs_source_bundle_materialize_disposable(wire, sizeof(wire), ctx->first_root,
            dir, NULL) == VCS_SOURCE_BUNDLE_ERR_LIMIT && tsb_direct_empty(dir));
    test_rm_rf_recursive(dir); return failures;
}
/* Isolated stores keep fault fixtures from poisoning later bundle controls. */
struct vcr_fixture {
    char store[512], output[512], manifest[1024], blob[1024];
    char manifest_alias[1024], blob_alias[1024], unknown[1024];
};
static bool vcr_path(char out[1024], const char *store, const uint8_t root[32])
{
    char hex[65]; zcl_hex_encode(root, 32, hex);
    int n = snprintf(out, 1024, "%s/.zvcs/objects/%.2s/%s", store, hex, hex + 2);
    return n > 0 && n < 1024;
}
static bool vcr_setup(struct tsb_ctx *ctx, struct vcr_fixture *f)
{
    test_make_tmpdir(f->store, sizeof(f->store), "vcs_core", "recovering-store");
    test_make_tmpdir(f->output, sizeof(f->output), "vcs_core", "recovering-output");
    if (vcs_source_bundle_import(ctx->first_wire, ctx->first_wire_len, ctx->first_root,
            f->store, NULL) != VCS_SOURCE_BUNDLE_OK) return false;
    struct vcs_manifest tree;
    if (!vcs_tree_load_readonly_bounded(f->store, ctx->first_root,
            VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 16384u, &tree)) return false;
    bool ok = tree.count == 4 && vcr_path(f->manifest, f->store, ctx->first_root) &&
        vcr_path(f->blob, f->store, tree.entries[0].blob);
    vcs_manifest_free(&tree);
    /* The bounded store path leaves ample room in these fixture-only buffers. */
    (void)snprintf(f->manifest_alias, sizeof(f->manifest_alias), "%s/.zvcs/objects/tmp/.put.manifest-fixture", f->store);
    (void)snprintf(f->blob_alias, sizeof(f->blob_alias), "%s/.zvcs/objects/tmp/.put.blob-fixture", f->store);
    (void)snprintf(f->unknown, sizeof(f->unknown), "%s/unknown-hardlink", f->store);
    return ok;
}
static bool vcr_absent(const char *path)
{
    struct stat st;
    return lstat(path, &st) != 0 && errno == ENOENT;
}
static bool vcr_links(const char *path, nlink_t count)
{
    struct stat st;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == count;
}
static bool vcr_corrupt(const char *path)
{
    int fd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t byte;
    bool ok = pread(fd, &byte, 1, 0) == 1;
    byte = ok ? (uint8_t)(byte ^ 0xffu) : 0;
    ok = ok && pwrite(fd, &byte, 1, 0) == 1;
    return close(fd) == 0 && ok;
}
static int vcr_legacy(struct tsb_ctx *ctx, struct vcr_fixture *f, vcm_call call)
{
    int failures = 0;
    bool linked = link(f->manifest, f->manifest_alias) == 0 && link(f->blob, f->blob_alias) == 0;
    VC_CHECK("exact manifest and blob staging aliases created", linked);
    if (!linked) return failures;
    VC_CHECK("strict disposable keeps legacy aliases refused and untouched",
        vcs_tree_materialize_readonly_disposable(f->store, ctx->first_root, f->output,
            VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0) != VCS_OK &&
        vcr_links(f->manifest, 2) && vcr_links(f->blob, 2));
    VC_CHECK("recovering materializer retires exact aliases and succeeds",
        call(f->store, ctx->first_root, f->output, VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0) == VCS_OK &&
        vcr_absent(f->manifest_alias) && vcr_absent(f->blob_alias) &&
        vcr_links(f->manifest, 1) && vcr_links(f->blob, 1));
    uint8_t root[32];
    VC_CHECK("recovered materialization preserves full bytes and modes",
        vcs_tree_capture_path(f->output, root) == VCS_OK && !memcmp(root, ctx->first_root, 32));
    return failures;
}
static int vcr_bad(struct tsb_ctx *ctx, struct vcr_fixture *f, vcm_call call, unsigned mode)
{
    int failures = 0;
    bool staged = mode == 1 ? link(f->blob, f->unknown) == 0 :
        vcr_corrupt(mode == 2 ? f->blob : f->manifest);
    VC_CHECK("invalid alias or corrupt canonical object fixture staged", staged);
    if (!staged) return failures;
    VC_CHECK("recovering materializer refuses unknown hardlink or corruption",
        call(f->store, ctx->first_root, f->output, VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0) != VCS_OK);
    if (mode == 1) {
        VC_CHECK("unknown alias is never retired", vcr_links(f->blob, 2) && vcr_links(f->unknown, 2));
    }
    return failures;
}
static int vcr_controls(struct tsb_ctx *ctx)
{
    int failures = 0;
    const vcm_call calls[] = {vcs_tree_materialize, vcs_tree_materialize_disposable};
    for (size_t c = 0; c < sizeof(calls)/sizeof(calls[0]); ++c) {
        for (unsigned mode = 0; mode < 4; ++mode) {
            struct vcr_fixture f = {0};
            bool ready = vcr_setup(ctx, &f);
            VC_CHECK("isolated recovering materializer store", ready);
            if (ready) failures += mode ? vcr_bad(ctx, &f, calls[c], mode) : vcr_legacy(ctx, &f, calls[c]);
            if (f.output[0] && test_rm_rf_recursive(f.output) != 0) ++failures;
            if (f.store[0] && test_rm_rf_recursive(f.store) != 0) ++failures;
        }
    }
    return failures;
}

static int tsb_disposable_controls(struct tsb_ctx *ctx)
{
    int failures = tsb_materialize_observed(ctx, vcm_durable, true);
    failures += tsbv_controls(ctx);
    failures += tsbv_late_corruption(ctx);
    failures += tsb_materialize_observed(ctx, vcm_readonly, true);
    failures += tsb_materialize_observed(ctx, vcm_disposable, false);
    failures += tsb_materialize_observed(ctx, vcm_recovering_disposable, false);
    failures += tsb_disposable_public(ctx, vcs_tree_materialize_disposable);
    failures += vcr_controls(ctx);
    failures += tsb_materialize_budget(ctx, vcs_tree_materialize_disposable);
    failures += tsb_materialize_budget(ctx, vcs_tree_materialize_readonly_disposable);
    failures += tsb_materialize_io_failure(ctx, vcm_durable, true, 0);
    failures += tsb_materialize_io_failure(ctx, vcm_recovering_disposable, false, 1);
    failures += tsb_materialize_io_failure(ctx, vcm_recovering_disposable, false, 2);
    failures += tsb_disposable_public(ctx, vcs_tree_materialize_readonly_disposable);
    failures += tsb_direct_identity(ctx);
    failures += tsb_direct_public(ctx);
    failures += tsb_direct_refusals(ctx);
    failures += tsb_direct_bad_blob(ctx);
    failures += tsb_materialize_noescape(ctx, false);
    failures += tsb_materialize_noescape(ctx, true);
    failures += tsb_materialize_root_and_sentinel(ctx);
    failures += tsb_direct_noescape(ctx);
    failures += tsb_direct_paths();
    failures += tsb_direct_occupied(ctx);
    failures += tsb_direct_limits(ctx);
    failures += tsb_direct_io(ctx, false);
    failures += tsb_direct_io(ctx, true);
    failures += tsb_materialize_io_failure(ctx, vcm_readonly, true, 0);
    failures += tsb_materialize_io_failure(ctx, vcm_readonly, true, 1);
    failures += tsb_materialize_io_failure(ctx, vcm_disposable, false, 1);
    failures += tsb_materialize_io_failure(ctx, vcm_readonly, true, 2);
    failures += tsb_materialize_io_failure(ctx, vcm_disposable, false, 2);
    return failures;
}
#else
static int tsb_disposable_controls(struct tsb_ctx *ctx)
{
    int failures = 0; char dir[512];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "bundle-direct-unsupported");
    VC_CHECK("direct bundle output explicitly refuses on unqualified Windows",
        vcs_source_bundle_materialize_disposable(ctx->first_wire, ctx->first_wire_len,
            ctx->first_root, dir, NULL) == VCS_SOURCE_BUNDLE_ERR_OUTPUT);
    test_rm_rf_recursive(dir);
    puts("SKIP (materializer syscall and POSIX mode controls require POSIX)");
    return failures;
}
#endif
/* Called while the existing fixture's canonical blob is deliberately corrupt,
 * before its existing verified import repair. Never recover it here. */
static int tsb_disposable_corrupt(struct tsb_ctx *ctx)
{
    int failures = 0; char dir[512];
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "materialize-corrupt");
    VC_CHECK("disposable materialization refuses corrupt canonical CAS",
        vcs_tree_materialize_readonly_disposable(ctx->consumer, ctx->first_root, dir,
            VCS_SOURCE_BUNDLE_MAX_SOURCE_BYTES, 0) != VCS_OK);
    test_rm_rf_recursive(dir); return failures;
}

static int tsb_corrupt_object_repair(struct tsb_ctx *ctx)
{
    int failures = 0;
    struct vcs_manifest first_manifest;
    bool loaded = vcs_tree_load(ctx->consumer, ctx->first_root,
                                &first_manifest);
    VC_CHECK("source bundle imported manifest reloads", loaded);
    if (loaded && first_manifest.count > 0) {
        VC_CHECK("source bundle corrupt cache fixture",
                 vc_corrupt_object(ctx->consumer,
                                   first_manifest.entries[0].blob));
        failures += tsb_disposable_corrupt(ctx);
        struct vcs_source_bundle_metrics repaired;
        VC_CHECK("source bundle verified retry repairs exact corrupt blob",
                 vcs_source_bundle_import(ctx->first_wire,
                                          ctx->first_wire_len,
                                          ctx->first_root, ctx->consumer,
                                          &repaired) ==
                     VCS_SOURCE_BUNDLE_OK &&
                 repaired.repaired && repaired.new_blobs == 1 &&
                 repaired.reused_blobs == 3);
        vcs_manifest_free(&first_manifest);
    }
    return failures;
}

static int tsb_successor_fixture_and_capture(struct tsb_ctx *ctx,
                                             uint8_t second_root[32])
{
    int failures = 0;
    VC_CHECK("source bundle successor fixture changed one file",
             vc_write(ctx->source, "src/a.c", "int a(void) { return 2; }\n"));
    uint8_t second_declared_root[32] = {0};
    bool second_declared = vc_publish_declared_source_tree(
        ctx->source, true, second_declared_root);
#if defined(_WIN32)
    if (second_declared)
        memcpy(second_root, second_declared_root, 32);
    else
        memset(second_root, 0, 32);
    VC_CHECK("source bundle successor publishes changed declared tree",
             second_declared &&
             memcmp(second_root, ctx->first_root, 32) != 0);
#else
    VC_CHECK("source bundle successor capture equals changed declaration",
             second_declared &&
             vcs_tree_capture_path(ctx->source, second_root) == VCS_OK &&
             memcmp(second_root, second_declared_root, 32) == 0 &&
             memcmp(second_root, ctx->first_root, 32) != 0);
#endif
    return failures;
}

static int tsb_successor_bundle_and_shard_diff(
    struct tsb_ctx *ctx, const uint8_t second_root[32],
    struct vcs_source_bundle_sharded *second_sharded, uint8_t **second_wire,
    size_t *second_wire_len)
{
    int failures = 0;
    VC_CHECK("source bundle successor creates transport",
             vcs_source_bundle_create(ctx->source, second_root, second_wire,
                                      second_wire_len, NULL) ==
                 VCS_SOURCE_BUNDLE_OK);
    vcs_source_bundle_sharded_init(second_sharded);
    VC_CHECK("source bundle v2 successor creates transport",
             vcs_source_bundle_sharded_create(
                 ctx->source, second_root, second_sharded) ==
                 VCS_SOURCE_BUNDLE_OK);
    size_t stable_shards = 0, changed_shards = 0;
    for (size_t i = 0; i < ctx->first_sharded.shard_count; i++) {
        const struct vcs_source_bundle_shard *first =
            &ctx->first_sharded.shards[i];
        const struct vcs_source_bundle_shard *second =
            vc_source_shard(second_sharded, first->index);
        if (second && second->wire_len == first->wire_len &&
            memcmp(second->wire, first->wire, first->wire_len) == 0)
            stable_shards++;
        else
            changed_shards++;
    }
    VC_CHECK("source bundle v2 one-file successor preserves other shards",
             stable_shards > 0 && changed_shards == 1 &&
             second_sharded->shard_count == ctx->first_sharded.shard_count);
    return failures;
}

static int tsb_successor_import_reuse(struct tsb_ctx *ctx,
                                      const uint8_t second_root[32],
                                      const uint8_t *second_wire,
                                      size_t second_wire_len)
{
    int failures = 0;
    struct vcs_source_bundle_metrics successor;
    VC_CHECK("source bundle successor reuses unchanged CAS blobs",
             vcs_source_bundle_import(second_wire, second_wire_len,
                                      second_root, ctx->consumer,
                                      &successor) == VCS_SOURCE_BUNDLE_OK &&
             successor.new_blobs == 1 && successor.reused_blobs == 3 &&
             successor.new_bytes < successor.reused_bytes);
    return failures;
}

static int tsb_successor_bundle(struct tsb_ctx *ctx)
{
    int failures = 0;
    uint8_t second_root[32] = {0};
    failures += tsb_successor_fixture_and_capture(ctx, second_root);
    uint8_t *second_wire = NULL;
    size_t second_wire_len = 0;
    struct vcs_source_bundle_sharded second_sharded;
    failures += tsb_successor_bundle_and_shard_diff(
        ctx, second_root, &second_sharded, &second_wire, &second_wire_len);
    failures += tsb_successor_import_reuse(ctx, second_root, second_wire,
                                           second_wire_len);
    vcs_source_bundle_sharded_free(&second_sharded);
    free(second_wire);
    return failures;
}

static bool tsb_pq_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != 0) return false;
    return true;
}

static void tsb_pq_slug(struct vcs_source_bundle_pq *bundle, const char *text)
{
    size_t n = strlen(text);
    memset(bundle->repo_slug, 0, sizeof bundle->repo_slug);
    if (n < sizeof bundle->repo_slug) memcpy(bundle->repo_slug, text, n);
}

static void tsb_pq_prepare(struct vcs_source_bundle_pq *bundle, const uint8_t *pk,
                           const uint8_t *source, size_t source_len)
{
    memset(bundle, 0, sizeof *bundle);
    for (size_t i = 0; i < VCS_SOURCE_BUNDLE_PQ_DIGEST; i++) {
        bundle->tree_root[i] = (uint8_t)(0x10u + i);
        bundle->commit_root[i] = (uint8_t)(0x80u + i);
    }
    memcpy(bundle->author_pk, pk, VCS_SOURCE_BUNDLE_PQ_PK);
    bundle->bundled_at_unix = 1700000000u;
    bundle->bundle_bytes = source_len;
    bundle->file_count = 2u;
    bundle->bundle_flags = 0xA5A5A5A5u;
    tsb_pq_slug(bundle, "z23/commons.source_bundle-v1");
    zcl_sha3_256(source, source_len, bundle->bundle_sha3);
}

/* Alias probes share one object at least as large as a signature so an
 * inlined SLH-DSA copy cannot look past the real object. */
static union {
    struct vcs_source_bundle_pq bundle;
    uint8_t sk[VCS_SOURCE_BUNDLE_PQ_SK];
    uint8_t sig[VCS_SOURCE_BUNDLE_PQ_SIG];
    uint8_t pk[VCS_SOURCE_BUNDLE_PQ_PK];
    size_t out_len;
    uint8_t raw[VCS_SOURCE_BUNDLE_PQ_SIG + sizeof(struct vcs_source_bundle_pq) + 64u];
} tsb_pq_alias;

static int tsb_pq_refuse_alias(const struct vcs_source_bundle_pq *bundle,
                               const uint8_t *sk, uint8_t *out)
{
    size_t n = 99;
    int failures = 0;
    const uint8_t *high = (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 8u);
    uint8_t *high_out = (uint8_t *)(uintptr_t)(UINTPTR_MAX - 4u);
    size_t *high_len = (size_t *)(uintptr_t)(UINTPTR_MAX - 1u);
    VC_CHECK("pq null sign",
             !vcs_source_bundle_pq_sign(NULL, sk, VCS_SOURCE_BUNDLE_PQ_SK, out,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, &n) &&
                 n == 99);
    VC_CHECK("pq null out",
             !vcs_source_bundle_pq_sign(bundle, sk, VCS_SOURCE_BUNDLE_PQ_SK, NULL,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, &n) &&
                 n == 99);
    VC_CHECK("pq null length",
             !vcs_source_bundle_pq_sign(bundle, sk, VCS_SOURCE_BUNDLE_PQ_SK, out,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, NULL));
    VC_CHECK("pq wrapped sk",
             !vcs_source_bundle_pq_sign(bundle, high, 32, out,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, &n) &&
                 n == 99);
    VC_CHECK("pq wrapped out",
             !vcs_source_bundle_pq_sign(bundle, sk, VCS_SOURCE_BUNDLE_PQ_SK,
                                        high_out, 16, &n) &&
                 n == 99);
    VC_CHECK("pq wrapped length",
             !vcs_source_bundle_pq_sign(bundle, sk, VCS_SOURCE_BUNDLE_PQ_SK, out,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, high_len));
    memset(tsb_pq_alias.raw, 0x5a, sizeof tsb_pq_alias.raw);
    tsb_pq_alias.out_len = 99;
    VC_CHECK("pq alias bundle/out",
             !vcs_source_bundle_pq_sign(
                 (const struct vcs_source_bundle_pq *)tsb_pq_alias.raw, sk,
                 VCS_SOURCE_BUNDLE_PQ_SK, tsb_pq_alias.raw,
                 VCS_SOURCE_BUNDLE_PQ_SIG, &n) &&
                 n == 99);
    VC_CHECK("pq alias sk/out",
             !vcs_source_bundle_pq_sign(bundle, tsb_pq_alias.raw,
                                        VCS_SOURCE_BUNDLE_PQ_SK, tsb_pq_alias.raw,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, &n) &&
                 n == 99);
    {
        size_t *inner =
            (size_t *)(tsb_pq_alias.raw + VCS_SOURCE_BUNDLE_PQ_SIG);
        *inner = 99;
        VC_CHECK("pq full out_cap overlaps length",
                 !vcs_source_bundle_pq_sign(
                     bundle, sk, VCS_SOURCE_BUNDLE_PQ_SK, tsb_pq_alias.raw,
                     VCS_SOURCE_BUNDLE_PQ_SIG + sizeof(size_t), inner) &&
                     *inner == 99);
    }
    return failures;
}

static int tsb_pq_refuse_claims(const struct vcs_source_bundle_pq *bundle,
                                const uint8_t *sk, uint8_t *out)
{
    size_t n = 77;
    int failures = 0;
    struct vcs_source_bundle_pq bad = *bundle;
    uint8_t wrong[VCS_SOURCE_BUNDLE_PQ_SK];
    memset(out, 0xa5, VCS_SOURCE_BUNDLE_PQ_SIG);
    VC_CHECK("pq short capacity",
             !vcs_source_bundle_pq_sign(bundle, sk, VCS_SOURCE_BUNDLE_PQ_SK, out,
                                        VCS_SOURCE_BUNDLE_PQ_SIG - 1u, &n) &&
                 n == 0 && tsb_pq_zero(out, VCS_SOURCE_BUNDLE_PQ_SIG - 1u) &&
                 out[VCS_SOURCE_BUNDLE_PQ_SIG - 1u] == 0xa5);
    bad.bundle_bytes = 0;
    memset(out, 0xa5, VCS_SOURCE_BUNDLE_PQ_SIG);
    n = 77;
    VC_CHECK("pq zero bundle_bytes",
             !vcs_source_bundle_pq_sign(&bad, sk, VCS_SOURCE_BUNDLE_PQ_SK, out,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, &n) &&
                 n == 0 && tsb_pq_zero(out, VCS_SOURCE_BUNDLE_PQ_SIG));
    bad = *bundle;
    bad.file_count = 0;
    VC_CHECK("pq zero file_count",
             !vcs_source_bundle_pq_sign(&bad, sk, VCS_SOURCE_BUNDLE_PQ_SK, out,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, &n) &&
                 n == 0);
    bad = *bundle;
    tsb_pq_slug(&bad, "");
    VC_CHECK("pq empty slug",
             !vcs_source_bundle_pq_sign(&bad, sk, VCS_SOURCE_BUNDLE_PQ_SK, out,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, &n));
    bad = *bundle;
    memset(bad.repo_slug, 'a', sizeof bad.repo_slug);
    VC_CHECK("pq slug without nul",
             !vcs_source_bundle_pq_sign(&bad, sk, VCS_SOURCE_BUNDLE_PQ_SK, out,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, &n));
    bad = *bundle;
    tsb_pq_slug(&bad, "ab");
    bad.repo_slug[3] = 1;
    VC_CHECK("pq slug nonzero pad",
             !vcs_source_bundle_pq_sign(&bad, sk, VCS_SOURCE_BUNDLE_PQ_SK, out,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, &n));
    bad = *bundle;
    tsb_pq_slug(&bad, "No-Upper");
    VC_CHECK("pq slug charset",
             !vcs_source_bundle_pq_sign(&bad, sk, VCS_SOURCE_BUNDLE_PQ_SK, out,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, &n));
    n = 77;
    VC_CHECK("pq short secret",
             !vcs_source_bundle_pq_sign(bundle, sk, VCS_SOURCE_BUNDLE_PQ_SK - 1u,
                                        out, VCS_SOURCE_BUNDLE_PQ_SIG, &n) &&
                 n == 0);
    memcpy(wrong, sk, sizeof wrong);
    wrong[VCS_SOURCE_BUNDLE_PQ_SK - 1u] ^= 0x01u;
    memset(out, 0xa5, VCS_SOURCE_BUNDLE_PQ_SIG);
    n = 77;
    VC_CHECK("pq secret/public mismatch",
             !vcs_source_bundle_pq_sign(bundle, wrong, sizeof wrong, out,
                                        VCS_SOURCE_BUNDLE_PQ_SIG, &n) &&
                 n == 0 && tsb_pq_zero(out, VCS_SOURCE_BUNDLE_PQ_SIG));
    memory_cleanse(wrong, sizeof wrong);
    return failures;
}

static int tsb_pq_refuse_verify(const struct vcs_source_bundle_pq *bundle,
                                uint8_t *out)
{
    int failures = 0;
    uint8_t tree[VCS_SOURCE_BUNDLE_PQ_DIGEST], commit[VCS_SOURCE_BUNDLE_PQ_DIGEST];
    const uint8_t *high = (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 8u);
    memcpy(tree, bundle->tree_root, sizeof tree);
    memcpy(commit, bundle->commit_root, sizeof commit);
    VC_CHECK("pq verify null signature",
             !vcs_source_bundle_pq_verify(bundle, NULL, VCS_SOURCE_BUNDLE_PQ_SIG,
                                          NULL, 0));
    VC_CHECK("pq verify short signature",
             !vcs_source_bundle_pq_verify(bundle, out,
                                          VCS_SOURCE_BUNDLE_PQ_SIG - 1u, NULL, 0));
    VC_CHECK("pq verify null pin length",
             !vcs_source_bundle_pq_verify(bundle, out, VCS_SOURCE_BUNDLE_PQ_SIG,
                                          NULL, 1));
    VC_CHECK("pq verify null",
             !vcs_source_bundle_pq_verify(NULL, out, VCS_SOURCE_BUNDLE_PQ_SIG,
                                          NULL, 0));
    VC_CHECK("pq verify pin length",
             !vcs_source_bundle_pq_verify(bundle, out, VCS_SOURCE_BUNDLE_PQ_SIG,
                                          bundle->author_pk,
                                          VCS_SOURCE_BUNDLE_PQ_PK - 1u));
    VC_CHECK("pq verify alias pin",
             !vcs_source_bundle_pq_verify(bundle, out, VCS_SOURCE_BUNDLE_PQ_SIG,
                                          bundle->author_pk,
                                          VCS_SOURCE_BUNDLE_PQ_PK));
    VC_CHECK("pq verify alias signature",
             !vcs_source_bundle_pq_verify(
                 (const struct vcs_source_bundle_pq *)tsb_pq_alias.raw,
                 tsb_pq_alias.raw, VCS_SOURCE_BUNDLE_PQ_SIG, NULL, 0));
    VC_CHECK("pq matches null source",
             !vcs_source_bundle_pq_matches_source(bundle, tree, NULL, 4, commit,
                                                  bundle->file_count));
    VC_CHECK("pq matches alias tree",
             !vcs_source_bundle_pq_matches_source(
                 bundle, bundle->tree_root, (const uint8_t *)"z", 1, commit,
                 bundle->file_count));
    VC_CHECK("pq matches wrap",
             !vcs_source_bundle_pq_matches_source(bundle, tree, high, 32, commit,
                                                  bundle->file_count));
    return failures;
}

static int tsb_pq_refusals(const struct vcs_source_bundle_pq *bundle,
                           const uint8_t *sk, uint8_t *out)
{
    return tsb_pq_refuse_alias(bundle, sk, out) +
           tsb_pq_refuse_claims(bundle, sk, out) +
           tsb_pq_refuse_verify(bundle, out);
}

static int tsb_pq_signed(struct vcs_source_bundle_pq *bundle, uint8_t *sk,
                         uint8_t *out, const uint8_t *source, size_t source_len)
{
    size_t n = 0;
    size_t again_n = 0;
    int failures = 0;
    uint8_t again[VCS_SOURCE_BUNDLE_PQ_SIG];
    uint8_t bad_pk[VCS_SOURCE_BUNDLE_PQ_PK];
    uint8_t bad_sk[VCS_SOURCE_BUNDLE_PQ_SK];
    uint8_t pin[VCS_SOURCE_BUNDLE_PQ_PK];
    uint8_t tree[VCS_SOURCE_BUNDLE_PQ_DIGEST];
    uint8_t commit[VCS_SOURCE_BUNDLE_PQ_DIGEST];
    struct vcs_source_bundle_pq tampered;
    memcpy(pin, bundle->author_pk, sizeof pin);
    memcpy(tree, bundle->tree_root, sizeof tree);
    memcpy(commit, bundle->commit_root, sizeof commit);
    VC_CHECK("pq sign",
             vcs_source_bundle_pq_sign(bundle, sk, VCS_SOURCE_BUNDLE_PQ_SK, out,
                                       VCS_SOURCE_BUNDLE_PQ_SIG, &n) &&
                 n == VCS_SOURCE_BUNDLE_PQ_SIG);
    VC_CHECK("pq verify open pin",
             vcs_source_bundle_pq_verify(bundle, out, n, NULL, 0));
    VC_CHECK("pq verify author pin",
             vcs_source_bundle_pq_verify(bundle, out, n, pin, sizeof pin));
    memcpy(bad_pk, bundle->author_pk, sizeof bad_pk);
    bad_pk[0] ^= 0x01u;
    VC_CHECK("pq reject wrong pin",
             !vcs_source_bundle_pq_verify(bundle, out, n, bad_pk, sizeof bad_pk));
    out[0] ^= 0x01u;
    VC_CHECK("pq reject flipped signature",
             !vcs_source_bundle_pq_verify(bundle, out, n, NULL, 0));
    out[0] ^= 0x01u;
    tampered = *bundle;
    tampered.bundle_flags ^= 1u;
    VC_CHECK("pq flags are bound",
             !vcs_source_bundle_pq_verify(&tampered, out, n, NULL, 0));
    tampered = *bundle;
    tampered.bundled_at_unix += 1u;
    VC_CHECK("pq time is bound",
             !vcs_source_bundle_pq_verify(&tampered, out, n, NULL, 0));
    tampered = *bundle;
    tsb_pq_slug(&tampered, "other/name");
    VC_CHECK("pq slug is bound",
             !vcs_source_bundle_pq_verify(&tampered, out, n, NULL, 0));
    VC_CHECK("pq matches source",
             vcs_source_bundle_pq_matches_source(
                 bundle, tree, source, source_len, commit, bundle->file_count));
    VC_CHECK("pq matches rejects a byte",
             !vcs_source_bundle_pq_matches_source(
                 bundle, tree, (const uint8_t *)"z23-source-bundlX", source_len,
                 commit, bundle->file_count));
    VC_CHECK("pq matches rejects file_count",
             !vcs_source_bundle_pq_matches_source(
                 bundle, tree, source, source_len, commit,
                 bundle->file_count + 1u));
    VC_CHECK("pq deterministic",
             vcs_source_bundle_pq_sign(bundle, sk, VCS_SOURCE_BUNDLE_PQ_SK, again,
                                       sizeof again, &again_n) &&
                 again_n == n && memcmp(again, out, n) == 0);
    memcpy(bad_sk, sk, sizeof bad_sk);
    bad_sk[0] ^= 0x01u;
    memset(again, 0xa5, sizeof again);
    again_n = 44;
    VC_CHECK("pq self-verify before write",
             !vcs_source_bundle_pq_sign(bundle, bad_sk, sizeof bad_sk, again,
                                        sizeof again, &again_n) &&
                 again_n == 0 && tsb_pq_zero(again, sizeof again));
    memory_cleanse(again, sizeof again);
    memory_cleanse(bad_sk, sizeof bad_sk);
    memory_cleanse(bad_pk, sizeof bad_pk);
    return failures;
}

static int tsb_pq_envelope(void)
{
    static struct vcs_source_bundle_pq bundle;
    static uint8_t pk[VCS_SOURCE_BUNDLE_PQ_PK];
    static uint8_t sk[VCS_SOURCE_BUNDLE_PQ_SK];
    static uint8_t sig[VCS_SOURCE_BUNDLE_PQ_SIG];
    static const uint8_t source[] = "z23-source-bundle";
    uint8_t seed[ZCL_SLHDSA_SHAKE_192S_KEYGEN_SEED_SIZE];
    enum zcl_slhdsa_status st;
    int failures = 0;
    for (size_t i = 0; i < sizeof seed; i++)
        seed[i] = (uint8_t)(0xA5u ^ (unsigned)i);
    st = zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S, seed, sizeof seed, pk,
                                    sizeof pk, sk, sizeof sk);
    memory_cleanse(seed, sizeof seed);
    if (st != ZCL_SLHDSA_OK ||
        memcmp(sk + (VCS_SOURCE_BUNDLE_PQ_SK - VCS_SOURCE_BUNDLE_PQ_PK), pk,
               sizeof pk) != 0) {
        printf("  vcs_core: pq keygen... FAIL\n");
        memory_cleanse(sk, sizeof sk);
        memory_cleanse(pk, sizeof pk);
        return failures + 1;
    }
    tsb_pq_prepare(&bundle, pk, source, sizeof source - 1u);
    failures += tsb_pq_refusals(&bundle, sk, sig);
    failures += tsb_pq_signed(&bundle, sk, sig, source, sizeof source - 1u);
    memory_cleanse(sk, sizeof sk);
    memory_cleanse(pk, sizeof pk);
    memory_cleanse(sig, sizeof sig);
    memory_cleanse(&bundle, sizeof bundle);
    memory_cleanse(&tsb_pq_alias, sizeof tsb_pq_alias);
    return failures;
}

static int t_source_bundle(void)
{
    int failures = 0;
    failures += tsb_pq_envelope();
    struct tsb_ctx ctx = {0};
    tsb_setup(&ctx);

    failures += tsb_fixture_and_capture(&ctx);
    failures += tsb_bundle_create_and_verify(&ctx);
    failures += tsb_sharded_create_verify_and_tamper(&ctx);
    failures += tsb_sharded_import(&ctx);
    failures += tsb_sharded_order(&ctx);
    failures += tsb_empty_shards(ctx.source, false);
    failures += tsb_empty_shards(ctx.source, true);

    tsb_seal_lane_receipt(&ctx);
    failures += tsb_unlicensed_and_forged_refusals(&ctx);
    failures += tsb_transport_build_and_manifest(&ctx);
    failures += tsb_package_store_and_checkout(&ctx);
    failures += tsb_standalone_package(&ctx);

    failures += tsb_bundle_root_and_truncation_refusals(&ctx);
    failures += tsb_corrupt_bytes_and_retry(&ctx);
    failures += tsb_materialize_and_compare(&ctx);
    failures += tsb_materialize_mode_roundtrip(&ctx);
    failures += tsb_disposable_controls(&ctx);
    failures += tsb_corrupt_object_repair(&ctx);

    failures += tsb_successor_bundle(&ctx);

    vcs_source_bundle_sharded_free(&ctx.first_sharded);
    free(ctx.first_wire);
    test_rm_rf_recursive(ctx.materialized);
    test_rm_rf_recursive(ctx.sharded_consumer);
    test_rm_rf_recursive(ctx.package_destination);
    test_rm_rf_recursive(ctx.refused_destination);
    test_rm_rf_recursive(ctx.package_workspace);
    test_rm_rf_recursive(ctx.package_datadir);
    test_rm_rf_recursive(ctx.consumer);
    test_rm_rf_recursive(ctx.unlicensed_source);
    test_rm_rf_recursive(ctx.source);
    return failures;
}

static bool vc_file_matches(const char *dir, const char *rel, const char *expect)
{
    size_t n = 0;
    char *got = vc_read(dir, rel, &n);
    if (!got) return false;
    bool ok = (n == strlen(expect)) && memcmp(got, expect, n) == 0;
    free(got);
    return ok;
}

/* Count regular files under a directory tree. */
enum vc_count_objects_entry_kind {
    VC_COUNT_OBJECTS_SKIP,
    VC_COUNT_OBJECTS_INVALID,
    VC_COUNT_OBJECTS_SHARD,
};

#if defined(_WIN32)
/* Count the plain-file entries directly under one shard directory
 * (wide_objects\name), or -1 if anything in it is not an object file. */
static int vc_count_objects_windows_shard(const wchar_t *wide_objects,
                                          const wchar_t *name)
{
    wchar_t shard_path[32768];
    int n = _snwprintf(shard_path, 32768, L"%ls\\%ls\\*", wide_objects, name);
    if (n < 0 || n >= 32768) return -1;
    WIN32_FIND_DATAW entry_data;
    HANDLE entries = FindFirstFileW(shard_path, &entry_data);
    if (entries == INVALID_HANDLE_VALUE) return -1;
    int count = 0;
    bool shard_ok = true;
    do {
        const wchar_t *entry = entry_data.cFileName;
        if (!wcscmp(entry, L".") || !wcscmp(entry, L"..")) continue;
        if ((entry_data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (entry_data.dwFileAttributes & FILE_ATTRIBUTE_DEVICE) != 0 ||
            (entry_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            shard_ok = false;
            break;
        }
        count++;
    } while (FindNextFileW(entries, &entry_data));
    if (GetLastError() != ERROR_NO_MORE_FILES) shard_ok = false;
    if (!FindClose(entries)) shard_ok = false;
    return shard_ok ? count : -1;
}

/* Classify one FindFirstFileW/FindNextFileW entry directly under objects:
 * a dotdir/tmp entry is skipped, a two-hex-char directory (not a reparse
 * point or device) is a shard, anything else is invalid. */
static enum vc_count_objects_entry_kind vc_count_objects_windows_classify(
    const wchar_t *name, DWORD attrs)
{
    if (!wcscmp(name, L".") || !wcscmp(name, L"..") || !wcscmp(name, L"tmp"))
        return VC_COUNT_OBJECTS_SKIP;
    if (wcslen(name) != 2 || wcsspn(name, L"0123456789abcdef") != 2 ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (attrs & FILE_ATTRIBUTE_DEVICE) != 0 ||
        (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0)
        return VC_COUNT_OBJECTS_INVALID;
    return VC_COUNT_OBJECTS_SHARD;
}

static int vc_count_objects_windows(const char *objects)
{
    WIN32_FIND_DATAW data;
    wchar_t wide_objects[32768], pattern[32768];
    if (!platform_windows_wide_path(objects, wide_objects)) return -1;
    int n = _snwprintf(pattern, 32768, L"%ls\\*", wide_objects);
    if (n < 0 || n >= 32768) return -1;
    HANDLE root = FindFirstFileW(pattern, &data);
    if (root == INVALID_HANDLE_VALUE) return -1;
    int count = 0;
    bool ok = true;
    do {
        const wchar_t *name = data.cFileName;
        enum vc_count_objects_entry_kind kind =
            vc_count_objects_windows_classify(name, data.dwFileAttributes);
        if (kind == VC_COUNT_OBJECTS_SKIP)
            continue;
        if (kind == VC_COUNT_OBJECTS_INVALID) { ok = false; break; }
        int shard_count = vc_count_objects_windows_shard(wide_objects, name);
        if (shard_count < 0) { ok = false; break; }
        count += shard_count;
    } while (FindNextFileW(root, &data));
    if (GetLastError() != ERROR_NO_MORE_FILES && ok) ok = false;
    if (!FindClose(root)) ok = false;
    return ok ? count : -1;
}
#else
/* Count the plain-file entries directly under one shard directory
 * (objects/xx), or -1 if anything in it is not an object file. */
static int vc_count_objects_posix_shard(const char *shard_path)
{
    DIR *entries = opendir(shard_path);
    if (!entries) return -1;
    int count = 0;
    struct dirent *entry;
    for (;;) {
        errno = 0;
        entry = readdir(entries);
        if (!entry) {
            if (errno != 0 || closedir(entries) != 0) return -1;
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;
        struct stat st;
        if (fstatat(dirfd(entries), entry->d_name, &st,
                    AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode)) {
            (void)closedir(entries);
            return -1;
        }
        count++;
    }
    return count;
}

/* Classify one readdir() entry directly under objects: a dotdir/tmp entry
 * is skipped; a two-hex-char directory whose path fits shard_path is a
 * shard (shard_path is filled in for that case); anything else is
 * invalid. */
static enum vc_count_objects_entry_kind vc_count_objects_posix_classify(
    DIR *root, const struct dirent *shard, const char *objects,
    char *shard_path, size_t cap)
{
    if (strcmp(shard->d_name, ".") == 0 || strcmp(shard->d_name, "..") == 0 ||
        strcmp(shard->d_name, "tmp") == 0)
        return VC_COUNT_OBJECTS_SKIP;
    if (strlen(shard->d_name) != 2 ||
        strspn(shard->d_name, "0123456789abcdef") != 2)
        return VC_COUNT_OBJECTS_INVALID;
    struct stat shard_st;
    if (fstatat(dirfd(root), shard->d_name, &shard_st,
                AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(shard_st.st_mode))
        return VC_COUNT_OBJECTS_INVALID;
    int n = snprintf(shard_path, cap, "%s/%s", objects, shard->d_name);
    if (n < 0 || (size_t)n >= cap)
        return VC_COUNT_OBJECTS_INVALID;
    return VC_COUNT_OBJECTS_SHARD;
}

static int vc_count_objects_posix(const char *objects)
{
    DIR *root = opendir(objects);
    if (!root) return -1;

    int count = 0;
    struct dirent *shard;
    for (;;) {
        errno = 0;
        shard = readdir(root);
        if (!shard) {
            if (errno != 0 || closedir(root) != 0) return -1;
            break;
        }
        char shard_path[4096];
        enum vc_count_objects_entry_kind kind =
            vc_count_objects_posix_classify(root, shard, objects, shard_path,
                                            sizeof(shard_path));
        if (kind == VC_COUNT_OBJECTS_SKIP)
            continue;
        if (kind == VC_COUNT_OBJECTS_INVALID) {
            (void)closedir(root);
            return -1;
        }
        int shard_count = vc_count_objects_posix_shard(shard_path);
        if (shard_count < 0) {
            (void)closedir(root);
            return -1;
        }
        count += shard_count;
    }
    return count;
}
#endif

static int vc_count_objects(const char *repo)
{
    char objects[4096];
    int n = snprintf(objects, sizeof(objects), "%s/.zvcs/objects", repo);
    if (n < 0 || (size_t)n >= sizeof(objects)) return -1;
#if defined(_WIN32)
    return vc_count_objects_windows(objects);
#else
    return vc_count_objects_posix(objects);
#endif
}

#if !defined(_WIN32)
/* Count leftover ZVCS staging temp files (<...>.zvcstmp.<pid>.<seq>) anywhere
 * under the worktree — a two-phase revert must leave none behind on failure. */
static int vc_count_temps(const char *dir)
{
    char cmd[4096];
    snprintf(cmd, sizeof(cmd),
             "find '%s' -name '*.zvcstmp.*' 2>/dev/null | wc -l", dir);
    FILE *p = popen(cmd, "r");
    if (!p) return -1;
    int c = -1;
    if (fscanf(p, "%d", &c) != 1) c = -1;
    pclose(p);
    return c;
}

/* diff counters for status callback */
struct diff_counts { int added, removed, modified; };
static void count_cb(enum vcs_diff_kind kind, const struct vcs_entry *a,
                     const struct vcs_entry *b, void *user)
{
    (void)a; (void)b;
    struct diff_counts *d = user;
    if (kind == VCS_DIFF_ADDED) d->added++;
    else if (kind == VCS_DIFF_REMOVED) d->removed++;
    else if (kind == VCS_DIFF_MODIFIED) d->modified++;
}
#endif

/* ── test 1: manifest serialize/parse/hash fixed-point ──────────── */
static int t_manifest_fixedpoint(void)
{
    int failures = 0;
    struct vcs_manifest m;
    vcs_manifest_init(&m);
    /* add entries out of order to exercise sort */
    const char *paths[] = { "z/last.c", "a.txt", "m/mid.h", "a/b/c.c", "a.txt2" };
    for (size_t i = 0; i < 5; i++) {
        uint8_t blob[32];
        for (int k = 0; k < 32; k++) blob[k] = (uint8_t)(i * 7 + k);
        VC_CHECK("manifest_add", vcs_manifest_add(&m, paths[i], 0100644,
                                                   (uint64_t)(i * 100 + 1), blob));
    }

    uint8_t *ser1 = NULL; size_t len1 = 0;
    VC_CHECK("serialize", vcs_manifest_serialize(&m, &ser1, &len1));

    struct vcs_manifest m2;
    VC_CHECK("parse", vcs_manifest_parse(ser1, len1, &m2));
    VC_CHECK("parse count", m2.count == 5);

    uint8_t *ser2 = NULL; size_t len2 = 0;
    VC_CHECK("reserialize", vcs_manifest_serialize(&m2, &ser2, &len2));
    VC_CHECK("serialize fixed-point",
             len1 == len2 && ser1 && ser2 && memcmp(ser1, ser2, len1) == 0);

    uint8_t th1[32], th2[32];
    VC_CHECK("tree_hash m", vcs_manifest_tree_hash(&m, th1));
    VC_CHECK("tree_hash m2", vcs_manifest_tree_hash(&m2, th2));
    VC_CHECK("tree_hash stable across parse", memcmp(th1, th2, 32) == 0);

    /* order independence: same entries, reversed insertion order. */
    struct vcs_manifest m3;
    vcs_manifest_init(&m3);
    for (int i = 4; i >= 0; i--) {
        uint8_t blob[32];
        for (int k = 0; k < 32; k++) blob[k] = (uint8_t)((size_t)i * 7 + k);
        vcs_manifest_add(&m3, paths[i], 0100644, (uint64_t)(i * 100 + 1), blob);
    }
    uint8_t th3[32];
    vcs_manifest_tree_hash(&m3, th3);
    VC_CHECK("tree_hash order-independent", memcmp(th1, th3, 32) == 0);

    /* a single byte change in one blob flips the tree_hash */
    m3.entries[0].blob[0] ^= 0xff;
    uint8_t th4[32];
    vcs_manifest_tree_hash(&m3, th4);
    VC_CHECK("tree_hash sensitive to blob", memcmp(th1, th4, 32) != 0);

    free(ser1); free(ser2);
    vcs_manifest_free(&m);
    vcs_manifest_free(&m2);
    vcs_manifest_free(&m3);
    return failures;
}

/* Fixed answers from the original scalar encoder. Both hash paths share
 * the field serializer, so comparing them alone would miss a format change. */
static bool manifest_batch_known_answers(const struct vcs_manifest *m, const uint8_t root[32])
{
    char hex[65];
    zcl_hex_encode(root, 32, hex);
    if (strcmp(hex, "395d9e91833554fdb38b7ccf06225017f2f7231945900cdf36819d58bea65663") != 0)
        return false;
    uint8_t *wire = NULL, digest[32];
    size_t n = 0;
    if (!vcs_manifest_serialize(m, &wire, &n)) return false;
    zcl_sha3_256(wire, n, digest);
    free(wire);
    zcl_hex_encode(digest, 32, hex);
    return strcmp(hex, "2389baca40a4e5c54e172b12aa30c609a82a53954d587abb0ac961c11d44dcb0") == 0;
}

static int t_manifest_entry_batches(void)
{
    /* 89 path bytes fit one padded entry block, 90 need a second block.
     * Exercise a full batch on each side of the long paths and a tail. */
    static const size_t lengths[] = {1, 89, 36, 88, 90, VCS_PATH_MAX, 4, 5, 6, 7, 8};
    const size_t count = sizeof(lengths) / sizeof(lengths[0]);
    struct vcs_manifest m = {0};
    int failures = 0;
    for (size_t i = count; i-- > 0;) {
        char path[VCS_PATH_MAX + 1];
        memset(path, 'a' + (int)i, lengths[i]);
        path[lengths[i]] = 0;
        uint8_t blob[32] = {(uint8_t)i};
        if (!vcs_manifest_add(&m, path, 0100644u + (uint32_t)i,
                              UINT64_C(0x0102030400000000) + i, blob))
            break;
    }
    struct sha3_256_ctx tree;
    uint8_t tag = VCS_TAG_MANIFEST, expected[32], root[32];
    sha3_256_init(&tree);
    sha3_256_write(&tree, &tag, 1);
    bool ok = m.count == count;
    for (size_t i = m.count; ok && i > 0; i--) {
        uint8_t digest[32];
        ok = vcs_manifest_entry_hash(&m.entries[i - 1], digest);
        if (ok) sha3_256_write(&tree, digest, sizeof(digest));
    }
    sha3_256_finalize(&tree, expected);
    VC_CHECK("manifest scalar root and serialized bytes match fixed answers",
             ok && manifest_batch_known_answers(&m, expected));
    VC_CHECK("reverse manifest matches scalar entries without reordering",
             ok && vcs_manifest_tree_hash(&m, root) && !memcmp(root, expected, 32) &&
             m.entries[0].path[0] == 'a' + (int)count - 1);
    vcs_manifest_sort(&m);
    VC_CHECK("ordered manifest matches scalar entries",
             ok && vcs_manifest_tree_hash(&m, root) && !memcmp(root, expected, 32));
    vcs_manifest_free(&m);
    return failures;
}

static struct vcs_package_file *package_file_by_path(
    struct vcs_package_manifest *manifest, const char *path)
{
    for (size_t i = 0; manifest && i < manifest->count; i++) {
        if (strcmp(manifest->files[i].path, path) == 0)
            return &manifest->files[i];
    }
    return NULL;
}

static void vc_wr_u32le(uint8_t out[4], uint32_t value)
{
    out[0] = (uint8_t)(value & 0xffu);
    out[1] = (uint8_t)((value >> 8) & 0xffu);
    out[2] = (uint8_t)((value >> 16) & 0xffu);
    out[3] = (uint8_t)((value >> 24) & 0xffu);
}

static void vc_wr_u64le(uint8_t out[8], uint64_t value)
{
    for (size_t i = 0; i < 8; i++)
        out[i] = (uint8_t)((value >> (8u * i)) & 0xffu);
}

static int t_package_manifest_source_scale(void)
{
    int failures = 0;
    /* The sovereign source carrier must be able to describe the complete
     * Zclassic23 tree, not merely a small leaf package.  The tracked tree is
     * already above 5,100 regular files; keep bounded headroom so an accepted
     * full-node source cannot fail before it reaches publication. */
    struct vcs_package_manifest node_source_scale;
    vcs_package_manifest_init(&node_source_scale);
    bool node_source_scale_ok = true;
    for (unsigned i = 0; i < 6144u && node_source_scale_ok; i++) {
        char path[64];
        (void)snprintf(path, sizeof(path), "node/file-%04u.c", i);
        node_source_scale_ok = vcs_package_manifest_add(
            &node_source_scale, path, VCS_PACKAGE_MODE_FILE, 0, NULL, 0);
    }
    uint8_t *node_source_wire = NULL;
    size_t node_source_wire_len = 0;
    node_source_scale_ok = node_source_scale_ok &&
        vcs_package_manifest_serialize(&node_source_scale,
                                       &node_source_wire,
                                       &node_source_wire_len);
    struct vcs_package_manifest node_source_roundtrip;
    vcs_package_manifest_init(&node_source_roundtrip);
    node_source_scale_ok = node_source_scale_ok &&
        vcs_package_manifest_parse(node_source_wire, node_source_wire_len,
                                   &node_source_roundtrip) &&
        node_source_roundtrip.count == 6144u;
    VC_CHECK("package: full Zclassic23 source-scale manifest roundtrips",
             node_source_scale_ok);
    vcs_package_manifest_free(&node_source_roundtrip);
    free(node_source_wire);
    vcs_package_manifest_free(&node_source_scale);
    return failures;
}

/* ── test 1b: content.v2 package manifest + chunk verification ─── */
/* Every strict prefix must refuse without leaving a partial manifest. */
static bool package_prefixes_rejected(const uint8_t *wire, size_t wire_len)
{
    bool all_clean = true;
    for (size_t cut = 0; cut < wire_len; cut++) {
        struct vcs_package_manifest truncated;
        bool accepted = vcs_package_manifest_parse(wire, cut, &truncated);
        if (accepted || truncated.files || truncated.count || truncated.cap)
            all_clean = false;
        vcs_package_manifest_free(&truncated);
    }
    return all_clean;
}

static int package_hash_invalid_fields(void)
{
    int failures = 0;
    uint8_t hash_bytes[32] = {0};
    struct vcs_package_file invalid[] = {
        { .path = "../bad", .mode = VCS_PACKAGE_MODE_FILE },
        { .path = "bad-mode", .mode = 0120777u },
        { .path = "bad-count", .mode = VCS_PACKAGE_MODE_FILE,
          .size = 1, .chunk_count = 0 },
        { .path = "missing-hash", .mode = VCS_PACKAGE_MODE_FILE,
          .size = 1, .chunk_count = 1, .chunk_hashes = NULL },
        { .path = "excess-count", .mode = VCS_PACKAGE_MODE_FILE,
          .size = 0, .chunk_count = 1, .chunk_hashes = hash_bytes },
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        struct vcs_package_manifest m = { .files = &invalid[i], .count = 1, .cap = 1 };
        uint8_t file_out[32], root_out[32], marker[32];
        memset(marker, 0xa5, sizeof(marker));
        memcpy(file_out, marker, sizeof(marker));
        memcpy(root_out, marker, sizeof(marker));
        VC_CHECK("package: file hash rejects invalid fields without output",
                 !vcs_package_file_hash(&invalid[i], file_out) &&
                 memcmp(file_out, marker, sizeof(marker)) == 0);
        VC_CHECK("package: manifest root rejects invalid fields without output",
                 !vcs_package_manifest_root(&m, root_out) &&
                 memcmp(root_out, marker, sizeof(marker)) == 0);
    }
    return failures;
}

static int package_order_fault_controls(struct vcs_package_manifest *m)
{
    int failures = 0;
    uint8_t root[32], *wire = NULL;
    size_t wire_len = 0;
    zcl_alloc_fault_fail_next("vcs_package_sorted_copy");
    bool ok = vcs_package_manifest_root(m, root);
    bool unused = zcl_alloc_fault_armed_label() != NULL;
    zcl_alloc_fault_clear();
    VC_CHECK("package: ordered root needs no sort allocation", ok && unused);
    zcl_alloc_fault_fail_next("vcs_package_sorted_copy");
    ok = vcs_package_manifest_serialize(m, &wire, &wire_len);
    unused = zcl_alloc_fault_armed_label() != NULL;
    zcl_alloc_fault_clear();
    VC_CHECK("package: ordered wire needs no sort allocation", ok && unused);
    free(wire);
    struct vcs_package_file tmp = m->files[0];
    m->files[0] = m->files[1];
    m->files[1] = tmp;
    zcl_alloc_fault_fail_next("vcs_package_sorted_copy");
    ok = vcs_package_manifest_root(m, root);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    VC_CHECK("package: unordered root still requires sort", !ok && fired);
    zcl_alloc_fault_fail_next("vcs_package_sorted_copy");
    ok = vcs_package_manifest_serialize(m, &wire, &wire_len);
    fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    VC_CHECK("package: unordered wire still requires sort", !ok && fired && !wire && !wire_len);
    free(wire);
    tmp = m->files[0]; m->files[0] = m->files[1]; m->files[1] = tmp;
    return failures;
}

static int package_unordered_duplicate_controls(struct vcs_package_manifest *m)
{
    int failures = 0;
    char *saved = m->files[2].path;
    m->files[2].path = m->files[0].path;
    uint8_t root[32], *wire = NULL;
    size_t wire_len = 0;
    VC_CHECK("package: nonadjacent duplicate root rejected",
             !vcs_package_manifest_root(m, root));
    VC_CHECK("package: nonadjacent duplicate wire rejected",
             !vcs_package_manifest_serialize(m, &wire, &wire_len) &&
             !wire && !wire_len);
    free(wire);
    m->files[2].path = saved;
    return failures;
}

static int package_order_roundtrip(void)
{
    int failures = 0;
    struct vcs_package_manifest m;
    vcs_package_manifest_init(&m);
    bool built = vcs_package_manifest_add(&m, "a", VCS_PACKAGE_MODE_FILE, 0, NULL, 0) &&
        vcs_package_manifest_add(&m, "b", VCS_PACKAGE_MODE_EXECUTABLE, 0, NULL, 0) &&
        vcs_package_manifest_add(&m, "c", VCS_PACKAGE_MODE_FILE, 0, NULL, 0);
    VC_CHECK("package: ordered fixture builds", built);
    if (!built) { vcs_package_manifest_free(&m); return failures; }
    uint8_t root[32], reversed_root[32], *wire = NULL, *reversed_wire = NULL;
    size_t len = 0, reversed_len = 0;
    bool ok = vcs_package_manifest_root(&m, root) &&
        vcs_package_manifest_serialize(&m, &wire, &len);
    VC_CHECK("package: ordered fixture serializes", ok);
    failures += package_order_fault_controls(&m);
    struct vcs_package_file tmp = m.files[0]; m.files[0] = m.files[1]; m.files[1] = tmp;
    bool reversed = vcs_package_manifest_root(&m, reversed_root) &&
        vcs_package_manifest_serialize(&m, &reversed_wire, &reversed_len);
    VC_CHECK("package: unordered root and wire equal ordered", ok && reversed &&
             memcmp(root, reversed_root, 32) == 0 && len == reversed_len &&
             memcmp(wire, reversed_wire, len) == 0);
    VC_CHECK("package: sorting leaves input order untouched", strcmp(m.files[0].path, "b") == 0);
    failures += package_unordered_duplicate_controls(&m);
    free(wire); free(reversed_wire);
    vcs_package_manifest_free(&m);
    return failures;
}

static int package_parse_overflow_controls(const uint8_t *wire, size_t wire_len)
{
    int failures = 0;
    const size_t extra = 2u + 1u + 4u + 8u + 4u + 32u;
    uint8_t *extended = malloc(wire_len + extra);
    VC_CHECK("package: aggregate overflow fixture", extended != NULL);
    if (!extended)
        return failures;
    struct vcs_package_manifest parsed;
    memcpy(extended, wire, wire_len);
    size_t off = wire_len;
    extended[off++] = 1; extended[off++] = 0; extended[off++] = 'e';
    vc_wr_u32le(extended + off, VCS_PACKAGE_MODE_FILE); off += 4;
    vc_wr_u64le(extended + off, 1); off += 8;
    vc_wr_u32le(extended + off, 1); off += 4;
    memset(extended + off, 5, 32);
    vc_wr_u32le(extended + 14, 5);
    VC_CHECK("package: total bytes and chunks overflow rejected",
             !vcs_package_manifest_parse(extended, wire_len + extra, &parsed) &&
             !parsed.files && !parsed.count && !parsed.cap);
    vcs_package_manifest_free(&parsed);
    /* One extra chunk with total bytes still below their limit. */
    vc_wr_u64le(extended + VCS_PACKAGE_MANIFEST_WIRE_HEADER_BYTES + 3u + 4u,
                VCS_PACKAGE_MAX_FILE_BYTES - 2u);
    VC_CHECK("package: total chunks overflow below byte limit rejected",
             !vcs_package_manifest_parse(extended, wire_len + extra, &parsed) &&
             !parsed.files && !parsed.count && !parsed.cap);
    vcs_package_manifest_free(&parsed);
    free(extended);
    return failures;
}

static int package_parse_allocation_controls(const uint8_t *wire, size_t wire_len)
{
    int failures = 0;
    struct vcs_package_manifest parsed;
    zcl_alloc_fault_fail_nth("vcs_package_chunk_hashes", 2);
    bool accepted = vcs_package_manifest_parse(wire, wire_len, &parsed);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    VC_CHECK("package: second hash allocation failure clears output",
             fired && !accepted && !parsed.files && !parsed.count && !parsed.cap);
    vcs_package_manifest_free(&parsed);
    accepted = vcs_package_manifest_parse(wire, wire_len, &parsed);
    VC_CHECK("package: parse succeeds after allocation failure",
             accepted && parsed.count == 4);
    vcs_package_manifest_free(&parsed);
    return failures;
}

/* Populate the private prepare builder out of order using the exact-limit
 * fixture. A failed insertion must consume neither bytes nor chunks. */
static int package_prepare_builder_controls(const struct vcs_package_manifest *fixture,
                                            const uint8_t *wire, size_t wire_len)
{
    int failures = 0;
    struct prepare_manifest builder = {0};
    const size_t order[] = {3, 1, 0, 2};
    const uint32_t mode = VCS_PACKAGE_MODE_FILE;
    uint8_t hash[32] = {1};
    bool ok = fixture->count == 4;
    for (size_t i = 0; ok && i < 4; i++) {
        const struct vcs_package_file *f = &fixture->files[order[i]];
        ok = prepare_manifest_add(&builder, f->path, f->mode, f->size,
                                  f->chunk_hashes, f->chunk_count);
        if (i == 1) {
            VC_CHECK("package: prepare rejects duplicate with room left",
                     !prepare_manifest_add(&builder, f->path, mode, 1, hash, 1));
            VC_CHECK("package: prepare rejects invalid chunk count",
                     !prepare_manifest_add(&builder, "extra", mode, 1, hash, 0));
        }
    }
    VC_CHECK("package: prepare accepts exact aggregate limits",
             ok && builder.bytes == VCS_PACKAGE_MAX_TOTAL_BYTES &&
             builder.chunks == VCS_PACKAGE_MAX_TOTAL_CHUNKS);
    uint8_t *built = NULL;
    size_t len = 0;
    VC_CHECK("package: prepare preserves canonical bytes",
             vcs_package_manifest_serialize(&builder.manifest, &built, &len) &&
             len == wire_len && memcmp(built, wire, len) == 0);
    free(built);
    VC_CHECK("package: prepare refuses aggregate overflow",
             !prepare_manifest_add(&builder, "extra", mode, 1, hash, 1));
    VC_CHECK("package: prepare still accepts empty file",
             prepare_manifest_add(&builder, "empty", mode, 0, NULL, 0));
    if (ok && builder.manifest.count > 0) {
        builder.manifest.files[0].mode = 0;
        VC_CHECK("package: public add rechecks mutated prior file",
                 !vcs_package_manifest_add(&builder.manifest, "more", mode,
                                           0, NULL, 0));
    }
    vcs_package_manifest_free(&builder.manifest);
    return failures;
}

/* Exercise both aggregate limits with distinct canonical records. */
static int package_parse_aggregate_limits(void)
{
    int failures = 0;
    const size_t hash_bytes = (size_t)VCS_PACKAGE_MAX_CHUNKS_PER_FILE * 32u;
    uint8_t *hashes = calloc(1, hash_bytes);
    struct vcs_package_manifest fixture, parsed;
    vcs_package_manifest_init(&fixture);
    vcs_package_manifest_init(&parsed);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool ok = hashes != NULL;
    for (unsigned i = 0; i < 4 && ok; i++) {
        char path[] = "a";
        path[0] += (char)i;
        hashes[0] = (uint8_t)(i + 1);
        ok = vcs_package_manifest_add(&fixture, path, VCS_PACKAGE_MODE_FILE,
                                      VCS_PACKAGE_MAX_FILE_BYTES, hashes,
                                      VCS_PACKAGE_MAX_CHUNKS_PER_FILE);
    }
    ok = ok && vcs_package_manifest_serialize(&fixture, &wire, &wire_len);
    VC_CHECK("package: aggregate fixture", ok);
    if (ok) {
        ok = vcs_package_manifest_parse(wire, wire_len, &parsed);
        VC_CHECK("package: exact aggregate limits accepted", ok && parsed.count == 4);
        if (ok && parsed.count == 4 && parsed.files) {
            for (unsigned i = 0; i < 4; i++)
                VC_CHECK("package: distinct aggregate records preserved",
                         parsed.files[i].path && parsed.files[i].chunk_hashes &&
                         parsed.files[i].path[0] == (char)('a' + i) &&
                         parsed.files[i].chunk_hashes[0] == i + 1);
        }
        vcs_package_manifest_free(&parsed);
        failures += package_prepare_builder_controls(&fixture, wire, wire_len);
        failures += package_parse_overflow_controls(wire, wire_len);
        failures += package_parse_allocation_controls(wire, wire_len);
    }
    free(wire);
    free(hashes);
    vcs_package_manifest_free(&fixture);
    return failures;
}

static int t_package_manifest_pq_roundtrip(
    struct vcs_package_manifest_pq *envelope, const uint8_t sk[96],
    uint8_t *wire)
{
    int failures = 0;
    size_t len = 0;
    struct vcs_package_manifest_pq parsed;
    VC_CHECK("package PQ: sign", vcs_package_manifest_pq_sign(
        envelope, sk, 96, wire, VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES, &len));
    VC_CHECK("package PQ: exact wire size", len == 16480u);
    if (len != VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES)
        return failures + 1;
    VC_CHECK("package PQ: pinned verify", vcs_package_manifest_pq_verify(
        wire, len, envelope->maintainer_pk, 48, &parsed));
    VC_CHECK("package PQ: unpinned verify", vcs_package_manifest_pq_verify(
        wire, len, NULL, 0, &parsed));
    VC_CHECK("package PQ: decoded fields",
        memcmp(parsed.manifest_root, envelope->manifest_root, 32) == 0 &&
        memcmp(parsed.source_root, envelope->source_root, 32) == 0 &&
        memcmp(parsed.abi_hash, envelope->abi_hash, 32) == 0 &&
        memcmp(parsed.maintainer_pk, envelope->maintainer_pk, 48) == 0 &&
        parsed.authored_at_unix == envelope->authored_at_unix &&
        parsed.dep_count == envelope->dep_count &&
        parsed.manifest_flags == envelope->manifest_flags &&
        memcmp(parsed.version_tag, envelope->version_tag, 32) == 0 &&
        memcmp(parsed.package_name, envelope->package_name, 64) == 0 &&
        memcmp(parsed.signature, wire + 256, 16224) == 0);
    uint8_t again[VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES];
    size_t again_len = 0;
    VC_CHECK("package PQ: deterministic signature", vcs_package_manifest_pq_sign(
        envelope, sk, 96, again, sizeof(again), &again_len) &&
        again_len == len && memcmp(wire, again, len) == 0);
    uint8_t wrong_pin[48];
    memcpy(wrong_pin, envelope->maintainer_pk, 48);
    wrong_pin[0] ^= 1;
    VC_CHECK("package PQ: wrong maintainer pin", !vcs_package_manifest_pq_verify(
        wire, len, wrong_pin, 48, &parsed));
    VC_CHECK("package PQ: pin requires exact size", !vcs_package_manifest_pq_verify(
        wire, len, wrong_pin, 47, &parsed) &&
        !vcs_package_manifest_pq_verify(wire, len, NULL, 48, &parsed));
    VC_CHECK("package PQ: domain separation", !zcl_slhdsa_envelope_verify(
        ZCL_SLHDSA_ENV_SHAKE_192S, "z23.commons.package_manifest.pq.v2",
        wire, 256, envelope->maintainer_pk, 48, wire + 256, 16224));
    return failures;
}

static int t_package_manifest_pq_tamper(const uint8_t *wire)
{
    int failures = 0;
    uint8_t changed[VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES + 1];
    struct vcs_package_manifest_pq parsed;
    /* One mutation in every committed field and at both signature ends. */
    static const size_t offsets[] = {
        0, 32, 64, 96, 144, 152, 156, 160, 192, 256, 16479
    };
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        memcpy(changed, wire, VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES);
        changed[offsets[i]] ^= 1;
        VC_CHECK("package PQ: committed field tamper rejected",
            !vcs_package_manifest_pq_verify(changed,
                VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES, NULL, 0, &parsed));
    }
    memcpy(changed, wire, VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES);
    changed[VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES] = 0;
    VC_CHECK("package PQ: truncation and trailing byte rejected",
        !vcs_package_manifest_pq_verify(wire, 0, NULL, 0, &parsed) &&
        !vcs_package_manifest_pq_verify(wire, 255, NULL, 0, &parsed) &&
        !vcs_package_manifest_pq_verify(wire,
            VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES - 1, NULL, 0, &parsed) &&
        !vcs_package_manifest_pq_verify(changed, sizeof(changed), NULL, 0, &parsed));
    return failures;
}

static int t_package_manifest_pq_strings(
    const struct vcs_package_manifest_pq *valid, const uint8_t sk[96])
{
    int failures = 0;
    struct vcs_package_manifest_pq bad;
    uint8_t out[VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES];
    size_t len = 0;
    static const unsigned char invalid[] = { ' ', '+', '@', ':', '\\', 0x80 };
    for (size_t i = 0; i < sizeof(invalid); i++) {
        bad = *valid;
        bad.version_tag[0] = (char)invalid[i];
        VC_CHECK("package PQ: invalid version alphabet", !vcs_package_manifest_pq_sign(
            &bad, sk, 96, out, sizeof(out), &len));
        bad = *valid;
        bad.package_name[0] = (char)invalid[i];
        VC_CHECK("package PQ: invalid name alphabet", !vcs_package_manifest_pq_sign(
            &bad, sk, 96, out, sizeof(out), &len));
    }
    for (unsigned field = 0; field < 2; field++) {
        bad = *valid;
        char *s = field ? bad.package_name : bad.version_tag;
        size_t n = field ? sizeof(bad.package_name) : sizeof(bad.version_tag);
        memset(s, 'a', n);
        VC_CHECK("package PQ: unterminated string", !vcs_package_manifest_pq_sign(
            &bad, sk, 96, out, sizeof(out), &len));
        memset(s, 0, n);
        VC_CHECK("package PQ: empty string", !vcs_package_manifest_pq_sign(
            &bad, sk, 96, out, sizeof(out), &len));
        s[0] = 'a'; s[2] = 'a';
        VC_CHECK("package PQ: nonzero padding", !vcs_package_manifest_pq_sign(
            &bad, sk, 96, out, sizeof(out), &len));
    }
    bad = *valid; bad.package_name[0] = 'A';
    VC_CHECK("package PQ: name lowercase only", !vcs_package_manifest_pq_sign(
        &bad, sk, 96, out, sizeof(out), &len));
    return failures;
}

static int t_package_manifest_pq_boundaries(
    const struct vcs_package_manifest_pq *valid, const uint8_t sk[96])
{
    int failures = 0;
    struct vcs_package_manifest_pq boundary = *valid, parsed;
    uint8_t wire[VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES + 8];
    size_t len = 19;
    memset(boundary.version_tag, 'Z', sizeof(boundary.version_tag) - 1);
    memset(boundary.package_name, 'z', sizeof(boundary.package_name) - 1);
    boundary.authored_at_unix = UINT64_MAX;
    boundary.dep_count = UINT32_MAX;
    boundary.manifest_flags = UINT32_MAX;
    memset(wire, 0xa5, sizeof(wire));
    VC_CHECK("package PQ: maximum strings and unsigned integers",
        vcs_package_manifest_pq_sign(&boundary, sk, 96, wire, sizeof(wire), &len) &&
        len == VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES &&
        vcs_package_manifest_pq_verify(wire, len, NULL, 0, &parsed) &&
        parsed.authored_at_unix == UINT64_MAX && parsed.dep_count == UINT32_MAX &&
        parsed.manifest_flags == UINT32_MAX);
    VC_CHECK("package PQ: capacity tail untouched", wire[16480] == 0xa5);
    uint8_t saved[VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES + 8];
    memcpy(saved, wire, sizeof(saved));
    boundary.maintainer_pk[0] ^= 1;
    VC_CHECK("package PQ: failed sign publishes nothing",
        !vcs_package_manifest_pq_sign(&boundary, sk, 96, wire, sizeof(wire), &len) &&
        len == 0 && memcmp(wire, saved, sizeof(wire)) == 0);
    struct vcs_package_manifest_pq before;
    memset(&parsed, 0x5a, sizeof(parsed));
    memcpy(&before, &parsed, sizeof(before));
    wire[16479] ^= 1;
    VC_CHECK("package PQ: failed verify preserves output",
        !vcs_package_manifest_pq_verify(wire, 16480, NULL, 0, &parsed) &&
        memcmp(&parsed, &before, sizeof(parsed)) == 0);
    return failures;
}

/* Every alias view has full backing storage, including the wire-sized view;
 * this also keeps GCC's object-size diagnostics meaningful under -Werror. */
union vc_pq_alias {
    struct vcs_package_manifest_pq envelope;
    uint8_t bytes[VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES + 128];
    size_t length;
};

static int t_package_manifest_pq_alias(
    const struct vcs_package_manifest_pq *valid, const uint8_t sk[96],
    const uint8_t *wire)
{
    int failures = 0;
    union vc_pq_alias a, b;
    uint8_t out[VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES + 128];
    size_t len = 77;
    a.envelope = *valid;
    memcpy(b.bytes, sk, 96);
    VC_CHECK("package PQ: sign output overlaps envelope",
        !vcs_package_manifest_pq_sign(&a.envelope, sk, 96,
            a.bytes, sizeof(a.bytes), &len));
    VC_CHECK("package PQ: sign output overlaps secret",
        !vcs_package_manifest_pq_sign(valid, b.bytes, 96,
            b.bytes, sizeof(b.bytes), &len));
    VC_CHECK("package PQ: sign inputs overlap",
        !vcs_package_manifest_pq_sign(&a.envelope, a.bytes, 96,
            out, sizeof(out), &len));
    VC_CHECK("package PQ: full output capacity protects length",
        !vcs_package_manifest_pq_sign(valid, sk, 96, a.bytes,
            sizeof(a.bytes), (size_t *)(void *)(a.bytes + 16480)));
    VC_CHECK("package PQ: length overlaps envelope",
        !vcs_package_manifest_pq_sign(&a.envelope, sk, 96, out,
            sizeof(out), &a.length));
    VC_CHECK("package PQ: length overlaps secret",
        !vcs_package_manifest_pq_sign(valid, b.bytes, 96, out,
            sizeof(out), &b.length));
    VC_CHECK("package PQ: insufficient capacity",
        !vcs_package_manifest_pq_sign(valid, sk, 96, out, 16479, &len));
    VC_CHECK("package PQ: wrong secret length",
        !vcs_package_manifest_pq_sign(valid, sk, 95, out, sizeof(out), &len));
    uint8_t wrong_sk[96];
    memcpy(wrong_sk, sk, sizeof(wrong_sk)); wrong_sk[0] ^= 1;
    VC_CHECK("package PQ: self verification rejects inconsistent secret",
        !vcs_package_manifest_pq_sign(valid, wrong_sk, 96, out, sizeof(out), &len));
    memory_cleanse(wrong_sk, sizeof(wrong_sk));
    memcpy(a.bytes, wire, 16480);
    VC_CHECK("package PQ: verify output overlaps wire",
        !vcs_package_manifest_pq_verify(a.bytes, 16480, NULL, 0, &a.envelope));
    VC_CHECK("package PQ: verify pin overlaps wire",
        !vcs_package_manifest_pq_verify(a.bytes, 16480, a.bytes + 96, 48, &b.envelope));
    memcpy(b.bytes, valid->maintainer_pk, 48);
    VC_CHECK("package PQ: verify output overlaps pin",
        !vcs_package_manifest_pq_verify(wire, 16480, b.bytes, 48, &b.envelope));
    const uint8_t *wrapped = (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 15u);
    VC_CHECK("package PQ: wrapped wire range",
        !vcs_package_manifest_pq_verify(wrapped, 16480, NULL, 0, &b.envelope));
    VC_CHECK("package PQ: wrapped output capacity",
        !vcs_package_manifest_pq_sign(valid, sk, 96, out, SIZE_MAX, &len));
    VC_CHECK("package PQ: wrapped secret range",
        !vcs_package_manifest_pq_sign(valid, wrapped, 96, out, sizeof(out), &len));
    VC_CHECK("package PQ: null inputs",
        !vcs_package_manifest_pq_sign(NULL, sk, 96, out, sizeof(out), &len) &&
        !vcs_package_manifest_pq_sign(valid, NULL, 96, out, sizeof(out), &len) &&
        !vcs_package_manifest_pq_sign(valid, sk, 96, NULL, sizeof(out), &len) &&
        !vcs_package_manifest_pq_sign(valid, sk, 96, out, sizeof(out), NULL) &&
        !vcs_package_manifest_pq_verify(NULL, 16480, NULL, 0, &b.envelope) &&
        !vcs_package_manifest_pq_verify(wire, 16480, NULL, 0, NULL) &&
        !vcs_package_manifest_pq_matches_manifest(NULL, NULL));
    memory_cleanse(b.bytes, sizeof(b.bytes));
    return failures;
}

static int t_package_manifest_pq(void)
{
    int failures = 0;
    struct vcs_package_manifest_pq envelope = {0};
    uint8_t seed[72], sk[96], wire[VCS_PACKAGE_MANIFEST_PQ_WIRE_BYTES];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(i + 1);
    bool keyed = zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S,
        seed, sizeof(seed), envelope.maintainer_pk, 48, sk, sizeof(sk)) == ZCL_SLHDSA_OK;
    memory_cleanse(seed, sizeof(seed));
    VC_CHECK("package PQ: seeded SHAKE-192s fixture", keyed);
    if (keyed) {
        struct vcs_package_manifest manifest;
        vcs_package_manifest_init(&manifest);
        VC_CHECK("package PQ: manifest root", vcs_package_manifest_root(
            &manifest, envelope.manifest_root));
        memset(envelope.source_root, 0x23, 32);
        memset(envelope.abi_hash, 0x44, 32);
        envelope.authored_at_unix = UINT64_C(0x0102030405060708);
        envelope.dep_count = 3;
        envelope.manifest_flags = 0x23;
        memcpy(envelope.version_tag, "V1.2_3-rc", 10);
        memcpy(envelope.package_name, "org/demo.pkg_v1-2", 17);
        failures += t_package_manifest_pq_roundtrip(&envelope, sk, wire);
        failures += t_package_manifest_pq_tamper(wire);
        failures += t_package_manifest_pq_strings(&envelope, sk);
        failures += t_package_manifest_pq_boundaries(&envelope, sk);
        failures += t_package_manifest_pq_alias(&envelope, sk, wire);
        VC_CHECK("package PQ: matches manifest", vcs_package_manifest_pq_matches_manifest(
            &envelope, &manifest));
        VC_CHECK("package PQ: change manifest", vcs_package_manifest_add(
            &manifest, "new.c", VCS_PACKAGE_MODE_FILE, 0, NULL, 0));
        VC_CHECK("package PQ: mismatch manifest", !vcs_package_manifest_pq_matches_manifest(
            &envelope, &manifest));
        VC_CHECK("package PQ: add second file", vcs_package_manifest_add(
            &manifest, "z.c", VCS_PACKAGE_MODE_FILE, 0, NULL, 0));
        VC_CHECK("package PQ: nonempty matching root", vcs_package_manifest_root(
            &manifest, envelope.manifest_root) &&
            vcs_package_manifest_pq_matches_manifest(&envelope, &manifest));
        struct vcs_package_file swap = manifest.files[0];
        manifest.files[0] = manifest.files[1]; manifest.files[1] = swap;
        VC_CHECK("package PQ: unordered manifest rejected without sorting",
            !vcs_package_manifest_pq_matches_manifest(&envelope, &manifest));
        swap = manifest.files[0];
        manifest.files[0] = manifest.files[1]; manifest.files[1] = swap;
        char *saved_path = manifest.files[1].path;
        manifest.files[1].path = manifest.files[0].path;
        VC_CHECK("package PQ: duplicate manifest paths rejected",
            !vcs_package_manifest_pq_matches_manifest(&envelope, &manifest));
        manifest.files[1].path = saved_path;
        vcs_package_manifest_free(&manifest);
    }
    memory_cleanse(sk, sizeof(sk));
    return failures;
}

static int t_package_manifest(void)
{
    int failures = 0;
    const size_t source_len = VCS_PACKAGE_CHUNK_BYTES + 3u;
    uint8_t *source = malloc(source_len);
    VC_CHECK("package: source fixture alloc", source != NULL);
    if (!source)
        return failures;
    for (size_t i = 0; i < source_len; i++)
        source[i] = (uint8_t)((i * 31u + 7u) & 0xffu);

    const uint8_t artifact[] = { 'a', 'b', 'c' };
    uint8_t source_hashes[64];
    uint8_t artifact_hash[32];
    VC_CHECK("package: hash full chunk",
             vcs_package_chunk_hash(source, VCS_PACKAGE_CHUNK_BYTES,
                                    source_hashes));
    VC_CHECK("package: hash final chunk",
             vcs_package_chunk_hash(source + VCS_PACKAGE_CHUNK_BYTES, 3,
                                    source_hashes + 32));
    VC_CHECK("package: hash artifact chunk",
             vcs_package_chunk_hash(artifact, sizeof(artifact), artifact_hash));
    static const uint8_t sha3_abc[32] = {
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2,
        0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
        0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b,
        0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32,
    };
    VC_CHECK("package: chunks use raw SHA3-256",
             memcmp(artifact_hash, sha3_abc, 32) == 0);
    VC_CHECK("package: zero chunk rejected",
             !vcs_package_chunk_hash(artifact, 0, artifact_hash));

    const char *valid_paths[] = {
        "README.md", ".well-known/app", "src/a+b@c.c", "assets/a_b-2.dat",
    };
    for (size_t i = 0; i < sizeof(valid_paths) / sizeof(valid_paths[0]); i++)
        VC_CHECK("package: canonical path accepted",
                 vcs_package_path_valid(valid_paths[i]));
    const char *invalid_paths[] = {
        "", "/absolute", "trailing/", "a//b", ".", "..", "../x",
        "a/./b", "a/../b", "a\\b", "C:drive", "has space", "a/#hash",
    };
    for (size_t i = 0; i < sizeof(invalid_paths) / sizeof(invalid_paths[0]); i++)
        VC_CHECK("package: non-canonical path rejected",
                 !vcs_package_path_valid(invalid_paths[i]));
    char long_segment[VCS_PACKAGE_PATH_SEGMENT_MAX + 2];
    memset(long_segment, 'a', sizeof(long_segment) - 1);
    long_segment[sizeof(long_segment) - 1] = '\0';
    VC_CHECK("package: overlong segment rejected",
             !vcs_package_path_valid(long_segment));

    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    VC_CHECK("package: add source",
             vcs_package_manifest_add(&manifest, "engine/entry/main.c",
                                      VCS_PACKAGE_MODE_FILE, source_len,
                                      source_hashes, 2));
    VC_CHECK("package: add empty file",
             vcs_package_manifest_add(&manifest, "README.md",
                                      VCS_PACKAGE_MODE_FILE, 0, NULL, 0));
    VC_CHECK("package: add executable artifact",
             vcs_package_manifest_add(&manifest, "bin/demo",
                                      VCS_PACKAGE_MODE_EXECUTABLE,
                                      sizeof(artifact), artifact_hash, 1));
    VC_CHECK("package: duplicate rejected",
             !vcs_package_manifest_add(&manifest, "engine/entry/main.c",
                                       VCS_PACKAGE_MODE_FILE, source_len,
                                       source_hashes, 2));
    VC_CHECK("package: traversal add rejected",
             !vcs_package_manifest_add(&manifest, "src/../main.c",
                                       VCS_PACKAGE_MODE_FILE, 0, NULL, 0));
    VC_CHECK("package: symlink mode rejected",
             !vcs_package_manifest_add(&manifest, "link", 0120777u,
                                       0, NULL, 0));
    VC_CHECK("package: permission drift rejected",
             !vcs_package_manifest_add(&manifest, "private", 0100600u,
                                       0, NULL, 0));
    VC_CHECK("package: size/chunk mismatch rejected",
             !vcs_package_manifest_add(&manifest, "bad-size",
                                       VCS_PACKAGE_MODE_FILE, 1, NULL, 0));
    VC_CHECK("package: oversized file rejected",
             !vcs_package_manifest_add(&manifest, "too-big",
                                       VCS_PACKAGE_MODE_FILE,
                                       VCS_PACKAGE_MAX_FILE_BYTES + 1,
                                       NULL, 0));

    uint8_t *wire = NULL;
    size_t wire_len = 0;
    VC_CHECK("package: canonical serialize",
             vcs_package_manifest_serialize(&manifest, &wire, &wire_len));
    VC_CHECK("package: bounded wire produced",
             wire && wire_len > VCS_PACKAGE_MANIFEST_WIRE_HEADER_BYTES &&
             wire_len <= VCS_PACKAGE_MANIFEST_MAX_WIRE_BYTES);

    struct vcs_package_manifest parsed;
    VC_CHECK("package: canonical parse",
             vcs_package_manifest_parse(wire, wire_len, &parsed));
    VC_CHECK("package: parse count", parsed.count == 3);
    uint8_t *wire2 = NULL;
    size_t wire2_len = 0;
    VC_CHECK("package: reserialize",
             vcs_package_manifest_serialize(&parsed, &wire2, &wire2_len));
    VC_CHECK("package: serialization fixed point",
             wire_len == wire2_len && memcmp(wire, wire2, wire_len) == 0);

    uint8_t root[32];
    uint8_t parsed_root[32];
    VC_CHECK("package: manifest root",
             vcs_package_manifest_root(&manifest, root));
    VC_CHECK("package: parsed manifest root",
             vcs_package_manifest_root(&parsed, parsed_root));
    VC_CHECK("package: root survives wire round trip",
             memcmp(root, parsed_root, 32) == 0);

    struct vcs_package_manifest reversed;
    vcs_package_manifest_init(&reversed);
    VC_CHECK("package: reverse add empty",
             vcs_package_manifest_add(&reversed, "README.md",
                                      VCS_PACKAGE_MODE_FILE, 0, NULL, 0));
    VC_CHECK("package: reverse add artifact",
             vcs_package_manifest_add(&reversed, "bin/demo",
                                      VCS_PACKAGE_MODE_EXECUTABLE,
                                      sizeof(artifact), artifact_hash, 1));
    VC_CHECK("package: reverse add source",
             vcs_package_manifest_add(&reversed, "engine/entry/main.c",
                                      VCS_PACKAGE_MODE_FILE, source_len,
                                      source_hashes, 2));
    uint8_t reversed_root[32];
    uint8_t *reversed_wire = NULL;
    size_t reversed_wire_len = 0;
    VC_CHECK("package: reverse root",
             vcs_package_manifest_root(&reversed, reversed_root));
    VC_CHECK("package: root insertion-order independent",
             memcmp(root, reversed_root, 32) == 0);
    VC_CHECK("package: reverse serialize",
             vcs_package_manifest_serialize(&reversed, &reversed_wire,
                                            &reversed_wire_len));
    VC_CHECK("package: wire insertion-order independent",
             wire_len == reversed_wire_len &&
             memcmp(wire, reversed_wire, wire_len) == 0);

    struct vcs_package_file *source_file =
        package_file_by_path(&parsed, "engine/entry/main.c");
    struct vcs_package_file *empty_file =
        package_file_by_path(&parsed, "README.md");
    VC_CHECK("package: parsed source located", source_file != NULL);
    VC_CHECK("package: parsed empty file located", empty_file != NULL);
    if (source_file) {
        VC_CHECK("package: first chunk verifies",
                 vcs_package_verify_chunk(source_file, 0, source,
                                          VCS_PACKAGE_CHUNK_BYTES));
        VC_CHECK("package: short final chunk verifies",
                 vcs_package_verify_chunk(source_file, 1,
                                          source + VCS_PACKAGE_CHUNK_BYTES, 3));
        VC_CHECK("package: wrong chunk length rejected",
                 !vcs_package_verify_chunk(source_file, 1,
                                           source + VCS_PACKAGE_CHUNK_BYTES, 2));
        VC_CHECK("package: chunk index overflow rejected",
                 !vcs_package_verify_chunk(source_file, 2, source, 1));
        VC_CHECK("package: whole file verifies",
                 vcs_package_verify_file(source_file, source, source_len));
        source[0] ^= 0xffu;
        VC_CHECK("package: corrupt chunk rejected",
                 !vcs_package_verify_chunk(source_file, 0, source,
                                           VCS_PACKAGE_CHUNK_BYTES));
        VC_CHECK("package: corrupt file rejected",
                 !vcs_package_verify_file(source_file, source, source_len));
        source[0] ^= 0xffu;
        source_file->chunk_hashes[0] ^= 0xffu;
        uint8_t changed_root[32];
        VC_CHECK("package: changed hash root",
                 vcs_package_manifest_root(&parsed, changed_root));
        VC_CHECK("package: ordered chunk list committed",
                 memcmp(root, changed_root, 32) != 0);
        source_file->chunk_hashes[0] ^= 0xffu;
    }
    if (empty_file)
        VC_CHECK("package: empty file verifies",
                 vcs_package_verify_file(empty_file, NULL, 0));

    uint8_t *bad = malloc(wire_len + 1);
    VC_CHECK("package: rejection fixture alloc", bad != NULL);
    if (bad) {
        struct vcs_package_manifest rejected;
        memcpy(bad, wire, wire_len);
        bad[wire_len] = 0;
        VC_CHECK("package: trailing byte rejected",
                 !vcs_package_manifest_parse(bad, wire_len + 1, &rejected));
        VC_CHECK("package: truncation rejected",
                 !vcs_package_manifest_parse(wire, wire_len - 1, &rejected));

        memcpy(bad, wire, wire_len);
        bad[0] ^= 0x01u;
        VC_CHECK("package: bad magic rejected",
                 !vcs_package_manifest_parse(bad, wire_len, &rejected));
        memcpy(bad, wire, wire_len);
        bad[8] = 2;
        VC_CHECK("package: bad version rejected",
                 !vcs_package_manifest_parse(bad, wire_len, &rejected));
        memcpy(bad, wire, wire_len);
        vc_wr_u32le(bad + 10, VCS_PACKAGE_CHUNK_BYTES / 2u);
        VC_CHECK("package: noncanonical chunk size rejected",
                 !vcs_package_manifest_parse(bad, wire_len, &rejected));
        memcpy(bad, wire, wire_len);
        vc_wr_u32le(bad + 14, VCS_PACKAGE_MAX_FILES + 1u);
        VC_CHECK("package: file-count overflow rejected",
                 !vcs_package_manifest_parse(bad, wire_len, &rejected));

        /* First sorted entry is README.md (9 bytes), starting at byte 20. */
        memcpy(bad, wire, wire_len);
        bad[VCS_PACKAGE_MANIFEST_WIRE_HEADER_BYTES + 2u] = 'z';
        VC_CHECK("package: unsorted wire rejected",
                 !vcs_package_manifest_parse(bad, wire_len, &rejected));
        memcpy(bad, wire, wire_len);
        memcpy(bad + VCS_PACKAGE_MANIFEST_WIRE_HEADER_BYTES + 2u,
               "../aaaaaa", 9);
        VC_CHECK("package: traversal wire rejected",
                 !vcs_package_manifest_parse(bad, wire_len, &rejected));
        memcpy(bad, wire, wire_len);
        bad[VCS_PACKAGE_MANIFEST_WIRE_HEADER_BYTES + 2u] = 0;
        VC_CHECK("package: embedded NUL rejected",
                 !vcs_package_manifest_parse(bad, wire_len, &rejected));

        const size_t first_mode =
            VCS_PACKAGE_MANIFEST_WIRE_HEADER_BYTES + 2u + 9u;
        memcpy(bad, wire, wire_len);
        vc_wr_u32le(bad + first_mode, 0120777u);
        VC_CHECK("package: wire symlink mode rejected",
                 !vcs_package_manifest_parse(bad, wire_len, &rejected));
        memcpy(bad, wire, wire_len);
        vc_wr_u64le(bad + first_mode + 4u,
                    VCS_PACKAGE_MAX_FILE_BYTES + 1u);
        VC_CHECK("package: wire size overflow rejected",
                 !vcs_package_manifest_parse(bad, wire_len, &rejected));
        memcpy(bad, wire, wire_len);
        vc_wr_u64le(bad + first_mode + 4u, 1);
        VC_CHECK("package: wire size/count mismatch rejected",
                 !vcs_package_manifest_parse(bad, wire_len, &rejected));
        free(bad);
    }

    struct vcs_package_manifest duplicate_fixture;
    vcs_package_manifest_init(&duplicate_fixture);
    vcs_package_manifest_add(&duplicate_fixture, "a.c", VCS_PACKAGE_MODE_FILE,
                             0, NULL, 0);
    vcs_package_manifest_add(&duplicate_fixture, "b.c", VCS_PACKAGE_MODE_FILE,
                             0, NULL, 0);
    uint8_t *duplicate_wire = NULL;
    size_t duplicate_wire_len = 0;
    VC_CHECK("package: duplicate fixture serialize",
             vcs_package_manifest_serialize(&duplicate_fixture,
                                            &duplicate_wire,
                                            &duplicate_wire_len));
    if (duplicate_wire) {
        VC_CHECK("package: every two-file truncation refuses and clears output",
                 package_prefixes_rejected(duplicate_wire, duplicate_wire_len));
        const size_t first_entry_bytes = 2u + 3u + 4u + 8u + 4u;
        const size_t second_path = VCS_PACKAGE_MANIFEST_WIRE_HEADER_BYTES +
            first_entry_bytes + 2u;
        duplicate_wire[second_path] = 'a';
        struct vcs_package_manifest rejected;
        VC_CHECK("package: duplicate wire path rejected",
                 !vcs_package_manifest_parse(duplicate_wire,
                                             duplicate_wire_len, &rejected));
    }
    char *saved_path = duplicate_fixture.files[1].path;
    duplicate_fixture.files[1].path = duplicate_fixture.files[0].path;
    uint8_t *should_stay_null = (uint8_t *)(uintptr_t)1;
    size_t should_stay_zero = 99;
    VC_CHECK("package: duplicate in-memory path rejected",
             !vcs_package_manifest_serialize(&duplicate_fixture,
                                             &should_stay_null,
                                             &should_stay_zero));
    VC_CHECK("package: serialize failure clears outputs",
             should_stay_null == NULL && should_stay_zero == 0);
    duplicate_fixture.files[1].path = saved_path;

    struct vcs_package_manifest oversized = { 0 };
    oversized.count = VCS_PACKAGE_MAX_FILES + 1u;
    should_stay_null = (uint8_t *)(uintptr_t)1;
    should_stay_zero = 99;
    VC_CHECK("package: in-memory count overflow rejected",
             !vcs_package_manifest_serialize(&oversized, &should_stay_null,
                                             &should_stay_zero));
    VC_CHECK("package: overflow failure clears outputs",
             should_stay_null == NULL && should_stay_zero == 0);

    failures += t_package_manifest_source_scale();
    failures += t_package_manifest_pq();

    free(duplicate_wire);
    vcs_package_manifest_free(&duplicate_fixture);
    free(reversed_wire);
    vcs_package_manifest_free(&reversed);
    free(wire2);
    vcs_package_manifest_free(&parsed);
    free(wire);
    vcs_package_manifest_free(&manifest);
    free(source);
    return failures;
}

static bool manifest_has_path(const struct vcs_manifest *manifest,
                              const char *path)
{
    for (size_t i = 0; manifest && i < manifest->count; i++)
        if (strcmp(manifest->entries[i].path, path) == 0)
            return true;
    return false;
}

static bool vc_manifest_bytes_and_root_equal(
    const struct vcs_manifest *left, const struct vcs_manifest *right)
{
    uint8_t *left_bytes = NULL, *right_bytes = NULL;
    size_t left_len = 0, right_len = 0;
    uint8_t left_root[32], right_root[32];
    bool ok = vcs_manifest_serialize(left, &left_bytes, &left_len) &&
        vcs_manifest_serialize(right, &right_bytes, &right_len) &&
        vcs_manifest_tree_hash(left, left_root) &&
        vcs_manifest_tree_hash(right, right_root) &&
        left_len == right_len &&
        memcmp(left_bytes, right_bytes, left_len) == 0 &&
        memcmp(left_root, right_root, sizeof(left_root)) == 0;
    free(right_bytes);
    free(left_bytes);
    return ok;
}

#if !defined(_WIN32)
static int t_manifest_wait_for_ctime_tick(const char *dir,
                                          struct stat before, bool captured)
{
    int failures = 0;
    /* A filesystem stamps from a coarse clock. On a RAM-backed tree the
     * rewrite below lands in the same tick as the stat above roughly a third
     * of the time, ctime does not move, and the fixture proves nothing while
     * reporting a failure. Wait for the clock to move first, on a path the
     * worktree walk never sees. */
    char tick_path[4096];
    int tick_len = snprintf(tick_path, sizeof(tick_path), "%s/.zvcs/ctime-tick",
                            dir);
    bool ticked = captured && tick_len > 0 &&
        (size_t)tick_len < sizeof(tick_path);
    for (int spin = 0; ticked && spin < 1000000; spin++) {
        FILE *tick_file = fopen(tick_path, "wb");
        struct stat probe;
        if (!tick_file) { ticked = false; break; }
        (void)fputc('t', tick_file);
        if (fclose(tick_file) != 0) { ticked = false; break; }
        if (stat(tick_path, &probe) != 0) { ticked = false; break; }
        if (probe.st_ctim.tv_sec != before.st_ctim.tv_sec ||
            probe.st_ctim.tv_nsec != before.st_ctim.tv_nsec)
            break;
    }
    VC_CHECK("cache identity: the filesystem clock moved before the edit",
             ticked);
    (void)unlink(tick_path);
    return failures;
}

static bool t_manifest_same_size_restore(const char *dir, const char *path,
                                         struct stat before, bool captured)
{
    struct stat after = {0};
    bool rewrote = captured && vc_write(dir, "src/cache.c", "cache-two\n");
    const struct timespec restore_times[2] = {
        before.st_atim, before.st_mtim,
    };
    bool restored = rewrote &&
        utimensat(AT_FDCWD, path, restore_times, 0) == 0 &&
        stat(path, &after) == 0;
    bool cache_key_changed = restored && before.st_size == after.st_size &&
        before.st_mtim.tv_sec == after.st_mtim.tv_sec &&
        before.st_mtim.tv_nsec == after.st_mtim.tv_nsec &&
        (before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
         before.st_ctim.tv_nsec != after.st_ctim.tv_nsec);
    return cache_key_changed;
}

static int t_manifest_ctime_edit_check(const char *dir, struct vcs_index *index,
                                       const struct vcs_manifest *warm,
                                       bool warm_ok, bool cache_key_changed)
{
    int failures = 0;
    struct vcs_manifest edited_cached = {0}, edited_uncached = {0};
    bool edited_cached_ok = cache_key_changed &&
        vcs_manifest_build(dir, index, &edited_cached);
    bool edited_uncached_ok = cache_key_changed &&
        vcs_manifest_build(dir, NULL, &edited_uncached);
    uint8_t old_root[32], edited_root[32];
    bool old_root_ok = warm_ok && vcs_manifest_tree_hash(warm, old_root);
    bool edited_root_ok = vcs_manifest_tree_hash(&edited_cached, edited_root);
    VC_CHECK("cache identity: ctime invalidates restored-mtime cache entry",
             edited_cached_ok && edited_uncached_ok && old_root_ok &&
             edited_root_ok &&
             memcmp(old_root, edited_root, sizeof(old_root)) != 0 &&
             vc_manifest_bytes_and_root_equal(&edited_cached,
                                              &edited_uncached));
    vcs_manifest_free(&edited_uncached);
    vcs_manifest_free(&edited_cached);
    return failures;
}
#endif /* !defined(_WIN32) */

static int t_manifest_fresh_rewrite_check(const char *dir,
                                          struct vcs_index *index)
{
    int failures = 0;
    vc_write(dir, "src/fresh.c", "fresh-one\n");
    struct vcs_manifest fresh = {0};
    bool fresh_ok = vcs_manifest_build(dir, index, &fresh);
    struct vcs_stat_cache rows = {0};
    bool rows_ok = fresh_ok && vcs_stat_cache_load(index, &rows);
    VC_CHECK("cache identity: a file written this instant is left uncached",
             rows_ok && vcs_stat_cache_find(&rows, "src/fresh.c") == NULL);
    if (rows_ok) vcs_stat_cache_free(&rows);

    /* ...and because it was left uncached, a same-length rewrite landing in
     * the very same tick is still seen. */
    vc_write(dir, "src/fresh.c", "fresh-two\n");
    struct vcs_manifest rewritten = {0};
    bool rewritten_ok = vcs_manifest_build(dir, index, &rewritten);
    uint8_t fresh_root[32], rewritten_root[32];
    VC_CHECK("cache identity: a same-length rewrite in one tick is still seen",
             fresh_ok && rewritten_ok &&
             vcs_manifest_tree_hash(&fresh, fresh_root) &&
             vcs_manifest_tree_hash(&rewritten, rewritten_root) &&
             memcmp(fresh_root, rewritten_root, sizeof(fresh_root)) != 0);
    vcs_manifest_free(&rewritten);
    vcs_manifest_free(&fresh);
    return failures;
}

static int t_manifest_stat_cache_identity(const char *dir)
{
    int failures = 0;
    vc_write(dir, "src/cache.c", "cache-one\n");
    vc_write(dir, "docs/cache.md", "cache-doc\n");

    char index_dir[4096];
    int index_dir_len = snprintf(index_dir, sizeof(index_dir), "%s/.zvcs", dir);
    bool index_dir_ok = index_dir_len > 0 &&
        (size_t)index_dir_len < sizeof(index_dir) &&
        platform_private_directory_ensure(index_dir);
    VC_CHECK("cache identity: private index directory is established",
             index_dir_ok);

    struct vcs_index *index = index_dir_ok ? vcs_index_open(dir) : NULL;
    VC_CHECK("cache identity: index opens", index != NULL);
    if (!index) return failures + 1;

    struct vcs_manifest uncached = {0}, cached = {0}, warm = {0};
    bool uncached_ok = vcs_manifest_build(dir, NULL, &uncached);
    bool cached_ok = vcs_manifest_build(dir, index, &cached);
    bool warm_ok = vcs_manifest_build(dir, index, &warm);
    VC_CHECK("cache identity: cached and uncached builds succeed",
             uncached_ok && cached_ok && warm_ok);
    VC_CHECK("cache identity: canonical manifests and roots match",
             uncached_ok && cached_ok && warm_ok &&
             vc_manifest_bytes_and_root_equal(&uncached, &cached) &&
             vc_manifest_bytes_and_root_equal(&uncached, &warm));

#if !defined(_WIN32)
    char path[4096];
    int path_len = snprintf(path, sizeof(path), "%s/src/cache.c", dir);
    struct stat before = {0};
    bool captured = path_len > 0 && (size_t)path_len < sizeof(path) &&
        stat(path, &before) == 0;
    failures += t_manifest_wait_for_ctime_tick(dir, before, captured);
    bool cache_key_changed = t_manifest_same_size_restore(dir, path, before,
                                                          captured);
    VC_CHECK("cache identity: same-size edit restores mtime but changes ctime",
             cache_key_changed);
    failures += t_manifest_ctime_edit_check(dir, index, &warm, warm_ok,
                                            cache_key_changed);
#endif /* !defined(_WIN32) */

    /* -- the cache may not answer for a file that is still moving --
     * Every field of the key (size, mtime, ctime) survives a same-length
     * rewrite inside one filesystem timestamp tick. Believing a row there let
     * vcs_revert() report VCS_OK over a worktree it had not touched. */
    VC_CHECK("cache identity: an observation a second old is believable",
             vcs_stat_row_settled_at(10 * VCS_STAT_SETTLE_NS,
                                     5 * VCS_STAT_SETTLE_NS,
                                     5 * VCS_STAT_SETTLE_NS));
    VC_CHECK("cache identity: an observation from this instant is not",
             !vcs_stat_row_settled_at(10 * VCS_STAT_SETTLE_NS,
                                      10 * VCS_STAT_SETTLE_NS,
                                      10 * VCS_STAT_SETTLE_NS));
    VC_CHECK("cache identity: a settled mtime with a fresh ctime is not",
             !vcs_stat_row_settled_at(10 * VCS_STAT_SETTLE_NS,
                                      5 * VCS_STAT_SETTLE_NS,
                                      10 * VCS_STAT_SETTLE_NS));
    VC_CHECK("cache identity: a timestamp from the future is never settled",
             !vcs_stat_row_settled_at(10 * VCS_STAT_SETTLE_NS,
                                      20 * VCS_STAT_SETTLE_NS,
                                      20 * VCS_STAT_SETTLE_NS));

    failures += t_manifest_fresh_rewrite_check(dir, index);

    vcs_manifest_free(&warm);
    vcs_manifest_free(&cached);
    vcs_manifest_free(&uncached);
    vcs_index_close(index);
    return failures;
}

static int t_generated_paths_ignored(const char *dir)
{
    int failures = 0;
    vc_write(dir, "src/kept.c", "int kept;\n");
    vc_write(dir, ".claude/commands/kept.md", "tracked command\n");
    vc_write(dir, ".claude/worktrees/copy/engine/entry/main.c", "ignored\n");
    vc_write(dir, ".claude/tmp/scratch.c", "ignored\n");
    vc_write(dir, ".cache/compiler/result", "ignored\n");
    vc_write(dir, ".codeindex/index.kv", "ignored\n");
    vc_write(dir, ".zcl_test_render/page.html", "ignored\n");
    vc_write(dir, "examples/bin/example", "ignored\n");
    vc_write(dir, "vendor/tor/generated.c", "ignored\n");
    vc_write(dir, "vendor/zclassic-ref/source.cc", "ignored\n");
    vc_write(dir, "zcode/build-worker.ed25519", "ignored\n");

    struct vcs_manifest manifest;
    VC_CHECK("ignore: manifest build",
             vcs_manifest_build(dir, NULL, &manifest));
    VC_CHECK("ignore: ordinary source retained",
             manifest_has_path(&manifest, "src/kept.c"));
    VC_CHECK("ignore: tracked Claude command retained",
             manifest_has_path(&manifest, ".claude/commands/kept.md"));
    VC_CHECK("ignore: agent worktree pruned",
             !manifest_has_path(&manifest,
                                ".claude/worktrees/copy/engine/entry/main.c"));
    VC_CHECK("ignore: generated roots pruned",
             manifest.count == 2);
    vcs_manifest_free(&manifest);
    return failures;
}

/* A write/search-only parent permits mkdir/link but refuses the directory
 * open required by a durability barrier. Restore permissions before checks. */
#if !defined(_WIN32)
static int t_store_init_parent_barrier(const char *path)
{
    int failures = 0;
    bool restricted = chmod(path, 0300) == 0;
    bool initialized = restricted && vcs_object_store_init(path);
    bool init_retry = restricted && vcs_object_store_init(path);
    bool restored = chmod(path, 0700) == 0;
    VC_CHECK("store init refuses unflushable parent", restricted && restored && !initialized);
    VC_CHECK("store init retry cannot bypass parent barrier", !init_retry);
    VC_CHECK("store init retry", vcs_object_store_init(path));
    return failures;
}

static int t_object_shard_parent_barrier(const char *path)
{
    int failures = 0;
    char objects[4096];
    int n = snprintf(objects, sizeof(objects), "%s/.zvcs/objects", path);
    VC_CHECK("shard parent path", n > 0 && (size_t)n < sizeof(objects));
    if (n <= 0 || (size_t)n >= sizeof(objects)) return failures;
    bool restricted = chmod(objects, 0300) == 0;
    const uint8_t bytes[] = "new shard needs its parent barrier";
    uint8_t root[32];
    bool put = restricted && vcs_object_put(path, bytes, sizeof(bytes), VCS_TAG_BLOB, root);
    bool put_retry = restricted && vcs_object_put(path, bytes, sizeof(bytes), VCS_TAG_BLOB, root);
    bool repaired = false;
    bool repair_retry = restricted && vcs_object_put_repair(path, bytes, sizeof(bytes),
        VCS_TAG_BLOB, root, &repaired);
    bool addressed_retry = restricted && vcs_object_put_addressed_repair(path, root,
        bytes, sizeof(bytes), &repaired);
    bool restored = chmod(objects, 0700) == 0;
    VC_CHECK("new shard refuses unflushable parent", restricted && restored && !put);
    VC_CHECK("dedup retry cannot bypass parent barrier", !put_retry);
    VC_CHECK("verified repair retry cannot bypass parent barrier", !repair_retry);
    VC_CHECK("addressed repair retry cannot bypass parent barrier", !addressed_retry);
    VC_CHECK("object retry after restored parent", vcs_object_put(path, bytes, sizeof(bytes), VCS_TAG_BLOB, root));
    return failures;
}

static int t_object_parent_barriers(const char *repo)
{
    int failures = 0;
    char path[4096];
    int n = snprintf(path, sizeof(path), "%s/parent-barriers", repo);
    VC_CHECK("parent barriers fixture path", n > 0 && (size_t)n < sizeof(path));
    if (failures) return failures;
    VC_CHECK("parent barriers fixture mkdir", mkdir(path, 0700) == 0);
    if (failures) return failures;
    /* Root bypasses the permission fault; it cannot qualify this witness. */
    VC_CHECK("parent barriers require unprivileged permission enforcement", geteuid() != 0);
    if (failures) return failures;
    failures += t_store_init_parent_barrier(path);
    failures += t_object_shard_parent_barrier(path);
    return failures;
}
#endif

static int t_object_repair_flushes(const char *repo, const uint8_t *data,
                                 size_t len, const uint8_t address[32])
{
    int failures = 0;
    bool replaced = false;
    uint8_t hash[32];
    unsigned long flushes = platform_private_flush_events();
    VC_CHECK("replace corrupt object",
             vcs_object_put_repair(repo, data, len, VCS_TAG_BLOB, hash, &replaced) && replaced);
    VC_CHECK("replacement flushes staged file and three directories",
             platform_private_flush_events() - flushes == 4);
    uint8_t *got = NULL;
    size_t glen = 0;
    VC_CHECK("replacement reads back under original address",
             vcs_object_get(repo, address, VCS_TAG_BLOB, &got, &glen) == 0 &&
             glen == len && got && memcmp(got, data, len) == 0);
    free(got);
    return failures;
}

/* ── test 2/3: object store dedup + verify-on-read ──────────────── */
static int t_object_store(const char *repo)
{
    int failures = 0;
    VC_CHECK("store_init", vcs_object_store_init(repo));

    const uint8_t data[] = "the quick brown fox";
    uint8_t h1[32], h2[32];
    unsigned long flushes = platform_private_flush_events();
    VC_CHECK("put1", vcs_object_put(repo, data, sizeof(data), VCS_TAG_BLOB, h1));
    VC_CHECK("fresh put flushes staged file and three directories",
             platform_private_flush_events() - flushes == 4);
    int before = vc_count_objects(repo);
    VC_CHECK("put2 (dup)", vcs_object_put(repo, data, sizeof(data), VCS_TAG_BLOB, h2));
    int after = vc_count_objects(repo);
    VC_CHECK("dedup same hash", memcmp(h1, h2, 32) == 0);
    VC_CHECK("dedup no new object", before == after && before >= 1);
    VC_CHECK("has", vcs_object_has(repo, h1));

    uint8_t *got = NULL; size_t glen = 0;
    VC_CHECK("get", vcs_object_get(repo, h1, VCS_TAG_BLOB, &got, &glen) == 0);
    VC_CHECK("get bytes", glen == sizeof(data) && got && memcmp(got, data, glen) == 0);
    free(got);

    /* wrong tag => hash mismatch => rejected */
    uint8_t *g2 = NULL; size_t g2len = 0;
    VC_CHECK("get wrong tag rejected",
             vcs_object_get(repo, h1, VCS_TAG_MANIFEST, &g2, &g2len) != 0);
    free(g2);

    /* corrupt the object file on disk => verify-on-read rejects it */
    char hex[65];
    static const char hd[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) { hex[2*i] = hd[(h1[i]>>4)&0xf]; hex[2*i+1] = hd[h1[i]&0xf]; }
    hex[64] = '\0';
    char opath[4096];
    snprintf(opath, sizeof(opath), "%s/.zvcs/objects/%c%c/%s", repo, hex[0], hex[1], hex + 2);
#if !defined(_WIN32)
    char crash_alias[4096];
    snprintf(crash_alias, sizeof(crash_alias),
             "%s/.zvcs/objects/tmp/.put.crash-fixture", repo);
    VC_CHECK("crash fixture links staged CAS name", link(opath, crash_alias) == 0);
    struct stat linked, repaired;
    VC_CHECK("crash fixture has two names",
             stat(opath, &linked) == 0 && linked.st_nlink == 2);
    uint8_t *recovered_bytes = NULL; size_t recovered_len = 0;
    VC_CHECK("CAS read repairs exact staged alias",
             vcs_object_get(repo, h1, VCS_TAG_BLOB,
                            &recovered_bytes, &recovered_len) == 0);
    VC_CHECK("recovered CAS bytes remain exact",
             recovered_len == sizeof(data) && recovered_bytes &&
             memcmp(recovered_bytes, data, recovered_len) == 0);
    free(recovered_bytes);
    VC_CHECK("crash alias retired and CAS has one name",
             lstat(crash_alias, &repaired) != 0 && errno == ENOENT &&
             stat(opath, &repaired) == 0 && repaired.st_nlink == 1);
#endif
    int fd = open(opath, O_WRONLY);
    if (fd >= 0) { uint8_t bad = 0xff; TEST_DISCARD(pwrite(fd, &bad, 1, 0)); close(fd); }
    uint8_t *g3 = NULL; size_t g3len = 0;
    VC_CHECK("verify-on-read catches corruption",
             vcs_object_get(repo, h1, VCS_TAG_BLOB, &g3, &g3len) != 0);
    free(g3);

    failures += t_object_repair_flushes(repo, data, sizeof(data), h1);
    return failures;
}

/* Build a small worktree with a known file set. */
static void seed_worktree(const char *dir)
{
    vc_write(dir, "readme.txt", "hello world\n");
    vc_write(dir, "engine/entry/main.c", "int main(void){return 0;}\n");
    vc_write(dir, "src/util.c", "void u(void){}\n");
    vc_write(dir, "docs/notes.md", "# notes\n");
}

static int t_logged_commit_cas_recovery(const char *dir)
{
    int failures = 0;
    seed_worktree(dir);
    struct vcs_repo *repo = vcs_open(dir);
    VC_CHECK("commit recovery: repository opens", repo != NULL);
    if (!repo) return failures + 1;
    struct vcs_snapshot_meta meta = {
        .verdict_status = 1, .phase = "green", .task_ref = "durable-log",
    };
    uint8_t commit_root[32];
    bool snapped = vcs_snapshot(repo, &meta, commit_root) == VCS_OK;
    VC_CHECK("commit recovery: complete record and HEAD persist", snapped);
    vcs_close(repo);
    if (!snapped) return failures;
    char hex[65], path[4096];
    zcl_hex_encode(commit_root, 32, hex);
    int n = snprintf(path, sizeof(path), "%s/.zvcs/objects/%.2s/%s",
                     dir, hex, hex + 2);
    int fd = n > 0 && (size_t)n < sizeof(path)
        ? open(path, O_WRONLY) : -1;
    uint8_t poison = 0xff;
    bool damaged = fd >= 0 && pwrite(fd, &poison, 1, 0) == 1;
    if (fd >= 0) close(fd);
    VC_CHECK("commit recovery: by-id object is malformed", damaged);
    repo = vcs_open(dir);
    VC_CHECK("commit recovery: repository reopens", repo != NULL);
    if (!repo) return failures + 1;
    size_t changes = SIZE_MAX;
    VC_CHECK("commit recovery: HEAD reloads from exact logged record",
             damaged && vcs_status(repo, NULL, NULL, &changes) == VCS_OK &&
             changes == 0);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    VC_CHECK("commit recovery: original CAS root reloads",
             vcs_object_get(dir, commit_root, VCS_TAG_COMMIT,
                            &wire, &wire_len) == 0 &&
             wire_len == VCS_COMMIT_PREIMAGE_BYTES);
    free(wire);
    vcs_close(repo);
    return failures;
}

#if defined(_WIN32)
/* History verbs stay named-refused until POSIX mode capture is qualified.
 * Materialize is a separate byte-reconstruction path and is proven above. */
static int t_windows_history_refused(const char *dir)
{
    int failures = 0;
    seed_worktree(dir);
    struct vcs_repo *r = vcs_open(dir);
    VC_CHECK("vcs_open named Windows NULL", r == NULL);

    uint8_t out[32];
    uint8_t zero[32] = {0};
    memset(out, 0xa5, sizeof(out));
    struct vcs_snapshot_meta meta = {0};
    meta.phase = "green";
    VC_CHECK("snapshot named Windows refusal",
             vcs_snapshot(r, &meta, out) == VCS_REFUSED);
    VC_CHECK("snapshot refusal clears commit id",
             memcmp(out, zero, sizeof(zero)) == 0);

    size_t nc = 999;
    VC_CHECK("status named Windows refusal",
             vcs_status(r, NULL, NULL, &nc) == VCS_REFUSED && nc == 0);
    VC_CHECK("log named Windows refusal",
             vcs_log(r, 0, NULL, NULL) == VCS_REFUSED);

    uint8_t target[32];
    memset(target, 0x11, sizeof(target));
    memset(out, 0xa5, sizeof(out));
    VC_CHECK("revert named Windows refusal",
             vcs_revert(r, target, NULL, out) == VCS_REFUSED &&
             memcmp(out, zero, sizeof(zero)) == 0);

    memset(out, 0xa5, sizeof(out));
    VC_CHECK("tree capture named Windows refusal",
             vcs_tree_capture_path(dir, out) == VCS_REFUSED &&
             memcmp(out, zero, sizeof(zero)) == 0);
    vcs_close(r);
    return failures;
}
#endif

#if !defined(_WIN32)
/* ── fake vcs_revert_relink_ops activators for the relink-half tests ── */
struct fake_activator {
    int     calls;
    uint8_t seen_hash[32];
};

static bool fake_activate_ok(const uint8_t gen_sha256[32], void *ctx)
{
    struct fake_activator *fa = ctx;
    fa->calls++;
    memcpy(fa->seen_hash, gen_sha256, 32);
    return true;
}

static bool fake_activate_fail(const uint8_t gen_sha256[32], void *ctx)
{
    struct fake_activator *fa = ctx;
    fa->calls++;
    memcpy(fa->seen_hash, gen_sha256, 32);
    return false;
}

/* Collect every commit id vcs_log() walks, to prove a relink revert is
 * append-only (nothing already in commits.log is ever overwritten or
 * dropped). */
#define LOG_ID_COLLECT_MAX 64
struct log_id_collect {
    uint8_t ids[LOG_ID_COLLECT_MAX][32];
    size_t  count;
};

static bool log_id_collect_cb(const struct vcs_commit *c,
                              const uint8_t commit_id[32], void *user)
{
    (void)c;
    struct log_id_collect *lc = user;
    if (lc->count < LOG_ID_COLLECT_MAX)
        memcpy(lc->ids[lc->count], commit_id, 32);
    lc->count++;
    return true;
}

static bool log_ids_contains(const struct log_id_collect *lc,
                             const uint8_t id[32])
{
    size_t n = lc->count < LOG_ID_COLLECT_MAX ? lc->count : LOG_ID_COLLECT_MAX;
    for (size_t i = 0; i < n; i++)
        if (memcmp(lc->ids[i], id, 32) == 0)
            return true;
    return false;
}

/* ── test 4/5/9: snapshot / status / revert / timing ────────────── */
static int t_snapshot_status_revert(const char *dir)
{
    int failures = 0;
    seed_worktree(dir);

    struct vcs_repo *r = vcs_open(dir);
    VC_CHECK("vcs_open", r != NULL);
    if (!r) return failures + 1;

    struct vcs_snapshot_meta meta = {0};
    meta.verdict_status = 1;
    meta.phase = "green";
    meta.agent_id = "test-agent";
    meta.task_ref = "seed";
    uint8_t c1[32];
    VC_CHECK("snapshot c1", vcs_snapshot(r, &meta, c1) == VCS_OK);

    /* clean status = 0 changes */
    size_t nc = 999;
    VC_CHECK("status clean", vcs_status(r, NULL, NULL, &nc) == VCS_OK && nc == 0);

    /* timing: warm status < 20ms */
    struct timespec a, b;
    platform_time_monotonic_timespec(&a);
    vcs_status(r, NULL, NULL, &nc);
    platform_time_monotonic_timespec(&b);
    double status_ms = (double)(b.tv_sec - a.tv_sec) * 1000.0 +
                       (double)(b.tv_nsec - a.tv_nsec) / 1e6;
    printf("  vcs_core: warm status = %.2f ms\n", status_ms);
    VC_CHECK("status < 20ms warm", status_ms < 20.0);

    /* edit one file -> exactly 1 modified */
    vc_write(dir, "engine/entry/main.c", "int main(void){return 42;}\n");
    struct diff_counts d = {0};
    VC_CHECK("status after edit", vcs_status(r, count_cb, &d, &nc) == VCS_OK);
    VC_CHECK("edit=1 modified", d.modified == 1 && d.added == 0 && d.removed == 0);

    /* add a file + remove a file -> 1 added, 1 removed (+1 modified still) */
    vc_write(dir, "src/new.c", "void n(void){}\n");
    char rmpath[4096];
    snprintf(rmpath, sizeof(rmpath), "%s/docs/notes.md", dir);
    unlink(rmpath);
    memset(&d, 0, sizeof(d));
    vcs_status(r, count_cb, &d, &nc);
    VC_CHECK("add/remove/modify counts",
             d.added == 1 && d.removed == 1 && d.modified == 1);

    uint8_t c2[32];
    VC_CHECK("snapshot c2", vcs_snapshot(r, &meta, c2) == VCS_OK);
    VC_CHECK("c1 != c2", memcmp(c1, c2, 32) != 0);

    /* timing: a true 1-file snapshot (everything else warm). The plan target
     * is < 50 ms for a single-file snapshot on the live single-process node.
     * The durable snapshot path is fsync-bound (~5-6 fsyncs), so under the
     * 32-worker parallel test harness fsync contention inflates wall time to
     * hundreds of ms — non-deterministic and NOT an algorithmic property. So
     * we print the snapshot wall time informationally, and hard-gate on the
     * deterministic, contention-free CPU cost instead: a warm manifest build
     * (stat + stat-cache bsearch, zero fsync when nothing changed) — the
     * O(n) core shared by status and snapshot — must stay well under 20 ms. */
    vc_write(dir, "src/util.c", "void u(void){int y=2;(void)y;}\n");
    platform_time_monotonic_timespec(&a);
    uint8_t c3[32];
    int sr = vcs_snapshot(r, &meta, c3);
    platform_time_monotonic_timespec(&b);
    double snap_ms = (double)(b.tv_sec - a.tv_sec) * 1000.0 +
                     (double)(b.tv_nsec - a.tv_nsec) / 1e6;
    printf("  vcs_core: 1-file snapshot = %.2f ms (fsync-bound; target < 50 ms "
           "single-process, inflated under parallel harness)\n", snap_ms);
    VC_CHECK("1-file snapshot ok", sr == VCS_OK);

    /* deterministic algorithmic-core gate: warm manifest build, no changes. */
    struct vcs_manifest warm;
    platform_time_monotonic_timespec(&a);
    bool wb = vcs_manifest_build(dir, vcs_repo_index(r), &warm);
    platform_time_monotonic_timespec(&b);
    double build_ms = (double)(b.tv_sec - a.tv_sec) * 1000.0 +
                      (double)(b.tv_nsec - a.tv_nsec) / 1e6;
    printf("  vcs_core: warm manifest build = %.3f ms\n", build_ms);
    VC_CHECK("warm build ok", wb);
    VC_CHECK("warm build < 20ms (algorithmic core)", build_ms < 20.0);
    vcs_manifest_free(&warm);

    /* after snapshot, status clean again */
    vcs_status(r, NULL, NULL, &nc);
    VC_CHECK("status clean after c2", nc == 0);

    /* revert to c1: worktree must byte-match the seed state */
    uint8_t cr[32];
    VC_CHECK("revert to c1", vcs_revert(r, c1, NULL, cr) == VCS_OK);
    VC_CHECK("revert restored main.c", vc_file_matches(dir, "engine/entry/main.c",
             "int main(void){return 0;}\n"));
    VC_CHECK("revert restored notes.md", vc_file_matches(dir, "docs/notes.md",
             "# notes\n"));
    VC_CHECK("revert deleted new.c", access(
             (snprintf(rmpath, sizeof(rmpath), "%s/src/new.c", dir), rmpath), F_OK) != 0);

    /* NULL relink => source-only revert, no longer ENOTIMPL. */
    vc_write(dir, "engine/entry/main.c", "int main(void){return 7;}\n");
    uint8_t cr2[32];
    VC_CHECK("revert with NULL relink is VCS_OK",
             vcs_revert(r, c1, NULL, cr2) == VCS_OK);
    VC_CHECK("revert NULL relink still restored source",
             vc_file_matches(dir, "engine/entry/main.c", "int main(void){return 0;}\n"));

    /* ── relink half: fake activator ops ─────────────────────────── */
    /* Snapshot a commit that binds a non-zero generation_sha256. */
    uint8_t gen[32];
    for (int i = 0; i < 32; i++) gen[i] = (uint8_t)(0xa0 + i);
    struct vcs_snapshot_meta meta_gen = meta;
    meta_gen.generation_sha256 = gen;
    vc_write(dir, "engine/entry/main.c", "int main(void){return 99;}\n");
    uint8_t c_gen[32];
    VC_CHECK("snapshot with bound generation",
             vcs_snapshot(r, &meta_gen, c_gen) == VCS_OK);

    /* Collect the HEAD-before-relink id and the full set of commit ids seen
     * so far, to prove the relink revert below is append-only (nothing is
     * ever overwritten or dropped from commits.log). */
    struct log_id_collect before = {0};
    VC_CHECK("log walk before relink revert",
             vcs_log(r, 0, log_id_collect_cb, &before) == VCS_OK);
    VC_CHECK("log has c1 before relink revert", log_ids_contains(&before, c1));
    VC_CHECK("log has c_gen before relink revert",
             log_ids_contains(&before, c_gen));

    /* Succeeding activator: records the hash it was called with. */
    struct fake_activator fa = {0};
    struct vcs_revert_relink_ops ok_ops = { fake_activate_ok, &fa };
    uint8_t cr3[32];
    VC_CHECK("revert+relink to a generation-bound commit is VCS_OK",
             vcs_revert(r, c_gen, &ok_ops, cr3) == VCS_OK);
    VC_CHECK("activator invoked exactly once", fa.calls == 1);
    VC_CHECK("activator saw the target commit's generation_sha256",
             memcmp(fa.seen_hash, gen, 32) == 0);
    VC_CHECK("revert+relink restored the generation commit's source",
             vc_file_matches(dir, "engine/entry/main.c", "int main(void){return 99;}\n"));

    /* Append-only: every id seen before is still present, plus the new
     * forward commit, and HEAD advanced to it. */
    struct log_id_collect after = {0};
    VC_CHECK("log walk after relink revert",
             vcs_log(r, 0, log_id_collect_cb, &after) == VCS_OK);
    VC_CHECK("relink revert appended (didn't shrink) the log",
             after.count == before.count + 1);
    for (size_t i = 0; i < before.count; i++)
        VC_CHECK("old commit id still present after relink revert",
                 log_ids_contains(&after, before.ids[i]));
    VC_CHECK("log has the new forward commit", log_ids_contains(&after, cr3));
    uint8_t head_id[32];
    bool have_head = false;
    VC_CHECK("HEAD readable after relink revert",
             vcs_index_ref_get(vcs_repo_index(r), "HEAD", head_id, &have_head));
    VC_CHECK("HEAD advanced to the relink revert's forward commit",
             have_head && memcmp(head_id, cr3, 32) == 0);

    /* Failing/refusing activator: target c_gen again (non-zero generation,
     * so activate_generation is actually invoked). The source revert +
     * forward commit still stand (append-only, never undone) but the call
     * reports VCS_EPARTIAL. */
    vc_write(dir, "engine/entry/main.c", "int main(void){return 123;}\n");
    struct fake_activator fb = {0};
    struct vcs_revert_relink_ops fail_ops = { fake_activate_fail, &fb };
    uint8_t cr4[32];
    VC_CHECK("revert+relink with a refusing activator is VCS_EPARTIAL",
             vcs_revert(r, c_gen, &fail_ops, cr4) == VCS_EPARTIAL);
    VC_CHECK("refusing activator was still invoked", fb.calls == 1);
    VC_CHECK("refusing activator saw the target's generation_sha256",
             memcmp(fb.seen_hash, gen, 32) == 0);
    VC_CHECK("VCS_EPARTIAL: source revert still stood",
             vc_file_matches(dir, "engine/entry/main.c", "int main(void){return 99;}\n"));
    uint8_t head_id2[32];
    have_head = false;
    VC_CHECK("HEAD advanced past VCS_EPARTIAL's forward commit too",
             vcs_index_ref_get(vcs_repo_index(r), "HEAD", head_id2, &have_head) &&
             have_head && memcmp(head_id2, cr4, 32) == 0);

    /* relink with an all-zero-generation target: nothing to activate, the
     * activator must never be called, and the result is still VCS_OK. */
    struct fake_activator fc = {0};
    struct vcs_revert_relink_ops unused_ops = { fake_activate_fail, &fc };
    uint8_t cr5[32];
    VC_CHECK("revert+relink to a zero-generation commit skips activation",
             vcs_revert(r, c1, &unused_ops, cr5) == VCS_OK);
    VC_CHECK("activator never called for an all-zero generation_sha256",
             fc.calls == 0);

    /* log newest-first: at least the commits we made, HEAD first. */
    vcs_close(r);
    return failures;
}

/* ── test 11: revert atomicity — a mid-restore failure is all-or-nothing ──
 *
 * Proves the two-phase restore contract: if any target file cannot be staged,
 * the revert fails WITHOUT touching the live worktree (no file matches the
 * target, no delete is applied, no staging temp is left behind), and the same
 * revert then succeeds once the fault is cleared. */
static int t_revert_atomic_failure(const char *dir)
{
    int failures = 0;
    vc_write(dir, "aaa.c", "AAA-A\n");
    vc_write(dir, "keep.c", "KEEP\n");
    vc_write(dir, "zzz/inner.c", "INNER-A\n");

    struct vcs_repo *r = vcs_open(dir);
    VC_CHECK("atomic: vcs_open", r != NULL);
    if (!r) return failures + 1;

    struct vcs_snapshot_meta meta = {0};
    meta.verdict_status = 1;
    meta.phase = "green";
    meta.task_ref = "atomic-seed";
    uint8_t c1[32];
    VC_CHECK("atomic: snapshot c1", vcs_snapshot(r, &meta, c1) == VCS_OK);

    /* Mutate the worktree away from c1, and poison the restore of one target
     * file by replacing its parent directory ("zzz") with a regular file — so
     * staging "zzz/inner.c" fails with ENOTDIR. This is deterministic
     * regardless of uid (unlike a read-only parent, which root bypasses).
     * "aaa.c" is a separate modified file that stages cleanly BEFORE the
     * poisoned one, so the failure must also unwind aaa.c's staged temp. */
    vc_write(dir, "aaa.c", "AAA-CHANGED\n");
    char p[4096];
    snprintf(p, sizeof(p), "%s/zzz/inner.c", dir); unlink(p);
    snprintf(p, sizeof(p), "%s/zzz", dir); rmdir(p);
    vc_write(dir, "zzz", "BLOCKER\n");

    /* Pre-revert snapshot of the worktree bytes. */
    VC_CHECK("atomic: pre aaa.c", vc_file_matches(dir, "aaa.c", "AAA-CHANGED\n"));
    VC_CHECK("atomic: pre keep.c", vc_file_matches(dir, "keep.c", "KEEP\n"));
    VC_CHECK("atomic: pre zzz(file)", vc_file_matches(dir, "zzz", "BLOCKER\n"));

    /* Revert must FAIL and leave the worktree exactly as it was — matching
     * neither a clean revert nor a half-applied hybrid. */
    uint8_t cr[32];
    int rc = vcs_revert(r, c1, NULL, cr);
    VC_CHECK("atomic: revert reports error (not VCS_OK)", rc != VCS_OK);
    VC_CHECK("atomic: phase-1 failure returns VCS_ERR", rc == VCS_ERR);

    VC_CHECK("atomic: aaa.c NOT flipped (still pre-revert bytes)",
             vc_file_matches(dir, "aaa.c", "AAA-CHANGED\n"));
    VC_CHECK("atomic: keep.c unchanged",
             vc_file_matches(dir, "keep.c", "KEEP\n"));
    VC_CHECK("atomic: zzz delete NOT applied (still the blocker file)",
             vc_file_matches(dir, "zzz", "BLOCKER\n"));
    VC_CHECK("atomic: no .zvcstmp left behind after failure",
             vc_count_temps(dir) == 0);

    /* Recoverable: clear the blocker and the same revert now succeeds cleanly. */
    snprintf(p, sizeof(p), "%s/zzz", dir); unlink(p);
    uint8_t cr2[32];
    VC_CHECK("atomic: revert succeeds after clearing the blocker",
             vcs_revert(r, c1, NULL, cr2) == VCS_OK);
    VC_CHECK("atomic: recovered aaa.c restored to c1",
             vc_file_matches(dir, "aaa.c", "AAA-A\n"));
    VC_CHECK("atomic: recovered zzz/inner.c restored to c1",
             vc_file_matches(dir, "zzz/inner.c", "INNER-A\n"));
    VC_CHECK("atomic: no .zvcstmp after successful recovery",
             vc_count_temps(dir) == 0);

    vcs_close(r);
    return failures;
}

/* ── test 6: index delete -> rebuild identity ───────────────────── */
static int t_index_rebuild(const char *dir)
{
    int failures = 0;
    seed_worktree(dir);
    struct vcs_repo *r = vcs_open(dir);
    VC_CHECK("open for rebuild", r != NULL);
    if (!r) return failures + 1;

    struct vcs_snapshot_meta meta = {0};
    meta.phase = "green";
    uint8_t c1[32];
    vcs_snapshot(r, &meta, c1);
    vc_write(dir, "src/util.c", "void u(void){int x=1;(void)x;}\n");
    uint8_t c2[32];
    vcs_snapshot(r, &meta, c2);

    uint8_t head_before[32], pin_before[32];
    bool hf = false, pf = false;
    vcs_index_ref_get(vcs_repo_index(r), "HEAD", head_before, &hf);
    vcs_index_seal_pin_get(vcs_repo_index(r), pin_before, &pf);
    VC_CHECK("HEAD present pre-rebuild", hf && memcmp(head_before, c2, 32) == 0);
    vcs_close(r);

    /* delete the derived index (+ wal/shm) */
    char p[4096];
    snprintf(p, sizeof(p), "%s/.zvcs/index.kv", dir); unlink(p);
    snprintf(p, sizeof(p), "%s/.zvcs/index.kv-wal", dir); unlink(p);
    snprintf(p, sizeof(p), "%s/.zvcs/index.kv-shm", dir); unlink(p);

    struct vcs_index *idx = vcs_index_open(dir);
    VC_CHECK("reopen index after delete", idx != NULL);
    VC_CHECK("rebuild", idx && vcs_index_rebuild(idx, dir));
    uint8_t head_after[32], pin_after[32];
    hf = pf = false;
    vcs_index_ref_get(idx, "HEAD", head_after, &hf);
    vcs_index_seal_pin_get(idx, pin_after, &pf);
    VC_CHECK("HEAD identical after rebuild",
             hf && memcmp(head_after, head_before, 32) == 0);
    VC_CHECK("seal_pin identical after rebuild",
             pf && memcmp(pin_after, pin_before, 32) == 0);
    vcs_index_close(idx);

    /* reopen repo: worktree unchanged => status clean (stat-cache rebuilt) */
    r = vcs_open(dir);
    size_t nc = 999;
    vcs_status(r, NULL, NULL, &nc);
    VC_CHECK("status clean after rebuild", nc == 0);
    vcs_close(r);
    return failures;
}

/* ── test 7: torn commits.log tail -> recover last complete commit ── */
static int t_torn_commit_log(const char *dir)
{
    int failures = 0;
    seed_worktree(dir);
    struct vcs_repo *r = vcs_open(dir);
    if (!r) return failures + 1;
    struct vcs_snapshot_meta meta = {0};
    meta.phase = "g";
    uint8_t c1[32];
    vcs_snapshot(r, &meta, c1);
    vc_write(dir, "readme.txt", "v2\n");
    uint8_t c2[32];
    vcs_snapshot(r, &meta, c2);
    vcs_close(r);

    /* Truncate the last few bytes of commits.log so the trailing event is
     * torn. event_log_open recovers by truncating the partial tail; rebuild
     * then recovers HEAD from the last complete commit (c1). */
    char logp[4096];
    snprintf(logp, sizeof(logp), "%s/.zvcs/commits.log", dir);
    struct stat st;
    VC_CHECK("stat commits.log", stat(logp, &st) == 0);
    /* lop off 10 bytes (into the last event's sentinel/payload) */
    VC_CHECK("truncate tail", truncate(logp, st.st_size - 10) == 0);

    struct vcs_index *idx = vcs_index_open(dir);
    VC_CHECK("rebuild after torn", idx && vcs_index_rebuild(idx, dir));
    uint8_t head[32];
    bool hf = false;
    vcs_index_ref_get(idx, "HEAD", head, &hf);
    VC_CHECK("HEAD == last complete commit (c1)",
             hf && memcmp(head, c1, 32) == 0);
    vcs_index_close(idx);
    return failures;
}

/* S450 regression begin: also compiled by the isolated sanitizer runner. */
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "base/cleanse.h"

static bool seal_pq_random(void *ctx, uint8_t *out, size_t n)
{
    (void)ctx;
    for (size_t i = 0; i < n; ++i) out[i] = (uint8_t)(i + 7);
    return true;
}

static int t_seal_pq(void)
{
    int failures = 0;
    struct vcs_seal_pq seal = {.sealed_at_unix = UINT64_MAX,
        .file_count = 17, .seal_flags = UINT32_MAX, .seal_label = "core/release-450.v1"};
    memset(seal.tree_root, 1, 32);
    memset(seal.commit_root, 2, 32);
    memset(seal.policy_root, 3, 32);
    uint8_t sk[96], wire[VCS_SEAL_PQ_WIRE_BYTES], saved[sizeof wire];
    struct vcs_seal_pq decoded = {0}, changed;
    size_t len = 0;
    bool keyed = zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, seal_pq_random,
        NULL, seal.sealer_pk, 48, sk, sizeof sk) == ZCL_SLHDSA_OK;
    VC_CHECK("pq keygen", keyed);
    bool signed_ok = keyed && vcs_seal_pq_sign(&seal, sk, sizeof sk, wire, sizeof wire, &len);
    VC_CHECK("pq sign exact wire", signed_ok && len == sizeof wire);
    if (!signed_ok) { memory_cleanse(sk, sizeof sk); return failures + 1; }
    memcpy(saved, wire, sizeof wire);
    VC_CHECK("pq verify pinned", vcs_seal_pq_verify(wire, len, seal.sealer_pk, &decoded));
    VC_CHECK("pq matches all fields", vcs_seal_pq_matches_seal(&seal, &decoded));
    VC_CHECK("pq verify unpinned", vcs_seal_pq_verify(wire, len, NULL, &decoded));
    uint8_t pin[48] = {0};
    VC_CHECK("pq wrong pin", !vcs_seal_pq_verify(wire, len, pin, &decoded));
    const size_t offsets[] = {0,32,64,96,144,152,160,164,228,sizeof wire-1};
    bool rejected = true;
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; ++i) {
        wire[offsets[i]] ^= 1;
        rejected &= !vcs_seal_pq_verify(wire, len, NULL, &decoded);
        wire[offsets[i]] ^= 1;
    }
    VC_CHECK("pq every bound field and signature tamper", rejected);
    VC_CHECK("pq truncated", !vcs_seal_pq_verify(wire, len-1, NULL, &decoded));
    VC_CHECK("pq oversized", !vcs_seal_pq_verify(wire, len+1, NULL, &decoded));
    changed = seal; changed.file_count = 0;
    VC_CHECK("pq zero files", !vcs_seal_pq_sign(&changed, sk, sizeof sk, wire, len, &len));
    changed = seal; memset(changed.seal_label, 'a', 64);
    VC_CHECK("pq unterminated label", !vcs_seal_pq_sign(&changed, sk, sizeof sk, wire, sizeof wire, &len));
    changed = seal; changed.seal_label[0] = 0;
    VC_CHECK("pq empty label", !vcs_seal_pq_sign(&changed, sk, sizeof sk, wire, sizeof wire, &len));
    changed = seal; changed.seal_label[63] = 'x';
    VC_CHECK("pq label padding", !vcs_seal_pq_sign(&changed, sk, sizeof sk, wire, sizeof wire, &len));
    changed = seal; changed.seal_label[0] = 'A';
    VC_CHECK("pq label alphabet", !vcs_seal_pq_sign(&changed, sk, sizeof sk, wire, sizeof wire, &len));
    VC_CHECK("pq short output", !vcs_seal_pq_sign(&seal, sk, sizeof sk, wire, sizeof wire-1, &len));
    VC_CHECK("pq wrong key length", !vcs_seal_pq_sign(&seal, sk, sizeof sk-1, wire, sizeof wire, &len));
    VC_CHECK("pq null length", !vcs_seal_pq_sign(&seal, sk, sizeof sk, wire, sizeof wire, NULL));
    VC_CHECK("pq null metadata", !vcs_seal_pq_sign(NULL, sk, sizeof sk, wire, sizeof wire, &len));
    VC_CHECK("pq failure preserves wire", memcmp(wire, saved, sizeof wire) == 0);
    changed = seal; changed.policy_root[0] ^= 1;
    VC_CHECK("pq mismatch", !vcs_seal_pq_matches_seal(&seal, &changed));
    union { struct vcs_seal_pq seal; size_t len; uint8_t bytes[VCS_SEAL_PQ_WIRE_BYTES + 256]; } alias;
    memset(&alias, 0, sizeof alias); alias.seal = seal;
    VC_CHECK("pq output metadata alias", !vcs_seal_pq_sign(&alias.seal, sk, sizeof sk, alias.bytes, sizeof alias.bytes, &len));
    VC_CHECK("pq output length alias", !vcs_seal_pq_sign(&seal, sk, sizeof sk, alias.bytes, sizeof alias.bytes, &alias.len));
    VC_CHECK("pq output secret alias", !vcs_seal_pq_sign(&seal, alias.bytes, sizeof sk, alias.bytes, sizeof alias.bytes, &len));
    memcpy(alias.bytes, saved, sizeof saved);
    VC_CHECK("pq verify output alias", !vcs_seal_pq_verify(alias.bytes, sizeof saved, NULL, &alias.seal));
    VC_CHECK("pq verify pin alias", !vcs_seal_pq_verify(alias.bytes, sizeof saved, alias.bytes+96, &decoded));
    VC_CHECK("pq wrapping output", !vcs_seal_pq_sign(&seal, sk, sizeof sk,
        (uint8_t *)(uintptr_t)(UINTPTR_MAX-7), sizeof wire, &len));
    union { struct vcs_seal_pq seal; size_t len; uint8_t bytes[sizeof wire + 512]; } tail;
    memset(&tail, 0, sizeof tail);
    memcpy(tail.bytes + sizeof wire, sk, sizeof sk);
    len = 123;
    VC_CHECK("pq full capacity overlap", !vcs_seal_pq_sign(&seal,
        tail.bytes + sizeof wire, sizeof sk, tail.bytes, sizeof tail.bytes, &len));
    VC_CHECK("pq rejected capacity preserves length", len == 123);
    alias.seal = seal;
    unsigned char alias_before[sizeof alias.seal];
    memcpy(alias_before, &alias.seal, sizeof alias_before);
    VC_CHECK("pq input metadata secret alias", !vcs_seal_pq_sign(&alias.seal,
        alias.bytes, sizeof sk, wire, sizeof wire, &len));
    VC_CHECK("pq metadata length alias", !vcs_seal_pq_sign(&alias.seal,
        sk, sizeof sk, wire, sizeof wire, &alias.len));
    VC_CHECK("pq secret length alias", !vcs_seal_pq_sign(&seal,
        alias.bytes, sizeof sk, wire, sizeof wire, &alias.len));
    VC_CHECK("pq verify pin output alias", !vcs_seal_pq_verify(wire,
        sizeof wire, alias.bytes, &alias.seal));
    VC_CHECK("pq matches self alias", !vcs_seal_pq_matches_seal(&seal, &seal));
    VC_CHECK("pq wrapping verify", !vcs_seal_pq_verify(
        (const uint8_t *)(uintptr_t)(UINTPTR_MAX-7), sizeof wire, NULL, &decoded));
    VC_CHECK("pq null verify output", !vcs_seal_pq_verify(wire, sizeof wire, NULL, NULL));
    VC_CHECK("pq aliases preserve caller state", len == 123 &&
        memcmp(&alias.seal, alias_before, sizeof alias_before) == 0 && memcmp(wire, saved, sizeof wire) == 0);
    uint8_t signature[VCS_SEAL_PQ_SIGNATURE_BYTES];
    wire[152] = 0; /* canonical, correctly signed metadata with zero file_count */
    size_t signature_len = 0;
    bool forged = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_SEAL_PQ_DOMAIN, wire, VCS_SEAL_PQ_METADATA_BYTES, sk, sizeof sk,
        signature, sizeof signature, &signature_len);
    memcpy(wire + VCS_SEAL_PQ_METADATA_BYTES, signature, sizeof signature);
    VC_CHECK("pq signed zero-file metadata rejected", forged &&
        !vcs_seal_pq_verify(wire, sizeof wire, NULL, &decoded));
    memcpy(wire, saved, sizeof wire);
    sk[0] ^= 1;
    VC_CHECK("pq inconsistent secret self verify", !vcs_seal_pq_sign(&seal, sk, sizeof sk, wire, sizeof wire, &len));
    VC_CHECK("pq self verify failure preserves outputs", len == 123 && memcmp(wire, saved, sizeof wire) == 0);
    memory_cleanse(sk, sizeof sk);
    return failures;
}
/* S450 regression end. */
/* Compute the sealset the worktree would produce right now. */
static bool compute_current_sealset(struct vcs_repo *r, uint8_t out[32])
{
    struct vcs_manifest m;
    if (!vcs_manifest_build(vcs_repo_root(r) ? vcs_repo_root(r) : "",
                            vcs_repo_index(r), &m))
        return false;
    char **globs = NULL; size_t ng = 0;
    if (!vcs_seal_load_globs(vcs_repo_root(r), &globs, &ng)) {
        vcs_manifest_free(&m);
        return false;
    }
    bool ok = vcs_sealset_hash(&m, globs, ng, out);
    vcs_seal_free_globs(globs, ng);
    vcs_manifest_free(&m);
    return ok;
}

/* ── test 8: seal refusal + token accept + forged reject ────────── */
static int t_seal(const char *dir)
{
    int failures = 0;
    seed_worktree(dir);
    /* seal the "sealed/" subtree */
    vc_write(dir, ".zvcs/sealed_paths", "sealed/\n");
    vc_write(dir, "sealed/consensus.txt", "RULE=1\n");

    struct vcs_repo *r = vcs_open(dir);
    VC_CHECK("seal: open", r != NULL);
    if (!r) return failures + 1;
    struct vcs_snapshot_meta meta = {0};
    meta.phase = "g";
    uint8_t c1[32];
    VC_CHECK("seal: initial snapshot pins", vcs_snapshot(r, &meta, c1) == VCS_OK);

    /* edit a NON-sealed file => snapshot OK (sealset unchanged) */
    vc_write(dir, "readme.txt", "changed\n");
    uint8_t c2[32];
    VC_CHECK("seal: unsealed edit OK", vcs_snapshot(r, &meta, c2) == VCS_OK);

    /* edit a SEALED file => REFUSED */
    vc_write(dir, "sealed/consensus.txt", "RULE=2\n");
    uint8_t c3[32];
    VC_CHECK("seal: sealed edit REFUSED", vcs_snapshot(r, &meta, c3) == VCS_REFUSED);

    /* grant a token authorizing exactly the NEW sealset => snapshot OK */
    uint8_t want[32];
    VC_CHECK("seal: compute new sealset", compute_current_sealset(r, want));
    VC_CHECK("seal: grant token", vcs_seal_grant_unseal(vcs_repo_index(r), want));
    uint8_t c4[32];
    VC_CHECK("seal: token accepted", vcs_snapshot(r, &meta, c4) == VCS_OK);

    /* token is one-shot: a further sealed edit is refused again */
    vc_write(dir, "sealed/consensus.txt", "RULE=3\n");
    uint8_t c5[32];
    VC_CHECK("seal: token was one-shot (REFUSED)",
             vcs_snapshot(r, &meta, c5) == VCS_REFUSED);

    /* forged/mismatched token (authorizes a DIFFERENT sealset) => REFUSED */
    uint8_t forged[32];
    memset(forged, 0xab, 32);
    VC_CHECK("seal: grant forged token", vcs_seal_grant_unseal(vcs_repo_index(r), forged));
    uint8_t c6[32];
    VC_CHECK("seal: forged token REJECTED",
             vcs_snapshot(r, &meta, c6) == VCS_REFUSED);

    vcs_close(r);
    return failures;
}

/* ── test 9: owner-ritual primitives — grant, peek (non-consuming), then
 * snapshot consumes ────────────────────────────────────────────────────
 * The dev.vcs.seal.grant executor (tools/command/native_dev_command.c) is
 * the operator surface for vcs_seal_grant_unseal(); this proves the exact
 * primitive sequence it drives: grant a token for the CURRENT sealset,
 * confirm vcs_seal_peek() reports OK for it any number of times WITHOUT
 * consuming it, then vcs_snapshot() spends the token and re-pins, and a
 * FURTHER sealed change afterward is refused again (one-shot proven). */
static int t_seal_grant_operator_ritual(const char *dir)
{
    int failures = 0;
    seed_worktree(dir);
    vc_write(dir, ".zvcs/sealed_paths", "sealed/\n");
    vc_write(dir, "sealed/consensus.txt", "RULE=1\n");

    struct vcs_repo *r = vcs_open(dir);
    VC_CHECK("seal-grant: open", r != NULL);
    if (!r) return failures + 1;
    struct vcs_snapshot_meta meta = {0};
    meta.phase = "g";
    uint8_t c1[32];
    VC_CHECK("seal-grant: initial snapshot pins", vcs_snapshot(r, &meta, c1) == VCS_OK);

    vc_write(dir, "sealed/consensus.txt", "RULE=2\n");
    uint8_t want[32];
    VC_CHECK("seal-grant: compute new sealset", compute_current_sealset(r, want));
    VC_CHECK("seal-grant: grant token", vcs_seal_grant_unseal(vcs_repo_index(r), want));

    VC_CHECK("seal-grant: peek OK (non-consuming)",
             vcs_seal_peek(vcs_repo_index(r), want) == VCS_SEAL_OK);
    VC_CHECK("seal-grant: peek again still OK (token not spent by peek)",
             vcs_seal_peek(vcs_repo_index(r), want) == VCS_SEAL_OK);

    uint8_t c2[32];
    VC_CHECK("seal-grant: snapshot consumes token and re-pins",
             vcs_snapshot(r, &meta, c2) == VCS_OK);

    /* One-shot: a FURTHER sealed change now needs a NEW grant. */
    vc_write(dir, "sealed/consensus.txt", "RULE=3\n");
    uint8_t c3[32];
    VC_CHECK("seal-grant: further sealed change refuses (one-shot proven)",
             vcs_snapshot(r, &meta, c3) == VCS_REFUSED);

    vcs_close(r);
    return failures;
}
#endif

/* ── test: commit record round-trips + self-hash catches tamper ─── */
static int t_commit_record(void)
{
    int failures = 0;
    struct vcs_commit c;
    memset(&c, 0, sizeof(c));
    c.version = VCS_COMMIT_VERSION;
    for (int i = 0; i < 32; i++) {
        c.parent[i] = (uint8_t)(i + 1);
        c.tree_hash[i] = (uint8_t)(i + 0x40);
        c.sealset_hash[i] = (uint8_t)(i + 0x80);
        c.generation_sha256[i] = (uint8_t)(i + 0xC0);
        c.failure_hash[i] = 0;
    }
    c.verdict_status = 7;
    snprintf(c.phase, sizeof(c.phase), "publish");
    c.elapsed_ms = 1234;
    snprintf(c.agent_id, sizeof(c.agent_id), "agent-x");
    snprintf(c.session_id, sizeof(c.session_id), "sess-1");
    snprintf(c.task_ref, sizeof(c.task_ref), "task/42");
    c.committed_at = 1700000000;

    uint8_t rec[VCS_COMMIT_RECORD_BYTES];
    VC_CHECK("commit serialize", vcs_commit_serialize(&c, rec));

    struct vcs_commit d;
    bool self_ok = false;
    VC_CHECK("commit deserialize", vcs_commit_deserialize(rec, sizeof(rec), &d, &self_ok));
    VC_CHECK("commit self_ok", self_ok);
    VC_CHECK("commit fields round-trip",
             d.version == c.version && d.verdict_status == 7 &&
             d.elapsed_ms == 1234 && d.committed_at == 1700000000 &&
             strcmp(d.phase, "publish") == 0 &&
             strcmp(d.agent_id, "agent-x") == 0 &&
             strcmp(d.task_ref, "task/42") == 0 &&
             memcmp(d.tree_hash, c.tree_hash, 32) == 0);

    /* preimage parse matches */
    uint8_t pre[VCS_COMMIT_PREIMAGE_BYTES];
    VC_CHECK("commit preimage", vcs_commit_preimage(&c, pre));
    struct vcs_commit e;
    VC_CHECK("commit parse preimage", vcs_commit_parse_preimage(pre, sizeof(pre), &e));
    VC_CHECK("preimage id matches record",
             memcmp(e.tree_hash, c.tree_hash, 32) == 0 &&
             e.verdict_status == 7);

    /* tamper a preimage byte => self-hash mismatch */
    rec[8] ^= 0x01;
    bool self_ok2 = true;
    vcs_commit_deserialize(rec, sizeof(rec), &d, &self_ok2);
    VC_CHECK("commit self-hash catches tamper", !self_ok2);
    return failures;
}

/* ── test: bounded content.v2 source-swarm wire contract ────────── */
static int t_package_swarm_file_hash_check(
    struct vcs_package_manifest *manifest, const uint8_t *want_file_hash)
{
    int failures = 0;
    uint8_t file_hash[32];
    VC_CHECK("swarm file hash KAT",
             manifest->count == 1 &&
             vcs_package_file_hash(&manifest->files[0], file_hash) &&
             memcmp(file_hash, want_file_hash, 32) == 0);
    return failures;
}

static int t_package_swarm_cancel_round_trip(
    struct vcs_package_swarm_message *message, uint8_t *wire, size_t wire_cap,
    size_t *wire_len, struct vcs_package_swarm_message *parsed,
    const uint8_t *root)
{
    int failures = 0;
    memset(message, 0, sizeof(*message));
    message->type = VCS_PACKAGE_SWARM_CANCEL;
    message->body.cancel.request_id = 24;
    memcpy(message->body.cancel.package_root, root, 32);
    VC_CHECK("swarm cancel round-trip",
             vcs_package_swarm_serialize(message, wire, wire_cap,
                                         wire_len) &&
             vcs_package_swarm_parse(wire, *wire_len, parsed) &&
             parsed->body.cancel.request_id == 24);

    message->body.cancel.request_id = 0;
    VC_CHECK("swarm zero request rejected",
             vcs_package_swarm_wire_size(message) == 0);
    return failures;
}

int package_capsule_wire_tests(void); /* test_package_capsule_wire.c */

static int t_package_swarm(void)
{
    int failures = 0;
    static const uint8_t source[] =
        "int main(void) { return 23; }\n";
    static const uint8_t want_chunk_hash[32] = {
        0xe4,0x19,0x94,0x1e,0x7c,0xe1,0xae,0xc1,
        0xf0,0x90,0x56,0xb3,0x3b,0xa2,0xa8,0x72,
        0xe6,0x52,0xe2,0xca,0x05,0xc9,0x57,0x02,
        0xac,0x60,0xfd,0x18,0x68,0x2c,0xe5,0x49,
    };
    static const uint8_t want_file_hash[32] = {
        0x27,0x21,0x87,0x24,0x81,0x24,0xc6,0x6b,
        0x95,0xd9,0xe6,0xf4,0xda,0xc7,0xea,0x14,
        0x87,0xa6,0xc0,0xba,0x59,0x4c,0xad,0x62,
        0xb0,0x08,0xf4,0xf4,0xb8,0x51,0x4a,0xad,
    };
    static const uint8_t want_package_root[32] = {
        0x49,0x2f,0xba,0xb6,0xc7,0x78,0x2b,0xaa,
        0x2a,0x8d,0x10,0x99,0xe0,0x65,0x79,0x1b,
        0x96,0xea,0xb5,0x31,0x65,0xf7,0x9b,0x5e,
        0x4d,0x83,0x20,0x38,0x2b,0xbb,0x5e,0x21,
    };
    uint8_t chunk_hash[32];
    VC_CHECK("swarm chunk hash",
             vcs_package_chunk_hash(source, sizeof(source) - 1, chunk_hash));
    VC_CHECK("swarm raw chunk hash KAT",
             memcmp(chunk_hash, want_chunk_hash, 32) == 0);

    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    VC_CHECK("swarm manifest add",
             vcs_package_manifest_add(&manifest, "engine/entry/main.c",
                                      VCS_PACKAGE_MODE_FILE,
                                      sizeof(source) - 1, chunk_hash, 1));
    uint8_t root[32];
    VC_CHECK("swarm package root",
             vcs_package_manifest_root(&manifest, root));
    failures += t_package_swarm_file_hash_check(&manifest, want_file_hash);
    VC_CHECK("swarm package root KAT",
             memcmp(root, want_package_root, 32) == 0);
    uint8_t *manifest_wire = NULL;
    size_t manifest_wire_len = 0;
    VC_CHECK("swarm manifest serialize",
             vcs_package_manifest_serialize(&manifest, &manifest_wire,
                                            &manifest_wire_len));

    uint8_t wire[2048];
    size_t wire_len = 0;
    struct vcs_package_swarm_message message = {
        .type = VCS_PACKAGE_SWARM_ANNOUNCE,
    };
    memcpy(message.body.announce.package_root, root, 32);
    message.body.announce.manifest_bytes = (uint32_t)manifest_wire_len;
    message.body.announce.file_count = 1;
    message.body.announce.total_bytes = sizeof(source) - 1;
    message.body.announce.total_chunks = 1;
    VC_CHECK("swarm announce serialize",
             vcs_package_swarm_serialize(&message, wire, sizeof(wire),
                                         &wire_len));
    struct vcs_package_swarm_message parsed;
    VC_CHECK("swarm announce parse",
             vcs_package_swarm_parse(wire, wire_len, &parsed));
    VC_CHECK("swarm announce round-trip",
             parsed.type == VCS_PACKAGE_SWARM_ANNOUNCE &&
             parsed.body.announce.total_bytes == sizeof(source) - 1 &&
             memcmp(parsed.body.announce.package_root, root, 32) == 0);

    memset(&message, 0, sizeof(message));
    message.type = VCS_PACKAGE_SWARM_WANT;
    message.body.want.request_id = 23;
    memcpy(message.body.want.package_root, root, 32);
    message.body.want.object_kind = VCS_PACKAGE_SWARM_OBJECT_MANIFEST;
    message.body.want.file_index = UINT32_MAX;
    message.body.want.chunk_index = UINT32_MAX;
    VC_CHECK("swarm manifest want round-trip",
             vcs_package_swarm_serialize(&message, wire, sizeof(wire),
                                         &wire_len) &&
             vcs_package_swarm_parse(wire, wire_len, &parsed) &&
             parsed.body.want.request_id == 23 &&
             parsed.body.want.object_kind ==
                 VCS_PACKAGE_SWARM_OBJECT_MANIFEST);
    struct vcs_package_swarm_object manifest_request = parsed.body.want;

    memset(&message, 0, sizeof(message));
    message.type = VCS_PACKAGE_SWARM_DATA;
    message.body.data.object = parsed.body.want;
    message.body.data.bytes = manifest_wire;
    message.body.data.bytes_len = (uint32_t)manifest_wire_len;
    VC_CHECK("swarm manifest data round-trip",
             vcs_package_swarm_serialize(&message, wire, sizeof(wire),
                                         &wire_len) &&
             vcs_package_swarm_parse(wire, wire_len, &parsed));
    VC_CHECK("swarm manifest root verification",
             vcs_package_swarm_verify_data(NULL, &manifest_request,
                                           &parsed.body.data));

    struct vcs_package_swarm_object chunk_request = {0};
    chunk_request.request_id = 24;
    memcpy(chunk_request.package_root, root, 32);
    chunk_request.object_kind = VCS_PACKAGE_SWARM_OBJECT_CHUNK;
    chunk_request.file_index = 0;
    chunk_request.chunk_index = 0;
    memcpy(chunk_request.expected_hash, chunk_hash, 32);
    memset(&message, 0, sizeof(message));
    message.type = VCS_PACKAGE_SWARM_DATA;
    message.body.data.object = chunk_request;
    message.body.data.bytes = source;
    message.body.data.bytes_len = sizeof(source) - 1;
    VC_CHECK("swarm chunk data round-trip",
             vcs_package_swarm_serialize(&message, wire, sizeof(wire),
                                         &wire_len) &&
             vcs_package_swarm_parse(wire, wire_len, &parsed));
    VC_CHECK("swarm chunk manifest verification",
             vcs_package_swarm_verify_data(&manifest, &chunk_request,
                                           &parsed.body.data));

    /* file_index is canonical path order, not insertion order. Equivalent
     * manifests must accept the same WANT coordinates. */
    static const uint8_t earlier_source[] = "first\n";
    uint8_t earlier_hash[32];
    VC_CHECK("swarm canonical-index second hash",
             vcs_package_chunk_hash(earlier_source,
                                    sizeof(earlier_source) - 1,
                                    earlier_hash));
    struct vcs_package_manifest reverse_two;
    vcs_package_manifest_init(&reverse_two);
    VC_CHECK("swarm reverse manifest adds later path first",
             vcs_package_manifest_add(&reverse_two, "z-last.c",
                                      VCS_PACKAGE_MODE_FILE,
                                      sizeof(source) - 1, chunk_hash, 1) &&
             vcs_package_manifest_add(&reverse_two, "a-first.c",
                                      VCS_PACKAGE_MODE_FILE,
                                      sizeof(earlier_source) - 1,
                                      earlier_hash, 1));
    uint8_t reverse_root[32];
    VC_CHECK("swarm reverse manifest canonical storage",
             reverse_two.count == 2 &&
             strcmp(reverse_two.files[0].path, "a-first.c") == 0 &&
             vcs_package_manifest_root(&reverse_two, reverse_root));
    struct vcs_package_swarm_object canonical_request = {0};
    canonical_request.request_id = 25;
    memcpy(canonical_request.package_root, reverse_root, 32);
    canonical_request.object_kind = VCS_PACKAGE_SWARM_OBJECT_CHUNK;
    canonical_request.file_index = 0;
    canonical_request.chunk_index = 0;
    memcpy(canonical_request.expected_hash, earlier_hash, 32);
    struct vcs_package_swarm_data canonical_data = {
        .object = canonical_request,
        .bytes = earlier_source,
        .bytes_len = sizeof(earlier_source) - 1,
    };
    VC_CHECK("swarm reverse insertion verifies canonical file index",
             vcs_package_swarm_verify_data(&reverse_two,
                                           &canonical_request,
                                           &canonical_data));
    struct vcs_package_manifest forward_two;
    vcs_package_manifest_init(&forward_two);
    VC_CHECK("swarm forward equivalent manifest",
             vcs_package_manifest_add(&forward_two, "a-first.c",
                                      VCS_PACKAGE_MODE_FILE,
                                      sizeof(earlier_source) - 1,
                                      earlier_hash, 1) &&
             vcs_package_manifest_add(&forward_two, "z-last.c",
                                      VCS_PACKAGE_MODE_FILE,
                                      sizeof(source) - 1, chunk_hash, 1));
    uint8_t forward_root[32];
    VC_CHECK("swarm canonical coordinates ignore insertion order",
             vcs_package_manifest_root(&forward_two, forward_root) &&
             memcmp(forward_root, reverse_root, 32) == 0 &&
             vcs_package_swarm_verify_data(&forward_two,
                                           &canonical_request,
                                           &canonical_data));

    struct vcs_package_swarm_object wrong_request = chunk_request;
    wrong_request.request_id++;
    VC_CHECK("swarm wrong request id rejected",
             !vcs_package_swarm_verify_data(&manifest, &wrong_request,
                                            &parsed.body.data));
    wrong_request = chunk_request;
    wrong_request.chunk_index++;
    VC_CHECK("swarm wrong coordinates rejected",
             !vcs_package_swarm_verify_data(&manifest, &wrong_request,
                                            &parsed.body.data));

    uint8_t tampered[sizeof(source) - 1];
    memcpy(tampered, source, sizeof(tampered));
    tampered[0] ^= 1;
    struct vcs_package_swarm_data bad_data = message.body.data;
    bad_data.bytes = tampered;
    VC_CHECK("swarm tampered chunk rejected",
             !vcs_package_swarm_verify_data(&manifest, &chunk_request,
                                            &bad_data));
    bad_data = message.body.data;
    bad_data.object.package_root[0] ^= 1;
    VC_CHECK("swarm foreign package root rejected",
             !vcs_package_swarm_verify_data(&manifest, &chunk_request,
                                            &bad_data));

    memset(&message, 0, sizeof(message));
    message.type = VCS_PACKAGE_SWARM_ANNOUNCE;
    memcpy(message.body.announce.package_root, root, 32);
    message.body.announce.manifest_bytes =
        VCS_PACKAGE_MANIFEST_WIRE_HEADER_BYTES;
    message.body.announce.total_bytes = 1;
    VC_CHECK("swarm impossible announce rejected",
             vcs_package_swarm_wire_size(&message) == 0);

    message.body.announce.file_count = 1;
    message.body.announce.total_bytes = 0;
    message.body.announce.manifest_bytes =
        VCS_PACKAGE_MANIFEST_WIRE_HEADER_BYTES + 18u +
        VCS_PACKAGE_PATH_MAX + 1u;
    VC_CHECK("swarm overlong one-file manifest rejected",
             vcs_package_swarm_wire_size(&message) == 0);

    VC_CHECK("swarm trailing bytes rejected",
             wire_len + 1 < sizeof(wire));
    wire[wire_len] = 0;
    VC_CHECK("swarm exact frame length",
             !vcs_package_swarm_parse(wire, wire_len + 1, &parsed));

    failures += t_package_swarm_cancel_round_trip(&message, wire,
                                                  sizeof(wire), &wire_len,
                                                  &parsed, root);

    vcs_package_manifest_free(&forward_two);
    vcs_package_manifest_free(&reverse_two);
    free(manifest_wire);
    vcs_package_manifest_free(&manifest);
    return failures;
}

#if !defined(_WIN32)
/* Saved N -> isolated edited tree; original HEAD is N+1 with dirty bytes. */
struct vc_tree_fixture {
    struct vcs_repo *repo;
    char source[512];
    uint8_t n[32], head[32], tree[32];
};

static const struct vcs_snapshot_tree_limits vc_tree_limits = {
    .manifest_bytes = 65536, .entries = 32, .blob_bytes = 4096,
    .total_bytes = 16384,
};
static const struct vcs_snapshot_meta vc_tree_meta = {.phase = "save"};

static bool vc_tree_seed(const char *dir, struct vc_tree_fixture *f)
{
    memset(f, 0, sizeof(*f));
    test_make_tmpdir(f->source, sizeof(f->source), "vcs_core", "tree-edit");
    if (!vc_write(dir, ".zvcs/sealed_paths", "sealed/\n") ||
        !vc_write(dir, "sealed/rule", "fixed\n") ||
        !vc_write(dir, "edit.c", "N\n")) return false;
    f->repo = vcs_open(dir);
    if (!f->repo || vcs_snapshot(f->repo, &vc_tree_meta, f->n) != VCS_OK)
        return false;
    return true;
}

static bool vc_tree_setup(const char *dir, struct vc_tree_fixture *f)
{
    if (!vc_tree_seed(dir, f)) return false;
    uint8_t initial[32];
    if (vcs_tree_capture(f->repo, initial) != VCS_OK ||
        vcs_tree_materialize(dir, initial, f->source, 16384, 0) != VCS_OK ||
        !vc_write(f->source, "edit.c", "N-prime\n") ||
        vcs_tree_capture_into(f->source, dir, f->tree) != VCS_OK)
        return false;
    return vc_write(dir, "edit.c", "N+1\n") &&
        vcs_snapshot(f->repo, &vc_tree_meta, f->head) == VCS_OK &&
        vc_write(dir, "edit.c", "dirty-unsaved\n");
}

static bool vc_tree_log_equal(const char *dir, const char *before, size_t len)
{
    size_t now_len = 0;
    char *now = vc_read(dir, ".zvcs/commits.log", &now_len);
    bool ok = now && now_len == len && !memcmp(before, now, len);
    free(now);
    return ok;
}

struct vc_tree_history { uint8_t tip[32], tree[32], parent[32]; size_t count; };
static bool vc_tree_history_visit(const struct vcs_commit *c,
                                  const uint8_t id[32], void *user)
{
    struct vc_tree_history *h = user;
    if (!h->count) {
        memcpy(h->tip, id, 32); memcpy(h->tree, c->tree_hash, 32);
        memcpy(h->parent, c->parent, 32);
    }
    ++h->count;
    return true;
}

static int vc_tree_saved(const char *dir, struct vc_tree_fixture *f)
{
    int failures = 0;
    uint8_t out[32];
    VC_CHECK("tree-save: save captured N-prime", vcs_snapshot_from_tree(
        f->repo, f->tree, f->head, &vc_tree_meta, &vc_tree_limits, out) == VCS_OK);
    struct vc_tree_history h = {0};
    VC_CHECK("tree-save: exact tree, current parent, three commits",
        vcs_log(f->repo, 0, vc_tree_history_visit, &h) == VCS_OK && h.count == 3 &&
        !memcmp(out, h.tip, 32) && !memcmp(f->tree, h.tree, 32) &&
        !memcmp(f->head, h.parent, 32));
    uint8_t head[32]; bool found = false;
    VC_CHECK("tree-save: HEAD is candidate", vcs_index_ref_get(
        vcs_repo_index(f->repo), "HEAD", head, &found) && found && !memcmp(head, out, 32));
    VC_CHECK("tree-save: dirty bytes untouched", vc_file_matches(dir, "edit.c", "dirty-unsaved\n"));
    return failures;
}

static int vc_tree_refusals(const char *dir, struct vc_tree_fixture *f)
{
    int failures = 0;
    size_t len = 0; char *before = vc_read(dir, ".zvcs/commits.log", &len);
    if (!before) return 1;
    uint8_t out[32], zero[32] = {0};
    VC_CHECK("tree-save: stale expected HEAD", vcs_snapshot_from_tree(f->repo,
        f->tree, f->n, &vc_tree_meta, &vc_tree_limits, out) == VCS_REFUSED && !memcmp(out, zero, 32));
    struct vcs_snapshot_tree_limits small = vc_tree_limits;
    small.manifest_bytes = 1;
    VC_CHECK("tree-save: manifest bound", vcs_snapshot_from_tree(f->repo,
        f->tree, f->head, &vc_tree_meta, &small, out) == VCS_ERR);
    small = vc_tree_limits; small.blob_bytes = 1;
    VC_CHECK("tree-save: blob bound", vcs_snapshot_from_tree(f->repo,
        f->tree, f->head, &vc_tree_meta, &small, out) == VCS_ERR);
    small = vc_tree_limits; small.total_bytes = 1;
    VC_CHECK("tree-save: total bound", vcs_snapshot_from_tree(f->repo,
        f->tree, f->head, &vc_tree_meta, &small, out) == VCS_ERR);
    VC_CHECK("tree-save: refusals leave exact log", vc_tree_log_equal(dir, before, len));
    free(before);
    return failures;
}

static int vc_tree_bad_objects(const char *dir, struct vc_tree_fixture *f)
{
    int failures = 0;
    struct vcs_manifest m = {0};
    if (!vcs_tree_load(dir, f->tree, &m) || !m.count) return 1;
    char hex[65], path[4096], saved[4096];
    zcl_hex_encode(m.entries[0].blob, 32, hex);
    (void)snprintf(path, sizeof(path), "%s/.zvcs/objects/%.2s/%s", dir, hex, hex + 2);
    (void)snprintf(saved, sizeof(saved), "%s/blob-backup", f->source);
    vcs_manifest_free(&m);
    size_t len = 0; char *before = vc_read(dir, ".zvcs/commits.log", &len);
    if (!before) return 1;
    uint8_t out[32];
    if (rename(path, saved) != 0) { free(before); return 1; }
    VC_CHECK("tree-save: missing blob", vcs_snapshot_from_tree(f->repo,
        f->tree, f->head, &vc_tree_meta, &vc_tree_limits, out) == VCS_ERR);
    VC_CHECK("tree-save: inject corrupt blob", vc_write_bytes(path, (const uint8_t *)"bad", 3));
    VC_CHECK("tree-save: corrupt blob", vcs_snapshot_from_tree(f->repo,
        f->tree, f->head, &vc_tree_meta, &vc_tree_limits, out) == VCS_ERR);
    (void)unlink(path);
    VC_CHECK("tree-save: restore blob", rename(saved, path) == 0);
    VC_CHECK("tree-save: invalid objects leave exact log", vc_tree_log_equal(dir, before, len));
    free(before);
    return failures;
}

static int vc_tree_sealed(const char *dir, struct vc_tree_fixture *f)
{
    int failures = 0;
    uint8_t changed[32], out[32];
    size_t len = 0; char *before = vc_read(dir, ".zvcs/commits.log", &len);
    if (!before) return 1;
    bool made = vc_write(f->source, "sealed/rule", "changed\n") &&
        vcs_tree_capture_into(f->source, dir, changed) == VCS_OK;
    VC_CHECK("tree-save: sealed change refused", made && vcs_snapshot_from_tree(
        f->repo, changed, f->head, &vc_tree_meta, &vc_tree_limits, out) == VCS_REFUSED);
    VC_CHECK("tree-save: seal refusal leaves exact log", vc_tree_log_equal(dir, before, len));
    free(before);
    return failures;
}

static int vc_tree_bad_manifest(const char *dir, struct vc_tree_fixture *f)
{
    int failures = 0;
    char hex[65], path[4096], saved[4096];
    zcl_hex_encode(f->tree, 32, hex);
    (void)snprintf(path, sizeof(path), "%s/.zvcs/objects/%.2s/%s", dir, hex, hex + 2);
    (void)snprintf(saved, sizeof(saved), "%s/manifest-backup", f->source);
    size_t len = 0; char *before = vc_read(dir, ".zvcs/commits.log", &len);
    if (!before) return 1;
    if (rename(path, saved) != 0) { free(before); return 1; }
    uint8_t out[32];
    VC_CHECK("tree-save: missing manifest", vcs_snapshot_from_tree(f->repo,
        f->tree, f->head, &vc_tree_meta, &vc_tree_limits, out) == VCS_ERR);
    VC_CHECK("tree-save: inject corrupt manifest", vc_write_bytes(path, (const uint8_t *)"bad", 3));
    VC_CHECK("tree-save: corrupt manifest", vcs_snapshot_from_tree(f->repo,
        f->tree, f->head, &vc_tree_meta, &vc_tree_limits, out) == VCS_ERR);
    (void)unlink(path);
    VC_CHECK("tree-save: restore manifest", rename(saved, path) == 0);
    VC_CHECK("tree-save: invalid manifests leave exact log", vc_tree_log_equal(dir, before, len));
    free(before);
    return failures;
}

/* A real derived-ref write failure after durable log append; no mock writer. */
static bool vc_tree_ref_fault(const char *dir, bool enable)
{
    char path[4096]; (void)snprintf(path, sizeof(path), "%s/.zvcs/index.kv", dir);
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) { sqlite3_close(db); return false; }
    const char *sql = enable ? "CREATE TRIGGER tree_save_fail BEFORE INSERT ON refs "
        "BEGIN SELECT RAISE(ABORT,'fixture ref failure'); END;" : "DROP TRIGGER tree_save_fail;";
    bool ok = sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK; /* raw-sql-ok:isolated VCS ref-failure fixture */
    return sqlite3_close(db) == SQLITE_OK && ok;
}

static int vc_tree_reconcile(const char *dir, struct vc_tree_fixture *f,
                              const uint8_t candidate[32])
{
    int failures = 0;
    vcs_close(f->repo); f->repo = NULL;
    struct vcs_index *idx = vcs_index_open(dir);
    VC_CHECK("tree-save: explicit rebuild without writer", idx && vcs_index_rebuild(idx, dir));
    uint8_t head[32]; bool found = false;
    VC_CHECK("tree-save: rebuilt candidate identity", idx && vcs_index_ref_get(idx,
        "HEAD", head, &found) && found && !memcmp(head, candidate, 32));
    vcs_index_close(idx);
    f->repo = vcs_open(dir);
    VC_CHECK("tree-save: reopen after explicit rebuild", f->repo != NULL);
    VC_CHECK("tree-save: dirty source survived partial/reconcile", vc_file_matches(dir, "edit.c", "dirty-unsaved\n"));
    return failures;
}

static int vc_tree_partial(const char *dir, struct vc_tree_fixture *f)
{
    int failures = 0;
    uint8_t out[32], retry[32], zero[32] = {0};
    if (!vc_tree_ref_fault(dir, true)) return 1;
    VC_CHECK("tree-save: postappend failure reports candidate", vcs_snapshot_from_tree(
        f->repo, f->tree, f->head, &vc_tree_meta, &vc_tree_limits, out) == VCS_EPARTIAL &&
        memcmp(out, zero, 32));
    VC_CHECK("tree-save: remove ref fault", vc_tree_ref_fault(dir, false));
    vcs_close(f->repo); f->repo = vcs_open(dir);
    size_t len = 0; char *before = vc_read(dir, ".zvcs/commits.log", &len);
    VC_CHECK("tree-save: reopen alone refuses inconsistent log/index", f->repo &&
        vcs_snapshot_from_tree(f->repo, f->tree, f->head, &vc_tree_meta,
                               &vc_tree_limits, retry) == VCS_REFUSED);
    VC_CHECK("tree-save: retry did not append", before && vc_tree_log_equal(dir, before, len));
    free(before);
    failures += vc_tree_reconcile(dir, f, out);
    return failures;
}

static int t_snapshot_from_tree(const char *dir, bool partial)
{
    struct vc_tree_fixture f;
    int failures = 0;
    if (!vc_tree_setup(dir, &f)) failures = 1;
    else if (partial) failures += vc_tree_partial(dir, &f);
    else {
        failures += vc_tree_refusals(dir, &f);
        failures += vc_tree_bad_objects(dir, &f);
        failures += vc_tree_bad_manifest(dir, &f);
        failures += vc_tree_sealed(dir, &f);
        failures += vc_tree_saved(dir, &f);
    }
    vcs_close(f.repo);
    test_rm_rf_recursive(f.source);
    return failures;
}
#endif

static struct vcs_recipe_lock recipe_fixture(void)
{
    struct vcs_recipe_lock lock = {
        .package_name = "factory", .compiler_profile = "c23-o2-repro",
        .target_triple = "x86_64-linux-gnu", .source_manifest_root = {1},
        .dep_count = 2,
        .deps = {{.name = "alpha", .manifest_root = {2}},
                 {.name = "bravo", .manifest_root = {3}}},
    };
    return lock;
}

static int recipe_validation_tests(void)
{
    int failures = 0;
    struct vcs_recipe_lock lock = recipe_fixture();
    VC_CHECK("recipe valid", vcs_recipe_lock_validate(&lock));
    VC_CHECK("recipe null", !vcs_recipe_lock_validate(NULL));
    const char *bad[] = {"", ".", "..", "a..b", "/root", "a/b", "a\\b", "a\n", "a b"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        lock = recipe_fixture();
        memset(lock.package_name, 0, sizeof(lock.package_name));
        memcpy(lock.package_name, bad[i], strlen(bad[i]));
        VC_CHECK("recipe unsafe name", !vcs_recipe_lock_validate(&lock));
    }
    lock = recipe_fixture();
    lock.deps[1] = lock.deps[0];
    lock.deps[1].manifest_root[0]++;
    VC_CHECK("recipe duplicate name", !vcs_recipe_lock_validate(&lock));
    lock = recipe_fixture();
    memset(lock.source_manifest_root, 0, 32);
    VC_CHECK("recipe zero source", !vcs_recipe_lock_validate(&lock));
    lock = recipe_fixture();
    memset(lock.deps[1].manifest_root, 0, 32);
    VC_CHECK("recipe zero dependency", !vcs_recipe_lock_validate(&lock));
    lock = recipe_fixture();
    lock.dep_count = VCS_RECIPE_MAX_DEPS + 1;
    VC_CHECK("recipe excess dependencies", !vcs_recipe_lock_validate(&lock));
    return failures;
}

static int recipe_digest_tests(void)
{
    int failures = 0;
    struct vcs_recipe_lock lock = recipe_fixture(), changed = lock;
    uint8_t base[32] = {0}, digest[32] = {0};
    /* Independently framed bytes, hashed with openssl dgst -sha3-256. */
    const uint8_t expected[32] = {
        0x73,0x6c,0x8b,0xac,0xb4,0x65,0x8e,0x5b,0x10,0x22,0x3a,0xd5,0x20,0x39,0x39,0xe0,
        0x50,0x38,0x93,0x3d,0xfc,0x9d,0xe2,0xd2,0xcf,0x53,0x04,0x49,0x8d,0xac,0x7d,0x03,
    };
    VC_CHECK("recipe digest", vcs_recipe_lock_digest(&lock, base));
    VC_CHECK("recipe digest known answer", !memcmp(base, expected, 32));
    changed.deps[0] = lock.deps[1];
    changed.deps[1] = lock.deps[0];
    VC_CHECK("recipe unordered valid", vcs_recipe_lock_validate(&changed));
    VC_CHECK("recipe permutation hash", vcs_recipe_lock_digest(&changed, digest) &&
             memcmp(base, digest, 32) == 0);
    for (size_t i = 0; i < 5; i++) {
        changed = lock;
        uint8_t *fields[] = {(uint8_t *)changed.package_name,
            (uint8_t *)changed.compiler_profile, (uint8_t *)changed.target_triple,
            changed.source_manifest_root, changed.deps[0].manifest_root};
        fields[i][i >= 3 ? 31 : 0] ^= 1;
        VC_CHECK("recipe mutation changes digest", vcs_recipe_lock_digest(&changed, digest) &&
                 memcmp(base, digest, 32) != 0);
    }
    VC_CHECK("recipe digest null output", !vcs_recipe_lock_digest(&lock, NULL));
    return failures;
}

static int recipe_codec_tests(void)
{
    int failures = 0;
    struct vcs_recipe_lock lock = recipe_fixture(), decoded = {0};
    uint8_t wire[VCS_RECIPE_LOCK_MAX_WIRE_BYTES + 1], other[sizeof(wire)];
    size_t len = 0, other_len = 0;
    bool encoded = vcs_recipe_lock_encode(&lock, wire, sizeof(wire), &len);
    VC_CHECK("recipe encode", encoded);
    if (!encoded) return failures;
    VC_CHECK("recipe decode", vcs_recipe_lock_decode(wire, len, &decoded));
    VC_CHECK("recipe canonical roundtrip", vcs_recipe_lock_encode(&decoded, other,
             sizeof(other), &other_len) && other_len == len && !memcmp(wire, other, len));
    for (size_t n = 0; n < len; n++)
        VC_CHECK("recipe truncation", !vcs_recipe_lock_decode(wire, n, &decoded));
    wire[len] = 0;
    VC_CHECK("recipe trailing byte", !vcs_recipe_lock_decode(wire, len + 1, &decoded));
    VC_CHECK("recipe short encode buffer", !vcs_recipe_lock_encode(&lock, other, len - 1, &other_len));
    size_t first = 10 + 2 + strlen(lock.package_name) + 2 + strlen(lock.compiler_profile) +
                   2 + strlen(lock.target_triple) + 32 + 2;
    size_t record = 2 + 5 + 32;
    memcpy(other, wire, len);
    memcpy(other + first, wire + first + record, record);
    memcpy(other + first + record, wire + first, record);
    VC_CHECK("recipe unsorted wire", !vcs_recipe_lock_decode(other, len, &decoded));
    memcpy(other + first + record, other + first, record);
    VC_CHECK("recipe duplicate wire", !vcs_recipe_lock_decode(other, len, &decoded));
    return failures;
}

static int recipe_dependency_tests(void)
{
    int failures = 0;
    struct vcs_recipe_lock lock = recipe_fixture();
    struct vcs_recipe_dep_pin observed[3] = {lock.deps[1], lock.deps[0],
        {.name = "extra", .manifest_root = {4}}};
    VC_CHECK("recipe exact unordered deps", vcs_recipe_lock_matches_deps(&lock, observed, 2));
    VC_CHECK("recipe missing dep", !vcs_recipe_lock_matches_deps(&lock, observed, 1));
    VC_CHECK("recipe extra dep", !vcs_recipe_lock_matches_deps(&lock, observed, 3));
    observed[0].manifest_root[0] ^= 1;
    VC_CHECK("recipe substituted root", !vcs_recipe_lock_matches_deps(&lock, observed, 2));
    observed[0] = observed[1];
    VC_CHECK("recipe duplicate observed", !vcs_recipe_lock_matches_deps(&lock, observed, 2));
    VC_CHECK("recipe null observed", !vcs_recipe_lock_matches_deps(&lock, NULL, 2));
    lock.dep_count = 0;
    VC_CHECK("recipe empty closure", vcs_recipe_lock_matches_deps(&lock, NULL, 0));
    return failures;
}

static int recipe_boundary_tests(void)
{
    int failures = 0;
    struct vcs_recipe_lock lock = recipe_fixture(), decoded = {0};
    uint8_t wire[VCS_RECIPE_LOCK_MAX_WIRE_BYTES];
    size_t len = 0;
    memset(lock.compiler_profile, 'a', sizeof(lock.compiler_profile));
    VC_CHECK("recipe unterminated profile", !vcs_recipe_lock_validate(&lock));
    lock = recipe_fixture();
    lock.target_triple[30] = 'x';
    VC_CHECK("recipe embedded NUL suffix", !vcs_recipe_lock_validate(&lock));
    lock = recipe_fixture();
    lock.deps[0].name[0] = '/';
    VC_CHECK("recipe unsafe dependency", !vcs_recipe_lock_validate(&lock));
    lock = recipe_fixture();
    bool encoded = vcs_recipe_lock_encode(&lock, wire, sizeof(wire), &len);
    VC_CHECK("recipe boundary fixture", encoded);
    if (!encoded) return failures;
    wire[12] = 0;
    VC_CHECK("recipe embedded wire NUL", !vcs_recipe_lock_decode(wire, len, &decoded));
    lock.dep_count = VCS_RECIPE_MAX_DEPS;
    for (size_t i = 0; i < lock.dep_count; i++) {
        memset(&lock.deps[i], 0, sizeof(lock.deps[i]));
        (void)snprintf(lock.deps[i].name, sizeof(lock.deps[i].name), "dep%02zu", i);
        lock.deps[i].manifest_root[0] = (uint8_t)(i + 1);
    }
    VC_CHECK("recipe maximum dependency count", vcs_recipe_lock_encode(&lock, wire,
             sizeof(wire), &len) && vcs_recipe_lock_decode(wire, len, &decoded) &&
             vcs_recipe_lock_matches_deps(&decoded, lock.deps, lock.dep_count));
    return failures;
}

int test_vcs_core(void)
{
    printf("\n=== vcs_core: ZVCS v1 foundation ===\n");
    int failures = 0;

    failures += t_manifest_fixedpoint();
    failures += t_manifest_entry_batches();
    failures += recipe_validation_tests();
    failures += recipe_digest_tests();
    failures += recipe_codec_tests();
    failures += recipe_dependency_tests();
    failures += recipe_boundary_tests();
    failures += t_package_manifest();
    failures += package_order_roundtrip();
    failures += package_hash_invalid_fields();
    failures += package_parse_aggregate_limits();
    failures += t_package_swarm();
    failures += package_capsule_wire_tests();
    failures += t_source_bundle();
    failures += t_commit_record();
    failures += t_seal_pq();

    char dir[512];

#if !defined(_WIN32)
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "snapshot-tree");
    failures += t_snapshot_from_tree(dir, false);
    test_rm_rf_recursive(dir);
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "snapshot-partial");
    failures += t_snapshot_from_tree(dir, true);
    test_rm_rf_recursive(dir);
#endif

    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "manifest_cache");
    failures += t_manifest_stat_cache_identity(dir);
    test_rm_rf_recursive(dir);
    { extern int run_vcs_index_perf(void);
      failures += run_vcs_index_perf(); }
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "objstore");
    failures += t_object_store(dir);
#if !defined(_WIN32)
    failures += t_object_parent_barriers(dir);
#endif
    test_rm_rf_recursive(dir);
    { extern int run_vcs_object_match_checks(void);
      failures += run_vcs_object_match_checks(); }
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "ignored");
    failures += t_generated_paths_ignored(dir);
    test_rm_rf_recursive(dir);
#if defined(_WIN32)
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "history_refused");
    failures += t_windows_history_refused(dir);
    test_rm_rf_recursive(dir);
#else
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "snap");
    failures += t_snapshot_status_revert(dir);
    test_rm_rf_recursive(dir);
    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "commit_recovery");
    failures += t_logged_commit_cas_recovery(dir);
    test_rm_rf_recursive(dir);

    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "atomicrevert");
    failures += t_revert_atomic_failure(dir);
    test_rm_rf_recursive(dir);

    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "rebuild");
    failures += t_index_rebuild(dir);
    test_rm_rf_recursive(dir);

    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "torn");
    failures += t_torn_commit_log(dir);
    test_rm_rf_recursive(dir);

    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "torn_history");
    { extern int test_vcs_torn_history(const char *root);
      failures += test_vcs_torn_history(dir); }
    test_rm_rf_recursive(dir);

    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "seal");
    failures += t_seal(dir);
    test_rm_rf_recursive(dir);

    test_make_tmpdir(dir, sizeof(dir), "vcs_core", "seal_grant");
    failures += t_seal_grant_operator_ritual(dir);
    test_rm_rf_recursive(dir);
#endif

    printf("=== vcs_core complete: %d failure(s) ===\n", failures);
    return failures;
}
