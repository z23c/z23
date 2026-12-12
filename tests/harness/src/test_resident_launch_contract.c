/* Copyright 2026 Rhett Creighton - Apache 2.0 */
/*
 * Product acceptance contract for the resident-launch consumer.
 *
 * platform/resident_launch.h is covered at the platform seam by
 * test_resident_launch.c. This group drives the real consumer path
 * (app.invoke.package, package_resident.c, package_resident_launch.c, the
 * shipped ztasks app) end to end:
 *
 *   a. an accepted-artifact record is produced by the production lifecycle
 *      and re-derived from product state at invocation time;
 *   b. a resident launch of that record verifies the mapped image;
 *   c. the child speaks z23-res-run-v1 frames on fd 3 (READY gate, one
 *      input frame, one result frame);
 *   d. the result is observable through the product reply;
 *   e. an unresponsive resident is refused inside the consumer bound and
 *      leaves no child behind;
 *   f. serving-generation supersession and atomic rollback (ADAPTER SEAM).
 *
 * Stage 0 validates this file's reference child fixture through the platform
 * seam alone; it is not part of the contract.
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "command/app_image.h"
#include "command/native_app_launch.h"
#include "command/native_app_compose.h"
#include "command/native_zcode_package_copy.h"
#include "config/command_catalog.h"
#include "core/uint256.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "keys/key.h"
#include "keys/pubkey.h"
#include "platform/positioned_file.h"
#include "platform/resident_launch.h"
#include "services/package_lifecycle.h"
#include "services/package_resident.h"
#include "services/task_update.h"
#include "services/task_list.h"
#include "presentation/model_render.h"
#include "../../../contexts/explorer/modules/presentation/src/presentation_focus_internal.h"
#include "platform/os_proc.h"
#include "platform/os_sandbox.h"
#include "platform/time_compat.h"
#if !defined(_WIN32)
#include <time.h>
#endif
#include "sha3/sha3.h"
#include "vcs/package_build.h"
#include "vcs/package_manifest.h"
#include "vcs/package_recipe.h"
#include "vcs/package_release.h"
#include "vcs/package_store.h"

#include <errno.h>
#include <fcntl.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if !defined(_WIN32)
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

/* ── THE ADAPTER SEAM ─────────────────────────────────────────────────────
 * RLC_LEAF is the ONE name this contract depends on: app.invoke.package, the
 * composition command leaf that consumes platform/resident_launch.h.
 *
 * Invocation input keys: datadir, package_root (64 lower-hex), receipt_id (64
 * lower-hex), artifact_sha3 (64 lower-hex), program (install-relative, under
 * bin/), input_text (<=1024), accept_execution (JSON boolean true).
 * Child: launch nonce is argv[2]; it answers READY, reads one z23-res-run-v1
 * input frame and answers one result frame on fd 3.
 * Reply data: artifact_sha3, program, result, mapped_proof, nonce, pid,
 * start_token, verification_us, first_result_us, completed_us, child_reaped,
 * next_action. Failure replies carry no data.pid (cancel/reap precedes the
 * reply), so stage e proves the reap at process level.
 * Semantics: one bounded invocation (verify, snapshot, spawn, READY, one frame
 * in and out, cancel/reap); rollback is the operator invoking a prior receipt.
 *
 * Stage f serving-generation contract: per (datadir, app) one product-state
 * record {package_root, receipt_id, artifact_sha3, program, generation}.
 * Extra input: app ("publisher/package"), action:
 *   "invoke"   run the serving record;
 *   "accept"   verify + spawn + READY + probe as pending candidate, serving
 *              untouched; a second accept retires the first;
 *   "activate" atomically switch serving to the pending candidate after
 *              re-proof; no double-serving window;
 *   "rollback" restore the exact prior 64-hex artifact digest.
 * Serving replies add generation, serving_sha3, serving_receipt_id; accept
 * adds pending_sha3, pending_receipt_id, candidate_nonce,
 * candidate_start_token, superseded_sha3; activate adds switched_from_sha3.
 * A result bound to a superseded generation is refused by name; failures name
 * the serving digest in error.evidence. The record lives in the datadir, so
 * it survives a consumer restart. */
#define RLC_LEAF "app.invoke.package"

/* Compile-time pin: the child's answer deadline cannot quietly drop back
 * under a loaded host's latency (it was a bare 2000 ms and refused healthy
 * children), and must stay above the startup bound. */
static_assert(RESIDENT_RESULT_DEADLINE_MS >= 30000u,
              "resident result deadline must tolerate a loaded host");
static_assert(RESIDENT_RESULT_DEADLINE_MS > RESIDENT_STARTUP_PLATFORM_MS,
              "resident result deadline must exceed the startup bound");

/* Bound on waiting for a fixture child's READY frame: a wait for a real event
 * (exec, dynamic link, first write), not a speed claim, so it is generous
 * enough that a pool of 28 busy workers cannot starve a healthy child past it. */
#define RLC_READY_WAIT_MS 120000
#define RLC_CHECK(name, expr) do {                                        \
    printf("resident_launch_contract: %s... ", (name));                   \
    fflush(stdout);                                                       \
    if (expr) printf("OK\n");                                             \
    else { printf("FAIL\n"); failures++; }                                \
} while (0)

/* The one root-cause line printed when every stage fails for the same
 * reason: the product consumer does not exist in this tree. */
static void rlc_explain_absent(void)
{
    printf("resident_launch_contract: MISSING PRODUCT CONSUMER — no "
           "composition leaf '" RLC_LEAF "' is registered in the command "
           "catalog, so resident_launch has no product path: stages a–f "
           "above name the acceptance contract the consumer must satisfy "
           "(see the ADAPTER SEAM block in "
           "tests/harness/src/test_resident_launch_contract.c)\n");
}

/* False (and one named FAIL line) when the consumer leaf is absent, so a
 * blocked stage still reports which contract stage is unproven. */
static bool rlc_have_leaf(const struct zcl_command_spec *spec,
                          const char *stage)
{
    if (spec && spec->handler) return true;
    printf("resident_launch_contract: stage %s... FAIL (blocked: consumer "
           "leaf '" RLC_LEAF "' absent from the composition catalog)\n",
           stage);
    return false;
}

/* ── one in-process leaf invocation (the test_dev_orient idiom) ────────── */

struct rlc_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static void rlc_begin(struct rlc_call *c, const struct zcl_command_spec *spec)
{
    memset(c, 0, sizeof(*c));
    json_set_object(&c->input);
    c->request.input = &c->input;
    c->request.spec = spec;
    zcl_command_reply_init(&c->reply, "zcl.package_resident.v1");
}

/* Crosses the REAL registry validator first: an input key the leaf never
 * declared fails here with the leaf's own reason, not in a shell later. */
static bool rlc_invoke(struct rlc_call *c)
{
    char why[192];
    if (!zcl_command_registry_input_validate(c->request.spec, &c->input,
                                             why, sizeof(why))) {
        printf("[contract input rejected by the leaf's own validator: %s] ",
               why);
        return false;
    }
    c->request.spec->handler(&c->request, &c->reply);
    return true;
}

static void rlc_end(struct rlc_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static bool rlc_ok(const struct rlc_call *c)
{
    return c->reply.status == ZCL_COMMAND_STATUS_PASSED;
}

/* ── stage a: production accepted-artifact producer ────────────────────── */

static int rlc_stage_a(const struct zcl_command_spec *spec)
{
    int failures = 0;
    RLC_CHECK("stage a: production accepted-artifact producer — leaf '"
              RLC_LEAF "' registered with a native handler",
              spec && spec->handler);
    return failures;
}

#if !defined(_WIN32)

static const char *rlc_str(const struct rlc_call *c, const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return v && v->type == JSON_STR && json_get_str(v) ? json_get_str(v) : "";
}

static long long rlc_int(const struct rlc_call *c, const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return v && v->type == JSON_INT ? (long long)json_get_int(v) : -1;
}

static bool rlc_bool(const struct rlc_call *c, const char *key)
{
    const struct json_value *v = json_get(&c->reply.data, key);
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static bool rlc_hex64(const char *s)
{
    if (strlen(s) != 64) return false;
    for (size_t i = 0; i < 64; i++) {
        char ch = s[i];
        if ((ch < '0' || ch > '9') && (ch < 'a' || ch > 'f')) return false;
    }
    return true;
}

/* ── reference fixtures ─────────────────────────────────────────────────── */

/* The reference children are real ELF images built by the Makefile from
 * tests/harness/fixtures/resident_launch_contract_child.c (a shebang script
 * cannot be the image: fexecve reopens /dev/fd/N after O_CLOEXEC closed it).
 * rlc_child_v1 speaks the consumer wire (nonce as argv[2], READY, one run
 * frame; argv[3] "park" parks forever); rlc_child_broken exits 1 without
 * framing. Paths are relative to the repository root. */
#define RLC_FIXTURE_CHILD "build/fixtures/rlc_child_v1"
#define RLC_FIXTURE_BROKEN "build/fixtures/rlc_child_broken"

static bool rlc_executable(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && (st.st_mode & 0111) != 0;
}

/* Capture the acceptance record for a file as it stands right now (the
 * test_resident_launch.c idiom: positioned-file triple + SHA3 through the
 * handle). */
static bool rlc_accept_of(const char *path, struct resident_launch_accepted *a)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot snap;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path) ||
        !platform_positioned_file_snapshot(&file, &snap)) {
        platform_positioned_file_close(&file);
        return false;
    }
    unsigned char digest[32];
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    unsigned char chunk[4096];
    uint64_t offset = 0;
    for (;;) {
        int64_t got = platform_positioned_file_read(&file, chunk,
                                                    sizeof(chunk), offset);
        if (got < 0) { platform_positioned_file_close(&file); return false; }
        if (got == 0) break;
        sha3_256_write(&ctx, chunk, (size_t)got);
        offset += (uint64_t)got;
    }
    sha3_256_finalize(&ctx, digest);
    platform_positioned_file_close(&file);
    zcl_hex_encode(digest, sizeof(digest), a->image_sha3_hex);
    a->image_volume = snap.volume;
    a->image_low = snap.file_low;
    a->image_high = snap.file_high;
    a->image_size = snap.size;
    return true;
}

static bool rlc_wait_reaped(uint64_t pid)
{
    return waitpid((pid_t)pid, NULL, WNOHANG) == -1 && errno == ECHILD;
}

/* No child of this process remains, alive or zombie: the process-level reap
 * proof for the consumer's bounded invocation (failure replies carry no
 * data.pid by design — see the ADAPTER SEAM). */
static bool rlc_no_children(void)
{
    return waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD;
}

/* Parent-side write of one z23-res-run-v1 frame, mirroring the consumer's
 * npr_exchange (header + payload, nonce-bound). */
static bool rlc_send_frame(struct resident_launch *launch, const char *text)
{
    struct resident_result_header header;
    memset(&header, 0, sizeof(header));
    (void)snprintf(header.magic, sizeof(header.magic), "%s", "z23-res-run-v1");
    (void)snprintf(header.nonce, sizeof(header.nonce), "%s", launch->nonce);
    header.payload_len = (uint32_t)strlen(text);
    int fd = (int)launch->ipc_native;
    const unsigned char *parts[2] = { (const unsigned char *)&header,
                                      (const unsigned char *)text };
    size_t sizes[2] = { sizeof(header), header.payload_len };
    for (size_t p = 0; p < 2; p++) {
        for (size_t done = 0; done < sizes[p];) {
            ssize_t n = write(fd, parts[p] + done, sizes[p] - done);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            done += (size_t)n;
        }
    }
    return true;
}

/* ── the smallest real installed package fixtures ─────────────────────────
 * The consumer binds only an exact installed receipt, so the contract installs
 * real packages through the production zcode lifecycle (publish, plan, commit):
 *   - ztasks, the shipped resident app, from contexts/commons/packages/ztasks/;
 *   - rlc/parker, a resident program that answers READY then parks forever.
 * The e2e lane forks build/bin/z23-package-verify-dev, which MUST
 * exist; a missing binary is a loud failure, never a skip. */

#define RLC_ZTASKS_DIR "contexts/commons/packages/ztasks"
#define RLC_ZTASKS_PROGRAM "bin/ztasks"
#define RLC_PARKER_PROGRAM "bin/parker"

static bool rlc_mkdir_p(const char *path)
{
    char buf[4096];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(buf))
        return false;
    memcpy(buf, path, len + 1);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0700) != 0 && errno != EEXIST)
            return false;
        *p = '/';
    }
    return mkdir(buf, 0700) == 0 || errno == EEXIST;
}

static bool rlc_write_file(const char *path, const void *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = len == 0 || fwrite(data, 1, len, f) == len;
    if (fclose(f) != 0)
        ok = false;
    if (ok && chmod(path, 0600) != 0)
        ok = false;
    return ok;
}

static char *rlc_slurp(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long size = ftell(f);
    if (size < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    char *buf = malloc((size_t)size + 1u);
    if (!buf) { fclose(f); return NULL; }
    bool ok = size == 0 || fread(buf, 1, (size_t)size, f) == (size_t)size;
    if (fclose(f) != 0) ok = false;
    if (!ok) { free(buf); return NULL; }
    buf[size] = '\0';
    *len_out = (size_t)size;
    return buf;
}

struct rlc_file {
    const char *path;
    const char *content;
    size_t len;
};

static bool rlc_publish_dirs(const char *zcode)
{
    char dir[4400];
    const char *subs[] = { "manifests", "releases", "recipes", "cas/sha3" };
    for (size_t i = 0; i < 4; i++) {
        (void)snprintf(dir, sizeof(dir), "%s/%s", zcode, subs[i]);
        if (!rlc_mkdir_p(dir))
            return false;
    }
    return true;
}

static bool rlc_publish_manifest(const char *zcode,
                                 const struct rlc_file *files,
                                 size_t file_count, uint8_t root_out[32],
                                 uint8_t **mwire, size_t *mlen)
{
    struct vcs_package_manifest m;
    vcs_package_manifest_init(&m);
    bool ok = true;
    for (size_t i = 0; i < file_count && ok; i++) {
        uint8_t hash[32];
        struct sha3_256_ctx c;
        sha3_256_init(&c);
        sha3_256_write(&c, (const uint8_t *)files[i].content, files[i].len);
        sha3_256_finalize(&c, hash);
        ok = vcs_package_manifest_add(&m, files[i].path,
                                      VCS_PACKAGE_MODE_FILE, files[i].len,
                                      hash, 1);
        if (ok) {
            char hex[65];
            zcl_hex_encode(hash, 32, hex);
            char cdir[4400];
            char cpath[4500];
            (void)snprintf(cdir, sizeof(cdir), "%s/cas/sha3/%.2s", zcode, hex);
            (void)snprintf(cpath, sizeof(cpath), "%s/%s", cdir, hex);
            ok = rlc_mkdir_p(cdir) &&
                 rlc_write_file(cpath, files[i].content, files[i].len);
        }
    }
    if (ok)
        ok = vcs_package_manifest_root(&m, root_out);
    if (ok)
        ok = vcs_package_manifest_serialize(&m, mwire, mlen);
    vcs_package_manifest_free(&m);
    return ok;
}

static bool rlc_publish_recipe(const struct rlc_file *files, size_t file_count,
                               const char *header_path,
                               const char *source_path,
                               const char *test_path,
                               const char *include_dir,
                               const char *program_path,
                               uint8_t recipe_root[32], uint8_t **rwire,
                               size_t *rlen)
{
    struct vcs_package_recipe r;
    vcs_package_recipe_init(&r);
    bool ok = vcs_package_recipe_add_header(&r, header_path, NULL);
    for (size_t i = 0; i < file_count && ok; i++) {
        size_t path_len = strlen(files[i].path);
        if (strcmp(files[i].path, header_path) != 0 && path_len > 2u &&
            strcmp(files[i].path + path_len - 2u, ".h") == 0)
            ok = vcs_package_recipe_add_header(&r, files[i].path, NULL);
    }
    ok = ok &&
         vcs_package_recipe_add_source(&r, source_path, NULL) &&
         vcs_package_recipe_add_test_source(&r, test_path, NULL) &&
         vcs_package_recipe_add_include_dir(&r, include_dir, NULL) &&
         vcs_package_recipe_add_library(&r, VCS_PACKAGE_RECIPE_LIB_LIBC,
                                        NULL) &&
         (!program_path ||
          vcs_package_recipe_add_program(&r, program_path, NULL));
    vcs_package_recipe_set_test_limits(&r, 0, 60,
                                       UINT64_C(64) * 1024u * 1024u);
    if (ok)
        ok = vcs_package_recipe_root(&r, recipe_root) ==
                 VCS_PACKAGE_RECIPE_OK &&
             vcs_package_recipe_serialize(&r, rwire, rlen) ==
                 VCS_PACKAGE_RECIPE_OK;
    vcs_package_recipe_free(&r);
    return ok;
}

/* Publish one package (manifest + CAS chunks + recipe + signed release)
 * into <datadir>/zcode — the za_publish_ex idiom of test_zcode_add.c. */
static bool rlc_publish_reward(const char *zcode, const char *name,
                        const char *semver, uint64_t sequence,
                        const struct rlc_file *files, size_t file_count,
                        const char *header_path, const char *source_path,
                        const char *test_path, const char *include_dir,
                        const char *program_path, const char *reward,
                        uint8_t root_out[32])
{
    bool ok = rlc_publish_dirs(zcode);
    if (!ok)
        return false;
    uint8_t *mwire = NULL;
    size_t mlen = 0;
    ok = rlc_publish_manifest(zcode, files, file_count, root_out, &mwire,
                              &mlen);
    if (!ok)
        return false;
    char root_hex[65];
    zcl_hex_encode(root_out, 32, root_hex);
    char path[4500];
    (void)snprintf(path, sizeof(path), "%s/manifests/%s", zcode, root_hex);
    ok = rlc_write_file(path, mwire, mlen);
    free(mwire);
    if (!ok)
        return false;

    uint8_t recipe_root[32];
    uint8_t *rwire = NULL;
    size_t rlen = 0;
    ok = rlc_publish_recipe(files, file_count, header_path, source_path,
                            test_path, include_dir, program_path,
                            recipe_root, &rwire, &rlen);
    if (!ok)
        return false;
    char rhex[65];
    zcl_hex_encode(recipe_root, 32, rhex);
    (void)snprintf(path, sizeof(path), "%s/recipes/%s", zcode, rhex);
    ok = rlc_write_file(path, rwire, rlen);
    free(rwire);
    if (!ok)
        return false;

    struct privkey sk;
    struct pubkey pk;
    memset(sk.vch, 0x11, 32);
    sk.fValid = true;
    sk.fCompressed = true;
    if (!privkey_get_pubkey(&sk, &pk))
        return false;
    struct vcs_package_release rel;
    memset(&rel, 0, sizeof(rel));
    rel.schema_version = VCS_PACKAGE_RELEASE_VERSION;
    (void)snprintf(rel.name, sizeof(rel.name), "%s", name);
    (void)snprintf(rel.semver, sizeof(rel.semver), "%s", semver);
    memcpy(rel.package_root, root_out, 32);
    memcpy(rel.publisher_pubkey, pk.vch, COMPRESSED_PUBLIC_KEY_SIZE);
    rel.publisher_sequence = sequence;
    (void)snprintf(rel.reward_address, sizeof(rel.reward_address), "%s", reward);
    (void)snprintf(rel.license, sizeof(rel.license), "Apache-2.0");
    memcpy(rel.recipe_root, recipe_root, 32);
    (void)snprintf(rel.chain_id, sizeof(rel.chain_id), "zclassic-main");
    uint8_t id[VCS_PACKAGE_RELEASE_ID_BYTES];
    if (vcs_package_release_id(&rel, id) != VCS_PACKAGE_RELEASE_OK)
        return false;
    struct uint256 h;
    memcpy(h.data, id, 32);
    unsigned char compact[COMPACT_SIGNATURE_SIZE];
    if (!privkey_sign_compact(&sk, &h, compact))
        return false;
    memcpy(rel.signature, compact + 1, VCS_PACKAGE_RELEASE_SIGNATURE_BYTES);
    uint8_t *relwire = NULL;
    size_t rellen = 0;
    if (vcs_package_release_serialize(&rel, &relwire, &rellen) !=
        VCS_PACKAGE_RELEASE_OK)
        return false;
    char id_hex[65];
    zcl_hex_encode(id, 32, id_hex);
    (void)snprintf(path, sizeof(path), "%s/releases/%s", zcode, id_hex);
    ok = rlc_write_file(path, relwire, rellen);
    free(relwire);
    return ok;
}

static bool rlc_publish(const char *zcode, const char *name,
                        const char *semver, uint64_t sequence,
                        const struct rlc_file *files, size_t file_count,
                        const char *header_path, const char *source_path,
                        const char *test_path, const char *include_dir,
                        const char *program_path, uint8_t root_out[32])
{
    return rlc_publish_reward(zcode, name, semver, sequence, files, file_count,
        header_path, source_path, test_path, include_dir, program_path,
        "t1fixture", root_out);
}

/* Plan + commit one published package through the production lifecycle,
 * then bind the exact installed receipt (id + accepted program digest). */
static bool rlc_install(const char *base, const char *name,
                        const uint8_t root[32], const char *program,
                        uint8_t receipt_id_out[32],
                        char artifact_sha3_out[65])
{
    const int64_t t0 = 1700000000;
    struct package_lifecycle_plan_report plan;
    struct zcl_result r = package_lifecycle_plan(base, name, t0, &plan);
    if (!r.ok || !plan.ready) {
        printf("[plan for %s failed: rule=%s msg=%s] ", name, plan.rule,
               r.ok ? "<none>" : r.message);
        return false;
    }
    struct package_lifecycle_commit_report commit;
    struct zcl_result cr =
        package_lifecycle_commit(base, plan.plan_id, t0 + 1, &commit);
    if (!cr.ok || !commit.installed) {
        printf("[commit for %s failed: rule=%s detail=%s msg=%s] ", name,
               commit.rule, commit.detail, cr.ok ? "<none>" : cr.message);
        return false;
    }
    struct package_lifecycle_step step;
    bool installed = false;
    struct zcl_result ir =
        package_lifecycle_installed_inspect(base, root, &step, &installed);
    if (!ir.ok || !installed || !step.has_receipt)
        return false;
    memcpy(receipt_id_out, step.receipt_id, 32);
    struct vcs_package_build_receipt receipt;
    memset(&receipt, 0, sizeof(receipt));
    struct zcl_result rr =
        package_lifecycle_receipt_read(base, receipt_id_out, &receipt);
    if (!rr.ok || !vcs_package_build_installable(&receipt))
        return false;
    for (size_t i = 0; i < receipt.output_count; ++i) {
        if (strcmp(receipt.outputs[i].path, program) == 0) {
            zcl_hex_encode(receipt.outputs[i].sha3, 32, artifact_sha3_out);
            return true;
        }
    }
    return false;
}

/* The parker resident program: answers READY, then parks forever. */
#define RLC_PARKER_MAIN \
    "#include <stdint.h>\n" \
    "#include <string.h>\n" \
    "#include <unistd.h>\n" \
    "struct parker_frame { char magic[16]; char nonce[65]; uint32_t len; };\n" \
    "int main(int argc, char **argv) {\n" \
    "  if (argc != 3 || strcmp(argv[1], \"--resident\") != 0) return 2;\n" \
    "  if (strlen(argv[2]) != 64) return 2;\n" \
    "  struct parker_frame frame;\n" \
    "  memset(&frame, 0, sizeof(frame));\n" \
    "  memcpy(frame.magic, \"z23-res-run-v1\", sizeof(\"z23-res-run-v1\"));\n" \
    "  memcpy(frame.nonce, argv[2], 64);\n" \
    "  frame.len = 5;\n" \
    "  if (write(3, &frame, sizeof(frame)) != (ssize_t)sizeof(frame)) return 3;\n" \
    "  if (write(3, \"READY\", 5) != 5) return 3;\n" \
    "  for (;;) pause();\n" \
    "}\n"

#define RLC_PARKER_H \
    "#pragma once\n" \
    "int parker_answer(void);\n"

#define RLC_PARKER_C \
    "#include \"parker.h\"\n" \
    "int parker_answer(void){ return 42; }\n"

#define RLC_PARKER_TEST \
    "#include \"parker.h\"\n" \
    "int main(void){ return parker_answer() == 42 ? 0 : 1; }\n"

#define RLC_LICENSE "Apache License 2.0\n\nLicensed under the Apache License...\n"

/* Publish + install both fixture packages into one zcode store. Returns the
 * ztasks binding the run stages invoke. */
static bool rlc_install_fixtures(const char *base, const char *zcode,
                                 uint8_t ztasks_root[32],
                                 uint8_t ztasks_receipt[32],
                                 char ztasks_sha3[65],
                                 uint8_t parker_root[32],
                                 uint8_t parker_receipt[32],
                                 char parker_sha3[65])
{
    if (!rlc_mkdir_p(zcode)) {
        printf("[cannot create the fixture zcode store] ");
        return false;
    }
    if (!rlc_executable("build/bin/z23-package-verify-dev")) {
        printf("[build/bin/z23-package-verify-dev missing "
               "(make dev-bin) — loud failure, never a skip] ");
        return false;
    }

    const char *const ztasks_paths[] = {
        "LICENSE", "README.md", "app/main.c", "include/ztasks/ztasks.h",
        "src/ztasks.c", "tests/test_ztasks.c",
    };
    struct rlc_file ztasks_files[6];
    for (size_t i = 0; i < 6; i++) {
        char path[512];
        (void)snprintf(path, sizeof(path), "%s/%s", RLC_ZTASKS_DIR,
                       ztasks_paths[i]);
        ztasks_files[i].path = ztasks_paths[i];
        ztasks_files[i].content = rlc_slurp(path, &ztasks_files[i].len);
        if (!ztasks_files[i].content) {
            printf("[cannot read the real ztasks package byte %s] ", path);
            for (size_t j = 0; j < i; j++)
                free((void *)ztasks_files[j].content);
            return false;
        }
    }
    bool published = rlc_publish(zcode, "ztasks/ztasks", "0.2.0", 1,
                                 ztasks_files, 6, "include/ztasks/ztasks.h",
                                 "src/ztasks.c", "tests/test_ztasks.c",
                                 "include", "app/main.c", ztasks_root);
    for (size_t i = 0; i < 6; i++)
        free((void *)ztasks_files[i].content);
    if (!published) {
        printf("[ztasks publish failed] ");
        return false;
    }
    if (!rlc_install(base, "ztasks/ztasks", ztasks_root, RLC_ZTASKS_PROGRAM,
                     ztasks_receipt, ztasks_sha3)) {
        printf("[ztasks install/bind failed] ");
        return false;
    }

    const struct rlc_file parker_files[] = {
        { "LICENSE", RLC_LICENSE, sizeof(RLC_LICENSE) - 1u },
        { "src/parker.h", RLC_PARKER_H, sizeof(RLC_PARKER_H) - 1u },
        { "src/parker.c", RLC_PARKER_C, sizeof(RLC_PARKER_C) - 1u },
        { "test/test_parker.c", RLC_PARKER_TEST, sizeof(RLC_PARKER_TEST) - 1u },
        { "app/main.c", RLC_PARKER_MAIN, sizeof(RLC_PARKER_MAIN) - 1u },
    };
    if (!rlc_publish(zcode, "rlc/parker", "0.1.0", 2, parker_files, 5,
                     "src/parker.h", "src/parker.c", "test/test_parker.c",
                     "src", "app/main.c", parker_root)) {
        printf("[parker publish failed] ");
        return false;
    }
    if (!rlc_install(base, "rlc/parker", parker_root, RLC_PARKER_PROGRAM,
                     parker_receipt, parker_sha3)) {
        printf("[parker install/bind failed] ");
        return false;
    }
    return true;
}

/* One explicit consumer invocation under the ADAPTER SEAM schema. */
static void rlc_call_package(struct rlc_call *c,
                             const struct zcl_command_spec *spec,
                             const char *datadir, const char *root_hex,
                             const char *receipt_hex, const char *sha3_hex,
                             const char *program, const char *input_text)
{
    rlc_begin(c, spec);
    (void)json_push_kv_str(&c->input, "datadir", datadir);
    (void)json_push_kv_str(&c->input, "package_root", root_hex);
    (void)json_push_kv_str(&c->input, "receipt_id", receipt_hex);
    (void)json_push_kv_str(&c->input, "artifact_sha3", sha3_hex);
    (void)json_push_kv_str(&c->input, "program", program);
    (void)json_push_kv_str(&c->input, "input_text", input_text);
    (void)json_push_kv_bool(&c->input, "accept_execution", true);
}

/* ── stage-f trap fixtures ──────────────────────────────────────────────── */

/* One installed generation binding, hex-encoded for the serving-mode calls. */
struct rlc_binding {
    uint8_t root[32];
    uint8_t receipt[32];
    char root_hex[65];
    char receipt_hex[65];
    char sha3[65];
};

static void rlc_binding_fill(struct rlc_binding *out, const uint8_t root[32],
                             const uint8_t receipt[32], const char sha3[65])
{
    memcpy(out->root, root, 32);
    memcpy(out->receipt, receipt, 32);
    zcl_hex_encode(root, 32, out->root_hex);
    zcl_hex_encode(receipt, 32, out->receipt_hex);
    (void)snprintf(out->sha3, sizeof(out->sha3), "%s", sha3);
}

/* Splice `replacement` over the first occurrence of `needle` in the
 * slurped `text` (NUL-terminated, `len` content bytes). Returns a new
 * malloc'd string, NULL when the needle is absent or allocation fails. */
static char *rlc_splice_text(const char *text, size_t len,
                             const char *needle, const char *replacement)
{
    const char *hit = strstr(text, needle);
    if (!hit)
        return NULL;
    size_t head = (size_t)(hit - text);
    size_t nlen = strlen(needle);
    size_t rlen = strlen(replacement);
    size_t out_len = len - nlen + rlen;
    char *out = malloc(out_len + 1u);
    if (!out)
        return NULL;
    memcpy(out, text, head);
    memcpy(out + head, replacement, rlen);
    memcpy(out + head + rlen, hit + nlen, len - head - nlen);
    out[out_len] = '\0';
    return out;
}

/* One edited ztasks generation (different program bytes, different artifact
 * digest), published as a higher semver and installed by its exact root. */
enum rlc_preview_fault { RLC_PREVIEW_OK, RLC_PREVIEW_WRONG_ID,
                         RLC_PREVIEW_CRASH, RLC_PREVIEW_BAD_ABI };

static char *rlc_patch_ztasks_app(const char *source, size_t length,
                                  const char *list_line,
                                  enum rlc_preview_fault fault)
{
    char *empty = rlc_splice_text(source, length, "No tasks yet.", list_line);
    char *visible = empty ? rlc_splice_text(empty, strlen(empty),
        "state->tasks[i].done ? \"DONE\" : \"OPEN\"",
        "state->tasks[i].done ? \"DONE\" : \"TODO\"") : NULL;
    char *isolated = visible ? rlc_splice_text(visible, strlen(visible),
        "static int task_preview(char **argv)\n{",
        "static int task_preview(char **argv)\n{\n"
        "    char inherited;\n"
        "    if (getenv(\"Z23_PREVIEW_SECRET\") ||\n"
        "        read(200, &inherited, 1) >= 0 || errno != EBADF) return 9;") : NULL;
    free(empty);
    free(visible);
    if (isolated && fault != RLC_PREVIEW_OK) {
        const char *needle = fault == RLC_PREVIEW_WRONG_ID
            ? "(unsigned long long)state->tasks[i].id,"
            : fault == RLC_PREVIEW_CRASH
            ? "static int task_preview(char **argv)\n{"
            : "printf(\"READY %s\\n\", argv[2]);";
        const char *replacement = fault == RLC_PREVIEW_WRONG_ID
            ? "(unsigned long long)(state->tasks[i].id + 1u),"
            : fault == RLC_PREVIEW_CRASH
            ? "static int task_preview(char **argv)\n{\n    raise(SIGSEGV);"
            : "printf(\"WRONG %s\\n\", argv[2]);";
        char *faulted = rlc_splice_text(isolated, strlen(isolated),
                                        needle, replacement);
        free(isolated);
        isolated = faulted;
    }
    return isolated;
}

static bool rlc_install_ztasks_variant_reward(const char *base, const char *zcode,
                                       const char *semver, uint64_t sequence,
                                       const char *list_line, enum rlc_preview_fault fault,
                                       const char *reward, struct rlc_binding *out)
{
    const char *const paths[] = {
        "LICENSE", "README.md", "app/main.c", "include/ztasks/ztasks.h",
        "src/ztasks.c", "tests/test_ztasks.c", "zcode-package.json",
    };
    struct rlc_file files[7];
    for (size_t i = 0; i < 7; i++) {
        char path[512];
        (void)snprintf(path, sizeof(path), "%s/%s", RLC_ZTASKS_DIR,
                       paths[i]);
        files[i].path = paths[i];
        files[i].content = rlc_slurp(path, &files[i].len);
        if (!files[i].content) {
            for (size_t j = 0; j < i; j++)
                free((void *)files[j].content);
            return false;
        }
        if (strcmp(paths[i], "app/main.c") == 0) {
            char *isolated = rlc_patch_ztasks_app(files[i].content,
                                                   files[i].len, list_line, fault);
            if (!isolated) {
                for (size_t j = 0; j <= i; j++)
                    free((void *)files[j].content);
                return false;
            }
            free((void *)files[i].content);
            files[i].content = isolated;
            files[i].len = strlen(isolated);
        }
    }
    uint8_t root[32], receipt[32];
    char sha3[65];
    bool ok = rlc_publish_reward(zcode, "ztasks/ztasks", semver, sequence, files, 7,
                          "include/ztasks/ztasks.h", "src/ztasks.c",
                          "tests/test_ztasks.c", "include", "app/main.c", reward,
                          root);
    for (size_t i = 0; i < 7; i++)
        free((void *)files[i].content);
    if (!ok)
        return false;
    char root_hex[65];
    zcl_hex_encode(root, 32, root_hex);
    /* Plan by the exact 64-hex root (identity), never by name: the name
     * selects the highest semver, which is not the generation under test. */
    if (!rlc_install(base, root_hex, root, RLC_ZTASKS_PROGRAM, receipt,
                     sha3))
        return false;
    rlc_binding_fill(out, root, receipt, sha3);
    return true;
}

static bool rlc_install_ztasks_variant(const char *base, const char *zcode,
                                       const char *semver, uint64_t sequence,
                                       const char *list_line, enum rlc_preview_fault fault,
                                       struct rlc_binding *out)
{
    return rlc_install_ztasks_variant_reward(base, zcode, semver, sequence,
        list_line, fault, "t1fixture", out);
}

/* Force a serving generation failure: same-length corruption of the installed
 * program bytes, so the receipt-bound re-hash refuses. */
/* Real installed programs, real confined preview, and the same native actions
 * as the window. No desktop or synthetic compatibility callback required. */
static bool rlc_task_wait_detail(struct task_update *update, const char **reason,
                                 struct zcl_result *result)
{
    /* Bounds a wait for the update worker's completion latch, not a speed
     * claim. The worker is niced and launches a real confined child, so on a
     * saturated pool (28 workers) it can be starved for far longer than the
     * 15 s this used to allow; a genuinely stuck update still fails, after a
     * deadline a loaded host does not reach. */
    int64_t deadline = platform_time_monotonic_us() + INT64_C(180000000);
    while (update->pending && platform_time_monotonic_us() < deadline) {
        bool changed = false;
        struct zcl_result poll = task_update_poll(update, &changed);
        if (!poll.ok) {
            if (reason) *reason = "poll";
            if (result) *result = poll;
            return false;
        }
        if (update->pending && (update->phase == TASK_UPDATE_KEPT ||
            update->phase == TASK_UPDATE_READY || strstr(update->message, "restored"))) {
            if (reason) *reason = "unexpected_pending_state";
            return false;
        }
        /* Event cadence, not a fixed wait: the worker thread publishes its
         * completion through an atomic, so yield the core for 1 ms per look
         * instead of spinning against the niced worker and its confined child. */
        const struct timespec rlc_tick = { 0, 1000000 };
        (void)nanosleep(&rlc_tick, NULL);
    }
    if (update->pending && reason) *reason = "deadline_pending";
    return !update->pending;
}

static bool rlc_task_wait(struct task_update *update)
{
    return rlc_task_wait_detail(update, NULL, NULL);
}

static struct package_resident_identity rlc_task_identity(const struct rlc_binding *binding)
{
    struct package_resident_identity identity = { .configuration_generation = 1 };
    (void)snprintf(identity.package_root, sizeof(identity.package_root), "%s", binding->root_hex);
    (void)snprintf(identity.receipt_id, sizeof(identity.receipt_id), "%s", binding->receipt_hex);
    (void)snprintf(identity.artifact_sha3, sizeof(identity.artifact_sha3), "%s", binding->sha3);
    (void)snprintf(identity.program, sizeof(identity.program), "%s", RLC_ZTASKS_PROGRAM);
    return identity;
}

static bool rlc_task_equal(const struct task_document *a, const struct task_document *b)
{
    unsigned char x[TA_PAYLOAD], y[TA_PAYLOAD];
    uint32_t nx, ny;
    if (a->can_undo != b->can_undo || !ta_state_encode(&a->state, x, &nx) ||
        !ta_state_encode(&b->state, y, &ny) || nx != ny || memcmp(x, y, nx)) return false;
    return ta_state_encode(&a->undo, x, &nx) && ta_state_encode(&b->undo, y, &ny) &&
        nx == ny && memcmp(x, y, nx) == 0;
}

static bool rlc_task_undo_equal(const struct task_document *actual,
                                const struct task_document *before)
{
    struct ta_state expected = before->undo;
    expected.revision = before->state.revision + 1;
    expected.last_write = expected.revision;
    unsigned char a[TA_PAYLOAD], b[TA_PAYLOAD];
    uint32_t na, nb;
    return before->can_undo && !actual->can_undo &&
        ta_state_encode(&expected, a, &na) && ta_state_encode(&actual->state, b, &nb) &&
        na == nb && memcmp(a, b, na) == 0;
}

static bool rlc_task_try_keep(struct task_update *update)
{
    update->mutated = false;
    if (!task_update_try(update, true, false).ok || !rlc_task_wait(update) || !update->mutated)
        return false;
    update->mutated = false;
    return task_update_keep(update).ok && rlc_task_wait(update) && update->mutated;
}

/* Nanoseconds this thread has spent runnable but waiting for a CPU (field 2
 * of /proc/thread-self/schedstat), or -1 where the kernel does not say. */
static int64_t rlc_runqueue_wait_ns(void)
{
#if defined(__linux__)
    FILE *f = fopen("/proc/thread-self/schedstat", "r");
    if (!f)
        return -1;
    unsigned long long on_cpu = 0, waited = 0;
    int got = fscanf(f, "%llu %llu", &on_cpu, &waited);
    (void)fclose(f);
    return got == 2 && waited <= (unsigned long long)INT64_MAX ? (int64_t)waited : -1;
#else
    return -1;
#endif
}

static int rlc_task_typing(struct task_editor *editor)
{
    int failures = 0;
    /* 50 ms of wall time, as before, minus only the time this thread sat
     * runnable on the run queue while other jobs held every core (28 test
     * workers on a loaded host). Time spent blocked, on the preview worker,
     * its confined child or anything else, still counts, so typing that waits
     * on the preview fails as it always did. Where the kernel does not report
     * run-queue time, nothing is subtracted and the bound is plain wall time. */
    int64_t queued_before = rlc_runqueue_wait_ns();
    int64_t before = platform_time_monotonic_us();
    struct zcl_result typed = ZCL_OK;
    const char *text = "Typing while preview runs";
    for (size_t i = 0; text[i] && typed.ok; ++i)
        typed = task_editor_type(editor, (uint8_t)text[i], false);
    struct zcl_present_model_v1 model;
    struct zcl_result rendered = task_editor_model(editor, &model);
    struct zcl_present_model_bitmap_v1 frame = {0};
    char error[256];
    bool pixels = rendered.ok && zcl_present_model_render_editor_v1(&model, &frame, error, sizeof(error));
    int64_t wall_us = platform_time_monotonic_us() - before;
    int64_t queued_after = rlc_runqueue_wait_ns();
    int64_t queued_us = queued_before >= 0 && queued_after >= queued_before
        ? (queued_after - queued_before) / 1000 : 0;
    int64_t elapsed = wall_us - queued_us;
    RLC_CHECK("task updates: typing reaches real frame while preview runs", typed.ok && pixels && elapsed < 50000);
    printf("task updates: input_to_frame_us=%lld wall_us=%lld runqueue_us=%lld\n",
           (long long)elapsed, (long long)wall_us, (long long)queued_us);
    zcl_present_model_bitmap_free_v1(&frame);
    return failures;
}

static int rlc_task_focus(struct task_list *list)
{
    int failures = 0;
    struct zcl_present_model_v1 model;
    struct zcl_present_model_bitmap_v1 first = {0}, next = {0};
    char error[256];
    bool rendered = task_list_model(list, &model).ok &&
        zcl_present_model_render_list_v1(&model, &first, error, sizeof(error)) &&
        zcl_present_model_render_list_v1(&model, &next, error, sizeof(error));
    RLC_CHECK("task updates: render actual permission page", rendered);
    if (rendered) {
        struct zcl_present_window_v1 page = { .pixels = first.pixels, .width = first.width, .height = first.height, .pixel_format = ZCL_PRESENT_RGB8 };
        zcl_present_draw_action_focus_internal(&page, first.pixels, first.width, first.height, 4, list->focus);
        struct zcl_present_input_v1 tab = { .key = ZCL_PRESENT_INPUT_TAB };
        uint32_t action = UINT32_MAX;
        bool moved = task_list_input(list, &tab, &list->focus, &action);
        zcl_present_draw_action_focus_internal(&page, next.pixels, next.width, next.height, 4, list->focus);
        RLC_CHECK("task updates: Tab changes visible native focus", moved && list->focus == 1 &&
            memcmp(first.pixels, next.pixels, ZCL_PRESENT_MODEL_BITMAP_BYTES) != 0);
    }
    zcl_present_model_bitmap_free_v1(&first);
    zcl_present_model_bitmap_free_v1(&next);
    return failures;
}

extern bool zcl_test_task_update_completed(struct task_update *update);
extern struct zcl_result zcl_test_task_list_window_action(struct task_list *list, uint32_t action);

static int rlc_task_cancel_completed(struct task_update *update, struct task_list *list)
{
    int failures = 0;
    RLC_CHECK("task updates: second preview starts for completion race",
        task_list_action(list, 0).ok && task_list_action(list, 0).ok && update->pending);
    int64_t deadline = platform_time_monotonic_us() + INT64_C(180000000);
    while (!zcl_test_task_update_completed(update) && platform_time_monotonic_us() < deadline) {
        const struct timespec tick = { 0, 1000000 };
        (void)nanosleep(&tick, NULL);
    }
    struct zcl_present_model_v1 model;
    RLC_CHECK("task updates: completed worker still displays Cancel preview",
        zcl_test_task_update_completed(update) && task_list_model(list, &model).ok &&
        strcmp(model.actions[0].label, "Cancel preview") == 0);
    return failures;
}

static int rlc_task_cancel_race(struct task_update *update, struct task_editor *editor,
    struct task_list *list, const struct package_resident_identity *candidate)
{
    int failures = 0;
    update->candidate = *candidate;
    struct package_resident_store store = {0};
    struct package_resident_record before, after;
    struct task_document expected = editor->saved, observed;
    RLC_CHECK("task updates: cancel race fixture reads working program",
        package_resident_store_open_app(&store, editor->directory, editor->app).ok &&
        package_resident_record_read(&store, &before).ok);
    failures += rlc_task_cancel_completed(update, list);
    RLC_CHECK("task updates: rendered Cancel cannot become Keep after completion",
        zcl_test_task_list_window_action(list, 0).ok && !update->pending && !update->ready &&
        update->phase == TASK_UPDATE_CANCELLED && strstr(update->message, "Preview cancelled") &&
        package_resident_record_read(&store, &after).ok &&
        package_resident_identity_equal(&before.current, &after.current) &&
        task_document_read(&store, &observed).ok && rlc_task_equal(&observed, &expected));
    if (update->pending || update->ready) {
        task_update_cancel(update);
        (void)rlc_task_wait(update);
    }
    RLC_CHECK("task updates: cancel race fixture closes", package_resident_store_close(&store).ok);
    return failures;
}

static int rlc_task_panel(struct task_update *update, struct task_editor *editor)
{
    int failures = 0;
    const struct package_resident_identity candidate = update->candidate;
    struct task_list list;
    task_list_init(&list, editor);
    list.update = update;
    list.menu = true;
    RLC_CHECK("task updates: native menu opens Updates", task_list_action(&list, 3).ok && list.updates);
    RLC_CHECK("task updates: first program has no rollback consent or execution",
        task_list_action(&list, 1).ok && !list.permission && !update->pending &&
        !update->offer_locked && strstr(update->message, "No earlier program"));
    RLC_CHECK("task updates: Try asks permission without execution", task_list_action(&list, 0).ok && list.permission == 1 && !update->pending);
    struct zcl_present_model_v1 model;
    RLC_CHECK("task updates: permission is visible", task_list_model(&list, &model).ok &&
        strstr(model.title, "Allow") && strcmp(model.actions[0].label, "Allow preview") == 0);
    failures += rlc_task_focus(&list);
    RLC_CHECK("task updates: cancel permission keeps code inert", task_list_action(&list, 1).ok && !list.permission && !update->pending);
    RLC_CHECK("task updates: explicit Allow starts isolated execution", task_list_action(&list, 0).ok &&
        task_list_action(&list, 0).ok && update->pending);
    failures += rlc_task_typing(editor);
    RLC_CHECK("task updates: preview completes separately", rlc_task_wait(update));
    RLC_CHECK("task updates: discard never changes live contents", task_list_action(&list, 1).ok && !update->ready);
    failures += rlc_task_cancel_race(update, editor, &list, &candidate);
    return failures;
}

struct rlc_task_session {
    const char *base, *verifier;
    struct package_resident_store *store;
    struct task_document *document, *expected;
    struct task_update *update;
    const struct rlc_binding *n, *n1, *n2, *broken;
};

/* Pause the rollback worker just before its first write transaction. The
 * checkpoint has already been captured; the independent writer can commit
 * before the worker starts its preview and checked rollback. */
static atomic_bool rlc_rollback_read, rlc_rollback_waiting, rlc_rollback_release;
static char rlc_rollback_database[4096];

static int rlc_rollback_trace(unsigned event, void *context, void *statement, void *sql)
{
    (void)event; (void)statement;
    const char *filename = sqlite3_db_filename(context, "main");
    if (!filename || strcmp(filename, rlc_rollback_database) != 0) return 0;
    const char *text = sql;
    if (text && strstr(text, "SELECT") && strstr(text, "task_documents"))
        atomic_store(&rlc_rollback_read, true);
    if (text && atomic_load(&rlc_rollback_read) && strcmp(text, "BEGIN IMMEDIATE") == 0 &&
        !atomic_exchange(&rlc_rollback_waiting, true)) {
        const struct timespec tick = { 0, 1000000 };
        while (!atomic_load(&rlc_rollback_release)) (void)nanosleep(&tick, NULL);
    }
    return 0;
}

static int rlc_rollback_extension(sqlite3 *db, char **error,
                                  const sqlite3_api_routines *api)
{
    (void)error; (void)api;
    return sqlite3_trace_v2(db, SQLITE_TRACE_STMT, rlc_rollback_trace, db);
}

struct rlc_rollback_fixture {
    struct package_resident_store writer;
    struct package_resident_record before, after;
    struct task_document newer, observed;
    bool paused, edited, refused;
};

static bool rlc_rollback_prepare(const struct rlc_task_session *session, struct rlc_rollback_fixture *f)
{
    bool ready = package_resident_store_open_app(&f->writer, session->base, session->store->app).ok &&
        package_resident_record_read(session->store, &f->before).ok;
    const char *filename = ready ? sqlite3_db_filename(f->writer.db, "main") : NULL;
    ready = filename && snprintf(rlc_rollback_database, sizeof(rlc_rollback_database), "%s", filename) > 0 &&
        strlen(filename) < sizeof(rlc_rollback_database);
    atomic_store(&rlc_rollback_waiting, false);
    atomic_store(&rlc_rollback_release, false);
    atomic_store(&rlc_rollback_read, false);
    return ready && sqlite3_auto_extension((void (*)(void))rlc_rollback_extension) == SQLITE_OK;
}

static void rlc_rollback_interleave(const struct rlc_task_session *session, struct rlc_rollback_fixture *f)
{
    bool started = task_update_try(session->update, true, true).ok;
    int64_t deadline = platform_time_monotonic_us() + INT64_C(30000000);
    const struct timespec tick = { 0, 1000000 };
    while (started && !atomic_load(&rlc_rollback_waiting) && platform_time_monotonic_us() < deadline)
        (void)nanosleep(&tick, NULL);
    f->paused = started && atomic_load(&rlc_rollback_waiting);
    f->edited = f->paused && task_document_apply(&f->writer, session->document->state.revision,
        TASK_DOCUMENT_EDIT, session->document->state.tasks[0].id, "Concurrent rollback edit", &f->newer).ok && f->newer.can_undo;
    atomic_store(&rlc_rollback_release, true);
    f->refused = started && !rlc_task_wait(session->update) && session->update->phase == TASK_UPDATE_FAILED &&
        strstr(session->update->message, "task-preview-stale");
    (void)sqlite3_cancel_auto_extension((void (*)(void))rlc_rollback_extension);
}

static int rlc_task_rollback_race(const struct rlc_task_session *session)
{
    int failures = 0;
    struct rlc_rollback_fixture f = {0};
    if (rlc_rollback_prepare(session, &f)) rlc_rollback_interleave(session, &f);
    RLC_CHECK("task rollback race: checkpoint precedes independent edit", f.paused && f.edited);
    RLC_CHECK("task rollback race: stale rollback retains program and newer tasks and undo",
        f.refused && package_resident_record_read(session->store, &f.after).ok &&
        package_resident_identity_equal(&f.before.current, &f.after.current) &&
        task_document_read(session->store, &f.observed).ok && rlc_task_equal(&f.newer, &f.observed));
    if (f.edited) { *session->document = f.newer; *session->expected = f.newer; }
    RLC_CHECK("task rollback race: fresh rollback preserves newer data and undo",
        f.edited && task_update_try(session->update, true, true).ok && rlc_task_wait(session->update) &&
        package_resident_record_read(session->store, &f.after).ok &&
        package_resident_identity_equal(&f.before.previous, &f.after.current) &&
        task_document_read(session->store, &f.observed).ok && rlc_task_equal(&f.newer, &f.observed));
    RLC_CHECK("task rollback race: writer closes", package_resident_store_close(&f.writer).ok);
    return failures;
}

static int rlc_task_edits(const struct rlc_task_session *session)
{
    int failures = 0;
    session->update->candidate = rlc_task_identity(session->n1);
    RLC_CHECK("task journey: edit before preview", task_document_apply(session->store, session->document->state.revision,
        TASK_DOCUMENT_EDIT, session->document->state.tasks[0].id, "Edited before preview", session->document).ok);
    /* The verifier inherits these from its caller. Candidate code probes
     * both before it renders: the preview child must see neither. */
    int secret = open("/dev/null", O_RDONLY);
    bool fd_armed = secret >= 0 && fcntl(200, F_GETFD) < 0 &&
        errno == EBADF && dup2(secret, 200) == 200;
    bool private_inputs = fd_armed &&
        setenv("Z23_PREVIEW_SECRET", "fixture-secret", 1) == 0;
    if (secret >= 0) (void)close(secret);
    RLC_CHECK("task journey: inheritable descriptor and environment probe armed", private_inputs);
    bool previewed = private_inputs && task_update_try(session->update, true, false).ok &&
        rlc_task_wait(session->update);
    if (private_inputs) (void)unsetenv("Z23_PREVIEW_SECRET");
    if (fd_armed) (void)close(200);
    RLC_CHECK("task journey: NEW compiled preview behavior is visible with no inherited secret",
        previewed && strstr(session->update->preview, "[TODO] Edited before preview") &&
        strstr(session->update->active, "[OPEN] Keep this exact task"));
    RLC_CHECK("task journey: edit while preview exists", task_document_apply(session->store, session->document->state.revision,
        TASK_DOCUMENT_EDIT, session->document->state.tasks[0].id, "Newer edit must survive", session->document).ok);
    *session->expected = *session->document;
    RLC_CHECK("task journey: stale Keep refuses clearly", task_update_keep(session->update).ok &&
        !rlc_task_wait(session->update) && session->update->phase == TASK_UPDATE_FAILED);
    RLC_CHECK("task journey: stale preview never imports old data", task_document_read(session->store, session->document).ok && rlc_task_equal(session->document, session->expected));
    RLC_CHECK("task journey: fresh preview then Keep", rlc_task_try_keep(session->update));
    return failures;
}

static int rlc_task_return_consent(const struct rlc_task_session *session)
{
    int failures = 0;
    struct task_editor editor;
    bool editor_open = task_editor_open(&editor, session->base, session->store->app).ok;
    struct task_list list;
    if (editor_open) { task_list_init(&list, &editor); list.update = session->update; list.updates = true; }
    RLC_CHECK("task journey: previous program requires consent before rollback", editor_open &&
        task_list_action(&list, 1).ok && list.permission == 2 && !session->update->pending &&
        task_list_action(&list, 0).ok && rlc_task_wait(session->update) && session->update->mutated);
    if (editor_open) RLC_CHECK("task journey: rollback editor closes", task_editor_finish(&editor).ok);
    return failures;
}

static int rlc_task_return(const struct rlc_task_session *session)
{
    int failures = 0;
    RLC_CHECK("task journey: close", task_update_finish(session->update).ok && package_resident_store_close(session->store).ok);
    RLC_CHECK("task journey: reopen exact data plus undo", package_resident_store_open_app(session->store, session->base, "contract/task-journey").ok &&
        task_document_read(session->store, session->document).ok && rlc_task_equal(session->document, session->expected) &&
        task_update_open(session->update, session->base, session->store->app, session->verifier, NULL).ok && task_update_refresh(session->update).ok && rlc_task_wait(session->update) && !session->update->mutated);
    failures += rlc_task_return_consent(session);
    struct package_resident_record record;
    RLC_CHECK("task journey: exact prior artifact restored without restoring old data", package_resident_record_read(session->store, &record).ok &&
        strcmp(record.current.artifact_sha3, session->n->sha3) == 0 && task_document_read(session->store, session->document).ok && rlc_task_equal(session->document, session->expected));
    return failures;
}

static int rlc_task_failed_program(const struct rlc_task_session *session)
{
    int failures = 0;
    struct package_resident_record before, after;
    session->update->candidate = rlc_task_identity(session->broken);
    (void)snprintf(session->update->candidate.program,
        sizeof(session->update->candidate.program), "%s", RLC_PARKER_PROGRAM);
    bool read = package_resident_record_read(session->store, &before).ok;
    RLC_CHECK("task journey: incompatible preview fails after confined execution",
        task_update_try(session->update, true, false).ok &&
        !rlc_task_wait(session->update) && session->update->phase == TASK_UPDATE_FAILED &&
        strstr(session->update->message, "compatibility"));
    RLC_CHECK("task journey: failed program leaves current program, tasks and undo intact",
        read && package_resident_record_read(session->store, &after).ok &&
        package_resident_identity_equal(&before.current, &after.current) &&
        task_document_read(session->store, session->document).ok &&
        rlc_task_equal(session->document, session->expected));
    return failures;
}

static int rlc_task_failures(const struct rlc_task_session *session)
{
    int failures = 0;
    struct package_resident_record record;
    session->update->candidate = rlc_task_identity(session->n1);
    RLC_CHECK("task journey: cancellation preserves data", task_update_try(session->update, true, false).ok);
    task_update_cancel(session->update);
    (void)rlc_task_wait(session->update);
    RLC_CHECK("task journey: cancelled preview cannot Keep", !session->update->pending && !session->update->ready &&
        !task_update_keep(session->update).ok && task_document_read(session->store, session->document).ok && rlc_task_equal(session->document, session->expected));
    session->update->candidate.artifact_sha3[0] = session->update->candidate.artifact_sha3[0] == '0' ? '1' : '0';
    RLC_CHECK("task journey: changed artifact fails without changing program", task_update_try(session->update, true, false).ok &&
        !rlc_task_wait(session->update) && package_resident_record_read(session->store, &record).ok && strcmp(record.current.artifact_sha3, session->n->sha3) == 0);
    session->update->candidate = rlc_task_identity(session->n1);
    RLC_CHECK("task journey: N to N+1", rlc_task_try_keep(session->update));
    session->update->candidate = rlc_task_identity(session->n2);
    RLC_CHECK("task journey: N+1 to N+2", rlc_task_try_keep(session->update));
    RLC_CHECK("task journey: newer version retains exact data and undo", task_document_read(session->store, session->document).ok && rlc_task_equal(session->document, session->expected));
    return failures;
}

/* Diagnose only the first failing cycle; expected-negative waits remain quiet. */
static bool rlc_task_cycle_one(const struct rlc_task_session *session,
                               unsigned cycle)
{
    const char *stage = "try";
    struct zcl_result result = task_update_try(session->update, true, true);
    if (!result.ok) goto failed;
    stage = "wait";
    if (!rlc_task_wait_detail(session->update, &stage, &result)) goto failed;
    stage = "document_read";
    result = task_document_read(session->store, session->document);
    if (!result.ok) goto failed;
    stage = "document_equal";
    if (!rlc_task_equal(session->document, session->expected)) goto failed;
    return true;
failed:
    printf("FAIL task cycle=%u stage=%s code=%d error=%s pending=%d phase=%d message=%s\n",
           cycle, stage, result.code, result.message, session->update->pending != NULL,
           (int)session->update->phase, session->update->message);
    return false;
}

/* A failed worker release cannot safely return past stack-owned fixture state. */
static void rlc_task_finish_or_abort(struct task_update *update)
{
    struct zcl_result result = task_update_finish(update);
    if (!result.ok) {
        fprintf(stderr, "FAIL task update cleanup: code=%d error=%s\n",
                result.code, result.message);
        abort();
    }
}

static int rlc_task_cycles(const struct rlc_task_session *session)
{
    int failures = 0;
    int64_t maximum_us = 0;
    bool cycles_passed = true;
    for (unsigned cycle = 0; cycle < 20 && cycles_passed; ++cycle) {
        cycles_passed = rlc_task_cycle_one(session, cycle);
        if (session->update->elapsed_us > maximum_us) maximum_us = session->update->elapsed_us;
        printf("task return cycle=%u total_us=%lld helper_startup_us=%lld confined_us=%lld", cycle,
            (long long)session->update->elapsed_us, (long long)session->update->helper_startup_us,
            (long long)session->update->confined_us);
        for (unsigned step = 0; step < TASK_UPDATE_STEP_COUNT; ++step)
            printf(" step%u_us=%lld", step, (long long)session->update->step_us[step]);
        if (!cycles_passed) printf(" metrics_may_be_stale=yes");
        putchar('\n');

    }
    RLC_CHECK("task journey: 20 confined compatibility checks and exact returns", cycles_passed);
    if (!cycles_passed) {
        rlc_task_finish_or_abort(session->update);
        return failures;
    }
    printf("task journey: return maximum_us=%lld real_gui=OPEN\n", (long long)maximum_us);
    RLC_CHECK("task journey: undo survives all program changes", task_document_apply(session->store, session->document->state.revision,
        TASK_DOCUMENT_UNDO, 0, NULL, session->document).ok && rlc_task_undo_equal(session->document, session->expected));
    return failures;
}

static int rlc_task_snapshot_reuse(const char *base, const struct rlc_binding *binding)
{
    int failures = 0;
    uint8_t root[32], receipt[32];
    struct package_resident_artifact artifact;
    struct package_resident image;
    package_resident_init(&image);
    bool prepared = zcl_hex_decode_lower(binding->root_hex, root, 32) &&
        zcl_hex_decode_lower(binding->receipt_hex, receipt, 32) &&
        package_resident_artifact_read(base, root, receipt, RLC_ZTASKS_PROGRAM, &artifact).ok &&
        package_resident_prepare(&image, &artifact).ok;
    RLC_CHECK("task return: independent snapshot prepared", prepared);
    if (prepared) {
        uint64_t inode = image.launch.accepted.image_low;
        char nonce[65];
        (void)snprintf(nonce, sizeof(nonce), "%s", image.launch.nonce);
        RLC_CHECK("task return: retained bytes reverified with fresh nonce", package_resident_prepare_reuse(&image, &artifact).ok &&
            image.launch.accepted.image_low == inode && strcmp(nonce, image.launch.nonce) != 0);
        FILE *file = chmod(image.snapshot_image, 0700) == 0 ? fopen(image.snapshot_image, "r+b") : NULL;
        bool corrupted = file && fputc('X', file) != EOF;
        if (file && fclose(file) != 0) corrupted = false;
        RLC_CHECK("task return: changed retained snapshot refuses", corrupted &&
            !package_resident_prepare_reuse(&image, &artifact).ok);
        RLC_CHECK("task return: snapshot failure leaves installed artifact intact",
            package_resident_artifact_read(base, root, receipt, RLC_ZTASKS_PROGRAM, &artifact).ok);
    }
    RLC_CHECK("task return: retained snapshot released", package_resident_close(&image).ok);
    return failures;
}

struct rlc_app_keep_facts {
    const char *valid, *destination, *version, *env, *deps;
    const struct rlc_binding *binding;
};

static int rlc_app_keep_tamper(const struct rlc_app_keep_facts *facts)
{
    char image_path[4400];
    (void)snprintf(image_path, sizeof(image_path), "%s/zcode/installed/%s/bin/ztasks",
                   facts->valid, facts->binding->root_hex);
    if (!rlc_write_file(image_path, "tampered", 7)) return 1;
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "name", "tasks") &&
        json_push_kv_str(&input, "copy", facts->destination) &&
        json_push_kv_str(&input, "version", facts->version) &&
        json_push_kv_str(&input, "datadir", facts->valid) &&
        json_push_kv_str(&input, "env_root", facts->env) &&
        json_push_kv_str(&input, "dependency_root", facts->deps) &&
        json_push_kv_str(&input, "image_sha3", facts->binding->sha3) &&
        json_push_kv_str(&input, "record_id", facts->binding->receipt_hex) &&
        json_push_kv_bool(&input, "accept_execution", true) &&
        json_push_kv_int(&input, "expected_revision", 1);
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.app_keep.v1");
    if (ok) {
        zcl_native_handle_app_keep(&request, &reply);
        ok = reply.status != ZCL_COMMAND_STATUS_PASSED &&
            !strcmp(reply.error.code, "IMAGE_REFUSED");
    }
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok ? 0 : 1;
}

static int rlc_app_keep_customize(const struct rlc_app_keep_facts *facts)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "name", "tasks");
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.app_customize.v1");
    if (ok) {
        zcl_native_handle_app_customize(&request, &reply);
        ok = reply.status == ZCL_COMMAND_STATUS_PASSED &&
            json_get_int(json_get(&reply.data, "selection_revision")) == 1 &&
            !strcmp(json_get_str(json_get(&reply.data, "head_version")), facts->version);
        if (!ok) fprintf(stderr, "app keep customize: %s %s\n", reply.error.code, reply.error.message);
    }
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok ? 0 : 1;
}

static int rlc_app_keep_open(void)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "name", "tasks") &&
        json_push_kv_bool(&input, "accept_execution", true);
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.app_open.v1");
    app_launch_test_set_desktop(0);
    bool handled = ok && zcl_native_app_open_kept(&request, &reply);
    app_launch_test_set_desktop(-1);
    const char *result = json_get_str(json_get(&reply.data, "result"));
    ok = handled && reply.status == ZCL_COMMAND_STATUS_PASSED && result &&
        strstr(result, "Keep receipt") != NULL;
    if (!ok) fprintf(stderr, "app keep open: %s %s\n", reply.error.code, reply.error.message);
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok ? 0 : 1;
}

static void rlc_app_keep_open_selected_call(const struct rlc_app_keep_facts *facts,
                                             struct zcl_command_reply *reply)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "name", "tasks") &&
        json_push_kv_str(&input, "copy", facts->destination) &&
        json_push_kv_str(&input, "version", facts->version) &&
        json_push_kv_str(&input, "datadir", facts->valid) &&
        json_push_kv_str(&input, "env_root", facts->env) &&
        json_push_kv_str(&input, "dependency_root", facts->deps) &&
        json_push_kv_str(&input, "image_sha3", facts->binding->sha3) &&
        json_push_kv_str(&input, "record_id", facts->binding->receipt_hex) &&
        json_push_kv_bool(&input, "accept_execution", true);
    struct zcl_command_request request = {.input = &input};
    app_launch_test_set_desktop(0);
    if (ok) zcl_native_handle_app_open_selected(&request, reply);
    app_launch_test_set_desktop(-1);
    json_free(&input);
}

static int rlc_app_keep_open_selected(const struct rlc_app_keep_facts *facts)
{
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.app_open.v1");
    rlc_app_keep_open_selected_call(facts, &reply);
    const char *result = json_get_str(json_get(&reply.data, "result"));
    bool ok = reply.status == ZCL_COMMAND_STATUS_PASSED && result &&
        strstr(result, "Keep receipt") != NULL;
    if (!ok) fprintf(stderr, "app keep selected open: %s %s\n", reply.error.code, reply.error.message);
    zcl_command_reply_free(&reply);
    return ok ? 0 : 1;
}

static bool rlc_app_keep_update_preserved(const struct rlc_app_keep_facts *facts,
    const struct package_resident_record *before, const struct task_document *before_document)
{
    struct package_resident_store store = {0};
    struct task_document after_document = {0};
    struct package_resident_record after = {0};
    bool ok = package_resident_store_open_app(&store, facts->valid, "local/tasks").ok &&
        package_resident_record_read(&store, &after).ok &&
        task_document_read(&store, &after_document).ok &&
        before->generation == after.generation &&
        package_resident_identity_equal(&before->current, &after.current) &&
        rlc_task_equal(before_document, &after_document);
    (void)package_resident_store_close(&store);
    return ok;
}

static int rlc_app_keep_open_update_refused(const struct rlc_app_keep_facts *facts,
                                             const struct rlc_binding *kept)
{
    int failures = 0;
    struct package_resident_store store = {0};
    struct task_document before_document = {0};
    struct package_resident_record before = {0};
    bool prepared = package_resident_store_open_app(&store, facts->valid, "local/tasks").ok &&
        task_document_apply(&store, 0, TASK_DOCUMENT_ADD, 0, "Preserve selected-open task", &before_document).ok &&
        task_document_apply(&store, before_document.state.revision, TASK_DOCUMENT_EDIT,
            before_document.state.tasks[0].id, "Edited before selected open", &before_document).ok &&
        before_document.can_undo && package_resident_record_read(&store, &before).ok &&
        !strcmp(before.current.artifact_sha3, kept->sha3);
    (void)package_resident_store_close(&store);
    RLC_CHECK("selected open: durable task, undo and working generation prepared", prepared);
    if (!prepared) return failures;

    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.app_open.v1");
    rlc_app_keep_open_selected_call(facts, &reply);
    bool refused = reply.status != ZCL_COMMAND_STATUS_PASSED &&
        !strcmp(reply.error.code, "DESKTOP_REQUIRED") && !reply.error.mutated;
    RLC_CHECK("selected open: different Tasks image requires preview and preserves Keep tasks and Undo",
              refused && rlc_app_keep_update_preserved(facts, &before, &before_document));
    if (!refused)
        fprintf(stderr, "selected update unexpectedly opened: %s %s\n", reply.error.code, reply.error.message);
    zcl_command_reply_free(&reply);
    return failures;
}

static void rlc_call_serving(struct rlc_call *c,
    const struct zcl_command_spec *spec, const char *datadir, const char *app,
    const char *action, const char *root_hex, const char *receipt_hex,
    const char *sha3_hex, const char *program, const char *input_text);

static int rlc_app_keep_establish(const struct rlc_app_keep_facts *facts)
{
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), RLC_LEAF, NULL);
    struct rlc_call accept, activate, invoke;
    rlc_call_serving(&accept, spec, facts->valid, "local/tasks", "accept",
        facts->binding->root_hex, facts->binding->receipt_hex, facts->binding->sha3,
        RLC_ZTASKS_PROGRAM, "list");
    bool ran_accept = rlc_invoke(&accept);
    rlc_call_serving(&activate, spec, facts->valid, "local/tasks", "activate",
        NULL, NULL, NULL, NULL, "list");
    bool ran_activate = rlc_invoke(&activate);
    rlc_call_serving(&invoke, spec, facts->valid, "local/tasks", "invoke",
        NULL, NULL, NULL, NULL, "list");
    bool ran_invoke = rlc_invoke(&invoke);
    const char *served = rlc_str(&activate, "serving_sha3");
    const char *result = rlc_str(&invoke, "result");
    bool ok = ran_accept && rlc_ok(&accept) &&
        ran_activate && rlc_ok(&activate) && served &&
        !strcmp(served, facts->binding->sha3) &&
        ran_invoke && rlc_ok(&invoke) && result && strstr(result, "Keep receipt");
    if (!ok)
        fprintf(stderr, "app keep establish: accept=%d activate=%d invoke=%d served=%s expected=%s result=%s\n",
            rlc_ok(&accept), rlc_ok(&activate), rlc_ok(&invoke),
            served ? served : "", facts->binding->sha3, result ? result : "");
    rlc_end(&accept);
    rlc_end(&activate);
    rlc_end(&invoke);
    return ok ? 0 : 1;
}

static int rlc_app_keep_established_open(const struct rlc_app_keep_facts *facts)
{
    if (rlc_app_keep_customize(facts) != 0) return 1;
    if (rlc_app_keep_establish(facts) != 0) return 1;
    if (rlc_app_keep_open() != 0) return 1;
    return rlc_app_keep_open_selected(facts);
}

static int rlc_app_keep_commit(const struct rlc_app_keep_facts *facts)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "name", "tasks") &&
        json_push_kv_str(&input, "copy", facts->destination) &&
        json_push_kv_str(&input, "version", facts->version) &&
        json_push_kv_str(&input, "datadir", facts->valid) &&
        json_push_kv_str(&input, "env_root", facts->env) &&
        json_push_kv_str(&input, "dependency_root", facts->deps) &&
        json_push_kv_str(&input, "image_sha3", facts->binding->sha3) &&
        json_push_kv_str(&input, "record_id", facts->binding->receipt_hex) &&
        json_push_kv_bool(&input, "accept_execution", true) &&
        json_push_kv_int(&input, "expected_revision", 0);
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.app_keep.v1");
    if (ok) {
        zcl_native_handle_app_keep(&request, &reply);
        ok = reply.status == ZCL_COMMAND_STATUS_PASSED;
        if (!ok) fprintf(stderr, "app keep commit: %s %s %s\n", reply.error.code,
                         reply.error.message, reply.error.evidence);
    }
    zcl_command_reply_free(&reply);
    json_free(&input);
    if (!ok) return 1;
    return rlc_app_keep_established_open(facts);
}

static int rlc_app_keep_adopt(const char *valid, const struct rlc_binding *binding,
                              char destination[4400], char version[65])
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "root", binding->root_hex) &&
        json_push_kv_str(&input, "datadir", valid);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.zcode_package_adopt.v1");
    const char *old_dir = zcl_native_command_datadir();
    int old_port = zcl_native_command_rpc_port();
    zcl_native_bridge_bind_rpc(valid, 0);
    if (ok) ok = zcl_app_inner_plan_confirm("zcode.package.adopt", &input, &reply);
    if (!ok) fprintf(stderr, "app keep adopt: %s %s\n", reply.error.code, reply.error.message);
    const char *adopted = zcl_app_inner_str(&reply, "copy");
    if (adopted) (void)snprintf(destination, 4400, "%s", adopted);
    zcl_command_reply_free(&reply);
    zcl_native_bridge_bind_rpc(old_dir, old_port);
    json_free(&input);
    if (!ok) return 1;
    struct zcl_package_copy copy;
    ok = zcl_package_copy_open_selected_as(destination, ZCL_PACKAGE_COPY_READ,
                                          &copy, NULL, "app.keep", NULL) != 0;
    if (ok) zcl_hex_encode(copy.selected_version, 32, version);
    zcl_package_copy_close(&copy);
    return ok ? 0 : 1;
}

static int rlc_app_keep_receipt(const char *base, const struct rlc_binding *binding)
{
    (void)binding;
    char valid[4400], zcode[4400];
    int n = snprintf(valid, sizeof(valid), "%s/app-keep-store", base);
    if (n <= 0 || (size_t)n >= sizeof(valid) || mkdir(valid, 0700) != 0) return 1;
    (void)snprintf(zcode, sizeof(zcode), "%s/zcode", valid);
    struct rlc_binding fresh;
    if (!rlc_install_ztasks_variant_reward(valid, zcode, "0.99.0", 99,
        "Keep receipt", RLC_PREVIEW_OK, "", &fresh)) return 1;
    char required[4400];
    (void)snprintf(required, sizeof(required), "%s/staging", zcode);
    if (!rlc_mkdir_p(required)) return 1;
    (void)snprintf(required, sizeof(required), "%s/pins", zcode);
    if (!rlc_mkdir_p(required)) return 1;
    char destination[4400], version[65];
    if (rlc_app_keep_adopt(valid, &fresh, destination, version) != 0) return 1;
    struct vcs_package_build_receipt receipt;
    if (!package_lifecycle_receipt_read(valid, fresh.receipt, &receipt).ok) return 1;
    struct vcs_package_lock empty = {0};
    uint8_t dependencies[32];
    app_image_dependency_root(&empty, dependencies);
    char env[65], deps[65];
    zcl_hex_encode(receipt.toolchain_capsule_root, 32, env);
    zcl_hex_encode(dependencies, 32, deps);
    struct rlc_app_keep_facts facts = {
        .valid = valid, .destination = destination, .version = version,
        .env = env, .deps = deps, .binding = &fresh,
    };
    if (rlc_app_keep_commit(&facts) != 0) return 1;

    struct rlc_binding next;
    if (!rlc_install_ztasks_variant_reward(valid, zcode, "0.100.0", 100,
        "Preview before Keep", RLC_PREVIEW_OK, "", &next)) return 1;
    char next_destination[4400], next_version[65];
    if (rlc_app_keep_adopt(valid, &next, next_destination, next_version) != 0) return 1;
    if (!package_lifecycle_receipt_read(valid, next.receipt, &receipt).ok) return 1;
    char next_env[65];
    zcl_hex_encode(receipt.toolchain_capsule_root, 32, next_env);
    struct rlc_app_keep_facts update = {
        .valid = valid, .destination = next_destination, .version = next_version,
        .env = next_env, .deps = deps, .binding = &next,
    };
    return rlc_app_keep_open_update_refused(&update, &fresh) || rlc_app_keep_tamper(&facts);
}

static int rlc_task_journey(const char *base, const struct rlc_binding *n,
                            const struct rlc_binding *n1, const struct rlc_binding *n2,
                            const struct rlc_binding *broken)
{
    int failures = 0;
    size_t fd_before = 0, fd_after = 0;
    bool counted = os_proc_open_fd_count(&fd_before);
    char verifier[4096];
    if (!realpath("build/bin/z23-package-verify-dev", verifier)) return 1;
    struct package_resident_store store = {0};
    struct task_document document = {0}, expected = {0};
    struct package_resident_identity first = rlc_task_identity(n);
    struct task_update update = {0};
    bool opened = package_resident_store_open_app(&store, base, "contract/task-journey").ok &&
        task_document_apply(&store, 0, TASK_DOCUMENT_ADD, 0, "Keep this exact task", &document).ok &&
        task_update_open(&update, base, store.app, verifier, &first).ok;
    RLC_CHECK("task journey: durable task and update owner open", opened);
    if (!opened) { (void)package_resident_store_close(&store); return failures; }
    RLC_CHECK("task journey: no execution without permission", !task_update_try(&update, false, false).ok && !update.pending);
    RLC_CHECK("task journey: first program preview and Keep", rlc_task_try_keep(&update));
    struct task_editor editor;
    if (task_editor_open(&editor, base, store.app).ok) {
        failures += rlc_task_panel(&update, &editor);
        RLC_CHECK("task updates: close saves typed draft durably", task_editor_finish(&editor).ok &&
            task_document_read(&store, &document).ok);
    } else ++failures;
    const struct rlc_task_session session = { base, verifier, &store, &document, &expected, &update, n, n1, n2, broken };
    failures += rlc_task_edits(&session);
    failures += rlc_task_rollback_race(&session);
    RLC_CHECK("task journey: restore newer program before return", rlc_task_try_keep(&update));
    failures += rlc_task_return(&session);
    failures += rlc_task_failed_program(&session);
    failures += rlc_task_failures(&session);
    failures += rlc_task_cycles(&session);
    failures += rlc_task_snapshot_reuse(base, n);
    (void)task_update_finish(&update);
    (void)package_resident_store_close(&store);
    RLC_CHECK("task journey: descriptor count unchanged", counted && os_proc_open_fd_count(&fd_after) && fd_before == fd_after);
    return failures;
}

static bool rlc_offer_command(const char *base, const struct rlc_binding *binding,
                              int revision)
{
    char body[8192];
    int length = snprintf(body, sizeof(body),
        "{\"datadir\":\"%s\",\"app\":\"contract/task-offer-journey\",\"action\":\"offer\","
        "\"expected_offer_revision\":%d,\"preview_root\":\"%s\",\"preview_receipt\":\"%s\","
        "\"preview_program\":\"%s\"}", base, revision, binding->root_hex, binding->receipt_hex, RLC_ZTASKS_PROGRAM);
    struct json_value input = {0};
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.tasks", NULL);
    struct zcl_command_request request = { .spec = spec, .input = &input };
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.task_document.v1");
    char error[256] = {0};
    bool ok = length > 0 && (size_t)length < sizeof(body) && spec && json_read(&input, body, (size_t)length) &&
        zcl_command_registry_input_validate(spec, &input, error, sizeof(error));
    if (!ok) fprintf(stderr, "resident offer: registry refused: %s\n", error);
    if (ok) spec->handler(&request, &reply);
    const char *digest = json_get_str(json_get(&reply.data, "artifact_sha3"));
    ok = ok && reply.exit_code == 0 && !json_get(&reply.data, "tasks") && digest &&
        strcmp(digest, binding->sha3) == 0 && json_get_int(json_get(&reply.data, "offer_revision")) == revision + 1;
    if (!ok) fprintf(stderr, "resident offer: reply exit=%d code=%s message=%s\n",
                     reply.exit_code, reply.error.code, reply.error.message);
    zcl_command_reply_free(&reply); json_free(&input);
    return ok;
}

static bool rlc_offer_fault_input(struct json_value *input, const char *base,
                                  const struct rlc_binding *binding, bool offer)
{
    json_init(input); json_set_object(input);
    return json_push_kv_str(input, "datadir", base) &&
        json_push_kv_str(input, "app", "contract/offer-confirmation-fault") &&
        json_push_kv_str(input, "action", offer ? "offer" : "offer-status") &&
        (!offer || (json_push_kv_int(input, "expected_offer_revision", 0) &&
          json_push_kv_str(input, "preview_root", binding->root_hex) &&
          json_push_kv_str(input, "preview_receipt", binding->receipt_hex) &&
          json_push_kv_str(input, "preview_program", RLC_ZTASKS_PROGRAM)));
}

static bool rlc_offer_fault_call(const struct json_value *input,
                                 struct zcl_command_reply *reply, bool fault)
{
    zcl_command_reply_init(reply, "zcl.task_document.v1");
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.tasks", NULL);
    char why[256];
    if (!spec || !zcl_command_registry_input_validate(spec, input, why, sizeof(why))) return false;
    struct zcl_command_request request = {.spec = spec, .input = input};
    if (fault) zcl_alloc_fault_fail_next("json_push_kv_key");
    spec->handler(&request, reply);
    zcl_alloc_fault_clear();
    return true;
}

static bool rlc_offer_fault_durable(const char *base, const struct rlc_binding *binding)
{
    struct package_resident_store store = {0};
    struct task_update_offer offer = {0};
    struct package_resident_identity expected = rlc_task_identity(binding);
    bool ok = package_resident_store_open_task_app(&store, base, "contract/offer-confirmation-fault").ok &&
        task_update_offer_read(&store, &offer).ok && offer.revision == 1 && !offer.dismissed &&
        package_resident_identity_equal(&offer.candidate, &expected);
    if (store.db && !package_resident_store_close(&store).ok) ok = false;
    return ok;
}

static int rlc_offer_confirmation_fault(const char *base, const struct rlc_binding *binding)
{
    int failures = 0;
    struct json_value input;
    bool built = rlc_offer_fault_input(&input, base, binding, true);
    struct zcl_command_reply reply = {0};
    bool called = built && rlc_offer_fault_call(&input, &reply, true);
    RLC_CHECK("offer confirmation fails after successful operation", called &&
        reply.status == ZCL_COMMAND_STATUS_FAILED && strstr(reply.error.message, "operation completed but confirmation"));
    RLC_CHECK("offer confirmation fault preserves exact committed offer", rlc_offer_fault_durable(base, binding));
    RLC_CHECK("offer confirmation fault reports mutation", called && reply.error.mutated);
    zcl_command_reply_free(&reply);
    called = built && rlc_offer_fault_call(&input, &reply, false);
    RLC_CHECK("stale offer refuses without mutation", called && reply.status == ZCL_COMMAND_STATUS_FAILED &&
        !reply.error.mutated && !strcmp(reply.error.code, "TASK_SAVE_FAILED") &&
        strstr(reply.error.message, "stale revision"));
    zcl_command_reply_free(&reply); json_free(&input);
    built = rlc_offer_fault_input(&input, base, binding, false);
    called = built && rlc_offer_fault_call(&input, &reply, true);
    RLC_CHECK("offer status confirmation failure is read-only", called && reply.status == ZCL_COMMAND_STATUS_FAILED &&
        !reply.error.mutated && strstr(reply.error.message, "operation completed but confirmation"));
    RLC_CHECK("stale and status failures retain exact offer", rlc_offer_fault_durable(base, binding));
    zcl_command_reply_free(&reply); json_free(&input);
    return failures;
}

static bool rlc_offer_text(const struct json_value *data, const char *key, const char *expected)
{
    const char *value = json_get_str(json_get(data, key));
    return value && strcmp(value, expected) == 0;
}

static bool rlc_offer_identity(const struct json_value *data, const struct rlc_binding *binding,
                               bool kept)
{
    return rlc_offer_text(data, kept ? "kept_root" : "preview_root", binding->root_hex) &&
        rlc_offer_text(data, kept ? "kept_receipt" : "preview_receipt", binding->receipt_hex) &&
        rlc_offer_text(data, kept ? "kept_program" : "preview_program", RLC_ZTASKS_PROGRAM) &&
        rlc_offer_text(data, kept ? "kept_artifact_sha3" : "artifact_sha3", binding->sha3);
}

static bool rlc_offer_status_data(const struct json_value *data,
                                  const struct rlc_binding *kept, const struct rlc_binding *proposed)
{
    const struct json_value *has_kept = json_get(data, "has_kept_program");
    return !json_get(data, "tasks") && has_kept && has_kept->type == JSON_BOOL && json_get_bool(has_kept) &&
        json_get_int(json_get(data, "kept_generation")) == 1 &&
        json_get_int(json_get(data, "kept_configuration_generation")) == 1 &&
        json_get_int(json_get(data, "offer_revision")) == 2 &&
        rlc_offer_identity(data, kept, true) && rlc_offer_identity(data, proposed, false);
}

static bool rlc_offer_status(const char *base, const struct rlc_binding *kept,
                             const struct rlc_binding *proposed)
{
    char body[8192];
    int length = snprintf(body, sizeof(body),
        "{\"datadir\":\"%s\",\"app\":\"contract/task-offer-journey\",\"action\":\"offer-status\"}", base);
    struct json_value input = {0};
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.tasks", NULL);
    struct zcl_command_request request = { .spec = spec, .input = &input };
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.task_document.v1");
    char error[256] = {0};
    bool ok = length > 0 && (size_t)length < sizeof(body) && spec && json_read(&input, body, (size_t)length) &&
        zcl_command_registry_input_validate(spec, &input, error, sizeof(error));
    if (!ok) fprintf(stderr, "resident offer: registry refused: %s\n", error);
    if (ok) spec->handler(&request, &reply);
    ok = ok && reply.exit_code == 0 && rlc_offer_status_data(&reply.data, kept, proposed);
    if (!ok) fprintf(stderr, "resident offer: reply exit=%d code=%s message=%s\n",
                     reply.exit_code, reply.error.code, reply.error.message);
    zcl_command_reply_free(&reply); json_free(&input);
    return ok;
}

static int rlc_offer_consent(const char *base, const struct rlc_binding *n,
    const struct rlc_binding *n1, struct task_list *list, struct task_update *update)
{
    int failures = 0;
    RLC_CHECK("offer journey: installed offer via app.tasks", rlc_offer_command(base, n, 0));
    RLC_CHECK("offer journey: More Updates finds pinned artifact without spawning", task_list_action(list, 3).ok &&
        task_list_action(list, 3).ok && !update->pending && !update->ready && strcmp(update->candidate.artifact_sha3, n->sha3) == 0);
    RLC_CHECK("offer journey: consent remains explicit", task_list_action(list, 0).ok && list->permission && !update->pending);
    RLC_CHECK("offer journey: newer offer leaves consent pinned", rlc_offer_command(base, n1, 1) &&
        task_update_check_offer(update).ok && strcmp(update->candidate.artifact_sha3, n->sha3) == 0 && !update->pending);
    return failures;
}

static int rlc_offer_keep(const char *base, const struct rlc_binding *n,
    const struct rlc_binding *n1, struct task_list *list, struct task_update *update,
    struct package_resident_store *store, const struct task_document *document)
{
    int failures = 0;
    struct task_document after = {0};
    struct task_update_offer offer = {0};
    struct package_resident_record current = {0};
    RLC_CHECK("offer journey: Allow and preview", task_list_action(list, 0).ok && rlc_task_wait(update) && update->ready);
    RLC_CHECK("offer journey: Keep exact preview", task_list_action(list, 0).ok && rlc_task_wait(update) &&
        package_resident_record_read(store, &current).ok && strcmp(current.current.artifact_sha3, n->sha3) == 0);
    RLC_CHECK("offer journey: newer offer and task survive Keep", task_update_offer_read(store, &offer).ok &&
        offer.revision == 2 && !offer.dismissed && strcmp(offer.candidate.artifact_sha3, n1->sha3) == 0 &&
        task_document_read(store, &after).ok && rlc_task_equal(document, &after));
    RLC_CHECK("offer journey: status distinguishes exact kept program from newer offer", rlc_offer_status(base, n, n1));
    return failures;
}

static int rlc_task_offer_journey(const char *base, const struct rlc_binding *n,
                                  const struct rlc_binding *n1)
{
    int failures = 0;
    char verifier[4096];
    if (!realpath("build/bin/z23-package-verify-dev", verifier)) return 1;
    struct package_resident_store store = {0};
    struct task_document document = {0};
    struct task_editor editor = {0};
    struct task_update update = {0};
    struct task_list list;
    bool opened = package_resident_store_open_app(&store, base, "contract/task-offer-journey").ok &&
        task_document_apply(&store, 0, TASK_DOCUMENT_ADD, 0, "Offer keeps my task", &document).ok &&
        task_editor_open(&editor, base, store.app).ok && task_update_open(&update, base, store.app, verifier, NULL).ok;
    RLC_CHECK("offer journey: window owner open", opened);
    if (!opened) { (void)package_resident_store_close(&store); return failures; }
    task_list_init(&list, &editor); list.update = &update;
    failures += rlc_offer_consent(base, n, n1, &list, &update);
    failures += rlc_offer_keep(base, n, n1, &list, &update, &store, &document);
    RLC_CHECK("offer journey: finish", task_update_finish(&update).ok && task_editor_finish(&editor).ok &&
        package_resident_store_close(&store).ok);
    return failures;
}

static int rlc_preview_time_order(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

struct rlc_preview_context {
    const char *base, *zcode;
    struct package_resident_store *store;
    struct task_update *update;
    struct package_resident_identity accepted;
};

/* Report the first failed preview operation without changing its ordering. */
static bool rlc_preview_verify(struct rlc_preview_context *ctx, unsigned i,
                               bool installed, const char *expected)
{
    const char *stage = "install";
    struct zcl_result result = ZCL_OK;
    if (!installed) goto failed;
    stage = "try";
    result = task_update_try(ctx->update, true, false);
    if (!result.ok) goto failed;
    stage = "wait";
    if (!rlc_task_wait_detail(ctx->update, &stage, &result)) goto failed;
    stage = "record_read";
    struct package_resident_record record;
    result = package_resident_record_read(ctx->store, &record);
    if (!result.ok) goto failed;
    stage = "accepted_identity";
    if (!package_resident_identity_equal(&record.current, &ctx->accepted)) goto failed;
    stage = "active_text";
    if (strcmp(ctx->update->active, "No tasks yet.\n") != 0) goto failed;
    stage = "preview_text";
    if (strcmp(ctx->update->preview, expected) != 0) goto failed;
    return true;
failed:
    printf("FAIL preview cycle=%u stage=%s code=%d error=%s pending=%d phase=%d message=%s\n",
           i, stage, result.code, result.message, ctx->update->pending != NULL,
           (int)ctx->update->phase, ctx->update->message);
    return false;
}

static bool rlc_preview_restore(struct rlc_preview_context *ctx, unsigned i)
{
    const char *stage = "refresh";
    struct zcl_result result = task_update_refresh(ctx->update);
    if (!result.ok) goto failed;
    stage = "wait";
    if (!rlc_task_wait_detail(ctx->update, &stage, &result)) goto failed;
    stage = "active_text_after_refresh";
    if (strcmp(ctx->update->active, "No tasks yet.\n") != 0) goto failed;
    return true;
failed:
    printf("FAIL preview cycle=%u stage=%s code=%d error=%s pending=%d phase=%d message=%s\n",
           i, stage, result.code, result.message, ctx->update->pending != NULL,
           (int)ctx->update->phase, ctx->update->message);
    return false;
}

static bool rlc_preview_sample(struct rlc_preview_context *ctx, unsigned i,
                               int64_t *total_us, int64_t *build_us,
                               int64_t *execute_us)
{
    char version[24], line[64], expected[80];
    (void)snprintf(version, sizeof(version), "0.%u.0", i + 6u);
    (void)snprintf(line, sizeof(line), "Preview %02u", i);
    (void)snprintf(expected, sizeof(expected), "%s\n", line);
    int64_t started = platform_time_monotonic_us();
    struct rlc_binding candidate;
    bool installed = rlc_install_ztasks_variant(ctx->base, ctx->zcode,
        version, i + 6u, line, RLC_PREVIEW_OK, &candidate);
    int64_t built = platform_time_monotonic_us();
    if (installed) ctx->update->candidate = rlc_task_identity(&candidate);
    if (!rlc_preview_verify(ctx, i, installed, expected)) return false;
    *total_us = platform_time_monotonic_us() - started;
    *build_us = built - started;
    *execute_us = *total_us - *build_us;
    printf("preview sample=%u root=%s receipt=%s artifact_sha3=%s "
           "edit_to_behavior_us=%lld build_us=%lld execute_us=%lld "
           "fallback=none\n", i, candidate.root_hex, candidate.receipt_hex,
           candidate.sha3, (long long)*total_us,
           (long long)*build_us, (long long)*execute_us);
    task_update_cancel(ctx->update);
    return rlc_preview_restore(ctx, i);
}

static int rlc_preview_fault_cases(struct rlc_preview_context *ctx)
{
    int failures = 0;
    struct task_document document = {0}, expected_data = {0};
    bool task_added = task_document_apply(ctx->store, 0, TASK_DOCUMENT_ADD, 0,
        "Preserve this task", &document).ok;
    expected_data = document;
    RLC_CHECK("preview faults: accepted task data prepared", task_added);
    if (!task_added) return failures;
    const enum rlc_preview_fault faults[] = {
        RLC_PREVIEW_WRONG_ID, RLC_PREVIEW_CRASH, RLC_PREVIEW_BAD_ABI };
    const char *const labels[] = { "behavior", "crash", "interface" };
    for (unsigned i = 0; i < 3; ++i) {
        char version[24], line[64];
        (void)snprintf(version, sizeof(version), "0.%u.0", i + 26u);
        (void)snprintf(line, sizeof(line), "Fault %u", i);
        struct rlc_binding candidate;
        bool installed = rlc_install_ztasks_variant(ctx->base, ctx->zcode,
            version, i + 26u, line, faults[i], &candidate);
        if (installed) ctx->update->candidate = rlc_task_identity(&candidate);
        bool refused = installed && task_update_try(ctx->update, true, false).ok &&
            !rlc_task_wait(ctx->update) && ctx->update->phase == TASK_UPDATE_FAILED;
        struct package_resident_record record;
        bool fallback = refused && package_resident_record_read(ctx->store, &record).ok &&
            package_resident_identity_equal(&record.current, &ctx->accepted) &&
            task_document_read(ctx->store, &document).ok &&
            rlc_task_equal(&document, &expected_data);
        RLC_CHECK("preview faults: bad behavior, crash or interface retains N and data",
                  fallback);
        printf("preview fallback kind=%s reason=%s\n", labels[i], ctx->update->message);
    }
    return failures;
}

/* Each sample edits package C, builds a distinct artifact, then observes its
 * output through the confined Try path while N remains accepted. */
static int rlc_task_preview_latency(const char *base, const char *zcode,
                                    const struct rlc_binding *n)
{
    int failures = 0;
    char verifier[4096];
    if (!realpath("build/bin/z23-package-verify-dev", verifier)) return 1;
    struct package_resident_store store = {0};
    struct task_update update = {0};
    struct package_resident_identity accepted = rlc_task_identity(n);
    struct rlc_preview_context ctx = { base, zcode, &store, &update, accepted };
    bool opened = package_resident_store_open_app(&store, base,
        "contract/task-preview-latency").ok &&
        task_update_open(&update, base, store.app, verifier, &accepted).ok &&
        rlc_task_try_keep(&update);
    RLC_CHECK("preview latency: accepted N serves before edits", opened &&
        strcmp(update.active, "No tasks yet.\n") == 0);
    if (!opened) goto done;
    enum os_sandbox_package_confinement confinement = os_sandbox_package_confinement();
    RLC_CHECK("preview latency: qualified host confinement is available",
              confinement != OS_SANDBOX_PACKAGE_CONFINEMENT_NONE);
    int64_t times[20], build_times[20], preview_times[20];
    unsigned measured = 0;
    for (unsigned i = 0; i < 20; ++i) {
        bool returned = rlc_preview_sample(&ctx, i, &times[i],
                                            &build_times[i], &preview_times[i]);
        RLC_CHECK("preview latency: distinct edited candidate executes and N stays usable",
                  returned);
        if (!returned) break;
        ++measured;
    }
    if (measured == 20) {
        qsort(times, measured, sizeof(times[0]), rlc_preview_time_order);
        qsort(build_times, measured, sizeof(build_times[0]), rlc_preview_time_order);
        qsort(preview_times, measured, sizeof(preview_times[0]), rlc_preview_time_order);
        printf("preview edit_to_behavior samples=20 p50_us=%lld p95_us=%lld "
               "build_p50_us=%lld build_p95_us=%lld "
               "execute_p50_us=%lld execute_p95_us=%lld "
               "fallbacks=0 accepted_sha3=%s confinement=%d\n",
               (long long)times[9], (long long)times[18],
               (long long)build_times[9], (long long)build_times[18],
               (long long)preview_times[9], (long long)preview_times[18],
               n->sha3, (int)confinement);
    }
    RLC_CHECK("preview latency: all distinct edit-to-behavior samples completed",
              measured == 20);
    if (measured != 20) goto done;

    failures += rlc_preview_fault_cases(&ctx);
done:
    rlc_task_finish_or_abort(&update);
    (void)package_resident_store_close(&store);
    return failures;
}

static bool rlc_corrupt_installed(const char *base, const char *root_hex,
                                  const char *program)
{
    char path[4500];
    (void)snprintf(path, sizeof(path), "%s/zcode/installed/%s/%s", base,
                   root_hex, program);
    FILE *f = fopen(path, "r+b");
    if (!f)
        return false;
    unsigned char garbage[64];
    memset(garbage, 0xA5, sizeof(garbage));
    bool ok = fwrite(garbage, 1, sizeof(garbage), f) == sizeof(garbage);
    if (fclose(f) != 0)
        ok = false;
    return ok;
}

/* Keep a valid accepted candidate's exact bytes intact while making only
 * its isolated install locator unavailable to activation's fresh proof. */
static bool rlc_candidate_locator(const char *base, const char *root_hex,
                                   bool restore)
{
    char path[4500], held[4516];
    int n = snprintf(path, sizeof(path), "%s/zcode/installed/%s/%s", base,
                     root_hex, RLC_ZTASKS_PROGRAM);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    n = snprintf(held, sizeof(held), "%s.f7-held", path);
    if (n < 0 || (size_t)n >= sizeof(held)) return false;
    const char *source = restore ? held : path;
    const char *destination = restore ? path : held;
    struct stat st;
    if (lstat(destination, &st) == 0 || errno != ENOENT) return false;
    if (lstat(source, &st) != 0 || !S_ISREG(st.st_mode)) return false;
    return rename(source, destination) == 0;
}

#define RLC_APP "ztasks/ztasks"

/* One serving-mode invocation of the stage-f contract: app + action select
 * the serving-record operation; receipt keys are present only where the
 * action binds exact bytes. */
static void rlc_call_serving(struct rlc_call *c,
                             const struct zcl_command_spec *spec,
                             const char *datadir, const char *app,
                             const char *action, const char *root_hex,
                             const char *receipt_hex, const char *sha3_hex,
                             const char *program, const char *input_text)
{
    rlc_begin(c, spec);
    (void)json_push_kv_str(&c->input, "datadir", datadir);
    (void)json_push_kv_str(&c->input, "app", app);
    (void)json_push_kv_str(&c->input, "action", action);
    if (root_hex)
        (void)json_push_kv_str(&c->input, "package_root", root_hex);
    if (receipt_hex)
        (void)json_push_kv_str(&c->input, "receipt_id", receipt_hex);
    if (sha3_hex)
        (void)json_push_kv_str(&c->input, "artifact_sha3", sha3_hex);
    if (program)
        (void)json_push_kv_str(&c->input, "program", program);
    (void)json_push_kv_str(&c->input, "input_text", input_text);
    (void)json_push_kv_bool(&c->input, "accept_execution", true);
}


static bool rlc_fixture_roundtrip_ok(struct resident_launch *launch,
                                     struct resident_result_header *header,
                                     unsigned char *payload,
                                     size_t payload_cap, char *error,
                                     size_t error_size)
{
    return rlc_send_frame(launch, "fixture-roundtrip") &&
           resident_result_read(launch, header, payload, payload_cap,
                                RLC_READY_WAIT_MS, error, error_size) &&
           header->payload_len == strlen("fixture-roundtrip") &&
           memcmp(payload, "fixture-roundtrip",
                  strlen("fixture-roundtrip")) == 0;
}

/* ── stage 0: reference-child fixture self-check (platform seam only) ─────
 * Proves the fixture speaks the exact wire of the consumer (READY gate, one
 * nonce-bound run frame round-trip, cancel/reap). NOT part of the contract. */
static int rlc_fixture_selfcheck(const char *child,
                                 const struct resident_launch_accepted *acc)
{
    int failures = 0;
    char error[RESIDENT_LAUNCH_ERROR_MAX];
    struct resident_launch launch;
    resident_launch_init(&launch);
    error[0] = '\0';
    RLC_CHECK("stage 0 (fixture): prepare the reference child",
              resident_launch_prepare(&launch, child, acc, error,
                                      sizeof(error)));
    char *const argv[] = {(char *)child, (char *)"--resident",
                          launch.nonce, NULL};
    char *const envp[] = {NULL};
    struct resident_receipt receipt;
    memset(&receipt, 0, sizeof(receipt));
    error[0] = '\0';
    bool spawned = resident_launch_spawn(&launch, argv, envp, &receipt, error,
                                         sizeof(error));
    if (!spawned)
        printf("[spawn error: %s (errno=%d)] ", error[0] ? error : "<none>",
               errno);
    RLC_CHECK("stage 0 (fixture): spawn maps the exact accepted image",
              spawned);
    struct resident_result_header header;
    unsigned char payload[128];
    error[0] = '\0';
    RLC_CHECK("stage 0 (fixture): READY frame accepted under the nonce",
              resident_result_read(&launch, &header, payload, sizeof(payload),
                                   RLC_READY_WAIT_MS, error, sizeof(error)) &&
              header.payload_len == 5 &&
              memcmp(payload, "READY", 5) == 0);
    error[0] = '\0';
    RLC_CHECK("stage 0 (fixture): one run frame round-trips the exact "
              "payload",
              rlc_fixture_roundtrip_ok(&launch, &header, payload,
                                       sizeof(payload), error,
                                       sizeof(error)));
    error[0] = '\0';
    RLC_CHECK("stage 0 (fixture): cancel reaps the reference child",
              resident_launch_cancel(&launch, 300, error, sizeof(error)) &&
              rlc_wait_reaped(receipt.pid));
    resident_launch_close(&launch);

    /* The parking variant: READY, then unresponsive — cancel must still
     * reap it inside the budget. */
    resident_launch_init(&launch);
    error[0] = '\0';
    bool parked = resident_launch_prepare(&launch, child, acc, error,
                                          sizeof(error));
    char *const park_argv[] = {(char *)child, (char *)"--resident",
                               launch.nonce, (char *)"park", NULL};
    error[0] = '\0';
    parked = parked &&
        resident_launch_spawn(&launch, park_argv, envp, &receipt, error,
                              sizeof(error)) &&
        resident_result_read(&launch, &header, payload, sizeof(payload),
                             RLC_READY_WAIT_MS, error, sizeof(error)) &&
        header.payload_len == 5 && memcmp(payload, "READY", 5) == 0;
    RLC_CHECK("stage 0 (fixture): the parking child passes the READY gate",
              parked);
    error[0] = '\0';
    RLC_CHECK("stage 0 (fixture): cancel reaps an unresponsive resident",
              resident_launch_cancel(&launch, 300, error, sizeof(error)) &&
              rlc_wait_reaped(receipt.pid));
    resident_launch_close(&launch);

    /* The broken candidate: exits without framing, so the READY gate must
     * refuse it — the wire-level refusal the consumer's READY read applies
     * to any installed program that does not speak the protocol. */
    struct resident_launch_accepted broken_acc;
    bool have_broken = rlc_accept_of(RLC_FIXTURE_BROKEN, &broken_acc);
    resident_launch_init(&launch);
    error[0] = '\0';
    bool broken_refused = have_broken &&
        resident_launch_prepare(&launch, RLC_FIXTURE_BROKEN, &broken_acc,
                                error, sizeof(error));
    char *const broken_argv[] = {(char *)RLC_FIXTURE_BROKEN,
                                 (char *)"--resident", launch.nonce, NULL};
    error[0] = '\0';
    broken_refused = broken_refused &&
        resident_launch_spawn(&launch, broken_argv, envp, &receipt, error,
                              sizeof(error));
    error[0] = '\0';
    broken_refused = broken_refused &&
        !resident_result_read(&launch, &header, payload, sizeof(payload),
                              5000, error, sizeof(error));
    RLC_CHECK("stage 0 (fixture): the READY gate refuses a child that "
              "never frames",
              broken_refused);
    error[0] = '\0';
    RLC_CHECK("stage 0 (fixture): cancel reaps the refused child",
              resident_launch_cancel(&launch, 300, error, sizeof(error)) &&
              rlc_wait_reaped(receipt.pid));
    resident_launch_close(&launch);
    return failures;
}

static bool rlc_stage_run_launch_ok(bool ran, const struct rlc_call *c,
                                    const char *sha3_hex)
{
    return ran && rlc_ok(c) &&
           strcmp(rlc_str(c, "artifact_sha3"), sha3_hex) == 0 &&
           (strcmp(rlc_str(c, "mapped_proof"), "fexecve_inode") == 0 ||
            strcmp(rlc_str(c, "mapped_proof"), "proc_exe_triple") == 0 ||
            strcmp(rlc_str(c, "mapped_proof"), "cdhash_suspended") == 0) &&
           rlc_hex64(rlc_str(c, "nonce")) &&
           rlc_int(c, "start_token") > 0;
}

static bool rlc_stage_run_result_ok(bool ran, const struct rlc_call *c)
{
    return ran && rlc_ok(c) && rlc_str(c, "result")[0] &&
           strcmp(rlc_str(c, "program"), RLC_ZTASKS_PROGRAM) == 0 &&
           rlc_int(c, "pid") > 0 &&
           rlc_int(c, "verification_us") >= 0 &&
           rlc_int(c, "first_result_us") >= 0 &&
           rlc_int(c, "completed_us") >= 0 &&
           rlc_bool(c, "child_reaped") &&
           rlc_str(c, "next_action")[0];
}

/* ── stages b/c/d: verified launch, fd-3 frame, observable result ──────── */

static int rlc_stage_run(const struct zcl_command_spec *spec,
                         const char *datadir, const char *root_hex,
                         const char *receipt_hex, const char *sha3_hex)
{
    int failures = 0;
    if (!rlc_have_leaf(spec, "b/c/d: verified launch, fd-3 frame protocol, "
                       "observable result"))
        return 1;
    struct rlc_call c;
    rlc_call_package(&c, spec, datadir, root_hex, receipt_hex, sha3_hex,
                     RLC_ZTASKS_PROGRAM, "list");
    bool ran = rlc_invoke(&c);
    if (ran && !rlc_ok(&c))
        printf("[invocation refused: code=%s message=%s] ",
               c.reply.error.code, c.reply.error.message);
    RLC_CHECK("stage b: the launch verified the mapped image (accepted "
              "digest + mapped proof + launch nonce in the receipt)",
              rlc_stage_run_launch_ok(ran, &c, sha3_hex));
    RLC_CHECK("stage c: the child spoke z23-res-run-v1 on fd 3 (READY gate "
              "+ one bounded frame round-trip: empty list renders exactly)",
              ran && rlc_ok(&c) &&
              strcmp(rlc_str(&c, "result"), "No tasks yet.\n") == 0);
    RLC_CHECK("stage d: the result is observable through the product reply "
              "(payload + resident pid + bounded timings + reaped child)",
              rlc_stage_run_result_ok(ran, &c));
    if (ran && rlc_ok(&c))
        printf("resident_launch_contract: invocation timings "
               "verification_us=%lld first_result_us=%lld "
               "completed_us=%lld mapped_proof=%s "
               "artifact_sha3=%s package_root=%s receipt_id=%s "
               "pid=%lld start_token=%lld nonce=%s\n",
               rlc_int(&c, "verification_us"),
               rlc_int(&c, "first_result_us"),
               rlc_int(&c, "completed_us"), rlc_str(&c, "mapped_proof"),
               rlc_str(&c, "artifact_sha3"), root_hex, receipt_hex,
               rlc_int(&c, "pid"), rlc_int(&c, "start_token"),
               rlc_str(&c, "nonce"));
    rlc_end(&c);

    /* A second explicit one-shot: state is per-invocation by design, so
     * "add" renders exactly its own fresh state. */
    struct rlc_call add;
    rlc_call_package(&add, spec, datadir, root_hex, receipt_hex, sha3_hex,
                     RLC_ZTASKS_PROGRAM, "add ship the consumer");
    bool ran_add = rlc_invoke(&add);
    RLC_CHECK("stage d: a second bounded invocation returns its own exact "
              "render (no hidden cross-invocation state)",
              ran_add && rlc_ok(&add) &&
              strcmp(rlc_str(&add, "result"),
                     "1 [OPEN] ship the consumer\n") == 0);
    rlc_end(&add);
    return failures;
}

/* ── stage f labeled greens ──────────────────────────────────────────────
 * A failed one-shot candidate leaves every installed receipt bit-identical:
 * re-derive the accepted artifact and re-invoke the same receipt. This is
 * operator re-invocation, NOT atomic rollback proof. */
static int rlc_stage_f_labeled(const struct zcl_command_spec *spec,
                               const char *datadir, const char *root_hex,
                               const char *receipt_hex, const char *sha3_hex)
{
    int failures = 0;
    uint8_t root_bin[32], receipt_bin[32];
    bool bound = zcl_hex_decode_lower(root_hex, root_bin, 32) &&
                 zcl_hex_decode_lower(receipt_hex, receipt_bin, 32);
    struct package_resident_artifact artifact;
    struct zcl_result ar = bound
        ? package_resident_artifact_read(datadir, root_bin, receipt_bin,
                                         RLC_ZTASKS_PROGRAM, &artifact)
        : ZCL_ERR(-1, "fixture hex");
    RLC_CHECK("stage f (labeled): a failed candidate changes no installed "
              "receipt — the accepted artifact re-derives from product "
              "state with the same digest (NOT rollback proof)",
              bound && ar.ok &&
              strcmp(artifact.accepted.image_sha3_hex, sha3_hex) == 0);
    struct rlc_call again;
    rlc_call_package(&again, spec, datadir, root_hex, receipt_hex, sha3_hex,
                     RLC_ZTASKS_PROGRAM, "list");
    bool ran_again = rlc_invoke(&again);
    RLC_CHECK("stage f (labeled): the prior receipt still explicitly "
              "invokes after the failed candidate (operator re-invocation, "
              "NOT rollback proof)",
              ran_again && rlc_ok(&again) &&
              strcmp(rlc_str(&again, "result"), "No tasks yet.\n") == 0);
    rlc_end(&again);
    return failures;
}

/* ── stage f TRAP: the serving-generation acceptance sequence ────────────
 * Drives the product leaf under the stage-f contract of the ADAPTER SEAM:
 *   f1 N accepted as pending candidate
 *   f2 N activated: the authoritative serving generation
 *   f3 N+1 READY through the fd3 gate BEFORE any switch
 *   f4 atomic switch N to N+1
 *   f5 a stale N invocation cannot regain authority
 *   f6 N+2 supersedes pending N+1, then activates explicitly
 *   f7 activate re-proof fails after the install locator becomes
 *      unavailable: serving untouched, evidence names its digest
 *   f8 rollback restores EXACT A (same 64-hex digest)
 *   f9 restart: the same generation still serves
 * n, n1, n2, b are ztasks generations 0.2.0/0.3.0/0.4.0/0.5.0. */

/* Accept the named candidate through the serving gate, leaving the call
 * open for reply inspection; the caller ends it. */
static bool rlc_accept(struct rlc_call *c,
                       const struct zcl_command_spec *spec,
                       const char *datadir, const struct rlc_binding *cand)
{
    rlc_call_serving(c, spec, datadir, RLC_APP, "accept",
                     cand->root_hex, cand->receipt_hex, cand->sha3,
                     RLC_ZTASKS_PROGRAM, "list");
    return rlc_invoke(c) && rlc_ok(c);
}

/* f6/f7 shared plumbing: activate the pending candidate, then prove the
 * serving invoke answers the wanted exact digest and render. */
static bool rlc_activate_pending_and_verify(const struct zcl_command_spec *spec,
                                            const char *datadir,
                                            const struct rlc_binding *want,
                                            long long want_generation,
                                            const char *want_result)
{
    struct rlc_call act, inv;
    rlc_call_serving(&act, spec, datadir, RLC_APP, "activate",
                     NULL, NULL, NULL, NULL, "list");
    bool ran_act = rlc_invoke(&act);
    rlc_call_serving(&inv, spec, datadir, RLC_APP, "invoke",
                     NULL, NULL, NULL, NULL, "list");
    bool ran_inv = rlc_invoke(&inv);
    bool ok = ran_act && rlc_ok(&act) &&
              strcmp(rlc_str(&act, "serving_sha3"), want->sha3) == 0 &&
              rlc_int(&act, "generation") == want_generation &&
              ran_inv && rlc_ok(&inv) &&
              strcmp(rlc_str(&inv, "artifact_sha3"), want->sha3) == 0 &&
              strcmp(rlc_str(&inv, "result"), want_result) == 0;
    rlc_end(&act);
    rlc_end(&inv);
    return ok;
}

/* Prove the serving invoke still answers the wanted exact digest and
 * render (the untouched-serving half of failure containment). */
static bool rlc_serving_answers(const struct zcl_command_spec *spec,
                                const char *datadir,
                                const struct rlc_binding *want,
                                const char *want_result)
{
    struct rlc_call inv;
    rlc_call_serving(&inv, spec, datadir, RLC_APP, "invoke",
                     NULL, NULL, NULL, NULL, "list");
    bool ran = rlc_invoke(&inv);
    bool ok = ran && rlc_ok(&inv) &&
              strcmp(rlc_str(&inv, "artifact_sha3"), want->sha3) == 0 &&
              strcmp(rlc_str(&inv, "result"), want_result) == 0;
    rlc_end(&inv);
    return ok;
}

static bool rlc_failed_activation_isolated(const struct zcl_command_spec *spec,
    const char *datadir, const struct rlc_binding *n, const struct rlc_binding *n2)
{
    struct rlc_call acc_bad, act_bad;
    rlc_call_serving(&acc_bad, spec, datadir, RLC_APP, "accept",
                     n->root_hex, n->receipt_hex, n->sha3,
                     RLC_ZTASKS_PROGRAM, "list");
    bool ran_acc_bad = rlc_invoke(&acc_bad);
    bool withheld = ran_acc_bad && rlc_ok(&acc_bad) &&
                    rlc_candidate_locator(datadir, n->root_hex, false);
    rlc_call_serving(&act_bad, spec, datadir, RLC_APP, "activate",
                     NULL, NULL, NULL, NULL, "list");
    bool ran = rlc_invoke(&act_bad);
    bool restored = withheld && rlc_candidate_locator(datadir, n->root_hex, true);
    bool ok = ran_acc_bad && rlc_ok(&acc_bad) && withheld && restored &&
              ran && !rlc_ok(&act_bad) &&
              strstr(act_bad.reply.error.evidence, n2->sha3) != NULL &&
              rlc_serving_answers(spec, datadir, n2,
                                  "No tasks yet (0.4.0).\n");
    rlc_end(&acc_bad);
    rlc_end(&act_bad);
    return ok;
}

static bool rlc_f_trap_accept_pending(bool ran, const struct rlc_call *acc_n,
                                      const struct rlc_binding *n)
{
    return ran && rlc_ok(acc_n) &&
           strcmp(rlc_str(acc_n, "pending_sha3"), n->sha3) == 0 &&
           strcmp(rlc_str(acc_n, "pending_receipt_id"),
                  n->receipt_hex) == 0 &&
           rlc_hex64(rlc_str(acc_n, "candidate_nonce")) &&
           rlc_int(acc_n, "candidate_start_token") > 0 &&
           rlc_int(acc_n, "generation") >= 0;
}

static bool rlc_f_trap_activate_serves(bool ran,
                                       const struct rlc_call *act_n,
                                       bool ran_inv_n,
                                       const struct rlc_call *inv_n,
                                       const struct rlc_binding *n)
{
    return ran && rlc_ok(act_n) &&
           strcmp(rlc_str(act_n, "serving_sha3"), n->sha3) == 0 &&
           strcmp(rlc_str(act_n, "serving_receipt_id"),
                  n->receipt_hex) == 0 &&
           rlc_int(act_n, "generation") == 1 &&
           ran_inv_n && rlc_ok(inv_n) &&
           strcmp(rlc_str(inv_n, "artifact_sha3"), n->sha3) == 0 &&
           strcmp(rlc_str(inv_n, "result"), "No tasks yet.\n") == 0;
}

static bool rlc_f_trap_candidate_ready(bool ran,
                                       const struct rlc_call *acc_n1,
                                       const struct rlc_binding *n1,
                                       bool ran_pre,
                                       const struct rlc_call *inv_pre,
                                       const struct rlc_binding *n)
{
    return ran && rlc_ok(acc_n1) &&
           strcmp(rlc_str(acc_n1, "pending_sha3"), n1->sha3) == 0 &&
           rlc_hex64(rlc_str(acc_n1, "candidate_nonce")) &&
           rlc_int(acc_n1, "candidate_start_token") > 0 &&
           ran_pre && rlc_ok(inv_pre) &&
           strcmp(rlc_str(inv_pre, "artifact_sha3"), n->sha3) == 0 &&
           strcmp(rlc_str(inv_pre, "result"), "No tasks yet.\n") == 0;
}

static bool rlc_f_trap_atomic_switch(bool ran, const struct rlc_call *act_n1,
                                     bool ran_inv_n1,
                                     const struct rlc_call *inv_n1,
                                     const struct rlc_binding *n,
                                     const struct rlc_binding *n1)
{
    return ran && rlc_ok(act_n1) &&
           strcmp(rlc_str(act_n1, "switched_from_sha3"), n->sha3) == 0 &&
           strcmp(rlc_str(act_n1, "serving_sha3"), n1->sha3) == 0 &&
           rlc_int(act_n1, "generation") == 2 &&
           rlc_no_children() &&
           ran_inv_n1 && rlc_ok(inv_n1) &&
           strcmp(rlc_str(inv_n1, "artifact_sha3"), n1->sha3) == 0 &&
           strcmp(rlc_str(inv_n1, "result"),
                  "No tasks yet (0.3.0).\n") == 0;
}

static bool rlc_f_trap_stale_refused(bool ran, const struct rlc_call *stale,
                                     bool ran_post,
                                     const struct rlc_call *inv_post,
                                     const struct rlc_binding *n1)
{
    return ran && !rlc_ok(stale) &&
           strstr(stale->reply.error.evidence, n1->sha3) != NULL &&
           ran_post && rlc_ok(inv_post) &&
           strcmp(rlc_str(inv_post, "artifact_sha3"), n1->sha3) == 0;
}

static bool rlc_f_trap_supersede_pending(bool ok_x, bool ok_y,
                                         const struct rlc_call *acc_y,
                                         const struct zcl_command_spec *spec,
                                         const char *datadir,
                                         const struct rlc_binding *n,
                                         const struct rlc_binding *n2)
{
    return ok_x && ok_y &&
           strcmp(rlc_str(acc_y, "pending_sha3"), n2->sha3) == 0 &&
           strcmp(rlc_str(acc_y, "superseded_sha3"), n->sha3) == 0 &&
           rlc_no_children() &&
           rlc_activate_pending_and_verify(spec, datadir, n2, 3,
                                           "No tasks yet (0.4.0).\n");
}

static bool rlc_f_trap_rollback_broken(bool ran_acc_b,
                                       const struct rlc_call *acc_b,
                                       bool ran_act_b,
                                       const struct rlc_call *act_b,
                                       bool corrupted, bool ran_broken,
                                       const struct rlc_call *inv_broken)
{
    return ran_acc_b && rlc_ok(acc_b) && ran_act_b && rlc_ok(act_b) &&
           corrupted && ran_broken && !rlc_ok(inv_broken);
}

static bool rlc_f_trap_rollback_restored(bool ran,
                                         const struct rlc_call *roll,
                                         bool ran_a,
                                         const struct rlc_call *inv_a,
                                         const struct rlc_binding *n2)
{
    return ran && rlc_ok(roll) &&
           strcmp(rlc_str(roll, "serving_sha3"), n2->sha3) == 0 &&
           ran_a && rlc_ok(inv_a) &&
           strcmp(rlc_str(inv_a, "artifact_sha3"), n2->sha3) == 0 &&
           strcmp(rlc_str(inv_a, "result"),
                  "No tasks yet (0.4.0).\n") == 0;
}

static bool rlc_f_trap_restart_serves(bool ran,
                                      const struct rlc_call *inv_restart,
                                      const struct rlc_binding *n2)
{
    return ran && rlc_ok(inv_restart) &&
           strcmp(rlc_str(inv_restart, "artifact_sha3"), n2->sha3) == 0 &&
           strcmp(rlc_str(inv_restart, "result"),
                  "No tasks yet (0.4.0).\n") == 0;
}

static int rlc_stage_f_trap(const struct zcl_command_spec *spec,
                            const char *datadir,
                            const struct rlc_binding *n,
                            const struct rlc_binding *n1,
                            const struct rlc_binding *n2,
                            const struct rlc_binding *b)
{
    int failures = 0;
    if (!rlc_have_leaf(spec, "f: serving-generation supersession + atomic "
                       "rollback"))
        return 1;
    bool ran;

    /* f1 — accept N as the pending candidate. */
    struct rlc_call acc_n;
    rlc_call_serving(&acc_n, spec, datadir, RLC_APP, "accept",
                     n->root_hex, n->receipt_hex, n->sha3,
                     RLC_ZTASKS_PROGRAM, "list");
    ran = rlc_invoke(&acc_n);
    printf("resident_launch_contract: TRAP f1 born-RED — serving generation "
           "record absent: '" RLC_LEAF "' declares no app/action keys, so "
           "the consumer owns no per-app authoritative serving record in "
           "product state\n");
    RLC_CHECK("stage f trap 1: accept admits N as the pending candidate "
              "through the fd3 READY+probe gate and records it (MISSING: "
              "serving generation record)",
              rlc_f_trap_accept_pending(ran, &acc_n, n));
    rlc_end(&acc_n);

    /* f2 — activate N: the authoritative serving generation answers. */
    struct rlc_call act_n, inv_n;
    rlc_call_serving(&act_n, spec, datadir, RLC_APP, "activate",
                     NULL, NULL, NULL, NULL, "list");
    ran = rlc_invoke(&act_n);
    rlc_call_serving(&inv_n, spec, datadir, RLC_APP, "invoke",
                     NULL, NULL, NULL, NULL, "list");
    bool ran_inv_n = rlc_invoke(&inv_n);
    printf("resident_launch_contract: TRAP f2 born-RED — authoritative "
           "activation unwired: no atomic 'activate' action exists, so no "
           "installed receipt can become the serving generation\n");
    RLC_CHECK("stage f trap 2: activate installs N as the authoritative "
              "serving generation and a serving invoke answers N's exact "
              "digest (MISSING: authoritative serving record + activate)",
              rlc_f_trap_activate_serves(ran, &act_n, ran_inv_n, &inv_n,
                                         n));
    rlc_end(&act_n);
    rlc_end(&inv_n);

    /* f3 — N+1 becomes READY through the fd3 gate BEFORE any switch. */
    struct rlc_call acc_n1, inv_pre;
    rlc_call_serving(&acc_n1, spec, datadir, RLC_APP, "accept",
                     n1->root_hex, n1->receipt_hex, n1->sha3,
                     RLC_ZTASKS_PROGRAM, "list");
    ran = rlc_invoke(&acc_n1);
    rlc_call_serving(&inv_pre, spec, datadir, RLC_APP, "invoke",
                     NULL, NULL, NULL, NULL, "list");
    bool ran_pre = rlc_invoke(&inv_pre);
    printf("resident_launch_contract: TRAP f3 born-RED — candidate "
           "acceptance unwired: no pending-candidate state exists in which "
           "N+1 can pass the fd3 READY gate while N keeps serving\n");
    RLC_CHECK("stage f trap 3: N+1 becomes READY through the fd3 gate "
              "BEFORE any switch — accepted as pending while the serving "
              "invoke still answers N (MISSING: candidate acceptance "
              "before switch)",
              rlc_f_trap_candidate_ready(ran, &acc_n1, n1, ran_pre,
                                         &inv_pre, n));
    rlc_end(&acc_n1);
    rlc_end(&inv_pre);

    /* f4 - atomic switch N to N+1: no double-serving window. */
    struct rlc_call act_n1, inv_n1;
    rlc_call_serving(&act_n1, spec, datadir, RLC_APP, "activate",
                     NULL, NULL, NULL, NULL, "list");
    ran = rlc_invoke(&act_n1);
    rlc_call_serving(&inv_n1, spec, datadir, RLC_APP, "invoke",
                     NULL, NULL, NULL, NULL, "list");
    bool ran_inv_n1 = rlc_invoke(&inv_n1);
    printf("resident_launch_contract: TRAP f4 born-RED — atomic serving "
           "switch unwired: no single-transition activate with from/to "
           "digests exists, so a double-serving window cannot be "
           "excluded\n");
    RLC_CHECK("stage f trap 4: the switch N → N+1 is atomic — one "
              "transition naming both digests, generation +1, the old "
              "resident reaped, and only N+1 answers afterwards (MISSING: "
              "atomic switch)",
              rlc_f_trap_atomic_switch(ran, &act_n1, ran_inv_n1, &inv_n1,
                                       n, n1));
    rlc_end(&act_n1);
    rlc_end(&inv_n1);

    /* f5 - a stale N invocation after the switch is refused by name. */
    struct rlc_call stale, inv_post;
    rlc_call_serving(&stale, spec, datadir, RLC_APP, "invoke",
                     n->root_hex, n->receipt_hex, n->sha3,
                     RLC_ZTASKS_PROGRAM, "list");
    ran = rlc_invoke(&stale);
    rlc_call_serving(&inv_post, spec, datadir, RLC_APP, "invoke",
                     NULL, NULL, NULL, NULL, "list");
    bool ran_post = rlc_invoke(&inv_post);
    printf("resident_launch_contract: TRAP f5 born-RED — stale result "
           "authority refusal unwired: no nonce+start_token+generation "
           "binding rejects an invocation bound to a superseded "
           "generation\n");
    RLC_CHECK("stage f trap 5: a late/stale N invocation after the switch "
              "is refused and cannot regain authority — evidence names the "
              "authoritative serving digest, which keeps serving "
              "(MISSING: stale authority refusal)",
              rlc_f_trap_stale_refused(ran, &stale, ran_post, &inv_post,
                                       n1));
    rlc_end(&stale);
    rlc_end(&inv_post);

    /* f6 - rapid N+2 supersedes pending N+1 (obsolete candidate reaped),
     * then N+2 activates explicitly. */
    struct rlc_call acc_x, acc_y;
    bool ok_x = rlc_accept(&acc_x, spec, datadir, n);
    bool ok_y = rlc_accept(&acc_y, spec, datadir, n2);
    printf("resident_launch_contract: TRAP f6 born-RED — pending candidate "
           "supersession unwired: a second accept cannot retire the first "
           "pending candidate, so an obsolete candidate would leak\n");
    RLC_CHECK("stage f trap 6: rapid N+2 supersedes a pending N+1 cleanly — "
              "the obsolete candidate is cancelled/reaped, the reply names "
              "the supersession, nothing leaks, and the successor then "
              "activates into serving (MISSING: pending supersession + "
              "successor activate)",
              rlc_f_trap_supersede_pending(ok_x, ok_y, &acc_y, spec,
                                           datadir, n, n2));
    rlc_end(&acc_x);
    rlc_end(&acc_y);

    /* f7 - valid N accepted, then its install locator is made unavailable
     * before activation; the refused activation is restored afterwards. */
    printf("resident_launch_contract: TRAP f7 born-RED — candidate failure "
           "containment unwired: a failed activation has no still-accepted "
           "serving digest to name and no untouched generation to "
           "preserve\n");
    RLC_CHECK("stage f trap 7: a forced candidate failure leaves the "
              "serving generation untouched and the refusal names its "
              "still-accepted 64-hex digest (MISSING: failure containment "
              "+ evidence)",
              rlc_failed_activation_isolated(spec, datadir, n, n2));

    /* f8 - rollback: A serving, B accepted and activated, forced B failure,
     * then EXACT A restored (same 64-hex digest) and produces a valid result. */
    struct rlc_call acc_b, act_b, inv_broken, roll, inv_a;
    rlc_call_serving(&acc_b, spec, datadir, RLC_APP, "accept",
                     b->root_hex, b->receipt_hex, b->sha3,
                     RLC_ZTASKS_PROGRAM, "list");
    bool ran_acc_b = rlc_invoke(&acc_b);
    rlc_call_serving(&act_b, spec, datadir, RLC_APP, "activate",
                     NULL, NULL, NULL, NULL, "list");
    bool ran_act_b = rlc_invoke(&act_b);
    bool corrupted = rlc_corrupt_installed(datadir, b->root_hex,
                                           RLC_ZTASKS_PROGRAM);
    rlc_call_serving(&inv_broken, spec, datadir, RLC_APP, "invoke",
                     NULL, NULL, NULL, NULL, "list");
    bool ran_broken = rlc_invoke(&inv_broken);
    rlc_call_serving(&roll, spec, datadir, RLC_APP, "rollback",
                     NULL, NULL, NULL, NULL, "list");
    ran = rlc_invoke(&roll);
    rlc_call_serving(&inv_a, spec, datadir, RLC_APP, "invoke",
                     NULL, NULL, NULL, NULL, "list");
    bool ran_a = rlc_invoke(&inv_a);
    printf("resident_launch_contract: TRAP f8 born-RED — atomic rollback "
           "unwired: with no prior-generation record there is no EXACT A "
           "to restore (same 64-hex digest, never equivalent bytes, never "
           "a pathname)\n");
    RLC_CHECK("stage f trap 8: A serving → B accepted → B activated → "
              "forced B failure → EXACT A restored (same 64-hex digest) "
              "→ A produces a valid result (MISSING: atomic rollback)",
              rlc_f_trap_rollback_broken(ran_acc_b, &acc_b, ran_act_b, &act_b,
                                         corrupted, ran_broken, &inv_broken) &&
              rlc_f_trap_rollback_restored(ran, &roll, ran_a, &inv_a, n2));
    rlc_end(&acc_b);
    rlc_end(&act_b);
    rlc_end(&inv_broken);
    rlc_end(&roll);
    rlc_end(&inv_a);

    /* f9 - restart: serving can only answer from a record in product state. */
    struct rlc_call inv_restart;
    rlc_call_serving(&inv_restart, spec, datadir, RLC_APP, "invoke",
                     NULL, NULL, NULL, NULL, "list");
    ran = rlc_invoke(&inv_restart);
    printf("resident_launch_contract: TRAP f9 born-RED — serving record "
           "persistence unwired: the authoritative generation must live in "
           "product state (the datadir), not process memory, so a "
           "restarted consumer finds the same serving generation\n");
    RLC_CHECK("stage f trap 9: after a consumer restart the same "
              "authoritative serving generation still serves (MISSING: "
              "product-state persistence of the serving record)",
              rlc_f_trap_restart_serves(ran, &inv_restart, n2));
    rlc_end(&inv_restart);
    return failures;
}


/* Process-death injection is registered only in the forked test consumer. */
#define RLC_CRASH_APP "ztasks/crash-proof"
static unsigned rlc_crash_write_target;
static unsigned rlc_crash_writes;
static bool rlc_crash_before_commit;

static void rlc_real_update_crash(void *context, int operation,
    const char *database, const char *table, sqlite3_int64 row)
{
    (void)context; (void)database; (void)row;
    if (operation != SQLITE_UPDATE || strcmp(table, "resident_serving") != 0) return;
    ++rlc_crash_writes;
    if (rlc_crash_writes != rlc_crash_write_target || !rlc_crash_before_commit) return;
    /* The consumer only publishes after READY, useful probe, cancel/reap.
     * Refuse the injection if that real child remains owned or waitable. */
    _exit(rlc_no_children() ? 71 : 74);
}

static int rlc_real_auto_extension(sqlite3 *db, char **error,
                                    const sqlite3_api_routines *api)
{
    (void)error; (void)api;
    const char *filename = sqlite3_db_filename(db, "main");
    const char *leaf = filename ? strrchr(filename, '/') : NULL;
    if (leaf && strcmp(leaf + 1, "resident.db") == 0)
        (void)sqlite3_update_hook(db, rlc_real_update_crash, NULL);
    return SQLITE_OK;
}

static void rlc_real_crash_child(const struct zcl_command_spec *spec,
    const char *datadir, bool rollback, bool before_commit)
{
    rlc_crash_writes = 0;
    rlc_crash_write_target = rollback ? 2u : 1u;
    rlc_crash_before_commit = before_commit;
    /* SQLite's documented auto-extension interface uses this signature
     * erasure. Registration exists only in this disposable child process. */
    if (sqlite3_auto_extension((void (*)(void))rlc_real_auto_extension) != SQLITE_OK)
        _exit(70);
    struct rlc_call call;
    rlc_call_serving(&call, spec, datadir, RLC_CRASH_APP,
                     rollback ? "rollback" : "activate",
                     NULL, NULL, NULL, NULL, "list");
    bool ran = rlc_invoke(&call);
    bool complete = ran && rlc_ok(&call) && rlc_bool(&call, "child_reaped");
    if (!complete || !rlc_no_children() || rlc_crash_writes != rlc_crash_write_target)
        _exit(70);
    /* The handler completed its durable commit and reaped the real native
     * child. Exit without freeing the reply or normal process shutdown. */
    _exit(before_commit ? 75 : 72);
}

static bool rlc_real_crash(const struct zcl_command_spec *spec,
    const char *datadir, bool rollback, bool before_commit)
{
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) rlc_real_crash_child(spec, datadir, rollback, before_commit);
    int status = 0;
    pid_t waited;
    do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
    return waited == pid && WIFEXITED(status) &&
        WEXITSTATUS(status) == (before_commit ? 71 : 72);
}

struct rlc_crash_context {
    const struct zcl_command_spec *spec;
    const char *datadir;
    const struct rlc_binding *n, *n1, *n2;
    char nonce_n[65];
    long long token_n;
};

static bool rlc_crash_accept(const struct rlc_crash_context *ctx,
    const struct rlc_binding *binding, int64_t config)
{
    struct rlc_call call;
    rlc_call_serving(&call, ctx->spec, ctx->datadir, RLC_CRASH_APP, "accept",
        binding->root_hex, binding->receipt_hex, binding->sha3, RLC_ZTASKS_PROGRAM, "list");
    (void)json_push_kv_int(&call.input, "configuration_generation", config);
    bool ran = rlc_invoke(&call);
    bool ok = ran && rlc_ok(&call) &&
        strcmp(rlc_str(&call, "pending_sha3"), binding->sha3) == 0 &&
        rlc_bool(&call, "child_reaped");
    rlc_end(&call);
    return ok;
}

static bool rlc_crash_observe(const struct rlc_crash_context *ctx,
    const struct rlc_binding *binding, long long generation, long long config)
{
    struct rlc_call call;
    rlc_call_serving(&call, ctx->spec, ctx->datadir, RLC_CRASH_APP, "invoke",
        NULL, NULL, NULL, NULL, "list");
    bool ran = rlc_invoke(&call);
    bool ok = ran && rlc_ok(&call) &&
        strcmp(rlc_str(&call, "artifact_sha3"), binding->sha3) == 0 &&
        strcmp(rlc_str(&call, "receipt_id"), binding->receipt_hex) == 0 &&
        strcmp(rlc_str(&call, "package_root"), binding->root_hex) == 0 &&
        rlc_int(&call, "generation") == generation &&
        rlc_int(&call, "configuration_generation") == config &&
        rlc_bool(&call, "child_reaped") && rlc_str(&call, "result")[0];
    rlc_end(&call);
    return ok;
}

static bool rlc_crash_activate(struct rlc_crash_context *ctx, bool capture)
{
    struct rlc_call call;
    rlc_call_serving(&call, ctx->spec, ctx->datadir, RLC_CRASH_APP, "activate",
        NULL, NULL, NULL, NULL, "list");
    bool ran = rlc_invoke(&call);
    bool ok = ran && rlc_ok(&call) && rlc_bool(&call, "child_reaped");
    if (ok && capture) {
        (void)snprintf(ctx->nonce_n, sizeof(ctx->nonce_n), "%s", rlc_str(&call, "nonce"));
        ctx->token_n = rlc_int(&call, "start_token");
        ok = rlc_hex64(ctx->nonce_n) && ctx->token_n > 0;
    }
    rlc_end(&call);
    return ok;
}

static bool rlc_crash_stale_child(const struct rlc_crash_context *ctx)
{
    struct rlc_call call;
    rlc_call_serving(&call, ctx->spec, ctx->datadir, RLC_CRASH_APP, "invoke",
        NULL, NULL, NULL, NULL, "list");
    (void)json_push_kv_str(&call.input, "nonce", ctx->nonce_n);
    (void)json_push_kv_int(&call.input, "start_token", ctx->token_n);
    (void)json_push_kv_int(&call.input, "generation", 1);
    bool ran = rlc_invoke(&call);
    bool ok = ran && !rlc_ok(&call) &&
        strstr(call.reply.error.evidence, ctx->n2->sha3) != NULL && rlc_no_children();
    rlc_end(&call);
    return ok;
}

static bool rlc_crash_fresh_process(const struct rlc_crash_context *ctx, bool stale)
{
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        bool ok = stale ? rlc_crash_stale_child(ctx) : rlc_crash_observe(ctx, ctx->n2, 3, 3);
        _exit(ok ? 0 : 1);
    }
    int status = 0;
    pid_t waited;
    do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
    return waited == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int rlc_real_activation_crashes(struct rlc_crash_context *ctx)
{
    int failures = 0;
    RLC_CHECK("real crash setup: N completes pending acceptance", rlc_crash_accept(ctx, ctx->n, 1));
    RLC_CHECK("real crash setup: N activates with stored proof", rlc_crash_activate(ctx, true));
    RLC_CHECK("real crash setup: exact N serves", rlc_crash_observe(ctx, ctx->n, 1, 1));
    RLC_CHECK("real crash setup: N+1 passes READY and probe", rlc_crash_accept(ctx, ctx->n1, 2));
    RLC_CHECK("real activation process killed inside serving write before COMMIT",
        rlc_real_crash(ctx->spec, ctx->datadir, false, true));
    RLC_CHECK("activation crash recovery preserves exact N configuration", rlc_crash_observe(ctx, ctx->n, 1, 1));
    RLC_CHECK("real activation process exits after COMMIT", rlc_real_crash(ctx->spec, ctx->datadir, false, false));
    RLC_CHECK("committed activation recovery selects exact N+1 configuration", rlc_crash_observe(ctx, ctx->n1, 2, 2));
    return failures;
}

static int rlc_real_rollback_crashes(struct rlc_crash_context *ctx)
{
    int failures = 0;
    RLC_CHECK("real N+2 passes READY and probe", rlc_crash_accept(ctx, ctx->n2, 3));
    RLC_CHECK("real N+2 explicitly activates", rlc_crash_activate(ctx, false));
    RLC_CHECK("fresh consumer process reconstructs exact N+2", rlc_crash_fresh_process(ctx, false));
    RLC_CHECK("fresh consumer process permanently refuses stale N nonce/token/generation",
        rlc_crash_fresh_process(ctx, true));
    RLC_CHECK("stale refusal preserves exact N+2", rlc_crash_observe(ctx, ctx->n2, 3, 3));
    RLC_CHECK("real rollback process killed inside serving write before COMMIT",
        rlc_real_crash(ctx->spec, ctx->datadir, true, true));
    RLC_CHECK("rollback crash recovery preserves exact N+2 configuration", rlc_crash_observe(ctx, ctx->n2, 3, 3));
    RLC_CHECK("real rollback process exits after COMMIT", rlc_real_crash(ctx->spec, ctx->datadir, true, false));
    RLC_CHECK("committed rollback recovers exact accepted N+1 configuration", rlc_crash_observe(ctx, ctx->n1, 4, 2));
    return failures;
}

static int rlc_stage_f_process_crashes(const struct zcl_command_spec *spec,
    const char *datadir, const struct rlc_binding *n,
    const struct rlc_binding *n1, const struct rlc_binding *n2)
{
    struct rlc_crash_context ctx = {.spec = spec, .datadir = datadir,
        .n = n, .n1 = n1, .n2 = n2};
    int failures = rlc_real_activation_crashes(&ctx);
    failures += rlc_real_rollback_crashes(&ctx);
    return failures;
}

#endif /* !defined(_WIN32) */

/* The fixture datadir must satisfy the resident-store ancestor-ownership
 * gate (every ancestor owned by us or root, not group/world-writable or
 * sticky), so it is rooted in the sticky system temp directory. */
static char *rlc_private_base(char *buf, size_t n)
{
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !tmp[0]) tmp = "/tmp";
    int wrote = snprintf(buf, n, "%s/zcl23-rlc-XXXXXX", tmp);
    if (wrote < 0 || (size_t)wrote >= n || !mkdtemp(buf)) {
        fprintf(stderr, "rlc_private_base: no compliant fixture datadir "
                        "under the system temp directory\n");
        abort();
    }
    return buf;
}

/* Connect the real package lifecycle update and rollback paths for the
 * shipped ztasks package. The serving-generation rollback below is a separate
 * adapter contract; this case exercises package_lifecycle_rollback after an
 * updated generation is made unavailable. */
#define RLC_INSTALL_PATH_MAX 4500

static int rlc_ztasks_check_start(const char *base,
    const uint8_t original_root[32])
{
    int failures = 0;
    uint8_t active_root[32];
    size_t generations = 0;
    bool present = false;
    struct zcl_result active = package_lifecycle_active(
        base, RLC_APP, active_root, &generations, &present);
    RLC_CHECK("package lifecycle case starts with exact installed ztasks",
              active.ok && present && generations == 1 &&
                  memcmp(active_root, original_root, 32) == 0);
    return failures;
}

static int rlc_ztasks_apply_update(const char *base, const char *zcode,
    const uint8_t original_root[32], struct rlc_binding *updated,
    bool *updated_ok)
{
    int failures = 0;
    uint8_t active_root[32];
    size_t generations = 0;
    bool present = false;
    *updated_ok = rlc_install_ztasks_variant(
        base, zcode, "0.3.0", 3, "No tasks yet (0.3.0).",
        RLC_PREVIEW_OK, updated);
    struct zcl_result active = package_lifecycle_active(
        base, RLC_APP, active_root, &generations, &present);
    RLC_CHECK("real lifecycle update activates a distinct ztasks root",
              *updated_ok && active.ok && present && generations == 2 &&
                  memcmp(active_root, updated->root, 32) == 0 &&
                  memcmp(updated->root, original_root, 32) != 0);
    return failures;
}

static bool rlc_ztasks_install_paths(const char *base,
    const struct rlc_binding *updated, const uint8_t original_root[32],
    char updated_install[RLC_INSTALL_PATH_MAX],
    char original_install[RLC_INSTALL_PATH_MAX])
{
    char original_hex[65];
    zcl_hex_encode(original_root, 32, original_hex);
    int n = snprintf(updated_install, RLC_INSTALL_PATH_MAX,
                     "%s/zcode/installed/%s", base, updated->root_hex);
    int m = snprintf(original_install, RLC_INSTALL_PATH_MAX,
                     "%s/zcode/installed/%s", base, original_hex);
    return n > 0 && (size_t)n < RLC_INSTALL_PATH_MAX &&
        m > 0 && (size_t)m < RLC_INSTALL_PATH_MAX;
}

static int rlc_ztasks_force_failure(const char *base,
    const struct rlc_binding *updated, const uint8_t original_root[32],
    bool *forced)
{
    int failures = 0;
    char updated_install[RLC_INSTALL_PATH_MAX];
    char original_install[RLC_INSTALL_PATH_MAX];
    struct stat removed_st, kept_st;
    *forced = rlc_ztasks_install_paths(base, updated, original_root,
                                       updated_install, original_install) &&
        test_rm_rf_recursive(updated_install) == 0 &&
        stat(updated_install, &removed_st) != 0 && errno == ENOENT &&
        stat(original_install, &kept_st) == 0;
    RLC_CHECK("forced updated-generation failure removes only its isolated install",
              *forced);
    return failures;
}

static int rlc_ztasks_check_rollback(const char *base,
    const struct rlc_binding *updated, const uint8_t original_root[32],
    bool forced_failure)
{
    int failures = 0;
    uint8_t active_root[32];
    size_t generations = 0;
    bool present = false;
    struct package_lifecycle_rollback_report rollback;
    struct zcl_result rolled = package_lifecycle_rollback(
        base, RLC_APP, INT64_C(1700000002), &rollback);
    struct zcl_result active = package_lifecycle_active(
        base, RLC_APP, active_root, &generations, &present);
    RLC_CHECK("package lifecycle rollback restores the exact prior ztasks root",
              forced_failure && rolled.ok && active.ok && present &&
                  generations == 3 &&
                  memcmp(rollback.from_root, updated->root, 32) == 0 &&
                  memcmp(rollback.to_root, original_root, 32) == 0 &&
                  memcmp(active_root, original_root, 32) == 0);
    return failures;
}

static int rlc_ztasks_lifecycle_rollback(const char *base,
    const char *zcode, const uint8_t original_root[32])
{
    int failures = 0;
    bool updated_ok = false;
    bool forced = false;
    struct rlc_binding updated;
    failures += rlc_ztasks_check_start(base, original_root);
    failures += rlc_ztasks_apply_update(base, zcode, original_root,
                                        &updated, &updated_ok);
    if (!updated_ok)
        return failures;
    failures += rlc_ztasks_force_failure(base, &updated, original_root,
                                         &forced);
    failures += rlc_ztasks_check_rollback(base, &updated, original_root,
                                          forced);
    return failures;
}

#if !defined(_WIN32)

static bool rlc_herm_setup(char *base, size_t base_cap, char *zcode,
                           size_t zcode_cap)
{
    rlc_private_base(base, base_cap);
    int n = snprintf(zcode, zcode_cap, "%s/zcode", base);
    return n > 0 && (size_t)n < zcode_cap;
}

static bool rlc_herm_install_path(const char *base,
                                  const struct rlc_binding *b, char *out,
                                  size_t cap)
{
    int n = snprintf(out, cap, "%s/zcode/installed/%s", base, b->root_hex);
    return n > 0 && (size_t)n < cap;
}

static bool rlc_herm_distinct(const struct rlc_binding *x,
                              const struct rlc_binding *y)
{
    return memcmp(x->root, y->root, 32) != 0;
}

static bool rlc_herm_active_is(const char *base, const uint8_t root[32],
                               size_t want_generations)
{
    uint8_t active_root[32];
    size_t generations = 0;
    bool present = false;
    struct zcl_result active = package_lifecycle_active(
        base, RLC_APP, active_root, &generations, &present);
    return active.ok && present && generations == want_generations &&
           memcmp(active_root, root, 32) == 0;
}

static bool rlc_herm_rollback_refused(const char *base, const char *name,
                                      const char *want_rule,
                                      const uint8_t active_root[32],
                                      size_t want_generations)
{
    struct package_lifecycle_rollback_report report;
    struct zcl_result rolled = package_lifecycle_rollback(
        base, name, INT64_C(1700000010), &report);
    return !rolled.ok && strcmp(report.rule, want_rule) == 0 &&
           rlc_herm_active_is(base, active_root, want_generations);
}

static int rlc_herm_single_generation_refusals(const char *base,
                                               const struct rlc_binding *a)
{
    int failures = 0;
    RLC_CHECK("stage f hermetic: the shipped ztasks package installs its "
              "0.2.0 generation into an isolated datadir",
              rlc_herm_active_is(base, a->root, 1));
    RLC_CHECK("stage f hermetic: a one-generation package has nothing to "
              "go back to — named rollback refuses by rule and changes "
              "nothing",
              rlc_herm_rollback_refused(base, RLC_APP,
                                        "no-previous-generation", a->root,
                                        1));
    RLC_CHECK("stage f hermetic: a package that was never installed here "
              "is refused by rule and changes nothing",
              rlc_herm_rollback_refused(base, "ztasks/no-such-package",
                                        "never-installed", a->root, 1));
    return failures;
}

static bool rlc_herm_break_updated(const char *base,
                                   const struct rlc_binding *a,
                                   const struct rlc_binding *b)
{
    char a_install[RLC_INSTALL_PATH_MAX], b_install[RLC_INSTALL_PATH_MAX];
    return rlc_herm_install_path(base, b, b_install, sizeof(b_install)) &&
        rlc_herm_install_path(base, a, a_install, sizeof(a_install)) &&
        test_rm_rf_recursive(b_install) == 0 &&
        stat(b_install, &(struct stat){0}) != 0 && errno == ENOENT &&
        stat(a_install, &(struct stat){0}) == 0;
}

static int rlc_herm_update_default_rollback(const char *base,
                                            const char *zcode,
                                            const struct rlc_binding *a,
                                            struct rlc_binding *b)
{
    int failures = 0;
    bool updated = rlc_install_ztasks_variant(base, zcode, "0.3.0", 3,
                                              "No tasks yet (0.3.0).",
                                              RLC_PREVIEW_OK, b);
    RLC_CHECK("stage f hermetic: the 0.3.0 update activates a distinct "
              "generation as the second entry of the log",
              updated && rlc_herm_distinct(a, b) &&
                  rlc_herm_active_is(base, b->root, 2));
    bool broken = updated && rlc_herm_break_updated(base, a, b);
    RLC_CHECK("stage f hermetic: the forced failure deletes only the "
              "broken 0.3.0 install tree and leaves the prior generation "
              "intact",
              broken);
    struct package_lifecycle_rollback_report report;
    struct zcl_result rolled = broken
        ? package_lifecycle_rollback(base, NULL, INT64_C(1700000002),
                                     &report)
        : ZCL_ERR(-1, "forced failure did not land");
    RLC_CHECK("stage f hermetic: default rollback depends on nothing the "
              "broken version could have damaged — it selects the "
              "just-changed package and restores the EXACT prior root",
              rolled.ok && report.selected_by_default &&
                  strcmp(report.name, RLC_APP) == 0 &&
                  memcmp(report.from_root, b->root, 32) == 0 &&
                  memcmp(report.to_root, a->root, 32) == 0 &&
                  report.generation_count == 3 &&
                  rlc_herm_active_is(base, a->root, 3));
    return failures;
}

static int rlc_herm_target_invalid_refusal(const char *base,
                                           const char *zcode,
                                           const struct rlc_binding *a,
                                           struct rlc_binding *c)
{
    int failures = 0;
    bool installed = rlc_install_ztasks_variant(base, zcode, "0.4.0", 4,
                                                "No tasks yet (0.4.0).",
                                                RLC_PREVIEW_OK, c);
    char a_install[RLC_INSTALL_PATH_MAX];
    bool target_gone = installed &&
        rlc_herm_install_path(base, a, a_install, sizeof(a_install)) &&
        test_rm_rf_recursive(a_install) == 0;
    RLC_CHECK("stage f hermetic: the 0.4.0 update activates while the "
              "rollback target's install tree is removed",
              target_gone && rlc_herm_active_is(base, c->root, 4));
    RLC_CHECK("stage f hermetic: rollback refuses fail-closed when the "
              "target generation is no longer installed — the rule names "
              "quarantine/reinstall guidance and nothing changes",
              installed &&
                  rlc_herm_rollback_refused(base, RLC_APP,
                                            "rollback-target-invalid",
                                            c->root, 4));
    return failures;
}

static int rlc_herm_nothing_installed(void)
{
    int failures = 0;
    char empty[256], empty_zcode[320];
    if (!rlc_herm_setup(empty, sizeof(empty), empty_zcode,
                        sizeof(empty_zcode))) {
        RLC_CHECK("stage f hermetic: nothing-installed fixture sets up",
                  false);
        return failures + 1;
    }
    struct package_lifecycle_rollback_report report;
    struct zcl_result rolled = package_lifecycle_rollback(
        empty, NULL, INT64_C(1700000003), &report);
    RLC_CHECK("stage f hermetic: an empty datadir has nothing to go back "
              "from — the default pick refuses by rule",
              !rolled.ok &&
                  strcmp(report.rule, "nothing-installed") == 0 &&
                  !report.selected_by_default);
    test_rm_rf(empty);
    return failures;
}

static int rlc_stage_f_hermetic_lifecycle(void)
{
    int failures = rlc_herm_nothing_installed();
    char base[256], zcode[320];
    struct rlc_binding a, b, c;
    if (!rlc_herm_setup(base, sizeof(base), zcode, sizeof(zcode))) {
        RLC_CHECK("stage f hermetic: an isolated fixture datadir is "
                  "created under the system temp directory", false);
        return failures + 1;
    }
    if (!rlc_install_ztasks_variant(base, zcode, "0.2.0", 2,
                                    "No tasks yet (0.2.0).",
                                    RLC_PREVIEW_OK, &a)) {
        RLC_CHECK("stage f hermetic: the shipped ztasks package installs "
                  "its 0.2.0 generation into an isolated datadir", false);
        test_rm_rf(base);
        return failures + 1;
    }
    failures += rlc_herm_single_generation_refusals(base, &a);
    failures += rlc_herm_update_default_rollback(base, zcode, &a, &b);
    failures += rlc_herm_target_invalid_refusal(base, zcode, &a, &c);
    test_rm_rf(base);
    return failures;
}

#endif /* !defined(_WIN32) */

static bool rlc_artifact_rederives(const struct zcl_result *ar,
                                   const struct package_resident_artifact *art,
                                   const char *ztasks_sha3)
{
    struct stat st;
    return ar->ok &&
           strcmp(art->accepted.image_sha3_hex, ztasks_sha3) == 0 &&
           art->accepted.image_size > 0 &&
           stat(art->locator, &st) == 0 &&
           (st.st_mode & 0111) != 0;
}

static bool rlc_install_generation_ladder(const char *base, const char *zcode,
                                          struct rlc_binding *n1,
                                          struct rlc_binding *n2,
                                          struct rlc_binding *b)
{
    return rlc_install_ztasks_variant(base, zcode, "0.3.0", 3,
                                      "No tasks yet (0.3.0).",
                                      RLC_PREVIEW_OK, n1) &&
           rlc_install_ztasks_variant(base, zcode, "0.4.0", 4,
                                      "No tasks yet (0.4.0).",
                                      RLC_PREVIEW_OK, n2) &&
           rlc_install_ztasks_variant(base, zcode, "0.5.0", 5,
                                      "No tasks yet (0.5.0).",
                                      RLC_PREVIEW_OK, b);
}

static bool rlc_generation_ladder_ok(bool variants, const char *ztasks_sha3,
                                     const struct rlc_binding *n1,
                                     const struct rlc_binding *n2,
                                     const struct rlc_binding *b)
{
    return variants &&
           strcmp(n1->sha3, ztasks_sha3) != 0 &&
           strcmp(n2->sha3, n1->sha3) != 0 &&
           strcmp(b->sha3, n2->sha3) != 0;
}

#if !defined(_WIN32)
static bool rlc_snapshot_lease_setup(struct package_resident *app,
                                     const char *root, char blocker[160])
{
    int n = snprintf(app->snapshot_directory, sizeof(app->snapshot_directory), "%s/snapshot", root);
    if (n < 0 || (size_t)n >= sizeof(app->snapshot_directory) ||
        mkdir(app->snapshot_directory, 0700) != 0) return false;
    n = snprintf(blocker, 160, "%s/blocker", app->snapshot_directory);
    int m = snprintf(app->snapshot_lease.path, sizeof(app->snapshot_lease.path), "%s/lease", root);
    if (n < 0 || n >= 160 || m < 0 || (size_t)m >= sizeof(app->snapshot_lease.path)) return false;
    int fd = open(blocker, O_WRONLY | O_CREAT | O_EXCL, 0600);
    int lease_fd = open(app->snapshot_lease.path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || lease_fd < 0) {
        if (fd >= 0) close(fd);
        if (lease_fd >= 0) close(lease_fd);
        return false;
    }
    close(fd);
    close(lease_fd);
    app->snapshot_lease.held = true;
    return true;
}

extern bool zcl_test_task_update_preview_lease(struct task_update *update, const char *path,
                                              const struct platform_ram_scratch_lease *lease);

static int rlc_preview_lease_cleanup(const char *root)
{
    int failures = 0;
    struct task_update update = {0};
    struct package_resident fixture;
    char blocker[160];
    package_resident_init(&fixture);
    if (!rlc_snapshot_lease_setup(&fixture, root, blocker) ||
        !zcl_test_task_update_preview_lease(&update, fixture.snapshot_directory,
                                           &fixture.snapshot_lease)) return 1;
    RLC_CHECK("preview cleanup retains reservation while files remain",
              !task_update_finish(&update).ok && update.images &&
              access(fixture.snapshot_lease.path, F_OK) == 0);
    RLC_CHECK("preview blocker removed", unlink(blocker) == 0);
    RLC_CHECK("preview owner retries cleanup before releasing reservation",
              task_update_finish(&update).ok && !update.images &&
              access(fixture.snapshot_directory, F_OK) != 0 && errno == ENOENT &&
              access(fixture.snapshot_lease.path, F_OK) != 0 && errno == ENOENT);
    return failures;
}

static int rlc_snapshot_lease_cleanup(void)
{
    int failures = 0;
    char root[128], blocker[160];
    if (!test_mkdtemp(root, sizeof(root), "resident_lease")) return 1;
    struct package_resident app;
    package_resident_init(&app);
    if (!rlc_snapshot_lease_setup(&app, root, blocker)) {
        test_rm_rf_recursive(root);
        return 1;
    }
    char lease_path[sizeof(app.snapshot_lease.path)];
    memcpy(lease_path, app.snapshot_lease.path, sizeof(lease_path));
    RLC_CHECK("failed snapshot cleanup retains lease", !package_resident_close(&app).ok &&
              app.snapshot_lease.held && access(app.snapshot_lease.path, F_OK) == 0);
    RLC_CHECK("retry removes snapshot then releases lease", unlink(blocker) == 0 &&
              package_resident_close(&app).ok && !app.snapshot_lease.held &&
              access(lease_path, F_OK) != 0 && errno == ENOENT);
    failures += rlc_preview_lease_cleanup(root);
    test_rm_rf_recursive(root);
    return failures;
}
#else
static int rlc_snapshot_lease_cleanup(void) { return 0; }
#endif


int test_resident_launch_contract(void)
{
    int failures = 0;
    failures += rlc_snapshot_lease_cleanup();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(zcl_command_catalog(), RLC_LEAF, NULL);
#if defined(_WIN32)
    /* No descriptor-bound exec on Windows: the leaf exists, so every run
     * stage must refuse by name there, exactly like resident_launch_prepare. */
    failures += rlc_stage_a(spec);
    if (!rlc_have_leaf(spec, "b–f: platform-refused on Windows, blocked on "
                       "the absent consumer leaf")) {
        failures += 5;
    } else {
        struct rlc_call c;
        rlc_begin(&c, spec);
        (void)json_push_kv_str(&c.input, "datadir", "no-such-datadir");
        (void)json_push_kv_str(&c.input, "package_root",
            "0000000000000000000000000000000000000000000000000000000000000000");
        (void)json_push_kv_str(&c.input, "receipt_id",
            "0000000000000000000000000000000000000000000000000000000000000000");
        (void)json_push_kv_str(&c.input, "artifact_sha3",
            "0000000000000000000000000000000000000000000000000000000000000000");
        (void)json_push_kv_str(&c.input, "program", "bin/x");
        (void)json_push_kv_str(&c.input, "input_text", "list");
        (void)json_push_kv_bool(&c.input, "accept_execution", true);
        bool ran = rlc_invoke(&c);
        RLC_CHECK("stages b–f: Windows refuses the resident launch by name",
                  ran && !rlc_ok(&c) && c.reply.error.code[0]);
        rlc_end(&c);
    }
#else
    const char *child = RLC_FIXTURE_CHILD;
    const char *broken = RLC_FIXTURE_BROKEN;
    RLC_CHECK("the fixture children are built (Makefile order-only "
              "prerequisite, never a skip)",
              rlc_executable(child) && rlc_executable(broken));
    struct resident_launch_accepted child_acc;
    RLC_CHECK("capture the reference child's accepted record",
              rlc_accept_of(child, &child_acc));

    /* The fixture datadir is the zcode lifecycle store the consumer binds
     * its accepted-artifact records from. */
    char base[256];
    rlc_private_base(base, sizeof(base));
    char zcode[4400];
    (void)snprintf(zcode, sizeof(zcode), "%s/zcode", base);
    failures += rlc_fixture_selfcheck(child, &child_acc);
    failures += rlc_stage_a(spec);

    uint8_t ztasks_root[32], ztasks_receipt[32];
    uint8_t parker_root[32], parker_receipt[32];
    char ztasks_sha3[65] = {0}, parker_sha3[65] = {0};
    char ztasks_root_hex[65] = {0}, ztasks_receipt_hex[65] = {0};
    char parker_root_hex[65] = {0}, parker_receipt_hex[65] = {0};
    bool installed =
        rlc_install_fixtures(base, zcode, ztasks_root, ztasks_receipt,
                             ztasks_sha3, parker_root, parker_receipt,
                             parker_sha3);
    RLC_CHECK("stage a (deep): the production lifecycle installed REAL "
              "packages and filed their accepted receipts (product state, "
              "never test scaffolding)",
              installed);
    if (installed) {
        zcl_hex_encode(ztasks_root, 32, ztasks_root_hex);
        zcl_hex_encode(ztasks_receipt, 32, ztasks_receipt_hex);
        zcl_hex_encode(parker_root, 32, parker_root_hex);
        zcl_hex_encode(parker_receipt, 32, parker_receipt_hex);

        struct rlc_binding original;
        rlc_binding_fill(&original, ztasks_root, ztasks_receipt, ztasks_sha3);
        RLC_CHECK("app keep: zcode receipt exposes the same saved source",
                  rlc_app_keep_receipt(base, &original) == 0);

        failures += rlc_ztasks_lifecycle_rollback(base, zcode,
                                                   ztasks_root);

        struct package_resident_artifact artifact;
        struct zcl_result ar = package_resident_artifact_read(
            base, ztasks_root, ztasks_receipt, RLC_ZTASKS_PROGRAM, &artifact);
        RLC_CHECK("stage a: the accepted-artifact record re-derives from the "
                  "installed receipt (receipt-bound digest + locator triple)",
                  rlc_artifact_rederives(&ar, &artifact, ztasks_sha3));

        failures += rlc_stage_run(spec, base, ztasks_root_hex,
                                  ztasks_receipt_hex, ztasks_sha3);

        /* The failed candidate for stages e and f: one parker invocation. */
        struct rlc_call park;
        rlc_call_package(&park, spec, base, parker_root_hex,
                         parker_receipt_hex, parker_sha3, RLC_PARKER_PROGRAM,
                         "list");
        bool ran_park = rlc_invoke(&park);
        RLC_CHECK("stage e: an unresponsive resident is refused inside the "
                  "consumer's own bounded result wait",
                  ran_park && !rlc_ok(&park));
        if (ran_park && !rlc_ok(&park))
            printf("[bounded refusal: code=%s message=%s] ",
                   park.reply.error.code, park.reply.error.message);
        RLC_CHECK("stage e: cancel reaped the resident — no live or zombie "
                  "child remains (process-level proof; failure replies "
                  "carry no data.pid by design)",
                  ran_park && rlc_no_children());

        failures += rlc_stage_f_labeled(spec, base, ztasks_root_hex,
                                        ztasks_receipt_hex, ztasks_sha3);
        rlc_end(&park);

        /* Generation ladder: three edited ztasks generations (distinct digests)
         * installed through the real lifecycle, playing N+1 / N+2 / B against N. */
        struct rlc_binding n1, n2, b;
        bool variants =
            rlc_install_generation_ladder(base, zcode, &n1, &n2, &b);
        RLC_CHECK("stage f setup: three edited ztasks generations (N+1, "
                  "N+2, B) install through the real lifecycle with "
                  "distinct artifact digests",
                  rlc_generation_ladder_ok(variants, ztasks_sha3, &n1, &n2,
                                           &b));
        failures += rlc_stage_f_hermetic_lifecycle();
        if (variants) {
            struct rlc_binding n;
            rlc_binding_fill(&n, ztasks_root, ztasks_receipt, ztasks_sha3);
            failures += rlc_offer_confirmation_fault(base, &n);
            struct rlc_binding broken;
            rlc_binding_fill(&broken, parker_root, parker_receipt, parker_sha3);
            failures += rlc_task_journey(base, &n, &n1, &n2, &broken);
            failures += rlc_task_offer_journey(base, &n, &n1);
            failures += rlc_stage_f_trap(spec, base, &n, &n1, &n2, &b);
            failures += rlc_stage_f_process_crashes(spec, base, &n, &n1, &n2);
            failures += rlc_task_preview_latency(base, zcode, &n);
        } else {
            printf("resident_launch_contract: generation variants failed "
                   "to install — the stage-f trap is blocked (counted "
                   "above)\n");
            failures += 9;
        }
    } else {
        printf("resident_launch_contract: fixture install failed — stages "
               "b–f blocked (1 counted failure above)\n");
    }
    test_rm_rf(base);
#endif
    if (!spec || !spec->handler) rlc_explain_absent();
    printf("resident_launch_contract: %s (%d failure(s))\n",
           failures ? "FAIL" : "PASS", failures);
    return failures;
}
