/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.land.check_offer / attest_offer / verify_offer_receipt / reverify_offer /
 * qualify_offer:
 * the offer manifest, the signed receipt and the re-verification of an offered
 * commit. check_offer onward were moved out of native_dev_land_remote.c
 * (which keeps send and receive).
 *
 * check_offer (any machine, read-only) takes --bundle and --offer (an absolute
 *          manifest path or a structured v1 object) and optional --repo
 *          (default: the checkout above the
 *          current directory). It queues nothing, fetches nothing and
 *          touches no worktree. Refusals: OFFER_BAD_MANIFEST (wrong schema,
 *          malformed commit, base or sha), OFFER_SHA_MISMATCH (the bundle's
 *          sha256 is not the offered one), OFFER_BAD_BUNDLE (git bundle
 *          verify failed in --repo), OFFER_HEAD_MISMATCH (not exactly one
 *          head, equal to the offered commit), OFFER_BASE_MISMATCH (not
 *          exactly one prerequisite, equal to the offered base). Reply:
 *          data {commit, base, bundle_sha256, verdict "ok"}.
 * attest_offer (the receiver) takes check_offer's inputs plus an absolute
 *          --receipt_out. It runs exactly check_offer's checks and only on a
 *          pass writes a receipt {schema "zcl.dev_land_offer_receipt.v1",
 *          commit, base, bundle_sha256, checks "bundle_sha256,bundle_verify,
 *          head,base", verdict "ok", signer (64 hex), signature (128 hex)}.
 *          The Ed25519 signature, by this box's dev_proof_signer key, covers
 *          "<schema>\n" commit "\n" base "\n" bundle_sha256 "\n" checks "\n"
 *          verdict "\n". A failed check writes nothing and returns
 *          check_offer's code; OFFER_RECEIPT_EXISTS when receipt_out exists
 *          (never replaced); OFFER_RECEIPT_FAILED when signing or writing
 *          fails. Reply: check_offer's data plus receipt and signer.
 * verify_offer_receipt (read-only) takes --receipt and optional --offer.
 *          OFFER_RECEIPT_BAD (not a v1 receipt), RECEIPT_SIGNATURE_INVALID
 *          (the bytes do not verify), RECEIPT_SIGNER_UNKNOWN (neither this
 *          box's key nor on its signers.allow), RECEIPT_OFFER_MISMATCH (with
 *          --offer: another commit, base or bundle_sha256). Reply: data
 *          {commit, base, signer, verdict, checks}.
 * reverify_offer (the receiver) takes check_offer's inputs plus an optional
 *          absolute --receipt_out. It runs check_offer's checks, fetches the
 *          bundle head into refs/z23-reverify/<sha12>, adds a detached
 *          scratch worktree at the offered base under a private temp
 *          directory and `git cherry-pick --no-commit`s the commit into it
 *          (REVERIFY_APPLY on a conflict). The unit is the one changed .c
 *          (REVERIFY_NOT_A_SPLIT unless the commit changes exactly one .c,
 *          plus optionally the complexity baseline, and deletes baseline
 *          rows of that file) and the functions of those rows. The baseline
 *          is put back to the base (dev cx check applies its own tighten),
 *          the repo's build/bin/z23-lint is copied in and
 *          `dev cx check --worktree --file --functions` runs as a child: the
 *          running binary, or in ZCL_TESTING builds the program named by
 *          ZCL_LAND_REVERIFY_CX. Anything but a pass is REVERIFY_CX_FAILED
 *          (the child's exit, code and detail as evidence); REVERIFY_SETUP
 *          when the fetch, worktree or lint copy fails. The scratch worktree
 *          and the temporary ref are removed on every path. With
 *          receipt_out a pass is signed like attest_offer's with checks
 *          "bundle_sha256,bundle_verify,head,base,cx_check". Reply: data
 *          {commit, base, file, functions, verdict, receipt?}.
 *          --check=verify (default --check=cx, the above, unchanged) is the
 *          general mode for ANY offered commit, in
 *          native_dev_land_offer_verify.c: after the same fetch and scratch
 *          worktree the commit is cherry-picked as a real commit and
 *          `make agent-verify ONLY=@changed` runs as one bounded child
 *          (--timeout_s, default 3600, 1..86400; the process group is killed
 *          on timeout) behind the host admission rail (devbuild --wait;
 *          with no devbuild installed it refuses REVERIFY_NO_RAIL, never a
 *          direct make). Only a single non-merge commit is re-verified
 *          (REVERIFY_MERGE, REVERIFY_NOT_SINGLE). Fetched code
 *          executes only inside that child, under this box's local policy;
 *          offers come only from allowlisted authors. Refusals:
 *          REVERIFY_APPLY, REVERIFY_VERIFY_FAILED (exit and the tail of
 *          agent-verify's verdict file as evidence), REVERIFY_VERIFY_TIMEOUT,
 *          REVERIFY_EMPTY_SELECTION (a pass that selected no group),
 *          REVERIFY_SELECTION_BASE (selected against another base),
 *          REVERIFY_SETUP; no REVERIFY_NOT_A_SPLIT.
 *          A pass is signed with checks "bundle_sha256,bundle_verify,head,
 *          base,agent_verify". Reply: data {commit, base, check "verify",
 *          verdict, receipt?}.
 *          --check=gate is the same plus full lint, so a signed receipt covers
 *          what the land queue's gate runs. After the cherry-pick, in the same
 *          scratch worktree and behind the same rail, it runs the lint
 *          preparation land qualify uses (docs-capability-inventory, dev-bin,
 *          install-hooks, lint-ready), then `env ZCL_LINT_TU_CACHE=0 make -jN
 *          lint` (a pass is exit 0 plus "LINT: all checks passed"), then the
 *          agent-verify child above. --timeout_s defaults to 7200 (1..86400)
 *          and bounds all of it together. Added refusals: REVERIFY_LINT_FAILED
 *          (the first FAIL line or the tail as evidence), REVERIFY_PREPARE_FAILED
 *          (a preparation step; REVERIFY_SETUP if it could not start). A pass
 *          is signed with checks "bundle_sha256,bundle_verify,head,base,lint,
 *          agent_verify"; reply check "gate". cx and verify are unchanged.
 * qualify_offer (read-only) takes absolute --offer, --receipts (comma list,
 *          1..32 absolute paths) and optional integer --require (default 1,
 *          1..16; QUALIFY_BAD_ARGUMENT otherwise). Each receipt first passes
 *          verify_offer_receipt's checks against the offer (same codes). It
 *          then counts only when its checks include cx_check (or, with
 *          --check=verify, agent_verify; with --check=gate, lint and
 *          agent_verify; default --check=cx) and its signer
 *          is not this box's own key. A receipt that fails any check is
 *          skipped, not fatal: it is listed in data.rejected as
 *          [{"receipt": path, "code": code}] with its code (OFFER_RECEIPT_BAD,
 *          RECEIPT_SIGNATURE_INVALID, RECEIPT_SIGNER_UNKNOWN,
 *          RECEIPT_OFFER_MISMATCH, QUALIFY_NOT_REVERIFIED, or
 *          QUALIFY_SIGNER_NOT_DISTINCT: a lab never vouches for itself).
 *          A signer seen again counts once, as a duplicate. Fewer qualified
 *          signers than required refuses QUALIFY_SHORT; its evidence and
 *          data.rejected name every rejected receipt. Whole-call refusals
 *          (QUALIFY_BAD_ARGUMENT, QUALIFY_SIGNER_KEY_UNREADABLE) are about
 *          the input or this box's key, not one receipt. Reply: data
 *          {commit, base, required, qualified, signers[], duplicates,
 *          rejected[], verdict "ready"}. zcl_dlr_qualify is also what
 *          dev.land.receive admits on.
 */

#include "command/native_command.h"
#include "command/native_dev_land_precheck.h"
#include "command/native_dev_land_remote_shared.h"
#include "command/native_devagent.h"
#include "command/native_fleet_contrib.h"

#include "base/hex.h"
#include "json/json.h"
#include "platform/path_compat.h"
#include "platform/os_proc.h"
#include "platform/private_directory.h"
#include "platform/temp_directory.h"
#include "util/spawn.h"
#include "crypto/sha256.h"
#include "dev_proof_signer.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DLR_MS (10 * 60 * 1000)

/* ── check_offer ───────────────────────────────────────────────────────── */

#define DLR_OFFER_SCHEMA "zcl.dev_land_offer.v1"
#define DLR_OFFER_MAX 4096u

struct dlr_offer {
    struct dlr_recv r;
    char commit[48], base[48], bsha[80], lane[64], prereq[48];
    const char *leaf; /* the leaf whose reply carries a refusal */
};

static void dlr_offer_fail(const char *leaf, struct zcl_command_reply *reply,
                           const char *code, const char *phase,
                           const char *msg, const char *evidence)
{
    zcl_dlr_fail(reply, leaf, code, phase, msg, evidence);
}

static bool dlr_hex_n(const char *s, size_t want)
{
    size_t n = 0;
    return s && zcl_dlr_sha_ok(s, &n) && n == want && s[n] == '\0';
}


static bool dlr_ct_text(const char *a, const char *b, size_t n)
{
    return strlen(a) == n && strlen(b) == n && a[n] == '\0' && b[n] == '\0' &&
           zcl_dev_proof_ct_equal((const uint8_t *)a, (const uint8_t *)b, n);
}

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_NONBLOCK
#define O_NONBLOCK 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif
static int dlr_open_regular(const char *path, int flags)
{
    struct stat st;
    int fd = open(path, flags | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd >= 0 && (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

/* A manifest string field, copied; false when absent, not a string or long. */
static bool dlr_offer_str(const struct json_value *doc, const char *key,
                          char *dst, size_t cap)
{
    const struct json_value *v = json_get(doc, key);
    const char *s = v && v->type == JSON_STR ? json_get_str(v) : NULL;
    int n = s ? snprintf(dst, cap, "%s", s) : -1;
    return n >= 0 && (size_t)n < cap;
}

static bool dlr_offer_fields(const struct json_value *doc, struct dlr_offer *o)
{
    char schema[48];
    return dlr_offer_str(doc, "schema", schema, sizeof(schema)) &&
           dlr_ct_text(schema, DLR_OFFER_SCHEMA, strlen(DLR_OFFER_SCHEMA)) &&
           dlr_offer_str(doc, "commit", o->commit, sizeof(o->commit)) &&
           dlr_offer_str(doc, "base", o->base, sizeof(o->base)) &&
           dlr_offer_str(doc, "bundle_sha256", o->bsha, sizeof(o->bsha)) &&
           dlr_offer_str(doc, "lane", o->lane, sizeof(o->lane)) &&
           dlr_hex_n(o->commit, 40) && dlr_hex_n(o->base, 40) &&
           dlr_hex_n(o->bsha, 64) && zcl_dlr_lane_ok(o->lane);
}

/* A small JSON object file parsed into doc (always json_free it after). */
static bool dlr_json_read_file(const char *path, struct json_value *doc)
{
    char raw[DLR_OFFER_MAX];
    size_t n = 0;
    ssize_t got = 0;
    int fd = dlr_open_regular(path, O_RDONLY);
    bool ok = fd >= 0;
    while (ok && n < sizeof(raw) &&
           (got = read(fd, raw + n, sizeof(raw) - n)) > 0)
        n += (size_t)got;
    ok = ok && got == 0 && n > 0 && n < sizeof(raw) &&
         memchr(raw, '\0', n) == NULL;
    if (fd >= 0)
        ok = close(fd) == 0 && ok;
    json_init(doc);
    return ok && json_read(doc, raw, n) && doc->type == JSON_OBJ;
}

/* Reads the flat manifest: right schema, 40-hex commit and base, 64-hex
 * bundle sha256, a lane name. */
static bool dlr_offer_read(const char *path, struct dlr_offer *o,
                           struct zcl_command_reply *reply)
{
    struct json_value doc;
    bool ok = dlr_json_read_file(path, &doc) && dlr_offer_fields(&doc, o);
    json_free(&doc);
    if (!ok)
        dlr_offer_fail(o->leaf, reply, "OFFER_BAD_MANIFEST", "manifest",
                       "the offer is not a flat zcl.dev_land_offer.v1 object "
                       "with a 40-hex commit and base, a 64-hex "
                       "bundle_sha256 and a lane",
                       path);
    return ok;
}

static FILE *dlr_regular_stream(const char *path)
{
    int fd = dlr_open_regular(path, O_RDONLY);
    FILE *f = fd >= 0 ? fdopen(fd, "rb") : NULL;
    if (fd >= 0 && !f)
        (void)close(fd);
    return f;
}

/* The bundle's prerequisites from its header ("-<sha> <subject>" lines
 * before the blank line that ends it): how many, and the first. A chunk
 * that continues an overlong line is never a header line. */
bool zcl_dlr_offer_prereq(const char *bundle, char out[48], int *count)
{
    char line[512];
    FILE *f = dlr_regular_stream(bundle);
    bool ok = f != NULL;
    bool bol = true;
    *count = 0;
    out[0] = '\0';
    while (ok && fgets(line, sizeof(line), f)) {
        if (bol && line[0] == '\n')
            break;
        if (bol && line[0] == '-' && ++*count == 1) {
            int n = snprintf(out, 48, "%.40s", line + 1);
            ok = n >= 0 && n < 48;
        }
        bol = strchr(line, '\n') != NULL;
    }
    if (f) {
        ok = !ferror(f) && ok;
        ok = fclose(f) == 0 && ok;
    }
    return ok;
}

/* The bundle against the offer: sha256, git's own verify, one head equal to
 * the commit, one prerequisite equal to the base. */
static bool dlr_offer_bundle(struct dlr_offer *o,
                             struct zcl_command_reply *reply)
{
    char hex[SHA256_OUTPUT_SIZE * 2 + 1];
    int count = 0;
    int fd = dlr_open_regular(o->r.bundle, O_RDONLY);
    if (fd < 0 || close(fd) != 0 ||
        !zcl_dlr_file_sha256(o->r.bundle, hex) ||
        !dlr_ct_text(hex, o->bsha, 64))
        dlr_offer_fail(o->leaf, reply, "OFFER_SHA_MISMATCH", "sha256",
                       "the bundle's sha256 is not the one the offer names",
                       o->r.bundle);
    else if (!zcl_dlr_bundle_verify_ok(&o->r))
        dlr_offer_fail(o->leaf, reply, "OFFER_BAD_BUNDLE", "verify",
                       "git bundle verify refused the bundle in this "
                       "checkout",
                       o->r.bundle);
    else if (!zcl_dlr_head_parse(&o->r) ||
             !dlr_ct_text(o->r.sha, o->commit, 40))
        dlr_offer_fail(o->leaf, reply, "OFFER_HEAD_MISMATCH", "heads",
                       "the bundle must carry exactly one head, and it must "
                       "be the offered commit",
                       o->commit);
    else if (!zcl_dlr_offer_prereq(o->r.bundle, o->prereq, &count) ||
             count != 1 || !dlr_ct_text(o->prereq, o->base, 40))
        dlr_offer_fail(o->leaf, reply, "OFFER_BASE_MISMATCH", "base",
                       "the bundle must have exactly one prerequisite, and "
                       "it must be the offered base",
                       o->base);
    else
        return true;
    return false;
}

/* The repository the bundle is verified in: --repo (absolute, inside a
 * checkout) or the checkout above the current directory. */
static bool dlr_offer_root(const struct zcl_command_request *req,
                           struct dlr_offer *o,
                           struct zcl_command_reply *reply)
{
    const char *dir = zcl_dlr_str(req, "repo");
    bool ok = dir ? dir[0] == '/' && zcl_dlr_arg_ok(dir, true) &&
                        zcl_devagent_checkout_root(dir, o->r.root,
                                                   sizeof(o->r.root))
                  : zcl_devagent_checkout_root(NULL, o->r.root,
                                               sizeof(o->r.root));
    if (!ok)
        dlr_offer_fail(o->leaf, reply, "OFFER_BAD_REPO", "repo",
                       "--repo must be the absolute path of a checkout; "
                       "without it the checkout above the current directory "
                       "is used",
                       dir ? dir : "no checkout root above the cwd");
    return ok;
}

#define DLR_CHECK_LEAF "dev.land.check_offer"
#define DLR_ATTEST_LEAF "dev.land.attest_offer"
#define DLR_VERIFY_LEAF "dev.land.verify_offer_receipt"
#define DLR_REVERIFY_LEAF "dev.land.reverify_offer"

static void dlr_offer_ok(const struct dlr_offer *o,
                         struct zcl_command_reply *reply)
{
    (void)json_push_kv_str(&reply->data, "leaf", o->leaf);
    (void)json_push_kv_str(&reply->data, "commit", o->commit);
    (void)json_push_kv_str(&reply->data, "base", o->base);
    (void)json_push_kv_str(&reply->data, "bundle_sha256", o->bsha);
    (void)json_push_kv_str(&reply->data, "verdict", "ok");
}

static bool dlr_offer_grant_fields(const struct zcl_contrib_grant *grant,
                                   struct json_value *data)
{
    return json_push_kv_str(data, "license_grant", "verified") &&
           json_push_kv_str(data, "license_grant_sha256", grant->grant_sha256) &&
           json_push_kv_str(data, "contributor_name", grant->name) &&
           json_push_kv_str(data, "contributor_email", grant->email) &&
           json_push_kv_str(data, "contributor_pubkey", grant->pubkey) &&
           json_push_kv_str(data, "license", "Apache-2.0") &&
           json_push_kv_str(data, "dco_version", "1.1") &&
           json_push_kv_bool(data, "irrevocable", true);
}

static bool dlr_offer_grant(const struct dlr_offer *o, struct zcl_command_reply *reply)
{
    char path[DLR_PATH + 16] = "";
    struct zcl_contrib_grant grant;
    const char *why = "GRANT_BAD_PATH";
    if ((size_t)snprintf(path, sizeof(path), "%s.grant.json", o->r.bundle) < sizeof(path))
        why = zcl_contrib_grant_read(path, &grant, NULL, NULL);
    if (!why) {
        if (dlr_offer_grant_fields(&grant, &reply->data))
            return true;
        why = "cannot report verified grant";
    } else if (strcmp(why, "GRANT_NOT_FOUND") == 0) {
        if (json_push_kv_str(&reply->data, "license_grant", "missing"))
            return true;
        why = "cannot report missing grant";
    }
    dlr_offer_fail(o->leaf, reply, "OFFER_BAD_LICENSE_GRANT", "grant", why, path);
    return false;
}

/* The bundle path, then the bundle checks against the manifest in o. */
static bool dlr_offer_run(struct dlr_offer *o, const char *bundle,
                          struct zcl_command_reply *reply)
{
    if (!zcl_dlr_bundle_abs(bundle, o->r.bundle, sizeof(o->r.bundle))) {
        dlr_offer_fail(o->leaf, reply, "OFFER_BAD_BUNDLE", "verify",
                       "bundle is not a usable path", bundle);
        return false;
    }
    return dlr_offer_bundle(o, reply);
}

/* Reads the manifest and runs every check (check_offer and attest_offer
 * share this). NULL, with the refusal in reply, when any of them fails. */
static struct dlr_offer *dlr_offer_checked(const struct zcl_command_request *req,
                                           struct zcl_command_reply *reply,
                                           const char *leaf)
{
    struct dlr_offer *o;
    const char *bundle = zcl_dlr_str(req, "bundle");
    const char *offer = zcl_dlr_str(req, "offer");
    const struct json_value *inline_offer = json_get(req ? req->input : NULL, "offer");
    bool check = strcmp(leaf, DLR_CHECK_LEAF) == 0;
    bool structured = check && inline_offer &&
                      inline_offer->type == JSON_OBJ;
    bool ok;
    if (!bundle || (!offer && !structured)) {
        dlr_offer_fail(leaf, reply, "OFFER_BAD_ARGUMENT", "input",
                       check ? "bundle must name a file and offer must be a manifest path or object"
                             : "bundle and offer must each name a file",
                       "input.bundle or input.offer missing");
        return NULL;
    }
    o = zcl_reply_alloc(reply, sizeof(*o), "dev_land_remote.offer");
    if (!o) {
        dlr_offer_fail(leaf, reply, "OFFER_NO_MEMORY", "input", "cannot allocate offer state", "memory");
        return NULL;
    }
    o->leaf = leaf;
    if (structured) {
        ok = json_write(inline_offer, NULL, 0) < DLR_OFFER_MAX &&
             dlr_offer_fields(inline_offer, o);
        if (!ok)
            dlr_offer_fail(leaf, reply, "OFFER_BAD_MANIFEST", "manifest",
                           "offer must be a bounded zcl.dev_land_offer.v1 object with valid commit, base, bundle_sha256 and lane",
                           "input.offer");
    } else {
        ok = dlr_offer_read(offer, o, reply);
    }
    ok = ok && dlr_offer_root(req, o, reply);
    if (!ok || !dlr_offer_run(o, bundle, reply))
        return NULL;
    return o;
}

/* check_offer's checks for a caller that already holds the checkout (the
 * receiver, before it admits a bundle); refusals land in reply under leaf. */
bool zcl_dlr_check_offer_at(const char *root, const char *bundle,
                            const char *offer, const char *leaf,
                            struct zcl_command_reply *reply)
{
    struct dlr_offer *o = zcl_reply_alloc(reply, sizeof(*o), "dev_land_remote.offer");
    if (!o) {
        dlr_offer_fail(leaf, reply, "OFFER_NO_MEMORY", "input", "cannot allocate offer state", "memory");
        return false;
    }
    if ((size_t)snprintf(o->r.root, sizeof(o->r.root), "%s", root) >= sizeof(o->r.root)) {
        dlr_offer_fail(leaf, reply, "OFFER_BAD_REPO", "repo", "checkout path exceeds its bound", root);
        return false;
    }
    o->leaf = leaf;
    return dlr_offer_read(offer, o, reply) &&
           dlr_offer_run(o, bundle, reply) && dlr_offer_grant(o, reply);
}

/* Read-only: nothing is queued, fetched or written, and no worktree is
 * touched; every check is on bytes already on disk. */
static void dlr_check_offer(const struct zcl_command_request *req,
                            struct zcl_command_reply *reply)
{
    struct dlr_offer *o = dlr_offer_checked(req, reply, DLR_CHECK_LEAF);
    if (o && dlr_offer_grant(o, reply))
        dlr_offer_ok(o, reply);
}

/* ── offer receipts ────────────────────────────────────────────────────── */

#define DLR_RECEIPT_SCHEMA "zcl.dev_land_offer_receipt.v1"
#define DLR_RECEIPT_CHECKS "bundle_sha256,bundle_verify,head,base"
#define DLR_RECEIPT_CHECKS_CX DLR_RECEIPT_CHECKS ",cx_check"
#define DLR_RECEIPT_CHECKS_VERIFY DLR_RECEIPT_CHECKS ",agent_verify"
#define DLR_RECEIPT_CHECKS_GATE DLR_RECEIPT_CHECKS ",lint,agent_verify"

/* The checks string a pass of `check` signs and a counted receipt carries. */
static const char *dlr_checks_for(enum zcl_dlr_check check)
{
    if (check == ZCL_DLR_CHECK_GATE)
        return DLR_RECEIPT_CHECKS_GATE;
    return check == ZCL_DLR_CHECK_VERIFY ? DLR_RECEIPT_CHECKS_VERIFY
                                         : DLR_RECEIPT_CHECKS_CX;
}

/* One of the v1 checks lists a receipt may carry. */
static bool dlr_checks_known(const char *checks)
{
    return strcmp(checks, DLR_RECEIPT_CHECKS) == 0 ||
           strcmp(checks, DLR_RECEIPT_CHECKS_CX) == 0 ||
           strcmp(checks, DLR_RECEIPT_CHECKS_VERIFY) == 0 ||
           strcmp(checks, DLR_RECEIPT_CHECKS_GATE) == 0;
}
#define DLR_RECEIPT_VERDICT "ok"

/* Hex fields as written; pub and sigb are signer and sig decoded (verify). */
struct dlr_receipt {
    char commit[48], base[48], bsha[80], checks[64], verdict[16];
    char signer[ZCL_DEV_PROOF_SIGNER_PUBKEY_HEX], sig[129];
    uint8_t pub[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    uint8_t sigb[ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES];
};

/* The one signed message: the schema as the domain separator, then the five
 * fields in this fixed order, each followed by a newline. */
[[maybe_unused]] static size_t dlr_receipt_msg(const struct dlr_receipt *t,
                                               char *out, size_t cap)
{
    int n = snprintf(out, cap, DLR_RECEIPT_SCHEMA "\n%s\n%s\n%s\n%s\n%s\n",
                     t->commit, t->base, t->bsha, t->checks, t->verdict);
    return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}

/* Signs t's message with this box's key; fills t->signer and t->sig. The
 * signer links only into the dev binary and tests, as in native_dev_land.c's
 * dl_publication_sign(); the release binary refuses with a reason. */
static bool dlr_receipt_sign(struct dlr_receipt *t, const char **why)
{
#if !defined(ZCL_DEV_BUILD) && !defined(ZCL_TESTING)
    (void)t;
    *why = "receipt signing requires the dev binary (make dev-bin)";
    return false; // raw-return-ok:the caller reports why as OFFER_RECEIPT_FAILED
#else
    char msg[512];
    size_t n = dlr_receipt_msg(t, msg, sizeof(msg));
    uint8_t pub[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    uint8_t sig[ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES];
    if (n == 0 || !zcl_dev_proof_signer_sign((const uint8_t *)msg, n, pub, sig,
                                             why))
        return false;
    zcl_hex_encode(pub, sizeof(pub), t->signer);
    zcl_hex_encode(sig, sizeof(sig), t->sig);
    return true;
#endif
}

static void dlr_attest_fail(const char *leaf, struct zcl_command_reply *reply,
                            const char *code,
                            const char *msg, const char *evidence)
{
    zcl_dlr_fail(reply, leaf, code, "receipt", msg, evidence);
}

static int dlr_receipt_temp(const char *path, char *tmp, size_t cap)
{
    for (unsigned attempt = 0; attempt < 32; attempt++) {
        struct stat st;
        int w = snprintf(tmp, cap, "%s.tmp.%ld.%u", path, (long)getpid(),
                         attempt);
        int fd;
        if (w < 0 || (size_t)w >= cap)
            return -1;
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW |
                         O_NONBLOCK,
                  0600);
        if (fd >= 0 && (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))) {
            (void)close(fd);
            (void)unlink(tmp);
            return -1;
        }
        if (fd >= 0 || errno != EEXIST)
            return fd;
    }
    return -1;
}

static bool dlr_receipt_flush(int fd, const char *body, size_t n)
{
    size_t off = 0;
    bool ok;
    while (off < n) {
        ssize_t put = write(fd, body + off, n - off);
        if (put > 0)
            off += (size_t)put;
        else if (put == 0 || errno != EINTR)
            break;
    }
    #if defined(_WIN32)
    ok = off == n;
#else
    ok = off == n && fsync(fd) == 0;
#endif
    return close(fd) == 0 && ok;
}

static bool dlr_receipt_sync_parent(const char *path)
{
#if defined(_WIN32)
    (void)path;
    return true;
#else
    char dir[DLR_PATH + 1];
    char *slash;
    int fd;
    bool ok;
    if (snprintf(dir, sizeof(dir), "%s", path) >= (int)sizeof(dir))
        return false;
    slash = strrchr(dir, '/');
    if (!slash)
        return false;
    *slash = '\0';
    fd = open(dir[0] ? dir : "/", O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    if (fd < 0)
        return false;
    ok = fsync(fd) == 0;
    return close(fd) == 0 && ok;
#endif
}

static bool dlr_receipt_write_new(const struct json_value *doc, const char *path)
{
    char body[1024], tmp[DLR_PATH + 64];
    size_t n = json_write(doc, body, sizeof(body) - 1);
    bool ok = n > 0 && n < sizeof(body) - 1;
    int fd;
    if (!ok)
        return false;
    body[n++] = '\n';
    fd = dlr_receipt_temp(path, tmp, sizeof(tmp));
    ok = fd >= 0 && dlr_receipt_flush(fd, body, n);
    #if defined(_WIN32)
    ok = ok && rename(tmp, path) == 0;
#else
    ok = ok && link(tmp, path) == 0;
#endif
    ok = ok && dlr_receipt_sync_parent(path);
    if (fd >= 0)
        ok = unlink(tmp) == 0 && ok;
    return ok;
}

/* The receipt of a bundle that passed every check, signed and written to a
 * path that did not exist. */
static void dlr_attest_write(const struct dlr_offer *o, const char *path,
                             const char *checks,
                             struct zcl_command_reply *reply)
{
    struct dlr_receipt t;
    struct json_value doc;
    const char *why = NULL;
    bool ok;
    memset(&t, 0, sizeof(t));
    (void)snprintf(t.commit, sizeof(t.commit), "%s", o->commit);
    (void)snprintf(t.base, sizeof(t.base), "%s", o->base);
    (void)snprintf(t.bsha, sizeof(t.bsha), "%s", o->bsha);
    (void)snprintf(t.checks, sizeof(t.checks), "%s", checks);
    (void)snprintf(t.verdict, sizeof(t.verdict), "%s", DLR_RECEIPT_VERDICT);
    if (!dlr_receipt_sign(&t, &why)) {
        dlr_attest_fail(o->leaf, reply, "OFFER_RECEIPT_FAILED",
                        "this box's signing key could not sign the receipt",
                        why ? why : "signer_arguments_invalid");
        return;
    }
    json_init(&doc);
    json_set_object(&doc);
    ok = json_push_kv_str(&doc, "schema", DLR_RECEIPT_SCHEMA) &&
         json_push_kv_str(&doc, "commit", t.commit) &&
         json_push_kv_str(&doc, "base", t.base) &&
         json_push_kv_str(&doc, "bundle_sha256", t.bsha) &&
         json_push_kv_str(&doc, "checks", t.checks) &&
         json_push_kv_str(&doc, "verdict", t.verdict) &&
         json_push_kv_str(&doc, "signer", t.signer) &&
         json_push_kv_str(&doc, "signature", t.sig) &&
         dlr_receipt_write_new(&doc, path);
    json_free(&doc);
    if (!ok) {
        dlr_attest_fail(o->leaf, reply, "OFFER_RECEIPT_FAILED",
                        "cannot write the receipt", path);
        return;
    }
    dlr_offer_ok(o, reply);
    (void)json_push_kv_str(&reply->data, "receipt", path);
    (void)json_push_kv_str(&reply->data, "signer", t.signer);
}

/* Runs exactly the check_offer checks; only a pass writes a receipt. */
static void dlr_attest_offer(const struct zcl_command_request *req,
                             struct zcl_command_reply *reply)
{
    struct dlr_offer *o;
    const char *out = zcl_dlr_str(req, "receipt_out");
    if (!out || !platform_path_is_absolute(out)) {
        dlr_offer_fail(DLR_ATTEST_LEAF, reply, "OFFER_BAD_ARGUMENT", "input",
                       "receipt_out must be an absolute path",
                       out ? out : "input.receipt_out missing");
        return;
    }
    o = dlr_offer_checked(req, reply, DLR_ATTEST_LEAF);
    if (!o)
        return;
    if (zcl_dlr_exists(out))
        dlr_attest_fail(DLR_ATTEST_LEAF, reply, "OFFER_RECEIPT_EXISTS",
                        "receipt_out already exists; it is never replaced",
                        out);
    else
        dlr_attest_write(o, out, DLR_RECEIPT_CHECKS, reply);
}

static void dlr_verify_fail(struct zcl_command_reply *reply, const char *code,
                            const char *msg, const char *evidence)
{
    zcl_dlr_fail(reply, DLR_VERIFY_LEAF, code, "receipt", msg, evidence);
}

/* The receipt's fields: right schema, 40/64-hex ids, the v1 checks list, an
 * ok verdict, and signer and signature as lowercase hex of the right size. */
static bool dlr_receipt_strs(const struct json_value *doc,
                             struct dlr_receipt *t)
{
    char schema[48];
    return dlr_offer_str(doc, "schema", schema, sizeof(schema)) &&
           strcmp(schema, DLR_RECEIPT_SCHEMA) == 0 &&
           dlr_offer_str(doc, "commit", t->commit, sizeof(t->commit)) &&
           dlr_offer_str(doc, "base", t->base, sizeof(t->base)) &&
           dlr_offer_str(doc, "bundle_sha256", t->bsha, sizeof(t->bsha)) &&
           dlr_offer_str(doc, "checks", t->checks, sizeof(t->checks)) &&
           dlr_offer_str(doc, "verdict", t->verdict, sizeof(t->verdict)) &&
           dlr_offer_str(doc, "signer", t->signer, sizeof(t->signer)) &&
           dlr_offer_str(doc, "signature", t->sig, sizeof(t->sig));
}

static bool dlr_receipt_fields(const struct json_value *doc,
                               struct dlr_receipt *t)
{
    return dlr_receipt_strs(doc, t) && dlr_hex_n(t->commit, 40) &&
           dlr_hex_n(t->base, 40) && dlr_hex_n(t->bsha, 64) &&
           dlr_checks_known(t->checks) &&
           strcmp(t->verdict, DLR_RECEIPT_VERDICT) == 0 &&
           zcl_hex_decode_lower(t->signer, t->pub, sizeof(t->pub)) &&
           zcl_hex_decode_lower(t->sig, t->sigb, sizeof(t->sigb));
}

static bool dlr_receipt_read(const char *path, struct dlr_receipt *t,
                             struct zcl_command_reply *reply)
{
    struct json_value doc;
    bool ok;
    memset(t, 0, sizeof(*t));
    ok = dlr_json_read_file(path, &doc) && dlr_receipt_fields(&doc, t);
    json_free(&doc);
    if (!ok) {
        memset(t, 0, sizeof(*t));
        dlr_verify_fail(reply, "OFFER_RECEIPT_BAD",
                        "not a zcl.dev_land_offer_receipt.v1 object with the "
                        "v1 checks, verdict ok and hex signer and signature",
                        path);
    }
    return ok;
}

/* The signature through the box's signer: its own key, or one on its
 * signers.allow list. */
static bool dlr_receipt_verify(const struct dlr_receipt *t,
                               struct zcl_command_reply *reply)
{
#if !defined(ZCL_DEV_BUILD) && !defined(ZCL_TESTING)
    dlr_verify_fail(reply, "DEV_BUILD_REQUIRED",
                    "receipt verification reads this box's signer key and "
                    "signers.allow list, which only the dev binary carries",
                    t->signer);
    return false;
#else
    char msg[512];
    size_t n = dlr_receipt_msg(t, msg, sizeof(msg));
    const char *why = NULL;
    if (n > 0 && zcl_dev_proof_signer_verify((const uint8_t *)msg, n, t->pub,
                                             t->sigb, &why))
        return true;
    if (why && strcmp(why, ZCL_DEV_PROOF_SIGNER_WHY_SIGNER_UNKNOWN) == 0)
        dlr_verify_fail(reply, "RECEIPT_SIGNER_UNKNOWN",
                        "the signer is not this box's key and not on its "
                        "signers.allow list",
                        t->signer);
    else
        dlr_verify_fail(reply, "RECEIPT_SIGNATURE_INVALID",
                        "the signature does not verify over the receipt "
                        "fields",
                        why ? why : "signature_invalid");
    return false;
#endif
}

/* --offer: the receipt must be about this offer's commit, base and sha. */
static bool dlr_receipt_matches(const struct dlr_receipt *t,
                                const struct dlr_offer *o, const char *offer,
                                struct zcl_command_reply *reply)
{
    if (!dlr_ct_text(o->commit, t->commit, 40) ||
        !dlr_ct_text(o->base, t->base, 40) ||
        !dlr_ct_text(o->bsha, t->bsha, 64)) {
        dlr_verify_fail(reply, "RECEIPT_OFFER_MISMATCH",
                        "the receipt names another commit, base or bundle "
                        "sha256 than the offer",
                        offer);
        return false;
    }
    return true;
}

static bool dlr_receipt_matches_path(const struct dlr_receipt *t,
                                     const char *offer,
                                     struct zcl_command_reply *reply)
{
    struct dlr_offer *o = zcl_reply_alloc(reply, sizeof(*o), "dev_land_remote.offer");
    if (!o) {
        dlr_verify_fail(reply, "OFFER_NO_MEMORY", "cannot allocate offer state", "memory");
        return false;
    }
    o->leaf = DLR_VERIFY_LEAF;
    return dlr_offer_read(offer, o, reply) &&
           dlr_receipt_matches(t, o, offer, reply);
}

/* Read-only: parses, rebuilds the signed message and verifies it. */
static void dlr_verify_offer_receipt(const struct zcl_command_request *req,
                                     struct zcl_command_reply *reply)
{
    struct dlr_receipt t;
    const char *path = zcl_dlr_str(req, "receipt");
    const char *offer = zcl_dlr_str(req, "offer");
    if (!path) {
        dlr_verify_fail(reply, "OFFER_BAD_ARGUMENT", "receipt must name a file",
                        "input.receipt missing");
        return;
    }
    if (!dlr_receipt_read(path, &t, reply) || !dlr_receipt_verify(&t, reply) ||
        (offer && !dlr_receipt_matches_path(&t, offer, reply))) {
        memset(&t, 0, sizeof(t));
        return;
    }
    (void)json_push_kv_str(&reply->data, "leaf", DLR_VERIFY_LEAF);
    (void)json_push_kv_str(&reply->data, "commit", t.commit);
    (void)json_push_kv_str(&reply->data, "base", t.base);
    (void)json_push_kv_str(&reply->data, "signer", t.signer);
    (void)json_push_kv_str(&reply->data, "verdict", t.verdict);
    (void)json_push_kv_str(&reply->data, "checks", t.checks);
}

/* ── qualify_offer ─────────────────────────────────────────────────────── */

#define DLR_QUALIFY_LEAF "dev.land.qualify_offer"
#define DLR_QUAL_LIST_MAX 8192u

struct dlr_qctx {
    struct dlr_qual *q;
    struct zcl_command_reply *reply;
    const struct dlr_offer *offer;
    const char *offer_path;
    const char *want; /* the checks string a counted receipt carries */
    uint8_t own[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    bool own_present;
};

static bool dlr_qual_refuse(struct dlr_qctx *x, const char *code,
                            const char *msg, const char *evidence)
{
    (void)snprintf(x->q->code, sizeof(x->q->code), "%s", code);
    zcl_dlr_fail(x->reply, DLR_QUALIFY_LEAF, code, "qualify", msg, evidence);
    return false;
}

/* A receipt that does not count is skipped and remembered, never fatal. */
static void dlr_qual_reject(struct dlr_qctx *x, const char *path,
                            const char *code)
{
    struct dlr_qual *q = x->q;
    if (q->rejected >= DLR_QUAL_RECEIPTS_MAX)
        return;
    (void)snprintf(q->rej[q->rejected].path, sizeof(q->rej[0].path), "%s",
                   path);
    (void)snprintf(q->rej[q->rejected].code, sizeof(q->rej[0].code), "%s",
                   code);
    q->rejected++;
}

void zcl_dlr_push_rejected(struct zcl_command_reply *reply,
                           const struct dlr_qual *q)
{
    struct json_value list, one;
    json_init(&list);
    json_set_array(&list);
    for (int i = 0; i < q->rejected; i++) {
        json_init(&one);
        json_set_object(&one);
        (void)json_push_kv_str(&one, "receipt", q->rej[i].path);
        (void)json_push_kv_str(&one, "code", q->rej[i].code);
        (void)json_push_back(&list, &one);
        json_free(&one);
    }
    (void)json_push_kv(&reply->data, "rejected", &list);
    json_free(&list);
}

void zcl_dlr_rejected_text(const struct dlr_qual *q, char *out, size_t cap)
{
    size_t n = 0;
    if (cap == 0)
        return;
    out[0] = '\0';
    if (q->rejected == 0)
        return;
    n = (size_t)snprintf(out, cap, "rejected=%d:", q->rejected);
    for (int i = 0; i < q->rejected && n < cap; i++) {
        const char *slash = strrchr(q->rej[i].path, '/');
        int w = snprintf(out + n, cap - n, "%s %s %s", i ? ";" : "",
                         slash ? slash + 1 : q->rej[i].path, q->rej[i].code);
        if (w < 0)
            break;
        n += (size_t)w;
    }
}

/* One receipt through verify_offer_receipt's checks against the offer; a
 * failed check keeps that check's code, recorded with the receipt's path. */
static bool dlr_qual_verified(struct dlr_qctx *x, const char *path,
                              struct dlr_receipt *t)
{
    struct zcl_command_reply tmp;
    bool ok;
    zcl_command_reply_init(&tmp, "zcl.land.v1");
    ok = dlr_receipt_read(path, t, &tmp) && dlr_receipt_verify(t, &tmp) &&
         dlr_receipt_matches(t, x->offer, x->offer_path, &tmp);
    if (!ok) {
        memset(t, 0, sizeof(*t));
        dlr_qual_reject(x, path, tmp.error.code);
    }
    zcl_command_reply_free(&tmp);
    return ok;
}

/* A verified receipt counts once per signer, and only as a reverify one from
 * a signer that is not this box's own key; any other is rejected. */
static void dlr_qual_count(struct dlr_qctx *x, const char *path,
                           const struct dlr_receipt *t)
{
    struct dlr_qual *q = x->q;
    int i;
    if (strcmp(t->checks, x->want) != 0) {
        dlr_qual_reject(x, path, "QUALIFY_NOT_REVERIFIED");
        return;
    }
    if (x->own_present && zcl_dev_proof_ct_equal(t->pub, x->own, sizeof(x->own))) {
        dlr_qual_reject(x, path, "QUALIFY_SIGNER_NOT_DISTINCT");
        return;
    }
    for (i = 0; i < q->qualified; i++) {
        if (dlr_ct_text(q->signers[i], t->signer, 64)) {
            q->duplicates++;
            return;
        }
    }
    (void)snprintf(q->signers[q->qualified++], sizeof(q->signers[0]), "%s",
                   t->signer);
    (void)snprintf(q->commit, sizeof(q->commit), "%s", t->commit);
    (void)snprintf(q->base, sizeof(q->base), "%s", t->base);
}

/* The comma list, one receipt at a time. Only a malformed list refuses the
 * whole call; a receipt that fails a check is skipped. */
static bool dlr_qual_each(struct dlr_qctx *x, const char *list)
{
    char buf[DLR_QUAL_LIST_MAX], *p = buf, *end;
    int seen = 0;
    if (snprintf(buf, sizeof(buf), "%s", list) >= (int)sizeof(buf))
        return dlr_qual_refuse(x, "QUALIFY_BAD_ARGUMENT",
                               "receipts is too long", "input.receipts");
    for (;;) {
        struct dlr_receipt t;
        end = strchr(p, ',');
        if (end)
            *end = '\0';
        if (!platform_path_is_absolute(p) || ++seen > DLR_QUAL_RECEIPTS_MAX)
            return dlr_qual_refuse(x, "QUALIFY_BAD_ARGUMENT",
                                   "receipts are 1 to 32 absolute paths "
                                   "separated by commas",
                                   p);
        if (dlr_qual_verified(x, p, &t))
            dlr_qual_count(x, p, &t);
        if (!end)
            return true;
        p = end + 1;
    }
}

static const char *dlr_qual_want(enum zcl_dlr_check check)
{
    return dlr_checks_for(check);
}

/* Counts the distinct re-verified signers behind the offer; true when at
 * least `require` of them. Every refusal is in reply and q->code. */
bool zcl_dlr_qualify_for(const char *offer, const char *receipts, int require,
                         enum zcl_dlr_check check, struct dlr_qual *q,
                         struct zcl_command_reply *reply)
{
    struct dlr_offer snapshot = {.leaf = DLR_QUALIFY_LEAF};
    struct dlr_qctx x = {.q = q, .reply = reply, .offer = &snapshot,
                         .offer_path = offer, .want = dlr_qual_want(check)};
    const char *why = NULL;
    char ev[256], rej[200];
    memset(q, 0, sizeof(*q));
    q->required = require;
    if (!offer || !platform_path_is_absolute(offer) || !receipts ||
        require < 1 || require > 16)
        return dlr_qual_refuse(&x, "QUALIFY_BAD_ARGUMENT",
                               "offer is an absolute path, receipts a "
                               "comma list of absolute paths, require 1..16",
                               "input.offer, input.receipts or input.require");
    if (!dlr_offer_read(offer, &snapshot, reply))
        return false;
#if !defined(ZCL_DEV_BUILD) && !defined(ZCL_TESTING)
    (void)why;
    return dlr_qual_refuse(&x, "DEV_BUILD_REQUIRED",
                           "qualify_offer reads this box's signer key, which "
                           "only the dev binary carries",
                           "make dev-bin");
#else
    if (!zcl_dev_proof_signer_public(x.own, &x.own_present, &why))
        return dlr_qual_refuse(&x, "QUALIFY_SIGNER_KEY_UNREADABLE",
                               "this box's signer key cannot be read; it is "
                               "created by this box's first signature "
                               "(dev land attest_offer or a proof), so sign "
                               "once here first",
                               why ? why : "signer_key_unreadable");
#endif
    if (!dlr_qual_each(&x, receipts))
        return false;
    if (q->qualified >= require)
        return true;
    zcl_dlr_rejected_text(q, rej, sizeof(rej));
    (void)snprintf(ev, sizeof(ev), "qualified=%d required=%d duplicates=%d%s%s",
                   q->qualified, require, q->duplicates, rej[0] ? " " : "",
                   rej);
    (void)dlr_qual_refuse(&x, "QUALIFY_SHORT",
                          q->rejected > 0
                              ? "fewer distinct re-verified signers than "
                                "required; the rejected receipts and their "
                                "codes are in the evidence and data.rejected"
                              : "fewer distinct re-verified signers than "
                                "required",
                          ev);
    zcl_dlr_push_rejected(reply, q);
    return false;
}

bool zcl_dlr_qualify(const char *offer, const char *receipts, int require,
                     struct dlr_qual *q, struct zcl_command_reply *reply)
{
    return zcl_dlr_qualify_for(offer, receipts, require, ZCL_DLR_CHECK_CX, q,
                              reply);
}

/* Read-only: the receipts are checked, nothing is written. */
static void dlr_qualify_offer(const struct zcl_command_request *req,
                              struct zcl_command_reply *reply)
{
    enum zcl_dlr_check check = ZCL_DLR_CHECK_CX;
    struct dlr_qual q;
    struct json_value list, one;
    const struct json_value *rq = req->input ? json_get(req->input, "require")
                                             : NULL;
    int require = rq && rq->type == JSON_INT ? (int)json_get_int(rq) : 1;
    if (rq && rq->type != JSON_INT)
        require = 0;
    if (!zcl_dlr_check_arg(req, DLR_QUALIFY_LEAF, "QUALIFY_BAD_ARGUMENT",
                           &check, reply))
        return;
    if (!zcl_dlr_qualify_for(zcl_dlr_str(req, "offer"),
                             zcl_dlr_str(req, "receipts"), require, check, &q,
                             reply))
        return;
    json_init(&list);
    json_set_array(&list);
    for (int i = 0; i < q.qualified; i++) {
        json_init(&one);
        json_set_str(&one, q.signers[i]);
        (void)json_push_back(&list, &one);
        json_free(&one);
    }
    (void)json_push_kv_str(&reply->data, "leaf", DLR_QUALIFY_LEAF);
    (void)json_push_kv_str(&reply->data, "commit", q.commit);
    (void)json_push_kv_str(&reply->data, "base", q.base);
    (void)json_push_kv_int(&reply->data, "required", q.required);
    (void)json_push_kv_int(&reply->data, "qualified", q.qualified);
    (void)json_push_kv(&reply->data, "signers", &list);
    (void)json_push_kv_int(&reply->data, "duplicates", q.duplicates);
    (void)json_push_kv_str(&reply->data, "verdict", "ready");
    zcl_dlr_push_rejected(reply, &q);
    json_free(&list);
}

/* ── reverify_offer ────────────────────────────────────────────────────── */

#define DLR_CX_MS (30 * 60 * 1000)
#define DLR_BASELINE "tools/lint/cyclomatic_complexity_baseline.txt"
#define DLR_FUNCS_MAX 1024u

/* One re-verification: the scratch worktree, the temporary ref and the unit
 * (the one changed .c and the functions whose baseline rows are deleted). */
struct dlr_rv {
    struct dlr_offer *o;
    char tmpdir[PLATFORM_TEMP_PATH_MAX];
    char wt[PLATFORM_TEMP_PATH_MAX + 8];
    char ref[64];
    char file[256];
    char funcs[DLR_FUNCS_MAX];
    enum zcl_dlr_check check; /* --check: cx, verify or gate */
    int timeout_s;
};

static bool dlr_rv_fail(struct zcl_command_reply *reply, const char *code,
                        const char *phase, const char *msg,
                        const char *evidence)
{
    zcl_dlr_fail(reply, DLR_REVERIFY_LEAF, code, phase, msg, evidence);
    return false;
}

static int dlr_ogit(const char *dir, const char *const *args, char *out,
                    size_t cap)
{
    return zcl_native_dev_land_git(dir, args, out, cap, DLR_MS);
}

/* The bundle head into refs/z23-reverify/<sha12>, checked to be the commit. */
static bool dlr_rv_fetch(struct dlr_rv *rv, struct zcl_command_reply *reply)
{
    const struct dlr_offer *o = rv->o;
    char spec[512], sink[512];
    const char *fetch[] = {"fetch", "--quiet", o->r.bundle, spec, NULL};
    const char *rp[] = {"rev-parse", "--verify", "--quiet", rv->ref, NULL};
    (void)snprintf(rv->ref, sizeof(rv->ref), "refs/z23-reverify/%.12s",
                   o->commit);
    (void)snprintf(spec, sizeof(spec), "+%s:%s", o->r.ref, rv->ref);
    if (dlr_ogit(o->r.root, fetch, sink, sizeof(sink)) == 0 &&
        dlr_ogit(o->r.root, rp, sink, sizeof(sink)) == 0) {
        sink[strcspn(sink, "\r\n")] = '\0';
        if (dlr_ct_text(sink, o->commit, 40))
            return true;
    }
    return dlr_rv_fail(reply, "REVERIFY_SETUP", "fetch",
                       "could not fetch the bundle head into the temporary "
                       "ref",
                       rv->ref);
}

/* A detached worktree at the offered base under a private temp directory. */
static bool dlr_rv_worktree(struct dlr_rv *rv, struct zcl_command_reply *reply)
{
    const struct dlr_offer *o = rv->o;
    const char *add[] = {"-c",       "core.hooksPath=/dev/null",
                         "worktree", "add",
                         "--quiet",  "--detach",
                         rv->wt,     o->base,
                         NULL};
    char sink[512];
    if (!platform_temp_directory_create("z23-reverify-", rv->tmpdir,
                                        sizeof(rv->tmpdir)) ||
        snprintf(rv->wt, sizeof(rv->wt), "%s/wt", rv->tmpdir) >=
            (int)sizeof(rv->wt) ||
        dlr_ogit(o->r.root, add, sink, sizeof(sink)) != 0)
        return dlr_rv_fail(reply, "REVERIFY_SETUP", "worktree",
                           "could not add a scratch worktree at the offered "
                           "base",
                           o->base);
    return true;
}

/* The offered change as uncommitted edits on its base. */
static bool dlr_rv_apply(struct dlr_rv *rv, struct zcl_command_reply *reply)
{
    const char *cp[] = {"cherry-pick", "--no-commit", rv->o->commit, NULL};
    char sink[1024];
    if (dlr_ogit(rv->wt, cp, sink, sizeof(sink)) == 0)
        return true;
    return dlr_rv_fail(reply, "REVERIFY_APPLY", "apply",
                       "the offered commit does not apply cleanly on its "
                       "base",
                       rv->o->commit);
}

/* One changed path: the baseline is allowed, one .c names the unit, any
 * other path (or a second .c) makes the commit not a split. */
static void dlr_rv_path(struct dlr_rv *rv, const char *p, int *cfiles,
                        bool *other)
{
    size_t n = strlen(p);
    if (n == 0 || strcmp(p, DLR_BASELINE) == 0)
        return;
    if (n > 2 && strcmp(p + n - 2, ".c") == 0 && ++*cfiles == 1 &&
        snprintf(rv->file, sizeof(rv->file), "%s", p) < (int)sizeof(rv->file))
        return;
    *other = true;
}

static bool dlr_rv_not_split(struct zcl_command_reply *reply, const char *what)
{
    return dlr_rv_fail(reply, "REVERIFY_NOT_A_SPLIT", "unit",
                       "the offered commit must change exactly one .c file "
                       "and, optionally, the complexity baseline, and "
                       "delete a baseline row of that file",
                       what);
}

static bool dlr_rv_files(struct dlr_rv *rv, struct zcl_command_reply *reply)
{
    const char *args[] = {"diff", "--cached", "--name-only", "--no-renames",
                          NULL};
    char out[4096];
    int cfiles = 0;
    bool other = false;
    if (dlr_ogit(rv->wt, args, out, sizeof(out)) != 0)
        return dlr_rv_fail(reply, "REVERIFY_SETUP", "unit",
                           "could not list the applied change", rv->wt);
    for (char *p = out; *p;) {
        char *end = p + strcspn(p, "\n");
        bool last = *end == '\0';
        *end = '\0';
        dlr_rv_path(rv, p, &cfiles, &other);
        p = last ? end : end + 1;
    }
    return (cfiles == 1 && !other) ? true
                                   : dlr_rv_not_split(reply, rv->o->commit);
}

/* Appends the function of one "-<file>:<fn>:<M>" row unless the diff also
 * has a "+" row for it (a pin that was lowered, not deleted). */
static bool dlr_rv_row(struct dlr_rv *rv, const char *diff, const char *line,
                       size_t len, size_t *n)
{
    char pre[300], needle[400];
    const char *name, *colon = NULL;
    int w = snprintf(pre, sizeof(pre), "-%s:", rv->file);
    if (w <= 0 || (size_t)w >= sizeof(pre) || len <= (size_t)w ||
        strncmp(line, pre, (size_t)w) != 0)
        return true;
    name = line + w;
    for (const char *c = name; c < line + len; c++)
        if (*c == ':')
            colon = c;
    if (!colon || colon == name)
        return true;
    (void)snprintf(needle, sizeof(needle), "\n+%s:%.*s:", rv->file,
                   (int)(colon - name), name);
    if (strstr(diff, needle))
        return true;
    w = snprintf(rv->funcs + *n, DLR_FUNCS_MAX - *n, "%s%.*s", *n ? "," : "",
                 (int)(colon - name), name);
    if (w < 0 || (size_t)w >= DLR_FUNCS_MAX - *n)
        return false;
    *n += (size_t)w;
    return true;
}

/* The functions whose baseline rows for rv->file the commit deletes. */
static bool dlr_rv_funcs(struct dlr_rv *rv, struct zcl_command_reply *reply)
{
    const char *args[] = {"diff", "--cached", "-U0", "--no-color",
                          "--",   DLR_BASELINE, NULL};
    char out[16384];
    size_t n = 0;
    bool ok = dlr_ogit(rv->wt, args, out, sizeof(out)) == 0;
    rv->funcs[0] = '\0';
    for (const char *p = out; ok && *p;) {
        size_t len = strcspn(p, "\n");
        ok = dlr_rv_row(rv, out, p, len, &n);
        p += len + (p[len] ? 1 : 0);
    }
    if (ok && n > 0)
        return true;
    return dlr_rv_not_split(reply, rv->file);
}

/* dev cx check wants the diff to be the one .c and applies the baseline
 * tighten itself: put the baseline back to the offered base. */
static bool dlr_rv_baseline(struct dlr_rv *rv, struct zcl_command_reply *reply)
{
    const char *args[] = {"checkout", "--quiet", "HEAD", "--", DLR_BASELINE,
                          NULL};
    char sink[512];
    if (dlr_ogit(rv->wt, args, sink, sizeof(sink)) == 0)
        return true;
    return dlr_rv_fail(reply, "REVERIFY_SETUP", "unit",
                       "could not restore the baseline to the offered base",
                       DLR_BASELINE);
}

static bool dlr_copy_file(const char *src, const char *dst)
{
    unsigned char buf[8192];
    size_t n;
    bool ok = true;
    FILE *in = fopen(src, "rb");
    FILE *out = in ? fopen(dst, "wb") : NULL;
    if (!out) {
        if (in)
            (void)fclose(in);
        return false;
    }
    while (ok && (n = fread(buf, 1, sizeof(buf), in)) > 0)
        ok = fwrite(buf, 1, n, out) == n;
    ok = ok && !ferror(in);
    (void)fclose(in);
    return fclose(out) == 0 && ok;
}

/* dev cx check runs the worktree's own build/bin/z23-lint: copy the
 * repository's into the scratch worktree. */
static bool dlr_rv_lint(struct dlr_rv *rv, struct zcl_command_reply *reply)
{
    char src[DLR_PATH + 32], dir[PLATFORM_TEMP_PATH_MAX + 32], dst[sizeof(dir) + 16];
    bool ok = snprintf(src, sizeof(src), "%s/build/bin/z23-lint",
                       rv->o->r.root) < (int)sizeof(src);
    ok = ok && snprintf(dir, sizeof(dir), "%s/build", rv->wt) <
                   (int)sizeof(dir) &&
         platform_private_directory_ensure(dir);
    ok = ok && snprintf(dir, sizeof(dir), "%s/build/bin", rv->wt) <
                   (int)sizeof(dir) &&
         platform_private_directory_ensure(dir);
    ok = ok && snprintf(dst, sizeof(dst), "%s/z23-lint", dir) <
                   (int)sizeof(dst) &&
         dlr_copy_file(src, dst) && chmod(dst, 0755) == 0;
    if (!ok)
        return dlr_rv_fail(reply, "REVERIFY_SETUP", "lint",
                           "could not copy the repository's build/bin/z23-lint "
                           "into the scratch worktree",
                           src);
    return true;
}

/* The program that runs `dev cx check`: this binary; ZCL_TESTING builds may
 * name another with ZCL_LAND_REVERIFY_CX. */
static bool dlr_rv_cx_bin(char *out, size_t cap)
{
#if defined(ZCL_TESTING)
    const char *p = getenv("ZCL_LAND_REVERIFY_CX");
    if (p && p[0])
        return snprintf(out, cap, "%s", p) < (int)cap;
#endif
    return os_proc_exe_path(out, cap);
}

static bool dlr_rv_cx_pass(const struct json_value *doc)
{
    return json_get_bool(json_get(doc, "ok")) &&
           strcmp(json_get_str(json_get(json_get(doc, "data"), "verdict")),
                  "pass") == 0;
}

/* The child's reply as JSON (doc is always json_free'd by the caller). */
static bool dlr_rv_cx_doc(const char *text, struct json_value *doc)
{
    json_init(doc);
    return json_read(doc, text, strlen(text)) && doc->type == JSON_OBJ;
}

static bool dlr_rv_cx(struct dlr_rv *rv, struct zcl_command_reply *reply)
{
    char bin[DLR_PATH], a_wt[sizeof(rv->wt) + 16], a_file[300];
    char a_fn[DLR_FUNCS_MAX + 16], text[16384], ev[700];
    const char *argv[] = {bin,    "dev", "cx", "check", a_wt, a_file, a_fn, NULL};
    struct json_value doc;
    const struct json_value *err;
    bool parsed, pass;
    int rc;
    text[0] = '\0';
    if (!dlr_rv_cx_bin(bin, sizeof(bin)) ||
        snprintf(a_wt, sizeof(a_wt), "--worktree=%s", rv->wt) >=
            (int)sizeof(a_wt) ||
        snprintf(a_file, sizeof(a_file), "--file=%s", rv->file) >=
            (int)sizeof(a_file) ||
        snprintf(a_fn, sizeof(a_fn), "--functions=%s", rv->funcs) >=
            (int)sizeof(a_fn))
        return dlr_rv_fail(reply, "REVERIFY_SETUP", "cx_check",
                           "cannot build the dev cx check command", rv->file);
    rc = zcl_spawn_capture_in_dir_observed(argv, rv->wt, text, sizeof(text),
                                           DLR_CX_MS, NULL);
    parsed = dlr_rv_cx_doc(text, &doc);
    pass = rc == 0 && parsed && dlr_rv_cx_pass(&doc);
    err = parsed ? json_get(&doc, "error") : NULL;
    (void)snprintf(ev, sizeof(ev), "exit=%d code=%.64s detail=%.400s", rc,
                   json_get_str(json_get(err, "code")),
                   parsed ? json_get_str(json_get(err, "evidence"))
                          : "no JSON reply");
    json_free(&doc);
    if (pass)
        return true;
    return dlr_rv_fail(reply, "REVERIFY_CX_FAILED", "cx_check",
                       "dev cx check did not pass on the offered change in a "
                       "scratch worktree",
                       ev);
}

/* A pass: the check_offer reply plus the unit, and a receipt when asked. */
static void dlr_rv_finish(struct dlr_rv *rv, const char *out,
                          struct zcl_command_reply *reply)
{
    const char *checks = dlr_checks_for(rv->check);
    if (out)
        dlr_attest_write(rv->o, out, checks, reply);
    else
        dlr_offer_ok(rv->o, reply);
    if (reply->status != ZCL_COMMAND_STATUS_PASSED)
        return;
    if (rv->check != ZCL_DLR_CHECK_CX) {
        (void)json_push_kv_str(&reply->data, "check",
                               rv->check == ZCL_DLR_CHECK_GATE ? "gate"
                                                               : "verify");
        return;
    }
    (void)json_push_kv_str(&reply->data, "file", rv->file);
    (void)json_push_kv_str(&reply->data, "functions", rv->funcs);
}

/* Removes the scratch worktree and the temporary ref, whatever happened. */
static void dlr_rv_cleanup(const struct dlr_rv *rv)
{
    const char *root = rv->o->r.root;
    const char *rm[] = {"worktree", "remove", "--force", rv->wt, NULL};
    const char *prune[] = {"worktree", "prune", NULL};
    const char *del[] = {"update-ref", "-d", rv->ref, NULL};
    char sink[512];
    if (rv->wt[0]) {
        (void)dlr_ogit(root, rm, sink, sizeof(sink));
        (void)dlr_ogit(root, prune, sink, sizeof(sink));
    }
    if (rv->ref[0])
        (void)dlr_ogit(root, del, sink, sizeof(sink));
    if (rv->tmpdir[0])
        (void)platform_private_directory_remove_empty(rv->tmpdir);
}

/* The split mode: apply uncommitted, name the unit, run dev cx check. */
static bool dlr_rv_cx_chain(struct dlr_rv *rv, struct zcl_command_reply *reply)
{
    return dlr_rv_apply(rv, reply) && dlr_rv_files(rv, reply) &&
           dlr_rv_funcs(rv, reply) && dlr_rv_baseline(rv, reply) &&
           dlr_rv_lint(rv, reply) && dlr_rv_cx(rv, reply);
}

static void dlr_rv_run(struct dlr_rv *rv, const char *out,
                       struct zcl_command_reply *reply)
{
    if (!dlr_rv_fetch(rv, reply) || !dlr_rv_worktree(rv, reply))
        return;
    if (rv->check != ZCL_DLR_CHECK_CX
            ? zcl_dlr_verify_run(rv->wt, rv->o->commit, rv->timeout_s,
                                 rv->check, DLR_REVERIFY_LEAF, reply)
            : dlr_rv_cx_chain(rv, reply))
        dlr_rv_finish(rv, out, reply);
}

/* check_offer's checks, then the offered change rebuilt on its base in a
 * scratch worktree and `dev cx check` re-run on it; with receipt_out a pass
 * is signed like attest_offer's, plus the cx_check check. */
static void dlr_reverify_offer(const struct zcl_command_request *req,
                               struct zcl_command_reply *reply)
{
    const char *out = zcl_dlr_str(req, "receipt_out");
    struct dlr_offer *o;
    struct dlr_rv *rv;
    enum zcl_dlr_check check = ZCL_DLR_CHECK_CX;
    int secs = 0;
    if (out && !platform_path_is_absolute(out)) {
        dlr_offer_fail(DLR_REVERIFY_LEAF, reply, "OFFER_BAD_ARGUMENT", "input",
                       "receipt_out must be an absolute path", out);
        return;
    }
    if (!zcl_dlr_check_arg(req, DLR_REVERIFY_LEAF, "OFFER_BAD_ARGUMENT",
                           &check, reply) ||
        (check != ZCL_DLR_CHECK_CX &&
         !zcl_dlr_timeout_arg(req, DLR_REVERIFY_LEAF, check, &secs, reply)))
        return;
    o = dlr_offer_checked(req, reply, DLR_REVERIFY_LEAF);
    if (!o)
        return;
    if (out && zcl_dlr_exists(out)) {
        dlr_attest_fail(DLR_REVERIFY_LEAF, reply, "OFFER_RECEIPT_EXISTS",
                        "receipt_out already exists; it is never replaced",
                        out);
    } else {
        rv = zcl_reply_alloc(reply, sizeof(*rv), "dev_land_remote.reverify");
        if (!rv) {
            dlr_attest_fail(DLR_REVERIFY_LEAF, reply, "REVERIFY_SETUP", "cannot allocate reverify state", "memory");
            return;
        }
        rv->o = o;
        rv->check = check;
        rv->timeout_s = secs;
        dlr_rv_run(rv, out, reply);
        dlr_rv_cleanup(rv);
    }
}

bool zcl_dlr_offer_dispatch(const char *path,
                            const struct zcl_command_request *req,
                            struct zcl_command_reply *reply)
{
    if (!path)
        return false;
    if (strcmp(path, DLR_CHECK_LEAF) == 0)
        dlr_check_offer(req, reply);
    else if (strcmp(path, DLR_ATTEST_LEAF) == 0)
        dlr_attest_offer(req, reply);
    else if (strcmp(path, DLR_VERIFY_LEAF) == 0)
        dlr_verify_offer_receipt(req, reply);
    else if (strcmp(path, DLR_REVERIFY_LEAF) == 0)
        dlr_reverify_offer(req, reply);
    else if (strcmp(path, DLR_QUALIFY_LEAF) == 0)
        dlr_qualify_offer(req, reply);
    else
        return false;
    return true;
}
