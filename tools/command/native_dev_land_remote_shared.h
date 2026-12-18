/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: the few helpers native_dev_land_remote.c (send, receive) shares
 *          with native_dev_land_offer.c (check_offer, attest_offer,
 *          verify_offer_receipt, reverify_offer).
 */
#ifndef ZCL_NATIVE_DEV_LAND_REMOTE_SHARED_H
#define ZCL_NATIVE_DEV_LAND_REMOTE_SHARED_H

#include <stdbool.h>
#include <stddef.h>

#include "command/native_command.h"
#include "crypto/sha256.h"
#include "factoryproof/factoryproof.h"
#include "json/json.h"

#define DLR_PATH 4096u

/* The receiver supplies the expected commitments, gate, thresholds and pins
 * independently of the offer. Cross-family review is always required. */
enum fproof_result dev_land_offer_verify_fproof_quorum(
    const struct fproof_policy *expected, struct fproof_wire candidate,
    const struct fproof_wire *evidence, size_t count);

/* One bundle being checked or received: the checkout, the bundle, its head. */
struct dlr_recv {
    char root[DLR_PATH];
    char bundle[DLR_PATH];
    char wt[DLR_PATH + 64];
    char sha[80];
    char ref[256];
    char branch[96];
};

/* A non-empty string input, or NULL. */
const char *zcl_dlr_str(const struct zcl_command_request *req, const char *key);
/* A leaf refusal: data.leaf plus the failed reply. */
void zcl_dlr_fail(struct zcl_command_reply *reply, const char *leaf,
                  const char *code, const char *phase, const char *msg,
                  const char *evidence);
bool zcl_dlr_lane_ok(const char *s);
bool zcl_dlr_arg_ok(const char *s, bool bare);
/* 40 or 64 lowercase hex characters from s; *len is the run length. */
bool zcl_dlr_sha_ok(const char *s, size_t *len);
bool zcl_dlr_exists(const char *path);
bool zcl_dlr_bundle_abs(const char *in, char *out, size_t cap);
/* git bundle verify of r->bundle in r->root. */
bool zcl_dlr_bundle_verify_ok(const struct dlr_recv *r);
/* Exactly one head "<sha> <ref>" into r->sha and r->ref. */
bool zcl_dlr_head_parse(struct dlr_recv *r);
bool zcl_dlr_file_sha256(const char *path,
                         char hex[SHA256_OUTPUT_SIZE * 2 + 1]);
/* Count prerequisites in a bundle header and return the first. */
bool zcl_dlr_offer_prereq(const char *bundle, char out[48], int *count);
/* One JSON object plus a newline, created exclusively at path. */
bool zcl_dlr_json_write_new(const struct json_value *doc, const char *path);
/* --bundle_out's refusals before any work (SEND_BAD_ARGUMENT, SEND_BUNDLE_EXISTS,
 * SEND_OFFER_EXISTS); nothing is written. A refusal is in reply. */
bool zcl_dlr_bundle_out_free(const char *out, struct zcl_command_reply *reply);
/* --bundle_out for one exact pair (dev land decision): the bundle of
 * base..commit from the object store of `root`, whose HEAD must be `commit`,
 * and its offer, both created exclusively. data.bundle, bundle_sha256, offer. */
bool zcl_dlr_bundle_pair(const char *root, const char *commit, const char *base,
                         const char *out, const char *lane,
                         struct zcl_command_reply *reply);

#define DLR_QUAL_RECEIPTS_MAX 32
/* reverify_offer / qualify_offer --check: cx (the split check, the default),
 * verify (agent-verify) or gate (full lint, then agent-verify). */
enum zcl_dlr_check { ZCL_DLR_CHECK_CX, ZCL_DLR_CHECK_VERIFY, ZCL_DLR_CHECK_GATE };


/* A receipt that did not count: its path (as given) and why. */
struct dlr_qual_rej {
    char path[512], code[64];
};

/* What qualify_offer counted; q->code is the refusal code when it refused.
 * rej lists every receipt that failed a check and was skipped. */
struct dlr_qual {
    char commit[48], base[48], code[64];
    char signers[DLR_QUAL_RECEIPTS_MAX][65];
    struct dlr_qual_rej rej[DLR_QUAL_RECEIPTS_MAX];
    int required, qualified, duplicates, rejected;
};

/* data.rejected = [{"receipt": path, "code": code}] for the skipped receipts. */
void zcl_dlr_push_rejected(struct zcl_command_reply *reply,
                           const struct dlr_qual *q);
/* "rejected=N: <file> <code>; ..." with file names only (an evidence field
 * is short); empty when nothing was rejected. */
void zcl_dlr_rejected_text(const struct dlr_qual *q, char *out, size_t cap);

/* check_offer's checks with the checkout already known (the receiver's);
 * a refusal is in reply under leaf. */
bool zcl_dlr_check_offer_at(const char *root, const char *bundle,
                            const char *offer, const char *leaf,
                            struct zcl_command_reply *reply);
/* qualify_offer's count: true when at least `require` distinct signers other
 * than this box's own key re-verified the offer. A refusal is in reply and
 * q->code, with the counts in q. */
bool zcl_dlr_qualify(const char *offer, const char *receipts, int require,
                     struct dlr_qual *q, struct zcl_command_reply *reply);

/* qualify_offer counting for one named check: cx counts cx_check receipts
 * (zcl_dlr_qualify), verify agent_verify ones, gate lint+agent_verify ones. */
bool zcl_dlr_qualify_for(const char *offer, const char *receipts, int require,
                         enum zcl_dlr_check check, struct dlr_qual *q,
                         struct zcl_command_reply *reply);

/* --check=cx|verify|gate (*check) and --timeout_s (*secs, default 3600; 7200
 * for gate, which covers lint plus agent-verify) of reverify_offer and
 * qualify_offer, and the general re-verification itself
 * (native_dev_land_offer_verify.c): the cherry-pick as a real commit in the
 * scratch worktree `wt`, then, for gate, the lint preparation and full lint,
 * then `make agent-verify ONLY=@changed`, each a bounded child behind the
 * rail. A refusal is in reply under leaf. */
bool zcl_dlr_check_arg(const struct zcl_command_request *req, const char *leaf,
                       const char *code, enum zcl_dlr_check *check,
                       struct zcl_command_reply *reply);
bool zcl_dlr_timeout_arg(const struct zcl_command_request *req,
                         const char *leaf, enum zcl_dlr_check check, int *secs,
                         struct zcl_command_reply *reply);
bool zcl_dlr_verify_run(const char *wt, const char *commit, int secs,
                        enum zcl_dlr_check check, const char *leaf,
                        struct zcl_command_reply *reply);

/* The re-verification's test seam, set only by tests: `rail` names the
 * admission rail program (NULL: devbuild; it is still looked up and refused
 * as REVERIFY_NO_RAIL when absent), `spawn` replaces the child launch (NULL:
 * zcl_spawn_capture_merged_in_dir_observed). zcl_dlr_verify_seam_set(NULL)
 * restores both. */
struct zcl_dlr_verify_seam {
    const char *rail;
    int (*spawn)(const char *const argv[], const char *cwd, char *buf,
                 size_t cap, int timeout_ms, bool *timed_out);
};
void zcl_dlr_verify_seam_set(const struct zcl_dlr_verify_seam *seam);

/* check_offer, attest_offer, verify_offer_receipt, reverify_offer,
 * qualify_offer: true when path named one of them. */
bool zcl_dlr_offer_dispatch(const char *path,
                            const struct zcl_command_request *req,
                            struct zcl_command_reply *reply);

#endif
