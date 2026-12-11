/* purpose: Share renewal planning and authenticated in-band epoch rollover. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef ZCL_TOOLS_NATIVE_PAIR_RENEW_H
#define ZCL_TOOLS_NATIVE_PAIR_RENEW_H

#include "command/native_pair_common.h"
#include "json/json.h"

struct pr_cfg {
    char state[PAIR_PATH_MAX], hub_state[PAIR_PATH_MAX], hub_config[PAIR_PATH_MAX];
    char evidence[PAIR_PATH_MAX], slot_bin[PAIR_PATH_MAX], unit_file[PAIR_PATH_MAX];
    char peer[PAIR_NAME_MAX], plan_id[65];
    uint64_t before_s;
    uint32_t grant_days;
    bool confirm, force, fault, have_plan_id;
};

struct pr_state {
    uint64_t now;
    struct pair_epoch cur;
    uint32_t next;
    bool hub_known, due, evidence_checked, evidence_current, unit_checked, unit_match;
    char hub_dir[PAIR_PATH_MAX], hub_profile[PAIR_PATH_MAX];
    uint8_t client_key[32], hub_root[32];
    struct json_value client_route, hub_route; /* epoch N route files, owned */
    char slot_name[24], slot_sha[65], evidence_real[PAIR_PATH_MAX];
    char plan_id[65];
};

void pr_state_free(struct pr_state *state);
/* Typed refusal: nothing was created unless mutated is true. */
void pr_fail(struct zcl_command_reply *reply, const char *code, const char *phase, const char *message, bool mutated);
/* Invoke one registered leaf in-process exactly as dispatch would. True iff it PASSED. */
bool pr_leaf(const char *path, const struct json_value *input, struct zcl_command_reply *reply);
/* Create epoch N+1, smoke it, retire N; fills reply with the result or a typed failure. */
void pair_renew_execute(const struct pr_cfg *cfg, const struct pr_state *state, struct zcl_command_reply *reply);

#define PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES 380u
#define PAIR_EPOCH_ROLLOVER_DEFAULT_TTL_S UINT64_C(604800)
#define PAIR_EPOCH_ROLLOVER_MIN_TTL_S UINT64_C(432000)
#define PAIR_EPOCH_ROLLOVER_OVERLAP_S UINT64_C(345600)
#define PAIR_EPOCH_ROLLOVER_TRANSACTION_S UINT64_C(600)
#define PAIR_EPOCH_ROLLOVER_MAX_AGE_S PAIR_EPOCH_ROLLOVER_TRANSACTION_S

enum pair_epoch_rollover_role {
    PAIR_EPOCH_ROLLOVER_CLIENT = 1,
    PAIR_EPOCH_ROLLOVER_RECEIVER = 2
};
struct pair_epoch_rollover_side {
    const char *state_dir;
    const char *peer;
    enum pair_epoch_rollover_role role;
};
enum pair_epoch_rollover_status {
    PAIR_ROLLOVER_OK,
    PAIR_ROLLOVER_INPUT,
    PAIR_ROLLOVER_NOT_DUE,
    PAIR_ROLLOVER_FORMAT,
    PAIR_ROLLOVER_STATE,
    PAIR_ROLLOVER_EXPIRED,
    PAIR_ROLLOVER_EPOCH,
    PAIR_ROLLOVER_REPLAY,
    PAIR_ROLLOVER_PEER,
    PAIR_ROLLOVER_AUTH,
    PAIR_ROLLOVER_PUBLICATION,
    PAIR_ROLLOVER_ACTIVATE,
    PAIR_ROLLOVER_RECEIPT
};
struct pair_epoch_rollover_result {
    uint32_t epoch, previous_epoch;
    uint64_t expires_at, overlap_until;
    uint8_t acknowledgement[32], receipt_digest[32];
    uint8_t transaction_id[32], predecessor_root[32], next_root[32];
    char psk_fingerprint[17], staging_dir[PAIR_PATH_MAX];
    bool mutation_attempted, applied, receipt_written;
};
/* Issue reconciles local rollover state before reading current authority.
 * Apply authenticates the envelope before staging. The
 * predecessor journal decides COMMIT, then the prepared route is promoted.
 * The predecessor remains admissible until peer activation or overlap expiry.
 * An exact replay returns the same ACK with REPLAY once already installed.
 * Renewal derives from the existing PSK and retains its compromise limits. */
enum pair_epoch_rollover_status pair_epoch_rollover_issue(const struct pair_epoch_rollover_side *side,
    uint64_t now, uint64_t ttl_s, bool force, uint8_t *envelope, size_t capacity, size_t *length);
enum pair_epoch_rollover_status pair_epoch_rollover_verify_apply(const struct pair_epoch_rollover_side *side,
    uint64_t now, const uint8_t *envelope, size_t length, struct pair_epoch_rollover_result *result);
/* Reconcile a durable local commit after restart using the retained wire. */
enum pair_epoch_rollover_status pair_epoch_rollover_recover(const struct pair_epoch_rollover_side *side,
    uint64_t now, struct pair_epoch_rollover_result *result);
enum pair_epoch_rollover_status pair_epoch_rollover_ack_verify(const struct pair_epoch_rollover_side *side,
    uint64_t now, const uint8_t *envelope, size_t length, const uint8_t acknowledgement[32]);
/* Retire the predecessor only after local installation and authenticated peer
 * activation. Verification alone is read-only and does not retire authority. */
enum pair_epoch_rollover_status pair_epoch_rollover_ack_commit(const struct pair_epoch_rollover_side *side,
    uint64_t now, const uint8_t *envelope, size_t length, const uint8_t acknowledgement[32]);
const char *pair_epoch_rollover_status_name(enum pair_epoch_rollover_status status);
#ifdef ZCL_TESTING
void pair_epoch_rollover_test_fail_promotion_sync(bool fail);
#endif
#endif
