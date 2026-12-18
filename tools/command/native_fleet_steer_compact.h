/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: the default fleet.steer.brief snapshot: live session and task
 *          rows and the head of each long list. `all:true` keeps the full
 *          reply. */
#ifndef ZCL_NATIVE_FLEET_STEER_COMPACT_H
#define ZCL_NATIVE_FLEET_STEER_COMPACT_H

#include <stdbool.h>

#include "json/json.h"

/* Rows each list keeps by default. Every list arrives with its live part
 * first: tasks in presentation priority, the rest newest first. */
#define ZCL_FMC_COMPACT_TASKS 5u
#define ZCL_FMC_COMPACT_CANDIDATES 3u
#define ZCL_FMC_COMPACT_LANDINGS 4u
#define ZCL_FMC_COMPACT_CHANGES 3u
#define ZCL_FMC_COMPACT_WORKERS 4u
#define ZCL_FMC_COMPACT_WORK 8u
#define ZCL_FMC_COMPACT_SESSIONS 12u

/* Rewrite a finished snapshot `data` in place:
 *   sessions: rows whose state is "stale" are counted in stale_omitted;
 *     roles never observed (every field UNKNOWN) are named in
 *     sessions_unseen; then at most ZCL_FMC_COMPACT_SESSIONS rows stay, and
 *     sessions_truncated says when more exist; sessions_total keeps the
 *     whole count.
 *   changes (when cap_changes): the oldest rows of the newest-first list
 *     stay, and cursor_token is rebuilt to resume right after them, so a
 *     brief that passes it as since returns every change left out, once.
 *     Rows without an exact stream position keep every change.
 *   work: a line in open_work (its directive is still open) always stays;
 *     the cap applies to the other lines.
 *   tasks: historical rows are left out; the live rows keep the fields the
 *     next step turns on (no nulls, no fixed reasons; non-land tasks omit
 *     source_ts and detail omits command when it duplicates next_safe_command);
 *     tasks_dropped counts every row left out.
 *   workers: a worker whose state is unknown because its newest evidence
 *     is older than alive_window_s is counted in workers_stale_omitted.
 *   candidates, landings, workers and work: the first rows above;
 *     candidates_dropped and changes_dropped grow by
 *     the rows left out, candidates_shown and landings_shown are the rows
 *     kept, landings_more, workers_truncated and changes_truncated say more
 *     exist, work_omitted counts the work lines left out.
 *   Fixed prose (directive_definition, sessions_active_basis,
 *     tasks_coverage_reason) is left out.
 * compact:true marks the reply. Returns false, leaving `data` unchanged,
 * when the copy cannot be built. `fr` is the reply's frame: the cursor
 * projection's stream set is taken from it and collected with it. */
struct zcl_frame;
bool zcl_fmc_brief_compact(struct zcl_frame *fr, struct json_value *data,
                           bool cap_changes, const struct json_value *open_work);

/* Explicit 6-stage delivery lifecycle (strictly additive alongside legacy
 * `state`). Stages advance monotonically only on grounded evidence and are
 * never inferred from absence or conflated across boundaries. */
enum zcl_fmc_delivery_stage {
    ZCL_FMC_STAGE_LOCAL_SUBMITTED = 1,
    ZCL_FMC_STAGE_TRANSPORTED = 2,
    ZCL_FMC_STAGE_REMOTE_RECEIVED_AUTH = 3,
    ZCL_FMC_STAGE_AGENT_ACKNOWLEDGED = 4,
    ZCL_FMC_STAGE_COMPLETED = 5,
    ZCL_FMC_STAGE_INDEPENDENTLY_ACCEPTED = 6
};

struct zcl_fmc_stage_facts {
    bool sent_by_us;
    bool is_outbox;
    bool behind_export;
    bool export_passed;
    bool export_ref;
    bool board_post_seen;
    bool board_reply_seen;
    bool inbound_auth;
    bool peer_inbox_receipt;
    bool typed_disposition;
    bool peer_disposition;
    bool verified_result;
    bool queue_pass_outcome;
    bool land_queue_accepted;
    bool peer_land_accepted;
};

const char *zcl_fmc_delivery_stage_name(enum zcl_fmc_delivery_stage stage);
enum zcl_fmc_delivery_stage zcl_fmc_delivery_stage_parse(const char *name);
enum zcl_fmc_delivery_stage zcl_fmc_delivery_stage_resolve(
    const struct zcl_fmc_stage_facts *facts, const char **basis_out);
bool zcl_fmc_delivery_stage_set(struct json_value *obj,
                                enum zcl_fmc_delivery_stage stage,
                                const char *basis);
bool zcl_fmc_delivery_stage_emit(struct json_value *obj,
                                 const struct zcl_fmc_stage_facts *facts,
                                 bool window_past, bool include_default_basis);
bool zcl_fmc_delivery_stage_promote(struct json_value *obj,
                                    enum zcl_fmc_delivery_stage stage,
                                    const char *basis);

/* Pinned, non-trimmable observation_coverage summary (~180 bytes) attached
 * before budget fitting and refreshed in place afterwards without growing
 * serialized byte size. */
struct zcl_fmc_coverage_input {
    bool mail_ok;
    bool mail_window_cut;
    bool carriage_read;
    bool carriage_unavailable;
    bool ledger_stale;
    bool ledger_failed;
    bool private_board_paging_only;
    bool private_board_failed;
    bool roster_failed;
    bool changes_only;
    bool capacity_known;
};

bool zcl_fmc_observation_coverage_attach(struct json_value *data,
                                         const struct zcl_fmc_coverage_input *in);
void zcl_fmc_observation_coverage_refresh(struct json_value *data,
                                          const struct zcl_fmc_coverage_input *in);

#endif
