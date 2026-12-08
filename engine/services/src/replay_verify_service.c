/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * replay_verify_service — implementation. See services/replay_verify_service.h.
 *
 * Offline integrity / PoW verification sweep over the legacy on-disk block
 * log. Opens the read-only block_log_legacy adapter and walks blocks in
 * active-chain order via block_log_port.iter_from, re-deriving block
 * integrity invariants per block:
 *
 *   1. Equihash solution (height-selected N,K) ─┐
 *   2. difficulty target (nBits)                ├─ delegated to check_block
 *   4. merkle root vs transactions             ┘  (check_pow=1,
 *                                                  check_merkle_root=1)
 *   3. prev-block linkage  ── computed here over the iteration order
 *   5. indexed hash versus block bytes ── computed here
 *
 * The crypto is reused, never reimplemented (DEFENSIVE_CODING: do not
 * reinvent consensus primitives). The sweep is read-only and emits a single
 * artifact-style summary line at the end.
 */

#include "services/replay_verify_service.h"
#include "services/research_block_size.h"
#include "services/research_rules.h"

#include "adapters/outbound/persistence/block_log_legacy.h"
#include "ports/block_log_port.h"

#include "chain/chainparams.h"
#include "consensus/validation.h"
#include "core/serialize.h"
#include "core/uint256.h"
#include "primitives/block.h"
#include "validation/check_block.h"

#include "util/log_json.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* State threaded through the block_log iteration callback. */
struct sweep_state {
    struct replay_verify_report *report;
    const struct chain_params   *params;

    bool                         have_prev;      /* prev_hash valid yet?      */
    struct block_hash            prev_hash;      /* hash of last good block   */

    uint64_t                     max_blocks;     /* 0 == unbounded            */
    bool                         deser_failed;   /* operational stop signal   */
    uint32_t                     deser_height;   /* height that failed parse  */
    bool                         local_failed;   /* could not run the checks  */
    uint32_t                     local_height;   /* height left unchecked     */
    struct research_rules_tracker *tracker;
    struct block_index           indexes[2];
    struct uint256               hashes[2];
    bool                         tracked;
    char                         tracker_error[ZCL_RESULT_MSG_MAX];
};

static void note_first_fail(struct replay_verify_report *r,
                            uint32_t height, const char *reason);

static void sweep_research_deposit(struct sweep_state *st, uint32_t height,
                                   const struct block *blk,
                                   const struct research_rules_state *rules,
                                   struct zcl_result *result)
{
    size_t offender;
    if (!result->ok || !rules->active[RESEARCH_RULE_DEPOSIT_FREEZE])
        return;
    offender = research_rules_deposit_violation(blk);
    if (offender == SIZE_MAX)
        *result = ZCL_ERR(RESEARCH_RULES_UNAVAILABLE, "research block body unavailable");
    else if (offender) {
        st->report->deposit_failures++;
        note_first_fail(st->report, height, "research-deposit-freeze");
    }
}

static bool sweep_research(struct sweep_state *st, uint32_t height,
                           const struct block *blk)
{
    if (!st->tracker) return true;
    struct research_rules_state rules = {0};
    struct zcl_result result = ZCL_OK;
    if (st->tracked) result = research_rules_tracker_state(st->tracker, &rules);
    if (result.ok && height >= INT32_MAX)
        result = ZCL_ERR(RESEARCH_RULES_INVALID, "research height out of range");
    if (result.ok) {
        enum research_block_size_verdict size = research_block_size_check_under(
            blk, research_block_size_limit_for(st->params, &rules));
        if (size == RESEARCH_BLOCK_SIZE_UNAVAILABLE)
            result = ZCL_ERR(RESEARCH_RULES_UNAVAILABLE, "research block size unavailable");
        else if (size == RESEARCH_BLOCK_SIZE_EXCEEDED) {
            st->report->size_failures++;
            note_first_fail(st->report, height, "block-size");
        }
        sweep_research_deposit(st, height, blk, &rules, &result);
    }
    if (result.ok) return true;
    st->local_failed = true;
    st->local_height = height;
    snprintf(st->tracker_error, sizeof st->tracker_error, "%s", result.message);
    return false;
}

static bool sweep_connect_research(struct sweep_state *st, uint32_t height,
                                   const struct block_hash *hash, const struct block *blk)
{
    if (!st->tracker) return true;
    size_t n = height % 2;
    struct block_index *bi = &st->indexes[n];
    *bi = (struct block_index){0};
    memcpy(st->hashes[n].data, hash->bytes, sizeof st->hashes[n].data);
    bi->nHeight = (int)height;
    bi->phashBlock = &st->hashes[n];
    bi->pprev = st->tracked ? &st->indexes[1 - n] : NULL;
    struct zcl_result result = research_rules_tracker_connect(st->tracker, bi, blk);
    if (result.ok) {
        st->tracked = true;
        return true;
    }
    st->local_failed = true;
    st->local_height = height;
    snprintf(st->tracker_error, sizeof st->tracker_error, "%s", result.message);
    return false;
}

static struct zcl_result sweep_tracker_init(struct sweep_state *st, uint32_t start)
{
    const struct research_rules_binding *binding = research_rules_binding();
    if (!binding) return ZCL_OK;
    if ((int64_t)start > (int64_t)binding->pin->start - 1)
        return ZCL_ERR(-10, "research replay must start at or below height %d",
                       binding->pin->start - 1);
    st->tracker = research_rules_tracker_create(binding);
    if (!st->tracker) return ZCL_ERR(-10, "cannot create research replay tracker");
    return ZCL_OK;
}

static struct zcl_result sweep_local_error(const struct sweep_state *st)
{
    if (st->tracker_error[0])
        return ZCL_ERR(-9, "replay_verify_run_port: research rule unavailable at height %u: %s",
                       st->local_height, st->tracker_error);
    return ZCL_ERR(-9, "replay_verify_run_port: block checks ran out of memory at "
                   "height %u; no verdict on that block", st->local_height);
}

/* Record the first observed failure (any class) into the report. Static
 * reason strings only — the report holds a borrowed pointer. */
static void note_first_fail(struct replay_verify_report *r,
                            uint32_t height, const char *reason)
{
    if (r->first_fail_height < 0) {
        r->first_fail_height = (int64_t)height;
        r->first_fail_reason = reason;
    }
}

static bool sweep_finish_research(struct sweep_state *st, uint32_t height,
                                  const struct block_hash *hash, const struct block *blk,
                                  uint64_t failures_before)
{
    struct replay_verify_report *r = st->report;
    uint64_t failures_after = r->size_failures + r->deposit_failures +
        r->hash_failures + r->pow_failures + r->merkle_failures + r->linkage_failures;
    if (st->tracker && failures_after != failures_before) {
        r->blocks_checked++;
        return false; /* Later rules cannot be derived from an invalid parent. */
    }
    return sweep_connect_research(st, height, hash, blk);
}

/* check_block folds PoW and merkle into one verdict. An out-of-memory
 * check has no verdict and stops the sweep; a consensus reject is counted
 * and the sweep continues. Returns false only for the operational stop. */
static bool sweep_block_verdict(struct sweep_state *st, struct block *blk,
                                uint32_t height)
{
    struct replay_verify_report *r = st->report;
    struct validation_state vstate;
    uint64_t alloc_failures;
    bool block_ok;
    const char *why;

    validation_state_init(&vstate);
    alloc_failures = zcl_alloc_failure_count();
    block_ok = check_block(blk, &vstate, st->params,
                           /*check_pow=*/true,
                           /*check_merkle_root=*/true,
                           /*check_size_limits=*/false);
    if (!block_ok && (validation_state_is_error(&vstate) ||
                      zcl_alloc_failure_count() != alloc_failures)) {
        st->local_failed = true;
        st->local_height = height;
        return false;
    }
    if (!block_ok) {
        why = vstate.reject_reason;
        if (strcmp(why, "bad-txnmrklroot") == 0 ||
            strcmp(why, "bad-txns-duplicate") == 0) {
            r->merkle_failures++;
            note_first_fail(r, height, "merkle");
        } else {
            r->pow_failures++;
            note_first_fail(r, height, "pow");
        }
    }
    return true;
}

/* iter_from callback: one block, in active-chain order. Returns true to
 * keep iterating, false to stop. A consensus-level failure does NOT stop
 * the sweep (we want full counts); only an operational parse failure or
 * hitting max_blocks stops it. */
static bool sweep_cb(uint32_t height,
                     const struct block_hash *hash,
                     const uint8_t *bytes,
                     size_t len,
                     void *user_data)
{
    struct sweep_state *st = user_data;
    struct replay_verify_report *r = st->report;

    /* Deserialize the persisted block bytes. A parse failure is an
     * operational error (corrupt/truncated storage), not a consensus
     * verdict — stop the sweep and surface it as a non-OK run result. */
    struct block blk;
    block_init(&blk);

    struct byte_stream s;
    stream_init_from_data(&s, bytes, len);
    bool parsed = block_deserialize(&blk, &s);
    stream_free(&s);

    if (!parsed) {
        block_free(&blk);
        st->deser_failed = true;
        st->deser_height = height;
        return false; /* stop iteration */
    }

    uint64_t failures_before = r->size_failures + r->deposit_failures +
        r->hash_failures + r->pow_failures + r->merkle_failures + r->linkage_failures;
    if (!sweep_research(st, height, &blk)) {
        block_free(&blk);
        return false;
    }

    /* The height index is evidence to verify, not an authority for the
     * payload's identity. Derive the header hash from the block itself and
     * use it for the next block's linkage check. */
    struct uint256 actual_hash;
    block_get_hash(&blk, &actual_hash);
    if (memcmp(actual_hash.data, hash->bytes, sizeof actual_hash.data) != 0) {
        r->hash_failures++;
        note_first_fail(r, height, "hash");
    }

    /* (1) equihash solution, (2) difficulty target, (4) merkle root.
     * A check that ran out of memory has no verdict: stop the sweep. */
    if (!sweep_block_verdict(st, &blk, height)) {
        block_free(&blk);
        return false;
    }

    /* (3) prev-block linkage: each block's hashPrevBlock must equal the
     * hash of the block iterated immediately before it. The genesis block
     * (first block seen) has no predecessor in the window, so it is
     * exempt. uint256 and block_hash are both 32-byte LE; compare raw. */
    if (st->have_prev) {
        if (memcmp(blk.header.hashPrevBlock.data,
                   st->prev_hash.bytes, 32) != 0) {
            r->linkage_failures++;
            note_first_fail(r, height, "linkage");
        }
    }

    if (!sweep_finish_research(st, height, hash, &blk, failures_before)) {
        block_free(&blk);
        return false;
    }

    /* Linkage must follow the bytes just checked, even if the side index
     * supplies an incorrect key. */
    memcpy(st->prev_hash.bytes, actual_hash.data, sizeof actual_hash.data);
    st->have_prev = true;

    r->blocks_checked++;
    block_free(&blk);

    /* Honour the bounded-run cap. */
    if (st->max_blocks != 0 && r->blocks_checked >= st->max_blocks)
        return false;

    return true;
}

static struct zcl_result replay_verify_prepare(
    struct block_log_port *port, uint32_t start_height, uint64_t max_blocks,
    struct replay_verify_report *out, const struct chain_params **params_out)
{
    const struct chain_params *params;
    uint32_t tip;

    if (!port || !port->iter_from || !port->tip_height)
        return ZCL_ERR(-1, "replay_verify_run_port: port is NULL/incomplete");
    if (!out)
        return ZCL_ERR(-1, "replay_verify_run_port: out report is NULL");

    /* Zero the report and mark "no failure yet". */
    memset(out, 0, sizeof *out);
    out->first_fail_height = -1;
    out->first_fail_reason = NULL;
    out->start_height      = start_height;

    params = chain_params_get();
    if (!params)
        return ZCL_ERR(-2, "replay_verify_run_port: chain params not selected");

    tip = port->tip_height(port->self);
    out->tip_height = tip;

    if (tip == UINT32_MAX)
        return ZCL_ERR(-4, "replay_verify_run_port: block log is empty");
    if (start_height > tip)
        return ZCL_ERR(-5,
                   "replay_verify_run_port: start_height %u beyond tip %u",
                   start_height, tip);

    /* Derive the intended end height for the report (informational; the
     * callback enforces max_blocks as the hard stop). */
    if (max_blocks == 0) {
        out->end_height = tip;
    } else {
        uint64_t end = (uint64_t)start_height + max_blocks - 1;
        out->end_height = (end > tip) ? tip : (uint32_t)end;
    }
    *params_out = params;
    return ZCL_OK;
}

struct zcl_result replay_verify_run_port(struct block_log_port *port,
                                         uint32_t start_height,
                                         uint64_t max_blocks,
                                         struct replay_verify_report *out)
{
    const struct chain_params *params = NULL;
    struct zcl_result prep = replay_verify_prepare(port, start_height,
                                                   max_blocks, out, &params);
    if (!prep.ok) return prep;

    struct sweep_state st = {
        .report       = out,
        .params       = params,
        .have_prev    = false,
        .max_blocks   = max_blocks,
        .deser_failed = false,
        .deser_height = 0,
    };

    struct zcl_result init = sweep_tracker_init(&st, start_height);
    if (!init.ok) return init;
    struct zcl_result ri = port->iter_from(port->self, start_height,
                                           sweep_cb, &st);
    research_rules_tracker_destroy(st.tracker);

    if (!ri.ok) {
        LOG_RETURN(ZCL_ERR(-6,
                       "replay_verify_run_port: iter_from(start=%u) failed: "
                       "code=%d %s",
                       start_height, ri.code, ri.message),
                   "replay_verify",
                   "iter_failed start_height=%u code=%d",
                   start_height, ri.code);
    }

    if (st.deser_failed) {
        return ZCL_ERR(-7,
                   "replay_verify_run_port: block deserialize failed at "
                   "height %u (corrupt/truncated storage)",
                   st.deser_height);
    }

    if (st.local_failed) return sweep_local_error(&st);

    /* An adapter may return OK after reaching its own end of iteration.
     * A shorter sweep cannot establish the requested range's integrity. */
    uint64_t expected = (uint64_t)out->end_height - start_height + 1;
    if (out->blocks_checked != expected) {
        return ZCL_ERR(-8,
                   "replay_verify_run_port: incomplete sweep start=%u "
                   "end=%u checked=%llu expected=%llu",
                   start_height, out->end_height,
                   (unsigned long long)out->blocks_checked,
                   (unsigned long long)expected);
    }

    return ZCL_OK;
}

struct zcl_result replay_verify_run(const char *datadir,
                                    uint32_t start_height,
                                    uint64_t max_blocks,
                                    struct replay_verify_report *out)
{
    if (!datadir || !datadir[0])
        return ZCL_ERR(-1, "Cannot verify stored blocks without a data directory. Provide the directory containing the block log.");
    if (!out)
        return ZCL_ERR(-1, "Cannot verify stored blocks without an output report. The caller must provide storage for the verification report.");

    /* Open the read-only legacy block log. */
    struct block_log_legacy *h = NULL;
    struct block_log_port    port = {0};
    struct zcl_result ro = block_log_legacy_open(datadir, &h, &port);
    if (!ro.ok) {
        /* Mirror the open failure into the report so callers that only
         * inspect the report (not the result) still see a sane shape. */
        memset(out, 0, sizeof *out);
        out->first_fail_height = -1;
        out->start_height      = start_height;
        LOG_RETURN(ZCL_ERR(-3,
                       "replay_verify_run: block_log_legacy_open(%s) "
                       "failed: code=%d %s",
                       datadir, ro.code, ro.message),
                   "replay_verify",
                   "open_failed datadir=%s code=%d", datadir, ro.code);
    }

    /* Delegate the whole sweep to the port-driven core. This keeps the
     * canonical consensus logic in exactly one place (sweep_cb +
     * check_block), reusable over ANY block_log_port — including the
     * writable block_log_file fixture the CI teeth test drives. */
    struct zcl_result r = replay_verify_run_port(&port, start_height,
                                                 max_blocks, out);

    block_log_legacy_close(h);

    if (!r.ok)
        return r;

    /* One-line artifact-style summary. fields_fmt is a JSON fragment;
     * the datadir path is JSON-escaped before interpolation. */
    char dd_esc[1100];
    log_json_escape(dd_esc, sizeof dd_esc, datadir);
    log_jsonf(out->first_fail_reason ? LOG_JSON_WARN : LOG_JSON_INFO,
              "replay_verify.summary",
              "\"datadir\":\"%s\","
              "\"start_height\":%u,"
              "\"end_height\":%u,"
              "\"tip_height\":%u,"
              "\"blocks_checked\":%llu,"
              "\"pow_failures\":%llu,"
              "\"linkage_failures\":%llu,"
              "\"merkle_failures\":%llu,"
              "\"size_failures\":%llu,"
              "\"deposit_failures\":%llu,"
              "\"hash_failures\":%llu,"
              "\"first_fail_height\":%lld,"
              "\"first_fail_reason\":\"%s\"",
              dd_esc,
              out->start_height,
              out->end_height,
              out->tip_height,
              (unsigned long long)out->blocks_checked,
              (unsigned long long)out->pow_failures,
              (unsigned long long)out->linkage_failures,
              (unsigned long long)out->merkle_failures,
              (unsigned long long)out->size_failures,
              (unsigned long long)out->deposit_failures,
              (unsigned long long)out->hash_failures,
              (long long)out->first_fail_height,
              out->first_fail_reason ? out->first_fail_reason : "none");

    return ZCL_OK;
}
