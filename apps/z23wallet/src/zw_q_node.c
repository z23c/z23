/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Read-only Node page data. Yield between historical points so queued Home
 * and interactive wallet requests retain their normal worker priority. */
#include "zw.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { TARGET_SECONDS = 75, SAMPLE_BLOCKS = 86400 / TARGET_SECONDS / ZW_NODE_POINTS };

bool zw_node_read_number(const struct json_value *v, double *out)
{
    if (!v || (v->type != JSON_INT && v->type != JSON_REAL)) return false;
    double value = v->type == JSON_INT ? (double)v->val.i : v->val.d;
    if (!isfinite(value) || value < 0) return false;
    *out = value;
    return true;
}

enum zw_err zw_node_query(struct zw_rpc *rpc, struct zw_result *out)
{
    char params[64];
    snprintf(params, sizeof(params), "[%d,%lld]", SAMPLE_BLOCKS, (long long)out->sample_height);
    struct json_value rate;
    json_init(&rate);
    enum zw_err err = zw_rpc_call(rpc, "getnetworksolps", params, &rate, &out->rpc);
    out->have_node_rate = err == ZW_OK && zw_node_read_number(&rate, &out->node_rate);
    json_free(&rate);
    return err;
}

static int64_t next_height(const struct zw_node_scan *scan)
{
    return scan->draft.tip - (int64_t)scan->next * SAMPLE_BLOCKS;
}

static bool queue_sample(struct zw_worker *w, struct zw_model *m)
{
    struct zw_node_scan *scan = &m->node_scan;
    if (scan->waiting) return false;
    int64_t height = next_height(scan);
    if (scan->next == ZW_NODE_POINTS || height <= SAMPLE_BLOCKS) {
        m->node_history = scan->draft;
        scan->completed = true;
        return true;
    }
    scan->waiting = true;
    zw_worker_enqueue_sample(w, m->generation, scan->ticket, height);
    return false;
}

static bool chart_reorg(const struct zw_chain *chain, const struct zw_node_scan *scan)
{
    if (chain->blocks != scan->draft.tip) return chain->blocks < scan->draft.tip;
    return chain->have_tip_hash && scan->have_tip_hash &&
           memcmp(chain->tip_hash, scan->tip_hash, sizeof(scan->tip_hash)) != 0;
}

void zw_node_poll(struct zw_worker *w, struct zw_model *m)
{
    if (!m->have_chain || m->conn != ZW_CONN_ONLINE) return;

    struct zw_node_scan *scan = &m->node_scan;
    int64_t tip = m->chain.blocks;
    bool reset = scan->generation != m->generation || chart_reorg(&m->chain, scan);
    if (reset) m->node_history = (struct zw_node_history){0};
    if (!scan->started || reset || (scan->completed && tip - scan->draft.tip >= SAMPLE_BLOCKS)) {
        uint32_t ticket = scan->ticket + 1;
        *scan = (struct zw_node_scan){.draft.tip = tip, .generation = m->generation, .ticket = ticket,
                                     .started = true, .have_tip_hash = m->chain.have_tip_hash};
        memcpy(scan->tip_hash, m->chain.tip_hash, sizeof(scan->tip_hash));
    }
    if (!scan->completed) (void)queue_sample(w, m);
}

bool zw_node_result_current(const struct zw_model *m, const struct zw_result *r)
{
    return m->conn == ZW_CONN_ONLINE && m->generation == r->generation && zw_result_same_endpoint(m, r);
}

bool zw_node_apply(struct zw_worker *w, struct zw_model *m, const struct zw_result *r, bool visible)
{
    struct zw_node_scan *scan = &m->node_scan;
    if (m->generation != r->generation || !scan->waiting || r->block_ticket != scan->ticket ||
        r->sample_height != next_height(scan)) return false;
    scan->waiting = false;
    if (!zw_node_result_current(m, r)) {
        scan->started = false;
        return false;
    }
    if (r->have_node_rate) {
        struct zw_node_history *series = &scan->draft;
        memmove(series->points + 1, series->points, series->count * sizeof(series->points[0]));
        series->points[0] = (struct zw_node_point){
            (series->tip - r->sample_height) * TARGET_SECONDS, r->node_rate};
        series->count++;
    }
    scan->next++;
    return visible && m->conn == ZW_CONN_ONLINE && queue_sample(w, m);
}
