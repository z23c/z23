/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Source-view freshness from a sealed Merkle snapshot vs live stat. */

#include "codeindex_merkle_internal.h"

#include "util/log_macros.h"

#include <string.h>

struct merkle_inventory_match {
    const struct merkle_snapshot *snap;
    uint32_t seen;
    uint32_t cursor;
    bool mismatch;
};

static bool merkle_inventory_key_cb(const char *relpath,
                                    const struct ci_merkle_stat_key *live,
                                    void *user)
{
    struct merkle_inventory_match *m = user;
    if (m->mismatch)
        return false;
    m->seen++;
    while (m->cursor < m->snap->nleaves &&
           strcmp(m->snap->leaves[m->cursor].path, relpath) < 0)
        m->cursor++;
    if (m->cursor == m->snap->nleaves ||
        strcmp(m->snap->leaves[m->cursor].path, relpath) != 0 ||
        memcmp(&m->snap->leaves[m->cursor].key, live, sizeof(*live)) != 0) {
        m->mismatch = true;
        return false;
    }
    m->cursor++;
    return true;
}

#if !defined(_WIN32)

struct inventory_job {
    struct merkle_inventory_match match;
    const char *root;
    size_t first;
    bool ok;
};

static void *inventory_run(void *arg)
{
    struct inventory_job *job = arg;
    job->ok = ci_merkle_source_slice(job->root, merkle_inventory_key_cb,
                                      &job->match, job->first, CI_STAT_THREADS);
    return NULL;
}

/* Each slice walks disjoint top-level roots in sorted path order, so each
 * cursor can only match a leaf once. The combined count catches deletions,
 * even when a whole root vanishes. Failure to start a worker loses no slice. */
static bool inventory_parallel(const char *root, struct merkle_inventory_match *m)
{
    struct inventory_job jobs[CI_STAT_THREADS];
    void *ranges[CI_STAT_THREADS];
    for (size_t i = 0; i < CI_STAT_THREADS; ++i) {
        jobs[i] = (struct inventory_job){.match.snap = m->snap, .root = root, .first = i};
        ranges[i] = &jobs[i];
    }
    ci_stat_ranges(inventory_run, ranges, CI_STAT_THREADS);
    bool ok = true;
    for (size_t i = 0; i < CI_STAT_THREADS; ++i) {
        m->seen += jobs[i].match.seen;
        m->mismatch |= jobs[i].match.mismatch;
        ok &= jobs[i].ok || jobs[i].match.mismatch;
    }
    return ok;
}
#endif

bool ci_merkle_snapshot_inventory_current(const char *root,
                                          bool *have_snapshot,
                                          bool *unchanged,
                                          uint8_t digest_out[32])
{
    return ci_merkle_inventory_capture(root, have_snapshot, unchanged, digest_out, NULL);
}

static bool inventory_enumerate(const char *root, struct merkle_inventory_match *match)
{
#if !defined(_WIN32)
    if (match->snap->nleaves >= CI_STAT_PAR_MIN)
        return inventory_parallel(root, match);
#endif
    return ci_enumerate_merkle_sources(root, merkle_inventory_key_cb, match) ||
           match->mismatch;
}

bool ci_merkle_inventory_capture(const char *root, bool *have_snapshot,
                                  bool *unchanged, uint8_t digest_out[32],
                                  struct merkle_snapshot *capture)
{
    if (have_snapshot) *have_snapshot = false;
    if (unchanged) *unchanged = false;
    if (!root || !have_snapshot || !unchanged || !digest_out)
        LOG_FAIL("codeindex", "null arg to snapshot_inventory_current");

    struct merkle_snapshot snap;
    bool found = false;
    if (!merkle_snapshot_load(root, &snap, &found))
        LOG_FAIL("codeindex", "load merkle snapshot for inventory current");
    if (!found)
        return true;

    *have_snapshot = true;
    struct merkle_inventory_match match = {
        .snap = &snap, .seen = 0, .mismatch = false,
    };
    if (!inventory_enumerate(root, &match)) {
        merkle_snapshot_free(&snap);
        LOG_FAIL("codeindex", "enumerate inventory for snapshot current");
    }
    if (match.mismatch || match.seen != snap.nleaves) {
        merkle_snapshot_free(&snap);
        return true;
    }
    const struct merkle_node_rec *root_node =
        merkle_find_node(snap.nodes, snap.nnodes, "");
    if (!root_node) {
        merkle_snapshot_free(&snap);
        LOG_FAIL("codeindex", "snapshot missing root node");
    }
    memcpy(digest_out, root_node->digest.bytes, 32);
    *unchanged = true;
    if (capture)
        *capture = snap;
    else
        merkle_snapshot_free(&snap);
    return true;
}
