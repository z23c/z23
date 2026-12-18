/* purpose: park a held, exactly proven land row without blocking the queue. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "command/native_dev_land_held_green.h"

#include <stdio.h>
#include <string.h>

#define DLHG_RELEASED "hold released: resuming on the newest main"

bool dlhg_is_parked(const struct dl_row *r)
{
    return strcmp(r->state, "queued") == 0 && strcmp(r->phase, DLHG_PHASE) == 0;
}

struct dlhg_request {
    long long seq;
    const char *local, *base;
    struct dl_row row;
    bool found;
};

/* A formed train's members remain bound to the head's proof pair.
 * Parking its head would free the slot while those members are still bound. */
static int dlhg_park_rows(struct dl_row *rows, size_t n, void *context)
{
    struct dlhg_request *req = context;
    for (size_t i = 0; i < n; i++) {
        struct dl_row *r = &rows[i];
        if (r->seq != req->seq || strcmp(r->state, "inflight") != 0 ||
            strcmp(r->phase, "prove") != 0 || !r->publication_hold ||
            strcmp(r->local, req->local) != 0 || strcmp(r->base, req->base) != 0 ||
            dl_train_formed(r))
            continue;
        (void)snprintf(r->state, sizeof(r->state), "queued");
        (void)snprintf(r->phase, sizeof(r->phase), "%s", DLHG_PHASE);
        (void)snprintf(r->detail, sizeof(r->detail),
                       "proof is green; waiting for z23 dev land release --seq=%lld",
                       r->seq);
        req->row = *r;
        req->found = true;
        return 1;
    }
    return 0;
}

bool dlhg_park(const struct dl_dirs *d, long long seq, const char *local,
               const char *base, struct dl_row *out)
{
    struct dlhg_request req = {.seq = seq, .local = local, .base = base};
    if (!dl_rows_edit(d, dlhg_park_rows, &req) || !req.found)
        return false;
    *out = req.row;
    return true;
}

void dlhg_release(struct dl_row *r)
{
    (void)snprintf(r->phase, sizeof(r->phase), "rebase");
    (void)snprintf(r->detail, sizeof(r->detail), "%s", DLHG_RELEASED);
}

bool dlhg_reuse(const struct dl_dirs *d, struct dl_row *r, const char *main,
                dlhg_proof_fn proof)
{
    char digest[65];
    if (strcmp(r->detail, DLHG_RELEASED) != 0 || r->publication_hold ||
        strcmp(r->base, main) != 0 || !dl_sha_ok(r->local) ||
        !dl_sha_ok(r->base) || !dl_sha_ok(r->tree) ||
        !r->proof_intent[0] || !proof(d, r, digest))
        return false;
    const char *args[] = {"--no-replace-objects", "checkout", "--quiet",
                          "--force", "--detach", r->local, NULL};
    return dl_git(d->wt, args, NULL, 0, DL_GIT_TIMEOUT_MS) == 0;
}

const char *dlhg_batch_outcome(int done, int landed, int parked, bool idle)
{
    if (!done || (parked && idle))
        return "idle";
    return landed ? "landed" : "parked";
}
