/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: the internal seam between the two publication advance TUs:
 * vcs_devloop_publication.c (the artifact phases, waiting-acceptance
 * through workspace-published) and vcs_devloop_publication_acks.c (the
 * network tail: provider announcement, storage acks, and the
 * source-reproduction ack). Every advance_* step in either file walks
 * the same prologue (resolve the queue paths, take the queue lock) and
 * the same epilogue (seal the receipt as an object, append it to the
 * receipts log), and every phase test is the same numeric range check;
 * those three helpers are defined in vcs_devloop_publication.c and
 * named here. NOT a public header: nothing outside
 * contexts/commons/modules/vcs/src/ includes this, and these names stay
 * invisible to every caller of vcs/vcs_devloop.h. */

#ifndef ZCL_VCS_VCS_DEVLOOP_PUBLICATION_PRIV_H
#define ZCL_VCS_VCS_DEVLOOP_PUBLICATION_PRIV_H

#include "vcs/vcs_devloop.h"
#include "platform/process_lock.h"

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>

/* Resolve the two well-known queue paths and take the publication queue
 * lock in one step. */
bool publication_queue_open(const char *repo_root,
                            char lock_path[PATH_MAX],
                            char log_path[PATH_MAX],
                            struct platform_process_lock *queue_lock);

/* The publication phase enum is one linear progression
 * (WAITING_ACCEPTANCE=1..SOURCE_REPRODUCED=9): "at or past phase X" is a
 * numeric range test. */
bool publication_phase_between(enum vcs_devloop_publication_phase phase,
                               enum vcs_devloop_publication_phase lo,
                               enum vcs_devloop_publication_phase hi);

/* Serialize, store, and append-to-log a freshly built publication receipt.
 * Every advance_* step ends this same way: seal the receipt as an object,
 * then make it discoverable in the append-only receipts log. */
bool publication_receipt_publish(
    const char *repo_root, const char *log_path,
    const struct vcs_devloop_publication_receipt *receipt,
    uint8_t receipt_root_out[32]);

#endif /* ZCL_VCS_VCS_DEVLOOP_PUBLICATION_PRIV_H */
