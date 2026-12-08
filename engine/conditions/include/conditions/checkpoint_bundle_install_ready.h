/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * checkpoint_bundle_install_ready — the mid-session RETRY that finishes the
 * fresh-boot instant-on install. On a genuinely fresh node the staged
 * compiled-checkpoint bundle cannot install at app_init: the validated header
 * chain has not yet reached the checkpoint height, so the boot-time autodetect
 * DEFERS (fail-open, never .failed — see config/consensus_state_install_runtime.h
 * retriable_headers_not_ready). This condition watches the header chain climb;
 * the moment it genuinely OWNS the compiled checkpoint block
 * (consensus_state_checkpoint_header_ready) AND a bundle is still staged AND the
 * node has not already folded past the checkpoint, it ARMS the durable
 * install-on-next-boot request (the bounded 1c budget) and requests a supervised
 * respawn — reusing the SAME concurrency-safe pattern as the shielded ladder's
 * Rung B, so the atomic installer runs at the next single-threaded boot rather
 * than racing the live reducer. Bounded end-to-end: the 1c budget caps respawns,
 * and a TERMINAL budget stops the remedy (operator paged). */

#ifndef ZCL_CONDITIONS_CHECKPOINT_BUNDLE_INSTALL_READY_H
#define ZCL_CONDITIONS_CHECKPOINT_BUNDLE_INSTALL_READY_H

#include <stdbool.h>
#include <stdint.h>

void register_checkpoint_bundle_install_ready(void);

/* Boot pre-arm (the fresh cold-start path): arm the 28-header rung window
 * walk for (rung_h, rung_hash) NOW. Boot calls this when a staged rung
 * bundle's install deferred on the not-yet-durable window, so the FIRST
 * connected peer completes the walk in one round trip and this condition
 * stages it — instead of the node first fetching a stale compiled-checkpoint
 * single header, refusing it, and re-arming round by round. Records the walk
 * as this condition's own held walk (a stall re-arms it; the attempt budget
 * does not latch while it waits) and as the engine-held walk the sibling
 * single-header repair refuses to clobber. Returns false only for invalid
 * args. */
bool checkpoint_bundle_install_ready_boot_arm_window(int32_t rung_h,
                                                     const uint8_t rung_hash[32]);

/* True while an engine-armed window walk (the boot pre-arm above or this
 * condition's own arm) is still held by the net fetch for EXACTLY this rung —
 * in flight, or complete and waiting to be staged. The single-header repair
 * consults this so its checkpoint_header_fetch_arm() never resets an armed
 * walk (that single-mode arm clears the core window state). */
bool checkpoint_bundle_window_walk_holds(int32_t rung_h, const uint8_t hash[32]);

#ifdef ZCL_TESTING
struct main_state;
/* Reset all module-static state + the condition's engine state between tests. */
void checkpoint_bundle_install_ready_test_reset(void);
/* Override the runtime main_state / datadir the detect+remedy read (NULL/"" =
 * fall back to the live runtime accessors). */
void checkpoint_bundle_install_ready_test_set_main_state(struct main_state *ms);
void checkpoint_bundle_install_ready_test_set_datadir(const char *datadir);
/* Suppress the real respawn/shutdown so a test can exercise arm + budget
 * bounding without tearing the process down. */
void checkpoint_bundle_install_ready_test_suppress_restart(bool suppress);
/* How many times the remedy has run since the last reset. */
int checkpoint_bundle_install_ready_test_remedy_calls(void);
/* Directly drive detect()/remedy() for the focused test. */
bool checkpoint_bundle_install_ready_test_detect(void);
int checkpoint_bundle_install_ready_test_remedy(void);
/* The condition's progressing() answer for this round. */
bool checkpoint_bundle_install_ready_test_progressing(void);
/* The condition's witness answer now. */
bool checkpoint_bundle_install_ready_test_witness(void);
#endif

#endif /* ZCL_CONDITIONS_CHECKPOINT_BUNDLE_INSTALL_READY_H */
