/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#ifndef ZCL_SELF_HEAL_SUPERVISOR_H
#define ZCL_SELF_HEAL_SUPERVISOR_H

#include <stdbool.h>

struct main_state;

/* Register the self-heal engine's liveness contract as a child of the
 * operations supervisor domain (`g_op_sup`) and wire it to `ms`.
 *
 * The engine (condition detect/remedy passes, the blocker escape sweep, the
 * remedy ladder) does NOT run on the supervisor sweep thread: its detect()
 * probes and remedies can each run for seconds (SQL over a 3.1M-header
 * progress store, a reducer-frontier reconcile, a point-in-time chainstate
 * copy), and a heavy pass on the root sweep thread freezes
 * supervisor_sweep_heartbeat() past the 30 s backstop otherwise. The
 * contract therefore carries NO on_tick — the sweep only SUPERVISES the
 * runner's heartbeat, naming a `self_heal.worker_wedged` blocker (never a
 * frozen liveness root) if a remedy hangs past the stall deadline. Call
 * self_heal_start() to spawn the dedicated runner thread that actually drives
 * the engine.
 *
 * Idempotent: a no-op if `ms` is NULL or the engine is already registered. On
 * registration failure (registry full), logs a warning AND sets a PERMANENT
 * "self_heal.unsupervised" blocker + emits EV_OPERATOR_NEEDED. */
void self_heal_register(struct main_state *ms);

/* Start the condition runner and its supervised service-state observer
 * after self_heal_register(). Idempotent. Returns true when both threads
 * started. Startup failures are logged and any partial start is rolled back.
 * Both threads exit on the global shutdown flag. */
bool self_heal_start(void);

/* Non-blocking: ask the runner to stop without joining it, so a later
 * self_heal_stop() waits less. Safe from any thread, idempotent, and a no-op
 * if the runner never started. */
void self_heal_request_stop(void);

/* Stop and join the condition runner and its service-state observer.
 * Idempotent and safe before start. */
void self_heal_stop(void);

#ifdef ZCL_TESTING
/* Reset module state (stops the runner, clears g_ms/g_id/g_registered). */
void self_heal_test_reset(void);

/* Install the pause-hold condition filter without registering the runner. */
void self_heal_test_install_hold_filter(void);

/* Run one registered self-heal pass without starting the periodic worker. */
void self_heal_test_run_once(void);

/* Observe the optional worker after its readiness probe and after each poll
 * completes or defers. Install and clear while the worker is stopped. */
typedef void (*self_heal_test_service_poll_fn)(bool before_driver);
void self_heal_test_set_service_poll_hook(self_heal_test_service_poll_fn hook);
/* Start only the observer after registration, with passes driven by the test. */
bool self_heal_test_start_service_poll(void);
#endif

#endif /* ZCL_SELF_HEAL_SUPERVISOR_H */
