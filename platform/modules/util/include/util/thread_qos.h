/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Background thread OS-QoS armor (lane/os-armor). One knob:
 * zcl_thread_qos_background() — call it once, at thread start, from a
 * genuinely-background bulk worker (catalog/backfill jobs, the background
 * validation walker, similar linger workers). NEVER call it from the
 * reducer pipeline, net, RPC, or tip-follow threads — those must stay
 * responsive and are scheduled normally.
 */

#ifndef ZCL_THREAD_QOS_H
#define ZCL_THREAD_QOS_H

#include <pthread.h>
#include <stdbool.h>

/* Apply background QoS to the CALLING thread. On Linux:
 *   - CPU: SCHED_BATCH scheduling class (sched_setscheduler). The kernel
 *     treats the thread as CPU-bound/non-interactive — it is still fully
 *     scheduled (no starvation, unlike SCHED_IDLE), it just yields to
 *     interactive threads more readily. Needs no special privilege.
 *   - I/O: IOPRIO_CLASS_IDLE I/O priority (ioprio_set syscall — no glibc
 *     wrapper exists, so the syscall is hand-rolled). The thread only gets
 *     disk I/O when no other process wants the device.
 *
 * On Windows, background mode lowers the calling thread's CPU, I/O and memory
 * priorities. If background mode is denied, try THREAD_PRIORITY_BELOW_NORMAL.
 * Execution-speed throttling is advisory and does not affect the result.
 *
 * The worker keeps running if a priority change fails. The return value is
 * true when both Linux settings apply, when the macOS class applies, or when
 * Windows accepts background mode or the CPU fallback. Callers may ignore
 * the result. Repeated calls are safe. Only the first successful application
 * per process is logged so short-burst worker pools cannot flood the log. */
bool zcl_thread_qos_background(void);

#if defined(_WIN32) && defined(ZCL_TESTING)
enum {
    ZCL_THREAD_QOS_TEST_DENY_BACKGROUND_MODE = 1u << 0,
    ZCL_THREAD_QOS_TEST_DENY_BELOW_NORMAL = 1u << 1,
    ZCL_THREAD_QOS_TEST_DENY_ECO_QOS = 1u << 2,
};

/* Inject the selected failures on the calling thread. Zero clears them. */
void zcl_thread_qos_test_set_faults(unsigned int faults);
#endif

/* Mark an already-initialized pthread attribute for background work. Darwin
 * applies QOS_CLASS_BACKGROUND at creation time, before the new thread can run
 * any user code; other hosts leave the attribute unchanged because their
 * background CPU/I/O controls are calling-thread operations. The worker must
 * still call zcl_thread_qos_background() on entry: that supplies Linux I/O
 * priority and is an idempotent confirmation of the Darwin class.
 *
 * Returns false (logged) for NULL or when Darwin refuses the attribute. The
 * caller retains ownership and must pthread_attr_destroy() the attribute. */
bool zcl_thread_qos_background_attr(pthread_attr_t *attr);

#endif /* ZCL_THREAD_QOS_H */
