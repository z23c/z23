/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: termination-signal bookkeeping shared by lint gates that own a
 * scratch directory or a child process. The gate polls lsc_pending() after each
 * step, cleans up with signals blocked and ends with lsc_finish().
 */
#ifndef LINTC_SIG_H
#define LINTC_SIG_H

#include <signal.h>

/* Install with delivery blocked until lsc_unblock() so scratch creation
 * and registration stay together. Returns 0 or -1. POSIX blocks SIGINT,
 * SIGTERM and SIGHUP and uses persistent handlers without SA_RESTART.
 * Native Windows defers observation of Ctrl-C (SIGINT), Ctrl-Break
 * (SIGTERM) and local CRT raises of SIGINT, SIGTERM and SIGBREAK. The
 * latest deferred signal becomes visible on unblock. This is cooperative:
 * no SIGHUP, forced-termination cleanup or POSIX signal exit status. */
int lsc_install(void);
void lsc_unblock(void);
void lsc_block(void);
/* The latest delivered signal, or 0. Blocking preserves prior delivery. */
int lsc_pending(void);
/* Restore defaults and unblock. Called after fork on POSIX. */
void lsc_reset_in_child(void);
/* Restore defaults, unblock and raise sig. Returns only if raise fails. */
void lsc_finish(int sig);

#endif
