/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: implementation of lintc_sig.h. Defer cancellation while a lint gate
 * owns its cleanup critical section.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <signal.h>
#include <stddef.h>
#include "lintc_sig.h"

#if defined(_WIN32) && !defined(__CYGWIN__)
#include <stdatomic.h>
#include <stdlib.h>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

/* Cooperative cancellation only. Console notifications run on a separate
 * thread. Publish the last visible signal, the last blocked signal and the
 * gate in one lock-free transition so an unblock cannot lose a delivery.
 * There is no SIGHUP, forced-termination cleanup or POSIX wait status here. */
enum {
    LSC_BYTE = 255u, LSC_SHIFT = 8, LSC_BLOCKED = 1u << 16, LSC_ACTIVE = 1u << 17
};
static_assert(ATOMIC_INT_LOCK_FREE == 2 && SIGINT <= LSC_BYTE &&
              SIGTERM <= LSC_BYTE && SIGBREAK <= LSC_BYTE);
static atomic_uint lsc_state;
static const int lsc_signals[] = { SIGINT, SIGTERM, SIGBREAK };
enum { LSC_COUNT = sizeof lsc_signals / sizeof *lsc_signals };

static BOOL lsc_record(int sig)
{
    unsigned old = atomic_load(&lsc_state);
    do {
        if (!(old & LSC_ACTIVE))
            return FALSE;
        unsigned shift = old & LSC_BLOCKED ? LSC_SHIFT : 0;
        unsigned next = (old & ~(LSC_BYTE << shift)) | ((unsigned)sig << shift);
        if (atomic_compare_exchange_weak(&lsc_state, &old, next))
            return TRUE;
    } while (1);
}

/* Like util/signal_handler.c, Ctrl-Break requests termination. Lint needs
 * a removable callback to restore default dispositions. Let Windows
 * handle close, logoff and shutdown, which cannot be deferred here. */
static BOOL WINAPI lsc_console(DWORD event)
{
    if (event == CTRL_C_EVENT)
        return lsc_record(SIGINT);
    if (event == CTRL_BREAK_EVENT)
        return lsc_record(SIGTERM);
    return FALSE;
}

static void lsc_handler(int sig)
{
    /* UCRT resets its disposition before calling us for a local raise.
     * Console interrupts use the persistent callback above. */
    if (signal(sig, lsc_handler) == SIG_ERR)
        _Exit(2);
    lsc_record(sig);
}

#else

static volatile sig_atomic_t lsc_seen;

static const int lsc_signals[] = { SIGINT, SIGTERM, SIGHUP };

static void lsc_handler(int sig)
{
    lsc_seen = (sig_atomic_t)sig;
}

static void lsc_mask(int how)
{
    sigset_t set;
    sigemptyset(&set);
    for (size_t i = 0; i < sizeof lsc_signals / sizeof lsc_signals[0]; i++)
        sigaddset(&set, lsc_signals[i]);
    sigprocmask(how, &set, NULL);
}

#endif

int lsc_install(void)
{
#if defined(_WIN32) && !defined(__CYGWIN__)
    unsigned old = atomic_fetch_or(&lsc_state, LSC_ACTIVE | LSC_BLOCKED);
    void (*prior[LSC_COUNT])(int);
    size_t i = 0;
    for (; i < LSC_COUNT; i++) {
        prior[i] = signal(lsc_signals[i], lsc_handler);
        if (prior[i] == SIG_ERR)
            break;
    }
    if (i == LSC_COUNT && ((old & LSC_ACTIVE) || SetConsoleCtrlHandler(lsc_console, TRUE))) {
        /* Reinstall clears prior observations and preserves deferred delivery. */
        atomic_fetch_and(&lsc_state, ~LSC_BYTE);
        return 0;
    }
    while (i) {
        --i;
        if (signal(lsc_signals[i], prior[i]) == SIG_ERR)
            _Exit(2);
    }
    if (!(old & LSC_ACTIVE))
        atomic_store(&lsc_state, old);
    else if (!(old & LSC_BLOCKED))
        lsc_unblock();
    return -1;
#else
    struct sigaction sa = { .sa_handler = lsc_handler, .sa_flags = 0 };
    sigemptyset(&sa.sa_mask);
    lsc_mask(SIG_BLOCK);
    lsc_seen = 0;
    for (size_t i = 0; i < sizeof lsc_signals / sizeof lsc_signals[0]; i++) {
        if (sigaction(lsc_signals[i], &sa, NULL) != 0)
            return -1;
    }
    return 0;
#endif
}

void lsc_unblock(void)
{
#if defined(_WIN32) && !defined(__CYGWIN__)
    unsigned old = atomic_load(&lsc_state);
    while (old & LSC_BLOCKED) {
        unsigned deferred = (old >> LSC_SHIFT) & LSC_BYTE;
        unsigned next = (old & LSC_ACTIVE) | (deferred ? deferred : old & LSC_BYTE);
        if (atomic_compare_exchange_weak(&lsc_state, &old, next))
            break;
    }
#else
    lsc_mask(SIG_UNBLOCK);
#endif
}

void lsc_block(void)
{
#if defined(_WIN32) && !defined(__CYGWIN__)
    atomic_fetch_or(&lsc_state, LSC_BLOCKED);
#else
    lsc_mask(SIG_BLOCK);
#endif
}

int lsc_pending(void)
{
#if defined(_WIN32) && !defined(__CYGWIN__)
    return (int)(atomic_load(&lsc_state) & LSC_BYTE);
#else
    return (int)lsc_seen;
#endif
}

void lsc_reset_in_child(void)
{
#if defined(_WIN32) && !defined(__CYGWIN__)
    unsigned old = atomic_fetch_and(&lsc_state, LSC_BYTE);
    for (size_t i = 0; i < LSC_COUNT; i++)
        if (signal(lsc_signals[i], SIG_DFL) == SIG_ERR)
            _Exit(2);
    if ((old & LSC_ACTIVE) && !SetConsoleCtrlHandler(lsc_console, FALSE))
        _Exit(2);
    unsigned deferred = (old >> LSC_SHIFT) & LSC_BYTE;
    if (deferred && raise((int)deferred) != 0)
        _Exit(2);
#else
    struct sigaction sa = { .sa_handler = SIG_DFL };
    sigemptyset(&sa.sa_mask);
    for (size_t i = 0; i < sizeof lsc_signals / sizeof lsc_signals[0]; i++)
        sigaction(lsc_signals[i], &sa, NULL);
    lsc_mask(SIG_UNBLOCK);
#endif
}

void lsc_finish(int sig)
{
    lsc_reset_in_child();
    raise(sig);
}
