/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Share the wallet's thread and synchronization primitives. */
#ifndef ZW_THREAD_H
#define ZW_THREAD_H

#include <stdbool.h>
#include <stdint.h>
#include "platform/time_compat.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <process.h>

typedef HANDLE zw_thread;
typedef SRWLOCK zw_mutex;
typedef CONDITION_VARIABLE zw_cond;
#define ZW_MUTEX_INIT SRWLOCK_INIT
#define ZW_THREAD_MAIN unsigned __stdcall
typedef ZW_THREAD_MAIN (*zw_thread_fn)(void *);
void zw_sleep_ms(int ms);
int zw_packed_font_once(long *unused, void (*load)(void));

static inline bool zw_thread_start(zw_thread *t, zw_thread_fn fn, void *arg)
{
    *t = (HANDLE)_beginthreadex(NULL, 0, fn, arg, 0, NULL);
    return *t != NULL;
}

static inline void zw_thread_detach(zw_thread t) { CloseHandle(t); }
static inline void zw_thread_join(zw_thread t)
{
    WaitForSingleObject(t, INFINITE);
    zw_thread_detach(t);
}

static inline bool zw_mutex_init(zw_mutex *m) { InitializeSRWLock(m); return true; }
static inline void zw_mutex_destroy(zw_mutex *m) { (void)m; }
static inline void zw_mutex_lock(zw_mutex *m) { AcquireSRWLockExclusive(m); }
static inline void zw_mutex_unlock(zw_mutex *m) { ReleaseSRWLockExclusive(m); }
static inline bool zw_cond_init(zw_cond *c) { InitializeConditionVariable(c); return true; }
static inline void zw_cond_destroy(zw_cond *c) { (void)c; }
static inline void zw_cond_signal(zw_cond *c) { WakeConditionVariable(c); }
static inline void zw_cond_wait(zw_cond *c, zw_mutex *m, uint32_t ms)
{
    SleepConditionVariableSRW(c, m, ms, 0);
}
#else
#include <pthread.h>
#include <time.h>

typedef pthread_t zw_thread;
typedef pthread_mutex_t zw_mutex;
typedef pthread_cond_t zw_cond;
#define ZW_MUTEX_INIT PTHREAD_MUTEX_INITIALIZER
#define ZW_THREAD_MAIN void *
typedef ZW_THREAD_MAIN (*zw_thread_fn)(void *);
static inline void zw_sleep_ms(int ms) { platform_sleep_ms(ms); }

static inline bool zw_thread_start(zw_thread *t, zw_thread_fn fn, void *arg)
{
    return pthread_create(t, NULL, fn, arg) == 0;
}

static inline void zw_thread_detach(zw_thread t) { pthread_detach(t); }
static inline void zw_thread_join(zw_thread t) { pthread_join(t, NULL); }
static inline bool zw_mutex_init(zw_mutex *m) { return pthread_mutex_init(m, NULL) == 0; }
static inline void zw_mutex_destroy(zw_mutex *m) { pthread_mutex_destroy(m); }
static inline void zw_mutex_lock(zw_mutex *m) { pthread_mutex_lock(m); }
static inline void zw_mutex_unlock(zw_mutex *m) { pthread_mutex_unlock(m); }
static inline bool zw_cond_init(zw_cond *c) { return pthread_cond_init(c, NULL) == 0; }
static inline void zw_cond_destroy(zw_cond *c) { pthread_cond_destroy(c); }
static inline void zw_cond_signal(zw_cond *c) { pthread_cond_signal(c); }
static inline void zw_cond_wait(zw_cond *c, zw_mutex *m, uint32_t ms)
{
    if (ms == UINT32_MAX) {
        pthread_cond_wait(c, m);
        return;
    }
    struct timespec until;
    if (!timespec_get(&until, TIME_UTC)) return;
    until.tv_sec += (time_t)(ms / 1000);
    until.tv_nsec += (long)(ms % 1000) * 1000000;
    if (until.tv_nsec >= 1000000000L) { until.tv_sec++; until.tv_nsec -= 1000000000L; }
    pthread_cond_timedwait(c, m, &until);
}
#endif

#endif
