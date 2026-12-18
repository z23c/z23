/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * In-process thread CPU profiler. See util/thread_profile.h.
 *
 * Two thread snapshots `sample_ms` apart (per-thread user+system CPU-tick
 * delta over the window; name + current wchan; a one-line verdict).
 * Bounded, read-only, and robust to a thread that races the sample window.
 */

#include "util/thread_profile.h"

#include "json/json.h"
#include "util/safe_alloc.h"
#include "platform/time_compat.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
#elif defined(__APPLE__)
#include <mach/mach.h>
#include <pthread.h>
#include <unistd.h>
#else
#include <ctype.h>
#include <dirent.h>
#include <unistd.h>
#endif

/* Formatting failures leave a valid empty string whenever storage is supplied. */
static bool tp_format(char *out, size_t cap, const char *fmt, ...)
{
    if (!out || cap == 0) return false;
    if (!fmt) { out[0] = 0; return false; }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out, cap, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap) { out[0] = '\0'; return false; }
    return true;
}

static bool tp_add_ticks(uint64_t a, uint64_t b, uint64_t *out)
{
    if (!out || b > UINT64_MAX - a) return false;
    *out = a + b;
    return true;
}

static int64_t tp_round_int64(double value)
{
    /* 2^63 is exactly representable even when double cannot represent INT64_MAX. */
    if (value >= 0x1p63 - 0.5) return INT64_MAX;
    if (!(value > 0.0)) return 0;
    return (int64_t)(value + 0.5);
}

struct tp_entry {
    long     tid;
    uint64_t ticks1;      /* utime+stime at sample 1 */
    uint64_t ticks2;      /* utime+stime at sample 2 */
    bool     found2;
    char     name[32];    /* thread comm */
    char     wchan[48];   /* current kernel wait channel */
#if defined(_WIN32)
    HANDLE   handle;      /* retained so a recycled tid cannot change identity */
#endif
};

/* Read up to cap-1 bytes of `path` into `buf`, NUL-terminated. Returns bytes
 * read (0 on any failure — a racing thread whose file vanished is not fatal). */
#if !defined(__APPLE__) && !defined(_WIN32)
static size_t tp_read_file(const char *path, char *buf, size_t cap)
{
    if (!path || !buf || cap == 0) return 0;
    buf[0] = '\0';
    FILE *f = fopen(path, "re");
    if (!f) return 0;
    size_t n = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[n] = '\0';
    return n;
}

/* Advance over one space-separated stat field. */
static const char *tp_stat_field_end(const char **cursor)
{
    const char *p = *cursor;
    while (*p == ' ') p++;
    if (!*p) return NULL;
    *cursor = p;
    while (*p && *p != ' ') p++;
    return p;
}

static bool tp_stat_number(const char *token, const char *end, uint64_t *out)
{
    if (!isdigit((unsigned char)*token)) return false;
    char *parsed;
    errno = 0;
    unsigned long long value = strtoull(token, &parsed, 10);
    if (errno == ERANGE || parsed != end || value > UINT64_MAX) return false;
    *out = (uint64_t)value;
    return true;
}

/* The comm field can contain ')' and spaces, so start after the last ')'. */
static bool tp_parse_stat_ticks(const char *stat, uint64_t *out)
{
    if (!stat || !out) return false;
    const char *p = strrchr(stat, ')');
    if (!p) return false;
    p++;
    uint64_t utime = 0, stime = 0;
    for (int idx = 0; idx <= 12; idx++) {
        const char *end = tp_stat_field_end(&p);
        if (!end) return false;
        if (idx == 11 && !tp_stat_number(p, end, &utime)) return false;
        if (idx == 12 && !tp_stat_number(p, end, &stime)) return false;
        p = end;
    }
    return tp_add_ticks(utime, stime, out);
}
#endif /* !__APPLE__ && !_WIN32 */

/* Windows has no /proc thread tree. Retain an opened thread handle across
 * both samples so a recycled numeric thread id cannot change identity, and
 * read kernel+user CPU time from GetThreadTimes in 100-nanosecond ticks. */
#if defined(_WIN32)
static uint64_t tp_filetime_ticks(const FILETIME *time)
{
    return ((uint64_t)time->dwHighDateTime << 32) | time->dwLowDateTime;
}

static bool tp_read_handle_ticks(HANDLE thread, uint64_t *out)
{
    FILETIME created, exited, kernel, user;
    if (!thread || !GetThreadTimes(thread, &created, &exited, &kernel, &user))
        return false;
    return tp_add_ticks(tp_filetime_ticks(&kernel), tp_filetime_ticks(&user), out);
}

static int tp_collect_sample1(struct tp_entry *e, int cap, int64_t clk_tck)
{
    (void)clk_tck;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return -1;
    THREADENTRY32 entry = { .dwSize = sizeof(entry) };
    DWORD process = GetCurrentProcessId();
    int n = 0;
    if (Thread32First(snapshot, &entry)) {
        do {
            if (entry.th32OwnerProcessID != process || n >= cap) continue;
            HANDLE thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION,
                                       FALSE, entry.th32ThreadID);
            uint64_t ticks = 0;
            if (!thread || !tp_read_handle_ticks(thread, &ticks)) {
                if (thread) CloseHandle(thread);
                continue;
            }
            e[n].tid = (long)entry.th32ThreadID;
            e[n].ticks1 = ticks;
            e[n].ticks2 = ticks;
            e[n].found2 = false;
            e[n].handle = thread;
            tp_format(e[n].name, sizeof(e[n].name), "tid-%lu",
                     (unsigned long)entry.th32ThreadID);
            tp_format(e[n].wchan, sizeof(e[n].wchan), "-");
            n++;
        } while (Thread32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return n;
}

static void tp_collect_sample2(struct tp_entry *e, int n, int64_t clk_tck)
{
    (void)clk_tck;
    for (int i = 0; i < n; i++) {
        uint64_t ticks = 0;
        e[i].found2 = tp_read_handle_ticks(e[i].handle, &ticks);
        if (e[i].found2) e[i].ticks2 = ticks;
    }
}

static void tp_entries_close(struct tp_entry *e, int n)
{
    for (int i = 0; i < n; i++)
        if (e[i].handle) CloseHandle(e[i].handle);
}
#endif /* _WIN32 */

/* Darwin has no /proc/self/task: the same two snapshots come from Mach. Each
 * entry is keyed by the stable thread identifier (THREAD_IDENTIFIER_INFO), and
 * cpu time (THREAD_BASIC_INFO user+system, seconds+microseconds) is scaled
 * into the same clk_tck tick unit the /proc sampler reports, so the shared
 * delta/verdict math below is identical on both platforms. wchan has no Mach
 * equivalent ("-"); the pthread name (or "?") stands in for comm. */
#if defined(__APPLE__)
static bool tp_mach_ticks(thread_act_t thread, int64_t clk_tck, uint64_t *out)
{
    struct thread_basic_info info;
    mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
    if (thread_info(thread, THREAD_BASIC_INFO, (thread_info_t)&info,
                    &count) != KERN_SUCCESS)
        return false; /* raced out of the task — skip */
    if (!out || clk_tck <= 0 || info.user_time.seconds < 0 ||
        info.system_time.seconds < 0 || info.user_time.microseconds < 0 ||
        info.system_time.microseconds < 0 || info.user_time.microseconds >= 1000000 ||
        info.system_time.microseconds >= 1000000) return false;
    uint64_t seconds = (uint64_t)info.user_time.seconds +
                       (uint64_t)info.system_time.seconds;
    uint64_t micros = (uint64_t)info.user_time.microseconds +
                      (uint64_t)info.system_time.microseconds;
    seconds += micros / 1000000u;
    micros %= 1000000u;
    uint64_t rate = (uint64_t)clk_tck;
    if (seconds > UINT64_MAX / rate) return false;
    uint64_t whole = seconds * rate;
    /* Split rate before multiplication so the fractional term cannot overflow. */
    uint64_t fraction = micros * (rate / 1000000u) +
                        micros * (rate % 1000000u) / 1000000u;
    return tp_add_ticks(whole, fraction, out);
}

static uint64_t tp_mach_id(thread_act_t thread)
{
    struct thread_identifier_info id;
    mach_msg_type_number_t count = THREAD_IDENTIFIER_INFO_COUNT;
    if (thread_info(thread, THREAD_IDENTIFIER_INFO, (thread_info_t)&id,
                    &count) != KERN_SUCCESS)
        return 0;
    return id.thread_id <= LONG_MAX ? id.thread_id : 0;
}

static void tp_mach_name(thread_act_t thread, char *out, size_t cap)
{
    if (!out || cap == 0) return;
    pthread_t pthread = pthread_from_mach_thread_np(thread);
    if (pthread && pthread_getname_np(pthread, out, cap) == 0 && out[0])
        return;
    tp_format(out, cap, "?");
}

static void tp_mach_update(struct tp_entry *e, int n, uint64_t id,
                           uint64_t ticks, thread_act_t thread)
{
    for (int j = 0; j < n; j++) {
        if ((uint64_t)e[j].tid != id) continue;
        e[j].ticks2 = ticks;
        e[j].found2 = true;
        tp_mach_name(thread, e[j].name, sizeof(e[j].name));
        break;
    }
}

static bool tp_mach_list_release(thread_act_array_t list,
                                 mach_msg_type_number_t count)
{
    return !list || vm_deallocate(mach_task_self(), (vm_address_t)list,
                                  (vm_size_t)count * sizeof(*list)) == KERN_SUCCESS;
}

static void tp_mach_first(struct tp_entry *entry, uint64_t id, uint64_t ticks,
                          thread_act_t thread)
{
    entry->tid = (long)id;
    entry->ticks1 = ticks;
    entry->ticks2 = ticks;
    entry->found2 = false;
    tp_mach_name(thread, entry->name, sizeof(entry->name));
    tp_format(entry->wchan, sizeof(entry->wchan), "-");
}

/* Snapshot every live thread's identifier + cpu ticks (+ name at sample 1).
 * Returns the count, or -1 when the thread list cannot be read. */
static int tp_mach_collect(struct tp_entry *e, int cap, int64_t clk_tck,
                           bool sample1)
{
    thread_act_array_t list = NULL;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &list, &count) != KERN_SUCCESS)
        return -1;
    int n = 0;
    bool released = true;
    for (mach_msg_type_number_t i = 0; i < count; i++) {
        uint64_t id = tp_mach_id(list[i]);
        uint64_t t = 0;
        bool observed = id && tp_mach_ticks(list[i], clk_tck, &t);
        if (observed && sample1 && n < cap) {
            tp_mach_first(&e[n], id, t, list[i]);
            n++;
        } else if (observed && !sample1) {
            tp_mach_update(e, cap, id, t, list[i]);
        }
        if (mach_port_deallocate(mach_task_self(), list[i]) != KERN_SUCCESS)
            released = false;
    }
    if (!tp_mach_list_release(list, count))
        released = false;
    if (!released) n = -1;
    return n;
}

static int tp_collect_sample1(struct tp_entry *e, int cap, int64_t clk_tck)
{
    return tp_mach_collect(e, cap, clk_tck, true);
}

static void tp_collect_sample2(struct tp_entry *e, int n, int64_t clk_tck)
{
    (void)tp_mach_collect(e, n, clk_tck, false);
}

static void tp_entries_close(struct tp_entry *e, int n)
{
    (void)e;
    (void)n;
}
#endif /* __APPLE__ */

/* Read one thread's cpu ticks from /proc/self/task/<tid>/stat. */
#if !defined(__APPLE__) && !defined(_WIN32)
static bool tp_read_ticks(long tid, uint64_t *out)
{
    char path[64];
    if (!tp_format(path, sizeof(path), "/proc/self/task/%ld/stat", tid)) return false;
    char buf[512];
    if (tp_read_file(path, buf, sizeof(buf)) == 0) return false;
    return tp_parse_stat_ticks(buf, out);
}

static void tp_read_name(long tid, char *out, size_t cap)
{
    if (!out || cap == 0) return;
    out[0] = 0;
    char path[64];
    if (!tp_format(path, sizeof(path), "/proc/self/task/%ld/comm", tid)) return;
    char buf[64];
    size_t n = tp_read_file(path, buf, sizeof(buf));
    if (n == 0) { tp_format(out, cap, "?"); return; }
    /* strip trailing newline */
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
    tp_format(out, cap, "%s", buf[0] ? buf : "?");
}

static void tp_read_wchan(long tid, char *out, size_t cap)
{
    if (!out || cap == 0) return;
    out[0] = 0;
    char path[64];
    if (!tp_format(path, sizeof(path), "/proc/self/task/%ld/wchan", tid)) return;
    char buf[64];
    size_t n = tp_read_file(path, buf, sizeof(buf));
    if (n == 0) { tp_format(out, cap, "?"); return; }
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
    /* wchan is "0" when the thread is running (not sleeping). */
    if (!buf[0] || strcmp(buf, "0") == 0) tp_format(out, cap, "-");
    else tp_format(out, cap, "%s", buf);
}

/* Collect the numeric tids currently under /proc/self/task into e[].tid,
 * recording sample-1 ticks and the thread name. Returns the count. */
static int tp_collect_sample1(struct tp_entry *e, int cap, int64_t clk_tck)
{
    (void)clk_tck; /* the /proc sampler reads ticks already in clk_tck units */
    DIR *d = opendir("/proc/self/task");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while (n < cap && (de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char *end;
        errno = 0;
        long tid = strtol(de->d_name, &end, 10);
        if (errno == ERANGE || *end || tid <= 0) continue;
        uint64_t t = 0;
        if (!tp_read_ticks(tid, &t)) continue; /* raced away — skip */
        e[n].tid = tid;
        e[n].ticks1 = t;
        e[n].ticks2 = t;
        e[n].found2 = false;
        tp_read_name(tid, e[n].name, sizeof(e[n].name));
        tp_format(e[n].wchan, sizeof(e[n].wchan), "-");
        n++;
    }
    closedir(d);
    return n;
}

/* Re-read each known tid for sample-2 ticks + current wchan/name. A tid that
 * vanished stays found2=false and is dropped from the report. */
static void tp_collect_sample2(struct tp_entry *e, int n, int64_t clk_tck)
{
    (void)clk_tck;
    for (int i = 0; i < n; i++) {
        uint64_t t = 0;
        if (!tp_read_ticks(e[i].tid, &t)) continue; /* exited mid-window */
        e[i].ticks2 = t;
        e[i].found2 = true;
        tp_read_wchan(e[i].tid, e[i].wchan, sizeof(e[i].wchan));
        tp_read_name(e[i].tid, e[i].name, sizeof(e[i].name));
    }
}

static void tp_entries_close(struct tp_entry *e, int n)
{
    (void)e;
    (void)n;
}
#endif /* !__APPLE__ && !_WIN32 */

static int tp_cmp_desc(const void *a, const void *b)
{
    const struct tp_entry *x = a, *y = b;
    uint64_t dx = x->found2 && x->ticks2 >= x->ticks1 ? (x->ticks2 - x->ticks1) : 0;
    uint64_t dy = y->found2 && y->ticks2 >= y->ticks1 ? (y->ticks2 - y->ticks1) : 0;
    if (dx < dy) return 1;
    if (dx > dy) return -1;
    return 0;
}

/* Adds one row per reported thread, busiest first; returns the row count and
 * the busiest thread's name and CPU fraction of the sample window. */
static int tp_report_threads(const struct tp_entry *e, int n, int top_n,
                             int64_t clk_tck, double elapsed_ms,
                             struct json_value *threads, const char **busiest,
                             double *busiest_fraction)
{
    int reported = 0;
    for (int i = 0; i < n && reported < top_n; i++) {
        if (!e[i].found2 || e[i].ticks2 < e[i].ticks1) continue;
        uint64_t delta = e[i].ticks2 - e[i].ticks1;
        double cpu_ms = (double)delta * 1000.0 / (double)clk_tck;
        double frac = elapsed_ms > 0 ? cpu_ms / elapsed_ms : 0.0;

        struct json_value item;
        json_init(&item);
        json_set_object(&item);
        json_push_kv_int(&item, "tid", (int64_t)e[i].tid);
        json_push_kv_str(&item, "name", e[i].name);
        json_push_kv_int(&item, "cpu_ms", tp_round_int64(cpu_ms));
        json_push_kv_int(&item, "cpu_pct", tp_round_int64(frac * 100.0));
        json_push_kv_str(&item, "wchan", e[i].wchan);
        json_push_back(threads, &item);
        json_free(&item);

        if (reported == 0) {
            *busiest = e[i].name;
            *busiest_fraction = frac;
        }
        reported++;
    }
    return reported;
}

static bool tp_wchan_is_io(const char *w)
{
    return strstr(w, "jbd2") || strstr(w, "io_schedule") ||
           strstr(w, "wait_on_page") || strstr(w, "balance_dirty") ||
           strstr(w, "blk_") || strstr(w, "wbt_");
}

/* Classify: a clearly cpu-bound top thread, an io/journal wait, else idle.
 * jbd2 is the ext4 journal daemon; our threads block on it via a wchan that
 * contains "jbd2" (e.g. jbd2_log_wait_commit). */
static const char *tp_verdict(const struct tp_entry *e, int n,
                              const char *busiest, double busiest_fraction,
                              char *buf, size_t buf_len)
{
    if (busiest_fraction >= 0.50) {
        return tp_format(buf, buf_len, "cpu-bound in %s", busiest) ? buf : "idle";
    }
    for (int i = 0; i < n; i++) {
        if (!e[i].found2 || !tp_wchan_is_io(e[i].wchan)) continue;
        return tp_format(buf, buf_len, "io-wait in %s", e[i].wchan) ? buf : "idle";
    }
    if (busiest_fraction >= 0.05) {
        return tp_format(buf, buf_len, "light load, busiest %s", busiest) ? buf : "idle";
    }
    return "idle";
}

static int tp_clamp(int value, int min, int max)
{
    if (value < min) return min;
    if (value > max) return max;
    return value;
}

static double tp_elapsed_ms(int64_t start, int sample_ms)
{
    int64_t end = platform_time_monotonic_us();
    int64_t elapsed = start >= 0 && end > start ? end - start : 0;
    if (elapsed <= 0) elapsed = (int64_t)sample_ms * 1000;
    return (double)elapsed / 1000.0;
}

bool thread_profile_sample(const struct thread_profile_opts *opts,
                           struct json_value *out)
{
    if (!out) return false;
    json_set_object(out);

    int sample_ms = tp_clamp(opts ? opts->sample_ms : 1000, 50, 60000);
    int top_n = tp_clamp(opts ? opts->top_n : 8, 1, THREAD_PROFILE_TOP_MAX);

    struct tp_entry *e =
        zcl_malloc(sizeof(*e) * THREAD_PROFILE_MAX, "thread_profile.entries");
    if (!e) return false;

#if defined(_WIN32)
    int64_t clk_tck = INT64_C(10000000);
#else
    int64_t clk_tck = sysconf(_SC_CLK_TCK);
    if (clk_tck <= 0) clk_tck = 100;
#endif

    int64_t t0 = platform_time_monotonic_us();
    int n = tp_collect_sample1(e, THREAD_PROFILE_MAX, clk_tck);
    if (n < 0) { free(e); return false; }

    platform_sleep_ms(sample_ms);

    tp_collect_sample2(e, n, clk_tck);
    double elapsed_ms = tp_elapsed_ms(t0, sample_ms);

    qsort(e, (size_t)n, sizeof(*e), tp_cmp_desc);

    /* Verdict from the busiest thread that survived both samples. */
    char verdict_buf[96];
    const char *busiest = "-";
    double busiest_fraction = 0.0;

    struct json_value threads;
    json_init(&threads);
    json_set_array(&threads);
    int reported = tp_report_threads(e, n, top_n, clk_tck, elapsed_ms,
                                     &threads, &busiest, &busiest_fraction);
    const char *verdict = tp_verdict(e, n, busiest, busiest_fraction,
                                     verdict_buf, sizeof(verdict_buf));

    json_push_kv_int(out, "sample_ms", (int64_t)sample_ms);
    json_push_kv_int(out, "sampled_threads", (int64_t)n);
    json_push_kv_int(out, "reported_threads", (int64_t)reported);
    json_push_kv_int(out, "clk_tck", clk_tck);
    json_push_kv_str(out, "busiest_thread", busiest);
    json_push_kv_str(out, "verdict", verdict);
    json_push_kv(out, "threads", &threads);
    json_free(&threads);

    tp_entries_close(e, n);
    free(e);
    return true;
}
