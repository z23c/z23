/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Capture trusted native Windows subprocesses through bounded pipes. */
#include "spawn_binary_internal.h"

#if defined(_WIN32)
#include "base/safe_alloc.h"
#include "platform/process_lifecycle.h"
#include "platform/windows_path.h"
#include "util/log_macros.h"

#include <stdlib.h>

enum {
    SPAWN_POLL_MS = 5,
    SPAWN_REAP_MS = 5000,
    SPAWN_KILLED_STATUS = 137,
};

struct spawn_windows_env {
    char *bytes;
    const char **entries;
};

static bool spawn_windows_environment(struct spawn_windows_env *env)
{
    wchar_t *wide = GetEnvironmentStringsW();
    if (!wide) return false;
    const wchar_t *end = wide;
    size_t count = 0;
    for (; *end; end += wcslen(end) + 1) count++;
    int size = end - wide < INT_MAX ? (int)(end - wide) + 1 : 0;
    int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, size,
                                   NULL, 0, NULL, NULL);
    if (bytes > 0)
        env->bytes = zcl_malloc((size_t)bytes, "spawn-Windows-environment");
    bool copied = env->bytes && WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        wide, size, env->bytes, bytes, NULL, NULL) == bytes;
    FreeEnvironmentStringsW(wide);
    if (!copied) return false;
    env->entries = zcl_calloc(count + 1, sizeof(*env->entries), "spawn-Windows-env-entries");
    if (!env->entries) return false;
    size_t at = 0;
    for (const char *p = env->bytes; *p; p += strlen(p) + 1) {
        /* Skip Windows' drive-CWD entries and the parent result-envelope mode. */
        if (*p != '=' && _strnicmp(p, "Z23_OUTPUT=", sizeof("Z23_OUTPUT=") - 1) != 0)
            env->entries[at++] = p;
    }
    return true;
}

static DWORD spawn_windows_explicit_image(const wchar_t *name, wchar_t *path)
{
    wchar_t *basename = NULL;
    DWORD len = GetFullPathNameW(name, 32768, path, &basename);
    if (!len || len >= 32768 || !basename || !*basename) return 0;
    if (wcschr(basename, L'.')) return len;
    if (len >= 32768 - 4) return 0;
    wmemcpy(path + len, L".exe", 5);
    return len + 4;
}

static DWORD spawn_windows_search(const wchar_t *name, wchar_t *path)
{
    /* Search only PATH for a bare name, without an implicit current directory. */
    wchar_t search[32768];
    DWORD len = GetEnvironmentVariableW(L"PATH", search, 32768);
    if (!len || len >= 32768) return 0;
    return SearchPathW(search, name, L".exe", 32768, path, NULL);
}

static bool spawn_windows_image(const char *name, char *image, size_t capacity)
{
    wchar_t wide[32768], path[32768];
    if (!platform_windows_wide_path(name, wide)) return false;
    DWORD len = wcspbrk(wide, L"\\/:") ? spawn_windows_explicit_image(wide, path)
                                        : spawn_windows_search(wide, path);
    if (!len || len >= 32768 || !platform_windows_prefix_extended(path, len)) return false;
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY) &&
           platform_windows_copy_utf8(path, image, capacity);
}

struct spawn_windows_stream {
    uintptr_t handle;
    unsigned char *tail;
    size_t tail_len;
    uint64_t total;
    bool eof;
};

struct spawn_windows_capture {
    struct platform_process process;
    struct spawn_windows_stream output, error;
    const struct zcl_spawn_windows_options *opts;
    unsigned char *bytes;
    size_t limit, used;
    ULONGLONG started;
    uint32_t exit_code;
    bool exited, timed_out, cancelled, overflow, refused;
};

static bool spawn_windows_start(struct spawn_windows_capture *c, const char *const argv[])
{
    char image[32768 * 4];
    struct spawn_windows_env env = {0};
    struct platform_process_options child = {
        .argv = argv, .image = image, .cwd = c->opts->cwd};
    bool have_input = spawn_windows_image(argv[0], image, sizeof(image)) &&
        spawn_windows_environment(&env);
    child.env = env.entries;
    platform_process_init(&c->process);
    uintptr_t *error = c->error.tail ? &c->error.handle : NULL;
    bool started = have_input && platform_process_start_windows_capture(
        &c->process, &child, &c->output.handle, error, c->opts->merge);
    free(env.entries);
    free(env.bytes);
    if (!started) return false;
    c->started = GetTickCount64();
    zcl_spawn_windows_count_launch();
    if (c->opts->measure) {
        c->opts->measure->launched = true;
        c->opts->measure->pid = (int)c->process.pid;
    }
    return true;
}

static void spawn_windows_tail(struct spawn_windows_stream *stream,
                               const unsigned char *data, size_t n)
{
    size_t cap = ZCL_SPAWN_EVIDENCE_TAIL;
    stream->total = UINT64_MAX - stream->total < n ? UINT64_MAX : stream->total + n;
    if (n >= cap) {
        memcpy(stream->tail, data + n - cap, cap);
        stream->tail_len = cap;
        return;
    }
    if (stream->tail_len > cap - n) {
        size_t keep = cap - n;
        memmove(stream->tail, stream->tail + stream->tail_len - keep, keep);
        stream->tail_len = keep;
    }
    memcpy(stream->tail + stream->tail_len, data, n);
    stream->tail_len += n;
}

static void spawn_windows_keep(struct spawn_windows_capture *c,
    struct spawn_windows_stream *stream, const unsigned char *data, size_t n, bool notify)
{
    if (stream->tail) spawn_windows_tail(stream, data, n);
    if (stream != &c->output) return;
    size_t room = c->limit - c->used;
    size_t keep = room < n ? room : n;
    unsigned char *start = c->bytes + c->used;
    memcpy(start, data, keep);
    c->used += keep;
    c->overflow = c->overflow || keep < n;
    if (notify && keep && c->opts->observe)
        c->refused = !c->opts->observe(start, keep, c->opts->observe_ctx);
}

/* Each reader has one owner. Limit the read to peeked bytes so a quiet
 * writer never blocks the deadline or cancellation poll. */
static bool spawn_windows_read(struct spawn_windows_capture *c,
    struct spawn_windows_stream *stream, bool notify, bool *progress)
{
    if (!stream->handle || stream->eof) return true;
    HANDLE pipe = (HANDLE)stream->handle;
    DWORD available = 0;
    if (!PeekNamedPipe(pipe, NULL, 0, NULL, &available, NULL)) {
        if (GetLastError() != ERROR_BROKEN_PIPE) return false;
        stream->eof = true;
        return true;
    }
    if (!available) return true;
    unsigned char chunk[4096];
    DWORD want = available < sizeof(chunk) ? available : sizeof(chunk);
    DWORD n = 0;
    if (!ReadFile(pipe, chunk, want, &n, NULL) &&
        GetLastError() != ERROR_BROKEN_PIPE) return false;
    if (!n) {
        stream->eof = true;
        return true;
    }
    spawn_windows_keep(c, stream, chunk, n, notify);
    *progress = true;
    return true;
}

static bool spawn_windows_wait(struct spawn_windows_capture *c, DWORD delay)
{
    if (c->exited) return true;
    enum platform_process_wait_result waited =
        platform_process_wait(&c->process, delay, &c->exit_code);
    if (waited == PLATFORM_PROCESS_WAIT_FAILED) return false;
    c->exited = waited == PLATFORM_PROCESS_WAIT_EXITED;
    return true;
}

static bool spawn_windows_interrupted(struct spawn_windows_capture *c, int timeout_ms)
{
    c->cancelled = c->opts->cancel && c->opts->cancel(c->opts->cancel_ctx);
    c->timed_out = !c->cancelled && timeout_ms > 0 &&
        GetTickCount64() - c->started >= (ULONGLONG)timeout_ms;
    return c->cancelled || c->timed_out;
}

static bool spawn_windows_drained(const struct spawn_windows_capture *c)
{
    return c->exited && c->output.eof && c->error.eof;
}

static bool spawn_windows_drain(struct spawn_windows_capture *c, int timeout_ms)
{
    for (;;) {
        if (spawn_windows_drained(c)) return true;
        if (spawn_windows_interrupted(c, timeout_ms)) return true;
        bool progress = false;
        if (!spawn_windows_read(c, &c->output, true, &progress) ||
            !spawn_windows_read(c, &c->error, true, &progress) ||
            !spawn_windows_wait(c, 0)) return false;
        if (c->refused || (c->opts->observe && c->overflow)) return true;
        if (!progress && !spawn_windows_drained(c))
            Sleep(SPAWN_POLL_MS);
    }
}

/* Preserve queued bytes after an abort. Windows can retire the Job's
 * last member before releasing its pipe writers. Wait for EOF within the
 * cleanup budget and retain the original capture's EOF flags. */
static bool spawn_windows_pending(struct spawn_windows_capture *c)
{
    bool stdout_eof = c->output.eof, stderr_eof = c->error.eof;
    ULONGLONG began = GetTickCount64();
    bool ok = true;
    while (!spawn_windows_drained(c)) {
        bool progress = false;
        ok = spawn_windows_read(c, &c->output, false, &progress) &&
             spawn_windows_read(c, &c->error, false, &progress);
        if (!ok || spawn_windows_drained(c)) break;
        if (GetTickCount64() - began >= SPAWN_REAP_MS) {
            ok = false;
            break;
        }
        if (!progress) Sleep(SPAWN_POLL_MS);
    }
    c->output.eof = stdout_eof;
    c->error.eof = stderr_eof;
    return ok;
}

static void spawn_windows_measure(const struct spawn_windows_capture *c,
                                  const struct platform_process_job_accounting *job)
{
    struct zcl_spawn_measure *m = c->opts->measure;
    if (!m) return;
    m->wall_us = (int64_t)(GetTickCount64() - c->started) * 1000;
    m->reaped = c->exited;
    m->job_accounting_valid = job->valid;
    m->cpu_user_us = job->cpu_user_us;
    m->cpu_system_us = job->cpu_kernel_us;
    m->job_read_bytes = job->read_bytes;
    m->job_write_bytes = job->write_bytes;
    m->job_other_bytes = job->other_bytes;
    m->job_peak_memory_bytes = job->peak_memory_bytes;
}

static void spawn_windows_evidence(const struct spawn_windows_capture *c, bool ok, int status)
{
    struct zcl_spawn_evidence *e = c->opts->evidence;
    if (!e) return;
    e->stdout_len = c->output.tail_len;
    e->stderr_len = c->error.tail_len;
    e->stdout_observed = c->output.total;
    e->stderr_observed = c->error.total;
    e->stdout_complete = ok && c->output.eof;
    e->stderr_complete = ok && c->error.eof;
    e->stdout_truncated = c->overflow;
    e->timed_out = c->timed_out;
    e->exit_observed = c->exited;
    e->exit_code = status;
}

static int spawn_windows_result(struct spawn_windows_capture *c, bool ok)
{
    const struct zcl_spawn_windows_options *o = c->opts;
    int status = c->exited ? (int)(int32_t)c->exit_code : -1;
    if (o->timed_out) *o->timed_out = c->timed_out;
    if (o->cancelled) *o->cancelled = c->cancelled;
    if (o->refused) *o->refused = c->refused;
    spawn_windows_evidence(c, ok, status);
    if (o->exact) {
        /* Callers can use a complete nonzero exit as evidence. Keep the
         * physical EOF but qualify the exit only after transport and Job
         * cleanup succeed. Diagnostic evidence retains the raw status. */
        *o->exact = (struct zcl_spawn_binary_observation){
            .output_len = c->used, .overflow = c->overflow, .eof = c->output.eof,
            .timed_out = c->timed_out, .exit_observed = ok && c->exited,
            .exit_code = ok ? status : -1,
        };
    } else {
        c->bytes[c->used] = 0;
    }
    return ok && !(o->exact && c->cancelled) ? status : -1;
}

static bool spawn_windows_stop(struct spawn_windows_capture *c, bool ok)
{
    struct platform_process_job_accounting job;
    bool stopped = platform_process_close_windows_job(
        &c->process, SPAWN_KILLED_STATUS, c->opts->measure ? &job : NULL);
    bool reaped = spawn_windows_wait(c, SPAWN_REAP_MS);
    ok = stopped && reaped && c->exited && ok;
    if (ok && (c->timed_out || c->cancelled))
        ok = spawn_windows_pending(c);
    spawn_windows_measure(c, &job);
    return ok;
}

static bool spawn_windows_prepare(const char *const argv[], void *buf, size_t cap,
                                   const struct zcl_spawn_windows_options *o)
{
    if (o->timed_out) *o->timed_out = false;
    if (o->cancelled) *o->cancelled = false;
    if (!o->exact && buf && cap) *(char *)buf = 0;
    return argv && argv[0] && argv[0][0] && buf && cap;
}

int zcl_spawn_windows_capture(const char *const argv[], void *buf, size_t cap,
                              int timeout_ms, const struct zcl_spawn_windows_options *o)
{
    if (!spawn_windows_prepare(argv, buf, cap, o)) return -1;
    struct spawn_windows_capture c = {
        .opts = o, .bytes = buf, .limit = o->exact ? cap : cap - 1,
        .output.tail = o->evidence ? o->evidence->stdout_tail : NULL,
        .error.tail = o->evidence ? o->evidence->stderr_tail : NULL,
        .error.eof = !o->evidence,
    };
    if (!spawn_windows_start(&c, argv)) return -1;
    bool ok = spawn_windows_drain(&c, timeout_ms);
    if (o->on_end) o->on_end(o->observe_ctx);
    ok = spawn_windows_stop(&c, ok);
    platform_process_close(&c.process);
    CloseHandle((HANDLE)c.output.handle);
    if (c.error.handle) CloseHandle((HANDLE)c.error.handle);
    if (!ok) LOG_WARN("spawn", "Windows capture transport or Job Object cleanup failed");
    return spawn_windows_result(&c, ok);
}

int zcl_spawn_exact_internal(const char *const argv[], void *buf, size_t cap, int timeout_ms,
    zcl_spawn_cancel_fn cancel, void *cancel_ctx, bool *cancelled, bool merge_stderr,
    struct zcl_spawn_binary_observation *out, struct zcl_spawn_measure *measure,
    zcl_spawn_bytes_fn observe, zcl_spawn_end_fn on_end, void *observe_ctx, bool *refused)
{
    return zcl_spawn_windows_capture(argv, buf, cap, timeout_ms,
        &(struct zcl_spawn_windows_options){
            .merge = merge_stderr, .cancel = cancel, .cancel_ctx = cancel_ctx,
            .cancelled = cancelled, .exact = out, .measure = measure,
            .observe = observe, .on_end = on_end, .observe_ctx = observe_ctx, .refused = refused,
        });
}
#endif
