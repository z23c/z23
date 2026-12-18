/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/openworld_redshift.h"
#include "util/png_writer.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef PSAPI_VERSION
#define PSAPI_VERSION 2
#endif
#include <windows.h>
#include <psapi.h>
#else
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <sys/resource.h>
#endif
#include <external/glad.h>

#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#define pipe_open _popen
#define pipe_close _pclose
#define PIPE_WRITE_MODE "wb"
#define PROBE_SINK "NUL"
#define PROBE_REDIRECT " 2>NUL"
#else
#define pipe_open popen
#define pipe_close pclose
#define PIPE_WRITE_MODE "w"
#define PROBE_SINK "/dev/null"
#define PROBE_REDIRECT " 2>/dev/null"
#endif
#define CAPTURE_FILTER "vflip,scale=out_color_matrix=bt709,format=yuv420p"
#define CAPTURE_PIX_FMT "-pix_fmt yuv420p"

enum { PBO_COUNT = 3, PATH_ARG_CAP = 4 * 512 + 8 };

struct encoder {
    const char *name;
    const char *quality;
};

static const struct encoder encoders[] = {
    {"h264_nvenc", "-preset p5 -rc vbr -cq 16 -b:v 0"},
    {"h264_amf", "-quality quality -rc cqp -qp_i 16 -qp_p 18 -qp_b 20"},
    {"h264_qsv", "-preset medium -global_quality 16"},
    {"libx264", "-preset medium -crf 16"},
};

static bool probe_encoder(const struct encoder *encoder, int width, int height, int fps)
{
    char command[512];
    int len = snprintf(command, sizeof command,
                       "ffmpeg -hide_banner -loglevel error -nostdin -f lavfi "
                       "-i color=c=black:s=%dx%d:r=%d,format=rgb24 -frames:v 2 "
                       "-vf " CAPTURE_FILTER " -c:v %s %s " CAPTURE_PIX_FMT
                       " -f null " PROBE_SINK PROBE_REDIRECT,
                       width, height, fps, encoder->name, encoder->quality);
    if (len < 0 || (size_t)len >= sizeof command) return false;
    FILE *pipe = pipe_open(command, "r");
    if (!pipe) return false;
    char discard[256];
    while (fread(discard, 1, sizeof discard, pipe) != 0) {}
    return pipe_close(pipe) == 0;
}

static const struct encoder *detect_encoder(int width, int height, int fps)
{
    for (size_t i = 0; i < sizeof encoders / sizeof *encoders; ++i)
        if (probe_encoder(&encoders[i], width, height, fps)) return &encoders[i];
    return NULL;
}

bool rs_capture_detect_encoder(char *out_name, size_t cap)
{
    if (!out_name || !cap) return false;
    out_name[0] = '\0';
    const struct encoder *encoder = detect_encoder(640, 360, 60);
    if (!encoder || strlen(encoder->name) >= cap) return false;
    memcpy(out_name, encoder->name, strlen(encoder->name) + 1);
    return true;
}

/* Prefix relative paths so FFmpeg treats every argument as a filesystem path. */
static const char *path_prefix(const char *path)
{
#ifdef _WIN32
    if (path[0] == '/' || path[0] == '\\' ||
        (isalpha((unsigned char)path[0]) && path[1] == ':')) return "";
    return ".\\";
#else
    return path[0] == '/' ? "" : "./";
#endif
}

static bool quote_path(char out[PATH_ARG_CAP], const char *path)
{
    if (!path || !*path || strlen(path) >= 512) return false;
#ifdef _WIN32
    /* cmd expands percent and exclamation marks even inside double quotes. */
    if (strpbrk(path, "\"%!\r\n") || path[strlen(path) - 1] == '\\') return false;
    int len = snprintf(out, PATH_ARG_CAP, "\"%s%s\"", path_prefix(path), path);
    return len > 0 && len < PATH_ARG_CAP;
#else
    char *p = out;
    *p++ = '\'';
    const char *prefix = path_prefix(path);
    while (*prefix) *p++ = *prefix++;
    for (; *path; ++path) {
        if (*path == '\'') {
            memcpy(p, "'\\''", 4);
            p += 4;
        } else {
            *p++ = *path;
        }
    }
    *p++ = '\'';
    *p = '\0';
    return true;
#endif
}

static FILE *open_capture_pipe(const struct rs_capture *c, const struct encoder *encoder,
                               const char *mp4_path, const char *wav_path, int first_frame)
{
    char output[PATH_ARG_CAP], input[PATH_ARG_CAP];
    char seek[48] = {0};
    bool audio = wav_path && *wav_path;
    if (!quote_path(output, mp4_path) || (audio && !quote_path(input, wav_path))) return NULL;
    if (audio && first_frame)
        snprintf(seek, sizeof seek, "-ss %d.%06d ", first_frame / c->fps,
                 (int)((int64_t)(first_frame % c->fps) * 1000000 / c->fps));
    char command[2 * PATH_ARG_CAP + 512];
    int len = snprintf(command, sizeof command,
                       "ffmpeg -hide_banner -loglevel error -nostdin -y "
                       "-f rawvideo -pix_fmt rgb24 -s %dx%d -r %d -i - %s%s%s "
                       "-vf " CAPTURE_FILTER " "
                       "-colorspace bt709 -color_primaries bt709 -color_trc bt709 "
                       "-c:v %s %s " CAPTURE_PIX_FMT " %s -movflags +faststart -f mp4 %s",
                       c->pbo_w, c->pbo_h, c->fps, seek, audio ? "-i " : "", audio ? input : "",
                       encoder->name, encoder->quality,
                       audio ? "-map 0:v:0 -map 1:a:0 -c:a aac -b:a 256k -af apad -shortest" : "-an",
                       output);
    if (len < 0 || (size_t)len >= sizeof command) return NULL;
    FILE *pipe = pipe_open(command, PIPE_WRITE_MODE);
    /* Every write reaches the pipe while SIGPIPE is guarded. */
    if (pipe && setvbuf(pipe, NULL, _IONBF, 0) != 0) {
        pipe_close(pipe);
        return NULL;
    }
    return pipe;
}

static bool write_frame(FILE *pipe, const void *pixels, size_t bytes)
{
#ifdef _WIN32
    return fwrite(pixels, 1, bytes, pipe) == bytes;
#else
    /* Guard this thread only. An early FFmpeg exit must fail the capture cleanly. */
    sigset_t blocked, previous, pending;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    if (pthread_sigmask(SIG_BLOCK, &blocked, &previous) != 0) return false;
    if (sigpending(&pending) != 0) {
        pthread_sigmask(SIG_SETMASK, &previous, NULL);
        return false;
    }
    bool had_sigpipe = sigismember(&pending, SIGPIPE) == 1;
    errno = 0;
    bool ok = fwrite(pixels, 1, bytes, pipe) == bytes;
    if (!ok && errno == EPIPE && !had_sigpipe &&
        sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1) {
        int received;
        sigwait(&blocked, &received);
    }
    pthread_sigmask(SIG_SETMASK, &previous, NULL);
    return ok;
#endif
}

static bool gl_ok(void)
{
    bool ok = true;
    while (glGetError() != GL_NO_ERROR) ok = false;
    return ok;
}

static size_t pixel_bytes(int width, int height, unsigned channels)
{
    if (width <= 0 || height <= 0 || (size_t)width > (size_t)PTRDIFF_MAX / channels / (size_t)height)
        return 0;
    return (size_t)width * (size_t)height * channels;
}

static bool alloc_pbos(struct rs_capture *c, size_t bytes)
{
    GLint previous = 0;
    gl_ok();
    glGetIntegerv(GL_PIXEL_PACK_BUFFER_BINDING, &previous);
    glGenBuffers(PBO_COUNT, c->pbo);
    for (int i = 0; i < PBO_COUNT; ++i) {
        glBindBuffer(GL_PIXEL_PACK_BUFFER, c->pbo[i]);
        glBufferData(GL_PIXEL_PACK_BUFFER, (GLsizeiptr)bytes, NULL, GL_STREAM_READ);
    }
    glBindBuffer(GL_PIXEL_PACK_BUFFER, (GLuint)previous);
    return gl_ok();
}

static bool capture_paths_valid(const struct rs_capture *c, const char *mp4, const char *wav)
{
    return mp4 && *mp4 && strlen(mp4) < sizeof c->mp4_path &&
           (!wav || strlen(wav) < sizeof c->wav_path);
}

/* Use fresh storage or a capture already closed by rs_capture_end. */
bool rs_capture_begin(struct rs_capture *c, const char *mp4_path, const char *wav_path,
                      int width, int height, int fps, int first_frame)
{
    size_t bytes = pixel_bytes(width, height, 3);
    if (!c || !bytes || (width % 2) || (height % 2) || fps <= 0 || first_frame < 0 ||
        !capture_paths_valid(c, mp4_path, wav_path))
        return false;

    *c = (struct rs_capture){.pbo_w = width, .pbo_h = height, .fps = fps};
    const struct encoder *encoder = detect_encoder(width, height, fps);
    if (!encoder) return false;
    if (alloc_pbos(c, bytes))
        c->pipe_handle = open_capture_pipe(c, encoder, mp4_path, wav_path, first_frame);
    if (!c->pipe_handle) {
        glDeleteBuffers(PBO_COUNT, c->pbo);
        memset(c->pbo, 0, sizeof c->pbo);
        return false;
    }
    snprintf(c->encoder, sizeof c->encoder, "%s", encoder->name);
    snprintf(c->mp4_path, sizeof c->mp4_path, "%s", mp4_path);
    if (wav_path) snprintf(c->wav_path, sizeof c->wav_path, "%s", wav_path);
    c->active = true;
    return true;
}

static bool read_pixels(GLuint fbo, GLuint pbo, int width, int height, GLenum format, void *pixels)
{
    static const GLenum names[] = {GL_PACK_ALIGNMENT, GL_PACK_ROW_LENGTH,
                                   GL_PACK_SKIP_ROWS, GL_PACK_SKIP_PIXELS};
    GLint pack[sizeof names / sizeof *names] = {0};
    GLint old_fbo = 0, old_pbo = 0, old_read_buffer = 0;
    gl_ok();
    glGetIntegerv(GL_READ_FRAMEBUFFER_BINDING, &old_fbo);
    glGetIntegerv(GL_PIXEL_PACK_BUFFER_BINDING, &old_pbo);
    glBindFramebuffer(GL_READ_FRAMEBUFFER, fbo);
    if (!gl_ok()) {
        glBindFramebuffer(GL_READ_FRAMEBUFFER, (GLuint)old_fbo);
        return false;
    }

    if (fbo) {
        glGetIntegerv(GL_READ_BUFFER, &old_read_buffer);
        glReadBuffer(GL_COLOR_ATTACHMENT0);
    }
    glBindBuffer(GL_PIXEL_PACK_BUFFER, pbo);
    for (size_t i = 0; i < sizeof names / sizeof *names; ++i) {
        glGetIntegerv(names[i], &pack[i]);
        glPixelStorei(names[i], i == 0 ? 1 : 0);
    }
    glReadPixels(0, 0, width, height, format, GL_UNSIGNED_BYTE, pixels);
    for (size_t i = 0; i < sizeof names / sizeof *names; ++i)
        glPixelStorei(names[i], pack[i]);
    if (fbo) glReadBuffer((GLenum)old_read_buffer);
    glBindBuffer(GL_PIXEL_PACK_BUFFER, (GLuint)old_pbo);
    glBindFramebuffer(GL_READ_FRAMEBUFFER, (GLuint)old_fbo);
    return gl_ok();
}

static bool drain_frame(struct rs_capture *c)
{
    GLint previous = 0;
    glGetIntegerv(GL_PIXEL_PACK_BUFFER_BINDING, &previous);
    GLuint pbo = c->pbo[c->frames_written % PBO_COUNT];
    glBindBuffer(GL_PIXEL_PACK_BUFFER, pbo);
    void *pixels = glMapBuffer(GL_PIXEL_PACK_BUFFER, GL_READ_ONLY);
    bool ok = false;
    if (pixels) {
        ok = write_frame(c->pipe_handle, pixels, pixel_bytes(c->pbo_w, c->pbo_h, 3));
        if (!glUnmapBuffer(GL_PIXEL_PACK_BUFFER)) ok = false;
    }
    glBindBuffer(GL_PIXEL_PACK_BUFFER, (GLuint)previous);
    if (!gl_ok() || !ok) return false;
    ++c->frames_written;
    return true;
}

static double monotonic_ms(void)
{
#ifdef _WIN32
    LARGE_INTEGER counter, frequency;
    if (!QueryPerformanceFrequency(&frequency) || !QueryPerformanceCounter(&counter)) return 0;
    return (double)counter.QuadPart * 1000 / (double)frequency.QuadPart;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (double)ts.tv_sec * 1000 + (double)ts.tv_nsec / 1000000;
#endif
}

bool rs_capture_submit_fbo(struct rs_capture *c, unsigned int fbo, double *overhead_ms)
{
    if (overhead_ms) *overhead_ms = 0;
    if (!c || !c->active || c->frames_submitted == INT_MAX) return false;
    double start = monotonic_ms();

    bool ok = read_pixels(fbo, c->pbo[c->pbo_idx], c->pbo_w, c->pbo_h, GL_RGB, NULL);
    if (ok) {
        c->pbo_idx = (c->pbo_idx + 1) % PBO_COUNT;
        ++c->frames_submitted;
        /* Give the oldest transfer two frames to finish before mapping it. */
        if (c->frames_submitted - c->frames_written == PBO_COUNT) ok = drain_frame(c);
    }
    c->active = ok;
    if (overhead_ms) *overhead_ms = monotonic_ms() - start;
    return ok;
}

bool rs_capture_end(struct rs_capture *c)
{
    if (!c || !c->pipe_handle) return false;
    bool ok = c->active;
    while (ok && c->frames_written < c->frames_submitted) ok = drain_frame(c);
    int exit_code = pipe_close(c->pipe_handle);
    glDeleteBuffers(PBO_COUNT, c->pbo);
    memset(c->pbo, 0, sizeof c->pbo);
    c->pipe_handle = NULL;
    c->active = false;
    return ok && exit_code == 0;
}

static void flip_rows(unsigned char *pixels, unsigned char *scratch, int height, size_t stride)
{
    for (int y = 0; y < height / 2; ++y) {
        unsigned char *a = pixels + (size_t)y * stride;
        unsigned char *b = pixels + (size_t)(height - 1 - y) * stride;
        memcpy(scratch, a, stride);
        memcpy(a, b, stride);
        memcpy(b, scratch, stride);
    }
}

bool rs_capture_save_png_fbo(unsigned int fbo, int width, int height, const char *png_path)
{
    size_t bytes = pixel_bytes(width, height, 4);
    if (!bytes || !png_path || !*png_path) return false;
    size_t stride = (size_t)width * 4;
    unsigned char *pixels = malloc(bytes + stride);
    if (!pixels) return false;

    bool ok = read_pixels(fbo, 0, width, height, GL_RGBA, pixels);
    if (ok) {
        flip_rows(pixels, pixels + bytes, height, stride);
        ok = png_write_rgba(png_path, pixels, (uint32_t)width, (uint32_t)height);
    }
    free(pixels);
    return ok;
}

static void gl_string(char *out, size_t cap, GLenum name)
{
    const GLubyte *value = glGetString(name);
    snprintf(out, cap, "%s", value ? (const char *)value : "unknown");
}

static bool software_name(const char *name)
{
    static const char *const software[] = {
        "llvmpipe", "softpipe", "swrast", "gdi generic", "microsoft basic render driver",
    };
    char lower[128];
    size_t n = strlen(name);
    if (n >= sizeof lower) n = sizeof lower - 1;
    for (size_t i = 0; i < n; ++i) lower[i] = (char)tolower((unsigned char)name[i]);
    lower[n] = '\0';
    for (size_t i = 0; i < sizeof software / sizeof *software; ++i)
        if (strstr(lower, software[i])) return true;
    return false;
}

static bool has_nvx_memory_info(void)
{
    GLint count = 0;
    glGetIntegerv(GL_NUM_EXTENSIONS, &count);
    for (GLint i = 0; i < count; ++i) {
        const GLubyte *name = glGetStringi(GL_EXTENSIONS, (GLuint)i);
        if (name && strcmp((const char *)name, "GL_NVX_gpu_memory_info") == 0) return true;
    }
    return false;
}

void rs_perf_probe_vram(struct rs_perf_stats *st)
{
    if (!st || st->is_software) return;
    enum { NVX_TOTAL_KIB = 0x9048, NVX_AVAILABLE_KIB = 0x9049 };
    GLint total = 0, available = 0;

    gl_ok();
    if (has_nvx_memory_info()) {
        glGetIntegerv(NVX_TOTAL_KIB, &total);
        glGetIntegerv(NVX_AVAILABLE_KIB, &available);
    }
    if (gl_ok() && total > 0 && available >= 0 && available <= total) {
        st->vram_total_mb = total / 1024.0;
        st->vram_used_mb = (total - available) / 1024.0;
    }
}

void rs_perf_probe_gpu(struct rs_perf_stats *st, int width, int height)
{
    if (!st) return;
    *st = (struct rs_perf_stats){.width = width, .height = height};
    gl_string(st->adapter, sizeof st->adapter, GL_RENDERER);
    gl_string(st->vendor, sizeof st->vendor, GL_VENDOR);
    gl_string(st->gl_version, sizeof st->gl_version, GL_VERSION);
    st->is_software = software_name(st->adapter) || software_name(st->vendor);
    rs_perf_probe_vram(st);
    if (!rs_capture_detect_encoder(st->encoder, sizeof st->encoder))
        snprintf(st->encoder, sizeof st->encoder, "%s", "unavailable");
}

static double peak_rss_mib(void)
{
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS counters = {.cb = sizeof counters};
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof counters)) return 0;
    return (double)counters.PeakWorkingSetSize / (1024 * 1024);
#else
    struct rusage usage;
    if (getrusage(RUSAGE_SELF, &usage) != 0) return 0;
#ifdef __APPLE__
    return (double)usage.ru_maxrss / (1024 * 1024);
#else
    return (double)usage.ru_maxrss / 1024;
#endif
#endif
}

static int compare_ms(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void percentiles(double *scratch, const double *times, int count,
                        double *p50, double *p95, double *p99)
{
    *p50 = *p95 = *p99 = 0;
    if (!scratch || !times) return;
    size_t valid = 0;
    for (int i = 0; i < count; ++i)
        if (isfinite(times[i]) && times[i] >= 0) scratch[valid++] = times[i];
    if (!valid) return;

    qsort(scratch, valid, sizeof *scratch, compare_ms);
    /* Nearest rank: ceil(n * p / 100) - 1. Use integer arithmetic. */
    *p50 = scratch[(valid * UINT64_C(50) - 1) / 100];
    *p95 = scratch[(valid * UINT64_C(95) - 1) / 100];
    *p99 = scratch[(valid * UINT64_C(99) - 1) / 100];
}

void rs_perf_finalize(struct rs_perf_stats *st, const double *cpu_ms, const double *gpu_ms, int count)
{
    if (!st) return;
    double *scratch = NULL;
    if (count > 0 && (size_t)count <= SIZE_MAX / sizeof *scratch)
        scratch = malloc((size_t)count * sizeof *scratch);
    percentiles(scratch, cpu_ms, count, &st->cpu_p50_ms, &st->cpu_p95_ms, &st->cpu_p99_ms);
    percentiles(scratch, gpu_ms, count, &st->gpu_p50_ms, &st->gpu_p95_ms, &st->gpu_p99_ms);
    free(scratch);
    st->ram_peak_mb = peak_rss_mib();
}

bool rs_perf_write_report(const struct rs_perf_stats *st, const char *path)
{
    if (!st) return false;
    FILE *out = path ? fopen(path, "w") : stdout;
    if (!out) return false;
    char vram[96] = "unavailable";
    if (st->vram_total_mb > 0)
        snprintf(vram, sizeof vram, "%.1f / %.1f MiB used", st->vram_used_mb, st->vram_total_mb);
    int written = fprintf(out,
        "Redshift performance report\n"
        "Renderer: %s\nVendor: %s\nOpenGL: %s\nSoftware renderer: %s\nEncoder: %s\n"
        "Resolution: %dx%d\nFrames: %d\nDropped frames: %d\n"
        "Draw calls: %" PRIu64 "\nTriangles: %" PRIu64 "\n"
        "CPU frame time (ms): p50 %.3f, p95 %.3f, p99 %.3f\n"
        "GPU frame time (ms): p50 %.3f, p95 %.3f, p99 %.3f\n"
        "Shader compilation (ms): %.3f\nCapture overhead (ms): %.3f\n"
        "VRAM: %s\nPeak process RSS (MiB): %.1f\n",
        st->adapter, st->vendor, st->gl_version, st->is_software ? "yes" : "no", st->encoder,
        st->width, st->height, st->frames, st->dropped_frames, st->total_draw_calls,
        st->total_triangles, st->cpu_p50_ms, st->cpu_p95_ms, st->cpu_p99_ms,
        st->gpu_p50_ms, st->gpu_p95_ms, st->gpu_p99_ms, st->shader_compile_ms,
        st->capture_overhead_ms, vram, st->ram_peak_mb);
    int flushed = path ? fclose(out) : fflush(out);
    return flushed == 0 && written >= 0;
}
