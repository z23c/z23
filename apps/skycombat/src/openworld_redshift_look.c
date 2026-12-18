/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: main-thread OpenGL 3.3 live GLSL shader & material hot-reload implementation for Redshift. */
#if !defined(_WIN32)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "sky_combat/openworld_redshift_look.h"
#include "openworld_redshift_shaders.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <share.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <time.h>
#endif

#include <external/glad.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    RS_LOOK_MAX_BYTES = 65536u,
    RS_LOOK_MAX_PARTS = 32u,
    RS_LOOK_LOG_CAP = 1024u,
};

struct rs_look_spec {
    const char *name;
    const char *const *vs_parts;
    size_t vs_count;
    const char *const *fs_head;
    size_t fs_head_count;
    const char *const *fs_body;
    size_t fs_body_count;
};

static uint64_t rs_look_now_us(void)
{
#if defined(_WIN32)
    LARGE_INTEGER freq, now;
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0 ||
        !QueryPerformanceCounter(&now))
        return 0;
    return (uint64_t)((now.QuadPart * 1000000ll) / freq.QuadPart);
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) // platform-ok: standalone live look timing
        return 0;
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
#endif
}

static void rs_look_copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static uint64_t rs_look_fnv1a(const char *data, size_t len)
{
    uint64_t h = 14695981039346656037ull;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)(unsigned char)data[i];
        h *= 1099511628211ull;
    }
    return h == 0 ? 1ull : h;
}

static bool rs_look_stat_file(const char *path, uint64_t *mtime_out, uint64_t *size_out)
{
    *mtime_out = 0;
    *size_out = 0;
    if (!path || !path[0]) return false;
#if defined(_WIN32)
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &fad)) return false;
    if ((fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return false;
    *mtime_out = ((uint64_t)fad.ftLastWriteTime.dwHighDateTime << 32u) |
                 (uint64_t)fad.ftLastWriteTime.dwLowDateTime;
    *size_out = ((uint64_t)fad.nFileSizeHigh << 32u) | (uint64_t)fad.nFileSizeLow;
    return true;
#else
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) return false;
    *mtime_out = (uint64_t)st.st_mtim.tv_sec * 1000000000ull + (uint64_t)st.st_mtim.tv_nsec;
    *size_out = (uint64_t)st.st_size;
    return true;
#endif
}

static bool rs_look_read_file(const char *path, char **out_buf, size_t *out_len)
{
    *out_buf = NULL;
    *out_len = 0;
#if defined(_WIN32)
    FILE *f = _fsopen(path, "rb", _SH_DENYNO);
#else
    FILE *f = fopen(path, "rb");
#endif
    if (!f) return false;
    if (fseek(f, 0, SEEK_END) != 0) {
        (void)fclose(f);
        return false;
    }
    long sz = ftell(f);
    if (sz <= 0 || (size_t)sz > RS_LOOK_MAX_BYTES || fseek(f, 0, SEEK_SET) != 0) {
        (void)fclose(f);
        return false;
    }
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) {
        (void)fclose(f);
        return false;
    }
    size_t got = fread(buf, 1u, (size_t)sz, f);
    bool ok = fclose(f) == 0 && got == (size_t)sz;
    if (!ok) {
        free(buf);
        return false;
    }
    buf[got] = '\0';
    *out_buf = buf;
    *out_len = got;
    return true;
}

static int rs_look_count_lines(const char *const *parts, size_t count)
{
    int lines = 0;
    for (size_t i = 0; i < count; ++i) {
        for (const char *p = parts[i]; p && *p; ++p) {
            if (*p == '\n') ++lines;
        }
    }
    return lines;
}

static int rs_look_count_str_lines(const char *s, size_t len)
{
    int lines = 1;
    for (size_t i = 0; i < len; ++i) {
        if (s[i] == '\n') ++lines;
    }
    return lines;
}

static int rs_look_parse_digits(const char *p)
{
    int val = 0;
    while (*p && isdigit((unsigned char)*p)) {
        if (val < 100000) val = val * 10 + (*p - '0');
        ++p;
    }
    return val;
}

static int rs_look_extract_line_num(const char *log)
{
    if (!log) return 0;
    for (const char *p = log; *p; ++p) {
        if (!isdigit((unsigned char)*p)) continue;
        const char *q = p;
        while (isdigit((unsigned char)*q)) ++q;
        if ((*q == '(' || *q == ':') && isdigit((unsigned char)q[1])) {
            int line = rs_look_parse_digits(q + 1);
            if (line > 0) return line;
        }
        p = q;
    }
    return 0;
}

static void rs_look_sanitize_line(char *dst, size_t cap, const char *src)
{
    size_t out = 0;
    for (const char *p = src; p && *p && out + 1u < cap; ++p) {
        char c = *p;
        if (c == '\r' || c == '\n') {
            if (out > 0) break;
            continue;
        }
        dst[out++] = (c == '\t') ? ' ' : c;
    }
    dst[out] = '\0';
}

static void rs_look_store_error(struct rs_look_ctrl *ctrl, const char *stage,
                                const char *log, int head_lines, int user_lines)
{
    int raw_line = rs_look_extract_line_num(log);
    int adj_line = 0;
    if (raw_line > head_lines) {
        adj_line = raw_line - head_lines;
        if (adj_line > user_lines) adj_line = user_lines;
    } else if (raw_line > 0) {
        adj_line = 1;
    }
    char clean[220];
    rs_look_sanitize_line(clean, sizeof(clean), log ? log : "shader compile error");
    ctrl->error_active = true;
    ctrl->error_line = adj_line;
    ctrl->error_count++;
    if (adj_line > 0) {
        (void)snprintf(ctrl->error_msg, sizeof(ctrl->error_msg), "%s L%d: %s",
                       stage, adj_line, clean);
    } else {
        (void)snprintf(ctrl->error_msg, sizeof(ctrl->error_msg), "%s: %s",
                       stage, clean);
    }
}

static GLuint rs_look_compile_stage(GLenum type, const char *const *parts,
                                    GLsizei count, char *log_out, size_t log_cap)
{
    if (log_out && log_cap > 0) log_out[0] = '\0';
    GLuint sh = glCreateShader(type);
    if (!sh) {
        rs_look_copy_str(log_out, log_cap, "glCreateShader returned 0");
        return 0;
    }
    glShaderSource(sh, count, (const GLchar *const *)parts, NULL);
    glCompileShader(sh);
    GLint ok = GL_FALSE;
    glGetShaderiv(sh, GL_COMPILE_STATUS, &ok);
    if (ok == GL_TRUE) return sh;
    if (log_out && log_cap > 0) glGetShaderInfoLog(sh, (GLsizei)log_cap, NULL, log_out);
    glDeleteShader(sh);
    return 0;
}

static size_t rs_look_assemble_fs(const struct rs_look_spec *spec, const char *user_src,
                                  const char *parts[RS_LOOK_MAX_PARTS])
{
    size_t n = 0;
    if (spec->fs_head_count + spec->fs_body_count + 2u > RS_LOOK_MAX_PARTS) return 0;
    for (size_t i = 0; i < spec->fs_head_count; ++i) parts[n++] = spec->fs_head[i];
    parts[n++] = user_src;
    parts[n++] = "\n";
    for (size_t i = 0; i < spec->fs_body_count; ++i) parts[n++] = spec->fs_body[i];
    return n;
}

static GLuint rs_look_link_pair(GLuint vs, GLuint fs, char *log_out, size_t log_cap)
{
    if (log_out && log_cap > 0) log_out[0] = '\0';
    GLuint prog = glCreateProgram();
    if (!prog) {
        rs_look_copy_str(log_out, log_cap, "glCreateProgram returned 0");
        return 0;
    }
    glAttachShader(prog, vs);
    glAttachShader(prog, fs);
    glLinkProgram(prog);
    GLint ok = GL_FALSE;
    glGetProgramiv(prog, GL_LINK_STATUS, &ok);
    if (ok == GL_TRUE) return prog;
    if (log_out && log_cap > 0) glGetProgramInfoLog(prog, (GLsizei)log_cap, NULL, log_out);
    glDeleteProgram(prog);
    return 0;
}

static GLuint rs_look_build_program(struct rs_look_ctrl *ctrl,
                                    const struct rs_look_spec *spec,
                                    const char *user_src, int user_lines)
{
    const char *fs_parts[RS_LOOK_MAX_PARTS];
    size_t fs_count = rs_look_assemble_fs(spec, user_src, fs_parts);
    if (fs_count == 0) {
        rs_look_store_error(ctrl, spec->name, "shader chunk count exceeded", 0, user_lines);
        return 0;
    }
    char log[RS_LOOK_LOG_CAP] = {0};
    int head_lines = rs_look_count_lines(spec->fs_head, spec->fs_head_count);
    GLuint fs = rs_look_compile_stage(GL_FRAGMENT_SHADER, fs_parts, (GLsizei)fs_count,
                                      log, sizeof(log));
    if (!fs) {
        rs_look_store_error(ctrl, spec->name, log, head_lines, user_lines);
        return 0;
    }
    GLuint vs = rs_look_compile_stage(GL_VERTEX_SHADER, spec->vs_parts,
                                      (GLsizei)spec->vs_count, log, sizeof(log));
    if (!vs) {
        glDeleteShader(fs);
        rs_look_store_error(ctrl, spec->name, log, 0, user_lines);
        return 0;
    }
    GLuint prog = rs_look_link_pair(vs, fs, log, sizeof(log));
    glDeleteShader(vs);
    glDeleteShader(fs);
    if (!prog) rs_look_store_error(ctrl, spec->name, log, 0, user_lines);
    return prog;
}

static void rs_look_resolve_default_path(char *out, size_t cap)
{
    static const char *const candidates[] = {
        "apps/skycombat/examples/live/world_look.glsl",
        "examples/live/world_look.glsl",
        "world_look.glsl",
    };
    uint64_t mt = 0, sz = 0;
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
        if (rs_look_stat_file(candidates[i], &mt, &sz)) {
            rs_look_copy_str(out, cap, candidates[i]);
            return;
        }
    }
    rs_look_copy_str(out, cap, candidates[0]);
}

bool rs_look_init(struct rs_look_ctrl *ctrl, const char *override_path)
{
    if (!ctrl) return false;
    memset(ctrl, 0, sizeof(*ctrl));
    const char *env_path = getenv("Z23_REDSHIFT_LOOK_GLSL");
    if (override_path && override_path[0]) {
        rs_look_copy_str(ctrl->source_path, sizeof(ctrl->source_path), override_path);
    } else if (env_path && env_path[0]) {
        rs_look_copy_str(ctrl->source_path, sizeof(ctrl->source_path), env_path);
    } else {
        rs_look_resolve_default_path(ctrl->source_path, sizeof(ctrl->source_path));
    }
    ctrl->enabled = true;
    uint64_t mt = 0, sz = 0;
    if (rs_look_stat_file(ctrl->source_path, &mt, &sz) &&
        sz > 0 && sz <= RS_LOOK_MAX_BYTES) {
        ctrl->initial_load_pending = true;
    }
    return true;
}

static bool rs_look_compile_candidates(struct rs_look_ctrl *ctrl, const char *src,
                                       size_t len, GLuint *pbr_out, GLuint *sky_out)
{
    static const struct rs_look_spec pbr_spec = {
        "PBR",
        k_rs_pbr_vs, sizeof(k_rs_pbr_vs) / sizeof(k_rs_pbr_vs[0]),
        k_rs_pbr_fs_head, sizeof(k_rs_pbr_fs_head) / sizeof(k_rs_pbr_fs_head[0]),
        k_rs_pbr_fs_body, sizeof(k_rs_pbr_fs_body) / sizeof(k_rs_pbr_fs_body[0]),
    };
    static const struct rs_look_spec sky_spec = {
        "sky",
        k_rs_sky_vs, sizeof(k_rs_sky_vs) / sizeof(k_rs_sky_vs[0]),
        k_rs_sky_fs_head, sizeof(k_rs_sky_fs_head) / sizeof(k_rs_sky_fs_head[0]),
        k_rs_sky_fs_body, sizeof(k_rs_sky_fs_body) / sizeof(k_rs_sky_fs_body[0]),
    };
    *pbr_out = 0;
    *sky_out = 0;
    int user_lines = rs_look_count_str_lines(src, len);
    GLuint cand_pbr = rs_look_build_program(ctrl, &pbr_spec, src, user_lines);
    if (!cand_pbr) return false;
    GLuint cand_sky = rs_look_build_program(ctrl, &sky_spec, src, user_lines);
    if (!cand_sky) {
        glDeleteProgram(cand_pbr);
        return false;
    }
    *pbr_out = cand_pbr;
    *sky_out = cand_sky;
    return true;
}

static bool rs_look_meta_unchanged(const struct rs_look_ctrl *ctrl,
                                   uint64_t mtime, uint64_t size)
{
    return ctrl->content_hash != 0 && mtime == ctrl->last_mtime &&
           size == ctrl->last_size;
}

static bool rs_look_load_if_changed(struct rs_look_ctrl *ctrl,
                                    char **src_out, size_t *len_out)
{
    *src_out = NULL;
    *len_out = 0;
    bool force_initial = ctrl->initial_load_pending;
    uint64_t mtime = 0, size = 0;
    if (!rs_look_stat_file(ctrl->source_path, &mtime, &size) ||
        size == 0 || size > RS_LOOK_MAX_BYTES) {
        ctrl->initial_load_pending = false;
        return false;
    }
    if (!force_initial && rs_look_meta_unchanged(ctrl, mtime, size))
        return false;
    char *src = NULL;
    size_t len = 0;
    if (!rs_look_read_file(ctrl->source_path, &src, &len)) return false;
    uint64_t hash = rs_look_fnv1a(src, len);
    ctrl->initial_load_pending = false;
    ctrl->last_mtime = mtime;
    ctrl->last_size = size;
    if (!force_initial && ctrl->content_hash != 0 && hash == ctrl->content_hash) {
        free(src);
        return false;
    }
    ctrl->content_hash = hash;
    *src_out = src;
    *len_out = len;
    return true;
}

static void rs_look_swap_programs(struct rs_look_ctrl *ctrl,
                                  unsigned int *pbr_prog, unsigned int *sky_prog,
                                  GLuint cand_pbr, GLuint cand_sky)
{
    GLuint old_pbr = (GLuint)(*pbr_prog);
    GLuint old_sky = (GLuint)(*sky_prog);
    *pbr_prog = (unsigned int)cand_pbr;
    *sky_prog = (unsigned int)cand_sky;
    if (old_pbr != 0) glDeleteProgram(old_pbr);
    if (old_sky != 0) glDeleteProgram(old_sky);
    ctrl->generation++;
    ctrl->reload_count++;
    ctrl->error_active = false;
    ctrl->error_line = 0;
    ctrl->error_msg[0] = '\0';
}

bool rs_look_poll_reload(struct rs_look_ctrl *ctrl, unsigned int *pbr_prog,
                         unsigned int *sky_prog)
{
    if (!ctrl || !ctrl->enabled || !pbr_prog || !sky_prog) return false;
    if (!ctrl->source_path[0]) return false;
    char *src = NULL;
    size_t len = 0;
    if (!rs_look_load_if_changed(ctrl, &src, &len)) return false;
    uint64_t t0 = rs_look_now_us();
    GLuint cand_pbr = 0, cand_sky = 0;
    bool ok = rs_look_compile_candidates(ctrl, src, len, &cand_pbr, &cand_sky);
    free(src);
    ctrl->compile_ms = (double)(rs_look_now_us() - t0) / 1000.0;
    if (!ok) return false;
    rs_look_swap_programs(ctrl, pbr_prog, sky_prog, cand_pbr, cand_sky);
    return true;
}
