/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: main-thread live hot-replacement of aircraft GLB, PNG livery, material cfg, and WAV SFX. */
#if !defined(_WIN32)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "sky_combat/openworld_redshift_hotasset.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <share.h>
#include <windows.h>
#else
#include <sys/stat.h>
#endif

#include <external/glad.h>

#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    HA_MAX_GLB_BYTES = 16u * 1024u * 1024u,
    HA_MAX_TEX_BYTES = 8u * 1024u * 1024u,
    HA_MAX_MAT_BYTES = 64u * 1024u,
    HA_MAX_SFX_BYTES = 2u * 1024u * 1024u,
    HA_MAX_GLB_TRIS = 200000u,
    HA_MIN_TEX_DIM = 4,
    HA_MAX_TEX_DIM = 2048,
    HA_PATH_CAP = 640u,
    HA_LINE_CAP = 256u,
    HA_MIN_WAV_RATE = 8000u,
    HA_MAX_WAV_RATE = 192000u,
};

struct ha_mat_cand {
    float albedo[3];
    float metallic;
    float roughness;
    int fields;
};

struct ha_wav_view {
    uint32_t sample_rate;
    uint16_t channels;
    uint16_t block_align;
    const uint8_t *data;
    uint32_t data_bytes;
    bool has_fmt;
    bool has_data;
};

static bool ha_nonempty(const char *s)
{
    return s != NULL && s[0] != '\0';
}

static bool ha_is_ws(char ch)
{
    return ch == ' ' || ch == '\t';
}

static void ha_copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap)
        n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void ha_set_error(struct rs_hotasset_ctrl *c, const char *msg)
{
    ha_copy_str(c->last_error, sizeof(c->last_error), msg);
}

static bool ha_join_path(char *dst, size_t cap, const char *dir, const char *file)
{
    if (!dst || cap == 0u || !ha_nonempty(dir) || !ha_nonempty(file))
        return false;
    size_t dlen = strlen(dir);
    size_t flen = strlen(file);
    char last = dir[dlen - 1u];
    size_t sep = (last != '/' && last != '\\') ? 1u : 0u;
    if (dlen + sep + flen + 1u > cap)
        return false;
    memcpy(dst, dir, dlen);
    if (sep)
        dst[dlen] = '/';
    memcpy(dst + dlen + sep, file, flen);
    dst[dlen + sep + flen] = '\0';
    return true;
}

static uint64_t ha_nonzero_mtime(uint64_t raw)
{
    return raw == 0u ? 1u : raw;
}

static bool ha_stat_file(const char *path, uint64_t *mtime_out, uint64_t *size_out)
{
    *mtime_out = 0u;
    *size_out = 0u;
    if (!ha_nonempty(path))
        return false;
#if defined(_WIN32)
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &fad))
        return false;
    if ((fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u)
        return false;
    uint64_t mtime = ((uint64_t)fad.ftLastWriteTime.dwHighDateTime << 32u) |
                     (uint64_t)fad.ftLastWriteTime.dwLowDateTime;
    *mtime_out = ha_nonzero_mtime(mtime);
    *size_out = ((uint64_t)fad.nFileSizeHigh << 32u) | (uint64_t)fad.nFileSizeLow;
    return true;
#else
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return false;
    uint64_t mtime = (uint64_t)st.st_mtim.tv_sec * 1000000000ull + (uint64_t)st.st_mtim.tv_nsec;
    *mtime_out = ha_nonzero_mtime(mtime);
    *size_out = (uint64_t)st.st_size;
    return true;
#endif
}

static bool ha_check_changed(const char *path, uint64_t *prev_mtime,
                             uint64_t *prev_size, uint64_t *size_out)
{
    uint64_t mtime = 0u;
    uint64_t size = 0u;
    if (!ha_stat_file(path, &mtime, &size)) {
        *prev_mtime = 0u;
        *prev_size = 0u;
        return false;
    }
    if (mtime == *prev_mtime && size == *prev_size)
        return false;
    *prev_mtime = mtime;
    *prev_size = size;
    *size_out = size;
    return true;
}

static FILE *ha_open_rb(const char *path)
{
#if defined(_WIN32)
    return _fsopen(path, "rb", _SH_DENYNO);
#else
    return fopen(path, "rb");
#endif
}

static bool ha_file_bounded_size(FILE *f, size_t max_bytes, size_t *sz_out)
{
    if (fseek(f, 0, SEEK_END) != 0)
        return false;
    long sz = ftell(f);
    if (sz <= 0 || (size_t)sz > max_bytes)
        return false;
    if (fseek(f, 0, SEEK_SET) != 0)
        return false;
    *sz_out = (size_t)sz;
    return true;
}

static bool ha_read_file_bounded(const char *path, size_t max_bytes,
                                 uint8_t **out_buf, size_t *out_len)
{
    *out_buf = NULL;
    *out_len = 0u;
    FILE *f = ha_open_rb(path);
    if (!f)
        return false;
    size_t sz = 0u;
    if (!ha_file_bounded_size(f, max_bytes, &sz)) {
        (void)fclose(f);
        return false;
    }
    uint8_t *buf = malloc(sz + 1u);
    if (!buf) {
        (void)fclose(f);
        return false;
    }
    size_t got = fread(buf, 1u, sz, f);
    if (fclose(f) != 0 || got != sz) {
        free(buf);
        return false;
    }
    buf[got] = 0u;
    *out_buf = buf;
    *out_len = got;
    return true;
}

/* ---------- GLB Aircraft Hot-Replacement ---------- */

static bool ha_validate_glb_bounds(const struct rs_model_cpu *cpu)
{
    float span = 0.0f;
    for (int k = 0; k < 3; ++k) {
        float lo = cpu->bounds_min[k];
        float hi = cpu->bounds_max[k];
        if (!isfinite(lo) || !isfinite(hi) || hi < lo)
            return false;
        float d = hi - lo;
        if (d > span)
            span = d;
    }
    return isfinite(span) && span > 0.1f && span < 200.0f;
}

static bool ha_validate_glb_cpu(const struct rs_model_cpu *cpu)
{
    if (!cpu || !cpu->loaded)
        return false;
    if (cpu->prim_count <= 0 || cpu->prim_count > RS_MAX_PRIMS)
        return false;
    if (cpu->total_triangles == 0u || cpu->total_triangles > HA_MAX_GLB_TRIS)
        return false;
    return ha_validate_glb_bounds(cpu);
}

static bool ha_load_upload_glb(struct rs_hotasset_ctrl *c, const char *path,
                               struct rs_model_gpu *cand_out)
{
    struct rs_model_cpu cpu = {0};
    if (!rs_glb_load_cpu(path, &cpu)) {
        rs_glb_free_cpu(&cpu);
        ha_set_error(c, "hero_aircraft.glb failed to parse");
        return false;
    }
    if (!ha_validate_glb_cpu(&cpu)) {
        rs_glb_free_cpu(&cpu);
        ha_set_error(c, "hero_aircraft.glb failed geometry/bounds validation");
        return false;
    }
    bool uploaded = rs_model_upload_gpu(&cpu, cand_out, false);
    rs_glb_free_cpu(&cpu);
    if (!uploaded) {
        ha_set_error(c, "hero_aircraft.glb GPU upload failed");
        return false;
    }
    return true;
}

static bool ha_poll_glb(struct rs_hotasset_ctrl *c)
{
    char path[HA_PATH_CAP];
    uint64_t size = 0u;
    if (!ha_join_path(path, sizeof(path), c->dir, "hero_aircraft.glb"))
        return false;
    if (!ha_check_changed(path, &c->mtime_glb, &c->size_glb, &size))
        return false;
    if (size == 0u || size > HA_MAX_GLB_BYTES) {
        ha_set_error(c, "hero_aircraft.glb exceeds 16 MB limit or is empty");
        return false;
    }

    struct rs_model_gpu cand = {0};
    if (!ha_load_upload_glb(c, path, &cand))
        return false;

    if (c->has_custom_hero_glb)
        rs_model_free_gpu(&c->custom_hero_glb);
    c->custom_hero_glb = cand;
    c->has_custom_hero_glb = true;
    c->use_rival_as_hero = false;
    ha_copy_str(c->active_aircraft_name, sizeof(c->active_aircraft_name), "hero_aircraft.glb");
    c->last_error[0] = '\0';
    ++c->asset_gen;
    return true;
}

/* ---------- PNG Livery Texture Hot-Replacement ---------- */

static bool ha_gl_ready(void)
{
    return glGetString && glGetString(GL_VERSION) && glGenTextures && glDeleteTextures;
}

static void ha_drain_gl_errors(void)
{
    for (int i = 0; i < 16; ++i) {
        if (glGetError() == GL_NO_ERROR)
            break;
    }
}

static bool ha_upload_rgba_tex(const uint8_t *rgba, int w, int h, unsigned int *tex_out)
{
    *tex_out = 0u;
    if (!ha_gl_ready())
        return false;

    GLint prev_tex = 0;
    GLint prev_pbo = 0;
    GLint prev_align = 4;
    glGetIntegerv(GL_TEXTURE_BINDING_2D, &prev_tex);
    glGetIntegerv(GL_PIXEL_UNPACK_BUFFER_BINDING, &prev_pbo);
    glGetIntegerv(GL_UNPACK_ALIGNMENT, &prev_align);
    ha_drain_gl_errors();

    GLuint cand = 0u;
    glGenTextures(1, &cand);
    if (cand == 0u)
        return false;

    glBindBuffer(GL_PIXEL_UNPACK_BUFFER, 0u);
    glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
    glBindTexture(GL_TEXTURE_2D, cand);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_REPEAT);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_REPEAT);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR_MIPMAP_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, w, h, 0, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
    glGenerateMipmap(GL_TEXTURE_2D);
    bool ok = glGetError() == GL_NO_ERROR;

    glPixelStorei(GL_UNPACK_ALIGNMENT, prev_align);
    glBindBuffer(GL_PIXEL_UNPACK_BUFFER, (GLuint)prev_pbo);
    glBindTexture(GL_TEXTURE_2D, (GLuint)prev_tex);
    if (!ok) {
        glDeleteTextures(1, &cand);
        return false;
    }
    *tex_out = (unsigned int)cand;
    return true;
}

static bool ha_tex_dim_ok(int w, int h)
{
    return w >= HA_MIN_TEX_DIM && h >= HA_MIN_TEX_DIM &&
           w <= HA_MAX_TEX_DIM && h <= HA_MAX_TEX_DIM;
}

static bool ha_load_upload_png(struct rs_hotasset_ctrl *c, const char *path,
                               unsigned int *tex_out)
{
    uint8_t *bytes = NULL;
    size_t len = 0u;
    if (!ha_read_file_bounded(path, HA_MAX_TEX_BYTES, &bytes, &len)) {
        ha_set_error(c, "hero_livery.png read failed");
        return false;
    }

    uint8_t *rgba = NULL;
    int w = 0;
    int h = 0;
    bool decoded = rs_png_decode_rgba(bytes, len, &rgba, &w, &h);
    free(bytes);
    if (!decoded || !rgba || !ha_tex_dim_ok(w, h)) {
        free(rgba);
        ha_set_error(c, "hero_livery.png invalid PNG or dimensions out of 4..2048");
        return false;
    }

    bool uploaded = ha_upload_rgba_tex(rgba, w, h, tex_out);
    free(rgba);
    if (!uploaded) {
        ha_set_error(c, "hero_livery.png OpenGL texture upload failed");
        return false;
    }
    return true;
}

static bool ha_poll_texture(struct rs_hotasset_ctrl *c)
{
    char path[HA_PATH_CAP];
    uint64_t size = 0u;
    if (!ha_join_path(path, sizeof(path), c->dir, "hero_livery.png"))
        return false;
    if (!ha_check_changed(path, &c->mtime_tex, &c->size_tex, &size))
        return false;
    if (size == 0u || size > HA_MAX_TEX_BYTES) {
        ha_set_error(c, "hero_livery.png exceeds 8 MB limit or is empty");
        return false;
    }

    unsigned int cand_tex = 0u;
    if (!ha_load_upload_png(c, path, &cand_tex))
        return false;

    if (c->override_tex != 0u && glDeleteTextures) {
        GLuint old_tex = (GLuint)c->override_tex;
        glDeleteTextures(1, &old_tex);
    }
    c->override_tex = cand_tex;
    c->last_error[0] = '\0';
    ++c->asset_gen;
    return true;
}

/* ---------- Material CFG Hot-Replacement ---------- */

static float ha_clamp01(float x)
{
    if (x < 0.0f)
        return 0.0f;
    return x > 1.0f ? 1.0f : x;
}

static const char *ha_skip_ws(const char *s)
{
    while (ha_is_ws(*s))
        ++s;
    return s;
}

static bool ha_parse_float(const char **p_io, float *out)
{
    const char *s = ha_skip_ws(*p_io);
    if (!*s)
        return false;
    char *end = NULL;
    float v = strtof(s, &end);
    if (end == s || !isfinite(v))
        return false;
    *p_io = end;
    *out = ha_clamp01(v);
    return true;
}

static bool ha_parse_vec3_val(const char *val, float out[3])
{
    const char *p = val;
    if (!ha_parse_float(&p, &out[0]) || !ha_parse_float(&p, &out[1]) ||
        !ha_parse_float(&p, &out[2]))
        return false;
    return *ha_skip_ws(p) == '\0';
}

static bool ha_parse_scalar_val(const char *val, float *out)
{
    const char *p = val;
    if (!ha_parse_float(&p, out))
        return false;
    return *ha_skip_ws(p) == '\0';
}

static bool ha_key_eq(const char *key, size_t klen, const char *lit)
{
    return klen == strlen(lit) && memcmp(key, lit, klen) == 0;
}

static bool ha_parse_mat_kv(struct ha_mat_cand *cand, const char *key,
                            size_t klen, const char *val)
{
    bool ok = false;
    if (ha_key_eq(key, klen, "albedo"))
        ok = ha_parse_vec3_val(val, cand->albedo);
    else if (ha_key_eq(key, klen, "metallic"))
        ok = ha_parse_scalar_val(val, &cand->metallic);
    else if (ha_key_eq(key, klen, "roughness"))
        ok = ha_parse_scalar_val(val, &cand->roughness);
    if (!ok)
        return false;
    ++cand->fields;
    return true;
}

static bool ha_is_line_end_ws(char ch)
{
    return ch == '\r' || ha_is_ws(ch);
}

static size_t ha_trim_line(char *dst, size_t cap, const char *src, size_t len)
{
    while (len > 0u && ha_is_line_end_ws(src[len - 1u]))
        --len;
    size_t start = 0u;
    while (start < len && ha_is_ws(src[start]))
        ++start;
    size_t n = len - start;
    if (n >= cap)
        return SIZE_MAX;
    memcpy(dst, src + start, n);
    dst[n] = '\0';
    return n;
}

static bool ha_is_skip_line(const char *buf, size_t n)
{
    if (n == 0u || buf[0] == '#')
        return true;
    return buf[0] == '/' && buf[1] == '/';
}

static bool ha_parse_mat_line(struct ha_mat_cand *cand, const char *line, size_t len)
{
    char buf[HA_LINE_CAP];
    size_t n = ha_trim_line(buf, sizeof(buf), line, len);
    if (n == SIZE_MAX)
        return false;
    if (ha_is_skip_line(buf, n))
        return true;

    char *eq = strchr(buf, '=');
    if (!eq || eq == buf)
        return false;
    size_t klen = (size_t)(eq - buf);
    while (klen > 0u && ha_is_ws(buf[klen - 1u]))
        --klen;
    if (klen == 0u)
        return false;
    return ha_parse_mat_kv(cand, buf, klen, ha_skip_ws(eq + 1));
}

static bool ha_parse_mat_buf(struct ha_mat_cand *cand, const char *text, size_t len)
{
    size_t pos = 0u;
    while (pos < len) {
        const char *nl = memchr(text + pos, '\n', len - pos);
        size_t line_len = nl ? (size_t)(nl - (text + pos)) : (len - pos);
        if (!ha_parse_mat_line(cand, text + pos, line_len))
            return false;
        pos += line_len + (nl ? 1u : 0u);
    }
    return cand->fields > 0;
}

static bool ha_poll_material(struct rs_hotasset_ctrl *c)
{
    char path[HA_PATH_CAP];
    uint64_t size = 0u;
    if (!ha_join_path(path, sizeof(path), c->dir, "hero_material.cfg"))
        return false;
    if (!ha_check_changed(path, &c->mtime_mat, &c->size_mat, &size))
        return false;
    if (size == 0u || size > HA_MAX_MAT_BYTES) {
        ha_set_error(c, "hero_material.cfg exceeds 64 KB limit or is empty");
        return false;
    }

    uint8_t *bytes = NULL;
    size_t len = 0u;
    if (!ha_read_file_bounded(path, HA_MAX_MAT_BYTES, &bytes, &len)) {
        ha_set_error(c, "hero_material.cfg read failed");
        return false;
    }

    struct ha_mat_cand cand = {
        .albedo = {c->mat_albedo[0], c->mat_albedo[1], c->mat_albedo[2]},
        .metallic = c->mat_metallic,
        .roughness = c->mat_roughness,
        .fields = 0,
    };
    bool ok = ha_parse_mat_buf(&cand, (const char *)bytes, len);
    free(bytes);
    if (!ok) {
        ha_set_error(c, "hero_material.cfg parse error (kept previous material)");
        return false;
    }

    memcpy(c->mat_albedo, cand.albedo, sizeof(c->mat_albedo));
    c->mat_metallic = cand.metallic;
    c->mat_roughness = cand.roughness;
    c->has_material_override = true;
    c->last_error[0] = '\0';
    ++c->asset_gen;
    return true;
}

/* ---------- WAV Ring SFX Hot-Replacement ---------- */

static uint16_t ha_read_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8u));
}

static uint32_t ha_read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
}

static bool ha_wav_fmt_ok(uint16_t fmt, uint16_t ch, uint16_t bits, uint32_t rate)
{
    if (fmt != 1u || bits != 16u)
        return false;
    if (ch != 1u && ch != 2u)
        return false;
    return rate >= HA_MIN_WAV_RATE && rate <= HA_MAX_WAV_RATE;
}

static bool ha_wav_parse_fmt(struct ha_wav_view *w, const uint8_t *p, uint32_t csz)
{
    if (w->has_fmt || csz < 16u)
        return false;
    uint16_t audio_fmt = ha_read_le16(p);
    uint16_t channels = ha_read_le16(p + 2);
    uint32_t rate = ha_read_le32(p + 4);
    uint32_t byte_rate = ha_read_le32(p + 8);
    uint16_t block_align = ha_read_le16(p + 12);
    uint16_t bits = ha_read_le16(p + 14);
    if (!ha_wav_fmt_ok(audio_fmt, channels, bits, rate))
        return false;
    if (block_align != (uint16_t)(channels * 2u))
        return false;
    if (byte_rate != rate * (uint32_t)block_align)
        return false;
    w->sample_rate = rate;
    w->channels = channels;
    w->block_align = block_align;
    w->has_fmt = true;
    return true;
}

static bool ha_wav_handle_chunk(struct ha_wav_view *w, const uint8_t *tag,
                                const uint8_t *body, uint32_t csz)
{
    if (memcmp(tag, "fmt ", 4u) == 0)
        return ha_wav_parse_fmt(w, body, csz);
    if (memcmp(tag, "data", 4u) == 0) {
        if (w->has_data)
            return false;
        w->data = body;
        w->data_bytes = csz;
        w->has_data = true;
    }
    return true;
}

static bool ha_wav_complete(const struct ha_wav_view *w)
{
    return w->has_fmt && w->has_data && w->data_bytes > 0u &&
           (w->data_bytes % w->block_align) == 0u;
}

static bool ha_wav_parse_chunks(struct ha_wav_view *w, const uint8_t *buf, size_t len)
{
    if (len < 44u || memcmp(buf, "RIFF", 4u) != 0 || memcmp(buf + 8, "WAVE", 4u) != 0)
        return false;
    size_t off = 12u;
    while (off + 8u <= len) {
        const uint8_t *tag = buf + off;
        uint32_t csz = ha_read_le32(tag + 4);
        if ((size_t)csz > len - (off + 8u))
            return false;
        if (!ha_wav_handle_chunk(w, tag, tag + 8, csz))
            return false;
        off += 8u + (size_t)csz;
        if ((csz & 1u) != 0u && off < len)
            ++off;
    }
    return ha_wav_complete(w);
}

static float ha_s16_to_float(const uint8_t *p)
{
    int16_t s = (int16_t)ha_read_le16(p);
    float v = (float)s / 32768.0f;
    if (!isfinite(v))
        return 0.0f;
    if (v < -1.0f)
        return -1.0f;
    return v > 1.0f ? 1.0f : v;
}

static bool ha_wav_decode_stereo(const struct ha_wav_view *w, float **pcm_out, int *frames_out)
{
    size_t frames = (size_t)(w->data_bytes / w->block_align);
    if (frames == 0u || frames > (size_t)INT_MAX)
        return false;
    float *pcm = malloc(frames * 2u * sizeof(float));
    if (!pcm)
        return false;
    size_t r_off = (w->channels == 2u) ? 2u : 0u;
    for (size_t i = 0u; i < frames; ++i) {
        const uint8_t *frame = w->data + i * (size_t)w->block_align;
        pcm[i * 2u] = ha_s16_to_float(frame);
        pcm[i * 2u + 1u] = ha_s16_to_float(frame + r_off);
    }
    *pcm_out = pcm;
    *frames_out = (int)frames;
    return true;
}

static bool ha_load_wav_pcm(struct rs_hotasset_ctrl *c, const char *path,
                            float **pcm_out, int *frames_out, int *rate_out)
{
    uint8_t *bytes = NULL;
    size_t len = 0u;
    if (!ha_read_file_bounded(path, HA_MAX_SFX_BYTES, &bytes, &len)) {
        ha_set_error(c, "ring_sfx.wav read failed");
        return false;
    }

    struct ha_wav_view wav = {0};
    bool ok = ha_wav_parse_chunks(&wav, bytes, len) &&
              ha_wav_decode_stereo(&wav, pcm_out, frames_out);
    free(bytes);
    if (!ok) {
        free(*pcm_out);
        *pcm_out = NULL;
        ha_set_error(c, "ring_sfx.wav invalid 16-bit PCM WAV");
        return false;
    }
    *rate_out = (int)wav.sample_rate;
    return true;
}

static bool ha_poll_sfx(struct rs_hotasset_ctrl *c, struct rs_rt_audio *audio)
{
    char path[HA_PATH_CAP];
    uint64_t size = 0u;
    if (!ha_join_path(path, sizeof(path), c->dir, "ring_sfx.wav"))
        return false;
    if (!ha_check_changed(path, &c->mtime_sfx, &c->size_sfx, &size))
        return false;
    if (size == 0u || size > HA_MAX_SFX_BYTES) {
        ha_set_error(c, "ring_sfx.wav exceeds 2 MB limit or is empty");
        return false;
    }

    float *pcm = NULL;
    int frames = 0;
    int rate = 0;
    if (!ha_load_wav_pcm(c, path, &pcm, &frames, &rate))
        return false;

    bool installed = true;
    if (audio && audio->impl)
        installed = rs_rt_audio_set_ring_sfx(audio, pcm, frames, rate);
    free(pcm);
    if (!installed) {
        ha_set_error(c, "ring_sfx.wav failed to install into audio engine");
        return false;
    }

    c->has_custom_sfx = true;
    c->last_error[0] = '\0';
    ++c->asset_gen;
    return true;
}

/* ---------- Public API ---------- */

void rs_hotasset_init(struct rs_hotasset_ctrl *c, const char *dir_override)
{
    if (!c)
        return;
    memset(c, 0, sizeof(*c));
    c->enabled = true;
    ha_copy_str(c->dir, sizeof(c->dir),
                ha_nonempty(dir_override) ? dir_override : "examples/live/assets");
    ha_copy_str(c->active_aircraft_name, sizeof(c->active_aircraft_name), "Redshift");
    c->mat_albedo[0] = 0.85f;
    c->mat_albedo[1] = 0.20f;
    c->mat_albedo[2] = 0.15f;
    c->mat_metallic = 0.25f;
    c->mat_roughness = 0.45f;
}

bool rs_hotasset_poll(struct rs_hotasset_ctrl *c, struct rs_rt_audio *audio)
{
    if (!c || !c->enabled)
        return false;
    bool changed = false;
    if (ha_poll_glb(c))
        changed = true;
    if (ha_poll_texture(c))
        changed = true;
    if (ha_poll_material(c))
        changed = true;
    if (ha_poll_sfx(c, audio))
        changed = true;
    return changed;
}

bool rs_hotasset_cycle_builtin_aircraft(struct rs_hotasset_ctrl *c)
{
    if (!c || !c->enabled)
        return false;
    if (c->has_custom_hero_glb) {
        rs_model_free_gpu(&c->custom_hero_glb);
        c->has_custom_hero_glb = false;
    }
    c->use_rival_as_hero = !c->use_rival_as_hero;
    ha_copy_str(c->active_aircraft_name, sizeof(c->active_aircraft_name),
                c->use_rival_as_hero ? "Kestrel" : "Redshift");
    c->last_error[0] = '\0';
    ++c->asset_gen;
    return true;
}

void rs_hotasset_free(struct rs_hotasset_ctrl *c)
{
    if (!c)
        return;
    if (c->has_custom_hero_glb) {
        rs_model_free_gpu(&c->custom_hero_glb);
        c->has_custom_hero_glb = false;
    }
    if (c->override_tex != 0u && glDeleteTextures) {
        GLuint tex = (GLuint)c->override_tex;
        glDeleteTextures(1, &tex);
        c->override_tex = 0u;
    }
    memset(c, 0, sizeof(*c));
}
