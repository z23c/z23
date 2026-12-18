/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* purpose: Real OpenGL 3.3 PBR + HDR bloom/ACES GPU renderer, live PNG capture, and telemetry for Project Snowplow. */
#if defined(_WIN32)
#undef WIN32_LEAN_AND_MEAN
#include <external/fix_win32_compatibility.h>
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#endif

#include "sky_combat/openworld_snowplow.h"
#include "sky_combat/gpu_runtime.h"
#include "sky_combat/qa_timing.h"
#include "openworld_snowplow_shaders.h"
#include "util/png_writer.h"

#include <raylib.h>
#include <raymath.h>
#include <rlgl.h>
#include <external/glad.h>

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SP_WIN_W 1280
#define SP_WIN_H 720
#define SP_PI 3.14159265358979323846f

struct sp_pbr_locs {
    int cam_pos, sky_zenith, sky_horizon, moon_dir, moon_color;
    int mat_params, mat_extra, light_count;
    int light_pos, light_col, light_dir;
};

struct sp_bloom_locs {
    int texel_dir, pass_mode;
};

struct sp_tone_locs {
    int bloom_tex, exposure, bloom_strength;
};

struct sp_renderer {
    Shader pbr_shader;
    Shader bloom_shader;
    Shader tone_shader;
    struct sp_pbr_locs pbr;
    struct sp_bloom_locs bloom;
    struct sp_tone_locs tone;
    Material pbr_mat;
    RenderTexture2D hdr_fbo;
    RenderTexture2D bloom_a;
    RenderTexture2D bloom_b;
    Mesh cube_mesh;
    Mesh cyl_mesh;
    Mesh cone_mesh;
    Mesh terrain_mesh;
    bool ready;
};

struct sp_light_batch {
    int count;
    float pos_range[SP_MAX_LIGHTS][4];
    float col_int[SP_MAX_LIGHTS][4];
    float dir_cone[SP_MAX_LIGHTS][4];
};

static void ensure_dir_exists(const char *path)
{
    if (!path || !path[0]) return;
#if defined(_WIN32)
    (void)_mkdir(path);
#else
    (void)mkdir(path, 0755);
#endif
}

static void free_partial_mesh(Mesh *m)
{
    free(m->vertices);
    free(m->normals);
    free(m->texcoords);
    free(m->colors);
    free(m->indices);
    *m = (Mesh){0};
}

static bool mesh_is_loaded(const Mesh *m)
{
    return m->vertexCount > 0 && m->vertices != NULL && m->vboId != NULL;
}

static Mesh build_cube_mesh(void)
{
    static const float nrm[6][3] = {
        { 0, 0, 1}, { 0, 0,-1}, { 1, 0, 0}, {-1, 0, 0}, { 0, 1, 0}, { 0,-1, 0}
    };
    static const float corners[6][4][3] = {
        {{-0.5f,-0.5f, 0.5f}, { 0.5f,-0.5f, 0.5f}, { 0.5f, 0.5f, 0.5f}, {-0.5f, 0.5f, 0.5f}},
        {{ 0.5f,-0.5f,-0.5f}, {-0.5f,-0.5f,-0.5f}, {-0.5f, 0.5f,-0.5f}, { 0.5f, 0.5f,-0.5f}},
        {{ 0.5f,-0.5f, 0.5f}, { 0.5f,-0.5f,-0.5f}, { 0.5f, 0.5f,-0.5f}, { 0.5f, 0.5f, 0.5f}},
        {{-0.5f,-0.5f,-0.5f}, {-0.5f,-0.5f, 0.5f}, {-0.5f, 0.5f, 0.5f}, {-0.5f, 0.5f,-0.5f}},
        {{-0.5f, 0.5f, 0.5f}, { 0.5f, 0.5f, 0.5f}, { 0.5f, 0.5f,-0.5f}, {-0.5f, 0.5f,-0.5f}},
        {{-0.5f,-0.5f,-0.5f}, { 0.5f,-0.5f,-0.5f}, { 0.5f,-0.5f, 0.5f}, {-0.5f,-0.5f, 0.5f}},
    };
    static const float uvs[4][2] = {{0, 0}, {1, 0}, {1, 1}, {0, 1}};
    Mesh m = {0};
    m.vertexCount = 24;
    m.triangleCount = 12;
    m.vertices = (float *)calloc(24u * 3u, sizeof(float));
    m.normals = (float *)calloc(24u * 3u, sizeof(float));
    m.texcoords = (float *)calloc(24u * 2u, sizeof(float));
    m.indices = (unsigned short *)calloc(36u, sizeof(unsigned short));
    if (!m.vertices || !m.normals || !m.texcoords || !m.indices) {
        free_partial_mesh(&m);
        return m;
    }
    for (int f = 0; f < 6; ++f) {
        for (int v = 0; v < 4; ++v) {
            int idx = f * 4 + v;
            memcpy(&m.vertices[idx * 3], corners[f][v], 3 * sizeof(float));
            memcpy(&m.normals[idx * 3], nrm[f], 3 * sizeof(float));
            memcpy(&m.texcoords[idx * 2], uvs[v], 2 * sizeof(float));
        }
        unsigned short b = (unsigned short)(f * 4);
        m.indices[f * 6 + 0] = b;
        m.indices[f * 6 + 1] = (unsigned short)(b + 1);
        m.indices[f * 6 + 2] = (unsigned short)(b + 2);
        m.indices[f * 6 + 3] = b;
        m.indices[f * 6 + 4] = (unsigned short)(b + 2);
        m.indices[f * 6 + 5] = (unsigned short)(b + 3);
    }
    UploadMesh(&m, false);
    return m;
}

static Mesh build_cylinder_mesh(int segs)
{
    int side_verts = (segs + 1) * 2;
    int cap_verts = (segs + 1) * 2 + 2;
    int vcount = side_verts + cap_verts;
    int tcount = segs * 4;
    Mesh m = {0};
    m.vertexCount = vcount;
    m.triangleCount = tcount;
    m.vertices = (float *)calloc((size_t)vcount * 3u, sizeof(float));
    m.normals = (float *)calloc((size_t)vcount * 3u, sizeof(float));
    m.texcoords = (float *)calloc((size_t)vcount * 2u, sizeof(float));
    m.indices = (unsigned short *)calloc((size_t)tcount * 3u, sizeof(unsigned short));
    if (!m.vertices || !m.normals || !m.texcoords || !m.indices) {
        free_partial_mesh(&m);
        return m;
    }
    int v = 0, ti = 0;
    for (int i = 0; i <= segs; ++i) {
        float a = (2.0f * SP_PI * (float)i) / (float)segs;
        float ca = cosf(a), sa = sinf(a);
        for (int row = 0; row < 2; ++row) {
            float y = row ? 0.5f : -0.5f;
            m.vertices[v * 3 + 0] = ca * 0.5f;
            m.vertices[v * 3 + 1] = y;
            m.vertices[v * 3 + 2] = sa * 0.5f;
            m.normals[v * 3 + 0] = ca;
            m.normals[v * 3 + 1] = 0.0f;
            m.normals[v * 3 + 2] = sa;
            m.texcoords[v * 2 + 0] = (float)i / (float)segs;
            m.texcoords[v * 2 + 1] = (float)row;
            v++;
        }
    }
    for (int i = 0; i < segs; ++i) {
        unsigned short a = (unsigned short)(i * 2);
        m.indices[ti++] = a; m.indices[ti++] = (unsigned short)(a + 1); m.indices[ti++] = (unsigned short)(a + 2);
        m.indices[ti++] = (unsigned short)(a + 1); m.indices[ti++] = (unsigned short)(a + 3); m.indices[ti++] = (unsigned short)(a + 2);
    }
    for (int cap = 0; cap < 2; ++cap) {
        float ny = cap ? 1.0f : -1.0f;
        unsigned short center = (unsigned short)v;
        m.vertices[v * 3 + 1] = ny * 0.5f;
        m.normals[v * 3 + 1] = ny;
        v++;
        unsigned short ring = (unsigned short)v;
        for (int i = 0; i <= segs; ++i) {
            float a = (2.0f * SP_PI * (float)i) / (float)segs;
            m.vertices[v * 3 + 0] = cosf(a) * 0.5f;
            m.vertices[v * 3 + 1] = ny * 0.5f;
            m.vertices[v * 3 + 2] = sinf(a) * 0.5f;
            m.normals[v * 3 + 1] = ny;
            v++;
        }
        for (int i = 0; i < segs; ++i) {
            m.indices[ti++] = center;
            m.indices[ti++] = cap ? (unsigned short)(ring + i + 1) : (unsigned short)(ring + i);
            m.indices[ti++] = cap ? (unsigned short)(ring + i) : (unsigned short)(ring + i + 1);
        }
    }
    UploadMesh(&m, false);
    return m;
}

static Mesh build_cone_mesh(int segs)
{
    int vcount = segs + 2;
    Mesh m = {0};
    m.vertexCount = vcount;
    m.triangleCount = segs;
    m.vertices = (float *)calloc((size_t)vcount * 3u, sizeof(float));
    m.normals = (float *)calloc((size_t)vcount * 3u, sizeof(float));
    m.texcoords = (float *)calloc((size_t)vcount * 2u, sizeof(float));
    m.indices = (unsigned short *)calloc((size_t)segs * 3u, sizeof(unsigned short));
    if (!m.vertices || !m.normals || !m.texcoords || !m.indices) {
        free_partial_mesh(&m);
        return m;
    }
    m.vertices[1] = 1.0f;
    m.normals[1] = 1.0f;
    for (int i = 0; i <= segs; ++i) {
        float a = (2.0f * SP_PI * (float)i) / (float)segs;
        float ca = cosf(a), sa = sinf(a);
        int v = i + 1;
        m.vertices[v * 3 + 0] = ca * 0.5f;
        m.vertices[v * 3 + 2] = sa * 0.5f;
        m.normals[v * 3 + 0] = ca * 0.894f;
        m.normals[v * 3 + 1] = 0.447f;
        m.normals[v * 3 + 2] = sa * 0.894f;
    }
    for (int i = 0; i < segs; ++i) {
        m.indices[i * 3 + 0] = 0;
        m.indices[i * 3 + 1] = (unsigned short)(i + 2);
        m.indices[i * 3 + 2] = (unsigned short)(i + 1);
    }
    UploadMesh(&m, false);
    return m;
}

static float cell_surface_y(const struct sp_snow_cell *c)
{
    float base = c->surface == SP_SURF_ROAD ? 0.0f : 0.14f;
    float track_dip = c->track * 0.035f;
    float y = base + c->depth + c->bank * 0.92f - track_dip;
    return y < 0.0f ? 0.0f : y;
}

static uint8_t to_u8(float v)
{
    if (v <= 0.0f) return 0;
    if (v >= 1.0f) return 255;
    return (uint8_t)(v * 255.0f + 0.5f);
}

static void populate_terrain_buffers(const struct sp_world *w, Mesh *m)
{
    for (int gz = 0; gz < SP_GRID_N; ++gz) {
        float wz = sp_grid_origin() + ((float)gz + 0.5f) * sp_grid_cell_m();
        for (int gx = 0; gx < SP_GRID_N; ++gx) {
            int idx = gz * SP_GRID_N + gx;
            const struct sp_snow_cell *c = &w->cells[idx];
            float wx = sp_grid_origin() + ((float)gx + 0.5f) * sp_grid_cell_m();
            m->vertices[idx * 3 + 0] = wx;
            m->vertices[idx * 3 + 1] = cell_surface_y(c);
            m->vertices[idx * 3 + 2] = wz;
            m->texcoords[idx * 2 + 0] = (float)gx / (float)SP_GRID_N;
            m->texcoords[idx * 2 + 1] = (float)gz / (float)SP_GRID_N;
            float snow_cov = (c->depth + c->bank) / 0.20f;
            m->colors[idx * 4 + 0] = to_u8(snow_cov);
            m->colors[idx * 4 + 1] = to_u8(c->wetness);
            m->colors[idx * 4 + 2] = to_u8(c->track);
            m->colors[idx * 4 + 3] = c->surface == SP_SURF_ROAD ? 0 :
                                     c->surface == SP_SURF_SIDEWALK ? 140 : 255;
        }
    }
    for (int gz = 0; gz < SP_GRID_N; ++gz) {
        int zm = gz > 0 ? gz - 1 : gz;
        int zp = gz + 1 < SP_GRID_N ? gz + 1 : gz;
        for (int gx = 0; gx < SP_GRID_N; ++gx) {
            int xm = gx > 0 ? gx - 1 : gx;
            int xp = gx + 1 < SP_GRID_N ? gx + 1 : gx;
            float hL = m->vertices[(gz * SP_GRID_N + xm) * 3 + 1];
            float hR = m->vertices[(gz * SP_GRID_N + xp) * 3 + 1];
            float hD = m->vertices[(zm * SP_GRID_N + gx) * 3 + 1];
            float hU = m->vertices[(zp * SP_GRID_N + gx) * 3 + 1];
            Vector3 n = Vector3Normalize((Vector3){hL - hR, 2.0f * sp_grid_cell_m(), hD - hU});
            int idx = gz * SP_GRID_N + gx;
            m->normals[idx * 3 + 0] = n.x;
            m->normals[idx * 3 + 1] = n.y;
            m->normals[idx * 3 + 2] = n.z;
        }
    }
}

static Mesh build_terrain_mesh(const struct sp_world *w)
{
    int quads = (SP_GRID_N - 1) * (SP_GRID_N - 1);
    Mesh m = {0};
    m.vertexCount = SP_GRID_CELLS;
    m.triangleCount = quads * 2;
    m.vertices = (float *)calloc((size_t)SP_GRID_CELLS * 3u, sizeof(float));
    m.normals = (float *)calloc((size_t)SP_GRID_CELLS * 3u, sizeof(float));
    m.texcoords = (float *)calloc((size_t)SP_GRID_CELLS * 2u, sizeof(float));
    m.colors = (unsigned char *)calloc((size_t)SP_GRID_CELLS * 4u, sizeof(unsigned char));
    m.indices = (unsigned short *)calloc((size_t)quads * 6u, sizeof(unsigned short));
    if (!m.vertices || !m.normals || !m.texcoords || !m.colors || !m.indices) {
        free_partial_mesh(&m);
        return m;
    }
    populate_terrain_buffers(w, &m);
    int ti = 0;
    for (int gz = 0; gz < SP_GRID_N - 1; ++gz) {
        for (int gx = 0; gx < SP_GRID_N - 1; ++gx) {
            unsigned short a = (unsigned short)(gz * SP_GRID_N + gx);
            unsigned short b = (unsigned short)(a + 1);
            unsigned short c = (unsigned short)(a + SP_GRID_N);
            unsigned short d = (unsigned short)(c + 1);
            m.indices[ti++] = a; m.indices[ti++] = c; m.indices[ti++] = b;
            m.indices[ti++] = b; m.indices[ti++] = c; m.indices[ti++] = d;
        }
    }
    UploadMesh(&m, true);
    return m;
}

static void sync_terrain_mesh(struct sp_world *w, struct sp_renderer *r)
{
    if (!w->snow_dirty) return;
    populate_terrain_buffers(w, &r->terrain_mesh);
    UpdateMeshBuffer(r->terrain_mesh, RL_DEFAULT_SHADER_ATTRIB_LOCATION_POSITION,
                     r->terrain_mesh.vertices, SP_GRID_CELLS * 3 * (int)sizeof(float), 0);
    UpdateMeshBuffer(r->terrain_mesh, RL_DEFAULT_SHADER_ATTRIB_LOCATION_NORMAL,
                     r->terrain_mesh.normals, SP_GRID_CELLS * 3 * (int)sizeof(float), 0);
    UpdateMeshBuffer(r->terrain_mesh, RL_DEFAULT_SHADER_ATTRIB_LOCATION_COLOR,
                     r->terrain_mesh.colors, SP_GRID_CELLS * 4, 0);
    w->snow_dirty = false;
}

static bool fbo_is_valid(RenderTexture2D rt)
{
    return rt.id != 0 && rt.texture.id != 0 && rlFramebufferComplete(rt.id);
}

static RenderTexture2D load_hdr_fbo(int w, int h)
{
    RenderTexture2D rt = LoadRenderTextureEx(w, h, PIXELFORMAT_UNCOMPRESSED_R16G16B16A16);
    if (!fbo_is_valid(rt)) {
        if (rt.id != 0) UnloadRenderTexture(rt);
        rt = LoadRenderTexture(w, h);
        if (!fbo_is_valid(rt)) {
            if (rt.id != 0) UnloadRenderTexture(rt);
            return (RenderTexture2D){0};
        }
    }
    SetTextureFilter(rt.texture, TEXTURE_FILTER_BILINEAR);
    return rt;
}

static bool init_shaders(struct sp_renderer *r)
{
    char vs[2048], fs[12288], bfs[4096], tfs[4096];
    if (!sp_join_chunks(k_sp_pbr_vs_chunks, sizeof(k_sp_pbr_vs_chunks) / sizeof(k_sp_pbr_vs_chunks[0]), vs, sizeof(vs))) return false;
    if (!sp_join_chunks(k_sp_pbr_fs_chunks, sizeof(k_sp_pbr_fs_chunks) / sizeof(k_sp_pbr_fs_chunks[0]), fs, sizeof(fs))) return false;
    if (!sp_join_chunks(k_sp_bloom_fs_chunks, sizeof(k_sp_bloom_fs_chunks) / sizeof(k_sp_bloom_fs_chunks[0]), bfs, sizeof(bfs))) return false;
    if (!sp_join_chunks(k_sp_tonemap_fs_chunks, sizeof(k_sp_tonemap_fs_chunks) / sizeof(k_sp_tonemap_fs_chunks[0]), tfs, sizeof(tfs))) return false;
    r->pbr_shader = LoadShaderFromMemory(vs, fs);
    r->bloom_shader = LoadShaderFromMemory(NULL, bfs);
    r->tone_shader = LoadShaderFromMemory(NULL, tfs);
    if (r->pbr_shader.id == 0 || r->bloom_shader.id == 0 || r->tone_shader.id == 0) return false;
    r->pbr_shader.locs[SHADER_LOC_MATRIX_MODEL] = GetShaderLocation(r->pbr_shader, "matModel");
    r->pbr_shader.locs[SHADER_LOC_MATRIX_NORMAL] = GetShaderLocation(r->pbr_shader, "matNormal");
    r->pbr.cam_pos = GetShaderLocation(r->pbr_shader, "uCameraPos");
    r->pbr.sky_zenith = GetShaderLocation(r->pbr_shader, "uSkyZenith");
    r->pbr.sky_horizon = GetShaderLocation(r->pbr_shader, "uSkyHorizon");
    r->pbr.moon_dir = GetShaderLocation(r->pbr_shader, "uMoonDir");
    r->pbr.moon_color = GetShaderLocation(r->pbr_shader, "uMoonColor");
    r->pbr.mat_params = GetShaderLocation(r->pbr_shader, "uMatParams");
    r->pbr.mat_extra = GetShaderLocation(r->pbr_shader, "uMatExtra");
    r->pbr.light_count = GetShaderLocation(r->pbr_shader, "uLightCount");
    r->pbr.light_pos = GetShaderLocation(r->pbr_shader, "uLightPosRange");
    r->pbr.light_col = GetShaderLocation(r->pbr_shader, "uLightColorInt");
    r->pbr.light_dir = GetShaderLocation(r->pbr_shader, "uLightDirCone");
    r->bloom.texel_dir = GetShaderLocation(r->bloom_shader, "uTexelDir");
    r->bloom.pass_mode = GetShaderLocation(r->bloom_shader, "uPassMode");
    r->tone.bloom_tex = GetShaderLocation(r->tone_shader, "uBloomTex");
    r->tone.exposure = GetShaderLocation(r->tone_shader, "uExposure");
    r->tone.bloom_strength = GetShaderLocation(r->tone_shader, "uBloomStrength");
    return true;
}

static void unload_mesh_safe(Mesh *m)
{
    if (m->vaoId != 0 || m->vboId != NULL || m->vertices != NULL ||
        m->normals != NULL || m->texcoords != NULL || m->colors != NULL ||
        m->indices != NULL) {
        UnloadMesh(*m);
    }
}

static void unload_shader_safe(Shader *s)
{
    if (s->id != 0 || s->locs != NULL) {
        if (s->id != rlGetShaderIdDefault()) UnloadShader(*s);
    }
}

static void renderer_free(struct sp_renderer *r)
{
    if (!r) return;
    unload_mesh_safe(&r->cube_mesh);
    unload_mesh_safe(&r->cyl_mesh);
    unload_mesh_safe(&r->cone_mesh);
    unload_mesh_safe(&r->terrain_mesh);
    if (r->pbr_mat.maps != NULL) {
        r->pbr_mat.shader.id = rlGetShaderIdDefault();
        r->pbr_mat.shader.locs = NULL;
        UnloadMaterial(r->pbr_mat);
    }
    if (r->hdr_fbo.id != 0) UnloadRenderTexture(r->hdr_fbo);
    if (r->bloom_a.id != 0) UnloadRenderTexture(r->bloom_a);
    if (r->bloom_b.id != 0) UnloadRenderTexture(r->bloom_b);
    unload_shader_safe(&r->pbr_shader);
    unload_shader_safe(&r->bloom_shader);
    unload_shader_safe(&r->tone_shader);
    memset(r, 0, sizeof(*r));
}

static bool renderer_init(struct sp_renderer *r, const struct sp_world *w)
{
    memset(r, 0, sizeof(*r));
    if (!init_shaders(r)) { renderer_free(r); return false; }
    r->pbr_mat = LoadMaterialDefault();
    if (!r->pbr_mat.maps) { renderer_free(r); return false; }
    r->pbr_mat.shader = r->pbr_shader;
    r->hdr_fbo = load_hdr_fbo(SP_WIN_W, SP_WIN_H);
    r->bloom_a = load_hdr_fbo(SP_WIN_W / 2, SP_WIN_H / 2);
    r->bloom_b = load_hdr_fbo(SP_WIN_W / 2, SP_WIN_H / 2);
    if (r->hdr_fbo.id == 0 || r->bloom_a.id == 0 || r->bloom_b.id == 0) {
        renderer_free(r);
        return false;
    }
    r->cube_mesh = build_cube_mesh();
    r->cyl_mesh = build_cylinder_mesh(20);
    r->cone_mesh = build_cone_mesh(16);
    r->terrain_mesh = build_terrain_mesh(w);
    if (!mesh_is_loaded(&r->cube_mesh) || !mesh_is_loaded(&r->cyl_mesh) ||
        !mesh_is_loaded(&r->cone_mesh) || !mesh_is_loaded(&r->terrain_mesh)) {
        renderer_free(r);
        return false;
    }
    r->ready = true;
    return true;
}

static void set_mat(struct sp_renderer *r, Color col, float rough, float metal,
                    float emiss, float wet, float snow_cap, int mode, float time_sec)
{
    r->pbr_mat.maps[MATERIAL_MAP_DIFFUSE].color = col;
    float mp[4] = {rough, metal, emiss, wet};
    float me[4] = {snow_cap, (float)mode, time_sec, 0.0115f};
    SetShaderValue(r->pbr_shader, r->pbr.mat_params, mp, SHADER_UNIFORM_VEC4);
    SetShaderValue(r->pbr_shader, r->pbr.mat_extra, me, SHADER_UNIFORM_VEC4);
}

static void draw_box_xf(struct sp_renderer *r, Matrix parent, Vector3 pos, Vector3 sz)
{
    Matrix local = MatrixMultiply(MatrixScale(sz.x, sz.y, sz.z),
                                  MatrixTranslate(pos.x, pos.y, pos.z));
    DrawMesh(r->cube_mesh, r->pbr_mat, MatrixMultiply(local, parent));
}

static void draw_cyl_xf(struct sp_renderer *r, Matrix parent, Vector3 pos,
                        float radius, float height, float rx, float ry, float rz)
{
    Matrix m = MatrixScale(radius * 2.0f, height, radius * 2.0f);
    if (rx != 0.0f) m = MatrixMultiply(m, MatrixRotateX(rx));
    if (rz != 0.0f) m = MatrixMultiply(m, MatrixRotateZ(rz));
    if (ry != 0.0f) m = MatrixMultiply(m, MatrixRotateY(ry));
    m = MatrixMultiply(m, MatrixTranslate(pos.x, pos.y, pos.z));
    DrawMesh(r->cyl_mesh, r->pbr_mat, MatrixMultiply(m, parent));
}

static void add_light(struct sp_light_batch *lb, Vector3 pos, float range,
                      Vector3 col, float intensity, Vector3 dir, float cone)
{
    if (lb->count >= SP_MAX_LIGHTS) return;
    int i = lb->count++;
    lb->pos_range[i][0] = pos.x; lb->pos_range[i][1] = pos.y;
    lb->pos_range[i][2] = pos.z; lb->pos_range[i][3] = range;
    lb->col_int[i][0] = col.x; lb->col_int[i][1] = col.y;
    lb->col_int[i][2] = col.z; lb->col_int[i][3] = intensity;
    lb->dir_cone[i][0] = dir.x; lb->dir_cone[i][1] = dir.y;
    lb->dir_cone[i][2] = dir.z; lb->dir_cone[i][3] = cone;
}

static void add_truck_lights(const struct sp_world *w, struct sp_light_batch *lb)
{
    const struct sp_truck *t = &w->truck;
    float fx = -sinf(t->yaw), fz = -cosf(t->yaw);
    float rx = cosf(t->yaw), rz = -sinf(t->yaw);
    Vector3 hdir = Vector3Normalize((Vector3){fx, -0.14f, fz});
    if (t->headlights_on) {
        Vector3 hl = {t->x - rx * 0.88f + fx * 3.25f, 1.32f, t->z - rz * 0.88f + fz * 3.25f};
        Vector3 hr = {t->x + rx * 0.88f + fx * 3.25f, 1.32f, t->z + rz * 0.88f + fz * 3.25f};
        add_light(lb, hl, 42.0f, (Vector3){1.0f, 0.94f, 0.80f}, 9.5f, hdir, 0.82f);
        add_light(lb, hr, 42.0f, (Vector3){1.0f, 0.94f, 0.80f}, 9.5f, hdir, 0.82f);
    }
    if (t->beacons_on) {
        float b1 = t->yaw + t->beacon_phase;
        float b2 = t->yaw - t->beacon_phase + SP_PI;
        Vector3 bl = {t->x - rx * 0.78f + fx * 1.90f, 3.42f, t->z - rz * 0.78f + fz * 1.90f};
        Vector3 br = {t->x + rx * 0.78f + fx * 1.90f, 3.42f, t->z + rz * 0.78f + fz * 1.90f};
        add_light(lb, bl, 22.0f, (Vector3){1.0f, 0.42f, 0.03f}, 4.2f,
                  (Vector3){-sinf(b1), 0.04f, -cosf(b1)}, 0.45f);
        add_light(lb, br, 22.0f, (Vector3){1.0f, 0.42f, 0.03f}, 4.2f,
                  (Vector3){-sinf(b2), 0.04f, -cosf(b2)}, 0.45f);
    }
}

static void add_nearest_city_lights(const struct sp_world *w, Vector3 focus, struct sp_light_batch *lb)
{
    bool used[SP_MAX_LAMPS] = {0};
    for (int k = 0; k < 5 && lb->count < SP_MAX_LIGHTS - 3; ++k) {
        int best = -1;
        float best_d2 = 1e9f;
        for (uint32_t i = 0; i < w->lamp_count; ++i) {
            if (used[i]) continue;
            float dx = w->lamps[i].x - focus.x, dz = w->lamps[i].z - focus.z;
            float d2 = dx * dx + dz * dz;
            if (d2 < best_d2) { best_d2 = d2; best = (int)i; }
        }
        if (best < 0) break;
        used[best] = true;
        const struct sp_lamp *l = &w->lamps[best];
        add_light(lb, (Vector3){l->x + l->arm_dx, 6.2f, l->z + l->arm_dz},
                  28.0f, (Vector3){1.0f, 0.68f, 0.30f}, 6.2f, (Vector3){0, -1, 0}, -1.0f);
    }
    bool bused[SP_MAX_BUILDINGS] = {0};
    for (int k = 0; k < 3 && lb->count < SP_MAX_LIGHTS; ++k) {
        int best = -1;
        float best_d2 = 1e9f;
        for (uint32_t i = 0; i < w->building_count; ++i) {
            if (bused[i]) continue;
            float dx = w->buildings[i].x - focus.x, dz = w->buildings[i].z - focus.z;
            float d2 = dx * dx + dz * dz;
            if (d2 < best_d2) { best_d2 = d2; best = (int)i; }
        }
        if (best < 0) break;
        bused[best] = true;
        const struct sp_building *b = &w->buildings[best];
        add_light(lb, (Vector3){b->x, 2.4f, b->z}, 22.0f,
                  (Vector3){1.0f, 0.72f, 0.36f}, 4.8f, (Vector3){0, -1, 0}, -1.0f);
    }
}

static void upload_scene_uniforms(struct sp_renderer *r, const struct sp_world *w,
                                  Camera3D cam, Vector3 focus)
{
    float cp[3] = {cam.position.x, cam.position.y, cam.position.z};
    float sky_z[4] = {0.018f, 0.044f, 0.120f, 1.0f};
    float sky_h[4] = {0.070f, 0.125f, 0.228f, 1.0f};
    float mdir[3] = {-0.38f, 0.62f, -0.68f};
    float mcol[3] = {0.36f, 0.50f, 0.78f};
    SetShaderValue(r->pbr_shader, r->pbr.cam_pos, cp, SHADER_UNIFORM_VEC3);
    SetShaderValue(r->pbr_shader, r->pbr.sky_zenith, sky_z, SHADER_UNIFORM_VEC4);
    SetShaderValue(r->pbr_shader, r->pbr.sky_horizon, sky_h, SHADER_UNIFORM_VEC4);
    SetShaderValue(r->pbr_shader, r->pbr.moon_dir, mdir, SHADER_UNIFORM_VEC3);
    SetShaderValue(r->pbr_shader, r->pbr.moon_color, mcol, SHADER_UNIFORM_VEC3);

    struct sp_light_batch lb = {0};
    add_truck_lights(w, &lb);
    add_nearest_city_lights(w, focus, &lb);
    SetShaderValue(r->pbr_shader, r->pbr.light_count, &lb.count, SHADER_UNIFORM_INT);
    SetShaderValueV(r->pbr_shader, r->pbr.light_pos, lb.pos_range, SHADER_UNIFORM_VEC4, SP_MAX_LIGHTS);
    SetShaderValueV(r->pbr_shader, r->pbr.light_col, lb.col_int, SHADER_UNIFORM_VEC4, SP_MAX_LIGHTS);
    SetShaderValueV(r->pbr_shader, r->pbr.light_dir, lb.dir_cone, SHADER_UNIFORM_VEC4, SP_MAX_LIGHTS);
}

static void draw_sky_backdrop(void)
{
    rlDrawRenderBatchActive();
    rlDisableDepthTest();
    rlDisableDepthMask();
    DrawRectangleGradientV(0, 0, SP_WIN_W, (int)(SP_WIN_H * 0.62f),
                           (Color){10, 22, 52, 255}, (Color){32, 56, 98, 255});
    DrawRectangleGradientV(0, (int)(SP_WIN_H * 0.60f), SP_WIN_W, (int)(SP_WIN_H * 0.42f),
                           (Color){32, 56, 98, 255}, (Color){18, 30, 52, 255});
    rlDrawRenderBatchActive();
    rlEnableDepthMask();
    rlEnableDepthTest();
}

static void draw_building_windows(struct sp_renderer *r, const struct sp_building *b, float t)
{
    Matrix id = MatrixIdentity();
    Color warm = {255, 194, 102, 255};
    Color cool_dim = {42, 60, 90, 255};
    set_mat(r, warm, 0.12f, 0.0f, 1.85f, 0.0f, 0.0f, 2, t);
    draw_box_xf(r, id, (Vector3){b->x, 1.65f, b->z - b->d * 0.502f}, (Vector3){b->w * 0.80f, 2.35f, 0.12f});
    draw_box_xf(r, id, (Vector3){b->x, 1.65f, b->z + b->d * 0.502f}, (Vector3){b->w * 0.80f, 2.35f, 0.12f});
    draw_box_xf(r, id, (Vector3){b->x - b->w * 0.502f, 1.65f, b->z}, (Vector3){0.12f, 2.35f, b->d * 0.80f});
    draw_box_xf(r, id, (Vector3){b->x + b->w * 0.502f, 1.65f, b->z}, (Vector3){0.12f, 2.35f, b->d * 0.80f});

    for (uint8_t fl = 1; fl < b->floors; ++fl) {
        float y = 2.6f + (float)fl * 2.95f;
        bool lit = ((b->glow_seed + fl * 13u) % 3u) != 0;
        set_mat(r, lit ? warm : cool_dim, 0.14f, 0.0f, lit ? 1.15f : 0.08f, 0.0f, 0.0f, 2, t);
        draw_box_xf(r, id, (Vector3){b->x, y, b->z - b->d * 0.502f}, (Vector3){b->w * 0.72f, 1.55f, 0.10f});
        draw_box_xf(r, id, (Vector3){b->x, y, b->z + b->d * 0.502f}, (Vector3){b->w * 0.72f, 1.55f, 0.10f});
        draw_box_xf(r, id, (Vector3){b->x - b->w * 0.502f, y, b->z}, (Vector3){0.10f, 1.55f, b->d * 0.72f});
        draw_box_xf(r, id, (Vector3){b->x + b->w * 0.502f, y, b->z}, (Vector3){0.10f, 1.55f, b->d * 0.72f});
    }
}

static void draw_buildings_and_house(struct sp_renderer *r, const struct sp_world *w)
{
    static const Color facades[4] = {
        {138, 72, 56, 255}, {118, 98, 86, 255}, {92, 102, 118, 255}, {148, 126, 98, 255}
    };
    static const Color awnings[3] = {
        {128, 34, 34, 255}, {28, 78, 62, 255}, {36, 54, 92, 255}
    };
    Matrix id = MatrixIdentity();
    for (uint32_t i = 0; i < w->building_count; ++i) {
        const struct sp_building *b = &w->buildings[i];
        set_mat(r, facades[b->style % 4], 0.84f, 0.0f, 0.0f, 0.0f, 0.92f, 0, w->time_sec);
        draw_box_xf(r, id, (Vector3){b->x, b->h * 0.5f, b->z}, (Vector3){b->w, b->h, b->d});
        set_mat(r, (Color){225, 236, 248, 255}, 0.74f, 0.0f, 0.0f, 0.0f, 1.0f, 0, w->time_sec);
        draw_box_xf(r, id, (Vector3){b->x, b->h + 0.25f, b->z}, (Vector3){b->w + 0.5f, 0.48f, b->d + 0.5f});
        set_mat(r, awnings[b->awning_kind % 3], 0.78f, 0.0f, 0.0f, 0.0f, 0.85f, 0, w->time_sec);
        draw_box_xf(r, id, (Vector3){b->x, 3.15f, b->z - b->d * 0.5f - 0.65f}, (Vector3){b->w * 0.84f, 0.28f, 1.35f});
        draw_box_xf(r, id, (Vector3){b->x, 3.15f, b->z + b->d * 0.5f + 0.65f}, (Vector3){b->w * 0.84f, 0.28f, 1.35f});
        draw_building_windows(r, b, w->time_sec);
    }
    /* Illuminated Player House at (-24, 0, +62) */
    set_mat(r, (Color){166, 134, 102, 255}, 0.82f, 0.0f, 0.0f, 0.0f, 0.95f, 0, w->time_sec);
    draw_box_xf(r, id, (Vector3){-24.0f, 2.2f, 65.8f}, (Vector3){10.0f, 4.4f, 0.4f});
    draw_box_xf(r, id, (Vector3){-28.8f, 2.2f, 62.0f}, (Vector3){0.4f, 4.4f, 8.0f});
    draw_box_xf(r, id, (Vector3){-19.2f, 2.2f, 62.0f}, (Vector3){0.4f, 4.4f, 8.0f});
    draw_box_xf(r, id, (Vector3){-27.0f, 2.2f, 58.2f}, (Vector3){4.0f, 4.4f, 0.4f});
    draw_box_xf(r, id, (Vector3){-21.0f, 2.2f, 58.2f}, (Vector3){4.0f, 4.4f, 0.4f});
    set_mat(r, (Color){226, 236, 248, 255}, 0.72f, 0.0f, 0.0f, 0.0f, 1.0f, 0, w->time_sec);
    draw_box_xf(r, id, (Vector3){-24.0f, 4.65f, 62.0f}, (Vector3){11.0f, 0.55f, 9.0f});
    set_mat(r, (Color){255, 206, 124, 255}, 0.14f, 0.0f, 2.8f, 0.0f, 0.0f, 2, w->time_sec);
    draw_box_xf(r, id, (Vector3){-24.0f, 1.9f, 58.4f}, (Vector3){2.0f, 3.0f, 0.12f});
    draw_box_xf(r, id, (Vector3){-27.0f, 2.3f, 57.95f}, (Vector3){2.2f, 1.6f, 0.10f});
    draw_box_xf(r, id, (Vector3){-21.0f, 2.3f, 57.95f}, (Vector3){2.2f, 1.6f, 0.10f});
}

static void draw_lamps_and_trees(struct sp_renderer *r, const struct sp_world *w)
{
    Matrix id = MatrixIdentity();
    for (uint32_t i = 0; i < w->lamp_count; ++i) {
        const struct sp_lamp *l = &w->lamps[i];
        set_mat(r, (Color){44, 52, 64, 255}, 0.42f, 0.78f, 0.0f, 0.0f, 0.35f, 0, w->time_sec);
        draw_cyl_xf(r, id, (Vector3){l->x, 3.3f, l->z}, 0.11f, 6.6f, 0, 0, 0);
        draw_box_xf(r, id, (Vector3){l->x + l->arm_dx * 0.5f, 6.55f, l->z + l->arm_dz * 0.5f},
                    (Vector3){fabsf(l->arm_dx) + 0.18f, 0.14f, fabsf(l->arm_dz) + 0.18f});
        set_mat(r, (Color){255, 198, 108, 255}, 0.12f, 0.0f, 4.6f, 0.0f, 0.0f, 0, w->time_sec);
        draw_box_xf(r, id, (Vector3){l->x + l->arm_dx, 6.40f, l->z + l->arm_dz}, (Vector3){0.42f, 0.18f, 0.42f});
    }
    for (uint32_t i = 0; i < w->tree_count; ++i) {
        const struct sp_tree *tr = &w->trees[i];
        float s = tr->scale;
        set_mat(r, (Color){82, 56, 38, 255}, 0.88f, 0.0f, 0.0f, 0.0f, 0.25f, 0, w->time_sec);
        draw_cyl_xf(r, id, (Vector3){tr->x, 1.1f * s, tr->z}, 0.22f * s, 2.2f * s, 0, 0, 0);
        set_mat(r, (Color){32, 76, 52, 255}, 0.78f, 0.0f, 0.0f, 0.0f, 0.92f, 0, w->time_sec);
        for (int tier = 0; tier < 3; ++tier) {
            float ty = (1.6f + (float)tier * 1.35f) * s;
            float rad = (2.6f - (float)tier * 0.62f) * s;
            Matrix m = MatrixMultiply(MatrixScale(rad, 2.2f * s, rad),
                                      MatrixTranslate(tr->x, ty, tr->z));
            DrawMesh(r->cone_mesh, r->pbr_mat, m);
        }
    }
}

static void draw_truck_wheels_and_blade(struct sp_renderer *r, const struct sp_truck *t,
                                        Matrix truck_m, float time_sec)
{
    for (int i = SP_NODE_WHEEL_FL; i <= SP_NODE_WHEEL_RR; ++i) {
        Vector3 p = {t->nodes[i].pos[0], t->nodes[i].pos[1], t->nodes[i].pos[2]};
        float steer = t->nodes[i].rot[1];
        set_mat(r, (Color){28, 30, 34, 255}, 0.78f, 0.05f, 0.0f, 0.25f, 0.15f, 0, time_sec);
        draw_cyl_xf(r, truck_m, p, 0.54f, 0.44f, 0.0f, steer, SP_PI * 0.5f);
        set_mat(r, (Color){180, 190, 202, 255}, 0.32f, 0.85f, 0.0f, 0.0f, 0.0f, 0, time_sec);
        draw_cyl_xf(r, truck_m, p, 0.26f, 0.47f, 0.0f, steer, SP_PI * 0.5f);
    }
    /* Blade_Pivot -> Blade_Lift -> Blade_Angle + Hydraulic_L/R */
    float lift_y = t->nodes[SP_NODE_BLADE_PIVOT].pos[1] + t->nodes[SP_NODE_BLADE_LIFT].pos[1];
    Matrix blade_m = MatrixMultiply(MatrixRotateY(t->blade_angle),
                                    MatrixTranslate(0.0f, lift_y, -4.15f));
    blade_m = MatrixMultiply(blade_m, truck_m);
    set_mat(r, (Color){248, 178, 24, 255}, 0.30f, 0.35f, 0.0f, 0.18f, 0.45f, 0, time_sec);
    draw_box_xf(r, blade_m, (Vector3){0.0f, 0.05f, 0.0f}, (Vector3){3.65f, 1.02f, 0.24f});
    draw_box_xf(r, blade_m, (Vector3){0.0f, 0.52f, 0.14f}, (Vector3){3.65f, 0.22f, 0.34f});
    set_mat(r, (Color){44, 48, 56, 255}, 0.45f, 0.85f, 0.0f, 0.25f, 0.0f, 0, time_sec);
    draw_box_xf(r, blade_m, (Vector3){0.0f, -0.44f, -0.06f}, (Vector3){3.68f, 0.18f, 0.28f});
    set_mat(r, (Color){196, 206, 218, 255}, 0.22f, 0.92f, 0.0f, 0.0f, 0.0f, 0, time_sec);
    draw_cyl_xf(r, truck_m, (Vector3){-0.55f, lift_y + 0.12f, -3.72f}, 0.07f, 0.95f, SP_PI * 0.5f, t->blade_angle * 0.45f, 0);
    draw_cyl_xf(r, truck_m, (Vector3){ 0.55f, lift_y + 0.12f, -3.72f}, 0.07f, 0.95f, SP_PI * 0.5f, t->blade_angle * 0.45f, 0);
}

static void draw_truck_cabin_interior(struct sp_renderer *r, const struct sp_truck *t,
                                      Matrix truck_m, float time_sec)
{
    set_mat(r, (Color){24, 28, 36, 255}, 0.75f, 0.10f, 0.0f, 0.0f, 0.0f, 0, time_sec);
    draw_box_xf(r, truck_m, (Vector3){0.0f, 1.68f, -2.68f}, (Vector3){2.25f, 0.48f, 0.58f});
    draw_box_xf(r, truck_m, (Vector3){-1.18f, 2.38f, -2.86f}, (Vector3){0.10f, 1.28f, 0.12f});
    draw_box_xf(r, truck_m, (Vector3){ 1.18f, 2.38f, -2.86f}, (Vector3){0.10f, 1.28f, 0.12f});
    draw_box_xf(r, truck_m, (Vector3){0.0f, 3.00f, -2.75f}, (Vector3){2.42f, 0.14f, 0.42f});
    /* Glowing backlit cyan + amber instrument gauges */
    set_mat(r, (Color){72, 206, 255, 255}, 0.20f, 0.0f, 1.85f, 0.0f, 0.0f, 0, time_sec);
    draw_box_xf(r, truck_m, (Vector3){-0.70f, 1.93f, -2.42f}, (Vector3){0.22f, 0.14f, 0.04f});
    set_mat(r, (Color){255, 162, 46, 255}, 0.20f, 0.0f, 1.95f, 0.0f, 0.0f, 0, time_sec);
    draw_box_xf(r, truck_m, (Vector3){-0.44f, 1.93f, -2.42f}, (Vector3){0.22f, 0.14f, 0.04f});
    /* Steering_Wheel */
    set_mat(r, (Color){18, 20, 24, 255}, 0.60f, 0.15f, 0.0f, 0.0f, 0.0f, 0, time_sec);
    draw_cyl_xf(r, truck_m, (Vector3){-0.58f, 1.92f, -2.24f}, 0.22f, 0.045f, 1.15f, 0.0f, t->nodes[SP_NODE_STEERING_WHEEL].rot[2]);
    /* Sleek dark Wiper_L & Wiper_R */
    float sw = t->nodes[SP_NODE_WIPER_L].rot[2];
    for (int s = -1; s <= 1; s += 2) {
        Matrix wm = MatrixMultiply(MatrixRotateZ(sw), MatrixTranslate((float)s * 0.48f, 2.08f, -2.92f));
        wm = MatrixMultiply(wm, truck_m);
        draw_box_xf(r, wm, (Vector3){0.0f, 0.28f, 0.0f}, (Vector3){0.028f, 0.56f, 0.028f});
    }
}

static void draw_snowplow_truck(struct sp_renderer *r, const struct sp_world *w)
{
    const struct sp_truck *t = &w->truck;
    Matrix tm = MatrixMultiply(MatrixRotateY(t->yaw), MatrixTranslate(t->x, t->y, t->z));
    /* Chassis */
    set_mat(r, (Color){40, 44, 52, 255}, 0.52f, 0.72f, 0.0f, 0.20f, 0.20f, 0, w->time_sec);
    draw_box_xf(r, tm, (Vector3){0.0f, 0.85f, 0.0f}, (Vector3){2.10f, 0.48f, 7.20f});
    draw_box_xf(r, tm, (Vector3){0.0f, 0.78f, -3.55f}, (Vector3){2.45f, 0.42f, 0.35f});
    /* Safety-Orange Cab */
    set_mat(r, (Color){236, 98, 22, 255}, 0.28f, 0.22f, 0.0f, 0.25f, 0.55f, 0, w->time_sec);
    if (!w->player.cabin_camera) {
        draw_box_xf(r, tm, (Vector3){0.0f, 2.02f, -1.75f}, (Vector3){2.48f, 1.98f, 2.55f});
        set_mat(r, (Color){32, 54, 82, 255}, 0.08f, 0.15f, 0.18f, 0.65f, 0.0f, 0, w->time_sec);
        draw_box_xf(r, tm, (Vector3){0.0f, 2.34f, -3.04f}, (Vector3){2.18f, 0.92f, 0.08f});
        draw_box_xf(r, tm, (Vector3){-1.25f, 2.34f, -1.90f}, (Vector3){0.06f, 0.88f, 1.25f});
        draw_box_xf(r, tm, (Vector3){ 1.25f, 2.34f, -1.90f}, (Vector3){0.06f, 0.88f, 1.25f});
    } else {
        draw_truck_cabin_interior(r, t, tm, w->time_sec);
    }
    /* Hood + Grille + Exhaust Stack + Salt_Hopper + Salt_Spreader */
    set_mat(r, (Color){242, 92, 16, 255}, 0.26f, 0.24f, 0.0f, 0.25f, 0.55f, 0, w->time_sec);
    draw_box_xf(r, tm, (Vector3){0.0f, 1.50f, -3.15f}, (Vector3){2.12f, 0.88f, 0.95f});
    draw_box_xf(r, tm, (Vector3){0.0f, 1.85f, 1.45f}, (Vector3){2.36f, 1.48f, 3.85f});
    set_mat(r, (Color){188, 198, 210, 255}, 0.26f, 0.88f, 0.0f, 0.10f, 0.20f, 0, w->time_sec);
    draw_box_xf(r, tm, (Vector3){0.0f, 1.42f, -3.64f}, (Vector3){1.42f, 0.64f, 0.08f});
    draw_cyl_xf(r, tm, (Vector3){ 1.28f, 2.45f, -0.45f}, 0.08f, 2.40f, 0, 0, 0);
    draw_cyl_xf(r, tm, (Vector3){0.0f, 0.98f, 3.65f}, 0.34f, 0.28f, 0.0f, t->spreader_spin, 0.0f);
    /* Headlight_L/R + Beacon_L/R + Taillights */
    float hl_e = t->headlights_on ? 5.8f : 0.1f;
    set_mat(r, (Color){255, 244, 212, 255}, 0.10f, 0.0f, hl_e, 0.0f, 0.0f, 0, w->time_sec);
    draw_box_xf(r, tm, (Vector3){-0.88f, 1.32f, -3.65f}, (Vector3){0.36f, 0.24f, 0.10f});
    draw_box_xf(r, tm, (Vector3){ 0.88f, 1.32f, -3.65f}, (Vector3){0.36f, 0.24f, 0.10f});
    float bc_e = t->beacons_on ? (4.5f + 2.5f * fabsf(sinf(t->beacon_phase))) : 0.15f;
    set_mat(r, (Color){255, 138, 18, 255}, 0.12f, 0.0f, bc_e, 0.0f, 0.0f, 0, w->time_sec);
    draw_cyl_xf(r, tm, (Vector3){-0.78f, 3.22f, -1.90f}, 0.17f, 0.30f, 0, 0, 0);
    draw_cyl_xf(r, tm, (Vector3){ 0.78f, 3.22f, -1.90f}, 0.17f, 0.30f, 0, 0, 0);
    set_mat(r, (Color){255, 36, 24, 255}, 0.15f, 0.0f, 2.8f, 0.0f, 0.0f, 0, w->time_sec);
    draw_box_xf(r, tm, (Vector3){-0.96f, 1.12f, 3.60f}, (Vector3){0.30f, 0.18f, 0.08f});
    draw_box_xf(r, tm, (Vector3){ 0.96f, 1.12f, 3.60f}, (Vector3){0.30f, 0.18f, 0.08f});
    draw_truck_wheels_and_blade(r, t, tm, w->time_sec);
}

static void draw_traffic_and_peds(struct sp_renderer *r, const struct sp_world *w)
{
    static const Color car_cols[4] = {
        {172, 42, 42, 255}, {44, 78, 128, 255}, {190, 196, 206, 255}, {56, 98, 72, 255}
    };
    static const Color coat_cols[4] = {
        {178, 52, 46, 255}, {42, 82, 128, 255}, {198, 152, 54, 255}, {48, 108, 86, 255}
    };
    for (uint32_t i = 0; i < w->car_count; ++i) {
        const struct sp_traffic_car *c = &w->cars[i];
        Matrix cm = MatrixMultiply(MatrixRotateY(c->yaw), MatrixTranslate(c->x, 0.0f, c->z));
        set_mat(r, car_cols[c->color_id % 4], 0.32f, 0.25f, 0.0f, 0.25f, 0.72f, 0, w->time_sec);
        draw_box_xf(r, cm, (Vector3){0, 0.68f, 0}, (Vector3){1.86f, 0.68f, 4.25f});
        draw_box_xf(r, cm, (Vector3){0, 1.24f, 0.15f}, (Vector3){1.58f, 0.56f, 2.15f});
        set_mat(r, (Color){255, 240, 200, 255}, 0.12f, 0.0f, 4.2f, 0.0f, 0.0f, 0, w->time_sec);
        draw_box_xf(r, cm, (Vector3){-0.66f, 0.72f, -2.14f}, (Vector3){0.30f, 0.18f, 0.08f});
        draw_box_xf(r, cm, (Vector3){ 0.66f, 0.72f, -2.14f}, (Vector3){0.30f, 0.18f, 0.08f});
        set_mat(r, (Color){255, 28, 22, 255}, 0.12f, 0.0f, 3.2f, 0.0f, 0.0f, 0, w->time_sec);
        draw_box_xf(r, cm, (Vector3){-0.66f, 0.74f, 2.14f}, (Vector3){0.34f, 0.16f, 0.08f});
        draw_box_xf(r, cm, (Vector3){ 0.66f, 0.74f, 2.14f}, (Vector3){0.34f, 0.16f, 0.08f});
    }
    for (uint32_t i = 0; i < w->ped_count; ++i) {
        const struct sp_pedestrian *p = &w->peds[i];
        Matrix pm = MatrixMultiply(MatrixRotateY(p->yaw), MatrixTranslate(p->x, 0.0f, p->z));
        set_mat(r, coat_cols[p->coat_id % 4], 0.82f, 0.0f, 0.0f, 0.0f, 0.35f, 0, w->time_sec);
        draw_box_xf(r, pm, (Vector3){0, 1.05f, 0}, (Vector3){0.48f, 0.72f, 0.28f});
        set_mat(r, (Color){36, 40, 50, 255}, 0.85f, 0.0f, 0.0f, 0.0f, 0.0f, 0, w->time_sec);
        draw_box_xf(r, pm, (Vector3){-0.12f, 0.36f, 0}, (Vector3){0.16f, 0.70f, 0.18f});
        draw_box_xf(r, pm, (Vector3){ 0.12f, 0.36f, 0}, (Vector3){0.16f, 0.70f, 0.18f});
        set_mat(r, (Color){216, 174, 146, 255}, 0.75f, 0.0f, 0.0f, 0.0f, 0.0f, 0, w->time_sec);
        draw_box_xf(r, pm, (Vector3){0, 1.56f, 0}, (Vector3){0.24f, 0.26f, 0.24f});
    }
}

static void draw_driver_avatar(struct sp_renderer *r, const struct sp_world *w)
{
    if (w->player.in_truck) return;
    Matrix pm = MatrixMultiply(MatrixRotateY(w->player.yaw),
                               MatrixTranslate(w->player.x, w->player.y, w->player.z));
    set_mat(r, (Color){242, 128, 28, 255}, 0.75f, 0.0f, 0.0f, 0.0f, 0.25f, 0, w->time_sec);
    draw_box_xf(r, pm, (Vector3){0, 1.08f, 0}, (Vector3){0.52f, 0.74f, 0.30f});
    set_mat(r, (Color){32, 42, 58, 255}, 0.80f, 0.0f, 0.0f, 0.0f, 0.0f, 0, w->time_sec);
    draw_box_xf(r, pm, (Vector3){-0.13f, 0.38f, 0}, (Vector3){0.18f, 0.72f, 0.20f});
    draw_box_xf(r, pm, (Vector3){ 0.13f, 0.38f, 0}, (Vector3){0.18f, 0.72f, 0.20f});
    set_mat(r, (Color){222, 178, 146, 255}, 0.70f, 0.0f, 0.0f, 0.0f, 0.0f, 0, w->time_sec);
    draw_box_xf(r, pm, (Vector3){0, 1.60f, 0}, (Vector3){0.26f, 0.28f, 0.26f});
}

static float hash_u(uint32_t x)
{
    x = x * UINT32_C(0x9e3779b9) + UINT32_C(0x85ebca6b);
    x ^= x >> 16;
    x *= UINT32_C(0x7feb352d);
    x ^= x >> 15;
    return (float)(x & 0xffffffu) / 16777216.0f;
}

static float wrap_f(float v, float span)
{
    v = fmodf(v, span);
    return v < 0.0f ? v + span : v;
}

static void draw_snowfall(const struct sp_world *w, Camera3D cam)
{
    if (w->player.in_house && !w->player.in_truck) return;
    Color flake = {228, 240, 255, 220};
    for (uint32_t i = 0; i < 240u; ++i) {
        float x = wrap_f(hash_u(i) * 34.0f + w->time_sec * 1.15f, 34.0f) - 17.0f;
        float z = wrap_f(hash_u(i + 400u) * 34.0f - w->time_sec * 0.55f, 34.0f) - 17.0f;
        float y = wrap_f(hash_u(i + 800u) * 14.0f - w->time_sec * 2.15f, 14.0f);
        Vector3 p = {cam.target.x + x, y, cam.target.z + z};
        float sz = 0.045f + 0.035f * hash_u(i + 1200u);
        DrawCube(p, sz, sz, sz, flake);
    }
}

static void render_hdr_postprocess(struct sp_renderer *r)
{
    Rectangle src_full = {0, 0, (float)SP_WIN_W, -(float)SP_WIN_H};
    Rectangle dst_half = {0, 0, (float)(SP_WIN_W / 2), (float)(SP_WIN_H / 2)};
    Rectangle src_half = {0, 0, (float)(SP_WIN_W / 2), -(float)(SP_WIN_H / 2)};
    Rectangle dst_full = {0, 0, (float)SP_WIN_W, (float)SP_WIN_H};

    /* Pass 2A: Bright-pass + horizontal Gaussian bloom */
    BeginTextureMode(r->bloom_a);
    ClearBackground(BLACK);
    BeginShaderMode(r->bloom_shader);
    float dir_x[2] = {1.0f / (float)(SP_WIN_W / 2), 0.0f};
    int mode0 = 0;
    SetShaderValue(r->bloom_shader, r->bloom.texel_dir, dir_x, SHADER_UNIFORM_VEC2);
    SetShaderValue(r->bloom_shader, r->bloom.pass_mode, &mode0, SHADER_UNIFORM_INT);
    DrawTexturePro(r->hdr_fbo.texture, src_full, dst_half, (Vector2){0, 0}, 0.0f, WHITE);
    EndShaderMode();
    EndTextureMode();

    /* Pass 2B: Vertical Gaussian bloom */
    BeginTextureMode(r->bloom_b);
    ClearBackground(BLACK);
    BeginShaderMode(r->bloom_shader);
    float dir_y[2] = {0.0f, 1.0f / (float)(SP_WIN_H / 2)};
    int mode1 = 1;
    SetShaderValue(r->bloom_shader, r->bloom.texel_dir, dir_y, SHADER_UNIFORM_VEC2);
    SetShaderValue(r->bloom_shader, r->bloom.pass_mode, &mode1, SHADER_UNIFORM_INT);
    DrawTexturePro(r->bloom_a.texture, src_half, dst_half, (Vector2){0, 0}, 0.0f, WHITE);
    EndShaderMode();
    EndTextureMode();

    /* Pass 3: Final HDR Composite + ACES Filmic Tone Mapping */
    BeginDrawing();
    ClearBackground(BLACK);
    BeginShaderMode(r->tone_shader);
    float exposure = 1.15f, strength = 0.28f;
    SetShaderValue(r->tone_shader, r->tone.exposure, &exposure, SHADER_UNIFORM_FLOAT);
    SetShaderValue(r->tone_shader, r->tone.bloom_strength, &strength, SHADER_UNIFORM_FLOAT);
    SetShaderValueTexture(r->tone_shader, r->tone.bloom_tex, r->bloom_b.texture);
    DrawTexturePro(r->hdr_fbo.texture, src_full, dst_full, (Vector2){0, 0}, 0.0f, WHITE);
    EndShaderMode();
}

static void draw_snowplow_hud(const struct sp_world *w, const struct sky_gpu_runtime *gpu,
                              bool demo_mode)
{
    Color glass = {12, 20, 36, 212};
    Color amber = {255, 168, 42, 255};
    Color ice = {216, 234, 255, 255};
    DrawRectangle(20, 18, 540, 114, glass);
    DrawRectangle(20, 18, 5, 114, amber);
    DrawText(demo_mode ? "PROJECT SNOWPLOW  //  ACCEPTANCE SCENARIO" : "PROJECT SNOWPLOW  //  WINTER DOWNTOWN",
             36, 28, 19, amber);
    DrawText(TextFormat("STAGE: %s", sp_stage_name(w->stage)), 36, 54, 16, ice);
    DrawText(TextFormat("PLOWED: %.0f m  |  BLADE: %.0f%%  |  LIGHTS:%s  BEACONS:%s  CAM:%s",
                        w->truck.distance_plowed_m, (1.0f - w->truck.blade_lift) * 100.0f,
                        w->truck.headlights_on ? "ON" : "OFF",
                        w->truck.beacons_on ? "ON" : "OFF",
                        w->player.cabin_camera ? "CABIN" : "CHASE"),
             36, 78, 14, WHITE);
    DrawText(TextFormat("GPU: %.28s  |  OPENWORLD GL3.3 PBR + ACES BLOOM",
                        gpu->adapter.device_name), 36, 100, 14, SKYBLUE);
    if (!demo_mode) {
        const char *hint = "WASD Drive/Walk | E Enter/Exit | F Engine | L Lights | B Beacons | C Cam | Q/Z Blade Lift | J/K Angle";
        int hw = MeasureText(hint, 16);
        int hx = (SP_WIN_W - hw) / 2;
        DrawRectangle(hx - 14, SP_WIN_H - 44, hw + 28, 32, glass);
        DrawText(hint, hx, SP_WIN_H - 36, 16, ice);
    }
}

static Camera3D compute_camera(const struct sp_world *w, int shot_override)
{
    const struct sp_truck *t = &w->truck;
    float fx = -sinf(t->yaw), fz = -cosf(t->yaw);
    float rx = cosf(t->yaw), rz = -sinf(t->yaw);
    Camera3D cam = {.up = {0, 1, 0}, .fovy = 56.0f, .projection = CAMERA_PERSPECTIVE};
    if (shot_override == 1) {
        cam.position = (Vector3){t->x - fx * 15.0f - rx * 7.5f, 6.2f, t->z - fz * 15.0f - rz * 7.5f};
        cam.target = (Vector3){t->x + fx * 12.0f, 2.2f, t->z + fz * 12.0f};
        return cam;
    }
    if (shot_override == 2) {
        cam.position = (Vector3){t->x + fx * 10.2f - rx * 4.2f, 2.65f, t->z + fz * 10.2f - rz * 4.2f};
        cam.target = (Vector3){t->x - fx * 1.2f, 1.45f, t->z - fz * 1.2f};
        return cam;
    }
    if (shot_override == 3 || (w->player.in_truck && w->player.cabin_camera)) {
        cam.position = (Vector3){t->x - rx * 0.58f + fx * 1.67f, 2.41f, t->z - rz * 0.58f + fz * 1.67f};
        cam.target = (Vector3){cam.position.x + fx * 18.0f, 1.75f, cam.position.z + fz * 18.0f};
        cam.fovy = 64.0f;
        return cam;
    }
    if (shot_override == 4) {
        cam.position = (Vector3){t->x - fx * 12.5f - rx * 4.0f, 3.4f, t->z - fz * 12.5f - rz * 4.0f};
        cam.target = (Vector3){t->x + fx * 6.5f, 1.25f, t->z + fz * 6.5f};
        return cam;
    }
    if (w->player.in_truck) {
        cam.position = (Vector3){t->x - fx * 11.0f + rx * 2.4f, 4.4f, t->z - fz * 11.0f + rz * 2.4f};
        cam.target = (Vector3){t->x + fx * 5.5f, 1.7f, t->z + fz * 5.5f};
        return cam;
    }
    float pfx = -sinf(w->player.yaw), pfz = -cosf(w->player.yaw);
    cam.position = (Vector3){w->player.x - pfx * 4.5f, 2.45f, w->player.z - pfz * 4.5f};
    cam.target = (Vector3){w->player.x + pfx * 6.0f, 1.55f, w->player.z + pfz * 6.0f};
    return cam;
}

static void render_frame(struct sp_renderer *r, struct sp_world *w,
                         const struct sky_gpu_runtime *gpu, bool demo_mode,
                         int shot_override)
{
    sync_terrain_mesh(w, r);
    Camera3D cam = compute_camera(w, shot_override);
    Vector3 focus = w->player.in_truck ? (Vector3){w->truck.x, 1.5f, w->truck.z} :
                                         (Vector3){w->player.x, 1.5f, w->player.z};
    upload_scene_uniforms(r, w, cam, focus);

    BeginTextureMode(r->hdr_fbo);
    ClearBackground((Color){14, 28, 62, 255});
    draw_sky_backdrop();
    BeginMode3D(cam);
    set_mat(r, WHITE, 0.55f, 0.0f, 0.0f, 0.50f, 0.0f, 1, w->time_sec);
    DrawMesh(r->terrain_mesh, r->pbr_mat, MatrixIdentity());
    draw_buildings_and_house(r, w);
    draw_lamps_and_trees(r, w);
    draw_snowplow_truck(r, w);
    draw_traffic_and_peds(r, w);
    draw_driver_avatar(r, w);
    draw_snowfall(w, cam);
    EndMode3D();
    EndTextureMode();

    render_hdr_postprocess(r);
    draw_snowplow_hud(w, gpu, demo_mode);
}

static bool capture_screen_png(const char *path)
{
    if (!path || !path[0]) return false;
    rlDrawRenderBatchActive();
    Image img = LoadImageFromScreen();
    if (!img.data) return false;
    bool ok = img.width > 0 && img.height > 0 &&
              img.format == PIXELFORMAT_UNCOMPRESSED_R8G8B8A8 &&
              png_write_rgba(path, (const uint8_t *)img.data,
                             (uint32_t)img.width, (uint32_t)img.height);
    UnloadImage(img);
    return ok;
}

static struct sp_input poll_interactive_input(void)
{
    Vector2 md = GetMouseDelta();
    return (struct sp_input){
        .throttle = (float)(IsKeyDown(KEY_W) - IsKeyDown(KEY_S)),
        .steer = (float)(IsKeyDown(KEY_A) - IsKeyDown(KEY_D)),
        .move_fwd = (float)(IsKeyDown(KEY_W) - IsKeyDown(KEY_S)),
        .move_right = (float)(IsKeyDown(KEY_D) - IsKeyDown(KEY_A)),
        .look_yaw = md.x * 0.003f,
        .look_pitch = md.y * 0.003f,
        .toggle_enter_exit = IsKeyPressed(KEY_E),
        .toggle_engine = IsKeyPressed(KEY_F),
        .toggle_lights = IsKeyPressed(KEY_L),
        .toggle_beacons = IsKeyPressed(KEY_B),
        .toggle_camera = IsKeyPressed(KEY_C),
        .toggle_wipers = IsKeyPressed(KEY_R),
        .blade_lower = IsKeyDown(KEY_Q),
        .blade_raise = IsKeyDown(KEY_Z),
        .blade_left = IsKeyDown(KEY_J),
        .blade_right = IsKeyDown(KEY_K),
    };
}

static void capture_demo_shot(struct sp_renderer *r, struct sp_world *w,
                              const struct sky_gpu_runtime *gpu,
                              const char *dir, const char *name,
                              int shot_id, bool cabin)
{
    if (!dir || !dir[0]) return;
    bool saved_cam = w->player.cabin_camera;
    w->player.cabin_camera = cabin;
    render_frame(r, w, gpu, true, shot_id);
    char out[512];
    int n = snprintf(out, sizeof(out), "%s/%s", dir, name);
    if (n > 0 && (size_t)n < sizeof(out)) {
        bool ok = capture_screen_png(out);
        printf("SNOWPLOW_SHOT name=%s ok=%d path=%s\n", name, ok ? 1 : 0, out);
    }
    EndDrawing();
    w->player.cabin_camera = saved_cam;
}

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a;
    uint32_t y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

static void print_perf_telemetry(const uint32_t *samples, size_t count,
                                 const struct sp_world *w)
{
    if (count == 0) return;
    uint32_t sorted[256];
    size_t n = count < 256 ? count : 256;
    memcpy(sorted, samples, n * sizeof(uint32_t));
    qsort(sorted, n, sizeof(uint32_t), cmp_u32);
    uint32_t p50 = sorted[(n * 50u) / 100u];
    uint32_t p95 = sorted[(n * 95u) / 100u < n ? (n * 95u) / 100u : n - 1u];
    uint32_t p99 = sorted[(n * 99u) / 100u < n ? (n * 99u) / 100u : n - 1u];
    uint32_t mx = sorted[n - 1u];
    printf("SNOWPLOW_PERF frames=%zu p50_us=%" PRIu32 " p95_us=%" PRIu32
           " p99_us=%" PRIu32 " max_us=%" PRIu32
           " plowed_m=%.1f cleared_cells=%" PRIu32 " bank_cells=%" PRIu32
           " track_cells=%" PRIu32 " max_bank_m=%.2f mass_err=%.6f"
           " leave_ok=%d save_ok=%d all_passed=%d\n",
           n, p50, p95, p99, mx,
           w->metrics.cleared_road_m, w->metrics.cleared_cells,
           w->metrics.bank_cells, w->metrics.tire_track_cells,
           w->metrics.max_bank_height_m, w->metrics.mass_error_ratio,
           w->metrics.leave_return_verified ? 1 : 0,
           w->metrics.save_reload_verified ? 1 : 0,
           w->metrics.all_stages_passed ? 1 : 0);
}

static void resolve_default_save_path(char *buf, size_t cap,
                                      const char *override_path,
                                      const char *capture_dir)
{
    if (override_path && override_path[0]) {
        snprintf(buf, cap, "%s", override_path);
        return;
    }
    static const char *const env_vars[3] = {"TMPDIR", "TEMP", "TMP"};
    for (size_t i = 0; i < 3; ++i) {
        const char *td = getenv(env_vars[i]);
        if (td && td[0]) {
            snprintf(buf, cap, "%s/z23_snowplow_demo.bin", td);
            return;
        }
    }
    if (capture_dir && capture_dir[0]) {
        snprintf(buf, cap, "%s/z23_snowplow_demo.bin", capture_dir);
        return;
    }
    snprintf(buf, cap, "z23_snowplow_demo.bin");
}

static void maybe_capture_plow_shots(struct sp_renderer *r, struct sp_world *w,
                                     const struct sky_gpu_runtime *gpu,
                                     const char *capture_dir, const char *capture_png,
                                     bool got_shot[4])
{
    if (w->stage != SP_STAGE_PLOW_DOWNTOWN) return;
    if (!got_shot[0] && w->truck.distance_plowed_m >= 28.0f) {
        got_shot[0] = true;
        capture_demo_shot(r, w, gpu, capture_dir, "01_blue_hour_downtown.png", 1, false);
    }
    if (!got_shot[1] && w->truck.distance_plowed_m >= 165.0f) {
        got_shot[1] = true;
        capture_demo_shot(r, w, gpu, capture_dir, "02_snowplow_pushing_banks.png", 2, false);
        if (capture_png && capture_png[0]) {
            render_frame(r, w, gpu, true, 2);
            (void)capture_screen_png(capture_png);
            EndDrawing();
        }
    }
    if (!got_shot[2] && w->truck.distance_plowed_m >= 310.0f) {
        got_shot[2] = true;
        capture_demo_shot(r, w, gpu, capture_dir, "03_cabin_first_person.png", 3, true);
    }
}

static void maybe_render_demo_sample(struct sp_renderer *r, struct sp_world *w,
                                     const struct sky_gpu_runtime *gpu,
                                     uint32_t step_i, uint32_t *samples, size_t *sample_n)
{
    if ((step_i % 60u != 0u) && (*sample_n >= 12u)) return;
    if (WindowShouldClose()) return;
    uint64_t t0 = sky_qa_now_us();
    render_frame(r, w, gpu, true, 0);
    EndDrawing();
    uint64_t t1 = sky_qa_now_us();
    if (*sample_n < 256u) {
        samples[(*sample_n)++] = (uint32_t)(t1 >= t0 ? t1 - t0 : 0);
    }
}

static void maybe_capture_exit_shot(struct sp_renderer *r, struct sp_world *w,
                                    const struct sky_gpu_runtime *gpu,
                                    const char *capture_dir, bool got_shot[4])
{
    if (!got_shot[3] && w->stage == SP_STAGE_EXIT_ON_FOOT && !w->player.in_truck) {
        got_shot[3] = true;
        capture_demo_shot(r, w, gpu, capture_dir, "04_cleared_road_and_banks.png", 4, false);
    }
}

static int run_demo_loop(struct sp_renderer *r, struct sp_world *w,
                         const struct sky_gpu_runtime *gpu,
                         const char *capture_dir, const char *capture_png,
                         const char *save_path)
{
    char resolved_save[512];
    bool owned_save = !(save_path && save_path[0]);
    if (capture_dir && capture_dir[0]) ensure_dir_exists(capture_dir);
    resolve_default_save_path(resolved_save, sizeof(resolved_save), save_path, capture_dir);

    uint32_t samples[256];
    size_t sample_n = 0;
    bool got_shot[4] = {false, false, false, false};

    for (uint32_t step_i = 0; step_i < 6000u && w->stage != SP_STAGE_COMPLETE; ++step_i) {
        struct sp_input in = sp_demo_autopilot(w, resolved_save);
        sp_world_step(w, in, 1.0f / 60.0f);
        maybe_render_demo_sample(r, w, gpu, step_i, samples, &sample_n);
        maybe_capture_plow_shots(r, w, gpu, capture_dir, capture_png, got_shot);
        maybe_capture_exit_shot(r, w, gpu, capture_dir, got_shot);
    }
    if (owned_save) (void)remove(resolved_save);
    sp_world_update_metrics(w);
    print_perf_telemetry(samples, sample_n, w);
    return w->metrics.all_stages_passed ? 0 : 1;
}

static int run_interactive_loop(struct sp_renderer *r, struct sp_world *w,
                                const struct sky_gpu_runtime *gpu,
                                const char *capture_png)
{
    SetTargetFPS(60);
    bool captured = false;
    while (!WindowShouldClose()) {
        float dt = GetFrameTime();
        sp_world_step(w, poll_interactive_input(), dt > 0.0f ? dt : 1.0f / 60.0f);
        render_frame(r, w, gpu, false, 0);
        if (!captured && capture_png && capture_png[0]) {
            (void)capture_screen_png(capture_png);
            captured = true;
        }
        EndDrawing();
    }
    return 0;
}

int sp_run_app(bool demo_mode, const char *capture_dir,
               const char *capture_png, const char *save_path)
{
    struct sp_world *w = (struct sp_world *)calloc(1u, sizeof(*w));
    if (!w) return 1;
    sp_world_init(w);
    SetConfigFlags(FLAG_MSAA_4X_HINT);
    InitWindow(SP_WIN_W, SP_WIN_H, "Z23 OpenWorld — Project Snowplow");
    if (!IsWindowReady()) { free(w); return 1; }

    struct sky_gpu_runtime gpu;
    (void)sky_gpu_runtime_init(&gpu,
        glGetString ? (const char *)glGetString(GL_VENDOR) : NULL,
        glGetString ? (const char *)glGetString(GL_RENDERER) : NULL,
        16667u, false);

    struct sp_renderer ren;
    if (!renderer_init(&ren, w)) {
        CloseWindow();
        free(w);
        return 1;
    }
    int rc = demo_mode ?
        run_demo_loop(&ren, w, &gpu, capture_dir, capture_png, save_path) :
        run_interactive_loop(&ren, w, &gpu, capture_png);
    renderer_free(&ren);
    CloseWindow();
    free(w);
    return rc;
}
