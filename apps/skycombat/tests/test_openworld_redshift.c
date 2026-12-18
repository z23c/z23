/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* purpose: Headless regression coverage for Redshift assets, flight, replay and audio. */
#define _POSIX_C_SOURCE 200809L

#include "sky_combat/openworld_redshift.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"
#include "util/png_writer.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef _WIN32
#include <direct.h>
#include <process.h>
#endif

static int failures;

static int create_directory(const char *path)
{
#ifdef _WIN32
    return _mkdir(path);
#else
    return mkdir(path, 0700);
#endif
}

static void check(bool ok, const char *description, int line)
{
    if (!ok) {
        fprintf(stderr, "FAIL line %d: %s\n", line, description);
        ++failures;
    }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

struct aircraft_fixture {
    const char *name;
    int primitives;
    uint32_t triangles;
};

static const struct aircraft_fixture aircraft[] = {
    {"Redshift.glb", 14, 8944}, {"Kestrel.glb", 14, 8704}, {"Propeller.glb", 2, 184},
};

static bool path_join(char *out, size_t cap, const char *dir, const char *name)
{
    int n = snprintf(out, cap, "%s/%s", dir, name);
    return n >= 0 && (size_t)n < cap;
}

static bool write_bytes(const char *path, const uint8_t *bytes, size_t size)
{
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = fwrite(bytes, 1, size, f) == size;
    return fclose(f) == 0 && ok;
}

static int fixture_json(char *json, size_t cap, const struct aircraft_fixture *fixture,
                        unsigned bin_size, unsigned common_indices, unsigned tail_indices)
{
    int n = snprintf(json, cap,
        "{\"asset\":{\"version\":\"2.0\"},\"buffers\":[{\"byteLength\":%u}],"
        "\"bufferViews\":[{\"buffer\":0,\"byteLength\":36},"
        "{\"buffer\":0,\"byteOffset\":36,\"byteLength\":36},"
        "{\"buffer\":0,\"byteOffset\":72,\"byteLength\":%u}],"
        "\"accessors\":[{\"bufferView\":0,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"},"
        "{\"bufferView\":1,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"},"
        "{\"bufferView\":2,\"componentType\":5123,\"count\":%u,\"type\":\"SCALAR\"},"
        "{\"bufferView\":2,\"componentType\":5123,\"count\":%u,\"type\":\"SCALAR\"}],"
        "\"scene\":0,\"scenes\":[{\"nodes\":[0]}],\"nodes\":[{\"mesh\":0,\"translation\":[2,3,4]}],"
        "\"meshes\":[{\"primitives\":[",
        bin_size, bin_size - 72, common_indices, tail_indices);
    for (int i = 0; i < fixture->primitives; ++i) {
        if (n < 0 || (size_t)n >= cap) return -1;
        int wrote = snprintf(json + n, cap - (size_t)n,
            "%s{\"attributes\":{\"POSITION\":0,\"NORMAL\":1},\"indices\":%d}",
            i == 0 ? "" : ",", i + 1 == fixture->primitives ? 3 : 2);
        if (wrote < 0) return -1;
        n += wrote;
    }
    if (n < 0 || (size_t)n >= cap) return -1;
    int end = snprintf(json + n, cap - (size_t)n, "]}]}");
    return end < 0 || (size_t)end >= cap - (size_t)n ? -1 : n + end;
}

static void fixture_bin(uint8_t *bin, unsigned largest_indices)
{
    /* Three positions and three +Z normals, followed by repeated indexed faces. */
    static const uint32_t floats[] = {
        0, 0, 0, 0x3f800000, 0, 0, 0, 0x3f800000, 0,
        0, 0, 0x3f800000, 0, 0, 0x3f800000, 0, 0, 0x3f800000,
    };
    for (size_t i = 0; i < sizeof floats / sizeof *floats; ++i)
        zcl_write_u32_le(bin + 4 * i, floats[i]);
    for (unsigned i = 0; i < largest_indices; ++i)
        zcl_write_u16_le(bin + 72 + 2 * i, (uint16_t)(i % 3));
}

static uint8_t *allocate_glb(const char *json, size_t n, unsigned bin_size, size_t *size)
{
    size_t json_size = (n + 3) & ~(size_t)3;
    *size = 28 + json_size + bin_size;
    uint8_t *glb = calloc(*size, 1);
    if (!glb) return NULL;

    memcpy(glb, "glTF", 4);
    zcl_write_u32_le(glb + 4, 2);
    zcl_write_u32_le(glb + 8, (uint32_t)*size);
    zcl_write_u32_le(glb + 12, (uint32_t)json_size);
    memcpy(glb + 16, "JSON", 4);
    memset(glb + 20, ' ', json_size);
    memcpy(glb + 20, json, n);
    uint8_t *chunk = glb + 20 + json_size;
    zcl_write_u32_le(chunk, bin_size);
    memcpy(chunk + 4, "BIN", 4);
    return glb;
}

static uint8_t *synthetic_glb(const struct aircraft_fixture *fixture, size_t *size)
{
    unsigned common = 3 * (fixture->triangles / (unsigned)fixture->primitives);
    unsigned tail = common + 3 * (fixture->triangles % (unsigned)fixture->primitives);
    unsigned bin_size = (72 + 2 * tail + 3) & ~3u;
    char json[2048];
    int n = fixture_json(json, sizeof json, fixture, bin_size, common, tail);
    if (n < 0) return NULL;
    uint8_t *glb = allocate_glb(json, (size_t)n, bin_size, size);
    if (glb) fixture_bin(glb + *size - bin_size, tail);
    return glb;
}

static void check_aircraft(const char *path, const struct aircraft_fixture *fixture, bool synthetic)
{
    struct rs_model_cpu model = {0};
    bool loaded = rs_glb_load_cpu(path, &model);
    if (!loaded) fprintf(stderr, "GLB could not load %s\n", path);
    CHECK(loaded && model.loaded);
    CHECK(model.prim_count == fixture->primitives);
    CHECK(model.total_triangles == fixture->triangles);
    if (synthetic && loaded) {
        CHECK(model.bounds_min[0] == 2 && model.bounds_max[0] == 3);
        CHECK(model.bounds_min[1] == 3 && model.bounds_max[1] == 4);
        CHECK(model.bounds_min[2] == 4 && model.prims[0].norm[2] == 1);
        CHECK(model.prims[0].indices && model.prims[0].indices[2] == 2);
        CHECK(model.prims[0].color == NULL);
    }
    rs_glb_free_cpu(&model);
    CHECK(!model.loaded && model.prim_count == 0);
}

static void color_component(uint8_t *out, unsigned width, uint32_t value)
{
    if (width == 4) zcl_write_u32_le(out, value);
    else if (width == 2) zcl_write_u16_le(out, (uint16_t)value);
    else *out = (uint8_t)value;
}

static uint8_t *color_glb(unsigned type, const char *shape, unsigned lanes, bool normalized, size_t *size)
{
    unsigned width = type == 5126 ? 4 : type == 5123 ? 2 : 1;
    unsigned stride = (lanes * width + 3) & ~3u;
    unsigned bin_size = 84 + 3 * stride;
    char json[1024];
    int n = snprintf(json, sizeof json,
        "{\"asset\":{\"version\":\"2.0\"},\"buffers\":[{\"byteLength\":%u}],"
        "\"bufferViews\":[{\"buffer\":0,\"byteLength\":36},"
        "{\"buffer\":0,\"byteOffset\":72,\"byteLength\":12},"
        "{\"buffer\":0,\"byteOffset\":84,\"byteLength\":%u,\"byteStride\":%u}],"
        "\"accessors\":[{\"bufferView\":0,\"componentType\":5126,\"count\":3,\"type\":\"VEC3\"},"
        "{\"bufferView\":1,\"componentType\":5123,\"count\":6,\"type\":\"SCALAR\"},"
        "{\"bufferView\":2,\"componentType\":%u,\"count\":3,\"type\":\"%s\",\"normalized\":%s}],"
        "\"meshes\":[{\"primitives\":[{\"attributes\":{\"POSITION\":0,\"COLOR_0\":2},\"indices\":1}]}],"
        "\"scene\":0,\"scenes\":[{\"nodes\":[0]}],\"nodes\":[{\"mesh\":0}]}",
        bin_size, 3 * stride, stride, type, shape, normalized ? "true" : "false");
    if (n < 0 || (size_t)n >= sizeof json) return NULL;
    uint8_t *glb = allocate_glb(json, (size_t)n, bin_size, size);
    if (!glb) return NULL;
    uint8_t *bin = glb + *size - bin_size;
    fixture_bin(bin, 6);
    static const uint8_t indices[] = {0, 1, 2, 2, 0, 1};
    for (unsigned i = 0; i < sizeof indices; ++i)
        zcl_write_u16_le(bin + 72 + 2 * i, indices[i]);
    static const uint32_t half[] = {128, 32768, 0, 0x3f000000};
    static const uint32_t one[] = {255, 65535, 0, 0x3f800000};
    for (unsigned i = 0; i < 3; ++i) {
        uint8_t *color = bin + 84 + i * stride;
        color_component(color + i * width, width, one[width - 1]);
        color_component(color + ((i + 1) % 3) * width, width, half[width - 1]);
        if (lanes == 4) color_component(color + 3 * width, width, half[width - 1]);
    }
    return glb;
}

static void check_split_color(const struct rs_prim_cpu *p, unsigned lanes, float half)
{
    CHECK(p->vert_count == 6 && p->color);
    if (p->vert_count != 6 || !p->color) return;
    static const unsigned color_order[] = {0, 1, 2, 2, 0, 1};
    for (unsigned v = 0; v < 6; ++v) {
        unsigned source = color_order[v];
        CHECK(p->color[4 * v + source] == 1);
        CHECK(fabsf(p->color[4 * v + (source + 1) % 3] - half) < 1e-6f);
        CHECK(p->color[4 * v + (source + 2) % 3] == 0);
        CHECK(fabsf(p->color[4 * v + 3] - (lanes == 3 ? 1 : half)) < 1e-6f);
    }
}

static void test_vertex_color(const char *scratch)
{
    char path[4096];
    if (!path_join(path, sizeof path, scratch, "vertex-color.glb")) {
        CHECK(false);
        return;
    }
    static const struct {
        unsigned type, lanes;
        const char *shape;
        bool normalized, valid;
        float half;
    } cases[] = {
        {5121, 3, "VEC3", true, true, 128.f / 255},
        {5121, 4, "VEC4", true, true, 128.f / 255},
        {5126, 3, "VEC3", false, true, .5f},
        {5126, 4, "VEC4", false, true, .5f},
        {5123, 3, "VEC3", true, true, 32768.f / 65535},
        {5123, 4, "VEC4", true, true, 32768.f / 65535},
        {5121, 4, "VEC4", false, false, 0},
        {5126, 4, "MAT2", false, false, 0},
    };
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; ++i) {
        size_t size;
        uint8_t *glb = color_glb(cases[i].type, cases[i].shape, cases[i].lanes,
                                 cases[i].normalized, &size);
        bool written = glb && write_bytes(path, glb, size);
        CHECK(written);
        struct rs_model_cpu model = {0};
        if (written) {
            bool loaded = rs_glb_load_cpu(path, &model);
            CHECK(loaded == cases[i].valid);
            if (loaded) check_split_color(&model.prims[0], cases[i].lanes, cases[i].half);
        }
        rs_glb_free_cpu(&model);
        free(glb);
        unlink(path);
    }
}

static void test_aircraft(const char *scratch, const char *kit)
{
    for (size_t i = 0; i < sizeof aircraft / sizeof *aircraft; ++i) {
        char path[4096];
        if (!path_join(path, sizeof path, scratch, aircraft[i].name)) {
            CHECK(false);
            return;
        }
        size_t size;
        uint8_t *glb = synthetic_glb(&aircraft[i], &size);
        bool written = glb && write_bytes(path, glb, size);
        CHECK(written);
        if (written) check_aircraft(path, &aircraft[i], true);
        free(glb);
        unlink(path);
        if (kit) {
            bool joined = path_join(path, sizeof path, kit, aircraft[i].name);
            CHECK(joined);
            if (joined) check_aircraft(path, &aircraft[i], false);
        }
    }
}

static void test_png(void)
{
    uint8_t pixels[] = {255, 0, 0, 255, 0, 255, 0, 193, 0, 0, 255, 31, 7, 9, 19, 0};
    uint8_t png[128];
    size_t size = 0;
    bool encoded = png_encode_rgba(pixels, 2, 2, png, sizeof png, &size);
    CHECK(encoded);
    uint8_t *decoded = NULL;
    int width = 0, height = 0;
    bool ok = encoded && rs_png_decode_rgba(png, size, &decoded, &width, &height);
    CHECK(ok);
    CHECK(width == 2 && height == 2);
    if (width == 2 && height == 2)
        CHECK(decoded && memcmp(decoded, pixels, sizeof pixels) == 0);
    free(decoded);
}

static void test_fallback_pilot(void)
{
    struct rs_model_cpu pilot = {0};
    CHECK(rs_build_fallback_pilot_cpu(&pilot));
    CHECK(pilot.loaded && !pilot.has_skin && pilot.prim_count > 1 && pilot.total_triangles > 100);
    bool visor = false;
    for (int i = 0; i < pilot.prim_count; ++i)
        visor |= pilot.prims[i].mat_class == RS_MAT_SOLAR_VISOR;
    CHECK(visor);
    CHECK(pilot.bounds_min[1] < .2f && pilot.bounds_max[1] > .65f);
    rs_glb_free_cpu(&pilot);
}

static void test_cockpit_geometry(void)
{
    enum { MAX_VERTS = 8192, STRIDE = 8 };
    static float verts[MAX_VERTS * STRIDE];
    int n = rs_build_cockpit_verts(45, 90, 1800, -1, 1, verts, MAX_VERTS);
    CHECK(n > 3000 && n < 4200);
    float top = -INFINITY, forward = -INFINITY, rear = INFINITY;
    for (int i = 0; i < n; ++i) {
        const float *v = verts + i * STRIDE;
        top = fmaxf(top, v[1]);
        forward = fmaxf(forward, v[2]);
        rear = fminf(rear, v[2]);
    }
    CHECK(top >= .32f && top <= .34f);
    CHECK(forward > .27f && rear < -.08f);
}

static void test_scarf_geometry(void)
{
    enum { MAX_VERTS = 288, STRIDE = 8 };
    float verts[MAX_VERTS * STRIDE];
    CHECK(rs_build_scarf_verts(.2f, 60, verts, MAX_VERTS) == MAX_VERTS);
    float low = INFINITY, high = -INFINITY, tail = INFINITY;
    for (int i = 0; i < MAX_VERTS; ++i) {
        const float *v = verts + i * STRIDE;
        if (v[6] == 0) {
            CHECK(fabsf(v[0]) < 1e-6f && fabsf(v[2] + .40f) < 1e-6f);
            low = fminf(low, v[1]);
            high = fmaxf(high, v[1]);
        }
        tail = fminf(tail, v[2]);
    }
    CHECK(fabsf((high + low) / 2 - .58f) < 1e-6f && high - low > .08f);
    CHECK(tail < -1.8f);
}

static void check_cas_file(const char *scratch, const char *object,
                           uint8_t *bytes, size_t size, const char *hex)
{
    struct rs_model_cpu model = {0};
    CHECK(write_bytes(object, bytes, size));
    CHECK(rs_cas_load_glb(scratch, hex, &model));
    CHECK(model.loaded && model.prim_count == 2 && model.total_triangles == 184);
    rs_glb_free_cpu(&model);

    /* Flip the sign of the first zero position coordinate, leaving a valid GLB. */
    bytes[28 + zcl_read_u32_le(bytes + 12) + 3] ^= 0x80;
    CHECK(write_bytes(object, bytes, size));
    CHECK(rs_glb_load_cpu(object, &model));
    rs_glb_free_cpu(&model);
    CHECK(!rs_cas_load_glb(scratch, hex, &model));
    CHECK(!model.loaded && model.prim_count == 0);
    rs_glb_free_cpu(&model);
}

static void test_cas(const char *scratch)
{
    size_t size;
    uint8_t *bytes = synthetic_glb(&aircraft[2], &size);
    CHECK(bytes != NULL);
    if (!bytes) return;

    uint8_t digest[32];
    char hex[65];
    zcl_sha3_256(bytes, size, digest);
    zcl_hex_encode(digest, sizeof digest, hex);
    char prefix[] = {hex[0], hex[1], '\0'};
    char cas[4096], sha3[4096], shard[4096], object[4096];
    bool paths = path_join(cas, sizeof cas, scratch, "cas") &&
                 path_join(sha3, sizeof sha3, cas, "sha3") &&
                 path_join(shard, sizeof shard, sha3, prefix) &&
                 path_join(object, sizeof object, shard, hex);
    CHECK(paths);
    if (paths) {
        bool dirs = create_directory(cas) == 0 && create_directory(sha3) == 0 &&
                    create_directory(shard) == 0;
        CHECK(dirs);
        if (dirs) check_cas_file(scratch, object, bytes, size, hex);
        unlink(object);
        rmdir(shard);
        rmdir(sha3);
        rmdir(cas);
    }
    free(bytes);
}

static bool set_vault_root(const char *root)
{
#ifdef _WIN32
    return _putenv_s("ZCL_ASSET_VAULT_DIR", root) == 0;
#else
    return setenv("ZCL_ASSET_VAULT_DIR", root, 1) == 0;
#endif
}

struct vault_fixture {
    char shard[4096], blob[4096], manifest[4096];
};

static bool write_vault_fixture(struct vault_fixture *f, const char *root,
                                const char *collection, const char *name,
                                const uint8_t *data, size_t size)
{
    uint8_t digest[32];
    char hex[65], manifest[512];
    zcl_sha3_256(data, size, digest);
    zcl_hex_encode(digest, sizeof digest, hex);
    int n = snprintf(manifest, sizeof manifest,
        "{\"schema\":\"z23.asset_vault.manifest.v1\",\"collection\":\"%s\","
        "\"files\":[{\"path\":\"%s\",\"sha3\":\"%s\",\"bytes\":%zu}]}",
        collection, name, hex, size);
    int shard_len = snprintf(f->shard, sizeof f->shard, "%s/blobs/%.2s", root, hex);
    int manifest_len = snprintf(f->manifest, sizeof f->manifest, "%s/manifests/%s.json", root, collection);
    return n > 0 && (size_t)n < sizeof manifest &&
           shard_len > 0 && (size_t)shard_len < sizeof f->shard &&
           manifest_len > 0 && (size_t)manifest_len < sizeof f->manifest &&
           path_join(f->blob, sizeof f->blob, f->shard, hex) &&
           create_directory(f->shard) == 0 && write_bytes(f->blob, data, size) &&
           write_bytes(f->manifest, (const uint8_t *)manifest, (size_t)n);
}

static void remove_vault_fixture(const struct vault_fixture *f)
{
    unlink(f->manifest);
    unlink(f->blob);
    rmdir(f->shard);
}

static void test_vault_glb(const char *root)
{
    size_t size;
    uint8_t *bytes = synthetic_glb(&aircraft[2], &size);
    CHECK(bytes != NULL);
    if (!bytes) return;

    struct vault_fixture f = {0};
    bool written = write_vault_fixture(&f, root, "aircraft-test", "models/Prop.glb", bytes, size);
    CHECK(written);
    if (written) {
        struct rs_model_cpu model = {0};
        CHECK(rs_vault_load_glb("aircraft-test", "models/Prop.glb", &model));
        CHECK(model.loaded && model.prim_count == 2 && model.total_triangles == 184);
        rs_glb_free_cpu(&model);
        CHECK(!rs_vault_load_glb("aircraft-test", "Prop.glb", &model));
        rs_glb_free_cpu(&model);

        /* Change a position sign bit so the GLB still parses under a mismatched digest. */
        bytes[28 + zcl_read_u32_le(bytes + 12) + 3] ^= 0x80;
        CHECK(write_bytes(f.blob, bytes, size));
        CHECK(rs_glb_load_cpu(f.blob, &model));
        rs_glb_free_cpu(&model);
        CHECK(!rs_vault_load_glb("aircraft-test", "models/Prop.glb", &model));
        CHECK(!model.loaded && model.prim_count == 0);
        rs_glb_free_cpu(&model);
    }
    remove_vault_fixture(&f);
    free(bytes);
}

static void test_vault_wav(const char *root)
{
    uint8_t wav[48] = {
        'R','I','F','F', 40,0,0,0, 'W','A','V','E', 'f','m','t',' ', 16,0,0,0,
        1,0, 1,0, 0x80,0xbb,0,0, 0,0x77,1,0, 2,0, 16,0,
        'd','a','t','a', 4,0,0,0, 0,0x80, 0,0x40,
    };
    struct vault_fixture f = {0};
    bool written = write_vault_fixture(&f, root, "audio-test", "audio/Engine.wav", wav, sizeof wav);
    CHECK(written);
    if (written) {
        float *stereo = NULL;
        int frames, rate;
        CHECK(rs_vault_load_wav_pcm("audio-test", "audio/Engine.wav", &stereo, &frames, &rate));
        CHECK(stereo && frames == 2 && rate == 48000);
        if (stereo && frames == 2)
            CHECK(stereo[0] == -1 && stereo[1] == -1 && stereo[2] == .5f && stereo[3] == .5f);
        free(stereo);

        ++wav[44];
        CHECK(write_bytes(f.blob, wav, sizeof wav));
        CHECK(!rs_vault_load_wav_pcm("audio-test", "audio/Engine.wav", &stereo, &frames, &rate));
        CHECK(!stereo && frames == 0 && rate == 0);
        free(stereo);
    }
    remove_vault_fixture(&f);
}

static void test_vault(const char *scratch)
{
    char manifests[4096], blobs[4096], resolved[4096];
    bool paths = path_join(manifests, sizeof manifests, scratch, "manifests") &&
                 path_join(blobs, sizeof blobs, scratch, "blobs");
    CHECK(paths);
    if (!paths) return;
    bool ready = create_directory(manifests) == 0 && create_directory(blobs) == 0 &&
                 set_vault_root(scratch);
    CHECK(ready);
    if (ready) {
        CHECK(rs_vault_find_root(resolved, sizeof resolved) && strcmp(resolved, scratch) == 0);
        test_vault_glb(scratch);
        test_vault_wav(scratch);
    }
    rmdir(blobs);
    rmdir(manifests);
}

static bool same_flight(struct rs_flight a, struct rs_flight b)
{
    return a.pos.x == b.pos.x && a.pos.y == b.pos.y && a.pos.z == b.pos.z &&
           a.speed == b.speed && a.yaw == b.yaw && a.flight == b.flight &&
           a.roll == b.roll && a.rate == b.rate && a.load == b.load;
}

static void test_reference(struct rs_session *session)
{
    rs_sim_init(session, RS_STD_SECS);
    for (int i = 0; i < 16 * RS_RENDER_FPS; ++i)
        rs_sim_step_frame(session, 0, 0, 1);
    struct rs_flight flight = session->pilot;
    CHECK(session->tick == 16 * RS_SIM_HZ);
    CHECK(fabsf(flight.pos.x - 110.0399f) < .001f);
    CHECK(fabsf(flight.pos.y - 13.f) < .001f);
    CHECK(fabsf(flight.pos.z - 798.2105f) < .001f);
    CHECK(fabsf(flight.speed - 58.2894f) < .001f);
    CHECK(fabsf(rs_sim_arch_distance(session, flight.pos)) < .001f);
}

static void test_bridge(struct rs_session *session, float pitch, bool success)
{
    rs_sim_start_bridge_challenge(session);
    for (int i = 0; i < 4 * RS_RENDER_FPS && !session->passed && !session->failed; ++i)
        rs_sim_step_frame(session, 0, pitch, 1);
    CHECK(session->passed == success);
    CHECK(session->failed != success);
}

static void check_camera(struct rs_session *session, enum rs_cam_mode mode)
{
    struct rs_camera_state camera = {0};
    rs_director_eval_camera(session, 1, &camera);
    CHECK(session->cam_mode == mode);
    if (mode != RS_CAM_DIRECTOR) CHECK(camera.cockpit == (mode == RS_CAM_COCKPIT));
    CHECK(camera.fov_deg > 10 && camera.fov_deg < 150);
    CHECK(rs_v3_len(rs_v3_sub(camera.eye, camera.target)) > .1f);
}

static void test_takeover_and_replay(struct rs_session *session)
{
    rs_sim_reset(session);
    for (int i = 0; i < 5 * RS_RENDER_FPS; ++i)
        rs_sim_step_frame(session, 0, 0, 1);

    struct rs_flight pose = session->pilot;
    struct rs_flight previous = session->prev_pilot;
    float prop_angle = session->prop_angle;
    int takeover = session->tick;
    rs_sim_take_control(session);
    CHECK(session->manual && takeover == 5 * RS_SIM_HZ && session->tick == takeover);
    CHECK(same_flight(pose, session->pilot) && same_flight(previous, session->prev_pilot));
    CHECK(session->prop_angle == prop_angle);

    check_camera(session, RS_CAM_CHASE);
    for (int i = 0; i < 2 * RS_RENDER_FPS; ++i)
        rs_sim_step_frame(session, .9f, .3f, 1);
    CHECK(rs_v3_len(rs_v3_sub(session->pilot.pos, session->path[session->tick].pos)) > 3);

    rs_sim_cycle_camera(session);
    check_camera(session, RS_CAM_COCKPIT);
    rs_sim_step_frame(session, .3f, .2f, .8f);
    rs_sim_cycle_camera(session);
    check_camera(session, RS_CAM_FREE);
    for (int i = 0; i < RS_RENDER_FPS; ++i)
        rs_sim_step_frame(session, .25f, -.3f, .65f);
    struct rs_flight endpoint = session->pilot;
    struct rs_vec3 free_pos = session->free_pos;
    int end_tick = session->tick;
    int length = session->replay_len;

    rs_sim_start_replay(session);
    CHECK(session->replaying_input && session->tick == takeover && same_flight(pose, session->pilot));
    for (int i = 0; i <= length; ++i)
        rs_sim_step_substep(session, -1, -1, 0);
    CHECK(session->completed && session->tick == end_tick && session->replay_len == length);
    CHECK(same_flight(endpoint, session->pilot));
    CHECK(rs_v3_len(rs_v3_sub(free_pos, session->free_pos)) == 0);
    check_camera(session, RS_CAM_FREE);
}

static void test_camera_cycle(struct rs_session *session)
{
    rs_sim_reset(session);
    check_camera(session, RS_CAM_DIRECTOR);
    rs_sim_cycle_camera(session);
    check_camera(session, RS_CAM_CHASE);
    rs_sim_cycle_camera(session);
    check_camera(session, RS_CAM_COCKPIT);
    rs_sim_cycle_camera(session);
    check_camera(session, RS_CAM_DIRECTOR);
    rs_sim_take_control(session);
    rs_sim_cycle_camera(session);
    rs_sim_cycle_camera(session);
    check_camera(session, RS_CAM_FREE);
    rs_sim_cycle_camera(session);
    check_camera(session, RS_CAM_CHASE);
}

static void test_repeat(struct rs_session *session)
{
    struct rs_flight *reference = calloc(RS_STD_SECS * RS_RENDER_FPS, sizeof *reference);
    CHECK(reference != NULL);
    if (!reference) return;

    bool identical = true;
    for (int run = 0; run < 3; ++run) {
        rs_sim_init(session, RS_STD_SECS);
        for (int i = 0; i < RS_STD_SECS * RS_RENDER_FPS; ++i) {
            rs_sim_step_frame(session, 0, 0, 1);
            if (run == 0)
                reference[i] = session->pilot;
            else
                identical &= same_flight(reference[i], session->pilot);
        }
        CHECK(session->completed && !session->failed && session->tick == RS_STD_SECS * RS_SIM_HZ);
    }
    CHECK(identical);
    free(reference);
}

static void test_showcase(struct rs_session *session)
{
    rs_sim_init(session, RS_EXT_SECS);
    float min_clearance = INFINITY, max_step = 0, max_roll_step = 0, max_speed_step = 0;
    for (int i = 0; i < RS_EXT_SECS * RS_SIM_HZ; ++i) {
        rs_sim_step_substep(session, 0, 0, 1);
        struct rs_flight a = session->pilot, b = session->prev_pilot;
        float clearance = a.pos.y - rs_sim_terrain_height(a.pos.x, a.pos.z);
        CHECK(isfinite(clearance) && isfinite(a.speed) && isfinite(a.roll) && isfinite(a.yaw));
        min_clearance = fminf(min_clearance, clearance);
        max_step = fmaxf(max_step, rs_v3_len(rs_v3_sub(a.pos, b.pos)));
        max_roll_step = fmaxf(max_roll_step, fabsf(a.roll - b.roll));
        max_speed_step = fmaxf(max_speed_step, fabsf(a.speed - b.speed));
    }
    printf("90 s showcase: clearance >= %.3f m, position/roll/speed steps <= %.4f m / %.4f rad / %.4f m/s\n",
           min_clearance, max_step, max_roll_step, max_speed_step);
    CHECK(session->completed && !session->failed && session->tick == RS_EXT_SECS * RS_SIM_HZ);
    CHECK(min_clearance > 1.7f && max_step < .7f && max_roll_step < .025f && max_speed_step < .15f);
}

static void check_wave_pcm(FILE *wave, int duration, double peak_limit)
{
    const size_t expected = (size_t)duration * 48000u * 2;
    uint8_t block[4096];
    size_t samples = 0, count;
    unsigned peak = 0;
    while ((count = fread(block, 2, sizeof block / 2, wave)) > 0) {
        samples += count;
        for (size_t i = 0; i < count; ++i) {
            unsigned value = zcl_read_u16_le(block + 2 * i);
            unsigned amplitude = value < 32768 ? value : 65536 - value;
            if (amplitude > peak) peak = amplitude;
        }
    }
    CHECK(!ferror(wave) && samples == expected);
    CHECK(peak > 1000 && peak < 32767);
    double peak_dbfs = 20 * log10(peak / 32768.0);
    printf("%d s WAV peak: %.3f dBFS\n", duration, peak_dbfs);
    CHECK(peak_dbfs < peak_limit);
    CHECK(ftell(wave) == (long)(44 + 2 * expected));
}

static void check_wave_header(const uint8_t header[44], int duration)
{
    uint32_t data_size = (uint32_t)duration * 48000 * 4;
    CHECK(memcmp(header, "RIFF", 4) == 0 && zcl_read_u32_le(header + 4) == 36 + data_size);
    CHECK(memcmp(header + 8, "WAVEfmt ", 8) == 0 && zcl_read_u32_le(header + 16) == 16);
    CHECK(zcl_read_u16_le(header + 20) == 1 && zcl_read_u16_le(header + 22) == 2);
    CHECK(zcl_read_u32_le(header + 24) == 48000 && zcl_read_u32_le(header + 28) == 192000);
    CHECK(zcl_read_u16_le(header + 32) == 4 && zcl_read_u16_le(header + 34) == 16);
    CHECK(memcmp(header + 36, "data", 4) == 0 && zcl_read_u32_le(header + 40) == data_size);
}

static void check_wave(const char *path, int duration, double peak_limit)
{
    FILE *wave = fopen(path, "rb");
    CHECK(wave != NULL);
    if (wave) {
        uint8_t header[44];
        bool read_header = fread(header, sizeof header, 1, wave) == 1;
        CHECK(read_header);
        if (read_header) {
            check_wave_header(header, duration);
            check_wave_pcm(wave, duration, peak_limit);
        }
        fclose(wave);
    }
    unlink(path);
}

static void test_audio(struct rs_session *session, const char *scratch)
{
    char path[4096];
    if (!path_join(path, sizeof path, scratch, "flight.wav")) {
        CHECK(false);
        return;
    }
    rs_sim_init(session, RS_STD_SECS);
    CHECK(rs_audio_render_wav(session, path, RS_STD_SECS));
    check_wave(path, RS_STD_SECS, 0);
}

static void test_race_controls(struct rs_session *s)
{
    rs_sim_start_ring_race(s);
    CHECK(s->manual && s->ring_race && !s->gameplay_demo && s->tick == RS_GAMEPLAY_START);
    CHECK(s->easy_assist && s->boost_charge == 1);
    rs_sim_toggle_easy_assist(s);
    CHECK(!s->easy_assist);
    rs_sim_toggle_easy_assist(s);
    CHECK(s->easy_assist);

    rs_sim_set_boost(s, true);
    CHECK(s->boosting);
    rs_sim_step_frame(s, 0, 0, 1);
    float depleted = s->boost_charge;
    CHECK(s->boosting && depleted < 1);
    rs_sim_set_boost(s, false);
    rs_sim_step_frame(s, 0, 0, 1);
    CHECK(!s->boosting && s->boost_charge > depleted);
    s->boost_charge = .04f;
    rs_sim_set_boost(s, true);
    rs_sim_step_frame(s, 0, 0, 1);
    CHECK(!s->boosting && s->boost_charge == .04f);
}

static void fly_through_gate(struct rs_session *s, const struct rs_ring *ring, float lateral)
{
    struct rs_basis gate = rs_basis_facing(ring->pos, ring->fwd, 0);
    s->pilot = (struct rs_flight){
        .pos = rs_basis_local(gate, lateral, 0, -.1f), .speed = 55, .load = 1,
        .yaw = atan2f(ring->fwd.x, ring->fwd.z), .flight = asinf(ring->fwd.y),
    };
    rs_sim_step_substep(s, 0, 0, .72f);
}

static void check_gate_clear(struct rs_session *s, int i)
{
    struct rs_ring *ring = &s->rings[i];
    CHECK(!ring->cleared && ring->radius > 0 && fabsf(rs_v3_len(ring->fwd) - 1) < .001f);
    int before = s->score;
    int cleared_before = s->rings_cleared;
    fly_through_gate(s, ring, 0);
    bool wrapped = i + 1 == s->ring_count;
    CHECK(s->ring_just_cleared && ring->clear_time > 0 && s->ring_flash_timer > 0);
    CHECK(ring->cleared == !wrapped);
    CHECK(s->next_ring == (wrapped ? 0 : i + 1));
    CHECK(s->rings_cleared == cleared_before + 1);
    CHECK(s->score == before + 250 + (int)(5 * fmaxf(0, s->pilot.speed - 48)));
}

static void check_rings_cleared_state(const struct rs_session *s, bool cleared_expect, bool zero_time)
{
    for (int i = 0; i < 12; ++i) {
        CHECK(s->rings[i].cleared == cleared_expect);
        if (zero_time)
            CHECK(s->rings[i].clear_time == 0);
    }
}

static void test_ring_race(struct rs_session *s)
{
    rs_sim_start_ring_race(s);
    CHECK(s->ring_count == 12);
    CHECK(s->next_ring == 0);
    CHECK(s->score == 0);
    fly_through_gate(s, &s->rings[0], s->rings[0].radius + 5);
    CHECK(!s->ring_just_cleared);
    CHECK(!s->rings[0].cleared);
    CHECK(s->score == 0);
    for (int i = 0; i < 12; ++i) check_gate_clear(s, i);
    CHECK(!s->completed);
    CHECK(!s->failed);
    CHECK(s->next_ring == 0);
    CHECK(s->rings_cleared == 12);
    CHECK(s->combo == 12);
    check_rings_cleared_state(s, false, false);
    check_gate_clear(s, 0);
    CHECK(s->rings_cleared == 13);
    CHECK(s->next_ring == 1);
    CHECK(s->combo == 13);
    CHECK(!s->completed);
    rs_sim_step_frame(s, 0, 0, 1);
    CHECK(!s->ring_just_cleared);
    CHECK(s->rings_cleared == 13);
    rs_sim_start_ring_race(s);
    CHECK(!s->completed);
    CHECK(s->score == 0);
    CHECK(s->rings_cleared == 0);
    CHECK(s->ring_flash_timer == 0);
    check_rings_cleared_state(s, false, true);
}

static bool flight_finite(struct rs_flight f)
{
    bool pos_ok = isfinite(f.pos.x) && isfinite(f.pos.y) && isfinite(f.pos.z);
    bool ang_ok = isfinite(f.speed) && isfinite(f.yaw) && isfinite(f.flight);
    bool dyn_ok = isfinite(f.roll) && isfinite(f.rate) && isfinite(f.load);
    return pos_ok && ang_ok && dyn_ok;
}

static bool vfx_animates(const struct rs_session *s, float t,
                         struct rs_vfx_list *a, struct rs_vfx_list *b)
{
    rs_director_eval_vfx(s, t, a);
    rs_director_eval_vfx(s, t + 0.5f, b);
    if (a->count <= 0 || b->count <= 0)
        return false;
    int limit = a->count < b->count ? a->count : b->count;
    for (int i = 0; i < limit; ++i) {
        if (rs_v3_len(rs_v3_sub(a->items[i].pos, b->items[i].pos)) > 0.05f)
            return true;
    }
    return false;
}

static void check_manual_flight_response(struct rs_session *s)
{
    if (s->boost_charge < 0.35f) {
        rs_sim_set_boost(s, false);
        for (int i = 0; i < 120; ++i)
            rs_sim_step_frame(s, 0.0f, 0.15f, 0.9f);
    }
    struct rs_flight pre_man = s->pilot;
    float charge_pre = s->boost_charge;
    int tick_pre = s->tick;
    rs_sim_set_boost(s, true);
    bool saw_boost = false;
    for (int i = 0; i < 30; ++i) {
        rs_sim_step_frame(s, 0.7f, 0.25f, 1.0f);
        saw_boost |= s->boosting;
    }
    CHECK(saw_boost);
    CHECK(s->boost_charge < charge_pre);
    CHECK(!s->completed);
    CHECK(!s->failed);
    CHECK(s->tick == tick_pre + 60);
    CHECK(rs_v3_len(rs_v3_sub(s->pilot.pos, pre_man.pos)) > 10.0f);
    bool attitude_changed = fabsf(s->pilot.roll - pre_man.roll) > 0.05f ||
                            fabsf(s->pilot.yaw - pre_man.yaw) > 0.02f;
    CHECK(attitude_changed);

    rs_sim_set_boost(s, false);
    for (int i = 0; i < 4; ++i)
        rs_sim_step_frame(s, 0.0f, 0.1f, 0.8f);
    CHECK(!s->boosting);
}

static void check_manual_takeover_milestone(struct rs_session *s, int target_ticks,
                                            struct rs_vfx_list *vfx_a,
                                            struct rs_vfx_list *vfx_b)
{
    while (s->tick < target_ticks) {
        rs_sim_step_frame(s, 0, 0, 1);
        CHECK(!s->completed);
        CHECK(!s->failed);
    }
    CHECK(s->auto_ring_race);
    CHECK(!s->manual);
    CHECK(!s->completed);
    CHECK(!s->failed);
    CHECK(flight_finite(s->pilot));

    float t = s->tick / (float)RS_SIM_HZ;
    CHECK(rs_v3_len(rs_v3_sub(rs_sim_rival_pos(s, t + 1.0f), rs_sim_rival_pos(s, t))) > 5.0f);
    CHECK(vfx_animates(s, t, vfx_a, vfx_b));

    struct rs_flight before = s->pilot;
    int score_before = s->score, combo_before = s->combo;
    int rings_before = s->rings_cleared, tick_before = s->tick;
    float boost_before = s->boost_charge;

    rs_sim_toggle_autopilot(s);
    CHECK(!s->auto_ring_race);
    CHECK(s->manual);
    CHECK(!s->completed);
    CHECK(!s->failed);
    CHECK(same_flight(before, s->pilot));
    CHECK(s->score == score_before);
    CHECK(s->combo == combo_before);
    CHECK(s->rings_cleared == rings_before);
    CHECK(s->boost_charge == boost_before);
    CHECK(s->tick == tick_before);

    check_manual_flight_response(s);

    rs_sim_toggle_autopilot(s);
    CHECK(s->auto_ring_race);
    CHECK(!s->manual);
    CHECK(!s->completed);
    CHECK(!s->failed);
    int resume_tick = s->tick;
    for (int i = 0; i < 30; ++i)
        rs_sim_step_frame(s, 0, 0, 1);
    CHECK(s->tick == resume_tick + 60);
    CHECK(!s->completed);
    CHECK(!s->failed);
}

static void test_long_flight_takeover(struct rs_session *s)
{
    struct rs_vfx_list *vfx_a = calloc(1, sizeof *vfx_a);
    struct rs_vfx_list *vfx_b = calloc(1, sizeof *vfx_b);
    CHECK(vfx_a != NULL);
    CHECK(vfx_b != NULL);
    if (!vfx_a || !vfx_b) {
        free(vfx_a);
        free(vfx_b);
        return;
    }
    rs_sim_init(s, RS_EXT_SECS);
    rs_sim_start_auto_race(s);
    check_manual_takeover_milestone(s, RS_GAMEPLAY_START + 10800, vfx_a, vfx_b);
    check_manual_takeover_milestone(s, RS_GAMEPLAY_START + 72000, vfx_a, vfx_b);
    check_manual_takeover_milestone(s, RS_GAMEPLAY_START + 216000, vfx_a, vfx_b);
    printf("Long flight takeover OK: rings=%d score=%d tick=%d\n",
           s->rings_cleared, s->score, s->tick);
    free(vfx_a);
    free(vfx_b);
}

static void step_mission_seconds(struct rs_session *s, int secs)
{
    for (int i = 0; i < secs * RS_RENDER_FPS; ++i) {
        rs_sim_step_frame(s, 0, 0, 1);
        CHECK(flight_finite(s->pilot));
        CHECK(flight_finite(s->rival_flight));
        CHECK(!s->failed);
    }
}

static void check_mission_swap(struct rs_session *s)
{
    struct rs_flight pilot_before = s->pilot;
    struct rs_flight rival_before = s->rival_flight;
    int score_before = s->score, rival_score_before = s->mission_rival_score;
    int next_before = s->next_ring, rival_next_before = s->rival_next_ring;
    float time_before = s->mission_time_left;

    rs_sim_swap_aircraft(s);
    CHECK(s->controlling_rival);
    CHECK(same_flight(s->pilot, rival_before));
    CHECK(same_flight(s->rival_flight, pilot_before));
    CHECK(s->next_ring == rival_next_before);
    CHECK(s->rival_next_ring == next_before);
    CHECK(s->score == score_before);
    CHECK(s->mission_rival_score == rival_score_before);
    CHECK(s->mission_time_left == time_before);
    CHECK(rs_v3_len(rs_v3_sub(rs_sim_rival_pos(s, 40.0f), s->rival_flight.pos)) < 0.001f);
}

static void test_mission_ai_vs_ai_and_swap(struct rs_session *s)
{
    rs_sim_init(s, RS_EXT_SECS);
    rs_sim_start_mission(s, true);
    CHECK(s->mission_mode);
    CHECK(s->mission_ai_vs_ai);
    CHECK(s->auto_ring_race);
    CHECK(!s->manual);
    CHECK(fabsf(s->mission_time_left - 90.0f) < 0.001f);
    CHECK(!s->completed);
    CHECK(!s->failed);
    CHECK(!s->controlling_rival);
    CHECK(s->cam_mode == RS_CAM_CHASE);
    CHECK(rs_v3_len(rs_v3_sub(s->rival_flight.pos, s->pilot.pos)) > 20.0f);

    step_mission_seconds(s, 30);
    CHECK(!s->completed);
    CHECK(!s->failed);
    CHECK(s->mission_time_left > 59.0f);

    check_mission_swap(s);
    step_mission_seconds(s, 15);
    rs_sim_swap_aircraft(s);
    CHECK(!s->controlling_rival);

    step_mission_seconds(s, 45);
    CHECK(s->completed);
    CHECK(!s->failed);
    CHECK(s->mission_time_left == 0.0f);
    CHECK(s->rings_cleared >= 4);
    CHECK(s->score > 0);
    CHECK(s->mission_rival_score >= 250);
    printf("Mission 90s AI-vs-AI: rings=%d score=%d rival_score=%d arch=%d lock=%.1fs won=%d\n",
           s->rings_cleared, s->score, s->mission_rival_score,
           s->mission_arch_passes, (double)s->pursuit_lock_secs, (int)s->mission_won);
}

static void test_cloud_density(const struct rs_session *s)
{
    CHECK(s->cloud_count > 0);
    if (!s->cloud_count) return;
    const struct rs_cloud_puff *cloud = &s->clouds[0];
    float centre = rs_sim_cloud_density(s, cloud->pos);
    float shoulder = rs_sim_cloud_density(s, rs_v3_add(cloud->pos, rs_v3(cloud->radius_x * .7f, 0, 0)));
    float clear = rs_sim_cloud_density(s, rs_v3(0, -200, 0));
    CHECK(centre == 1 && shoulder > 0 && shoulder < centre && clear == 0);
}

static struct rs_audio_frame test_audio_frame(const struct rs_session *s)
{
    struct rs_vec3 pos = s->pilot.pos;
    float lateral = rs_v3_dot(rs_v3_sub(pos, s->viaduct.o), s->viaduct.x);
    return (struct rs_audio_frame){
        .flight = s->pilot,
        .camera = s->cam_mode,
        .throttle = s->cmd_power,
        .prop_angle = s->prop_angle,
        .boost = s->boosting,
        .ring_passed = s->ring_just_cleared,
        .in_arch = fabsf(rs_sim_arch_distance(s, pos)) < 5.75f &&
                   fabsf(lateral) < 15 && pos.y > 0 && pos.y < 25,
    };
}

static void check_gameplay_result(const struct rs_session *session, struct rs_audio_frame arch_frame,
                                  int clear_frame, int ring_events)
{
    const struct rs_vec3 arch = arch_frame.flight.pos;
    float lateral = rs_v3_dot(rs_v3_sub(arch, session->viaduct.o), session->viaduct.x);
    printf("Gameplay: %d rings, score %d, centre arch cleared at %.3f s (x=%+.2f m, altitude=%.2f m)\n",
           ring_events, session->score, (double)clear_frame / RS_RENDER_FPS, (double)lateral, (double)arch.y);
    CHECK(ring_events >= 4 && ring_events == session->rings_cleared && session->score >= 250 * ring_events);
    CHECK(clear_frame >= 372 && clear_frame <= 420 && arch_frame.in_arch);
    CHECK(fabsf(lateral) < 5 && fabsf(arch.y - 12.5f) < 2);
    CHECK(session->passed && !session->failed && session->completed);
    CHECK(session->pilot.roll > 6.28f && session->pilot.pos.y > 65);
}

static void record_test_gameplay(struct rs_session *session, struct rs_audio_frame *flight)
{
    int clear_frame = 0, ring_events = 0, boost_frames = 0;
    rs_sim_start_gameplay(session, RS_GAMEPLAY_SECS);
    CHECK(session->manual && session->tick == RS_GAMEPLAY_START && session->cam_mode == RS_CAM_CHASE);
    for (int i = 0; i <= RS_GAMEPLAY_SECS * RS_RENDER_FPS; ++i) {
        rs_sim_gameplay_camera(session);
        enum rs_cam_mode expected = i >= 192 && i < 456 ? RS_CAM_COCKPIT : RS_CAM_CHASE;
        CHECK(session->cam_mode == expected);
        flight[i] = test_audio_frame(session);
        ring_events += flight[i].ring_passed;
        boost_frames += flight[i].boost > 0;
        if (session->passed && clear_frame == 0) clear_frame = i;
        if (i < RS_GAMEPLAY_SECS * RS_RENDER_FPS) rs_sim_step_gameplay(session);
    }
    CHECK(boost_frames > 0);
    check_gameplay_result(session, flight[clear_frame], clear_frame, ring_events);
}

static void test_gameplay(struct rs_session *session, const char *scratch)
{
    struct rs_audio_frame flight[RS_GAMEPLAY_SECS * RS_RENDER_FPS + 1];
    rs_sim_init(session, RS_STD_SECS);
    record_test_gameplay(session, flight);
    char path[4096];
    if (!path_join(path, sizeof path, scratch, "gameplay.wav")) {
        CHECK(false);
        return;
    }
    CHECK(rs_audio_render_gameplay(session, path, RS_GAMEPLAY_SECS, flight));
    check_wave(path, RS_GAMEPLAY_SECS, -1.5);
}

static bool make_test_directory(char *scratch, size_t size)
{
    const char *temp = getenv("TMPDIR");
#ifdef _WIN32
    if (!temp || !*temp) temp = getenv("TEMP");
    if (!temp || !*temp) temp = ".";
    for (int attempt = 0; attempt < 128; ++attempt) {
        char leaf[64];
        snprintf(leaf, sizeof leaf, "redshift-test.%d.%d", _getpid(), attempt);
        if (!path_join(scratch, size, temp, leaf)) return false;
        if (create_directory(scratch) == 0) return true;
    }
    return false;
#else
    if (!temp || !*temp) temp = "/tmp";
    return path_join(scratch, size, temp, "redshift-test.XXXXXX") && mkdtemp(scratch);
#endif
}

int main(void)
{
    char scratch[4096];
    if (!make_test_directory(scratch, sizeof scratch)) {
        fputs("Could not create Redshift test directory\n", stderr);
        return EXIT_FAILURE;
    }
    struct rs_session *session = calloc(1, sizeof *session);
    if (!session) {
        fprintf(stderr, "Could not allocate Redshift test session\n");
        rmdir(scratch);
        return EXIT_FAILURE;
    }

    const char *kit = getenv("Z23_REDSHIFT_ASSETS_DIR");
    if (kit && !*kit) kit = NULL;
    test_aircraft(scratch, kit);
    test_vertex_color(scratch);
    test_cas(scratch);
    test_png();
    test_fallback_pilot();
    test_cockpit_geometry();
    test_scarf_geometry();
    test_reference(session);
    test_bridge(session, 0, true);
    test_bridge(session, -1, false);
    test_camera_cycle(session);
    test_takeover_and_replay(session);
    test_repeat(session);
    test_race_controls(session);
    test_ring_race(session);
    test_long_flight_takeover(session);
    test_mission_ai_vs_ai_and_swap(session);
    test_cloud_density(session);
    test_audio(session, scratch);
    test_gameplay(session, scratch);
    test_showcase(session);
    test_vault(scratch);

    free(session);
    CHECK(rmdir(scratch) == 0);
    if (failures) {
        fprintf(stderr, "%d Redshift checks failed\n", failures);
        return EXIT_FAILURE;
    }
    printf("Redshift headless tests passed with %s fixtures\n", kit ? "synthetic and kit" : "synthetic");
    return EXIT_SUCCESS;
}
