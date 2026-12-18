/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontract/zcontract.h"

#include <assert.h>
#include <math.h>
#include <float.h>
#include <string.h>

static void test_contract(void)
{
    assert(zcontract_abi_compatible(1, 0));
    assert(zcontract_abi_compatible(1, 1));
    assert(!zcontract_abi_compatible(1, 2));
    assert(!zcontract_abi_compatible(0, 0));
    assert(!zcontract_abi_compatible(2, 0));
    static const char *const expected[] = {
        "OK", "INVALID_ARG", "OUT_OF_RANGE", "CAPACITY", "DENIED", "NOT_FOUND",
        "STALE_HANDLE", "CORRUPT", "OVERFLOW", "UNSUPPORTED", "DEVICE_LOST"
    };
    for (unsigned i = 0; i < sizeof expected / sizeof expected[0]; ++i)
        assert(strcmp(zcontract_err_str((enum zcontract_err)i), expected[i]) == 0);
    assert(strcmp(zcontract_err_str((enum zcontract_err)-1), "UNKNOWN") == 0);
}

static void test_handles(void)
{
    assert(!zcontract_handle_pack(0, 0, 1));
    assert(!zcontract_handle_pack(1, 1, 0));
    assert(!zcontract_handle_pack(0, 0x1000000, 1));
    assert(!zcontract_handle_is_valid(UINT32_MAX));
    assert(zcontract_handle_is_valid(zcontract_handle_pack(0, 1, 1)));
    zcontract_handle h = zcontract_handle_pack(0x76543210, 0xabcdef, 0x81);
    assert(h == UINT64_C(0x81abcdef76543210));
    struct zcontract_parts p = zcontract_handle_unpack(h);
    assert(p.index == 0x76543210 && p.generation == 0xabcdef && p.type_tag == 0x81);
    h = zcontract_handle_pack(UINT32_MAX, ZCONTRACT_GENERATION_MAX - 1, UINT8_MAX);
    assert(!zcontract_handle_must_retire(h));
    assert(zcontract_handle_advance(&h) == ZCONTRACT_OK);
    assert(h == UINT64_MAX && zcontract_handle_is_valid(h));
    assert(zcontract_handle_must_retire(h));
    assert(zcontract_handle_advance(&h) == ZCONTRACT_OVERFLOW);
    assert(h == 0 && !zcontract_handle_is_valid(h));
    assert(zcontract_handle_advance(&h) == ZCONTRACT_STALE_HANDLE);
    assert(zcontract_handle_advance(NULL) == ZCONTRACT_INVALID_ARG);
}

static void test_arena(void)
{
    alignas(8) unsigned char bytes[32];
    struct zcontract_arena_view arena = {{bytes + 1, 31}, 0};
    struct zcontract_allocator a = zcontract_arena_allocator(&arena);
    struct zcontract_span span;
    assert(a.alloc(a.context, 3, 8, &span) == ZCONTRACT_OK);
    assert(span.data == bytes + 8 && span.size == 3);
    size_t mark = a.mark(a.context);
    assert(mark == 10);
    assert(a.alloc(a.context, 16, 8, &span) == ZCONTRACT_OK);
    assert(span.data == bytes + 16 && arena.used == 31);
    assert(a.alloc(a.context, 1, 1, &span) == ZCONTRACT_CAPACITY);
    assert(a.reset(a.context, mark) == ZCONTRACT_OK);
    assert(a.reset(a.context, mark + 1) == ZCONTRACT_OUT_OF_RANGE);
    assert(a.alloc(a.context, SIZE_MAX, 8, &span) == ZCONTRACT_OVERFLOW);
    assert(a.alloc(a.context, 17, 8, &span) == ZCONTRACT_CAPACITY);
    assert(a.alloc(a.context, 1, 3, &span) == ZCONTRACT_INVALID_ARG);
    assert(a.alloc(a.context, 1, 0, &span) == ZCONTRACT_INVALID_ARG);
    assert(a.alloc(a.context, 0, 1, &span) == ZCONTRACT_INVALID_ARG);
    assert(a.alloc(a.context, 1, 1, NULL) == ZCONTRACT_INVALID_ARG);
    assert(arena.used == mark && span.data == bytes + 16 && span.size == 16);
    assert(a.alloc(a.context, 1, 8, &span) == ZCONTRACT_OK);
    assert(span.data == bytes + 16);
    arena.used = SIZE_MAX;
    assert(a.alloc(a.context, 1, 1, &span) == ZCONTRACT_CORRUPT);
    assert(a.reset(a.context, 0) == ZCONTRACT_CORRUPT);
}

static void test_lifecycle(void)
{
    for (unsigned i = 0; i <= ZCONTRACT_DESTROYED; ++i) {
        for (unsigned j = 0; j <= ZCONTRACT_DESTROYED; ++j) {
            enum zcontract_lifecycle state = i;
            enum zcontract_err result = zcontract_lifecycle_transition(&state, j);
            assert(result == (j == i + 1 ? ZCONTRACT_OK : ZCONTRACT_DENIED));
            assert(state == (j == i + 1 ? j : i));
        }
    }
    enum zcontract_lifecycle state = ZCONTRACT_DESTROYED;
    assert(zcontract_lifecycle_transition(&state, 6) == ZCONTRACT_INVALID_ARG);
    assert(zcontract_lifecycle_transition(NULL, ZCONTRACT_LOADING) == ZCONTRACT_INVALID_ARG);
}

static void test_digest(void)
{
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    assert(zcontract_digest_update(&d, NULL, 0) == ZCONTRACT_OK);
    assert(zcontract_digest_update(&d, NULL, 1) == ZCONTRACT_INVALID_ARG);
    assert(zcontract_digest_finish(&d) == UINT64_C(0xcbf29ce484222325));
    assert(zcontract_digest_update(&d, "foo", 3) == ZCONTRACT_OK);
    assert(zcontract_digest_update(&d, "bar", 3) == ZCONTRACT_OK);
    assert(zcontract_digest_finish(&d) == UINT64_C(0x85944171f73967e8));
    zcontract_digest_init(&d);
    assert(zcontract_digest_update(&d, "foobar", 6) == ZCONTRACT_OK);
    assert(zcontract_digest_finish(&d) == UINT64_C(0x85944171f73967e8));
}

static void test_manifest(void)
{
    char buf[256];
    memset(buf, '!', sizeof buf);
    size_t size = zcontract_description_size();
    assert(size > 1 && size < sizeof buf);
    assert(zcontract_describe_json(NULL, size) == ZCONTRACT_INVALID_ARG);
    assert(zcontract_describe_json(buf, size - 1) == ZCONTRACT_CAPACITY);
    for (size_t i = 0; i < sizeof buf; ++i)
        assert(buf[i] == '!');
    assert(zcontract_describe_json(buf, size) == ZCONTRACT_OK);
    assert(buf[size] == '!' && buf[size - 1] == 0 && strlen(buf) == size - 1);
    assert(strstr(buf, "\"abi\":{\"major\":1,\"minor\":1}") != NULL);
    assert(strstr(buf, "\"digest\":\"fnv1a-64\"") != NULL);
}

static void near_vec(struct zcontract_vec3d a, struct zcontract_vec3d b, double eps)
{
    assert(fabs(a.x-b.x) < eps && fabs(a.y-b.y) < eps && fabs(a.z-b.z) < eps);
}

static struct zcontract_vec3d cross(struct zcontract_vec3d a, struct zcontract_vec3d b)
{
    return (struct zcontract_vec3d){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static struct zcontract_vec3d rotate(struct zcontract_quatd q, struct zcontract_vec3d v)
{
    struct zcontract_vec3d axis = {q.x, q.y, q.z};
    struct zcontract_vec3d u = cross(axis, v), t = cross(axis, u);
    return (struct zcontract_vec3d){
        v.x + 2*(q.w*u.x+t.x), v.y + 2*(q.w*u.y+t.y), v.z + 2*(q.w*u.z+t.z)
    };
}

static void test_basis(void)
{
    struct zcontract_vec3d v = {2,-3,5}, expected = {2,5,3};
    struct zcontract_vec3d y = zcontract_enu_to_yup_vec3(v);
    near_vec(y, expected, 1e-12);
    near_vec(zcontract_yup_to_enu_vec3(y), v, 1e-12);
    near_vec(zcontract_zup_to_yup_vec3(v), expected, 1e-12);
    near_vec(zcontract_yup_to_zup_vec3(y), v, 1e-12);
    struct zcontract_vec3d east = {1,0,0}, north = {0,1,0}, up = {0,0,1};
    near_vec(cross(zcontract_enu_to_yup_vec3(east), zcontract_enu_to_yup_vec3(north)),
             zcontract_enu_to_yup_vec3(up), 1e-12);

    struct zcontract_quatd q = {0.8,0.36,-0.48,0};
    struct zcontract_quatd r = zcontract_enu_to_yup_quat(q);
    struct zcontract_quatd back = zcontract_yup_to_enu_quat(r);
    assert(zcontract_si_quat_unit(q) && zcontract_si_quat_unit(r));
    assert(r.w == q.w && fabs(back.w-q.w) < 1e-12);
    assert(fabs(back.x-q.x) < 1e-12 && fabs(back.y-q.y) < 1e-12);
    assert(fabs(back.z-q.z) < 1e-12);
    near_vec(rotate(r, y), zcontract_enu_to_yup_vec3(rotate(q, v)), 1e-12);
    q = (struct zcontract_quatd){0.5,-0.5,0.5,0.5};
    near_vec(rotate(zcontract_enu_to_yup_quat(q), y),
             zcontract_enu_to_yup_vec3(rotate(q, v)), 1e-12);
}

static void test_camera(void)
{
    struct zcontract_vec3d origin = {1e7,-1e7,1e7}, restored;
    struct zcontract_vec3d p = {1e7+0.000321,-1e7-12.321456,1e7-91.234567};
    struct zcontract_vec3f local;
    assert(zcontract_world_to_cam_rel(p, origin, &local) == ZCONTRACT_OK);
    assert(zcontract_cam_rel_to_world(local, origin, &restored) == ZCONTRACT_OK);
    near_vec(restored, p, 1e-5);
    float x = local.x;
    p.z = NAN;
    assert(zcontract_world_to_cam_rel(origin, p, &local) == ZCONTRACT_OUT_OF_RANGE);
    assert(local.x == x);
    p.z = DBL_MAX;
    origin.z = -DBL_MAX;
    assert(zcontract_world_to_cam_rel(p, origin, &local) == ZCONTRACT_OUT_OF_RANGE);
    local.y = INFINITY;
    assert(zcontract_cam_rel_to_world(local, p, &restored) == ZCONTRACT_OUT_OF_RANGE);
    assert(zcontract_world_to_cam_rel(p, origin, NULL) == ZCONTRACT_INVALID_ARG);
}

static void test_units(void)
{
    assert(zcontract_si_finite_mass(1) && !zcontract_si_finite_mass(-1));
    assert(!zcontract_si_finite_mass(INFINITY) && !zcontract_si_finite_mass(0));
    assert(zcontract_si_finite_dt(0.01) && !zcontract_si_finite_dt(NAN));
    assert(!zcontract_si_finite_dt(0) && !zcontract_si_finite_dt(-1));
    assert(!zcontract_si_quat_unit((struct zcontract_quatd){0}));
    assert(!zcontract_si_quat_unit((struct zcontract_quatd){.w = NAN}));
}

static void test_clock(void)
{
    struct zcontract_clock a, b;
    uint32_t steps;
    assert(zcontract_clock_init(&a, 0, 4) == ZCONTRACT_INVALID_ARG);
    assert(zcontract_clock_init(&a, 10, 0) == ZCONTRACT_INVALID_ARG);
    assert(zcontract_clock_init(&a, 16666667, 4) == ZCONTRACT_OK);
    b = a;
    for (unsigned i = 0; i < 1000; ++i) {
        assert(zcontract_clock_advance(&a, 1000000, &steps) == ZCONTRACT_OK);
        assert(steps <= 1 && a.alpha >= 0 && a.alpha < 1);
        if (i % 50 == 49)
            assert(zcontract_clock_advance(&b, 50000000, &steps) == ZCONTRACT_OK);
    }
    assert(a.tick == 59 && a.tick == b.tick);
    assert(a.accum_ns == 16666647 && a.accum_ns == b.accum_ns && a.alpha == b.alpha);
    assert(zcontract_clock_init(&a, 10, 3) == ZCONTRACT_OK);
    assert(zcontract_clock_advance(&a, 105, &steps) == ZCONTRACT_OK);
    assert(steps == 3 && a.tick == 3 && a.alpha == 0.5);
    assert(zcontract_clock_advance(&a, 5, &steps) == ZCONTRACT_OK);
    assert(steps == 1 && a.accum_ns == 0);
}

static void test_clock_limits(void)
{
    struct zcontract_clock c;
    uint32_t steps;
    assert(zcontract_clock_init(&c, UINT64_MAX, 4) == ZCONTRACT_OK);
    assert(zcontract_clock_advance(&c, UINT64_MAX-1, &steps) == ZCONTRACT_OK);
    assert(!steps && c.alpha < 1 && c.alpha > 0.99);
    assert(zcontract_clock_advance(&c, UINT64_MAX, &steps) == ZCONTRACT_OK);
    assert(steps == 1 && c.accum_ns == UINT64_MAX-1);
    c.tick = UINT64_MAX;
    steps = 7;
    assert(zcontract_clock_advance(&c, 1, &steps) == ZCONTRACT_OVERFLOW);
    assert(c.tick == UINT64_MAX && c.accum_ns == UINT64_MAX-1 && steps == 7);
    assert(zcontract_clock_init(&c, 1, 4) == ZCONTRACT_OK);
    assert(zcontract_clock_advance(&c, UINT64_MAX, &steps) == ZCONTRACT_OK);
    assert(steps == 4 && c.tick == 4 && !c.accum_ns);
}

static void test_asset(void)
{
    const char hex[] = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
    struct zcontract_asset_id id = {0}, copy;
    assert(zcontract_asset_id_is_zero(&id));
    assert(zcontract_asset_id_from_hex(hex, &id) == ZCONTRACT_OK);
    assert(!zcontract_asset_id_is_zero(&id) && id.sha3_256[31] == 0x4a);
    char out[66] = "!";
    assert(zcontract_asset_id_to_hex(&id, out, 64) == ZCONTRACT_CAPACITY);
    assert(out[0] == '!');
    assert(zcontract_asset_id_to_hex(&id, out, 65) == ZCONTRACT_OK);
    assert(strcmp(hex, out) == 0);
    out[0] = 'A';
    assert(zcontract_asset_id_from_hex(out, &copy) == ZCONTRACT_OK);
    assert(zcontract_asset_id_equal(&id, &copy));
    out[64] = '0';
    assert(zcontract_asset_id_from_hex(out, &copy) == ZCONTRACT_CORRUPT);
    out[63] = 'g';
    assert(zcontract_asset_id_from_hex(out, &copy) == ZCONTRACT_CORRUPT);
    assert(zcontract_asset_id_from_hex("a", &copy) == ZCONTRACT_CORRUPT);
    assert(zcontract_asset_id_equal(&id, &copy));
    ++copy.sha3_256[31];
    assert(!zcontract_asset_id_equal(&id, &copy));
}

static void test_schema(void)
{
    struct zcontract_schema_header h = {0x84332211,0x6655,0x8877,0xccbbaa99,256}, decoded;
    uint8_t bytes[17] = {0};
    const uint8_t expected[] = {17,34,51,132,85,102,119,136,153,170,187,204,0,1,0,0};
    assert(zcontract_schema_encode(&h, bytes, 15) == ZCONTRACT_CAPACITY);
    assert(zcontract_schema_encode(&h, bytes + 1, 16) == ZCONTRACT_OK);
    assert(!bytes[0] && !memcmp(bytes + 1, expected, 16));
    assert(zcontract_schema_decode(bytes + 1, 15, &decoded) == ZCONTRACT_CAPACITY);
    assert(zcontract_schema_decode(bytes + 1, 16, &decoded) == ZCONTRACT_OK);
    assert(decoded.major == h.major && decoded.minor == h.minor && decoded.schema_id == h.schema_id);
    assert(decoded.alignment == h.alignment && decoded.payload_bytes == h.payload_bytes);
    bytes[13] = 3;
    assert(zcontract_schema_decode(bytes + 1, 16, &decoded) == ZCONTRACT_CORRUPT);
    assert(decoded.alignment == 256);
    h.alignment = 0;
    assert(!zcontract_schema_valid(&h));
    h.alignment = 1;
    h.major = 0;
    assert(!zcontract_schema_valid(&h));
}

static enum zcontract_err migrate(void *context, unsigned char *bytes, size_t from, size_t to)
{
    assert(from == 4 && to == 8 && bytes[0] == 1 && bytes[7] == 0);
    memset(bytes, 42, to);
    return *(enum zcontract_err *)context;
}

static void test_migration(void)
{
    unsigned char state[12] = {1,2,3,4,5,6,7,8,9}, before[12], scratch[8];
    memcpy(before, state, sizeof state);
    enum zcontract_err result = ZCONTRACT_DENIED;
    struct zcontract_plugin_migration plan = {{1,1,0,4,1}, {1,1,1,8,1}, migrate, &result};
    struct zcontract_schema_header current = plan.source;
    assert(zcontract_plugin_migrate_tx(&plan, &current, state, 12, state + 1, 8) == ZCONTRACT_INVALID_ARG);
    assert(zcontract_plugin_migrate_tx(&plan, &current, state, 12, scratch, 7) == ZCONTRACT_CAPACITY);
    assert(zcontract_plugin_migrate_tx(&plan, &current, state, 12, scratch, 8) == ZCONTRACT_DENIED);
    assert(!memcmp(before, state, sizeof state) && current.minor == 0);
    result = ZCONTRACT_OK;
    assert(zcontract_plugin_migrate_tx(&plan, &current, state, 12, scratch, 8) == ZCONTRACT_OK);
    assert(current.minor == 1 && current.payload_bytes == 8);
    assert(state[0] == 42 && state[7] == 42 && state[8] == 9);
    assert(zcontract_plugin_migrate_tx(&plan, &current, state, 12, scratch, 8) == ZCONTRACT_UNSUPPORTED);
}

static void test_budget(void)
{
    struct zcontract_budget_tracker t;
    struct zcontract_budget_limits limits = {128,2,3,4,5,6,7};
    struct zcontract_budget_summary s;
    assert(zcontract_budget_init(&t, limits) == ZCONTRACT_OK);
    assert(zcontract_budget_summarize(&t, &s) == ZCONTRACT_NOT_FOUND);
    struct zcontract_frame_sample sample = {UINT64_MAX,3,4,5,6,7,8};
    assert(zcontract_budget_record(&t, sample) == ZCONTRACT_OK);
    assert(zcontract_budget_summarize(&t, &s) == ZCONTRACT_OK);
    assert(s.p50_us == UINT64_MAX && s.violations == 127);
    sample = (struct zcontract_frame_sample){128,2,3,4,5,6,7};
    for (; sample.frame_us; --sample.frame_us)
        assert(zcontract_budget_record(&t, sample) == ZCONTRACT_OK);
    assert(zcontract_budget_summarize(&t, &s) == ZCONTRACT_OK);
    assert(s.count == 128 && !s.violations);
    assert(s.p50_us == 64 && s.p95_us == 122 && s.p99_us == 127);
    sample.cpu_us = 3;
    assert(zcontract_budget_record(&t, sample) == ZCONTRACT_OK);
    assert(zcontract_budget_summarize(&t, &s) == ZCONTRACT_OK);
    assert(s.violations == ZCONTRACT_OVER_CPU && s.p95_us == 121 && s.p99_us == 126);
    t.next = 128;
    assert(zcontract_budget_record(&t, sample) == ZCONTRACT_CORRUPT);
}

int main(void)
{
    test_contract();
    test_handles();
    test_arena();
    test_lifecycle();
    test_digest();
    test_manifest();
    test_basis();
    test_camera();
    test_units();
    test_clock();
    test_clock_limits();
    test_asset();
    test_schema();
    test_migration();
    test_budget();
    return 0;
}
