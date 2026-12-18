/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "zobjectstate/zobjectstate.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define CAP 16u
/* Golden digest of the full scenario, identical under every conforming build. */
#define GOLDEN UINT64_C(0xcaed28d92ff83451)

static struct zobjectstate_object slots_a[CAP], slots_b[CAP], slots_c[CAP], slots_d[CAP];
static struct zobjectstate_object slots_e[CAP], slots_f[CAP], slots_g[CAP], slots_tiny[2];
static struct zobjectstate_store sa, sb, sc, sd, se, sf, sg, tiny;
static const struct zobjectstate_object zeros[CAP];
static zpers_slot shadow[CAP + 1];
static uint8_t snap_a[8192], snap_b[8192], snap_c[8192], snap_x[8192], delta_a[8192], work[8192];
static size_t snap_len, delta_len;
static uint64_t digest;
static int failures;
static unsigned write_calls, write_bytes, write_fail_after;
/* Handles of the world store and scratch shared by the scenario steps. */
static zcontract_handle h_door, h_box, h_sw, h_lamp, h;
static struct zobjectstate_info info;
static double angle;
static uint64_t u64;
static int64_t i64;
static uint8_t code[8];
static size_t code_len, len;
static void fold(uint8_t byte) { digest = (digest ^ byte) * UINT64_C(1099511628211); }
static void fold_u64(uint64_t value) { for (unsigned i = 0; i < 8; i++) fold((uint8_t)(value >> (8u * i))); }
static void fold_bytes(const uint8_t *data, size_t length) { for (size_t i = 0; i < length; i++) fold(data[i]); }
static void expect(int ok, const char *what) { if (!ok) { failures++; fprintf(stderr, "FAIL: %s\n", what); } fold((uint8_t)ok); }
static void expect_err(zobjectstate_err got, zobjectstate_err want, const char *what)
{
    expect(got == want, what);
    fold_u64(got);
}
static void ok(zobjectstate_err got, const char *what) { expect_err(got, ZCONTRACT_OK, what); }
static void put32(uint8_t *out, uint32_t value) { for (unsigned i = 0; i < 4; i++) out[i] = (uint8_t)(value >> (8u * i)); }
static void put64(uint8_t *out, uint64_t value) { put32(out, (uint32_t)value); put32(out + 4, (uint32_t)(value >> 32)); }
static uint32_t get32(const uint8_t *in)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; i++) value |= (uint32_t)in[i] << (8u * i);
    return value;
}
static uint64_t get64(const uint8_t *in) { return (uint64_t)get32(in) | ((uint64_t)get32(in + 4) << 32); }
static size_t emit_entry(uint8_t *out, uint64_t uid, zcontract_handle handle, uint64_t revision,
                         uint32_t kind, const zpers_record *record)
{
    put64(out, uid); put64(out + 8, handle); put64(out + 16, revision); put32(out + 24, kind);
    size_t payload = zpers_encode(record, out + 32, ZPERS_PAYLOAD);
    put32(out + 28, (uint32_t)payload); return 32 + payload;
}
static void reseal(uint8_t *blob, size_t length)
{
    struct zcontract_digest digest; zcontract_digest_init(&digest);
    (void)zcontract_digest_update(&digest, blob, length - 8);
    put64(blob + length - 8, zcontract_digest_finish(&digest));
}
static size_t seal(uint8_t *out, size_t body, uint32_t magic, uint32_t schema, uint32_t count, uint64_t revision)
{
    put32(out, magic); put32(out + 4, schema); put32(out + 8, count); put32(out + 12, 0); put64(out + 16, revision);
    reseal(out, body + 8); return body + 8;
}
static size_t object_blob(uint8_t *out, uint32_t schema, uint64_t uid, zcontract_handle handle, uint32_t kind,
                          const zpers_record *record)
{
    size_t body = 24 + emit_entry(out + 24, uid, handle, 5, kind, record);
    return seal(out, body, ZOBJECTSTATE_MAGIC_OBJECT, schema, 1, 5);
}

/* Durable backend: copies each written range into the shadow image. */
static bool shadow_write(void *context, uint64_t uid, uint32_t index, unsigned bank, size_t offset,
                         const uint8_t *data, size_t length)
{
    (void)context; (void)uid;
    if (write_fail_after != 0 && write_bytes + length > write_fail_after) return false;
    memcpy(shadow[index].bank[bank] + offset, data, length);
    write_calls++; write_bytes += (unsigned)length;
    return true;
}

static void world_register(void)
{
    zcontract_handle again = 0;
    ok(zobjectstate_init(&sa, slots_a, CAP), "init world store");
    ok(zobjectstate_register(&sa, 1001, ZOBJECTSTATE_DOOR, &h_door), "register door");
    ok(zobjectstate_register(&sa, 1002, ZOBJECTSTATE_CONTAINER, &h_box), "register container");
    ok(zobjectstate_register(&sa, 1003, ZOBJECTSTATE_SWITCH, &h_sw), "register switch");
    ok(zobjectstate_register(&sa, 1004, ZOBJECTSTATE_LIGHT, &h_lamp), "register lamp");
    expect(zobjectstate_count(&sa) == 4 && zcontract_handle_is_valid(h_door) && h_door != h_box
           && h_box != h_sw && h_sw != h_lamp, "four live objects");
    fold_u64(h_door); fold_u64(h_box); fold_u64(h_sw); fold_u64(h_lamp);
    expect(zobjectstate_find(&sa, 1001) == h_door && zobjectstate_find(&sa, 1004) == h_lamp
           && zobjectstate_find(&sa, 7) == 0, "resolve uids");
    expect(zobjectstate_info(&sa, h_sw, &info) == ZCONTRACT_OK && info.kind == ZOBJECTSTATE_SWITCH
           && info.revision == 0, "switch info");
    expect(zobjectstate_dirty_count(&sa) == 4, "new objects are dirty");
    expect_err(zobjectstate_register(&sa, 1001, ZOBJECTSTATE_DOOR, &again), ZCONTRACT_DENIED, "duplicate uid");
    expect_err(zobjectstate_register(&sa, 0, ZOBJECTSTATE_DOOR, &again), ZCONTRACT_INVALID_ARG, "zero uid");
    expect_err(zobjectstate_register(&sa, 1005, (enum zobjectstate_kind)9, &again), ZCONTRACT_UNSUPPORTED, "unknown kind");
    ok(zobjectstate_checkpoint(&sa, NULL, NULL), "first checkpoint");
    expect(zobjectstate_dirty_count(&sa) == 0 && sa.revision == 4, "clean after checkpoint");
}

static void world_mutate(void)
{
    ok(zobjectstate_set_f64(&sa, h_door, ZOBJECTSTATE_DOOR_OPEN_ANGLE, 1.25), "door angle");
    ok(zobjectstate_set_u64(&sa, h_door, ZOBJECTSTATE_DOOR_LOCKED, 1), "door locked");
    ok(zobjectstate_set_bytes(&sa, h_door, ZOBJECTSTATE_DOOR_LOCK_CODE, (const uint8_t *)"4277", 4), "door code");
    ok(zobjectstate_set_f64(&sa, h_lamp, ZOBJECTSTATE_LIGHT_INTENSITY, 0.8), "lamp intensity");
    expect(zobjectstate_info(&sa, h_door, &info) == ZCONTRACT_OK && info.revision == 3 && info.dirty_mask == 7
           && zobjectstate_info(&sa, h_lamp, &info) == ZCONTRACT_OK && info.revision == 1 && info.dirty_mask == 1,
           "revisions and masks");
    expect(sa.revision == 8, "store revision counts changes");
    expect(zobjectstate_set_f64(&sa, h_door, ZOBJECTSTATE_DOOR_OPEN_ANGLE, 1.25) == ZCONTRACT_OK
           && zobjectstate_info(&sa, h_door, &info) == ZCONTRACT_OK && info.revision == 3 && sa.revision == 8,
           "same value changes nothing");
    expect_err(zobjectstate_set_u64(&sa, h_door, ZOBJECTSTATE_DOOR_OPEN_ANGLE, 1), ZCONTRACT_INVALID_ARG, "wrong type");
    expect_err(zobjectstate_set_u64(&sa, h_door, 99, 1), ZCONTRACT_UNSUPPORTED, "unknown key");
    expect_err(zobjectstate_set_bytes(&sa, h_door, ZOBJECTSTATE_DOOR_LOCK_CODE, work, 65), ZCONTRACT_INVALID_ARG,
               "oversized bytes");
    expect_err(zobjectstate_set_f64(&sa, 0, ZOBJECTSTATE_DOOR_OPEN_ANGLE, 1.0), ZCONTRACT_STALE_HANDLE, "zero handle");
    expect_err(zobjectstate_get_f64(&sa, h_door, ZOBJECTSTATE_DOOR_LOCKED, &angle), ZCONTRACT_INVALID_ARG, "typed getter type");
    expect(zobjectstate_get_u64(&sa, h_box, ZOBJECTSTATE_CONTAINER_ITEMS, &u64) == ZCONTRACT_OK && u64 == 0,
           "container default items");
}

static void world_encode(void)
{
    uint64_t uids[8];
    expect(zobjectstate_dirty_count(&sa) == 2, "only door and lamp dirty");
    expect(zobjectstate_dirty_uids(&sa, uids, 8) == 2 && uids[0] == 1001 && uids[1] == 1004, "dirty uid order");
    expect(zobjectstate_is_dirty(&sa, h_door) && !zobjectstate_is_dirty(&sa, h_box) && zobjectstate_is_dirty(&sa, h_lamp)
           && !zobjectstate_is_dirty(&sa, h_sw), "dirty flags");
    ok(zobjectstate_encode_snapshot(&sa, snap_a, sizeof snap_a, &snap_len), "encode snapshot");
    expect(snap_len == zobjectstate_snapshot_bytes(&sa), "snapshot length matches");
    ok(zobjectstate_encode_delta(&sa, delta_a, sizeof delta_a, &delta_len), "encode delta");
    expect(delta_len == zobjectstate_delta_bytes(&sa) && delta_len < snap_len, "delta is smaller");
    expect(memcmp(snap_a, "ZOST", 4) == 0 && memcmp(delta_a, "ZOSD", 4) == 0, "magics");
    expect(get32(snap_a + 4) == 3 && get32(snap_a + 8) == 4 && get32(snap_a + 12) == 0
           && get64(snap_a + 16) == 8, "snapshot header");
    expect(get32(delta_a + 8) == 2 && get64(delta_a + 24) == 1001
           && get64(delta_a + 24 + 32 + get32(delta_a + 24 + 28)) == 1004, "delta entries in uid order");
    len = 12345; expect(zobjectstate_encode_snapshot(&sa, work, snap_len - 1, &len) == ZCONTRACT_CAPACITY && len == 12345,
           "short buffer leaves length alone");
    fold_bytes(snap_a, snap_len); fold_bytes(delta_a, delta_len);
}

static void world_reload(void)
{
    ok(zobjectstate_init(&sb, slots_b, CAP), "init fresh store");
    ok(zobjectstate_decode_snapshot(&sb, snap_a, snap_len), "decode snapshot");
    expect(zobjectstate_count(&sb) == 4 && zobjectstate_dirty_count(&sb) == 0 && sb.revision == sa.revision,
           "restored shape");
    expect(zobjectstate_find(&sb, 1001) == h_door && zobjectstate_find(&sb, 1002) == h_box
           && zobjectstate_find(&sb, 1003) == h_sw && zobjectstate_find(&sb, 1004) == h_lamp, "handles restored");
    ok(zobjectstate_encode_snapshot(&sb, snap_b, sizeof snap_b, &len), "re-encode restored store");
    expect(len == snap_len && memcmp(snap_a, snap_b, snap_len) == 0, "bit-identical restoration");
    expect(zobjectstate_get_f64(&sb, h_door, ZOBJECTSTATE_DOOR_OPEN_ANGLE, &angle) == ZCONTRACT_OK && angle == 1.25,
           "restored angle");
    expect(zobjectstate_get_bytes(&sb, h_door, ZOBJECTSTATE_DOOR_LOCK_CODE, code, sizeof code, &code_len) == ZCONTRACT_OK
           && code_len == 4 && memcmp(code, "4277", 4) == 0, "restored code");
    expect_err(zobjectstate_get_bytes(&sb, h_door, ZOBJECTSTATE_DOOR_LOCK_CODE, code, 3, &code_len), ZCONTRACT_CAPACITY,
               "short bytes buffer");
}

static void world_delta(void)
{
    size_t c_len = 0, c2_len = 0;
    ok(zobjectstate_init(&sc, slots_c, CAP), "init delta store");
    ok(zobjectstate_apply_delta(&sc, delta_a, delta_len), "apply delta");
    expect(zobjectstate_count(&sc) == 2 && zobjectstate_dirty_count(&sc) == 2, "delta installs dirty");
    expect(zobjectstate_find(&sc, 1001) == h_door && zobjectstate_find(&sc, 1004) == h_lamp, "delta keeps handles");
    expect(zobjectstate_get_f64(&sc, h_lamp, ZOBJECTSTATE_LIGHT_INTENSITY, &angle) == ZCONTRACT_OK && angle == 0.8,
           "delta carried intensity");
    expect(zobjectstate_get_f64(&sc, h_door, ZOBJECTSTATE_DOOR_OPEN_ANGLE, &angle) == ZCONTRACT_OK && angle == 1.25,
           "delta carried angle");
    ok(zobjectstate_encode_snapshot(&sc, snap_c, sizeof snap_c, &c_len), "encode delta store");
    fold_bytes(snap_c, c_len);
    ok(zobjectstate_apply_delta(&sc, delta_a, delta_len), "apply delta again");
    expect(zobjectstate_encode_snapshot(&sc, snap_x, sizeof snap_x, &c2_len) == ZCONTRACT_OK && c2_len == c_len
           && memcmp(snap_c, snap_x, c_len) == 0, "delta apply is idempotent");
    ok(zobjectstate_apply_delta(&sb, delta_a, delta_len), "apply delta to an equal store");
    expect(zobjectstate_encode_snapshot(&sb, snap_x, sizeof snap_x, &len) == ZCONTRACT_OK && len == snap_len
           && memcmp(snap_a, snap_x, snap_len) == 0 && sb.revision == sa.revision, "equal entries skipped");
    ok(zobjectstate_mark_clean(&sc, h_door), "mark clean");
    expect(!zobjectstate_is_dirty(&sc, h_door) && zobjectstate_dirty_count(&sc) == 1, "mark clean clears one mask");
    ok(zobjectstate_set_f64(&sc, h_door, ZOBJECTSTATE_DOOR_OPEN_ANGLE, 2.0), "door turns again");
    expect(zobjectstate_is_dirty(&sc, h_door), "door dirty again");
}

static zpers_field k1 = { .key = 1, .type = ZPERS_F64, .f64 = 0.5 };
static zpers_field k2 = { .key = 2, .type = ZPERS_U64, .u64 = 1 };
static zpers_field k3 = { .key = 3, .type = ZPERS_BYTES, .bytes = { .len = 4, .data = { '1', '2', '3', '4' } } };

static void migration_door(void)
{
    zcontract_handle v1 = zcontract_handle_pack(3, 1, ZOBJECTSTATE_DOOR);
    zpers_record v1rec = {0}, copy = {0};
    zpers_put(&v1rec, k1); zpers_put(&v1rec, k2); zpers_put(&copy, k1); zpers_put(&copy, k2);
    ok(zobjectstate_init(&sd, slots_d, CAP), "init migration store");
    len = object_blob(work, 1, 2001, v1, ZOBJECTSTATE_DOOR, &v1rec);
    ok(zobjectstate_decode_object(&sd, work, len, &h), "decode v1 door");
    expect(h == v1, "v1 door took its own handle");
    expect(zobjectstate_info(&sd, h, &info) == ZCONTRACT_OK && info.kind == ZOBJECTSTATE_DOOR
           && info.revision == 5 && info.dirty_mask == 15, "v1 door info");
    expect(zobjectstate_get_f64(&sd, h, 1, &angle) == ZCONTRACT_OK && angle == 0.5, "v1 angle kept");
    expect(zobjectstate_get_u64(&sd, h, 2, &u64) == ZCONTRACT_OK && u64 == 1, "v1 locked kept");
    expect(zobjectstate_get_bytes(&sd, h, 3, code, sizeof code, &code_len) == ZCONTRACT_OK && code_len == 4
           && memcmp(code, "0000", 4) == 0, "schema 2 default lock code");
    expect(zobjectstate_get_u64(&sd, h, 4, &u64) == ZCONTRACT_OK && u64 == 0, "schema 3 default wear");
    expect(zpers_migrate(zobjectstate_migrator(&sd, ZOBJECTSTATE_DOOR), &copy, 1, 3) && copy.count == 4,
           "door pipeline v1 to v3");
    expect(zobjectstate_migrator(&sd, (enum zobjectstate_kind)9) == NULL, "unknown kind has no pipeline");
}

static void migration_more(void)
{
    zcontract_handle vb = zcontract_handle_pack(5, 2, ZOBJECTSTATE_CONTAINER);
    zpers_record v2rec = {0}, box = {0}, bad = {0};
    zpers_field b1 = { .key = 1, .type = ZPERS_U64, .u64 = 12 }, b2 = { .key = 2, .type = ZPERS_U64, .u64 = 1 };
    zpers_field k9 = { .key = 9, .type = ZPERS_U64, .u64 = 1 };
    zpers_put(&v2rec, k1); zpers_put(&v2rec, k2); zpers_put(&v2rec, k3); zpers_put(&box, b1); zpers_put(&box, b2);
    zpers_put(&bad, k1); zpers_put(&bad, k2); zpers_put(&bad, k9);
    len = object_blob(work, 1, 2003, vb, ZOBJECTSTATE_CONTAINER, &box);
    ok(zobjectstate_decode_object(&sd, work, len, &h), "decode v1 container");
    expect(h == vb && zobjectstate_get_u64(&sd, h, 1, &u64) == ZCONTRACT_OK && u64 == 12, "v1 container kept fields");
    len = object_blob(work, 2, 2002, zcontract_handle_pack(4, 1, ZOBJECTSTATE_DOOR), ZOBJECTSTATE_DOOR, &v2rec);
    ok(zobjectstate_decode_object(&sd, work, len, &h), "decode v2 door");
    expect(zobjectstate_get_bytes(&sd, h, 3, code, sizeof code, &code_len) == ZCONTRACT_OK && code_len == 4
           && memcmp(code, "1234", 4) == 0, "v2 keeps its code");
    expect(zobjectstate_get_u64(&sd, h, 4, &u64) == ZCONTRACT_OK && u64 == 0, "v2 gains wear");
    expect(zobjectstate_count(&sd) == 3, "three migrated objects");
    uint64_t before = sd.revision; fold_u64(before);
    len = object_blob(work, 4, 2005, zcontract_handle_pack(3, 1, ZOBJECTSTATE_DOOR), ZOBJECTSTATE_DOOR, &bad);
    expect_err(zobjectstate_decode_object(&sd, work, len, &h), ZCONTRACT_UNSUPPORTED, "schema 4 is unknown");
    len = object_blob(work, 0, 2005, zcontract_handle_pack(3, 1, ZOBJECTSTATE_DOOR), ZOBJECTSTATE_DOOR, &bad);
    expect_err(zobjectstate_decode_object(&sd, work, len, &h), ZCONTRACT_UNSUPPORTED, "schema 0 is unknown");
    len = object_blob(work, 1, 2005, zcontract_handle_pack(3, 1, ZOBJECTSTATE_DOOR), ZOBJECTSTATE_DOOR, &bad);
    expect_err(zobjectstate_decode_object(&sd, work, len, &h), ZCONTRACT_CORRUPT, "unknown property key");
    len = object_blob(work, 1, 2005, vb, ZOBJECTSTATE_DOOR, &v2rec);
    expect_err(zobjectstate_decode_object(&sd, work, len, &h), ZCONTRACT_CORRUPT, "handle tag disagrees with kind");
    len = object_blob(work, 1, 2005, zcontract_handle_pack(1, 1, 9), 9, &v2rec);
    expect_err(zobjectstate_decode_object(&sd, work, len, &h), ZCONTRACT_UNSUPPORTED, "unknown kind");
    len = seal(work, 24, ZOBJECTSTATE_MAGIC_OBJECT, 1, 0, 0);
    expect_err(zobjectstate_decode_object(&sd, work, len, &h), ZCONTRACT_CORRUPT, "object blob needs one entry");
    expect(zobjectstate_count(&sd) == 3 && sd.revision == before, "rejections changed nothing");
}

static void stale_scenario(void)
{
    zcontract_handle door = zobjectstate_find(&sa, 1001), fresh = 0;
    ok(zobjectstate_remove(&sa, door, NULL, NULL), "remove door");
    expect(zobjectstate_count(&sa) == 3 && zobjectstate_find(&sa, 1001) == 0, "door is gone");
    expect_err(zobjectstate_get_f64(&sa, door, 1, &angle), ZCONTRACT_STALE_HANDLE, "stale get");
    expect_err(zobjectstate_set_f64(&sa, door, 1, 2.0), ZCONTRACT_STALE_HANDLE, "stale set");
    expect_err(zobjectstate_remove(&sa, door, NULL, NULL), ZCONTRACT_STALE_HANDLE, "stale remove");
    expect_err(zobjectstate_flush(&sa, door, NULL, NULL), ZCONTRACT_STALE_HANDLE, "stale flush");
    expect_err(zobjectstate_info(&sa, door, &info), ZCONTRACT_STALE_HANDLE, "stale info");
    expect(!zobjectstate_is_dirty(&sa, door), "stale handle is not dirty");
    expect_err(zobjectstate_decode_object(&sa, NULL, 64, &fresh), ZCONTRACT_INVALID_ARG, "null blob");
    ok(zobjectstate_register(&sa, 1005, ZOBJECTSTATE_DOOR, &fresh), "door reuses the released slot");
    struct zcontract_parts old = zcontract_handle_unpack(door), now = zcontract_handle_unpack(fresh);
    expect(old.index == now.index && now.generation == old.generation + 1 && fresh != door, "generation advanced");
    fold_u64(fresh);
    expect_err(zobjectstate_get_f64(&sa, door, 1, &angle), ZCONTRACT_STALE_HANDLE, "old handle still stale");
    expect(zobjectstate_get_f64(&sa, fresh, 1, &angle) == ZCONTRACT_OK && angle == 0.0, "new door holds defaults");
    expect(zobjectstate_info(&sa, fresh, &info) == ZCONTRACT_OK && info.object_uid == 1005
           && info.kind == ZOBJECTSTATE_DOOR && info.revision == 0 && info.dirty_mask == 15, "new door info");
}

static void rejection_scenario(void)
{
    size_t n = snap_len, body = 0;
    zpers_record r = {0};
    zpers_field f = { .key = 1, .type = ZPERS_F64, .f64 = 1.0 };
    zcontract_handle lamp_a = zcontract_handle_pack(0, 1, ZOBJECTSTATE_LIGHT);
    zcontract_handle lamp_b = zcontract_handle_pack(1, 1, ZOBJECTSTATE_LIGHT);
    zpers_put(&r, f); ok(zobjectstate_init(&se, slots_e, CAP), "init rejection store");
    memcpy(work, snap_a, n); work[60] ^= 1u;
    expect_err(zobjectstate_decode_snapshot(&se, work, n), ZCONTRACT_CORRUPT, "flipped payload byte");
    memcpy(work, snap_a, n);
    expect_err(zobjectstate_decode_snapshot(&se, work, n - 1), ZCONTRACT_CORRUPT, "truncated");
    expect_err(zobjectstate_decode_snapshot(&se, work, n - 9), ZCONTRACT_CORRUPT, "checksum cut off");
    expect_err(zobjectstate_decode_snapshot(&se, work, 31), ZCONTRACT_CORRUPT, "header cut short");
    memcpy(work, snap_a, n); work[n - 1] ^= 1u;
    expect_err(zobjectstate_decode_snapshot(&se, work, n), ZCONTRACT_CORRUPT, "tampered checksum");
    expect_err(zobjectstate_apply_delta(&se, snap_a, n), ZCONTRACT_CORRUPT, "snapshot offered as delta");
    memcpy(work, snap_a, n); put32(work + 8, 3); reseal(work, n);
    expect_err(zobjectstate_decode_snapshot(&se, work, n), ZCONTRACT_CORRUPT, "count disagrees with entries");
    memcpy(work, snap_a, n); put32(work + 12, 1); reseal(work, n);
    expect_err(zobjectstate_decode_snapshot(&se, work, n), ZCONTRACT_CORRUPT, "reserved header word");
    memcpy(work, snap_a, n); put32(work + 4, 99); reseal(work, n);
    expect_err(zobjectstate_decode_snapshot(&se, work, n), ZCONTRACT_UNSUPPORTED, "newer schema");
    expect_err(zobjectstate_decode_snapshot(&se, NULL, n), ZCONTRACT_INVALID_ARG, "null blob");
    expect_err(zobjectstate_decode_snapshot(NULL, snap_a, n), ZCONTRACT_INVALID_ARG, "null store");
    /* Two sound entries whose uids descend: only the order rule can reject them. */
    body = 24 + emit_entry(work + 24, 1004, lamp_a, 0, ZOBJECTSTATE_LIGHT, &r);
    body += emit_entry(work + body, 1001, lamp_b, 0, ZOBJECTSTATE_LIGHT, &r);
    n = seal(work, body, ZOBJECTSTATE_MAGIC_SNAPSHOT, 3, 2, 0);
    expect_err(zobjectstate_decode_snapshot(&se, work, n), ZCONTRACT_CORRUPT, "descending uids");
    ok(zobjectstate_init(&tiny, slots_tiny, 2), "init tiny store");
    expect_err(zobjectstate_decode_snapshot(&tiny, snap_a, snap_len), ZCONTRACT_CAPACITY, "capacity overflow");
    expect(zobjectstate_count(&se) == 0 && zobjectstate_count(&tiny) == 0 && se.revision == 0
           && tiny.revision == 0, "stores stay empty");
    expect(memcmp(slots_e, zeros, sizeof slots_e) == 0 && memcmp(slots_tiny, zeros, sizeof slots_tiny) == 0,
           "zero store mutation");
    /* The same pair ascending loads, which proves the rejection was about order. */
    body = 24 + emit_entry(work + 24, 1001, lamp_b, 0, ZOBJECTSTATE_LIGHT, &r);
    body += emit_entry(work + body, 1004, lamp_a, 0, ZOBJECTSTATE_LIGHT, &r);
    n = seal(work, body, ZOBJECTSTATE_MAGIC_SNAPSHOT, 3, 2, 0);
    expect(zobjectstate_decode_snapshot(&se, work, n) == ZCONTRACT_OK && zobjectstate_count(&se) == 2,
           "ascending uids load");
    ok(zobjectstate_init(&se, slots_e, CAP), "reset rejection store");
    ok(zobjectstate_decode_snapshot(&se, snap_a, snap_len), "sound snapshot still loads");
    expect(zobjectstate_count(&se) == 4 && zobjectstate_find(&se, 1001) == zobjectstate_find(&sb, 1001),
           "sound snapshot restored handles");
}

static void durable_scenario(void)
{
    zcontract_handle door = zobjectstate_find(&sc, 1001), lamp = zobjectstate_find(&sc, 1004), car = 0;
    size_t a = 0, b = 0;
    write_calls = write_bytes = 0;
    ok(zobjectstate_checkpoint(&sc, shadow_write, NULL), "checkpoint through a writer");
    expect(write_calls > 0 && write_bytes > 0 && zobjectstate_dirty_count(&sc) == 0, "images written");
    fold_u64(write_calls); fold_u64(write_bytes);
    ok(zobjectstate_init(&sf, slots_f, CAP), "init recovery store");
    ok(zobjectstate_recover(&sf, shadow, CAP), "recover from images");
    expect(zobjectstate_count(&sf) == 2 && zobjectstate_dirty_count(&sf) == 0, "recovered shape");
    expect(zobjectstate_find(&sf, 1001) == door && zobjectstate_find(&sf, 1004) == lamp, "recovered handles");
    expect(zobjectstate_encode_snapshot(&sc, snap_c, sizeof snap_c, &a) == ZCONTRACT_OK
           && zobjectstate_encode_snapshot(&sf, snap_x, sizeof snap_x, &b) == ZCONTRACT_OK
           && a == b && memcmp(snap_c, snap_x, a) == 0, "recovered store re-encodes identically");
    expect_err(zobjectstate_recover(&sf, shadow, CAP), ZCONTRACT_DENIED, "recover needs an empty store");
    ok(zobjectstate_init(&sg, slots_g, CAP), "init vehicle store");
    expect_err(zobjectstate_recover(&sg, shadow, CAP + 1), ZCONTRACT_CAPACITY, "too many images");
    ok(zobjectstate_register(&sg, 5001, ZOBJECTSTATE_VEHICLE, &car), "register vehicle");
    ok(zobjectstate_set_i64(&sg, car, ZOBJECTSTATE_VEHICLE_HEADING, -90), "i64 heading");
    ok(zobjectstate_set_u64(&sg, car, ZOBJECTSTATE_VEHICLE_ODOMETER, 1000), "odometer");
    expect_err(zobjectstate_set_i64(&sg, car, ZOBJECTSTATE_VEHICLE_FUEL, 1), ZCONTRACT_INVALID_ARG, "fuel is f64");
    write_fail_after = 8;
    expect_err(zobjectstate_flush(&sg, car, shadow_write, NULL), ZCONTRACT_DEVICE_LOST, "torn write fails the flush");
    expect(zobjectstate_is_dirty(&sg, car), "object stays dirty");
    write_fail_after = 0; ok(zobjectstate_flush(&sg, car, shadow_write, NULL), "flush after repair");
    expect(!zobjectstate_is_dirty(&sg, car), "object clean");
    ok(zobjectstate_encode_object(&sg, car, work, sizeof work, &len), "encode one object");
    expect(len == zobjectstate_object_bytes(&sg, car) && memcmp(work, "ZOSO", 4) == 0 && get32(work + 8) == 1,
           "object blob shape");
    fold_bytes(work, len);
    ok(zobjectstate_decode_object(&tiny, work, len, &h), "decode one object");
    expect(zobjectstate_get_i64(&tiny, h, ZOBJECTSTATE_VEHICLE_HEADING, &i64) == ZCONTRACT_OK && i64 == -90,
           "object round trip");
    ok(zobjectstate_remove(&sc, lamp, shadow_write, NULL), "remove with a writer");
    ok(zobjectstate_init(&sf, slots_f, CAP), "reinit recovery store");
    ok(zobjectstate_recover(&sf, shadow, CAP), "recover past a tombstone");
    expect(zobjectstate_count(&sf) == 1 && zobjectstate_find(&sf, 1004) == 0, "tombstone skipped");
}

#include "zobjectstate_hardening_cases.h"
int main(void)
{
    world_register();
    world_mutate();
    world_encode();
    world_reload();
    world_delta();
    migration_door();
    migration_more();
    stale_scenario();
    rejection_scenario();
    durable_scenario();
    hardening_scenarios();
    printf("%016" PRIx64 "\n", digest);
    if (digest != GOLDEN) { fprintf(stderr, "digest %016" PRIx64 " is not the golden value\n", digest); return 1; }
    return failures != 0;
}
