/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "dining_set.inc"

#include <math.h>
#include <string.h>

static void check_history(fixture *f)
{
    zpe_editor *e = &f->editor;
    dining_set d;
    reset_fixture(f, TX_CAP);
    author_dining_set(f, &d);
    uint64_t before = zwe_world_digest(&f->world);
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_set(e, d.base, ZPE_POSITION_Y, 4) == ZCONTRACT_OK);
    CHECK(zpe_override(e, d.chairs[1][0], COLOR, 8) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    uint64_t after = zwe_world_digest(&f->world);
    CHECK(before != after);
    CHECK(zpe_undo(e) == ZCONTRACT_OK);
    CHECK(zwe_world_digest(&f->world) == before);
    CHECK(matches(e, d.chairs[1][0], COLOR, 2));
    CHECK(zpe_redo(e) == ZCONTRACT_OK);
    CHECK(zwe_world_digest(&f->world) == after);
    CHECK(matches(e, d.chairs[1][0], COLOR, 8));
    CHECK(zpe_undo(e) == ZCONTRACT_OK);
    CHECK(zpe_undo(e) == ZCONTRACT_OK);
    CHECK(zwe_world_entity_count(&f->world) == 0);
    double value;
    CHECK(zpe_get(e, d.chairs[1][0], COLOR, &value) == ZCONTRACT_STALE_HANDLE);
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    zpe_handle replacement;
    CHECK(zpe_create(e, "Replacement", 0, &replacement) == ZCONTRACT_OK);
    CHECK(zpe_set(e, d.base, COLOR, 2) == ZCONTRACT_STALE_HANDLE);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    CHECK(zpe_redo(e) == ZCONTRACT_NOT_FOUND);
}

static void check_scene(fixture *f)
{
    zpe_editor *e = &f->editor;
    dining_set d;
    static unsigned char storage[8192];
    zpe_scene_view view;
    reset_fixture(f, TX_CAP);
    author_dining_set(f, &d);
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_override(e, d.chairs[1][0], ZPE_POSITION_X, 1.5) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    CHECK(zpe_scene_snapshot(e, &view, storage, sizeof storage) == ZCONTRACT_OK);
    CHECK(zscene_node_count(&view.scene) == 12);
    zscene_node_t second, chair;
    CHECK(zpe_scene_lookup(&view, d.second, &second) == ZCONTRACT_OK);
    CHECK(strcmp(zscene_node_name(&view.scene, second), "DiningSet") == 0);
    CHECK(zpe_scene_lookup(&view, d.chairs[1][0], &chair) == ZCONTRACT_OK);
    CHECK(strcmp(zscene_node_name(&view.scene, chair), "BlueChair") == 0);
    CHECK(zscene_node_parent(&view.scene, chair) == second);
    float p[3], q[4], s[3];
    CHECK(zscene_node_get_world_trs(&view.scene, chair, p, q, s));
    CHECK(p[0] == 19.5f && p[1] == 1.0f && p[2] == 0.0f);
}

static void check_codec(fixture *f, fixture *other)
{
    dining_set d;
    reset_fixture(f, TX_CAP);
    author_dining_set(f, &d);
    uint8_t bytes[2048], round_trip[2048], sentinel = 0xa5;
    size_t size = 0, copy_size = 0;
    CHECK(zpe_library_write(&f->editor, &sentinel, 1, &size) == ZCONTRACT_CAPACITY);
    CHECK(sentinel == 0xa5 && size == 0);
    CHECK(zpe_library_write(&f->editor, bytes, sizeof bytes, &size) == ZCONTRACT_OK);
    CHECK(size == zpe_library_size(&f->editor));
    reset_fixture(other, TX_CAP);
    zpe_editor *e = &other->editor;
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    bytes[size - 1] ^= 1;
    CHECK(zpe_library_read(e, bytes, size) == ZCONTRACT_CORRUPT);
    bytes[size - 1] ^= 1;
    CHECK(zpe_library_read(e, bytes, size - 1) == ZCONTRACT_CORRUPT);
    CHECK(zpe_library_read(e, bytes, size) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    CHECK(zpe_library_write(e, round_trip, sizeof round_trip, &copy_size) == ZCONTRACT_OK);
    CHECK(copy_size == size && memcmp(bytes, round_trip, size) == 0);
    zpe_handle dining, root, chair;
    const double origin[3] = {0};
    CHECK(zpe_prefab_at(e, 3, &dining) == ZCONTRACT_OK);
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_instantiate(e, dining, origin, &root) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    CHECK(zpe_child(e, root, dining, 1, &chair) == ZCONTRACT_OK);
    CHECK(matches(e, chair, COLOR, 2));
}

static void check_bounds(fixture *f)
{
    zpe_editor *e = &f->editor;
    const double origin[3] = {0};
    zpe_handle p, child, root;
    reset_fixture(f, 2);
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_create(e, "Parent", 0, &p) == ZCONTRACT_OK);
    CHECK(zpe_create(e, "Child", 0, &child) == ZCONTRACT_OK);
    CHECK(zpe_add_child(e, p, child, origin) == ZCONTRACT_OK);
    CHECK(zpe_add_child(e, p, child, origin) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    size_t size = zpe_library_size(e);
    uint64_t before = zwe_world_digest(&f->world);
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_set(e, p, COLOR, 2) == ZCONTRACT_NOT_FOUND);
    CHECK(zpe_instantiate(e, p, nullptr, &root) == ZCONTRACT_INVALID_ARG);
    CHECK(zpe_instantiate(e, p, origin, &root) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_CAPACITY);
    CHECK(zpe_library_size(e) == size && zwe_world_digest(&f->world) == before);
    zwe_handle entity;
    CHECK(zpe_entity(e, root, &entity) == ZCONTRACT_STALE_HANDLE);
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    zpe_handle current = child;
    for (uint32_t i = 0; i < ZPE_MAX_DEPTH; ++i) {
        zpe_handle derived;
        CHECK(zpe_create(e, "Variant", current, &derived) == ZCONTRACT_OK);
        current = derived;
    }
    CHECK(zpe_create(e, "TooDeep", current, &child) == ZPE_DEPTH);
    CHECK(zpe_add_child(e, p, current, origin) == ZPE_DEPTH);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
}

static void check_structural_propagation(fixture *f)
{
    dining_set d;
    zpe_editor *e = &f->editor;
    reset_fixture(f, TX_CAP);
    author_dining_set(f, &d);
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    zpe_handle cushion;
    const double offset[3] = {0, 0.1, 0};
    CHECK(zpe_create(e, "Cushion", 0, &cushion) == ZCONTRACT_OK);
    CHECK(zpe_define(e, cushion, COLOR, 12) == ZCONTRACT_OK);
    CHECK(zpe_add_child(e, d.base, cushion, offset) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    CHECK(zwe_world_entity_count(&f->world) == 20);
    zpe_handle node;
    CHECK(zpe_child(e, d.chairs[1][3], d.base, 0, &node) == ZCONTRACT_OK);
    CHECK(matches(e, node, COLOR, 12));
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_override(e, node, COLOR, 13) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_OK);
    uint64_t before = zwe_world_digest(&f->world);
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_set_parent(e, d.blue, 0) == ZCONTRACT_OK);
    CHECK(zpe_commit(e) == ZCONTRACT_DENIED);
    CHECK(zwe_world_digest(&f->world) == before && matches(e, node, COLOR, 13));
    CHECK(zpe_undo(e) == ZCONTRACT_OK);
    CHECK(zpe_undo(e) == ZCONTRACT_OK);
    CHECK(zwe_world_entity_count(&f->world) == 12);
    CHECK(zpe_redo(e) == ZCONTRACT_OK);
    CHECK(zwe_world_entity_count(&f->world) == 20);
    CHECK(matches(e, node, COLOR, 12));
}

static void check_full_reparent(void)
{
    enum { CAP = ZPE_MAX_NODES };
    static zwe_entity entities[CAP], staging[CAP];
    static zwe_change changes[CAP], journal_changes[2 * CAP];
    static zpe_state draft, history[3];
    zwe_journal_entry journal[2];
    zwe_world world;
    zpe_editor e;
    CHECK(zwe_world_init(&world, entities, CAP, staging, changes, CAP,
                         journal_changes, 2 * CAP, journal, 2) == ZWE_OK);
    CHECK(zpe_init(&e, &world, &draft, history, 3) == ZCONTRACT_OK);
    CHECK(zpe_begin(&e) == ZCONTRACT_OK);
    zpe_handle old_parent, new_parent, variant, leaf, root, ignored;
    const double offset[3] = {0};
    CHECK(zpe_create(&e, "Leaf", 0, &leaf) == ZCONTRACT_OK);
    CHECK(zpe_create(&e, "OldParent", 0, &old_parent) == ZCONTRACT_OK);
    CHECK(zpe_create(&e, "NewParent", 0, &new_parent) == ZCONTRACT_OK);
    CHECK(zpe_create(&e, "Variant", old_parent, &variant) == ZCONTRACT_OK);
    CHECK(zpe_add_child(&e, old_parent, leaf, offset) == ZCONTRACT_OK);
    CHECK(zpe_add_child(&e, new_parent, leaf, offset) == ZCONTRACT_OK);
    for (uint32_t i = 1; i < CAP / 2; ++i)
        CHECK(zpe_instantiate(&e, old_parent, offset, &ignored) == ZCONTRACT_OK);
    CHECK(zpe_instantiate(&e, variant, offset, &root) == ZCONTRACT_OK);
    CHECK(zpe_commit(&e) == ZCONTRACT_OK);
    CHECK(zwe_world_entity_count(&world) == CAP);
    zpe_handle original, replacement;
    CHECK(zpe_child(&e, root, old_parent, 0, &original) == ZCONTRACT_OK);
    CHECK(zpe_begin(&e) == ZCONTRACT_OK);
    CHECK(zpe_set_parent(&e, variant, new_parent) == ZCONTRACT_OK);
    CHECK(zpe_commit(&e) == ZCONTRACT_OK);
    CHECK(zwe_world_entity_count(&world) == CAP);
    CHECK(zpe_child(&e, root, new_parent, 0, &replacement) == ZCONTRACT_OK);
    CHECK(replacement != original);
    zwe_handle entity;
    CHECK(zpe_entity(&e, original, &entity) == ZCONTRACT_STALE_HANDLE);
    CHECK(zpe_undo(&e) == ZCONTRACT_OK);
    CHECK(zpe_entity(&e, original, &entity) == ZCONTRACT_OK);
}

static size_t pack_bad_lib(uint8_t *out, size_t cap, uint32_t count,
                           const uint8_t *rec, uint32_t rec_len, const uint8_t *rec2,
                           uint32_t rec2_len)
{
    uint8_t hdr[4];
    zpfb_writer w, s;
    zpfb_writer_init(&w, hdr, sizeof hdr);
    zpfb_put_u32(&w, count);
    zpfb_writer_init(&s, out, cap);
    CHECK(zpfb_write_record(&s, 0x5a504501u, hdr, sizeof hdr) == ZPFB_OK);
    if (rec)
        CHECK(zpfb_write_record(&s, 0x5a504502u, rec, rec_len) == ZPFB_OK);
    if (rec2)
        CHECK(zpfb_write_record(&s, 0x5a504502u, rec2, rec2_len) == ZPFB_OK);
    return s.len;
}

static size_t build_prefab_payload(uint8_t *buf, size_t cap, uint32_t parent,
                                   const char *name, uint8_t name_len, uint8_t fcount,
                                   uint32_t fk, double fv, uint8_t ccount, uint32_t ctarget,
                                   double coff, bool extra_byte)
{
    zpfb_writer w;
    zpfb_writer_init(&w, buf, cap);
    zpfb_put_u32(&w, parent);
    zpfb_put_u8(&w, name_len);
    zpfb_put_bytes(&w, name, name_len);
    zpfb_put_u8(&w, fcount);
    for (uint8_t i = 0; i < (fcount > ZPE_MAX_FIELDS ? 0 : fcount); ++i) {
        zpfb_put_u32(&w, fk);
        zpfb_put_f64(&w, fv);
    }
    zpfb_put_u8(&w, ccount);
    for (uint8_t i = 0; i < (ccount > ZPE_MAX_CHILDREN ? 0 : ccount); ++i) {
        zpfb_put_u32(&w, ctarget);
        zpfb_put_f64(&w, coff);
        zpfb_put_f64(&w, 0.0);
        zpfb_put_f64(&w, 0.0);
    }
    if (extra_byte)
        zpfb_put_u8(&w, 0xaa);
    return w.len;
}

static void assert_reject_empty(fixture *f, const uint8_t *lib, size_t n, zpe_status expect)
{
    zpe_editor *e = &f->editor;
    reset_fixture(f, TX_CAP);
    CHECK(zpe_begin(e) == ZCONTRACT_OK);
    CHECK(zpe_library_read(e, lib, n) == expect);
    zpe_handle h;
    CHECK(zpe_prefab_at(e, 0, &h) == ZCONTRACT_NOT_FOUND);
}

static void check_codec_rejections(fixture *f)
{
    uint8_t lib[1024], p1[256], p2[256];
    size_t n1, n2, n;
    /* Non-empty draft returns DENIED */
    reset_fixture(f, TX_CAP);
    CHECK(zpe_begin(&f->editor) == ZCONTRACT_OK);
    zpe_handle h;
    CHECK(zpe_create(&f->editor, "A", 0, &h) == ZCONTRACT_OK);
    n = pack_bad_lib(lib, sizeof lib, 0, nullptr, 0, nullptr, 0);
    CHECK(zpe_library_read(&f->editor, lib, n) == ZCONTRACT_DENIED);
    /* Prefab count over maximum */
    n = pack_bad_lib(lib, sizeof lib, ZPE_MAX_PREFABS + 1, nullptr, 0, nullptr, 0);
    assert_reject_empty(f, lib, n, ZCONTRACT_CAPACITY);
    /* Field count over maximum */
    n1 = build_prefab_payload(p1, sizeof p1, UINT32_MAX, "A", 1, ZPE_MAX_FIELDS + 1, 1, 1.0, 0, 0, 0, false);
    n = pack_bad_lib(lib, sizeof lib, 1, p1, (uint32_t)n1, nullptr, 0);
    assert_reject_empty(f, lib, n, ZCONTRACT_CORRUPT);
    /* Zero / NaN field */
    n1 = build_prefab_payload(p1, sizeof p1, UINT32_MAX, "A", 1, 1, 0, 1.0, 0, 0, 0, false);
    n = pack_bad_lib(lib, sizeof lib, 1, p1, (uint32_t)n1, nullptr, 0);
    assert_reject_empty(f, lib, n, ZCONTRACT_CORRUPT);
    n1 = build_prefab_payload(p1, sizeof p1, UINT32_MAX, "A", 1, 1, 1, NAN, 0, 0, 0, false);
    n = pack_bad_lib(lib, sizeof lib, 1, p1, (uint32_t)n1, nullptr, 0);
    assert_reject_empty(f, lib, n, ZCONTRACT_CORRUPT);
    /* Too many children, bad link target, NaN offset */
    n1 = build_prefab_payload(p1, sizeof p1, UINT32_MAX, "A", 1, 0, 0, 0, ZPE_MAX_CHILDREN + 1, 0, 0, false);
    n = pack_bad_lib(lib, sizeof lib, 1, p1, (uint32_t)n1, nullptr, 0);
    assert_reject_empty(f, lib, n, ZCONTRACT_CORRUPT);
    n1 = build_prefab_payload(p1, sizeof p1, UINT32_MAX, "A", 1, 0, 0, 0, 1, 5, 0, false);
    n = pack_bad_lib(lib, sizeof lib, 1, p1, (uint32_t)n1, nullptr, 0);
    assert_reject_empty(f, lib, n, ZCONTRACT_CORRUPT);
    n1 = build_prefab_payload(p1, sizeof p1, UINT32_MAX, "A", 1, 0, 0, 0, 1, 0, NAN, false);
    n = pack_bad_lib(lib, sizeof lib, 1, p1, (uint32_t)n1, nullptr, 0);
    assert_reject_empty(f, lib, n, ZCONTRACT_CORRUPT);
    /* Parent out of range, embedded NUL name, trailing byte */
    n1 = build_prefab_payload(p1, sizeof p1, 3, "A", 1, 0, 0, 0, 0, 0, 0, false);
    n = pack_bad_lib(lib, sizeof lib, 1, p1, (uint32_t)n1, nullptr, 0);
    assert_reject_empty(f, lib, n, ZCONTRACT_CORRUPT);
    n1 = build_prefab_payload(p1, sizeof p1, UINT32_MAX, "A\0B", 3, 0, 0, 0, 0, 0, 0, false);
    n = pack_bad_lib(lib, sizeof lib, 1, p1, (uint32_t)n1, nullptr, 0);
    assert_reject_empty(f, lib, n, ZCONTRACT_CORRUPT);
    n1 = build_prefab_payload(p1, sizeof p1, UINT32_MAX, "A", 1, 0, 0, 0, 0, 0, 0, true);
    n = pack_bad_lib(lib, sizeof lib, 1, p1, (uint32_t)n1, nullptr, 0);
    assert_reject_empty(f, lib, n, ZCONTRACT_CORRUPT);
    /* Cyclic library resets draft prefab_count to 0 */
    n1 = build_prefab_payload(p1, sizeof p1, 1, "A", 1, 0, 0, 0, 0, 0, 0, false);
    n2 = build_prefab_payload(p2, sizeof p2, 0, "B", 1, 0, 0, 0, 0, 0, 0, false);
    n = pack_bad_lib(lib, sizeof lib, 2, p1, (uint32_t)n1, p2, (uint32_t)n2);
    assert_reject_empty(f, lib, n, ZPE_CYCLE);
}

int main(void)
{
    static fixture first, second;
    const uint64_t golden = UINT64_C(0x52ca426273c016af);
    uint64_t digest = dining_digest(&first);
    CHECK(digest == golden);
    check_history(&first);
    check_scene(&first);
    check_codec(&first, &second);
    check_codec_rejections(&first);
    check_bounds(&first);
    check_structural_propagation(&first);
    check_full_reparent();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
