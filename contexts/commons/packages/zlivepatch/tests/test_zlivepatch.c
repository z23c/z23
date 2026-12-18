/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zlivepatch/zlivepatch.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
enum { SLOTS = 6, KEY_A = 10, KEY_B = 20 };
typedef struct {
    zlp_world world;
    zlp_slot slots[SLOTS];
    zlp_txn txn;
    zlp_staged items[3];
    unsigned calls;
} fixture;
typedef struct {
    unsigned migrations;
    unsigned validations;
    bool fail;
    bool oversize;
} hook_state;
static bool accept(const zlp_view *view, void *context)
{
    unsigned *calls = context;
    assert(view->data || !view->size);
    ++*calls;
    return true;
}
static bool reject(const zlp_view *view, void *context)
{
    unsigned *calls = context;
    assert(view);
    ++*calls;
    return false;
}
static void setup(fixture *f)
{
    memset(f, 0, sizeof *f);
    assert(zlp_init(&f->world, f->slots, SLOTS));
}
static zlp_candidate plain(fixture *f, uint64_t key, uint32_t schema,
                           const void *data, size_t size)
{
    return (zlp_candidate){.key = key, .content_hash = zlp_digest(data, size),
                           .content = data, .size = size, .schema = schema,
                           .validate = accept, .context = &f->calls};
}
static zlp_result run(fixture *f, const zlp_candidate *items, size_t count)
{
    zlp_result result = zlp_begin(&f->txn, &f->world, f->items, 3);
    for (size_t i = 0; result == ZLP_OK && i < count; ++i)
        result = zlp_stage(&f->txn, &items[i]);
    return result == ZLP_OK ? zlp_commit(&f->txn) : result;
}
static void install(fixture *f, uint64_t key, const void *data, size_t size)
{
    zlp_candidate item = plain(f, key, 1, data, size);
    assert(run(f, &item, 1) == ZLP_OK);
}
static void assert_same_world(fixture *f, const zlp_world *world,
                              const zlp_slot *slots)
{
    assert(memcmp(&f->world, world, sizeof *world) == 0);
    assert(memcmp(f->slots, slots, sizeof f->slots) == 0);
}
static zlp_world save_world(fixture *f, zlp_slot slots[SLOTS])
{
    memcpy(slots, f->slots, sizeof f->slots);
    return f->world;
}
static void digest_known_answers(void)
{
    static const unsigned char hello[] = "hello";
    static const unsigned char binary[] = {0, 1, 0, 255};
    assert(zlp_digest(hello, 5) == UINT64_C(0xa430d84680aabd0b));
    assert(zlp_digest(NULL, 0) == UINT64_C(14695981039346656037));
    assert(zlp_digest(NULL, 1) == 0);
    assert(zlp_digest(binary, sizeof binary) ==
           zlp_digest(binary, sizeof binary));
    assert(zlp_digest(binary, sizeof binary) != zlp_digest(hello, 5));
}
static void multi_asset_commit(void)
{
    fixture f;
    const unsigned char a0[] = {1, 2}, b0[] = {3, 4};
    const unsigned char a1[] = {5, 6, 7}, b1[] = {8};
    setup(&f);
    zlp_candidate initial[] = {plain(&f, KEY_A, 1, a0, 2),
                               plain(&f, KEY_B, 1, b0, 2)};
    assert(run(&f, initial, 2) == ZLP_OK);
    zlp_handle old_a = zlp_active(&f.world, KEY_A);
    zlp_handle old_b = zlp_active(&f.world, KEY_B);
    assert(old_a && old_b && old_a != old_b && f.world.frame == 1);
    zlp_candidate next[] = {plain(&f, KEY_A, 1, a1, 3),
                            plain(&f, KEY_B, 1, b1, 1)};
    assert(run(&f, next, 2) == ZLP_OK);
    zlp_view a, b;
    assert(f.world.frame == 2);
    assert(zlp_get(&f.world, zlp_active(&f.world, KEY_A), &a));
    assert(zlp_get(&f.world, zlp_active(&f.world, KEY_B), &b));
    assert(a.handle == f.items[0].view.handle);
    assert(b.handle == f.items[1].view.handle);
    assert(a.handle != old_a && b.handle != old_b);
    assert(a.size == 3 && b.size == 1);
    assert(memcmp(a.data, a1, 3) == 0 && memcmp(b.data, b1, 1) == 0);
    assert(!zlp_get(&f.world, old_a, &a));
    assert(!zlp_get(&f.world, old_b, &b));
}
static void failed_validator_rollback(void)
{
    fixture f;
    unsigned char a[] = {1, 2}, b[] = {3, 4};
    const unsigned char next_a[] = {9, 9}, next_b[] = {8, 8};
    setup(&f);
    zlp_candidate initial[] = {plain(&f, KEY_A, 1, a, 2),
                               plain(&f, KEY_B, 1, b, 2)};
    assert(run(&f, initial, 2) == ZLP_OK);
    zlp_handle old_a = zlp_active(&f.world, KEY_A);
    zlp_handle old_b = zlp_active(&f.world, KEY_B);
    assert(zlp_begin(&f.txn, &f.world, f.items, 3) == ZLP_OK);
    zlp_candidate one = plain(&f, KEY_A, 1, next_a, 2);
    zlp_candidate two = plain(&f, KEY_B, 1, next_b, 2);
    two.validate = reject;
    assert(zlp_stage(&f.txn, &one) == ZLP_OK);
    assert(zlp_stage(&f.txn, &two) == ZLP_OK);
    zlp_slot before_slots[SLOTS];
    zlp_world before = save_world(&f, before_slots);
    unsigned char a_before[2], b_before[2];
    memcpy(a_before, a, 2);
    memcpy(b_before, b, 2);
    unsigned calls = f.calls;
    assert(zlp_commit(&f.txn) == ZLP_VALIDATION);
    assert(f.calls == calls + 2);
    assert(f.txn.state == ZLP_TXN_FAILED && f.txn.result == ZLP_VALIDATION);
    assert_same_world(&f, &before, before_slots);
    assert(memcmp(a, a_before, 2) == 0 && memcmp(b, b_before, 2) == 0);
    assert(zlp_active(&f.world, KEY_A) == old_a);
    assert(zlp_active(&f.world, KEY_B) == old_b);
    assert(zlp_commit(&f.txn) == ZLP_STATE);
    assert_same_world(&f, &before, before_slots);
    assert(zlp_abort(&f.txn) == ZLP_OK);
}
static void pinned_old_revision(void)
{
    fixture f;
    const unsigned char old_bytes[] = {1, 3, 5}, new_bytes[] = {2, 4};
    setup(&f);
    install(&f, KEY_A, old_bytes, 3);
    zlp_handle old = zlp_active(&f.world, KEY_A);
    assert(zlp_pin(&f.world, old) && zlp_pin(&f.world, old));
    install(&f, KEY_A, new_bytes, 2);
    zlp_handle current = zlp_active(&f.world, KEY_A);
    zlp_view view;
    assert(current != old);
    assert(zlp_get(&f.world, old, &view));
    assert(view.size == 3 && memcmp(view.data, old_bytes, 3) == 0);
    assert(!zlp_pin(&f.world, old));
    assert(zlp_get(&f.world, current, &view));
    assert(view.size == 2 && memcmp(view.data, new_bytes, 2) == 0);
    assert(zlp_unpin(&f.world, old));
    assert(zlp_get(&f.world, old, &view));
    assert(zlp_unpin(&f.world, old));
    assert(!zlp_get(&f.world, old, &view));
    assert(!zlp_unpin(&f.world, old));
    assert(f.slots[(uint32_t)old - 1].state == ZLP_SLOT_EMPTY);
    const unsigned char other = 7;
    install(&f, KEY_B, &other, 1);
    zlp_handle reused = zlp_active(&f.world, KEY_B);
    assert((uint32_t)reused == (uint32_t)old && reused != old);
    assert(!zlp_get(&f.world, old, &view));
}
static void stale_handles_and_pin_limits(void)
{
    fixture f;
    const unsigned char before[] = {1}, after[] = {2};
    setup(&f);
    install(&f, KEY_A, before, 1);
    zlp_handle old = zlp_active(&f.world, KEY_A);
    install(&f, KEY_A, after, 1);
    zlp_handle current = zlp_active(&f.world, KEY_A);
    zlp_view view;
    assert(current != old && !zlp_get(&f.world, old, &view));
    assert(!zlp_pin(&f.world, old) && !zlp_unpin(&f.world, old));
    assert(!zlp_get(&f.world, current ^ (UINT64_C(9) << 32), &view));
    assert(!zlp_get(&f.world, 0, &view));
    assert(!zlp_get(&f.world, UINT32_MAX, &view));
    size_t index = (uint32_t)current - 1;
    f.slots[index].pins = UINT32_MAX;
    assert(!zlp_pin(&f.world, current));
    assert(f.slots[index].pins == UINT32_MAX);
    f.slots[index].pins = 0;
    assert(!zlp_unpin(&f.world, current));
    assert(zlp_pin(&f.world, current) && zlp_unpin(&f.world, current));
    assert(!zlp_get(&f.world, current, (zlp_view *)&f.slots[index]));
    assert(!zlp_pin(NULL, current) && !zlp_unpin(NULL, current));
    assert(!zlp_active(NULL, KEY_A) && !zlp_active(&f.world, 0));
}
static bool migrate_append(const zlp_view *old, const void *input,
                           size_t input_size, uint32_t schema, void *output,
                           size_t capacity, size_t *written, void *context)
{
    hook_state *state = context;
    unsigned char *bytes = output;
    ++state->migrations;
    bytes[0] = 99;
    if (state->fail)
        return false;
    if (state->oversize) {
        *written = capacity + 1;
        return true;
    }
    if (!old || old->schema != 1 || schema != 2 || old->size != 2 ||
        input_size != 1 || capacity < 3)
        return false;
    memcpy(bytes, old->data, 2);
    bytes[2] = *(const unsigned char *)input;
    *written = 3;
    return true;
}
static bool validate_migrated(const zlp_view *view, void *context)
{
    hook_state *state = context;
    const unsigned char expected[] = {1, 2, 3};
    ++state->validations;
    return view->schema == 2 && view->size == 3 &&
           memcmp(view->data, expected, 3) == 0;
}
static zlp_candidate migrated(hook_state *state, const void *input,
                              void *output, const void *final, size_t size)
{
    return (zlp_candidate){.key = KEY_A, .content_hash = zlp_digest(final, size),
                           .content = input, .size = 1, .schema = 2,
                           .output = output, .output_capacity = 3,
                           .validate = validate_migrated,
                           .migrate = migrate_append, .context = state};
}
static void migration_and_content_checks(void)
{
    fixture f;
    unsigned char original[] = {1, 2}, output[3] = {0};
    const unsigned char input[] = {3}, expected[] = {1, 2, 3};
    hook_state state = {0};
    setup(&f);
    install(&f, KEY_A, original, 2);
    zlp_candidate item = migrated(&state, input, output, expected, 3);
    assert(run(&f, &item, 1) == ZLP_OK);
    zlp_view view;
    assert(state.migrations == 1 && state.validations == 1);
    assert(zlp_get(&f.world, zlp_active(&f.world, KEY_A), &view));
    assert(view.schema == 2 && memcmp(view.data, expected, 3) == 0);
    assert(original[0] == 1 && original[1] == 2);
    fixture bad;
    setup(&bad);
    install(&bad, KEY_A, original, 2);
    zlp_slot before_slots[SLOTS];
    zlp_world before = save_world(&bad, before_slots);
    item = plain(&bad, KEY_A, 2, expected, 3);
    assert(run(&bad, &item, 1) == ZLP_SCHEMA);
    assert_same_world(&bad, &before, before_slots);
    item = plain(&bad, KEY_A, 1, expected, 3);
    item.content_hash ^= 1;
    assert(run(&bad, &item, 1) == ZLP_HASH);
    assert_same_world(&bad, &before, before_slots);
    state.fail = true;
    item = migrated(&state, input, output, expected, 3);
    assert(run(&bad, &item, 1) == ZLP_MIGRATION);
    assert_same_world(&bad, &before, before_slots);
    state.fail = false;
    state.oversize = true;
    item = migrated(&state, input, output, expected, 3);
    assert(run(&bad, &item, 1) == ZLP_MIGRATION);
    assert_same_world(&bad, &before, before_slots);
}
static void expect_stage_result(fixture *f, const zlp_candidate *item,
                               zlp_result expected)
{
    assert(zlp_begin(&f->txn, &f->world, f->items, 3) == ZLP_OK);
    assert(zlp_stage(&f->txn, item) == expected);
    assert(zlp_abort(&f->txn) == ZLP_OK);
}
static void argument_and_alias_guards(void)
{
    fixture f;
    const unsigned char byte = 1;
    setup(&f);
    assert(!zlp_init(NULL, f.slots, SLOTS));
    assert(!zlp_init(&f.world, NULL, SLOTS));
    assert(!zlp_init(&f.world, f.slots, 0));
    assert(!zlp_init(&f.world, f.slots, SIZE_MAX / sizeof(zlp_slot) + 1));
    union { zlp_world world; zlp_slot slots[2]; } alias;
    assert(!zlp_init(&alias.world, alias.slots, 2));
    assert(zlp_begin(NULL, &f.world, f.items, 3) == ZLP_ARGUMENT);
    assert(zlp_begin(&f.txn, &f.world, NULL, 3) == ZLP_ARGUMENT);
    assert(zlp_begin(&f.txn, &f.world, f.items, 0) == ZLP_ARGUMENT);
    assert(zlp_begin(&f.txn, &f.world, f.items,
                     SIZE_MAX / sizeof(zlp_staged) + 1) == ZLP_ARGUMENT);
    assert(zlp_begin(&f.txn, &f.world, (zlp_staged *)f.slots, 1) == ZLP_ALIAS);
    expect_stage_result(&f, NULL, ZLP_ARGUMENT);
    zlp_candidate item = plain(&f, KEY_A, 1, &byte, 1);
    item.key = 0;
    expect_stage_result(&f, &item, ZLP_ARGUMENT);
    item = plain(&f, KEY_A, 0, &byte, 1);
    expect_stage_result(&f, &item, ZLP_ARGUMENT);
    item = plain(&f, KEY_A, 1, NULL, 1);
    expect_stage_result(&f, &item, ZLP_ARGUMENT);
    item = plain(&f, KEY_A, 1, &byte, 1);
    item.validate = NULL;
    expect_stage_result(&f, &item, ZLP_ARGUMENT);
    item = plain(&f, KEY_A, 1, &byte, 1);
    assert(zlp_begin(&f.txn, &f.world, f.items, 3) == ZLP_OK);
    assert(zlp_stage(&f.txn, &item) == ZLP_OK);
    assert(zlp_stage(&f.txn, &item) == ZLP_DUPLICATE);
    assert(zlp_abort(&f.txn) == ZLP_OK);
    install(&f, KEY_A, &byte, 1);
    hook_state state = {0};
    const unsigned char expected[] = {1, 2, 3};
    item = migrated(&state, &byte, (void *)&byte, expected, 3);
    expect_stage_result(&f, &item, ZLP_ALIAS);
    item = migrated(&state, &byte, (void *)f.world.slots[0].data, expected, 3);
    expect_stage_result(&f, &item, ZLP_ALIAS);
    unsigned char buffer[4] = {0};
    item = migrated(&state, buffer + 3, buffer, expected, 3);
    expect_stage_result(&f, &item, ZLP_OK);
    item.content = buffer + 2;
    expect_stage_result(&f, &item, ZLP_ALIAS);
    item.size = 0;
    expect_stage_result(&f, &item, ZLP_OK);
    item.size = SIZE_MAX;
    expect_stage_result(&f, &item, ZLP_ALIAS);
    item.size = 1;
    item.content = buffer + 3;
    item.output_capacity = SIZE_MAX;
    expect_stage_result(&f, &item, ZLP_ALIAS);
    assert(zlp_stage(NULL, &item) == ZLP_STATE);
    assert(zlp_commit(NULL) == ZLP_STATE && zlp_abort(NULL) == ZLP_ARGUMENT);
}
static void counter_overflow_guards(void)
{
    fixture f;
    const unsigned char before_bytes = 1, after_bytes = 2;
    setup(&f);
    install(&f, KEY_A, &before_bytes, 1);
    f.slots[0].generation = UINT32_MAX;
    zlp_candidate item = plain(&f, KEY_A, 1, &after_bytes, 1);
    assert(zlp_begin(&f.txn, &f.world, f.items, 3) == ZLP_OK);
    assert(zlp_stage(&f.txn, &item) == ZLP_OK);
    zlp_slot before_slots[SLOTS];
    zlp_world before = save_world(&f, before_slots);
    assert(zlp_commit(&f.txn) == ZLP_OVERFLOW);
    assert_same_world(&f, &before, before_slots);
    setup(&f);
    install(&f, KEY_A, &before_bytes, 1);
    f.world.frame = UINT64_MAX;
    item = plain(&f, KEY_A, 1, &after_bytes, 1);
    assert(zlp_begin(&f.txn, &f.world, f.items, 3) == ZLP_OK);
    assert(zlp_stage(&f.txn, &item) == ZLP_OK);
    before = save_world(&f, before_slots);
    assert(zlp_commit(&f.txn) == ZLP_OVERFLOW);
    assert_same_world(&f, &before, before_slots);
}
int main(void)
{
    digest_known_answers();
    multi_asset_commit();
    failed_validator_rollback();
    pinned_old_revision();
    stale_handles_and_pin_limits();
    migration_and_content_checks();
    argument_and_alias_guards();
    counter_overflow_guards();
    printf("%016" PRIx64 "\n", zlp_digest("hello", 5));
    return 0;
}
