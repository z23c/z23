/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Unit and RPC tests for fleet board 8..64 hex prefix lookup. */

#include "test/test_core.h"
#include "test/fleet_board_two_node_fixture.h"
#include "base/safe_alloc.h"
#include "json/json.h"
#include "models/fleet_board_post.h"
#include "util/fleet_role_check.h"
#include "../../../engine/composition/src/boot_fleet_board_rpc_internal.h"

#include <ctype.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fbp_make_post(struct fleet_board_post *post,
                          const uint8_t key[32], unsigned idx)
{
    char text[64];
    snprintf(text, sizeof(text), "prefix-case-%u", idx);
    fb_test_compose(post, FLEET_BOARD_KIND_NOTE, "prefix-bot", text, 1000, 3600);
    fb_test_scope(post, FLEET_BOARD_SCOPE_PUBLIC, "contrib");
    memcpy(post->host_pubkey, key, 32);
}

static bool fbp_dispatch_show(struct node_db *db, const char *id_text,
                              struct json_value *out)
{
    struct json_value params, in;
    json_init(&params);
    json_init(&in);
    json_set_array(&params);
    json_set_object(&in);
    bool ok = json_push_kv_str(&in, "op", "show") &&
              json_push_kv_str(&in, "id", id_text) &&
              json_push_back(&params, &in);
    if (ok)
        fb_test_board_dispatch_at(db, &params, out, 1000);
    json_free(&in);
    json_free(&params);
    return ok;
}

static void fbp_uppercase_copy(char *dst, size_t cap, const char *src, size_t n)
{
    if (n >= cap)
        n = cap - 1;
    for (size_t i = 0; i < n; i++)
        dst[i] = (char)toupper((unsigned char)src[i]);
    dst[n] = '\0';
}

/* Birthday search for two distinct valid posts sharing the same 32-bit
 * (8-hex-character) id prefix. Runs in ~0.1s using unsigned id hashing, then
 * signs only the two winning posts. */
static bool fbp_find_prefix_collision(const uint8_t key[32],
                                      unsigned *idx_a, unsigned *idx_b)
{
    const uint32_t slots = 1u << 18;
    const uint32_t mask = slots - 1u;
    uint32_t *keys = zcl_calloc(slots, sizeof(uint32_t), "fbp_keys");
    uint32_t *vals = zcl_calloc(slots, sizeof(uint32_t), "fbp_vals");
    if (!keys || !vals) {
        free(keys);
        free(vals);
        return false;
    }
    bool found = false;
    struct fleet_board_post post;
    uint8_t id[32];
    for (unsigned i = 1; i <= 400000u && !found; i++) {
        fbp_make_post(&post, key, i);
        if (fleet_board_post_compute_id(&post, id) != FLEET_BOARD_OK)
            break;
        uint32_t pfx = ((uint32_t)id[0] << 24) | ((uint32_t)id[1] << 16) |
                       ((uint32_t)id[2] << 8) | (uint32_t)id[3];
        uint32_t pos = (pfx * 2654435761u) & mask;
        while (vals[pos] != 0) {
            if (keys[pos] == pfx) {
                *idx_a = vals[pos];
                *idx_b = i;
                found = true;
                break;
            }
            pos = (pos + 1u) & mask;
        }
        if (!found) {
            keys[pos] = pfx;
            vals[pos] = i;
        }
    }
    free(keys);
    free(vals);
    return found;
}

static int fbp_test_unique_and_invalid(void)
{
    int failures = 0;
    struct node_db db;
    memset(&db, 0, sizeof(db));
    zcl_fleet_role_checker_install_permissive_for_testing();
    TEST("fleet_board_prefix: exact 64, unique 8/9/12, uppercase, invalid, absent") {
        ASSERT(node_db_open(&db, ":memory:"));
        uint8_t seed[32], key[32];
        fb_test_identity(7, seed, key);
        struct fleet_board_post post;
        fbp_make_post(&post, key, 1);
        ASSERT_EQ(fleet_board_post_sign(&post, seed, key), FLEET_BOARD_OK);
        ASSERT_EQ(db_fleet_board_post_ingest(&db, &post, 1000, NULL),
                  FLEET_BOARD_OK);

        char full[65];
        fleet_board_id_to_hex(post.id, full);
        char p8[9], p9_up[10], p12[13], missing[9];
        memcpy(p8, full, 8);
        p8[8] = '\0';
        fbp_uppercase_copy(p9_up, sizeof(p9_up), full, 9);
        memcpy(p12, full, 12);
        p12[12] = '\0';
        memcpy(missing, full, 8);
        missing[0] = (full[0] == '0') ? '1' : '0';
        missing[8] = '\0';

        struct db_fleet_board_post row;
        size_t cnt = 0;
        ASSERT_EQ(db_fleet_board_post_find_prefix(&db, full, &row, NULL, 0, &cnt),
                  FLEET_BOARD_PREFIX_FOUND);
        ASSERT_EQ(cnt, (size_t)1);
        ASSERT(memcmp(row.post.id, post.id, 32) == 0);

        ASSERT_EQ(db_fleet_board_post_find_prefix(&db, p8, &row, NULL, 0, &cnt),
                  FLEET_BOARD_PREFIX_FOUND);
        ASSERT(memcmp(row.post.id, post.id, 32) == 0);

        ASSERT_EQ(db_fleet_board_post_find_prefix(&db, p9_up, &row, NULL, 0, &cnt),
                  FLEET_BOARD_PREFIX_FOUND);
        ASSERT(memcmp(row.post.id, post.id, 32) == 0);

        ASSERT_EQ(db_fleet_board_post_find_prefix(&db, p12, &row, NULL, 0, &cnt),
                  FLEET_BOARD_PREFIX_FOUND);
        ASSERT(memcmp(row.post.id, post.id, 32) == 0);

        ASSERT_EQ(db_fleet_board_post_find_prefix(&db, missing, &row, NULL, 0, &cnt),
                  FLEET_BOARD_PREFIX_NOT_FOUND);
        ASSERT_EQ(db_fleet_board_post_find_prefix(&db, "1234567", &row, NULL, 0, &cnt),
                  FLEET_BOARD_PREFIX_INVALID);
        ASSERT_EQ(db_fleet_board_post_find_prefix(&db, "zzzzzzzz", &row, NULL, 0, &cnt),
                  FLEET_BOARD_PREFIX_INVALID);

        struct json_value out;
        json_init(&out);
        ASSERT(fbp_dispatch_show(&db, p8, &out));
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "id")), full);
        json_free(&out);

        json_init(&out);
        ASSERT(fbp_dispatch_show(&db, "short", &out));
        ASSERT(!json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "code")), "BAD_ID");
        json_free(&out);

        PASS();
    }
_test_next:;
    node_db_close(&db);
    return failures;
}

static int fbp_test_ambiguous_and_corrupt(void)
{
    int failures = 0;
    struct node_db db;
    memset(&db, 0, sizeof(db));
    zcl_fleet_role_checker_install_permissive_for_testing();
    TEST("fleet_board_prefix: ambiguous prefix returns matches; corrupt fails closed") {
        ASSERT(node_db_open(&db, ":memory:"));
        uint8_t seed[32], key[32];
        fb_test_identity(9, seed, key);

        unsigned idx_a = 0, idx_b = 0;
        ASSERT(fbp_find_prefix_collision(key, &idx_a, &idx_b));

        struct fleet_board_post a, b;
        fbp_make_post(&a, key, idx_a);
        fbp_make_post(&b, key, idx_b);
        ASSERT_EQ(fleet_board_post_sign(&a, seed, key), FLEET_BOARD_OK);
        ASSERT_EQ(fleet_board_post_sign(&b, seed, key), FLEET_BOARD_OK);
        ASSERT(memcmp(a.id, b.id, 4) == 0);
        ASSERT(memcmp(a.id, b.id, 32) != 0);
        ASSERT_EQ(db_fleet_board_post_ingest(&db, &a, 1000, NULL), FLEET_BOARD_OK);
        ASSERT_EQ(db_fleet_board_post_ingest(&db, &b, 1000, NULL), FLEET_BOARD_OK);

        char hex_a[65], p8[9];
        fleet_board_id_to_hex(a.id, hex_a);
        memcpy(p8, hex_a, 8);
        p8[8] = '\0';

        struct db_fleet_board_post row;
        uint8_t matches[5][32];
        size_t cnt = 0;
        ASSERT_EQ(db_fleet_board_post_find_prefix(&db, p8, &row, matches, 5, &cnt),
                  FLEET_BOARD_PREFIX_AMBIGUOUS);
        ASSERT_EQ(cnt, (size_t)2);

        struct json_value out;
        json_init(&out);
        ASSERT(fbp_dispatch_show(&db, p8, &out));
        ASSERT(!json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "code")), "AMBIGUOUS_ID");
        const struct json_value *arr = json_get(&out, "matches");
        ASSERT(arr && arr->type == JSON_ARR && arr->num_children == 2);
        json_free(&out);

        /* Corrupt stored text: prefix lookup must fail closed as UNREADABLE. */
        ASSERT_EQ(sqlite3_exec(db.db,
                               "UPDATE fleet_board_posts SET text='tampered'",
                               NULL, NULL, NULL),
                  SQLITE_OK);
        ASSERT_EQ(db_fleet_board_post_find_prefix(&db, p8, &row, matches, 5, &cnt),
                  FLEET_BOARD_PREFIX_UNREADABLE);
        PASS();
    }
_test_next:;
    node_db_close(&db);
    return failures;
}

int test_fleet_board_prefix(void)
{
    int failures = 0;
    failures += fbp_test_unique_and_invalid();
    failures += fbp_test_ambiguous_and_corrupt();
    return failures;
}
