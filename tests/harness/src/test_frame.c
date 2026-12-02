/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zcl_frame and the reply's scratch frame: a zeroed frame is valid, blocks
 * are aligned and keep their bytes across chunks, a large block wastes
 * nothing, strndup terminates, grow copies, an injected fault fails exactly
 * the allocation it names, free cleanses before release, and a reply's
 * scratch is gone after zcl_command_reply_free. */

#include "test/test_core.h"

#include "base/frame.h"
#include "base/safe_alloc.h"
#include "kernel/command_registry.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t g_cleanse_calls, g_cleanse_bytes;
static bool g_cleanse_saw_pattern;

/* Stands in for memory_cleanse: proves the frame hands it every byte that
 * was given out, before the chunk is released. */
static void fr_cleanse_count(void *ptr, size_t len)
{
    const unsigned char *p = ptr;
    g_cleanse_calls++;
    g_cleanse_bytes += len;
    for (size_t i = 0; i < len; i++)
        g_cleanse_saw_pattern = g_cleanse_saw_pattern || p[i] == 0xA5;
    memset(ptr, 0, len);
}

/* What a frame hands out: validity, alignment, persistence, large blocks,
 * zeroing, strndup and grow. */
static int fr_block_cases(void)
{
    int failures = 0;
    TEST("frame: a zeroed frame is valid and frees to empty") {
        struct zcl_frame f = {0};
        unsigned char *p = zcl_frame_calloc(&f, 8, 4, "frame_zero");
        ASSERT(p != NULL);
        for (int i = 0; i < 32; i++)
            ASSERT(p[i] == 0);
        ASSERT_EQ(f.nchunks, (size_t)1);
        ASSERT_EQ(f.total, (uint64_t)32);
        zcl_frame_free(&f);
        ASSERT(f.chunks == NULL && f.nchunks == 0 && f.total == 0);
        zcl_frame_free(&f);
        PASS();
    }
    TEST("frame: blocks are max-aligned and keep their bytes across chunks") {
        struct zcl_frame f = {0};
        unsigned char *blocks[200];
        f.chunk = 64;
        for (int i = 0; i < 200; i++) {
            size_t size = (size_t)(i * 7) % 53 + 1;
            blocks[i] = zcl_frame_alloc(&f, size, "frame_many");
            ASSERT(blocks[i] != NULL);
            ASSERT(((uintptr_t)blocks[i] & (_Alignof(max_align_t) - 1)) == 0);
            memset(blocks[i], (unsigned char)i, size);
        }
        for (int i = 0; i < 200; i++)
            for (size_t j = 0; j < (size_t)(i * 7) % 53 + 1; j++)
                ASSERT(blocks[i][j] == (unsigned char)i);
        /* Every chunk is full enough to have been worth opening: no chunk
         * smaller than the chunk size, and never more chunks than blocks. */
        ASSERT(f.nchunks <= 200);
        ASSERT(f.nchunks * 64 >= f.total);
        ASSERT(f.total > 64 * 20);
        zcl_frame_free(&f);
        PASS();
    }
    TEST("frame: a block larger than the chunk opens a chunk of its own") {
        struct zcl_frame f = {0};
        void *big, *small;
        f.chunk = 64;
        big = zcl_frame_alloc(&f, 10000, "frame_big");
        small = zcl_frame_alloc(&f, 16, "frame_small");
        ASSERT(big != NULL && small != NULL);
        ASSERT_EQ(f.nchunks, (size_t)2);
        ASSERT_EQ(f.total, (uint64_t)10016);
        zcl_frame_free(&f);
        PASS();
    }
    TEST("frame: calloc is zero after written blocks in the same chunk") {
        struct zcl_frame f = {0};
        unsigned char *a = zcl_frame_alloc(&f, 40, "frame_mix");
        unsigned char *b;
        ASSERT(a != NULL);
        memset(a, 0xFF, 40);
        b = zcl_frame_calloc(&f, 3, 16, "frame_mix");
        ASSERT(b != NULL);
        ASSERT_EQ(f.nchunks, (size_t)1);
        for (int i = 0; i < 48; i++)
            ASSERT(b[i] == 0);
        zcl_frame_free(&f);
        PASS();
    }
    TEST("frame: strndup copies at most max bytes and always terminates") {
        struct zcl_frame f = {0};
        char *a = zcl_frame_strndup(&f, "abcdef", 3, "frame_dup");
        char *b = zcl_frame_strndup(&f, "abcdef", 10, "frame_dup");
        char *e = zcl_frame_strndup(&f, "", 5, "frame_dup");
        ASSERT(a != NULL && b != NULL && e != NULL);
        ASSERT_STR_EQ(a, "abc");
        ASSERT_STR_EQ(b, "abcdef");
        ASSERT_STR_EQ(e, "");
        ASSERT(zcl_frame_strndup(&f, NULL, 5, "frame_dup") == NULL);
        ASSERT(zcl_frame_calloc(&f, 0, 8, "frame_dup") != NULL);
        ASSERT(zcl_frame_calloc(&f, SIZE_MAX, SIZE_MAX, "frame_dup") == NULL);
        zcl_frame_free(&f);
        PASS();
    }
    TEST("frame: grow copies the old bytes and refuses to shrink") {
        struct zcl_frame f = {0};
        unsigned char *a, *b;
        f.chunk = 64;
        a = zcl_frame_alloc(&f, 16, "frame_grow");
        ASSERT(a != NULL);
        memset(a, 0xAA, 16);
        b = zcl_frame_grow(&f, a, 16, 80, "frame_grow");
        ASSERT(b != NULL);
        for (int i = 0; i < 16; i++)
            ASSERT(a[i] == 0xAA && b[i] == 0xAA);
        ASSERT(zcl_frame_grow(&f, a, 16, 8, "frame_grow") == NULL);
        ASSERT(zcl_frame_grow(&f, NULL, 0, 8, "frame_grow") != NULL);
        zcl_frame_free(&f);
        PASS();
    }
_test_next:;
    return failures;
}

/* How a frame lets go: one injected fault, cleansing before release, and
 * the reply's own release path. */
static int fr_release_cases(void)
{
    int failures = 0;
    TEST("frame: an injected fault fails exactly the allocation it names") {
        struct zcl_frame f = {0};
        void *p, *q;
        uint64_t before = zcl_alloc_failure_count();
        zcl_alloc_fault_fail_next("frame_probe");
        p = zcl_frame_calloc(&f, 1, 16, "frame_probe");
        ASSERT(p == NULL);
        ASSERT_EQ(zcl_alloc_failure_count(), before + 1);
        ASSERT(f.nchunks == 0);
        q = zcl_frame_calloc(&f, 1, 16, "frame_probe");
        ASSERT(q != NULL);
        ASSERT_EQ(f.nchunks, (size_t)1);
        zcl_alloc_fault_clear();
        zcl_frame_free(&f);
        PASS();
    }
    TEST("frame: free cleanses every byte handed out before release") {
        struct zcl_frame f = {0};
        unsigned char *p = zcl_frame_alloc(&f, 100, "frame_wipe");
        ASSERT(p != NULL);
        memset(p, 0xA5, 100);
        g_cleanse_calls = g_cleanse_bytes = 0;
        g_cleanse_saw_pattern = false;
        zcl_frame_set_cleanse(fr_cleanse_count);
        zcl_frame_free(&f);
        zcl_frame_set_cleanse(NULL);
        ASSERT_EQ(g_cleanse_calls, (size_t)1);
        ASSERT_EQ(g_cleanse_bytes, (size_t)112);
        ASSERT(g_cleanse_saw_pattern);
        PASS();
    }
    TEST("reply: scratch allocated through the reply is released by reply_free") {
        struct zcl_command_reply r, sub;
        unsigned char *p;
        zcl_command_reply_init(&r, "zcl.frame_probe.v1");
        p = zcl_reply_alloc(&r, 64, "frame_reply");
        ASSERT(p != NULL);
        for (int i = 0; i < 64; i++)
            ASSERT(p[i] == 0);
        ASSERT_EQ(r.scratch.nchunks, (size_t)1);
        ASSERT(zcl_reply_alloc(NULL, 8, "frame_reply") == NULL);
        zcl_alloc_fault_fail_next("frame_reply");
        ASSERT(zcl_reply_alloc(&r, 8, "frame_reply") == NULL);
        zcl_alloc_fault_clear();
        /* A sub-call's reply owns its own scratch; freeing it leaves the caller's. */
        zcl_command_reply_init(&sub, "zcl.frame_probe.v1");
        ASSERT(zcl_reply_alloc(&sub, 128, "frame_reply") != NULL);
        zcl_command_reply_free(&sub);
        ASSERT(sub.scratch.chunks == NULL);
        ASSERT_EQ(r.scratch.nchunks, (size_t)1);
        zcl_command_reply_free(&r);
        ASSERT(r.scratch.chunks == NULL && r.scratch.total == 0);
        PASS();
    }
_test_next:;
    return failures;
}

int test_frame(void)
{
    int failures = fr_block_cases() + fr_release_cases();
    if (failures == 0)
        printf("test_frame: all passed\n");
    else
        printf("test_frame: %d FAILED\n", failures);
    return failures;
}
