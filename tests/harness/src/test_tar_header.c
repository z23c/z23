/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Exercise the bounded ustar codec with hostile headers and reproducible input. */
#include "test/test_core.h"
#include "util/tar_header.h"
#include <stdint.h>
#include <string.h>

static void tar_fixture(zcl_tar_entry_t *entry, const char *path)
{
    memset(entry, 0, sizeof(*entry));
    entry->path_len = strlen(path);
    memcpy(entry->path, path, entry->path_len + 1);
    entry->type = ZCL_TAR_TYPE_FILE;
    entry->mode = 0644;
    entry->size = 513;
    entry->mtime = 123456789;
}

static void tar_rechecksum(uint8_t block[512])
{
    uint32_t sum = zcl_tar_checksum(block);
    for (size_t i = 154; i > 148;) {
        block[--i] = (uint8_t)('0' + (sum & 7));
        sum >>= 3;
    }
    block[154] = 0;
    block[155] = ' ';
}

static int tar_roundtrip(void)
{
    int failures = 0;
    zcl_tar_entry_t entry, out;
    uint8_t block[512], again[512];
    TEST_CASE("tar_header: deterministic regular file and directory headers") {
        tar_fixture(&entry, "src/main.c");
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
        ASSERT(memcmp(block + 100, "0000644\0", 8) == 0);
        ASSERT(memcmp(block + 108, "0000000\0" "0000000\0", 16) == 0);
        ASSERT(memcmp(block + 257, "ustar\0" "00", 8) == 0);
        ASSERT_EQ(block[154], 0);
        ASSERT_EQ(block[155], ' ');
        for (size_t i = 265; i < 329; ++i) ASSERT_EQ(block[i], 0);
        ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_OK);
        ASSERT(strcmp(out.path, entry.path) == 0);
        ASSERT_EQ(out.size, entry.size);
        ASSERT_EQ(out.mtime, entry.mtime);
        ASSERT_EQ(out.mode, entry.mode);
        ASSERT_EQ(out.type, entry.type);
        ASSERT_EQ(zcl_tar_encode_header(&out, again), ZCL_TAR_OK);
        ASSERT(memcmp(block, again, sizeof(block)) == 0);
        block[156] = 0;
        tar_rechecksum(block);
        ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_OK);
        ASSERT_EQ(out.type, ZCL_TAR_TYPE_FILE);
        entry.type = ZCL_TAR_TYPE_DIR;
        entry.size = 0;
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
        ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_OK);
        ASSERT_EQ(out.type, ZCL_TAR_TYPE_DIR);
        memcpy(block, "src/", 5);
        memset(block + 5, 0, 95);
        tar_rechecksum(block);
        ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_OK);
        ASSERT(strcmp(out.path, "src") == 0);
    } TEST_END
    return failures;
}

static int tar_path_limits(void)
{
    int failures = 0;
    zcl_tar_entry_t entry, out;
    uint8_t block[512];
    char path[257];
    TEST_CASE("tar_header: exact name and split prefix limits") {
        memset(path, 'a', 100);
        path[100] = 0;
        tar_fixture(&entry, path);
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
        ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_OK);
        ASSERT_EQ(out.path_len, 100);
        path[100] = 'a'; path[101] = 0;
        tar_fixture(&entry, path);
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_ERR_RANGE);
        for (size_t len = 101; len <= 256; ++len) {
            memset(path, 'a', len);
            size_t prefix = len - 101;
            if (prefix == 0) prefix = 1;
            path[prefix] = '/'; path[len] = 0;
            tar_fixture(&entry, path);
            ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
            ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_OK);
            ASSERT_EQ(out.path_len, len);
            ASSERT(strcmp(out.path, path) == 0);
        }
    } TEST_END
    return failures;
}

static int tar_unsafe_paths(void)
{
    int failures = 0;
    const char *paths[] = { "", "/abs", "../x", "a/../b", "./x", "a/./b", "a//b", "a/", "a\\b", "C:/x", "a\nb", "a/..", "..", "C:foo", "/etc/passwd", "a\001b" };
    TEST_CASE("tar_header: traversal and ambiguous path rejection") {
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i)
            ASSERT_EQ(zcl_tar_validate_path(paths[i], strlen(paths[i])), ZCL_TAR_ERR_UNSAFE_PATH);
        const char embedded[] = {'a', 0, 'b'};
        ASSERT_EQ(zcl_tar_validate_path(embedded, sizeof(embedded)), ZCL_TAR_ERR_UNSAFE_PATH);
        ASSERT_EQ(zcl_tar_validate_path("safe/file", 9), ZCL_TAR_OK);
    } TEST_END
    return failures;
}

static int tar_decode_unsafe_paths(void)
{
    int failures = 0;
    zcl_tar_entry_t entry, out, zero = {0};
    uint8_t block[512];
    const char *paths[] = {"/abs", "../x", "a/../b", "./x", "a//b", "a/", "a\\b", "C:/x", "a/..", "..", "C:foo", "/etc/passwd", "a\001b", "a/./b"};
    TEST_CASE("tar_header: hostile decoded paths leave no usable output") {
        tar_fixture(&entry, "file");
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
            ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
            memset(block, 0, 100);
            memcpy(block, paths[i], strlen(paths[i]));
            tar_rechecksum(block);
            memset(&out, 0x55, sizeof(out));
            ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_ERR_UNSAFE_PATH);
            ASSERT(memcmp(&out, &zero, sizeof(out)) == 0);
        }
    } TEST_END
    return failures;
}

static int tar_checksum_mutations(void)
{
    int failures = 0;
    zcl_tar_entry_t entry, out;
    uint8_t block[512], changed[512];
    TEST_CASE("tar_header: every non-checksum byte is covered") {
        tar_fixture(&entry, "file");
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
        for (size_t i = 0; i < 512; ++i) {
            memcpy(changed, block, sizeof(block)); changed[i] ^= 1;
            if (i >= 148 && i < 156) {
                ASSERT_EQ(zcl_tar_checksum(changed), zcl_tar_checksum(block));
                ASSERT_EQ(zcl_tar_decode_header(changed, &out), ZCL_TAR_ERR_CHECKSUM);
                continue;
            }
            int rc = zcl_tar_decode_header(changed, &out);
            ASSERT(rc == ZCL_TAR_ERR_CHECKSUM || rc == ZCL_TAR_ERR_SYNTAX);
        }
    } TEST_END
    return failures;
}

static int tar_invalid_fields(void)
{
    int failures = 0;
    zcl_tar_entry_t entry, out;
    uint8_t block[512];
    const char flags[] = {'1', '2', '3', '4', '6', '7', 'x', 'g', 'L', 'K'};
    TEST_CASE("tar_header: rechecksummed malformed and unsupported fields") {
        tar_fixture(&entry, "file");
        for (size_t i = 0; i < sizeof(flags); ++i) {
            ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
            block[156] = (uint8_t)flags[i]; tar_rechecksum(block);
            ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_ERR_UNSUPPORTED);
        }
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
        block[257] = 'X'; tar_rechecksum(block);
        ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_ERR_SYNTAX);
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
        block[263] = '9'; tar_rechecksum(block);
        ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_ERR_SYNTAX);
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
        block[124] = '8'; tar_rechecksum(block);
        ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_ERR_SYNTAX);
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
        block[124] = 0x80; tar_rechecksum(block);
        ASSERT(zcl_tar_decode_header(block, &out) < 0);
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
        memcpy(block + 124, "00a", 3); tar_rechecksum(block);
        ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_ERR_SYNTAX);
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
        block[156] = '5'; tar_rechecksum(block);
        ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_ERR_SYNTAX);
    } TEST_END
    return failures;
}

static int tar_numeric_limits(void)
{
    int failures = 0;
    zcl_tar_entry_t entry, out;
    uint8_t block[512];
    TEST_CASE("tar_header: maximum octal fields and overflow") {
        tar_fixture(&entry, "max");
        entry.mode = 07777;
        entry.size = UINT64_C(077777777777);
        entry.mtime = entry.size;
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
        ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_OK);
        ASSERT_EQ(out.mode, entry.mode);
        ASSERT_EQ(out.size, entry.size);
        ASSERT_EQ(out.mtime, entry.mtime);
        entry.size++;
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_ERR_RANGE);
        entry.size--;
        entry.mtime++;
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_ERR_RANGE);
        entry.mtime--;
        entry.mode++;
        ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_ERR_RANGE);
    } TEST_END
    return failures;
}

static uint32_t tar_random(uint32_t *state)
{
    *state = *state * UINT32_C(1664525) + UINT32_C(1013904223);
    return *state;
}

static int tar_null_and_padding(void)
{
    int failures = 0;
    zcl_tar_entry_t entry, out, zero = {0};
    uint8_t block[512] = {0};
    uint64_t padded = 9;
    TEST_CASE("tar_header: null arguments, zero blocks and padded sizes") {
        tar_fixture(&entry, "file");
        ASSERT(!zcl_tar_is_zero_block(NULL));
        ASSERT(zcl_tar_is_zero_block(block));
        ASSERT_EQ(zcl_tar_checksum(NULL), 0);
        ASSERT_EQ(zcl_tar_checksum(block), 256);
        ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_EOF);
        ASSERT(memcmp(&out, &zero, sizeof(out)) == 0);
        ASSERT_EQ(zcl_tar_decode_header(NULL, &out), ZCL_TAR_ERR_INVALID);
        ASSERT_EQ(zcl_tar_decode_header(block, NULL), ZCL_TAR_ERR_INVALID);
        ASSERT_EQ(zcl_tar_encode_header(NULL, block), ZCL_TAR_ERR_INVALID);
        ASSERT_EQ(zcl_tar_encode_header(&entry, NULL), ZCL_TAR_ERR_INVALID);
        ASSERT_EQ(zcl_tar_validate_path(NULL, 0), ZCL_TAR_ERR_INVALID);
        ASSERT_EQ(zcl_tar_padded_size(1, NULL), ZCL_TAR_ERR_INVALID);
        ASSERT_EQ(zcl_tar_padded_size(0, &padded), ZCL_TAR_OK);
        ASSERT_EQ(padded, 0);
        ASSERT_EQ(zcl_tar_padded_size(1, &padded), ZCL_TAR_OK);
        ASSERT_EQ(padded, 512);
        ASSERT_EQ(zcl_tar_padded_size(512, &padded), ZCL_TAR_OK);
        ASSERT_EQ(padded, 512);
        ASSERT_EQ(zcl_tar_padded_size(513, &padded), ZCL_TAR_OK);
        ASSERT_EQ(padded, 1024);
        ASSERT_EQ(zcl_tar_padded_size(UINT64_MAX - 511, &padded), ZCL_TAR_OK);
        ASSERT_EQ(padded, UINT64_MAX - 511);
        ASSERT_EQ(zcl_tar_padded_size(UINT64_MAX - 510, &padded), ZCL_TAR_ERR_RANGE);
        ASSERT_EQ(padded, 0);
    } TEST_END
    return failures;
}

static int tar_random_roundtrips(void)
{
    int failures = 0;
    zcl_tar_entry_t entry, out;
    uint8_t block[512], again[512];
    uint32_t seed = UINT32_C(0x250);
    TEST_CASE("tar_header: 400 deterministic pseudo-random roundtrips") {
        for (unsigned i = 0; i < 400; ++i) {
            tar_fixture(&entry, "random/file");
            entry.path_len = 2 + tar_random(&seed) % 254;
            for (size_t j = 0; j < entry.path_len; ++j)
                entry.path[j] = (char)('a' + tar_random(&seed) % 26);
            if (entry.path_len > 100) entry.path[entry.path_len - 100] = '/';
            entry.path[entry.path_len] = 0;
            entry.mode = tar_random(&seed) & 07777;
            entry.size = tar_random(&seed);
            entry.mtime = tar_random(&seed);
            if (i % 2) { entry.type = ZCL_TAR_TYPE_DIR; entry.size = 0; }
            ASSERT_EQ(zcl_tar_encode_header(&entry, block), ZCL_TAR_OK);
            ASSERT_EQ(zcl_tar_decode_header(block, &out), ZCL_TAR_OK);
            ASSERT(strcmp(out.path, entry.path) == 0);
            ASSERT_EQ(out.path_len, entry.path_len);
            ASSERT_EQ(out.mode, entry.mode);
            ASSERT_EQ(out.size, entry.size);
            ASSERT_EQ(out.mtime, entry.mtime);
            ASSERT_EQ(out.type, entry.type);
            ASSERT_EQ(zcl_tar_encode_header(&out, again), ZCL_TAR_OK);
            ASSERT(memcmp(block, again, sizeof(block)) == 0);
        }
    } TEST_END
    return failures;
}

int test_tar_header(void)
{
    return tar_roundtrip() + tar_path_limits() + tar_unsafe_paths() + tar_decode_unsafe_paths() +
           tar_checksum_mutations() + tar_invalid_fields() +
           tar_numeric_limits() + tar_random_roundtrips() + tar_null_and_padding();
}
