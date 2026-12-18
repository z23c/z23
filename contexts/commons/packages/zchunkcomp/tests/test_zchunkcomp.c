/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#define main demo_main
#include "../app/main.c"
#undef main

#include <assert.h>

static bool zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (p[i]) return false;
    return true;
}

static void paths(void)
{
    const char *bad[] = {"../secret", "/root", "a/../b", "a\\b", "c:d", "",
                         "a//b", "a/", "a/.", ".", "a\n", "a\x80", NULL};
    uint8_t buf[64], data[] = {0, 255};
    zccmp_file files[] = {{"a", data, 2}, {"b", data, 0}};
    size_t n;
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        files[1].path = bad[i];
        memset(buf, 1, sizeof buf);
        assert(!zccmp_pack_files(files, 2, buf, sizeof buf, &n));
        assert(!n && zero(buf, sizeof buf));
    }
    files[1].path = "a";
    assert(!zccmp_pack_files(files, 2, buf, sizeof buf, &n));
    files[0].path = "b";
    assert(!zccmp_pack_files(files, 2, buf, sizeof buf, &n));
    assert(!zccmp_pack_files(files, 33, buf, sizeof buf, &n));
}

static void archive_wire(void)
{
    uint8_t buf[64], data[] = {0, 255};
    const zccmp_file files[] = {{"a", data, 2}, {"b", data, 0}};
    const uint8_t wire[] = {'Z','P','A','1',2,'a',0,2,0,0,0,0,255,'b',0,0,0,0,0};
    size_t n, count;
    zccmp_file views[2];
    assert(!zccmp_pack_files(files, 2, buf, sizeof wire - 1, &n));
    assert(!n && zero(buf, sizeof wire - 1));
    assert(zccmp_pack_files(files, 2, buf, sizeof buf, &n));
    assert(n == sizeof wire && !memcmp(buf, wire, n));
    assert(zccmp_unpack_files(buf, n, views, 2, &count));
    assert(count == 2 && same_files(files, views, count));
    assert(!zccmp_unpack_files(buf, n, views, 1, &count));
    for (size_t i = 0; i < n; ++i) {
        assert(!zccmp_unpack_files(buf, i, views, 2, &count));
        assert(!count && !views[0].path && !views[1].bytes && !views[0].len);
    }
    assert(!zccmp_unpack_files(buf, n + 1, views, 2, &count));
    buf[13] = 'a';
    assert(!zccmp_unpack_files(buf, n, views, 2, &count));
    buf[13] = '/';
    assert(!zccmp_unpack_files(buf, n, views, 2, &count));
    buf[13] = 'b';
    buf[10] = 255;
    assert(!zccmp_unpack_files(buf, n, views, 2, &count));
}

static void invalid_frame(uint8_t *frame, size_t n)
{
    uint8_t out[64];
    size_t written = 99;
    uint64_t h = digest(frame + ZCCMP_HEADER, n - ZCCMP_HEADER);
    for (unsigned i = 0; i < 8; ++i) frame[8 + i] = (uint8_t)(h >> (8 * i));
    memset(out, 1, sizeof out);
    assert(!zccmp_decompress(frame, n, out, sizeof out, &written));
    assert(!written && zero(out, sizeof out));
}

static void codec(void)
{
    uint8_t input[19] = {0}, frame[64], out[64];
    size_t n, written;
    assert(zccmp_compress(input, sizeof input, frame, sizeof frame, &n));
    assert(n == 20 && !frame[3] && frame[16] == 2 && frame[19] == 0xf0);
    assert(!zccmp_compress(input, sizeof input, out, n - 1, &written));
    assert(!written && zero(out, n - 1));
    assert(!zccmp_decompress(frame, n, out, 18, &written));
    for (size_t i = 0; i < n; ++i)
        assert(!zccmp_decompress(frame, i, out, sizeof out, &written));
    frame[17] ^= 1;
    assert(!zccmp_decompress(frame, n, out, sizeof out, &written));
    frame[18] = 1; /* distance two with only one byte produced */
    invalid_frame(frame, n);
    frame[18] = 0;
    frame[4] = 18;
    invalid_frame(frame, n);
    frame[4] = 19;
    invalid_frame(frame, n - 1);
    frame[16] |= 128;
    invalid_frame(frame, n);
}

static void sizes(void)
{
    uint8_t src[512], frame[512 + ZCCMP_HEADER], out[512];
    for (size_t i = 0; i < sizeof src; ++i) src[i] = (uint8_t)(i % 29);
    for (size_t len = 0; len <= sizeof src; ++len) {
        size_t n, written;
        assert(zccmp_compress(src, len, frame, len + ZCCMP_HEADER, &n));
        assert(n <= len + ZCCMP_HEADER);
        assert((frame[3] == ZCCMP_RAW) == (n == len + ZCCMP_HEADER));
        assert(zccmp_decompress(frame, n, out, len, &written));
        assert(written == len && !memcmp(src, out, len));
    }
}

static void slices(void)
{
    static uint8_t buf[ZCCMP_BULK * 2], data[ZCCMP_BULK + 1];
    zccmp_buckets s;
    memset(data, 42, sizeof data);
    for (size_t width = ZCCMP_SMALL; width <= ZCCMP_BULK; width *= 16) {
        memset(buf, 1, sizeof buf);
        assert(zccmp_slice_buckets(data, width, width, buf, width, &s));
        assert(s.count == 1 && s.padded_bytes == width);
        assert(zccmp_slice_buckets(data, width + 1, width, buf, sizeof buf, &s));
        assert(s.count == 2 && s.used_bytes == width + 1 && s.padded_bytes == width * 2);
        assert(!memcmp(data, buf, width + 1) && zero(buf + width + 1, width - 1));
        assert(!zccmp_slice_buckets(data, width + 1, width, buf, width, &s));
        assert(!s.count && !s.used_bytes && !s.padded_bytes && zero(buf, width));
    }
    assert(!zccmp_slice_buckets(data, 1, 42, buf, sizeof buf, &s));
}

static void nulls(void)
{
    uint8_t buf[32];
    size_t n;
    zccmp_file file = {"a", NULL, 0};
    zccmp_buckets s;
    assert(!zccmp_pack_files(&file, 1, buf, sizeof buf, &n));
    assert(!zccmp_pack_files(NULL, 1, buf, sizeof buf, &n));
    assert(!zccmp_unpack_files(NULL, 0, &file, 1, &n));
    assert(!zccmp_unpack_files(buf, 0, NULL, 0, &n));
    assert(!zccmp_compress(NULL, 0, buf, sizeof buf, &n));
    assert(!zccmp_compress(buf, 0, NULL, 0, &n));
    assert(!zccmp_decompress(NULL, 0, buf, sizeof buf, NULL));
    assert(!zccmp_slice_buckets(NULL, 0, ZCCMP_SMALL, buf, sizeof buf, &s));
    assert(!zccmp_slice_buckets(buf, 0, ZCCMP_SMALL, NULL, 0, NULL));
}

int main(void)
{
    paths();
    archive_wire();
    codec();
    sizes();
    slices();
    nulls();
    return demo_main();
}
