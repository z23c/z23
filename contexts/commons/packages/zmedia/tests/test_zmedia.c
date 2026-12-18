/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmedia/zmedia.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void check(bool ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "FAILED: %s\n", what);
        exit(EXIT_FAILURE);
    }
}
static void frames(void)
{
    uint8_t frame[17 * 19 * 4], out[sizeof frame] = {0}, delta[sizeof frame + 32];
    for (size_t i = 0; i < sizeof frame; i++)
        frame[i] = (uint8_t)(i * 29 + i / 256);
    size_t n = zmedia_encode(frame, NULL, 17, 19, delta, sizeof delta);
    check(n == sizeof delta, "raw clipped tiles");
    check(zmedia_decode(out, 17, 19, delta, n) && !memcmp(frame, out, sizeof out),
          "raw reconstruction");
    check(!zmedia_encode(frame, NULL, 17, 19, delta, n - 1), "short output");
    check(zmedia_encode(frame, out, 17, 19, delta, sizeof delta) == 8, "clean frame");
    frame[sizeof frame - 1] ^= 1;
    n = zmedia_encode(frame, out, 17, 19, delta, sizeof delta);
    check(n == 26 && zmedia_decode(out, 17, 19, delta, n) && !memcmp(frame, out, sizeof out),
          "only bottom-right tile");
    memset(frame, 42, sizeof frame);
    n = zmedia_encode(frame, out, 17, 19, delta, sizeof delta);
    check(n == 57 && delta[14] == 255, "RLE split at 255");
    for (size_t i = 0; i < n; i++)
        check(!zmedia_decode(out, 17, 19, delta, i), "truncated delta");
    check(out[0] == 0, "atomic rejection");
    delta[14] = 0;
    check(!zmedia_decode(out, 17, 19, delta, n), "empty run");
    delta[14] = 255;
    delta[19] = 2;
    check(!zmedia_decode(out, 17, 19, delta, n), "run overflow");
    delta[19] = 1;
    check(zmedia_decode(out, 17, 19, delta, n) && !memcmp(frame, out, sizeof out),
          "RLE reconstruction");
    delta[24] = 0;
    check(!zmedia_decode(out, 17, 19, delta, n), "duplicate tile");
    check(!zmedia_encode(frame, NULL, 65536, 1, delta, sizeof delta) &&
              !zmedia_decode(out, 0, 19, delta, n),
          "geometry bounds");
}

static void packets(void)
{
    uint8_t src[101], dst[101], p[64];
    for (size_t i = 0; i < sizeof src; i++)
        src[i] = (uint8_t)i;
    zmedia_time t = {UINT64_MAX - 1, 45};
    zmedia_rx r = {0};
    check(zmedia_packets(101, 64) == 4 && !zmedia_packets(1, 32) && !zmedia_packets(SIZE_MAX, 64) &&
              !zmedia_packets(8193, 33) && zmedia_packets(8192, 33) == 8192 &&
              !zmedia_packets(1, 65536),
          "fragment limits");
    for (int i = 3; i >= 0; i--) {
        size_t n = zmedia_packet(src, 101, t, i, p, sizeof p);
        check(n == (i == 3 ? 37 : 64), "MTU");
        check(zmedia_receive(&r, p, n - 1, dst, 101) == ZMEDIA_INVALID, "truncated fragment");
        check(zmedia_receive(&r, p, n, dst, 100) == ZMEDIA_INVALID, "short receiver");
        check(zmedia_receive(&r, p, n, dst, 101) == (i ? ZMEDIA_MORE : ZMEDIA_COMPLETE),
              "reverse reassembly");
        check(zmedia_receive(&r, p, n, dst, 101) == ZMEDIA_INVALID, "duplicate");
    }
    check(!memcmp(src, dst, 101), "reconstructed bytes");
    t.pts++;
    size_t n = zmedia_packet(src, 1, t, 0, p, 64);
    check(zmedia_receive(&r, p, n, dst, 101) == ZMEDIA_INVALID, "stale DTS");
    t.dts++;
    n = zmedia_packet(src, 1, t, 0, p, 64);
    check(zmedia_receive(&r, p, n, dst, 101) == ZMEDIA_COMPLETE, "new frame");
    t.pts = 0;
    t.dts++;
    n = zmedia_packet(src, 1, t, 0, p, 64);
    check(zmedia_receive(&r, p, n, dst, 101) == ZMEDIA_INVALID, "PTS wrap");
    r = (zmedia_rx){0};
    n = zmedia_packet(src, 101, t, 1, p, 64);
    check(zmedia_receive(&r, p, n, dst, 101) == ZMEDIA_MORE, "incomplete frame");
    t.pts++;
    t.dts++;
    n = zmedia_packet(src, 1, t, 0, p, 64);
    check(zmedia_receive(&r, p, n, dst, 101) == ZMEDIA_COMPLETE, "supersede incomplete frame");
    zmedia_caps c = {ZMEDIA_H264 | ZMEDIA_HEVC, ZMEDIA_AV1 | ZMEDIA_VP9 | ZMEDIA_OPUS, 1920, 1080};
    check(zmedia_supports(c, ZMEDIA_HEVC, true, 1920, 1080) &&
              zmedia_supports(c, ZMEDIA_OPUS, false, 0, 0) &&
              !zmedia_supports(c, ZMEDIA_AV1, true, 640, 480) &&
              !zmedia_supports(c, ZMEDIA_VP9, false, 1921, 1080) &&
              !zmedia_supports(c, 3, true, 1, 1),
          "hardware descriptor");
}
static void identity(void)
{
    zidentity_profile u = {7, "Creator"};
    zidentity_grant g;
    uint8_t key[16] = {9, 8, 7};
    unsigned mask = ZIDENTITY_VOICE | ZIDENTITY_NET;
    check(zidentity_issue(&g, &u, 11, mask, 100, 10, key), "issue");
    check(zidentity_verify(&g, &u, 11, mask, 100, key) &&
              zidentity_verify(&g, &u, 11, ZIDENTITY_NET, 109, key),
          "permissions");
    check(!zidentity_verify(&g, &u, 11, mask, 99, key) &&
              !zidentity_verify(&g, &u, 11, mask, 110, key) &&
              !zidentity_verify(&g, &u, 12, mask, 100, key) &&
              !zidentity_verify(&g, &u, 11, ZIDENTITY_ADMIN, 100, key),
          "scope and TTL");
    for (unsigned i = 0; i < 64; i++) {
        zidentity_grant fake = g;
        fake.tag ^= UINT64_C(1) << i;
        check(!zidentity_verify(&fake, &u, 11, mask, 100, key), "forged tag");
    }
    key[15]++;
    check(!zidentity_verify(&g, &u, 11, mask, 100, key), "wrong key");
    key[15]--;
    u.name[0] = 'c';
    check(!zidentity_verify(&g, &u, 11, mask, 100, key), "renamed profile");
    u.name[0] = 'C';
    g.permissions |= ZIDENTITY_ADMIN;
    check(!zidentity_verify(&g, &u, 11, ZIDENTITY_ADMIN, 100, key), "escalation");
    g.permissions = mask;
    g.expires++;
    check(!zidentity_verify(&g, &u, 11, mask, 110, key), "extended expiry");
    check(!zidentity_issue(&g, &u, 1, 64, 0, 1, key) &&
              !zidentity_issue(&g, &u, 1, mask, 0, 0, key) &&
              !zidentity_issue(&g, &u, 1, mask, UINT64_MAX, 1, key),
          "invalid grants");
    char display[80];
    check(zidentity_display(&u, display, sizeof display) && !strcmp(display, "Creator (#7)") &&
              !zidentity_display(&u, display, 2),
          "public display");
    memset(u.name, 'a', sizeof u.name);
    check(!zidentity_issue(&g, &u, 1, 1, 0, 1, key), "unterminated profile");
}
static void compute(void)
{
    zcompute_node nodes[16] = {{1, 0, 0, 0, 0, 0, true, false},
                               {1, 0, 0, 0, 0, 0, true, true},
                               {1, 0, 0, 0, 1, 0, true, false},
                               {1, 0, 0, 0, 0, 90, true, true},
                               {64, 64, 64, 64, 0, 0, false, true}};
    zcompute_shard s[16];
    check(zcompute_plan(700, nodes, 5, s) == 3 && s[0].end == 200 && s[1].end == 600 &&
              s[2].end == 700,
          "cost locality and exclusions");
    check(zcompute_plan(1, nodes, 5, s) == 1 && s[0].node == 1, "largest remainder");
    check(!zcompute_plan(0, nodes, 5, s) && !zcompute_plan(1, nodes, 17, s) &&
              !zcompute_plan(1, nodes + 3, 2, s),
          "invalid plans");
    for (unsigned i = 0; i < 16; i++)
        nodes[i] = (zcompute_node){65535, 65535 - i, 65535, 65535, 0, 0, true, true};
    for (uint64_t n = UINT64_MAX; n; n /= 2) {
        size_t count = zcompute_plan(n, nodes, 16, s);
        uint64_t end = 0;
        for (size_t i = 0; i < count; i++) {
            check(s[i].begin == end && s[i].end > end && s[i].node < 16 &&
                      (!i || s[i].node > s[i - 1].node),
                  "ordered disjoint ranges");
            end = s[i].end;
        }
        check(end == n, "exact coverage");
    }
}
static void delivery_limits(const uint8_t *data)
{
    zdelivery_tree tree;
    zdelivery_resume r;
    zdelivery_proof proof;
    const zdelivery_hash *root = &tree.nodes[1];
    const uint8_t abc[] = {0x60, 0x9f, 0x6e, 0x36, 0xd2, 0x40, 0x55, 0x85, 0x18, 0x8d, 0x5c,
                           0xfd, 0x76, 0x1f, 0x40, 0x7c, 0x7c, 0xc4, 0x6a, 0x7d, 0x3f, 0x31,
                           0x4c, 0x88, 0x27, 0x04, 0x69, 0xdd, 0xe3, 0x15, 0xfc, 0xd1};
    check(zdelivery_build(&tree, (const uint8_t *)"abc", 3) &&
              !memcmp(tree.nodes[64].bytes, abc, 32),
          "SHA-256 leaf vector");
    check(!zdelivery_build(&tree, data, 0) && !zdelivery_build(&tree, data, 16385) &&
              !zdelivery_start(&r, root, SIZE_MAX),
          "size limits");
    check(zdelivery_build(&tree, data, 257) && zdelivery_start(&r, root, 257) && r.missing == 3,
          "short tail");
    check(zdelivery_prove(&tree, 1, &proof) &&
              !zdelivery_accept(&r, 1, data + 256, 2, &proof, NULL) &&
              zdelivery_accept(&r, 1, data + 256, 1, &proof, NULL) && r.missing == 1,
          "exact tail");
}
static void delivery(void)
{
    uint8_t data[16384], buf[256];
    for (size_t i = 0; i < sizeof data; i++)
        data[i] = (uint8_t)(i / 256 + i);
    delivery_limits(data);
    zdelivery_tree tree;
    zdelivery_resume r;
    zdelivery_cache cache = {0};
    zdelivery_proof proof;
    const zdelivery_hash *root = &tree.nodes[1];
    check(zdelivery_build(&tree, data, sizeof data) && zdelivery_start(&r, root, sizeof data) &&
              r.missing == UINT64_MAX,
          "64 chunks");
    check(!zdelivery_prove(&tree, 64, &proof) && zdelivery_prove(&tree, 0, &proof), "proof bounds");
    check(!zdelivery_verify(root, 16383, 0, data, 256, &proof) &&
              !zdelivery_verify(root, 16384, 1, data, 256, &proof),
          "size and index binding");
    data[3] ^= 1;
    check(!zdelivery_accept(&r, 0, data, 256, &proof, &cache), "modified chunk");
    data[3] ^= 1;
    proof.siblings[5].bytes[31] ^= 1;
    check(!zdelivery_accept(&r, 0, data, 256, &proof, &cache) && r.missing == UINT64_MAX &&
              !zdelivery_get(&cache, root, 0, buf, 256),
          "modified proof");
    for (size_t i = 0; i < 64; i++) {
        if (i == 8)
            check(zdelivery_get(&cache, root, 0, buf, 256) == 256 && !memcmp(buf, data, 256),
                  "touch oldest");
        check(zdelivery_prove(&tree, i, &proof) &&
                  zdelivery_accept(&r, i, data + 256 * i, 256, &proof, &cache),
              "accept proof");
        if (i == 8)
            check(!zdelivery_get(&cache, root, 1, buf, 256) &&
                      zdelivery_get(&cache, root, 0, buf, 256) == 256,
                  "LRU");
    }
    check(!r.missing && !zdelivery_get(&cache, root, 63, buf, 255), "complete and cache bounds");
}
static double elapsed(clock_t start)
{
    clock_t end = clock();
    check(start != (clock_t)-1 && end > start, "CPU timer");
    return ((double)end - start) / CLOCKS_PER_SEC;
}
static void benchmark(void)
{
    enum { width = 1280, height = 720, frames = 100, proofs = 10000 };
    static uint8_t a[width * height * 4], b[sizeof a], delta[sizeof a + 21608];
    for (size_t y = 0; y < height; y += 16)
        for (size_t x = 0; x < width; x += 160)
            b[4 * (width * y + x)] = 255;
    size_t bytes = 0;
    clock_t start = clock();
    for (int i = 0; i < frames; i++) {
        size_t n = zmedia_encode(i % 2 ? a : b, i % 2 ? b : a, width, height, delta, sizeof delta);
        check(n > 8, "benchmark frame");
        bytes += n;
    }
    double seconds = elapsed(start);
    printf("1280x720, 10%% dirty: %.1f frames/s, %.1f MiB/s input, %zu bytes/frame\n",
           frames / seconds, frames * sizeof a / 1048576.0 / seconds, bytes / frames);
    zdelivery_tree tree;
    zdelivery_proof proof;
    check(zdelivery_build(&tree, b, 16384) && zdelivery_prove(&tree, 0, &proof), "benchmark tree");
    start = clock();
    for (int i = 0; i < proofs; i++)
        check(zdelivery_verify(&tree.nodes[1], 16384, 0, b, 256, &proof), "benchmark proof");
    printf("Merkle: %.1f verifications/s\n", proofs / elapsed(start));
}
int main(void)
{
    frames();
    packets();
    identity();
    compute();
    delivery();
    benchmark();
    puts("zmedia tests passed");
    return 0;
}
