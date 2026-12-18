/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zshadercache/zshadercache.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void vectors(void)
{
    char block[136];
    memset(block, '0', sizeof block);
    zsh_key k = zsh_hash(block, sizeof block);
    char path[96];
    assert(zsh_path(path, sizeof path, ".", k));
    assert(!strcmp(path, "./935f9baecef46d7dcd9eaf35efde86c320cca2a12f534d7ba4d7a8d168f95942.zsh"));
    k = zsh_hash(NULL, 0);
    assert(zsh_path(path, sizeof path, ".", k));
    assert(!strcmp(path, "./a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a.zsh"));
}

static double elapsed(clock_t start, unsigned n)
{
    return (double)(clock() - start) * 1e9 / CLOCKS_PER_SEC / n;
}

static void bench(zsh_entry entry, zsh_key other)
{
    enum { RUNS = 1000000, READS = 2000 };
    zsh_stats stats = {0};
    zsh_blob fallback = {"default", 7};
    clock_t start = clock();
    for (unsigned i = 0; i < RUNS; ++i)
        zsh_lookup(&entry, entry.key, fallback, &stats);
    double hit = elapsed(start, RUNS);
    start = clock();
    for (unsigned i = 0; i < RUNS; ++i)
        zsh_lookup(&entry, other, fallback, &stats);
    double miss = elapsed(start, RUNS);
    char scratch[1024];
    start = clock();
    for (unsigned i = 0; i < READS; ++i)
        zsh_load(".", entry.key, scratch, sizeof scratch, &stats);
    double disk = elapsed(start, READS);
    assert(stats.hits == RUNS + READS && stats.misses == RUNS && !stats.corrupt);
    printf("CPU ns/op: resident hit %.2f, fallback %.2f, warm 1 KiB load %.2f\n", hit, miss, disk);
}

static void damage(const char *path, zsh_key key)
{
    char scratch[1024];
    zsh_stats stats = {0};
    FILE *f = fopen(path, "r+b");
    assert(f && fseek(f, 80, SEEK_SET) == 0);
    assert(fputc(99, f) == 99 && !fclose(f));
    assert(!zsh_load(".", key, scratch, sizeof scratch, &stats).blob.data);
    f = fopen(path, "wb");
    assert(f && !fclose(f));
    assert(!zsh_load(".", key, scratch, sizeof scratch, &stats).blob.data);
    assert(stats.corrupt == 2 && stats.misses == 2);
}

int main(void)
{
    vectors();
    zsh_descriptor d = {zsh_hash("source", 6), zsh_hash("A=1", 3), 11, 22, 33, true};
    zsh_key key = zsh_address(d);
    d.driver += UINT64_C(1) << 40;
    zsh_key upgrade = zsh_address(d);
    char path[96], buf[1024], data[1024] = {1, 2, 3};
    assert(zsh_path(path, sizeof path, ".", key));
    FILE *guard = fopen(path, "wbx");
    assert(guard && !fclose(guard) && !remove(path));
    zsh_stats stats = {0};
    assert(!zsh_load(".", key, buf, sizeof buf, &stats).blob.data);
    assert(zsh_save(".", key, (zsh_blob){"old", 3}));
    assert(zsh_save(".", key, (zsh_blob){data, sizeof data}));
    assert(!zsh_load(".", upgrade, buf, sizeof buf, &stats).blob.data);
    assert(!zsh_load(".", key, buf, 3, &stats).blob.data);
    zsh_entry e = zsh_load(".", key, buf, sizeof buf, &stats);
    assert(e.blob.size == sizeof data && !memcmp(e.blob.data, data, sizeof data));
    zsh_blob fallback = {"fallback", 8};
    assert(zsh_lookup(&e, upgrade, fallback, &stats).data == fallback.data);
    assert(zsh_lookup(&e, key, fallback, &stats).data == buf);
    assert(stats.hits == 2 && stats.misses == 4 && !stats.corrupt);
    bench(e, upgrade);
    damage(path, key);
    assert(!remove(path));
    return 0;
}
