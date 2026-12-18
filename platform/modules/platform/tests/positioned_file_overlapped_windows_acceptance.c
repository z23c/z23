/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Native acceptance and throughput probe for bounded overlapped reads. */
#include "platform/positioned_file.h"
#include "base/safe_alloc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>

enum { CHUNK_SIZE = 64 * 1024, CHUNKS = 1024, FILE_SIZE = CHUNK_SIZE * CHUNKS };
enum { SHA256_SIZE = 32, PARITY_COUNT = 20 };
enum { SYSCALL_CHUNK_SIZE = 4 * 1024, EOF_TAIL_SIZE = 2 * SYSCALL_CHUNK_SIZE + 17 };

static bool sha256(BCRYPT_ALG_HANDLE alg, void *data, size_t len,
                   unsigned char digest[SHA256_SIZE])
{
    return BCRYPT_SUCCESS(BCryptHash(alg, NULL, 0, data, (ULONG)len,
                                     digest, SHA256_SIZE));
}

static bool write_fixture(HANDLE file)
{
    uint32_t state = 1;
    unsigned char bytes[CHUNK_SIZE];
    for (unsigned i = 0; i < CHUNKS; ++i) {
        for (size_t j = 0; j < sizeof(bytes); ++j) {
            state = state * UINT32_C(1664525) + UINT32_C(1013904223);
            bytes[j] = (unsigned char)((state / UINT32_C(16777216)) & 0xFFu);
        }
        DWORD written = 0;
        if (!WriteFile(file, bytes, sizeof(bytes), &written, NULL) ||
            written != sizeof(bytes))
            return false;
    }
    return FlushFileBuffers(file) != 0;
}

static bool create_fixture(wchar_t path[MAX_PATH], char utf8[MAX_PATH * 3])
{
    wchar_t directory[MAX_PATH];
    DWORD len = GetTempPathW(MAX_PATH, directory);
    if (len == 0 || len >= MAX_PATH ||
        !GetTempFileNameW(directory, L"zob", 0, path))
        return false;
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, utf8,
                             MAX_PATH * 3, NULL, NULL))
        return false;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    bool ok = write_fixture(file);
    CloseHandle(file);
    return ok;
}

static bool matches_single_read(BCRYPT_ALG_HANDLE alg,
                                const struct platform_positioned_file *sync,
                                const struct platform_positioned_read_request *req,
                                size_t expected)
{
    unsigned char reference[CHUNK_SIZE];
    unsigned char sync_hash[SHA256_SIZE], batch_hash[SHA256_SIZE];
    if (platform_positioned_file_read(sync, reference, req->len, req->offset) !=
            (int64_t)expected ||
        !req->ok || req->bytes_read != expected)
        return false;
    if (expected == 0) return true;
    return memcmp(reference, req->buf, expected) == 0 &&
           sha256(alg, reference, expected, sync_hash) &&
           sha256(alg, req->buf, expected, batch_hash) &&
           memcmp(sync_hash, batch_hash, SHA256_SIZE) == 0;
}

static bool verify_parity(BCRYPT_ALG_HANDLE alg,
                          const struct platform_positioned_file *sync,
                          const struct platform_positioned_file *batch,
                          unsigned char *data)
{
    const size_t depths[] = {0, 1, 4, 8, 16, SIZE_MAX};
    struct platform_positioned_read_request reqs[PARITY_COUNT] = {0};
    size_t expected[PARITY_COUNT] = {1, 4096, CHUNK_SIZE, EOF_TAIL_SIZE, 0, 0};
    reqs[0].len = 1;
    reqs[1].offset = 4093;
    reqs[1].len = 4096;
    reqs[2].offset = 7;
    reqs[2].len = CHUNK_SIZE;
    reqs[3].offset = FILE_SIZE - EOF_TAIL_SIZE;
    reqs[3].len = CHUNK_SIZE;
    reqs[4].offset = FILE_SIZE;
    reqs[4].len = 1;
    reqs[5].offset = FILE_SIZE + 53;
    reqs[5].len = 4096;
    reqs[7].offset = (UINT64_C(1) << 32) + 7;
    reqs[7].len = 1;
    for (size_t i = 8; i < PARITY_COUNT; ++i) {
        reqs[i].offset = i * CHUNK_SIZE + i;
        reqs[i].len = CHUNK_SIZE;
        expected[i] = CHUNK_SIZE;
    }
    for (size_t i = 0; i < PARITY_COUNT; ++i)
        if (reqs[i].len) reqs[i].buf = data + i * CHUNK_SIZE;
    for (size_t i = 0; i < sizeof(depths) / sizeof(*depths); ++i) {
        memset(data, 0, PARITY_COUNT * CHUNK_SIZE);
        if (!platform_positioned_file_read_batch(batch, reqs, PARITY_COUNT,
                                                  depths[i]))
            return false;
        for (size_t j = 0; j < PARITY_COUNT; ++j)
            if (!matches_single_read(alg, sync, &reqs[j], expected[j]))
                return false;
    }
    return true;
}

static bool verify_chunked_parity(BCRYPT_ALG_HANDLE alg,
                                  const struct platform_positioned_file *sync,
                                  const struct platform_positioned_file *batch,
                                  unsigned char *data)
{
    platform_positioned_file_set_batch_chunk_cap_for_testing(SYSCALL_CHUNK_SIZE);
    bool ok = verify_parity(alg, sync, batch, data);
    platform_positioned_file_set_batch_chunk_cap_for_testing(0);
    if (ok) puts("4 KiB syscall cap: 64 KiB byte/SHA-256 parity and EOF PASS");
    return ok;
}

static bool reject_request(const struct platform_positioned_file *file,
                           struct platform_positioned_read_request bad)
{
    unsigned char sentinel = 0xa5;
    struct platform_positioned_read_request reqs[] = {
        {.buf = &sentinel, .len = 1, .bytes_read = 1, .ok = true}, bad,
    };
    reqs[1].bytes_read = 1;
    reqs[1].ok = true;
    return !platform_positioned_file_read_batch(file, reqs, 2, 16) &&
           !reqs[0].ok && !reqs[1].ok &&
           reqs[0].bytes_read == 0 && reqs[1].bytes_read == 0 &&
           sentinel == 0xa5;
}

static bool verify_validation(const struct platform_positioned_file *file)
{
    unsigned char byte;
    struct platform_positioned_file closed;
    platform_positioned_file_init(&closed);
    return platform_positioned_file_read_batch(file, NULL, 0, 16) &&
           !platform_positioned_file_read_batch(file, NULL, 1, 16) &&
           reject_request(NULL, (struct platform_positioned_read_request){0}) &&
           reject_request(&closed, (struct platform_positioned_read_request){0}) &&
           reject_request(file, (struct platform_positioned_read_request){.len = 1}) &&
           reject_request(file, (struct platform_positioned_read_request){
               .offset = UINT64_MAX, .buf = &byte, .len = 1}) &&
           reject_request(file, (struct platform_positioned_read_request){
               .offset = INT64_MAX, .buf = &byte, .len = 1}) &&
           reject_request(file, (struct platform_positioned_read_request){
               .offset = INT64_MAX - INT32_MAX, .buf = &byte,
               .len = (size_t)INT32_MAX + 1});
}

/* An empty local pipe keeps the first two reads in the kernel even on a
 * warm cache. A protected buffer makes the third dispatch fail, forcing
 * cancellation. Only this fixture bypasses the regular-file opener. */
static bool probe_pending_failure(HANDLE reader, HANDLE writer, void *protected)
{
    char bytes[2] = {0};
    struct platform_positioned_file file = {.native = (uintptr_t)reader};
    struct platform_positioned_read_request reqs[] = {
        {.buf = &bytes[0], .len = 1},
        {.buf = &bytes[1], .len = 1},
        {.buf = protected, .len = 1},
    };
    if (platform_positioned_file_read_batch(&file, reqs, 3, 3))
        return false;
    for (size_t i = 0; i < sizeof(reqs) / sizeof(*reqs); ++i)
        if (reqs[i].ok || reqs[i].bytes_read != 0) return false;
    /* Peek first so an orphaned read that consumed the recovery bytes
     * produces a failure instead of leaving the recovery call blocked. */
    DWORD written = 0, available = 0;
    if (!WriteFile(writer, "AB", 2, &written, NULL) || written != 2 ||
        !PeekNamedPipe(reader, NULL, 0, NULL, &available, NULL) || available != 2)
        return false;
    return platform_positioned_file_read_batch(&file, reqs, 2, 2) &&
           reqs[0].bytes_read == 1 && reqs[1].bytes_read == 1 &&
           memcmp(bytes, "AB", 2) == 0;
}

static bool verify_cancellation(void)
{
    wchar_t name[80];
    if (swprintf(name, sizeof(name) / sizeof(*name),
                 L"\\\\.\\pipe\\z23-positioned-batch-%lu",
                 (unsigned long)GetCurrentProcessId()) < 0)
        return false;
    HANDLE reader = CreateNamedPipeW(name,
        PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_REJECT_REMOTE_CLIENTS, 1, 0, 4096, 0, NULL);
    if (reader == INVALID_HANDLE_VALUE) return false;
    HANDLE writer = CreateFileW(name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    void *protected = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    bool ok = writer != INVALID_HANDLE_VALUE && protected &&
              probe_pending_failure(reader, writer, protected);
    if (writer != INVALID_HANDLE_VALUE) CloseHandle(writer);
    CloseHandle(reader);
    if (protected && !VirtualFree(protected, 0, MEM_RELEASE)) ok = false;
    return ok;
}

static void shuffle_offsets(struct platform_positioned_read_request *reqs)
{
    uint32_t state = UINT32_C(0xb51e5a92);
    for (size_t i = CHUNKS - 1; i > 0; --i) {
        state = state * UINT32_C(1664525) + UINT32_C(1013904223);
        size_t j = state % (i + 1);
        uint64_t offset = reqs[i].offset;
        reqs[i].offset = reqs[j].offset;
        reqs[j].offset = offset;
    }
}

static bool read_benchmark(const struct platform_positioned_file *file,
                            struct platform_positioned_read_request *reqs,
                            unsigned char *data, size_t depth, double *seconds)
{
    for (size_t i = 0; i < CHUNKS; ++i)
        reqs[i].buf = data + reqs[i].offset;
    LARGE_INTEGER start, end, frequency;
    if (!QueryPerformanceFrequency(&frequency) ||
        !QueryPerformanceCounter(&start))
        return false;
    if (depth) {
        if (!platform_positioned_file_read_batch(file, reqs, CHUNKS, depth))
            return false;
    } else {
        for (size_t i = 0; i < CHUNKS; ++i)
            if (platform_positioned_file_read(file, reqs[i].buf, CHUNK_SIZE,
                                              reqs[i].offset) != CHUNK_SIZE)
                return false;
    }
    if (!QueryPerformanceCounter(&end) || end.QuadPart <= start.QuadPart)
        return false;
    *seconds = (double)(end.QuadPart - start.QuadPart) / (double)frequency.QuadPart;
    if (depth)
        for (size_t i = 0; i < CHUNKS; ++i)
            if (!reqs[i].ok || reqs[i].bytes_read != CHUNK_SIZE) return false;
    return true;
}

static bool run_benchmark(BCRYPT_ALG_HANDLE alg,
                          const struct platform_positioned_file *sync,
                          const struct platform_positioned_file *batch,
                          unsigned char *data)
{
    struct platform_positioned_read_request reqs[CHUNKS] = {0};
    for (size_t i = 0; i < CHUNKS; ++i) {
        reqs[i].offset = i * CHUNK_SIZE;
        reqs[i].len = CHUNK_SIZE;
    }
    const size_t depths[] = {0, 8, 16};
    unsigned char expected[SHA256_SIZE];
    double warmup;
    if (!read_benchmark(sync, reqs, data, 0, &warmup) ||
        !sha256(alg, data, FILE_SIZE, expected))
        return false;
    for (unsigned shuffled = 0; shuffled < 2; ++shuffled) {
        if (shuffled) shuffle_offsets(reqs);
        printf("64 MiB %s (buffered)", shuffled ? "shuffled" : "sequential");
        for (size_t i = 0; i < sizeof(depths) / sizeof(*depths); ++i) {
            unsigned char digest[SHA256_SIZE];
            double seconds;
            memset(data, 0, FILE_SIZE);
            if (!read_benchmark(depths[i] ? batch : sync, reqs, data,
                                 depths[i], &seconds) ||
                !sha256(alg, data, FILE_SIZE, digest) ||
                memcmp(expected, digest, sizeof(expected)) != 0)
                return false;
            if (depths[i]) printf(" | depth %zu", depths[i]);
            else printf(" | sync");
            printf(" %.3f MiB/s", 64.0 / seconds);
        }
        puts("");
    }
    return true;
}

static bool run_probes(BCRYPT_ALG_HANDLE alg, const char *utf8, unsigned char *data)
{
    struct platform_positioned_file sync, batch;
    platform_positioned_file_init(&sync);
    platform_positioned_file_init(&batch);
    const char *failed = NULL;
    if (!platform_positioned_file_open(&sync, utf8) ||
        !platform_positioned_file_open_readonly_async(&batch, utf8))
        failed = "open";
    else if (!verify_parity(alg, &sync, &batch, data))
        failed = "byte/SHA-256/EOF parity";
    else if (!verify_chunked_parity(alg, &sync, &batch, data))
        failed = "chunked byte/SHA-256/EOF parity";
    else if (!verify_validation(&batch))
        failed = "argument validation";
    else if (!verify_cancellation())
        failed = "pending I/O cancellation";
    else if (!run_benchmark(alg, &sync, &batch, data))
        failed = "benchmark byte count or SHA-256";
    platform_positioned_file_close(&batch);
    platform_positioned_file_close(&sync);
    if (failed) fprintf(stderr, "positioned batch failed: %s\n", failed);
    return !failed;
}

static unsigned remove_fixture(const wchar_t *path)
{
    if (!path[0]) return 0;
    (void)DeleteFileW(path);
    if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) return 1;
    return GetLastError() != ERROR_FILE_NOT_FOUND;
}

static int run_windows_acceptance(void)
{
    DWORD before = 0, after = 0;
    BCRYPT_ALG_HANDLE alg = NULL;
    wchar_t path[MAX_PATH] = {0};
    char utf8[MAX_PATH * 3];
    /* CNG lazily opens process-wide provider handles. Prime it before
     * counting the handles that are owned by this acceptance run. */
    unsigned char digest[SHA256_SIZE], empty = 0;
    bool ready = BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg,
                                      BCRYPT_SHA256_ALGORITHM, NULL, 0)) &&
                 sha256(alg, &empty, 0, digest);
    unsigned char *data = zcl_malloc(FILE_SIZE, "overlapped_acceptance");
    bool ok = ready && data && create_fixture(path, utf8) &&
              run_probes(alg, utf8, data) &&
              GetProcessHandleCount(GetCurrentProcess(), &before) &&
              run_probes(alg, utf8, data);
    free(data);
    unsigned leftovers = remove_fixture(path);
    if (!GetProcessHandleCount(GetCurrentProcess(), &after)) ok = false;
    if (alg && !BCRYPT_SUCCESS(BCryptCloseAlgorithmProvider(alg, 0))) ok = false;
    long delta = (long)after - (long)before;
    ok = ok && delta == 0 && leftovers == 0;
    printf("positioned_file_overlapped_acceptance: %s (handle delta = %ld, "
           "temp leftovers = %u)\n", ok ? "PASS" : "FAIL", delta, leftovers);
    return ok ? 0 : 1;
}
#endif

int main(void)
{
#if defined(_WIN32)
    return run_windows_acceptance();
#else
    return 77;
#endif
}
