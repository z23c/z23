/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Prove the native Windows mesh fingerprint against GCC executables. */

#include "config/mesh_distcc.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"
#include "util/spawn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static bool probe(const char *driver, const char *arg, char *out, size_t cap)
{
    const char *const argv[] = { driver, arg, NULL };
    if (zcl_spawn_capture(argv, out, cap, 10000) != 0)
        return false;
    out[strcspn(out, "\r\n")] = '\0';
    return out[0] != '\0';
}

static bool file_digest(const char *path, uint8_t digest[32])
{
    memset(digest, 0, 32);
    FILE *file = fopen(path, "rb");
    if (!file)
        return false;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    uint8_t block[32768];
    size_t used;
    while ((used = fread(block, 1, sizeof(block), file)) != 0)
        sha3_256_write(&sha, block, used);
    bool clean = feof(file) && !ferror(file);
    if (fclose(file) != 0 || !clean)
        return false;
    sha3_256_finalize(&sha, digest);
    return true;
}

static bool oracle(const char *driver, uint8_t digest[32])
{
    memset(digest, 0, 32);
    char backend[4096], assembler[4096], triple[64], version[256];
    if (!probe(driver, "-print-prog-name=cc1", backend, sizeof(backend)) ||
        !probe(driver, "-print-prog-name=as", assembler, sizeof(assembler)) ||
        !probe(driver, "-dumpmachine", triple, sizeof(triple)) ||
        !probe(driver, "-dumpfullversion", version, sizeof(version)))
        return false;
    uint8_t components[3][32];
    if (!file_digest(driver, components[0]) ||
        !file_digest(backend, components[1]) ||
        !file_digest(assembler, components[2]))
        return false;

    struct sha3_256_ctx abi, fingerprint;
    uint8_t abi_digest[32], length[8];
    static const char contract[] = "";
    static const char domain[] = "z23.distcc.toolchain.v1";
    sha3_256_init(&abi);
    sha3_256_write(&abi, (const uint8_t *)version, strlen(version) + 1);
    sha3_256_write(&abi, (const uint8_t *)contract, sizeof(contract));
    sha3_256_finalize(&abi, abi_digest);
    zcl_write_u64_le(length, strlen(triple));
    sha3_256_init(&fingerprint);
    sha3_256_write(&fingerprint, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&fingerprint, length, sizeof(length));
    sha3_256_write(&fingerprint, (const uint8_t *)triple, strlen(triple));
    for (size_t i = 0; i < 3; i++)
        sha3_256_write(&fingerprint, components[i], sizeof(components[i]));
    sha3_256_write(&fingerprint, abi_digest, sizeof(abi_digest));
    sha3_256_finalize(&fingerprint, digest);
    return true;
}

static void hex_digest(const uint8_t digest[32], char out[65])
{
    for (size_t i = 0; i < 32; i++)
        (void)snprintf(out + 2 * i, 3, "%02x", (unsigned)digest[i]);
}

static int fixture_full_version(const char *mode)
{
    if (strcmp(mode, "failed-query") == 0)
        return 3;
    if (strcmp(mode, "truncated") == 0) {
        fputs("16.2.0\n", stdout);
        for (size_t i = 0; i < 4096; i++)
            fputc('1', stdout);
    } else if (strcmp(mode, "embedded-nul") == 0) {
        static const char bytes[] = "16.2.0\n\0junk";
        (void)fwrite(bytes, 1, sizeof(bytes) - 1, stdout);
    } else {
        puts(strcmp(mode, "version") == 0 ? "16.2.1" : "16.2.0");
    }
    return 0;
}

static int fixture_program(const char *mode, const char *name)
{
    if (strcmp(mode, "alias") == 0)
        return puts(name) == EOF ? 2 : 0;
    const char *dir = getenv("TEMP");
    return dir && printf("%s\\%s.exe\n", dir, name) > 0 ? 0 : 2;
}

static int fixture_gcc(const char *arg)
{
    const char *mode = getenv("Z23_TEST_GCC_MODE");
    if (!mode)
        return 2;
    if (strcmp(arg, "-print-prog-name=cc1") == 0) {
        if (strcmp(mode, "missing-backend") == 0)
            puts(".\\missing front end\\cc1.exe");
        else if (strcmp(mode, "integrated-backend") == 0)
            puts("gcc.exe");
        else
            return fixture_program(mode, "cc1");
    } else if (strcmp(arg, "-print-prog-name=as") == 0) {
        return fixture_program(mode, "as");
    } else if (strcmp(arg, "-dumpmachine") == 0) {
        if (strcmp(mode, "invalid") == 0)
            fputs("x86_64-w64-mingw32\nsecond-line\n", stdout);
        else
            puts(strcmp(mode, "triple") == 0 ? "i686-w64-mingw32" : "x86_64-w64-mingw32");
    } else if (strcmp(arg, "-dumpfullversion") == 0) {
        return fixture_full_version(mode);
    } else if (strcmp(arg, "-dumpversion") == 0) {
        puts("16.2.0");
    } else {
        return 4;
    }
    return 0;
}

static bool fixture_environment(const char *dir, const char *mode)
{
    const char *old_path = getenv("PATH");
    static char path[32768];
    bool missing = strcmp(mode, "missing-compiler") == 0;
    int n = snprintf(path, sizeof(path), "%s%s%s", dir,
                     missing ? "" : ";", missing || !old_path ? "" : old_path);
    return n > 0 && (size_t)n < sizeof(path) &&
           SetEnvironmentVariableA("PATH", path) &&
           SetEnvironmentVariableA("TEMP", dir) &&
           SetEnvironmentVariableA("TMP", dir) &&
           SetEnvironmentVariableA("Z23_TEST_GCC_MODE", mode);
}

static int child_fingerprint(const char *dir, const char *mode)
{
    uint8_t first[32], repeat[32], zero[32] = {0};
    if (!fixture_environment(dir, mode))
        return 5;
    memset(first, 0xa5, sizeof(first));
    bool ok = mesh_distcc_local_toolchain_fp(first);
    /* Windows initializes process resources on first use. Measure repeated
     * uncached probes so persistent handle growth still fails the fixture. */
    DWORD before, after;
    HANDLE self = GetCurrentProcess();
    if (!GetProcessHandleCount(self, &before))
        return 6;
    for (unsigned i = 0; i < 2; i++) {
        mesh_distcc_test_reset_toolchain_cache();
        memset(repeat, 0xa5, sizeof(repeat));
        if (mesh_distcc_local_toolchain_fp(repeat) != ok ||
            memcmp(first, repeat, sizeof(first)) != 0) {
            puts("fingerprint repeat differed");
            return 7;
        }
    }
    if (!GetProcessHandleCount(self, &after))
        return 6;
    if (before != after) {
        printf("handles: %lu -> %lu\n", (unsigned long)before, (unsigned long)after);
        return 7;
    }
    if (ok) {
        char hex[65];
        hex_digest(first, hex);
        puts(hex);
    } else if (memcmp(first, zero, sizeof(first)) == 0) {
        puts("refused");
    } else {
        return 8;
    }
    return 0;
}

struct fixture {
    char dir[MAX_PATH + 32];
    char driver[MAX_PATH + 48];
    char backend[MAX_PATH + 48];
    char assembler[MAX_PATH + 48];
};

static bool make_fixture(struct fixture *test)
{
    char base[MAX_PATH], seed[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(base), base);
    if (!n || n >= sizeof(base) || !GetTempFileNameA(base, "zmd", 0, seed))
        return false;
    (void)snprintf(test->dir, sizeof(test->dir), "%s tool chain", seed);
    if (!DeleteFileA(seed) || !CreateDirectoryA(test->dir, NULL))
        return false;
    (void)snprintf(test->driver, sizeof(test->driver), "%s\\gcc.exe", test->dir);
    (void)snprintf(test->backend, sizeof(test->backend), "%s\\cc1.exe", test->dir);
    (void)snprintf(test->assembler, sizeof(test->assembler), "%s\\as.exe", test->dir);
    return true;
}

static bool remove_fixture(const struct fixture *test)
{
    (void)DeleteFileA(test->driver);
    (void)DeleteFileA(test->backend);
    (void)DeleteFileA(test->assembler);
    return RemoveDirectoryA(test->dir) &&
           GetFileAttributesA(test->dir) == INVALID_FILE_ATTRIBUTES;
}

static bool append_byte(const char *path)
{
    FILE *file = fopen(path, "ab");
    if (!file)
        return false;
    bool wrote = fputc(0x42, file) != EOF;
    return fclose(file) == 0 && wrote;
}

static bool fingerprint_case(const char *self, const struct fixture *test,
                             const char *mode, const char *reference,
                             bool same, char result[80])
{
    const char *const argv[] = { self, "--fingerprint", test->dir, mode, NULL };
    int status = zcl_spawn_capture(argv, result, 80, 45000);
    if (status == 0) {
        result[strcspn(result, "\r\n")] = '\0';
        if (strcmp(reference, "refused") == 0 ? strcmp(result, reference) == 0 :
            strlen(result) == 64 && ((strcmp(result, reference) == 0) == same))
            return true;
    }
    fprintf(stderr, "FAIL: %s probe exited %d with '%s'\n", mode, status, result);
    return false;
}

static bool fixture_mutations(const char *self, const struct fixture *test,
                              const char *reference)
{
    char baseline[80], result[80];
    /* The driver and frontend serve probes. The assembler only supplies PE bytes. */
    return CopyFileA(self, test->driver, TRUE) &&
           CopyFileA(self, test->backend, TRUE) &&
           CopyFileA(self, test->assembler, TRUE) &&
           fingerprint_case(self, test, "fixture", reference, false, baseline) &&
           fingerprint_case(self, test, "alias", baseline, true, result) &&
           fingerprint_case(self, test, "version", baseline, false, result) &&
           fingerprint_case(self, test, "triple", baseline, false, result) &&
           append_byte(test->assembler) &&
           fingerprint_case(self, test, "changed-assembler", baseline, false, result);
}

static bool fixture_refusals(const char *self, const struct fixture *test)
{
    char result[80];
    static const char *const modes[] = {
        "missing-backend", "integrated-backend", "failed-query",
        "truncated", "invalid", "embedded-nul",
    };
    for (size_t i = 0; i < sizeof(modes) / sizeof(*modes); i++)
        if (!fingerprint_case(self, test, modes[i], "refused", true, result))
            return false;

    if (!fingerprint_case(self, test, "wrong-frontend", "refused", true, result) ||
        !DeleteFileA(test->backend))
        return false;
    return append_byte(test->backend) &&
           fingerprint_case(self, test, "broken-backend", "refused", true, result);
}

static bool run_fixture(const char *reference)
{
    char self[4096], result[80];
    DWORD n = GetModuleFileNameA(NULL, self, sizeof(self));
    struct fixture test = {0};
    if (!n || n >= sizeof(self) || !make_fixture(&test))
        return false;
    bool ok = fingerprint_case(self, &test, "live", reference, true, result) &&
              fingerprint_case(self, &test, "missing-compiler", "refused", true, result) &&
              fixture_mutations(self, &test, reference) &&
              fixture_refusals(self, &test);
    return remove_fixture(&test) && ok;
}

static int live_acceptance(void)
{
    char driver[4096], version[256];
    DWORD chars = SearchPathA(NULL, "gcc.exe", NULL, sizeof(driver), driver, NULL);
    uint8_t expected[32], actual[32], repeated[32];
    if (!chars || chars >= sizeof(driver) ||
        !probe(driver, "-dumpfullversion", version, sizeof(version)) ||
        !oracle(driver, expected)) {
        fputs("FAIL: native GCC oracle\n", stderr);
        return 1;
    }
    if (!mesh_distcc_local_toolchain_fp(actual)) {
        fprintf(stderr, "FAIL: native mesh fingerprint refused GCC %s\n", version);
        return 1;
    }
    if (memcmp(expected, actual, sizeof(actual)) != 0 ||
        !mesh_distcc_local_toolchain_fp(repeated) ||
        memcmp(actual, repeated, sizeof(actual)) != 0) {
        fputs("FAIL: native fingerprint differs from oracle or repeat\n", stderr);
        return 1;
    }
    char hex[65];
    hex_digest(actual, hex);
    if (!run_fixture(hex)) {
        fputs("FAIL: native fingerprint fixtures or cleanup\n", stderr);
        return 1;
    }
    printf("PASS: native GCC %s fingerprint %s\n", version, hex);
    puts("PASS: repeat, spaced paths, component/version/triple changes, refusals");
    puts("PASS: zero handle growth and zero leftover fixture directories");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--fingerprint") == 0)
        return child_fingerprint(argv[2], argv[3]);
    if (argc == 2)
        return fixture_gcc(argv[1]);
    if (argc == 6 && strcmp(argv[1], "-quiet") == 0) {
        const char *mode = getenv("Z23_TEST_GCC_MODE");
        if (!mode)
            return 2;
        puts(strcmp(mode, "wrong-frontend") == 0 ? "\t.text" :
             "\t.ident\t\"GCC: fixture\"");
        return 0;
    }
    return argc == 1 ? live_acceptance() : 9;
}
