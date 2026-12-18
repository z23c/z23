/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Fingerprint the game module compiler and its dependency closure. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "devloop_game_module_build.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static bool hash_stream(int fd, unsigned char digest[SHA3_256_OUTPUT_SIZE], bool nonempty)
{
    struct stat info;
    if (fstat(fd, &info) || !S_ISREG(info.st_mode)) return false;
    if (nonempty && info.st_size == 0) return false;
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    unsigned char block[16384];
    for (;;) {
        ssize_t count = read(fd, block, sizeof block);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return false;
        if (count == 0) break;
        sha3_256_write(&hash, block, (size_t)count);
    }
    sha3_256_finalize(&hash, digest);
    return true;
}

bool zcl_game_module_hash_file(const char *path, unsigned char digest[SHA3_256_OUTPUT_SIZE],
                              bool sync)
{
    int fd = open(path, (sync ? O_RDWR : O_RDONLY) | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return false;
    bool ok = hash_stream(fd, digest, sync) && (!sync || fsync(fd) == 0);
    return close(fd) == 0 && ok;
}

enum { DEP_SPACE = -2, DEP_END = -3, DEP_INVALID = -4 };

/* GCC and Clang escape spaces and make metacharacters in -MD output. Leave
 * ambiguous backslash spellings uncached rather than guessing a pathname. */
static int dep_byte(FILE *file)
{
    int ch = fgetc(file);
    switch (ch) {
    case ' ': case '\t':
        return DEP_SPACE;
    case '\n':
        return DEP_END;
    case '\\':
        ch = fgetc(file);
        if (ch == '\n') return DEP_SPACE;
        return ch == ' ' || ch == '\t' || ch == '#' ? ch : DEP_INVALID;
    case '$':
        return fgetc(file) == '$' ? '$' : DEP_INVALID;
    case '#': case 0:
        return DEP_INVALID;
    default:
        return ch;
    }
}

static bool hash_dependencies(FILE *file, struct sha3_256_ctx *hash)
{
    char target[sizeof "game-module:"], dependency[PATH_MAX];
    if (!fgets(target, sizeof target, file) || strcmp(target, "game-module:"))
        return false;
    int ch;
    size_t count = 0, length = 0;
    while ((ch = dep_byte(file)) >= 0 || ch == DEP_SPACE || ch == DEP_END) {
        if (ch >= 0) {
            if (length + 1 == sizeof dependency) return false;
            dependency[length++] = (char)ch;
            continue;
        }
        if (length) {
            dependency[length] = '\0';
            unsigned char digest[SHA3_256_OUTPUT_SIZE];
            if (!zcl_game_module_hash_file(dependency, digest, false)) return false;
            sha3_256_write(hash, digest, sizeof digest);
            ++count;
            length = 0;
        }
        if (ch == DEP_END) return count > 0 && fgetc(file) == EOF && feof(file);
    }
    return false;
}

bool zcl_game_module_hash_deps(const char *path, unsigned char digest[SHA3_256_OUTPUT_SIZE])
{
    FILE *file = fopen(path, "r");
    if (!file) return false;
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    bool ok = hash_dependencies(file, &hash);
    if (fclose(file) != 0 || !ok) return false;
    sha3_256_finalize(&hash, digest);
    return true;
}

bool zcl_game_module_hash_compiler(const char *path, unsigned char digest[SHA3_256_OUTPUT_SIZE])
{
    struct stat st;
    if (stat(path, &st) || !S_ISREG(st.st_mode)) return false;
#if defined(__APPLE__)
    long nsec = st.st_ctimespec.tv_nsec;
#else
    long nsec = st.st_ctim.tv_nsec;
#endif
    const uint64_t stamp[] = {st.st_dev, st.st_ino, st.st_size, st.st_mtime, st.st_ctime, nsec};
    sha3_256((const unsigned char *)stamp, sizeof stamp, digest);
    return true;
}
