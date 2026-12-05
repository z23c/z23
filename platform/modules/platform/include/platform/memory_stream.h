/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * One read-only FILE stream over a caller-owned buffer, on both platform arms.
 *
 * fmemopen(3) is POSIX-only: the Windows C runtime neither declares nor
 * exports it, so a caller that reaches for it is an implicit declaration
 * under GCC 14 and later and an int-to-pointer result that slips past the
 * usual `if (!fp)` guard. Line-oriented readers (fgets) over an in-memory
 * blob use this instead. */
#ifndef ZCL_PLATFORM_MEMORY_STREAM_H
#define ZCL_PLATFORM_MEMORY_STREAM_H

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#if !defined(_WIN32)
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#endif

/* Open `len` bytes of `data` for reading. An empty buffer is EINVAL on both
 * arms (fmemopen refuses it too). POSIX streams read the buffer in place, so
 * `data` must outlive the stream; the Windows arm copies the bytes into an
 * anonymous temporary file that the runtime deletes on fclose. Returns NULL
 * with errno set on failure. Close with fclose(). */
static inline FILE *platform_memory_stream_open_read(const void *data, size_t len)
{
    if (!data || len == 0) {
        errno = EINVAL;
        return NULL;
    }
#if defined(_WIN32)
    FILE *fp = tmpfile();
    if (!fp) return NULL;
    if (fwrite(data, 1, len, fp) != len || fflush(fp) != 0 ||
        fseek(fp, 0, SEEK_SET) != 0) {
        int saved = errno ? errno : EIO;
        (void)fclose(fp);
        errno = saved;
        return NULL;
    }
    return fp;
#else
    /* fmemopen takes a non-const buffer but a "r" stream never writes it. */
    return fmemopen((void *)(uintptr_t)data, len, "r");
#endif
}

/* Close with fclose(). On POSIX a nonempty TMPDIR is used as supplied,
 * and the file is unlinked before the stream is returned. */
static inline FILE *platform_tmpfile(void)
{
#if defined(_WIN32)
    return tmpfile();
#else
    const char *dir = getenv("TMPDIR");
    if (!dir || !*dir) dir = "/tmp";

    size_t len = strlen(dir);
    while (len > 0 && dir[len - 1] == '/') --len;

    static const char suffix[] = "/z23-stream.XXXXXX";
    char path[4096];
    if (len > sizeof(path) - sizeof(suffix)) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    memcpy(path, dir, len);
    memcpy(path + len, suffix, sizeof(suffix));

    int fd = mkstemp(path);
    if (fd < 0) return NULL;

    int removed;
    do {
        removed = unlink(path);
    } while (removed < 0 && errno == EINTR);

    FILE *stream = NULL;
    if (removed == 0) stream = fdopen(fd, "w+b");
    if (!stream) {
        int saved = errno;
        (void)close(fd);
        errno = saved;
    }
    return stream;
#endif
}

#endif
