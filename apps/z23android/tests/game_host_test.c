/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#define _POSIX_C_SOURCE 200809L
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#include "game_host.h"
#include <assert.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if defined(_WIN32)
#include <direct.h>
#include <process.h>
#endif

/* mkdtemp(3) is POSIX-only. Windows fills the same trailing XXXXXX
 * template and creates it with _mkdir, which fails if the name exists.
 * POSIX returns mkdtemp(templ) unchanged. */
static char *ght_mkdtemp(char *templ)
{
#if defined(_WIN32)
    static unsigned seq;
    static const char digits[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    size_t len;
    if (!templ) {
        errno = EINVAL;
        return NULL;
    }
    len = strlen(templ);
    if (len < 6u || memcmp(templ + (len - 6u), "XXXXXX", 6u) != 0) {
        errno = EINVAL;
        return NULL;
    }
    for (int attempt = 0; attempt < 64; attempt++) {
        unsigned v = (unsigned)_getpid() * 747796405u + seq * 2891336453u;
        seq++;
        for (int i = 0; i < 6; i++) {
            templ[len - 6u + (size_t)i] = digits[v % 36u];
            v /= 36u;
        }
        if (_mkdir(templ) == 0) return templ;
        if (errno != EEXIST) return NULL;
    }
    errno = EEXIST;
    return NULL;
#else
    return mkdtemp(templ);
#endif
}
static atomic_bool alive = true;
bool zapp_relay_client_alive(int fd) { (void)fd; return atomic_load(&alive); }
bool zapp_auth_random(unsigned char *out, size_t n)
{
    static unsigned char value;
    memset(out, ++value, n); return true;
}
void zapp_auth_hex(const unsigned char *in, size_t n, char *out)
{
    static const char h[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[i*2] = h[in[i] >> 4]; out[i*2+1] = h[in[i] & 15]; }
    out[2*n] = 0;
}
static void script(const char *path, const char *tag)
{
    FILE *f = fopen(path, "w"); assert(f);
    assert(fprintf(f, "#!/bin/sh\nwhile IFS= read -r line; do printf '%%s\\n' '%s'; done\n", tag) > 0);
    assert(fclose(f) == 0); assert(chmod(path, 0700) == 0);
}
int main(void)
{
    char dir[] = "/tmp/z23-game-test-XXXXXX", path[256]; assert(ght_mkdtemp(dir));
    snprintf(path, sizeof(path), "%s/game", dir); script(path, "first");
    assert(zapp_game_host_configure(path));
    char token[65], image[65], other_token[65], other_image[65], reply[128];
    assert(zapp_game_host_start(-1, token, image, reply, sizeof(reply)) && !strcmp(reply, "first"));
    assert(!zapp_game_host_start(-1, other_token, other_image, reply, sizeof(reply)));
    assert(!zapp_game_host_call(-1, "wrong", "{}", other_image, reply, sizeof(reply)));
    assert(zapp_game_host_call(-1, token, "{}", other_image, reply, sizeof(reply)) && !strcmp(image, other_image));
    assert(!zapp_game_host_close("wrong")); assert(zapp_game_host_close(token));
    script(path, "second");
    assert(zapp_game_host_start(-1, other_token, other_image, reply, sizeof(reply)) && !strcmp(reply, "second"));
    assert(strcmp(image, other_image));
    assert(!zapp_game_host_call(-1, token, "{}", image, reply, sizeof(reply)));
    atomic_store(&alive, false);
    assert(!zapp_game_host_call(-1, other_token, "{}", image, reply, sizeof(reply)));
    atomic_store(&alive, true);
    assert(!zapp_game_host_close(other_token));
    assert(zapp_game_host_start(-1, token, image, reply, sizeof(reply)));
    struct timespec wait = {.tv_sec = 16}; nanosleep(&wait, NULL);
    assert(!zapp_game_host_call(-1, token, "{}", image, reply, sizeof(reply)));
    zapp_game_host_shutdown(); unlink(path); rmdir(dir);
    puts("game host lifecycle passed"); return 0;
}
