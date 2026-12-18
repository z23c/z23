/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "zgamestarter/zgamestarter.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <direct.h>
#include <process.h>
#define make_dir(p) _mkdir(p)
#define rmdir _rmdir
#define getpid _getpid
#else
#include <sys/stat.h>
#include <unistd.h>
#define make_dir(p) mkdir(p, 0700)
#endif

static const char *const paths[] = {
    "src/main.c", "Makefile", "assets.json", "README.md", "LICENSE"
};

static void discovery(void)
{
    struct zgs_template_info t;
    assert(zgs_template_count() == 4);
    assert(!zgs_template_get(4, &t));
    assert(!zgs_template_get(0, NULL));
    assert(!zgs_template_find(NULL, &t));
    assert(!zgs_template_find("unknown", &t));
    assert(!zgs_template_find("3d-sandbox", NULL));
    assert(zgs_validate_project_name("0"));
    assert(zgs_validate_project_name("a_b-9"));
    char name[50];
    memset(name, 'a', 49);
    name[49] = 0;
    assert(!zgs_validate_project_name(name));
    name[48] = 0;
    assert(zgs_validate_project_name(name));
    const char *bad[] = {NULL, "", ".", "..", "a..b", "../a", "a/b", "a\\b",
                         "a b", "A", "-a", "_a", "a\n", "a$"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i)
        assert(!zgs_validate_project_name(bad[i]));
}

static void join(char path[128], const char *dir, const char *file)
{
    int n = snprintf(path, 128, "%s/%s", dir, file);
    assert(n > 0 && n < 128);
}

static size_t check_files(const char *dir, size_t index)
{
    const char *markers[] = {"g->orbit", "collide(", "g->pitch", "reconcile("};
    const char *tokens[] = {markers[index], "-std=c23", "z23://asset/",
                            "# my_game", "Apache-2.0"};
    size_t bytes = 0;
    for (size_t i = 0; i < 5; ++i) {
        char path[128], data[8192];
        join(path, dir, paths[i]);
        FILE *f = fopen(path, "rb");
        assert(f);
        size_t n = fread(data, 1, sizeof data, f);
        assert(n && n < sizeof data && feof(f));
        assert(!fclose(f));
        data[n] = 0;
        assert(strstr(data, tokens[i]));
        if (!i) {
            assert(strstr(data, "--selftest"));
            assert(strstr(data, "--ticks="));
            assert(strstr(data, "int main("));
        }
        bytes += n;
    }
    return bytes;
}

static void test_game(const char *base, size_t i)
{
    struct zgs_template_info t, found;
    assert(zgs_template_get(i, &t));
    assert(zgs_template_find(t.slug, &found));
    assert(found.id == i && t.id == i && t.file_count == 5);
    char dir[128], path[128];
    join(dir, base, t.slug);
    if (!i) assert(!make_dir(dir));
    struct zgs_scaffold_result r;
    assert(zgs_scaffold_project(dir, "my_game", t.id, &r) == ZGS_OK);
    assert(r.files_written == 5 && check_files(dir, i) == r.bytes_written);
    assert(zgs_scaffold_project(dir, "other", t.id, &r) == ZGS_UNSAFE_DEST);
    assert(!r.files_written && !r.bytes_written);
    for (size_t k = 0; k < 5; ++k) {
        join(path, dir, paths[k]);
        assert(!remove(path));
    }
    join(path, dir, "src");
    assert(!rmdir(path));
    assert(!rmdir(dir));
}

static void refuse(const char *base)
{
    struct zgs_scaffold_result r;
    assert(zgs_scaffold_project(base, "..", 0, &r) == ZGS_INVALID);
    assert(zgs_scaffold_project(base, "ok", 4, &r) == ZGS_INVALID);
    assert(zgs_scaffold_project(NULL, "ok", 0, &r) == ZGS_INVALID);
    assert(zgs_scaffold_project(base, "ok", 0, NULL) == ZGS_INVALID);
    char path[128];
    join(path, base, ".keep");
    FILE *f = fopen(path, "wbx");
    assert(f && fputc('x', f) == 'x' && !fclose(f));
    assert(zgs_scaffold_project(base, "ok", 0, &r) == ZGS_UNSAFE_DEST);
    assert(!remove(path));
#ifndef _WIN32
    char link[128], target[128];
    join(link, base, "link");
    join(target, base, "empty");
    assert(!make_dir(target));
    assert(!symlink("empty", link));
    assert(zgs_scaffold_project(link, "ok", 0, &r) == ZGS_UNSAFE_DEST);
    join(path, link, "child");
    assert(zgs_scaffold_project(path, "ok", 0, &r) == ZGS_UNSAFE_DEST);
    assert(!unlink(link));
    assert(!rmdir(target));
#endif
}

int main(void)
{
    discovery();
    char base[32];
    snprintf(base, sizeof base, ".zgs-%lu", (unsigned long)getpid());
    assert(!make_dir(base));
    refuse(base);
    for (size_t i = 0; i < 4; ++i) test_game(base, i);
    assert(!rmdir(base));
    puts("All four starters passed.");
    return 0;
}
