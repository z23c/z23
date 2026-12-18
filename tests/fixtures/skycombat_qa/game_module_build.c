/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Verify headless game module loading, cache timings, and failed builds. */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include "base/hex.h"
#include "base/serialize_le.h"
#include "json/json.h"
#include "sha3/sha3.h"

#include <dlfcn.h>
#include <errno.h>
#include <ftw.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

enum { SOURCE_COUNT = 4, SOURCE_LINES = 500, RECEIPT_CAP = 16384, HASH_HEX_CAP = 65 };

struct fixture {
    char root[PATH_MAX];
    char sources[SOURCE_COUNT][PATH_MAX];
    char image[PATH_MAX];
    char header[PATH_MAX];
    char receipt[PATH_MAX];
    char out_arg[PATH_MAX + sizeof("--out=")];
    char cache_arg[PATH_MAX + sizeof("--cache-dir=/cache")];
    char *plan_arg;
    char *builder;
    bool pch, win64;
    unsigned invalid;
};

struct stage {
    const char *name;
    unsigned hits;
    unsigned limit_us;
    unsigned edit_bonus;
    unsigned rule_bonus;
};

static bool format_path(char *out, size_t cap, const char *root, const char *leaf)
{
    int len = snprintf(out, cap, "%s/%s", root, leaf);
    return len >= 0 && (size_t)len < cap;
}

static bool set_paths(struct fixture *f)
{
    for (unsigned i = 0; i < SOURCE_COUNT; i++) {
        int len = snprintf(f->sources[i], sizeof(f->sources[i]), "%s/game%u.c", f->root, i);
        if (len < 0 || (size_t)len >= sizeof(f->sources[i]))
            return false;
    }
    return format_path(f->image, sizeof(f->image), f->root, f->win64 ? "game.dll" : "game.so") &&
           format_path(f->header, sizeof(f->header), f->root, "game_rules.h") &&
           format_path(f->receipt, sizeof(f->receipt), f->root, "receipt.json");
}

static unsigned turn_bonus(unsigned unit, unsigned line)
{
    return 13u + 11u * unit + 7u * line;
}

static unsigned turn_drag(unsigned unit, unsigned line)
{
    return 33u + 2u * unit + 4u * line;
}

static unsigned lead_in_lines(unsigned unit)
{
    if (unit == 0)
        return 5;
    return unit == 2 ? 4u : 3u;
}

static void write_lead_in(FILE *file, unsigned unit, unsigned bonus)
{
    if (unit == 0) {
        /* Preserve macro diagnostic behavior under the frozen -Werror flags. */
        fprintf(file, "#include \"raylib.h\"\n"
                      "#define GAME_STEADY_SCORE(x) ((x) == (x))\n"
                      "unsigned game_step_0(unsigned score) {\n"
                      "    Vector2 aircraft = {(float)(score & 255u), (float)((score >> 8) & 255u)};\n"
                      "    score += (unsigned)(aircraft.x + aircraft.y) + (GAME_STEADY_SCORE(score) ? %uu : 0u);\n",
                bonus);
        return;
    }
    if (unit == 2)
        fputs("#include \"game_rules.h\"\n", file);
    fprintf(file, "unsigned game_step_%u(unsigned);\n"
                  "unsigned game_step_%u(unsigned score) {\n"
                  "    score = game_step_%u(score) + %s;\n",
            unit - 1, unit, unit - 1, unit == 2 ? "game_rule(score)" : "0u");
}

static bool close_output(FILE *file)
{
    bool ok = !ferror(file);
    return fclose(file) == 0 && ok;
}

static bool write_source(const struct fixture *f, unsigned unit, unsigned bonus, bool broken)
{
    FILE *file = fopen(f->sources[unit], "w");
    if (!file)
        return false;
    if (unit == 0 && f->invalid != 1) {
        fprintf(file, "#include \"game_module_abi.h\"\n"
                      "static void bind_digest(const unsigned char *src, unsigned char *out) {\n"
                      "    for (unsigned i = 0; i < 32; ++i) out[i] = src[i] ^ %uu;\n}\n"
                      "ZGM_EXPORT const struct zgm_build_manifest zgm_module_manifest = "
                      "{%uu, sizeof(struct zgm_build_manifest), bind_digest};\n",
                f->invalid == 3 ? 1u : 0u, f->invalid == 2 ? 2u : 1u);
    }
    write_lead_in(file, unit, bonus);
    unsigned turns = SOURCE_LINES - lead_in_lines(unit) - 1u;
    for (unsigned line = 0; line < turns; line++) {
        fprintf(file, "    score = (score ^ %uu) * %uu;\n",
                turn_bonus(unit, line), turn_drag(unit, line));
    }
    fputs(broken ? "    return ; }\n" : "    return score; }\n", file);
    return close_output(file);
}

static bool write_header(const struct fixture *f, unsigned bonus, bool broken)
{
    FILE *file = fopen(f->header, "w");
    if (!file)
        return false;
    fprintf(file, "#define GAME_STEADY_RULE(x) ((x) == (x))\n"
                  "static inline unsigned game_rule(unsigned score) { return %s ? %uu : 0u; }\n",
            broken ? "((score) == (score))" : "GAME_STEADY_RULE(score)", bonus);
    return close_output(file);
}

static unsigned expected_score(unsigned score, const struct stage *stage)
{
    score += (score & 255u) + ((score >> 8) & 255u) + stage->edit_bonus;
    for (unsigned unit = 0; unit < SOURCE_COUNT; unit++) {
        if (unit == 2)
            score += stage->rule_bonus;
        unsigned turns = SOURCE_LINES - lead_in_lines(unit) - 1u;
        for (unsigned line = 0; line < turns; line++)
            score = (score ^ turn_bonus(unit, line)) * turn_drag(unit, line);
    }
    return score;
}

static bool check_loaded_score(const struct fixture *f, const struct stage *stage)
{
    void *module = dlopen(f->image, RTLD_NOW | RTLD_LOCAL);
    if (!module) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        return false;
    }
    void *symbol = dlsym(module, "game_step_3");
    unsigned (*advance)(unsigned);
    static_assert(sizeof(advance) == sizeof(symbol), "POSIX dlsym function pointer size");
    memcpy(&advance, &symbol, sizeof(advance));
    bool ok = advance && advance(0x61a4u) == expected_score(0x61a4u, stage) &&
              advance(0x0102u) == expected_score(0x0102u, stage);
    if (!ok)
        fprintf(stderr, "%s: game_step_3 missing or returned the wrong score\n", stage->name);
    return dlclose(module) == 0 && ok;
}

static bool image_hash(const struct fixture *f, char out[HASH_HEX_CAP])
{
    FILE *file = fopen(f->image, "rb");
    if (!file)
        return false;
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    unsigned char bytes[16384];
    size_t len;
    while ((len = fread(bytes, 1, sizeof(bytes), file)) != 0)
        sha3_256_write(&hash, bytes, len);
    bool ok = !ferror(file);
    if (fclose(file) != 0 || !ok)
        return false;
    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    sha3_256_finalize(&hash, digest);
    const unsigned char zero[sizeof(digest)] = {0};
    zcl_hex_encode(digest, sizeof(digest), out);
    return memcmp(digest, zero, sizeof(digest)) != 0;
}

[[noreturn]] static void exec_builder(struct fixture *f, FILE *output)
{
    int fd = fileno(output);
    if (dup2(fd, STDOUT_FILENO) < 0)
        _exit(126);
    if (fd != STDOUT_FILENO)
        close(fd);
    char jobs[] = "--jobs=4";
    char pch[] = "--pch";
    char *args[8 + SOURCE_COUNT] = {f->builder, f->plan_arg, f->out_arg, f->cache_arg, jobs};
    unsigned count = 5;
    if (f->win64)
        args[count++] = "--target=win64";
    if (f->pch)
        args[count++] = pch;
    for (unsigned i = 0; i < SOURCE_COUNT; i++)
        args[count++] = f->sources[i];
    execv(f->builder, args);
    perror(f->builder);
    _exit(127);
}

static int wait_for_build(pid_t child)
{
    int status;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0 || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

static int run_builder(struct fixture *f, char receipt[RECEIPT_CAP], size_t *len)
{
    FILE *output = fopen(f->receipt, "w+");
    if (!output)
        return -1;
    pid_t child = fork();
    if (child == 0)
        exec_builder(f, output);
    int code = child < 0 ? -1 : wait_for_build(child);
    if (fseek(output, 0, SEEK_SET) != 0) {
        fclose(output);
        return -1;
    }
    *len = fread(receipt, 1, RECEIPT_CAP, output);
    bool ok = !ferror(output);
    if (fclose(output) != 0 || !ok || *len == RECEIPT_CAP)
        return -1;
    if (fwrite(receipt, 1, *len, stdout) != *len || fflush(stdout) == EOF)
        return -1;
    return code;
}

static bool text_is(const struct json_value *receipt, const char *field, const char *want)
{
    const char *actual = json_get_str(json_get(receipt, field));
    return actual && strcmp(actual, want) == 0;
}

static int64_t number(const struct json_value *receipt, const char *field)
{
    const struct json_value *actual = json_get(receipt, field);
    return actual && actual->type == JSON_INT ? actual->val.i : -1;
}

static bool valid_timings(const struct json_value *r, const struct stage *stage)
{
    int64_t total = number(r, "total_us");
    return number(r, "compile_us") >= 0 && number(r, "link_us") >= 0 &&
           total > 0 && (!stage->limit_us || total < stage->limit_us);
}

static bool receipt_matches(const struct json_value *r, const struct fixture *f,
                            const struct stage *stage, const char *digest)
{
    if (!text_is(r, "target", f->win64 ? "win64" : "linux") ||
        json_get_bool(json_get(r, "pch_hit")) != (f->pch && stage->hits > 0))
        return false;
    return text_is(r, "schema", "zcl.game_module_build.v1") &&
           json_get_bool(json_get(r, "ok")) &&
           text_is(r, "so_path", f->image) && text_is(r, "image_sha3", digest) &&
           number(r, "sources") == SOURCE_COUNT && number(r, "make_invocations") == 0 &&
           number(r, "cache_hits") == stage->hits &&
           number(r, "cache_misses") == SOURCE_COUNT - stage->hits &&
           valid_timings(r, stage);
}

static bool check_dll(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    unsigned char dos[64], pe[26];
    bool ok = fread(dos, 1, sizeof dos, file) == sizeof dos &&
              !memcmp(dos, "MZ", 2) && fseek(file, zcl_read_u32_le(dos + 60), SEEK_SET) == 0 &&
              fread(pe, 1, sizeof pe, file) == sizeof pe &&
              !memcmp(pe, "PE\0\0", 4) && zcl_read_u16_le(pe + 4) == 0x8664 &&
              (zcl_read_u16_le(pe + 22) & 0x2000) && zcl_read_u16_le(pe + 24) == 0x20b;
    return fclose(file) == 0 && ok;
}

static bool check_build(struct fixture *f, const struct stage *stage, char digest[HASH_HEX_CAP])
{
    char raw[RECEIPT_CAP];
    size_t len;
    int code = run_builder(f, raw, &len);
    if (code != 0 || !image_hash(f, digest)) {
        fprintf(stderr, "%s: builder exit %d or unreadable module image\n", stage->name, code);
        return false;
    }
    struct json_value receipt = {0};
    bool ok = json_read(&receipt, raw, len) && receipt_matches(&receipt, f, stage, digest);
    json_free(&receipt);
    if (!ok)
        fprintf(stderr, "%s: invalid receipt (expected %u hits, %u misses, limit %u us)\n",
                stage->name, stage->hits, SOURCE_COUNT - stage->hits, stage->limit_us);
    return ok && (f->win64 ? check_dll(f->image) : check_loaded_score(f, stage));
}

static bool check_failure(struct fixture *f, const struct stage *stage, const char *good)
{
    char raw[RECEIPT_CAP];
    size_t len;
    int code = run_builder(f, raw, &len);
    char digest[HASH_HEX_CAP];
    if (len || code <= 0 || code >= 126 || !image_hash(f, digest) || strcmp(digest, good) != 0) {
        fprintf(stderr, "compile failure: expected nonzero exit and the prior module bytes\n");
        return false;
    }
    return f->win64 ? check_dll(f->image) : check_loaded_score(f, stage);
}

static bool reject_invalid_inputs(struct fixture *f, const struct stage *stage, const char *good)
{
    if (f->win64) {
        f->invalid = 1;
        return write_source(f, 0, stage->edit_bonus, false) && check_failure(f, stage, good);
    }
    for (f->invalid = 1; f->invalid <= 3; ++f->invalid)
        if (!write_source(f, 0, stage->edit_bonus, false) || !check_failure(f, stage, good))
            return false;
    f->invalid = 0;
    return write_source(f, 0, stage->edit_bonus, false) &&
           write_source(f, 1, 0, true) && check_failure(f, stage, good) &&
           write_source(f, 1, 0, false) && write_header(f, stage->rule_bonus, true) &&
           check_failure(f, stage, good);
}

static bool exercise(struct fixture *f)
{
    snprintf(f->out_arg, sizeof(f->out_arg), "--out=%s", f->image);
    snprintf(f->cache_arg, sizeof(f->cache_arg), "--cache-dir=%s/cache", f->root);
    if (!write_header(f, 3, false))
        return false;
    for (unsigned i = 0; i < SOURCE_COUNT; i++) {
        if (!write_source(f, i, 1, false))
            return false;
    }

    const struct stage cold = {.name = "cold", .edit_bonus = 1, .rule_bonus = 3};
    const struct stage warm = {"warm", 4, 200000, 1, 3};
    const struct stage edit = {"one source edit", 3, 800000, 7, 3};
    const struct stage header = {"one header edit", 3, 800000, 7, 13};
    char before[HASH_HEX_CAP], after[HASH_HEX_CAP], after_header[HASH_HEX_CAP];
    if (!check_build(f, &cold, before) || !check_build(f, &warm, before) ||
        !write_source(f, 0, edit.edit_bonus, false) || !check_build(f, &edit, after) ||
        !write_header(f, header.rule_bonus, false) || !check_build(f, &header, after_header))
        return false;
    if (strcmp(before, after) == 0 || strcmp(after, after_header) == 0) {
        fprintf(stderr, "edited source and edited header must each change the module digest\n");
        return false;
    }
    return reject_invalid_inputs(f, &header, after_header);
}

static int remove_entry(const char *path, const struct stat *st, int type, struct FTW *entry)
{
    (void)st;
    (void)type;
    (void)entry;
    return remove(path);
}

static bool valid_args(int argc, char *argv[])
{
    return argc >= 3 && argc <= 5 && (argc < 4 || !strcmp(argv[3], "--pch")) &&
           (argc < 5 || !strcmp(argv[4], "--target=win64"));
}

int main(int argc, char *argv[])
{
    if (!valid_args(argc, argv)) {
        fprintf(stderr, "usage: %s BUILDER PLAN [--pch [--target=win64]]\n", argv[0]);
        return 2;
    }
    char plan_arg[PATH_MAX + sizeof("--plan=")];
    int written = snprintf(plan_arg, sizeof(plan_arg), "--plan=%s", argv[2]);
    if (written < 0 || (size_t)written >= sizeof(plan_arg)) {
        fprintf(stderr, "plan path too long\n");
        return 2;
    }
    struct fixture f = {.plan_arg = plan_arg, .builder = argv[1], .pch = argc >= 4, .win64 = argc == 5};
    const char *tmp = getenv("TMPDIR");
    if (!format_path(f.root, sizeof(f.root), tmp && *tmp ? tmp : "/tmp", "z23-game-module.XXXXXX") ||
        !mkdtemp(f.root)) {
        fprintf(stderr, "cannot create game module fixture directory\n");
        return 1;
    }
    bool ok = set_paths(&f) && exercise(&f);
    if (nftw(f.root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0) {
        perror(f.root);
        ok = false;
    }
    fprintf(stderr, "skycombat game module fixture %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
