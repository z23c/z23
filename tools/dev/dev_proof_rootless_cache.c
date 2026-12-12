/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Restore signed build objects and persist a protected verdict checkpoint. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#elif !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "dev_proof_warm_tu_index.h"
#include "dev_proof_budget.h"
#include "devloop.h"
#include "dev_proof_rootless_engine.h"
#include "dev_proof_signer.h"
#include "dev_proof_signer_pq.h"
#include <stdio.h>
#include <string.h>

static bool result(char *why, size_t cap, const char *failure)
{
    if (!why || !cap) return failure == NULL;
    if (failure) (void)snprintf(why, cap, "%s", failure);
    else why[0] = 0;
    return failure == NULL;
}
#if !defined(_WIN32)
#include "base/cleanse.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "platform/fd_path.h"
#include "platform/private_file.h"
#include "sha3/sha3.h"
#include "vcs/vcs_object.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#define DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#define WARM_STORE_ENV "ZCL_DEV_PROOF_WARM_STORE"
static int open_directory(const char *path, bool create)
{
    if (!path || path[0] != '/' || !path[1] || strlen(path) >= PATH_MAX)
        return -1;
    char parts[PATH_MAX];
    memcpy(parts, path + 1, strlen(path));
    int fd = open("/", DIR_FLAGS);
    for (char *part = parts, *slash; fd >= 0 && part; part = slash) {
        slash = strchr(part, '/');
        if (slash) *slash++ = 0;
        int next = -1;
        if (*part && strcmp(part, ".") && strcmp(part, "..")) {
            if (create && mkdirat(fd, part, 0700) != 0 && errno != EEXIST) {
                (void)close(fd);
                return -1;
            }
            next = openat(fd, part, DIR_FLAGS);
        } else {
            errno = EINVAL;
        }
        int saved = errno;
        (void)close(fd);
        errno = saved;
        fd = next;
    }
    return fd;
}
static bool digest_root(const char *hex, uint8_t out[32])
{
    return hex && strlen(hex) == 64 && zcl_hex_decode(hex, out, 32);
}
static bool warm_closure(const struct zcl_dev_rootless_warm_epoch *epoch, uint8_t out[32])
{
    static const uint8_t domain[] = "z23.rootless.build-closure.v1";
    uint8_t source[32], tree[32];
    if (!epoch || !epoch->build || !epoch->id || !epoch->id[0] ||
        !digest_root(epoch->source_id, source) || !digest_root(epoch->source_tree, tree))
        return false;
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, domain, sizeof(domain));
    sha3_256_write(&hash, source, sizeof(source));
    sha3_256_write(&hash, tree, sizeof(tree));
    static_assert(sizeof(*epoch->build) == 128);
    sha3_256_write(&hash, (const uint8_t *)epoch->build, sizeof(*epoch->build));
    sha3_256_write(&hash, (const uint8_t *)epoch->id, strlen(epoch->id));
    sha3_256_finalize(&hash, out);
    return true;
}

static const char *warm_store(void)
{
#if defined(__linux__)
    const char *store = getenv(WARM_STORE_ENV);
    return store && store[0] == '/' && zcl_dev_rootless_confinement_armed() ? store : NULL;
#else
    return NULL;
#endif
}

/* Borrow the existing PQ identity. Key creation and its publication stay
 * with the signer. Both the encoded and decoded secret are cleansed. */
static bool warm_secret(uint8_t sk[96])
{
    uint8_t pub[48], sig[ZCL_DEV_PROOF_PQ_SIG_BYTES];
    static const uint8_t domain[] = "z23.rootless.warm-key-init.v1";
    bool present;
    if ((!zcl_dev_proof_pq_public(pub, &present, NULL) || !present) &&
        !zcl_dev_proof_pq_sign(domain, sizeof(domain), pub, sig, NULL))
        return false;
    char path[PATH_MAX], hex[194] = {0};
    struct platform_private_file file;
    platform_private_file_init(&file);
    uint64_t size;
    bool ok = zcl_dev_proof_pq_paths(path, sizeof(path), NULL, 0) &&
        platform_private_file_open_observation(path, &file) &&
        platform_private_file_validate_owner_private(&file) &&
        platform_private_file_size(&file, &size) && (size == 192 || size == 193) &&
        platform_private_file_read_at(&file, hex, (size_t)size, 0) &&
        (size == 192 || hex[192] == '\n');
    platform_private_file_close(&file);
    hex[192] = 0;
    ok = ok && zcl_hex_decode(hex, sk, 96) && zcl_dev_proof_ct_equal(sk + 48, pub, 48);
    memory_cleanse(hex, sizeof(hex));
    return ok;
}
#endif
#if defined(__linux__)
#include <stdatomic.h>

#define TU_READ (O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
#define TU_WRITE (O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)

struct warm_tu_paths {
    char dir[PATH_MAX], object[PATH_MAX], dep[PATH_MAX];
    const char *cwd_identity, *object_arg, *dep_arg;
};

struct warm_tu_manifest {
    uint8_t digest[2][32];
    uint8_t signature[ZCL_DEV_PROOF_PQ_SIG_BYTES];
};

static const char *const tu_members[] = {"unit.o", "unit.d"};
static const uint8_t tu_domain[] = "z23.rootless.warm-tu-manifest.v1";

static bool tu_path(const char *root, const char *name, char out[PATH_MAX])
{
    int n = name[0] == '/' ? snprintf(out, PATH_MAX, "%s", name) :
                            snprintf(out, PATH_MAX, "%s/%s", root, name);
    return n > 0 && n < PATH_MAX && zcl_action_root_builtin_dir_canonical(out);
}

static const char *tu_arg(const struct zcl_action_root_request *r, const char *flag)
{
    const char *value = NULL;
    for (size_t i = 1; i + 1 < r->argc; ++i) {
        if (strcmp(r->argv[i], flag)) continue;
        if (value) return NULL;
        value = r->argv[++i];
    }
    return value;
}

static bool tu_paths_match(const struct warm_tu_paths *p, const char *closure)
{
    size_t n = strlen(p->object);
    return n >= 3 && !strcmp(p->object + n - 2, ".o") && !strcmp(p->dep, closure) &&
        strlen(p->dep) == n && !strcmp(p->dep + n - 2, ".d") &&
        !memcmp(p->object, p->dep, n - 2);
}

static bool tu_paths(const struct zcl_action_root_request *r, struct warm_tu_paths *p)
{
    if (!r || !r->root || !r->argv || !r->depfile) return false;
    p->cwd_identity = zcl_dev_warm_tu_cwd_identity(r);
    p->object_arg = tu_arg(r, "-o");
    p->dep_arg = tu_arg(r, "-MF");
    char closure[PATH_MAX];
    if (!p->object_arg || !p->dep_arg || !tu_path(r->root, p->object_arg, p->object) ||
        !tu_path(r->root, p->dep_arg, p->dep) || !tu_path(r->root, r->depfile, closure) ||
        !tu_paths_match(p, closure))
        return false;
    size_t parent = (size_t)(strrchr(p->object, '/') - p->object);
    memcpy(p->dir, p->object, parent);
    p->dir[parent] = 0;
    return true;
}

static bool tu_observed_action(const struct zcl_action_root_request *r)
{
    return r && r->stage_kind && !strcmp(r->stage_kind, "c23.compile.observed") &&
        r->stage_version == 1 && !r->linker.links &&
        !r->virtual_input_path && !r->virtual_input_token;
}

static int tu_regular(int dir, const char *name)
{
    int fd = openat(dir, name, TU_READ);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1)
        return fd;
    (void)close(fd);
    return -1;
}

static const char *tu_leaf(const char *path)
{
    return strrchr(path, '/') + 1;
}

enum {
    TU_LEX_CODE, TU_LEX_LINE, TU_LEX_BLOCK, TU_LEX_STAR,
    TU_LEX_STRING, TU_LEX_CHAR, TU_LEX_SLASH, TU_LEX_PERCENT,
    TU_LEX_ESCAPED, TU_LEX_ANGLE,
};
enum { TU_DIRECTIVE_NONE, TU_DIRECTIVE_HASH, TU_DIRECTIVE_INCLUDE, TU_DIRECTIVE_OTHER };
enum { TU_INCLUDE_WAIT, TU_INCLUDE_QUOTE, TU_INCLUDE_ANGLE, TU_INCLUDE_DONE };

static bool tu_newline(char ch)
{
    return ch == '\n' || ch == '\r';
}

static bool tu_space(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\v' || ch == '\f';
}

static bool tu_ident(char ch)
{
    unsigned char c = (unsigned char)ch;
    return c == '_' || c >= 0x80 || (c >= 'a' && c <= 'z') ||
        (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static void tu_word_reset(struct zcl_dev_warm_tu_lexer *state)
{
    state->word_length = 0;
    state->word_overflow = false;
    state->word[0] = 0;
}

static bool tu_word_forbidden(const struct zcl_dev_warm_tu_lexer *state)
{
    if (state->word_overflow) return false;
    if (!strcmp(state->word, "__TIME__") || !strcmp(state->word, "__DATE__") ||
        !strcmp(state->word, "__TIMESTAMP__") || !strcmp(state->word, "__has_embed"))
        return true;
    return false;
}

static bool tu_directive_word(struct zcl_dev_warm_tu_lexer *state)
{
    bool next = !state->word_overflow && !strcmp(state->word, "include_next");
    if (next && !(state->policy & ZCL_DEV_WARM_TU_LEX_SYSTEM)) return false;
    if (!state->word_overflow &&
        (!strcmp(state->word, "include") || next)) {
        state->directive = TU_DIRECTIVE_INCLUDE;
        state->include_form = TU_INCLUDE_WAIT;
    } else {
        state->directive = TU_DIRECTIVE_OTHER;
    }
    return true;
}

static bool tu_word_finish(struct zcl_dev_warm_tu_lexer *state)
{
    if (!state->word_length) return true;
    bool ok = state->directive == TU_DIRECTIVE_HASH ?
        tu_directive_word(state) : !tu_word_forbidden(state);
    tu_word_reset(state);
    return ok;
}

static bool tu_word_append(struct zcl_dev_warm_tu_lexer *state, char ch)
{
    if (state->word_length >= sizeof(state->word) - 1) {
        state->word_overflow = true;
    } else {
        state->word[state->word_length++] = ch;
        state->word[state->word_length] = 0;
    }
    return state->directive != TU_DIRECTIVE_HASH || state->word_overflow ||
        (strcmp(state->word, "line") && strcmp(state->word, "embed"));
}

static void tu_include_start(struct zcl_dev_warm_tu_lexer *state)
{
    state->component = 0;
    state->dots = 0;
    state->path_length = 0;
    state->path_first = 0;
}

static bool tu_include_separator(struct zcl_dev_warm_tu_lexer *state, char ch)
{
    if ((state->component == 2 && state->dots == 2) ||
        !state->path_length || ch == '\\') return false;
    state->component = 0;
    state->dots = 0;
    return true;
}

static bool tu_include_drive(const struct zcl_dev_warm_tu_lexer *state, char ch)
{
    char first = state->path_first;
    bool alpha = (first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z');
    return state->path_length == 1 && ch == ':' && alpha;
}

static bool tu_include_byte(struct zcl_dev_warm_tu_lexer *state, char ch)
{
    if (state->policy & ZCL_DEV_WARM_TU_LEX_SYSTEM) return true;
    if (ch == '/' || ch == '\\') return tu_include_separator(state, ch);
    if (tu_include_drive(state, ch)) return false;
    if (!state->path_length) state->path_first = ch;
    if (state->path_length < 2) ++state->path_length;
    if (state->component < 3) {
        ++state->component;
        state->dots = ch == '.' ? state->dots + 1 : 3;
    }
    return true;
}

static bool tu_include_finish(const struct zcl_dev_warm_tu_lexer *state)
{
    return (state->policy & ZCL_DEV_WARM_TU_LEX_SYSTEM) ||
        state->component != 2 || state->dots != 2;
}

static bool tu_code_newline(struct zcl_dev_warm_tu_lexer *state)
{
    if (!tu_word_finish(state)) return false;
    state->directive = TU_DIRECTIVE_NONE;
    state->include_form = TU_INCLUDE_WAIT;
    state->not_bol = false;
    return true;
}

static bool tu_code_hash(struct zcl_dev_warm_tu_lexer *state)
{
    if (!tu_word_finish(state)) return false;
    state->directive = TU_DIRECTIVE_HASH;
    state->include_form = TU_INCLUDE_WAIT;
    state->not_bol = true;
    return true;
}

static bool tu_code_byte(struct zcl_dev_warm_tu_lexer *state, char ch)
{
    if (tu_newline(ch)) return tu_code_newline(state);
    if (tu_space(ch)) return tu_word_finish(state);
    if (!state->not_bol && ch == '#') return tu_code_hash(state);
    state->not_bol = true;
    if (state->directive == TU_DIRECTIVE_HASH && ch >= '0' && ch <= '9') {
        if (state->policy & ZCL_DEV_WARM_TU_LEX_RELOCATE) return false;
        state->directive = TU_DIRECTIVE_OTHER;
    }
    if (tu_ident(ch)) {
        if (state->directive == TU_DIRECTIVE_INCLUDE &&
            state->include_form == TU_INCLUDE_WAIT)
            state->include_form = TU_INCLUDE_DONE;
        return tu_word_append(state, ch);
    }
    if (state->directive == TU_DIRECTIVE_HASH) state->directive = TU_DIRECTIVE_OTHER;
    if (state->directive == TU_DIRECTIVE_INCLUDE &&
        state->include_form == TU_INCLUDE_WAIT)
        state->include_form = TU_INCLUDE_DONE;
    return tu_word_finish(state);
}

static bool tu_lex_byte(struct zcl_dev_warm_tu_lexer *state, char ch);

static bool tu_literal_start(struct zcl_dev_warm_tu_lexer *state, unsigned mode)
{
    if (!tu_word_finish(state)) return false;
    state->not_bol = true;
    if (state->directive == TU_DIRECTIVE_INCLUDE &&
        state->include_form == TU_INCLUDE_WAIT) {
        state->include_form = mode == TU_LEX_STRING ? TU_INCLUDE_QUOTE : TU_INCLUDE_DONE;
        if (mode == TU_LEX_STRING) tu_include_start(state);
    } else if (state->directive == TU_DIRECTIVE_HASH) {
        state->directive = TU_DIRECTIVE_OTHER;
    }
    state->mode = mode;
    return true;
}

static bool tu_angle_byte(struct zcl_dev_warm_tu_lexer *state, char ch)
{
    if (ch != '>') return tu_include_byte(state, ch);
    if (!tu_include_finish(state)) return false;
    state->include_form = TU_INCLUDE_DONE;
    state->mode = TU_LEX_CODE;
    return true;
}

static bool tu_literal_byte(struct zcl_dev_warm_tu_lexer *state, char ch)
{
    if (ch == '\\') {
        state->escaped_mode = state->mode;
        state->mode = TU_LEX_ESCAPED;
        return true;
    }
    if (tu_newline(ch)) return false;
    if (state->mode == TU_LEX_ANGLE) return tu_angle_byte(state, ch);
    bool closing = (state->mode == TU_LEX_STRING && ch == '"') ||
        (state->mode == TU_LEX_CHAR && ch == '\'');
    if (closing) {
        if (state->mode == TU_LEX_STRING && state->include_form == TU_INCLUDE_QUOTE) {
            if (!tu_include_finish(state)) return false;
            state->include_form = TU_INCLUDE_DONE;
        }
        state->mode = TU_LEX_CODE;
        return true;
    }
    return state->mode != TU_LEX_STRING || state->include_form != TU_INCLUDE_QUOTE ||
        tu_include_byte(state, ch);
}

static bool tu_comment_byte(struct zcl_dev_warm_tu_lexer *state, char ch)
{
    if (ch == '\\') {
        state->escaped_mode = state->mode;
        state->mode = TU_LEX_ESCAPED;
        return true;
    }
    if (state->mode == TU_LEX_LINE) {
        if (!tu_newline(ch)) return true;
        state->mode = TU_LEX_CODE;
        return tu_code_newline(state);
    }
    if (state->mode == TU_LEX_STAR && ch == '/') {
        state->mode = TU_LEX_CODE;
        return true;
    }
    state->mode = ch == '*' ? TU_LEX_STAR : TU_LEX_BLOCK;
    return !tu_newline(ch) || tu_code_newline(state);
}

static bool tu_escaped_byte(struct zcl_dev_warm_tu_lexer *state, char ch)
{
    if (tu_newline(ch)) {
        state->mode = state->escaped_mode;
        state->continued_cr = ch == '\r';
        return true;
    }
    if (state->escaped_mode == TU_LEX_CODE) return false;
    if (state->escaped_mode == TU_LEX_STRING) {
        state->mode = TU_LEX_STRING;
        return state->include_form != TU_INCLUDE_QUOTE ||
            (state->policy & ZCL_DEV_WARM_TU_LEX_SYSTEM);
    }
    if (state->escaped_mode == TU_LEX_CHAR) {
        state->mode = TU_LEX_CHAR;
        return true;
    }
    if (state->escaped_mode == TU_LEX_ANGLE &&
        !(state->policy & ZCL_DEV_WARM_TU_LEX_SYSTEM)) return false;
    state->mode = state->escaped_mode;
    return tu_lex_byte(state, ch);
}

static bool tu_pending_byte(struct zcl_dev_warm_tu_lexer *state, char ch)
{
    if (state->mode == TU_LEX_SLASH) {
        if (ch == '/' || ch == '*') {
            state->mode = ch == '/' ? TU_LEX_LINE : TU_LEX_BLOCK;
            return true;
        }
        state->mode = TU_LEX_CODE;
        return tu_code_byte(state, '/') && tu_lex_byte(state, ch);
    }
    state->mode = TU_LEX_CODE;
    if (ch == ':' && state->percent_bol) {
        state->directive = TU_DIRECTIVE_HASH;
        state->not_bol = true;
        return true;
    }
    return tu_code_byte(state, '%') &&
        (ch == ':' ? tu_code_byte(state, ch) : tu_lex_byte(state, ch));
}

static bool tu_code_mode(struct zcl_dev_warm_tu_lexer *state, char ch)
{
    if (ch == '/' || ch == '%') {
        if (!tu_word_finish(state)) return false;
        state->percent_bol = ch == '%' && !state->not_bol &&
            state->directive == TU_DIRECTIVE_NONE;
        state->mode = ch == '/' ? TU_LEX_SLASH : TU_LEX_PERCENT;
        return true;
    }
    if (ch == '\\') {
        state->escaped_mode = TU_LEX_CODE;
        state->mode = TU_LEX_ESCAPED;
        return true;
    }
    if (ch == '"' || ch == '\'')
        return tu_literal_start(state, ch == '"' ? TU_LEX_STRING : TU_LEX_CHAR);
    if (ch == '<' && state->directive == TU_DIRECTIVE_INCLUDE &&
        state->include_form == TU_INCLUDE_WAIT) {
        state->not_bol = true;
        state->include_form = TU_INCLUDE_ANGLE;
        tu_include_start(state);
        state->mode = TU_LEX_ANGLE;
        return true;
    }
    return tu_code_byte(state, ch);
}

static bool tu_lex_byte(struct zcl_dev_warm_tu_lexer *state, char ch)
{
    if (state->mode == TU_LEX_ESCAPED) return tu_escaped_byte(state, ch);
    if (state->mode == TU_LEX_SLASH || state->mode == TU_LEX_PERCENT)
        return tu_pending_byte(state, ch);
    if (state->mode == TU_LEX_CODE) return tu_code_mode(state, ch);
    if (state->mode >= TU_LEX_LINE && state->mode <= TU_LEX_STAR)
        return tu_comment_byte(state, ch);
    return tu_literal_byte(state, ch);
}

bool zcl_dev_warm_tu_lexer_scan(struct zcl_dev_warm_tu_lexer *state,
    const char *bytes, size_t count, unsigned policy)
{
    if (!state || (!bytes && count)) return false;
    state->policy = policy;
    for (size_t i = 0; i < count; ++i) {
        if (state->continued_cr) {
            state->continued_cr = 0;
            if (bytes[i] == '\n') continue;
        }
        if (!tu_lex_byte(state, bytes[i])) return false;
    }
    return true;
}

bool zcl_dev_warm_tu_lexer_finish(struct zcl_dev_warm_tu_lexer *state)
{
    if (!state) return false;
    if (state->mode == TU_LEX_ESCAPED) return state->escaped_mode == TU_LEX_LINE;
    if (state->mode == TU_LEX_LINE || state->mode == TU_LEX_SLASH ||
        state->mode == TU_LEX_PERCENT) return true;
    return state->mode == TU_LEX_CODE && tu_word_finish(state);
}

static bool tu_text_safe(const char *bytes, size_t count,
    struct zcl_dev_warm_tu_lexer *state, bool system_header)
{
    unsigned policy = system_header ? ZCL_DEV_WARM_TU_LEX_SYSTEM : 0;
    return zcl_dev_warm_tu_lexer_scan(state, bytes, count, policy);
}

static bool tu_input_bytes(int fd, const uint8_t expected[32], bool relocate,
    bool system_header)
{
    struct zcl_dev_warm_tu_lexer safe = {0}, relocation = {0};
    char buf[16384];
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return false;
        if (!n) break;
        if (memchr(buf, 0, (size_t)n)) return false;
        if (!tu_text_safe(buf, (size_t)n, &safe, system_header) ||
            (relocate && !zcl_dev_warm_tu_source_relocatable(buf, (size_t)n,
                &relocation, system_header))) return false;
        sha3_256_write(&hash, (const uint8_t *)buf, (size_t)n);
    }
    uint8_t digest[32];
    sha3_256_finalize(&hash, digest);
    return zcl_dev_proof_ct_equal(digest, expected, 32) &&
        zcl_dev_warm_tu_lexer_finish(&safe) &&
        (!relocate || zcl_dev_warm_tu_lexer_finish(&relocation));
}

static bool tu_input(const char *root, const char *token, const uint8_t expected[32], bool relocate)
{
    char path[PATH_MAX];
    bool system_header = strncmp(token, "@sys/", 5) == 0;
    const char *name = system_header ? token + 4 : token;
    if (!tu_path(root, name, path)) return false;
    char *leaf = strrchr(path, '/');
    *leaf++ = 0;
    int dir = open_directory(path, false);
    if (dir < 0) return false;
    int fd = tu_regular(dir, leaf);
    (void)close(dir);
    if (fd < 0) return false;
    bool ok = tu_input_bytes(fd, expected, relocate, system_header);
    (void)close(fd);
    return ok;
}

static bool tu_no_pch(const char *root, const char *dir, const char *name)
{
    char path[PATH_MAX];
    const char *sys = strncmp(dir, "@sys/", 5) == 0 ? dir + 4 : NULL;
    int n = sys ? snprintf(path, sizeof(path), "%s/%s.gch", sys, name) :
        snprintf(path, sizeof(path), "%s/%s/%s.gch", root, dir, name);
    if (n <= 0 || n >= (int)sizeof(path)) return false;
    char norm[PATH_MAX];
    if (!zcl_action_root_lex_normalize(path, norm, sizeof(norm))) return false;
    char *leaf = strrchr(norm, '/');
    *leaf++ = 0;
    int parent = open_directory(norm, false);
    if (parent < 0) return errno == ENOENT;
    struct stat st;
    bool absent = fstatat(parent, leaf, &st, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
    (void)close(parent);
    return absent;
}

static bool tu_no_implicit_pch(const char *root, const struct vcs_action_preimage_v2 *v)
{
    /* GCC implicitly probes header.gch (including directory variants).
     * Refuse its presence at any of the native lookup locations. */
    for (size_t i = 0; i < v->lookup_count; ++i) {
        const char *name = v->lookups[i].name;
        for (size_t j = 0; j < v->search_dir_count; ++j)
            if (!tu_no_pch(root, v->search_dirs[j], name)) return false;
        for (size_t j = 0; j < v->includer_dir_count; ++j)
            if (!tu_no_pch(root, v->includer_dirs[j], name)) return false;
    }
    return true;
}

static bool tu_arg_safe(const char *arg)
{
    struct zcl_dev_warm_tu_lexer state = {0};
    return arg && tu_text_safe(arg, strlen(arg), &state, false) &&
        zcl_dev_warm_tu_lexer_finish(&state);
}

static bool tu_inputs(const struct zcl_action_root_request *r,
    const struct zcl_action_root_result *observed, bool relocate)
{
    for (size_t i = 1; i < r->argc; ++i)
        if (!tu_arg_safe(r->argv[i])) return false;
    struct vcs_action_preimage_v2_decoded decoded = {0};
    if (!vcs_action_preimage_v2_decode(observed->preimage, observed->preimage_len,
                                        &decoded, NULL, 0)) return false;
    const struct vcs_action_preimage_v2 *v = &decoded.view;
    /* Check raw bytes even for generated inputs normalized by the codec. */
    bool ok = tu_no_implicit_pch(r->root, v);
    for (size_t i = 0; ok && i < v->source_count; ++i)
        ok = tu_input(r->root, v->sources[i].path, v->sources[i].sha3, relocate);
    for (size_t i = 0; ok && i < v->generated_count; ++i)
        ok = v->generated[i].producer_known &&
             tu_input(r->root, v->generated[i].path, v->generated[i].sha3, relocate);
    vcs_action_preimage_v2_decoded_free(&decoded);
    return ok;
}

static int tu_store(const char *store, bool create, bool relocate)
{
    int root = open_directory(store, create);
    if (root < 0) return -1;
    const char *name = relocate ? "tu-relocatable-v1" : "tu"; /* Preserve legacy action-root entries. */
    if (create) (void)mkdirat(root, name, 0700);
    int dir = openat(root, name, DIR_FLAGS);
    (void)close(root);
    return dir;
}

static int tu_stage(int dir, char name[64])
{
    static atomic_uint sequence;
    unsigned serial = atomic_fetch_add_explicit(&sequence, 1, memory_order_relaxed);
    (void)snprintf(name, 64, ".pending-%ld-%u", (long)getpid(), serial);
    if (mkdirat(dir, name, 0700) != 0) return -1;
    int stage = openat(dir, name, DIR_FLAGS);
    if (stage < 0) (void)unlinkat(dir, name, AT_REMOVEDIR);
    return stage;
}

static void tu_discard(int dir, int stage, const char *name)
{
    for (size_t i = 0; i < sizeof(tu_members) / sizeof(tu_members[0]); ++i)
        (void)unlinkat(stage, tu_members[i], 0);
    (void)unlinkat(stage, "manifest", 0);
    (void)close(stage);
    (void)unlinkat(dir, name, AT_REMOVEDIR);
}

static bool tu_write(int fd, const void *bytes, size_t len)
{
    const uint8_t *p = bytes;
    while (len) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        len -= (size_t)n;
    }
    return true;
}

static bool tu_copy_bytes(int in, int out, uint8_t digest[32])
{
    uint8_t buf[65536];
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    for (;;) {
        ssize_t n = read(in, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return false;
        if (!n) break;
        if (!tu_write(out, buf, (size_t)n)) return false;
        sha3_256_write(&hash, buf, (size_t)n);
    }
    sha3_256_finalize(&hash, digest);
    return fsync(out) == 0;
}

static bool tu_compiled_file(int fd, const struct zcl_action_root_t0 *t0)
{
    if (!t0) return true;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) return false;
    return st.st_mtim.tv_sec > t0->sec ||
        (st.st_mtim.tv_sec == t0->sec && st.st_mtim.tv_nsec > t0->nsec);
}

static bool tu_copy(int from, const char *name, int stage, size_t member,
    uint8_t digest[32], const struct zcl_action_root_t0 *t0)
{
    int in = tu_regular(from, name);
    if (in < 0) return false;
    int out = tu_compiled_file(in, t0) ?
        openat(stage, tu_members[member], TU_WRITE, 0600) : -1;
    bool ok = out >= 0 && tu_copy_bytes(in, out, digest);
    if (out >= 0) ok = close(out) == 0 && ok;
    (void)close(in);
    return ok;
}

static void tu_manifest_digest(const struct warm_tu_manifest *m,
    const uint8_t build[32], const uint8_t action[32], const struct warm_tu_paths *p,
    uint8_t digest[32])
{
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, tu_domain, sizeof(tu_domain));
    sha3_256_write(&hash, build, 32);
    sha3_256_write(&hash, action, 32);
    sha3_256_write(&hash, m->digest[0], sizeof(m->digest[0]));
    sha3_256_write(&hash, m->digest[1], sizeof(m->digest[1]));
    /* Bind the verified compile cwd identity and the literal output spellings. */
    sha3_256_write(&hash, (const uint8_t *)p->cwd_identity, strlen(p->cwd_identity) + 1);
    sha3_256_write(&hash, (const uint8_t *)p->object_arg, strlen(p->object_arg) + 1);
    sha3_256_write(&hash, (const uint8_t *)p->dep_arg, strlen(p->dep_arg) + 1);
    sha3_256_finalize(&hash, digest);
}

static bool tu_manifest_seal(int stage, struct warm_tu_manifest *m,
    const uint8_t build[32], const uint8_t action[32], const struct warm_tu_paths *p)
{
    uint8_t digest[32], pub[ZCL_DEV_PROOF_PQ_PK_BYTES];
    tu_manifest_digest(m, build, action, p, digest);
    if (!zcl_dev_proof_pq_sign(digest, sizeof(digest), pub, m->signature, NULL))
        return false;
    int fd = openat(stage, "manifest", TU_WRITE, 0600);
    if (fd < 0) return false;
    bool ok = tu_write(fd, m, sizeof(*m)) && fsync(fd) == 0;
    return close(fd) == 0 && ok;
}

static bool tu_manifest_load(int entry, struct warm_tu_manifest *m,
    const uint8_t build[32], const uint8_t action[32], const struct warm_tu_paths *p)
{
    int fd = tu_regular(entry, "manifest");
    if (fd < 0) return false;
    uint8_t extra, digest[32], pub[ZCL_DEV_PROOF_PQ_PK_BYTES];
    bool present;
    bool ok = read(fd, m, sizeof(*m)) == (ssize_t)sizeof(*m) && read(fd, &extra, 1) == 0;
    (void)close(fd);
    if (!ok || !zcl_dev_proof_pq_public(pub, &present, NULL) || !present) return false;
    tu_manifest_digest(m, build, action, p, digest);
    return zcl_dev_proof_pq_verify(digest, sizeof(digest), pub, m->signature);
}

static bool tu_depfile_rule(FILE *file)
{
    char line[8192];
    bool target = false;
    while (fgets(line, sizeof(line), file)) {
        const char *end = strchr(line, '\n');
        if (!end || strchr(line, '$') || strchr(line, '\r') || strstr(line, "../") ||
            strstr(line, "build/hotswap-fast/.resident-"))
            return false;
        const char *colon = strchr(line, ':');
        if (colon) {
            if (target || strchr(colon + 1, ':')) return false;
            target = true;
        }
        if (end == line || end[-1] != '\\') return target;
    }
    return false;
}

static bool tu_depfile_supported(int fd, const char *physical_root)
{
    /* Inspect the first rule without extending the native parser's grammar
     * or admitting the hotload-only temporary wrapper exclusion. */
    int copy = dup(fd);
    if (copy < 0) return false;
    FILE *file = fdopen(copy, "r");
    if (!file) {
        (void)close(copy);
        return false;
    }
    bool ok = (!physical_root || zcl_dev_warm_tu_depfile_relocatable(file, physical_root)) && tu_depfile_rule(file);
    return fclose(file) == 0 && ok;
}

static enum zcl_dev_warm_tu_status tu_rederive(int stage,
    const struct zcl_action_root_request *action, const uint8_t root[32], bool relocate)
{
    int fd = tu_regular(stage, tu_members[1]);
    if (fd < 0) return ZCL_DEV_WARM_TU_MISS;
    char dep[64];
    if (!platform_fd_path(dep, sizeof(dep), fd, NULL) || !tu_depfile_supported(fd, relocate ? action->root : NULL)) {
        (void)close(fd);
        return ZCL_DEV_WARM_TU_REFUSED;
    }
    struct zcl_action_root_request replay = *action;
    replay.depfile = dep;
    struct zcl_action_root_result current;
    enum zcl_dev_warm_tu_status status = ZCL_DEV_WARM_TU_REFUSED;
    if (zcl_action_root_derive(&replay, &current)) {
        if (!zcl_dev_proof_ct_equal(current.root, root, 32))
            status = ZCL_DEV_WARM_TU_MISS;
        else if (tu_inputs(action, &current, relocate))
            status = ZCL_DEV_WARM_TU_HIT;
    }
    zcl_action_root_result_free(&current);
    (void)close(fd);
    return status;
}

static bool tu_publish(int stage, int dir, const struct warm_tu_paths *p, bool dep)
{
    /* The object is the last publication. Both members are private copies
     * on the destination filesystem, and existing targets are preserved. */
    if (dep && renameat2(stage, tu_members[1], dir, tu_leaf(p->dep), RENAME_NOREPLACE) != 0)
        return false;
    if (renameat2(stage, tu_members[0], dir, tu_leaf(p->object), RENAME_NOREPLACE) == 0)
        return true;
    if (dep) (void)unlinkat(dir, tu_leaf(p->dep), 0);
    return false;
}

static enum zcl_dev_warm_tu_status tu_restore_at(int entry, int to,
    const struct warm_tu_paths *p, const uint8_t build[32], const struct zcl_dev_warm_tu *tu,
    bool publish)
{
    struct warm_tu_manifest m;
    if (!tu_manifest_load(entry, &m, build, tu->prior_root, p)) return ZCL_DEV_WARM_TU_MISS;
    char pending[64];
    int stage = tu_stage(to, pending);
    if (stage < 0) return ZCL_DEV_WARM_TU_MISS;
    enum zcl_dev_warm_tu_status status = ZCL_DEV_WARM_TU_MISS;
    uint8_t digest[32];
    if (tu_copy(entry, tu_members[1], stage, 1, digest, NULL) &&
        zcl_dev_proof_ct_equal(digest, m.digest[1], 32))
        status = tu_rederive(stage, tu->action, tu->prior_root, p->cwd_identity != tu->action->root);
    if (status == ZCL_DEV_WARM_TU_HIT &&
        (!tu_copy(entry, tu_members[0], stage, 0, digest, NULL) ||
         !zcl_dev_proof_ct_equal(digest, m.digest[0], 32) ||
         (publish && !tu_publish(stage, to, p, tu->install_depfile))))
        status = ZCL_DEV_WARM_TU_MISS;
    tu_discard(to, stage, pending);
    return status;
}

static enum zcl_dev_warm_tu_status tu_seal_at(int store, int from,
    const struct warm_tu_paths *p, const uint8_t build[32],
    const struct zcl_action_root_request *action, const uint8_t root[32])
{
    char pending[64], hex[65];
    int stage = tu_stage(store, pending);
    if (stage < 0) return ZCL_DEV_WARM_TU_REFUSED;
    struct warm_tu_manifest m;
    enum zcl_dev_warm_tu_status status = ZCL_DEV_WARM_TU_REFUSED;
    if (tu_copy(from, tu_leaf(p->object), stage, 0, m.digest[0], &action->compile_t0) &&
        tu_copy(from, tu_leaf(p->dep), stage, 1, m.digest[1], &action->compile_t0))
        status = tu_rederive(stage, action, root, p->cwd_identity != action->root);
    zcl_hex_encode(root, 32, hex);
    if (status == ZCL_DEV_WARM_TU_HIT && tu_manifest_seal(stage, &m, build, root, p) &&
        fsync(stage) == 0) {
        if (renameat2(store, pending, store, hex, RENAME_NOREPLACE) == 0) {
            (void)fsync(store);
            (void)close(stage);
            return ZCL_DEV_WARM_TU_HIT;
        }
        if (errno == EEXIST) {
            /* The current compile is verified. Verify the existing seal in
             * private staging before allowing the caller to republish a hint. */
            int entry = openat(store, hex, DIR_FLAGS);
            if (entry >= 0) {
                const struct zcl_dev_warm_tu tu = {action, root, false};
                status = tu_restore_at(entry, store, p, build, &tu, false);
                (void)close(entry);
                tu_discard(store, stage, pending);
                return status == ZCL_DEV_WARM_TU_HIT ? status : ZCL_DEV_WARM_TU_REFUSED;
            }
        }
    }
    tu_discard(store, stage, pending);
    return ZCL_DEV_WARM_TU_REFUSED;
}
#endif

enum zcl_dev_warm_tu_status zcl_dev_warm_tu_seal(const char *store,
    const uint8_t build_system_id[32], const struct zcl_compile_observation *observation,
    const struct zcl_action_root_result *compiled)
{
#if defined(__linux__)
    struct warm_tu_paths p;
    uint8_t root[32];
    const struct zcl_action_root_request *action = zcl_compile_observation_request(observation);
    if (!action || !compiled || compiled->miss[0] || !compiled->preimage || !build_system_id ||
        !tu_paths(action, &p) || !action->compile_t0.set ||
        !vcs_action_root_v2_from_bytes(compiled->preimage, compiled->preimage_len,
                                       root, NULL, 0) ||
        !zcl_dev_proof_ct_equal(root, compiled->root, 32))
        return ZCL_DEV_WARM_TU_REFUSED;
    int dir = tu_store(store, true, p.cwd_identity != action->root);
    if (dir < 0) return ZCL_DEV_WARM_TU_REFUSED;
    int from = open_directory(p.dir, false);
    enum zcl_dev_warm_tu_status status = ZCL_DEV_WARM_TU_REFUSED;
    if (from >= 0) {
        status = tu_seal_at(dir, from, &p, build_system_id, action, root);
        (void)close(from);
    }
    (void)close(dir);
    return status;
#else
    (void)store; (void)build_system_id; (void)observation; (void)compiled;
    return ZCL_DEV_WARM_TU_REFUSED;
#endif
}

enum zcl_dev_warm_tu_status zcl_dev_warm_tu_restore(const char *store,
    const uint8_t build_system_id[32], const struct zcl_dev_warm_tu *tu)
{
#if defined(__linux__)
    struct warm_tu_paths p;
    if (!tu || !tu->prior_root || !build_system_id || !tu_observed_action(tu->action) ||
        !tu_paths(tu->action, &p))
        return ZCL_DEV_WARM_TU_REFUSED;
    int dir = tu_store(store, false, p.cwd_identity != tu->action->root);
    if (dir < 0) return ZCL_DEV_WARM_TU_MISS;
    char hex[65];
    zcl_hex_encode(tu->prior_root, 32, hex);
    int entry = openat(dir, hex, DIR_FLAGS);
    (void)close(dir);
    if (entry < 0) return ZCL_DEV_WARM_TU_MISS;
    int to = open_directory(p.dir, false);
    enum zcl_dev_warm_tu_status status = ZCL_DEV_WARM_TU_MISS;
    if (to >= 0) {
        status = tu_restore_at(entry, to, &p, build_system_id, tu, true);
        (void)close(to);
    }
    (void)close(entry);
    return status;
#else
    (void)store; (void)build_system_id; (void)tu;
    return ZCL_DEV_WARM_TU_REFUSED;
#endif
}

struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_restore_dir(const char *store,
    const uint8_t build_system_id[32], const struct zcl_dev_warm_tu *units, size_t count)
{
    struct zcl_dev_warm_tu_stats stats = {0};
    if (!units) return (struct zcl_dev_warm_tu_stats){.refused = count};
    for (size_t i = 0; i < count; ++i) {
        switch (zcl_dev_warm_tu_restore(store, build_system_id, &units[i])) {
        case ZCL_DEV_WARM_TU_HIT: ++stats.hits; break;
        case ZCL_DEV_WARM_TU_MISS: ++stats.misses; break;
        case ZCL_DEV_WARM_TU_REFUSED: ++stats.refused; break;
        }
    }
    return stats;
}

/* Domain-separated digest of the four canonical build-identity roots. The
 * struct is exactly those four fixed-width fields, so its bytes are the
 * canonical field serialization. */
bool zcl_dev_rootless_warm_build_system_id(
    const struct zcl_dev_proof_build_identity_v1 *build, uint8_t out[32])
{
#if !defined(_WIN32)
    static const uint8_t domain[] = "zcl.warm_tu_build_system_id.v1";
    if (!build || !out) return false;
    static_assert(sizeof(*build) == 128);
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, domain, sizeof(domain));
    sha3_256_write(&hash, (const uint8_t *)build, sizeof(*build));
    sha3_256_finalize(&hash, out);
    return true;
#else
    (void)build; (void)out;
    return false;
#endif
}

bool zcl_dev_rootless_warm_seed(const struct zcl_dev_rootless_warm_epoch *epoch,
    const char *const *objects, size_t count, struct zcl_dev_warm_tree_stats *stats,
    char *why, size_t cap)
{
#if !defined(_WIN32)
    uint8_t closure[32], pub[48];
    bool present;
    const char *store = warm_store();
    if (!stats || (count && !objects) || !store || !warm_closure(epoch, closure))
        return result(why, cap, "warm_build_closure_unavailable");
    *stats = (struct zcl_dev_warm_tree_stats){.missed = count};
    if (!zcl_dev_proof_pq_public(pub, &present, NULL))
        return result(why, cap, "warm_signer_unreadable");
    if (!present) return result(why, cap, NULL);
    return zcl_dev_warm_tree_seed(store, pub, epoch->tree, epoch->id, closure,
                                  objects, count, stats, why, cap);
#else
    (void)epoch; (void)objects; (void)count; (void)stats;
    return result(why, cap, "rootless_cache_unsupported_win32");
#endif
}
bool zcl_dev_rootless_warm_harvest(const struct zcl_dev_rootless_warm_epoch *epoch,
    bool accepted, struct zcl_dev_warm_tree_stats *stats, char *why, size_t cap)
{
#if !defined(_WIN32)
    const char *store = warm_store();
    uint8_t closure[32], sk[96] = {0};
    if (!stats || !accepted || !store || !warm_closure(epoch, closure))
        return result(why, cap, "warm_harvest_unqualified");
    int fd = open_directory(store, true);
    if (fd < 0) return result(why, cap, "warm_store_unavailable");
    (void)close(fd);
    bool ok = warm_secret(sk) ? zcl_dev_warm_tree_harvest(store, sk, epoch->tree,
        epoch->id, closure, stats, why, cap) : result(why, cap, "warm_signer_unreadable");
    memory_cleanse(sk, sizeof(sk));
    return ok;
#else
    (void)epoch; (void)accepted; (void)stats;
    return result(why, cap, "rootless_cache_unsupported_win32");
#endif
}

struct zcl_dev_warm_tu_stats zcl_dev_rootless_warm_seed_tu(const char *store,
    const char *worktree, const char *epoch_rel, const char *compiler,
    const struct zcl_dev_proof_build_identity_v1 *build,
    const struct zcl_dev_proof_rootless_policy *candidate_policy)
{
    struct zcl_dev_warm_tu_stats stats = {0};
    uint8_t build_system_id[32];
    if (!zcl_dev_rootless_warm_build_system_id(build, build_system_id))
        return stats;
    const struct zcl_dev_warm_tu_producer producer = {
        store, worktree, epoch_rel, compiler, build_system_id, candidate_policy,
    };
    const struct zcl_dev_warm_tu_stats produced =
        zcl_dev_warm_tu_seed_produced(&producer);
    /* A missing, malformed or unsafe producer ledger is a no-op, never an
     * error: only verified restore or miss outcomes are reported. */
    if (produced.hits || produced.misses) stats = produced;
    return stats;
}
#if !defined(_WIN32)
static const char *const epoch_prefix[] = {
    "build/dev-obj/epochs", "build/test-obj/epochs",
};

static void warm_plan(struct zcl_dev_rootless_warm_proof *cache, const char *original)
{
    char path[PATH_MAX], line[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/" ZCL_DEV_PROOF_PLAN_REL, original);
    if (n < 0 || (size_t)n >= sizeof(path)) return;
    FILE *file = fopen(path, "r");
    if (!file) return;
    while (fgets(line, sizeof(line), file)) {
        char id[65], trailing;
        uint8_t root[32];
        line[strcspn(line, "\r\n")] = 0;
        if (sscanf(line, "DEV_OBJ_DIR=build/dev-obj/epochs/%64s%c", id, &trailing) == 1 &&
            digest_root(id, root)) memcpy(cache->epochs[0], id, 65);
        if (sscanf(line, "TEST_OBJ_DIR=build/test-obj/epochs/%64s%c", id, &trailing) == 1 &&
            digest_root(id, root)) memcpy(cache->epochs[1], id, 65);
    }
    (void)fclose(file);
}
static bool warm_rsp_append(char ***paths, size_t *count, size_t *capacity,
    const char *rel)
{
    if (*count == *capacity) {
        if (*capacity > SIZE_MAX / sizeof(**paths) / 2) return false;
        size_t next = *capacity ? *capacity * 2 : 64;
        char **grown = zcl_realloc(*paths, next * sizeof(*grown), "warm rsp paths");
        if (!grown) return false;
        *paths = grown;
        *capacity = next;
    }
    char *copy = zcl_strdup(rel, "warm rsp path");
    if (!copy) return false;
    (*paths)[(*count)++] = copy;
    return true;
}

static const char *warm_rsp_read(FILE *file, const char *relative, char ***paths,
    size_t *count)
{
    char word[4097];
    int length;
    size_t prefix = strlen(relative), capacity = 0;
    /* Consume separators outside the byte count for each token. */
    int leading = fscanf(file, " ");
    while (leading != EOF && fscanf(file, "%4096s%n ", word, &length) == 1) {
        /* Never treat a truncated or embedded-NUL token as an object path. */
        if ((size_t)length == sizeof(word) - 1 || memchr(word, 0, (size_t)length))
            return "warm_object_list_invalid_token";
        if (strncmp(word, relative, prefix) || word[prefix] != '/') continue;
        if (!warm_rsp_append(paths, count, &capacity, word + prefix + 1))
            return "warm_object_list_allocation_failed";
    }
    return ferror(file) ? "warm_object_list_read_failed" : NULL;
}

static bool warm_seed_rsp(const char *original, const char *relative,
    const struct zcl_dev_rootless_warm_epoch *epoch, struct zcl_dev_warm_tree_stats *stats,
    char *why, size_t cap)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s/link-inputs.rsp", original, relative);
    if (n < 0 || (size_t)n >= sizeof(path))
        return result(why, cap, "warm_object_list_path_invalid");
    FILE *file = fopen(path, "r");
    if (!file) return result(why, cap, "warm_object_list_unavailable");
    char **paths = NULL;
    size_t count = 0;
    const char *failure = warm_rsp_read(file, relative, &paths, &count);
    if (fclose(file) != 0 && !failure) failure = "warm_object_list_close_failed";
    bool ok = true;
    if (failure) ok = result(why, cap, failure);
    else if (count) {
        struct zcl_dev_warm_tree_stats batch = {0};
        ok = zcl_dev_rootless_warm_seed(epoch, (const char *const *)paths, count,
                                        &batch, why, cap);
        stats->restored += batch.restored;
        stats->missed += batch.missed;
    }
    for (size_t i = 0; i < count; ++i) free(paths[i]);
    free(paths);
    return ok;
}
static bool warm_epoch_apply(const char *original, const char *generation,
    const struct dev_source_record *source, const struct zcl_dev_rootless_warm_proof *cache,
    size_t i, bool harvest, struct zcl_dev_warm_tree_stats *stats, char *why, size_t cap)
{
    char relative[128], path[PATH_MAX];
    (void)snprintf(relative, sizeof(relative), "%s/%s", epoch_prefix[i], cache->epochs[i]);
    int n = snprintf(path, sizeof(path), "%s/%s", generation, relative);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    int fd = open_directory(path, !harvest);
    if (fd < 0) return result(why, cap, "warm_epoch_unavailable");
    (void)close(fd);
    const struct zcl_dev_rootless_warm_epoch epoch = {
        {path, relative}, cache->epochs[i], source->source_id, source->cas_root_sha3, &cache->build,
    };
    return harvest ? zcl_dev_rootless_warm_harvest(&epoch, true, stats, why, cap) :
        warm_seed_rsp(original, relative, &epoch, stats, why, cap);
}

/* The proof plan exports CC as an optional wrapper command followed by the
 * real driver path. The producer ledger is keyed by the canonical absolute
 * driver spelling, so that is the pin this bridge uses. */
static bool warm_pinned_compiler(char compiler[PATH_MAX])
{
    const char *cc = getenv("CC");
    if (cc) {
        const char *driver = strrchr(cc, ' ');
        if (driver) cc = driver + 1;
    }
    return cc && cc[0] == '/' && realpath(cc, compiler) != NULL;
}

/* Per-TU warm seed for one bundle pass, attempted only when the tree-level
 * seed left misses or was unavailable after the build identity was
 * captured. Every failure mode inside is a no-op that leaves Make in
 * charge of the compile; a TU miss never fails the build. */
static struct zcl_dev_warm_tu_stats warm_bundle_seed_tu(
    const struct zcl_dev_rootless_warm_proof *cache, const char *generation,
    bool identity, bool ok, bool found, const struct zcl_dev_warm_tree_stats *stats)
{
    struct zcl_dev_warm_tu_stats tu = {0};
    char compiler[PATH_MAX];
    const char *store = warm_store();
    if (!identity || (ok && found && !stats->missed)) return tu;
    if (!warm_pinned_compiler(compiler)) return tu;
    const struct zcl_dev_proof_rootless_policy policy = {
        .scratch_rw_dir = generation,
    };
    for (size_t i = 0; i < 2; ++i) {
        if (!cache->epochs[i][0]) continue;
        char relative[128];
        (void)snprintf(relative, sizeof(relative), "%s/%s", epoch_prefix[i],
                       cache->epochs[i]);
        const struct zcl_dev_warm_tu_stats one = zcl_dev_rootless_warm_seed_tu(
            store, generation, relative, compiler, &cache->build, &policy);
        tu.hits += one.hits;
        tu.misses += one.misses;
    }
    return tu;
}

static void warm_bundle_note(const char *phases, bool harvest, bool ok, bool found,
    const struct zcl_dev_warm_tree_stats *stats, const char *why,
    const struct zcl_dev_warm_tu_stats *tu)
{
    char note[180];
    if (ok && found)
        (void)snprintf(note, sizeof(note), harvest ? "harvested=%zu skipped=%zu" : "restored=%zu missed=%zu",
                       harvest ? stats->harvested : stats->restored, harvest ? stats->skipped : stats->missed);
    else (void)snprintf(note, sizeof(note), "%s=%s", harvest ? "unavailable" : "tamper_refused",
                        why[0] ? why : "warm_epoch_unavailable");
    if (tu->hits)
        (void)snprintf(note + strlen(note), sizeof(note) - strlen(note),
                       " tu_restored=%zu tu_missed=%zu", tu->hits, tu->misses);
    (void)zcl_dev_proof_phase_note(phases, harvest ? "rootless_warm_harvest" : "rootless_warm_seed", note);
}
#endif
void zcl_dev_rootless_warm_bundle(struct zcl_dev_rootless_warm_proof *cache,
    const char *original, const char *generation, const struct dev_source_record *source,
    const char *phases, bool harvest)
{
#if !defined(_WIN32)
    if (!warm_store()) return;
    char why[128] = {0};
    bool ok = true, identity = true;
    if (!harvest) {
        warm_plan(cache, original);
        identity = zcl_dev_proof_build_identity_v1_capture(original, &cache->build,
                                                           why, sizeof(why));
        ok = identity;
    }
    struct zcl_dev_warm_tree_stats stats = {0};
    bool found = false;
    for (size_t i = 0; ok && i < 2; ++i) {
        if (!cache->epochs[i][0]) continue;
        found = true;
        struct zcl_dev_warm_tree_stats one = {0};
        ok = warm_epoch_apply(original, generation, source, cache, i, harvest,
                              &one, why, sizeof(why));
        stats.harvested += one.harvested;
        stats.skipped += one.skipped;
        stats.restored += one.restored;
        stats.missed += one.missed;
    }
    struct zcl_dev_warm_tu_stats tu = {0};
    if (!harvest)
        tu = warm_bundle_seed_tu(cache, generation, identity, ok, found, &stats);
    warm_bundle_note(phases, harvest, ok, found, &stats, why, &tu);
#else
    (void)cache; (void)original; (void)generation; (void)source; (void)phases; (void)harvest;
#endif
}
#if !defined(_WIN32)
static int pin_dir(const char *dir, bool write)
{
    int fd = open_directory(dir, write);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_uid == geteuid() &&
        (st.st_mode & 0777) == 0700 && flock(fd, write ? LOCK_EX : LOCK_SH) == 0)
        return fd;
    (void)close(fd);
    return -1;
}
static bool pin_valid(const struct zcl_dev_rootless_vmmr_pin *pin)
{
    static const uint8_t zero[32];
    return pin && pin->leaf_count && pin->leaf_count <= ZCL_DEV_VMMR_MAX_LEAVES &&
        memcmp(pin->root, zero, sizeof(zero)) != 0;
}

/* -1 invalid, 0 absent, 1 complete. The lock spans the monotonic update. */
static int pin_read_at(int dir, struct zcl_dev_rootless_vmmr_pin *pin)
{
    int fd = openat(dir, ZCL_DEV_ROOTLESS_VMMR_PIN, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    uint8_t wire[37];
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
        st.st_uid == geteuid() && !(st.st_mode & 077) && read(fd, wire, sizeof(wire)) == 36;
    (void)close(fd);
    if (!ok) return -1;
    memcpy(pin->root, wire, 32);
    pin->leaf_count = zcl_read_u32_le(wire + 32);
    return pin_valid(pin) ? 1 : -1;
}
static bool pin_publish(int dir, const struct zcl_dev_rootless_vmmr_pin *pin)
{
    static const char temp[] = ".expected-head.pending";
    if (unlinkat(dir, temp, 0) != 0 && errno != ENOENT) return false;
    int fd = openat(dir, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    uint8_t wire[36];
    memcpy(wire, pin->root, 32);
    zcl_write_u32_le(wire + 32, pin->leaf_count);
    bool ok = write(fd, wire, sizeof(wire)) == (ssize_t)sizeof(wire) && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    if (ok) ok = renameat(dir, temp, dir, ZCL_DEV_ROOTLESS_VMMR_PIN) == 0 && fsync(dir) == 0;
    if (!ok) (void)unlinkat(dir, temp, 0);
    return ok;
}

#endif
bool zcl_dev_rootless_vmmr_pin_read(const char *dir, struct zcl_dev_rootless_vmmr_pin *pin,
    char *why, size_t cap)
{
#if !defined(_WIN32)
    if (!pin) return result(why, cap, "verdict_pin_arguments");
    struct zcl_dev_rootless_vmmr_pin readback;
    int fd = pin_dir(dir, false);
    int status = fd < 0 ? -1 : pin_read_at(fd, &readback);
    if (fd >= 0) (void)close(fd);
    *pin = status == 1 ? readback : (struct zcl_dev_rootless_vmmr_pin){0};
    return result(why, cap, status == 1 ? NULL : "verdict_pin_unavailable");
#else
    (void)dir;
    if (pin) *pin = (struct zcl_dev_rootless_vmmr_pin){0};
    return result(why, cap, "rootless_cache_unsupported_win32");
#endif
}

bool zcl_dev_rootless_vmmr_pin_write(const char *dir,
    const struct zcl_dev_rootless_vmmr_pin *pin, char *why, size_t cap)
{
#if !defined(_WIN32)
    if (!pin_valid(pin)) return result(why, cap, "verdict_pin_arguments");
    int fd = pin_dir(dir, true);
    if (fd < 0) return result(why, cap, "verdict_pin_directory");
    struct zcl_dev_rootless_vmmr_pin old;
    int status = pin_read_at(fd, &old);
    const char *failure = NULL;
    if (status < 0) failure = "verdict_pin_invalid";
    else if (status == 1 && (old.leaf_count > pin->leaf_count ||
             (old.leaf_count == pin->leaf_count && memcmp(old.root, pin->root, 32))))
        failure = "verdict_pin_rollback";
    else if ((status == 0 || old.leaf_count < pin->leaf_count) && !pin_publish(fd, pin))
        failure = "verdict_pin_publish";
    (void)close(fd);
    return result(why, cap, failure);
#else
    (void)dir; (void)pin;
    return result(why, cap, "rootless_cache_unsupported_win32");
#endif
}
#if !defined(_WIN32)
static bool verifier_leaf(const char *store, const uint8_t root[32],
    const struct zcl_dev_vmmr_trust *trust)
{
    uint8_t *wire = NULL, derived[32];
    size_t len = 0;
    struct zcl_dev_verdict_leaf_v1 leaf;
    bool ok = vcs_object_load_raw_bounded(store, root, ZCL_DEV_VERDICT_LEAF_WIRE_BYTES,
                  &wire, &len) == 0 &&
              zcl_dev_verdict_leaf_parse(wire, len, &leaf, NULL, 0) &&
              zcl_dev_verdict_leaf_root(&leaf, derived, NULL, 0) &&
              zcl_dev_proof_ct_equal(root, derived, 32) &&
              zcl_dev_proof_ct_equal(trust->verifier, leaf.producer_pubkey, 32);
    free(wire);
    return ok;
}
static bool pin_matches(const char *dir, int fd, const struct zcl_dev_vmmr_trust *trust,
    uint32_t index, char *why, size_t cap)
{
    struct zcl_dev_rootless_vmmr_pin pin = {0};
    int status = pin_read_at(fd, &pin);
    struct zcl_dev_vmmr_chain chain;
    if (status < 0) return result(why, cap, "verdict_pin_invalid");
    if (!zcl_dev_vmmr_load(dir, &chain, why, cap)) return false;
    bool ok = pin.leaf_count == chain.leaf_count && !memcmp(pin.root, chain.head_root, 32);
    if (ok && trust) {
        char objects[PATH_MAX];
        ok = index < chain.leaf_count &&
             snprintf(objects, sizeof(objects), "%s/objects", dir) < (int)sizeof(objects) &&
             verifier_leaf(objects, chain.roots + (size_t)index * 32, trust);
    }
    zcl_dev_vmmr_release(&chain);
    return result(why, cap, ok ? NULL : "verdict_pin_chain_mismatch");
}

/* Screen the same PASS records as the native adopter before its durable
 * append. The adopter still verifies the full key, group, root and signature. */
static bool verifier_log(const char *store, const char *log, size_t len,
    const struct zcl_dev_vmmr_trust *trust)
{
    while (len) {
        char line[512], hex[72];
        uint8_t root[32];
        const char *end = memchr(log, '\n', len);
        size_t n = end ? (size_t)(end - log) : len;
        if (n >= 20 && n < sizeof(line) && !memcmp(log, "OBSERVATION group=", 18)) {
            memcpy(line, log, n);
            line[n] = 0;
            if (sscanf(line, "OBSERVATION group=%*127s verdict=PASS key=%*71s root=%71s", hex) == 1 &&
                zcl_hex_decode_lower(hex, root, 32) && !verifier_leaf(store, root, trust))
                return false;
        }
        if (!end) break;
        log = end + 1;
        len -= n + 1;
    }
    return true;
}
#endif
bool zcl_dev_rootless_vmmr_record(const char *dir, const char *store, const char *log,
    size_t len, struct zcl_dev_vmmr_adopt *out, unsigned *admissible, char *why, size_t cap)
{
#if !defined(_WIN32)
    if (!admissible || !out || !store || !log) return result(why, cap, "verdict_record_arguments");
    *admissible = 0;
    if (!zcl_dev_rootless_confinement_armed())
        return zcl_dev_vmmr_adopt_log(dir, store, log, len, out, why, cap);
    struct zcl_dev_vmmr_trust trust;
    if (!zcl_dev_vmmr_trust_load(&trust, why, cap)) return false;
    if (!verifier_log(store, log, len, &trust))
        return result(why, cap, "verdict_extension_not_verifier_signed");
    int fd = pin_dir(dir, true);
    if (fd < 0) return result(why, cap, "verdict_pin_directory");
    bool ok = pin_matches(dir, fd, NULL, 0, why, cap) &&
              zcl_dev_vmmr_adopt_log(dir, store, log, len, out, why, cap);
    if (ok && out->adopted) {
        struct zcl_dev_rootless_vmmr_pin pin = {.leaf_count = out->leaf_count};
        memcpy(pin.root, out->head_root, 32);
        *admissible = pin_publish(fd, &pin);
        ok = result(why, cap, *admissible ? NULL : "verdict_pin_publish");
    }
    (void)close(fd);
    return ok;
#else
    (void)dir; (void)store; (void)log; (void)len; (void)out;
    if (admissible) *admissible = 0;
    return result(why, cap, "rootless_cache_unsupported_win32");
#endif
}
bool zcl_dev_rootless_vmmr_admit_group(const char *dir, const char *group,
    const uint8_t key[32], char *why, size_t cap)
{
#if !defined(_WIN32)
    struct zcl_dev_vmmr_trust trust;
    if (!zcl_dev_vmmr_trust_load(&trust, why, cap) || !trust.box_present) return false;
    int fd = pin_dir(dir, false);
    if (fd < 0) return result(why, cap, "verdict_pin_directory");
    struct zcl_dev_rootless_vmmr_pin pin;
    uint8_t root[32];
    uint32_t index;
    bool ok = pin_read_at(fd, &pin) == 1;
    if (ok) ok = zcl_dev_vmmr_admit_pass(dir, trust.box, pin.root, group, key, &index, root, why, cap) &&
                 pin_matches(dir, fd, &trust, index, why, cap);
    else (void)result(why, cap, "verdict_pin_unavailable");
    (void)close(fd);
    return ok;
#else
    (void)dir; (void)group; (void)key;
    return result(why, cap, "rootless_cache_unsupported_win32");
#endif
}
