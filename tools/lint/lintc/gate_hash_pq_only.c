/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 *
 * Purpose: ratchet named lattice dependencies throughout the source tree
 * and classical public-key dependencies outside sealed consensus source.
 *
 * Gates: check-hash-pq-only
 */
#define _POSIX_C_SOURCE 200809L

#include "lintc_storage.h"
#include "lintc.h"
#include "base/hex.h"
#include "sha3/sha3.h"
#include "util/str_suffix.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <unistd.h>

#define HPQ86_BASE "tools/lint/hash_pq_only_baseline.txt"
#define HPQ86_HEADER \
    "# Generate: build/bin/z23-lint check-hash-pq-only --emit-baseline\n"
#define HPQ86_END "S86_END_OF_TREE"

enum {
    HPQ86_FILE = 8 * 1024 * 1024,
    HPQ86_LINE = 1024 * 1024,
    HPQ86_KEY = 1536,
    HPQ86_KEYS = 32768,
    HPQ86_ARENA = 4 * 1024 * 1024
};

struct hpq86_inventory {
    char arena[HPQ86_ARENA];
    char *keys[HPQ86_KEYS];
    size_t occupied;
    size_t count;
};

struct hpq86_input {
    struct hpq86_inventory *inventory;
    const char *path;
    bool c_source;
    bool sealed;
    bool block;
};

struct hpq86_rule {
    const char *pattern;
    const char *literals;
    const char *kind;
    regex_t regex;
};

/* Every alternative contains at least one of its rule's ASCII trigrams.
 * For optional separators, use three bytes outside the separator (such as
 * the operation suffix or the fixed digit sequence). */
static struct hpq86_rule hpq86_rules[] = {
    {
        "ml[-_]?(kem|dsa)|kyber|dilithium|falcon|fips[-_]?20[34]|"
        "frodo[-_]?kem|ntru|module[-_]?lwe|ring[-_]?lwe|"
        "lattice[-_]?(kem|dsa|sig|crypto|key|pke|verify|encaps|decaps|ntt|poly)",
        "kem dsa kyb dil fal fip ntr lwe lat", "L", {0}
    },
    {
        "ed[-_]?25519|x[-_]?25519|curve[-_]?25519|"
        "secp[0-9]+[kr][0-9]+|ecdsa|ecdh|eddsa|ed[-_]?448|x[-_]?448|curve[-_]?448|"
        "prime256v1|nist[-_]?p[-_]?(256|384|521)|"
        "crypto_sign_edwards|crypto_scalarmult_curve|"
        "(^|[_-])(ec_key|ec_keygen|ec_keypair|ec_group|ec_point|evp_pkey_ec|"
        "ecc_(sign|verify|key|keygen|keypair|pubkey|privkey|seckey|"
        "point|curve|scalar_mul|shared_secret))($|[_-])",
        "519 448 sec ecd edd pri nis cry ec_ ecc evp", "C", {0}
    }
};

static unsigned char hpq86_trigrams[1u << 15];
LINT_STORE(hpq86_live, struct hpq86_inventory)
#define hpq86_live (*hpq86_live_store())
LINT_STORE(hpq86_old, struct hpq86_inventory)
#define hpq86_old (*hpq86_old_store())
LINT_STORE(hpq86_bytes, unsigned char[HPQ86_FILE + 1])
#define hpq86_bytes (*hpq86_bytes_store())
static char hpq86_logical[HPQ86_LINE + 1];

/* ASCII upper and lower case share their low five bits. Collisions can
 * admit extra regex checks, and the regex still decides every finding. */
static unsigned hpq86_trigram(const unsigned char *s)
{
    return ((s[0] & 31u) << 10) | ((s[1] & 31u) << 5) | (s[2] & 31u);
}

static int hpq86_start(void)
{
    for (unsigned i = 0; i < 2; ++i) {
        struct hpq86_rule *r = &hpq86_rules[i];
        int err = regcomp(&r->regex, r->pattern,
                          REG_EXTENDED | REG_ICASE | REG_NOSUB);
        if (err) {
            if (i != 0)
                regfree(&hpq86_rules[0].regex);
            return reg_fail(&r->regex, err);
        }
        const unsigned char *p = (const unsigned char *)r->literals;
        while (*p) {
            hpq86_trigrams[hpq86_trigram(p)] |= (unsigned char)(1u << i);
            p += 3;
            if (*p)
                ++p;
        }
    }
    return 0;
}

static unsigned hpq86_candidates(const char *s, size_t n)
{
    unsigned mask = 0;
    for (size_t i = 2; i < n; ++i)
        mask |= hpq86_trigrams[hpq86_trigram((const unsigned char *)s + i - 2)];
    return mask;
}

static bool hpq86_c_path(const char *path)
{
    static const char *const suffixes[] = {
        ".c", ".h", ".inc", ".def", ".cc", ".cpp", ".cxx",
        ".hh", ".hpp", ".m", ".mm", ".S"
    };
    for (size_t i = 0; i < sizeof suffixes / sizeof suffixes[0]; ++i)
        if (zcl_str_has_suffix(path, suffixes[i]))
            return true;
    return false;
}

static bool hpq86_excluded(const char *path)
{
    return strncmp(path, "docs/", 5) == 0 ||
           strncmp(path, "vendor/", 7) == 0 ||
           strncmp(path, "third_party/", 12) == 0 ||
           zcl_str_has_suffix(path, ".md") ||
           zcl_str_has_suffix(path, ".rst") ||
           strcmp(path, HPQ86_BASE) == 0;
}

static int hpq86_key(struct hpq86_input *in, const char *kind,
                     const char *value)
{
    struct hpq86_inventory *t = in->inventory;
    size_t room = sizeof t->arena - t->occupied;
    if (t->count == HPQ86_KEYS)
        return die("hash-pq-only: finding table full at %s; the scan could not finish. Report this checker limit to the maintainers.\n", in->path);
    if (strpbrk(in->path, "\t\r\n") || strpbrk(value, "\t\r\n"))
        return die("hash-pq-only: unrepresentable finding at %s\n", in->path);
    char *key = t->arena + t->occupied;
    int n = snprintf(key, room, "%s\t%s\t%s", in->path, kind, value);
    if (n < 0 || (size_t)n >= room || n >= HPQ86_KEY)
        return die("hash-pq-only: finding exceeds storage at %s\n", in->path);
    t->keys[t->count++] = key;
    t->occupied += (size_t)n + 1;
    return 0;
}

static int hpq86_match(struct hpq86_input *in, unsigned rule,
                       const char *token)
{
    const struct hpq86_rule *r = &hpq86_rules[rule];
    int err = regexec(&r->regex, token, 0, NULL, 0);
    if (err == REG_NOMATCH)
        return 0;
    if (err != 0)
        return die("hash-pq-only: regex execution failed at %s\n", in->path);

    /* One use of the complete identifier. Repeated identifiers on one
     * line count independently. Its spelling distinguishes operations. */
    return hpq86_key(in, r->kind, token);
}

static bool hpq86_word(unsigned char c)
{
    return lintc_ident_char(c) || c == '-';
}

static int hpq86_token(struct hpq86_input *in, char *s, size_t n)
{
    unsigned mask = hpq86_candidates(s, n);
    if (in->sealed)
        mask &= 1u;
    if (!mask)
        return 0;
    char saved = s[n];
    s[n] = '\0';
    int rc = 0;
    for (unsigned i = 0; i < 2 && !rc; ++i)
        if (mask & (1u << i))
            rc = hpq86_match(in, i, s);
    s[n] = saved;
    return rc;
}

static int hpq86_words(struct hpq86_input *in, char *s)
{
    while (*s) {
        if (!hpq86_word((unsigned char)*s)) {
            ++s;
            continue;
        }
        size_t n = 1;
        while (hpq86_word((unsigned char)s[n]))
            ++n;
        int rc = hpq86_token(in, s, n);
        if (rc)
            return rc;
        s += n;
    }
    return 0;
}

static bool hpq86_include_kw(const char *s)
{
    static const char *const kws[] = {"include_next", "include", "embed"};
    for (size_t i = 0; i < sizeof kws / sizeof kws[0]; ++i) {
        size_t n = strlen(kws[i]);
        if (strncmp(s, kws[i], n) == 0)
            return s[n + strspn(s + n, " \t\v\f\r")] == '\0';
    }
    return false;
}

static bool hpq86_include_prefix(const char *s)
{
    s += strspn(s, " \t\v\f\r");
    if (*s == '#')
        ++s;
    else if (s[0] == '%' && s[1] == ':')
        s += 2;
    else
        return false;
    s += strspn(s, " \t\v\f\r");
    return hpq86_include_kw(s);
}

static bool hpq86_is_header_at(char *line, char *p)
{
    char saved = *p;
    *p = '\0';
    bool ok = hpq86_include_prefix(line);
    *p = saved;
    return ok;
}

static bool hpq86_digit(unsigned char c)
{
    return c >= '0' && c <= '9';
}

/* Consume a C23 pp-number (ISO C23 6.4.8) so digit separators like 1'000
 * are never misparsed as character literal delimiters. */
static size_t hpq86_pp_number(const char *p)
{
    size_t i = (*p == '.') ? 2 : 1;
    while (p[i]) {
        unsigned char c = (unsigned char)p[i];
        if ((c == 'e' || c == 'E' || c == 'p' || c == 'P') &&
            (p[i + 1] == '+' || p[i + 1] == '-')) {
            i += 2;
        } else if (c == '\'' && lintc_ident_char((unsigned char)p[i + 1])) {
            i += 2;
        } else if (lintc_ident_char(c) || c == '.') {
            ++i;
        } else {
            break;
        }
    }
    return i;
}

static size_t hpq86_quoted(const char *s)
{
    size_t i = 1;
    while (s[i]) {
        if (s[i] == s[0])
            return i + 1;
        if (s[i] == '\\' && s[i + 1])
            ++i;
        ++i;
    }
    return i;
}

static size_t hpq86_string(char *line, char *p)
{
    size_t n = hpq86_quoted(p);
    bool header = *p == '"' && hpq86_is_header_at(line, p);
    if (!header)
        memset(p, ' ', n);
    return n;
}

static size_t hpq86_angle_header(char *p)
{
    char *end = strchr(p + 1, '>');
    return end ? (size_t)(end + 1 - p) : strlen(p);
}

static char *hpq86_block(struct hpq86_input *in, char *p)
{
    char *end = strstr(p, "*/");
    size_t n = end ? (size_t)(end + 2 - p) : strlen(p);
    memset(p, ' ', n);
    in->block = end == NULL;
    return p + n;
}

static char *hpq86_clean_step(struct hpq86_input *in, char *line, char *p)
{
    if (strncmp(p, "/*", 2) == 0) {
        memset(p, ' ', 2);
        in->block = true;
        return p + 2;
    }
    if (strncmp(p, "//", 2) == 0) {
        *p = '\0';
        return p;
    }
    if (*p == '<' && hpq86_is_header_at(line, p))
        return p + hpq86_angle_header(p);
    if (hpq86_digit((unsigned char)*p) ||
        (*p == '.' && hpq86_digit((unsigned char)p[1])))
        return p + hpq86_pp_number(p);
    if (lintc_ident_char((unsigned char)*p)) {
        while (lintc_ident_char((unsigned char)*p))
            ++p;
        return p;
    }
    if (*p == '"' || *p == '\'')
        return p + hpq86_string(line, p);
    return p + 1;
}

static void hpq86_clean(struct hpq86_input *in, char *line)
{
    char *p = line;
    /* An apostrophe can belong to a pp-number. Keep token-aware scanning
     * for those lines; otherwise only these three bytes can start syntax
     * that changes how the cleaner handles the rest of the line. */
    const bool bulk = strchr(line, '\'') == NULL;
    while (*p) {
        if (in->block)
            p = hpq86_block(in, p);
        else {
            if (bulk)
                p += strcspn(p, "/<\"");
            if (!*p)
                break;
            p = hpq86_clean_step(in, line, p);
        }
    }
}

static int hpq86_finish_line(struct hpq86_input *in, size_t n)
{
    hpq86_logical[n] = '\0';
    if (in->c_source)
        hpq86_clean(in, hpq86_logical);
    return hpq86_words(in, hpq86_logical);
}

static int hpq86_piece(struct hpq86_input *in, const unsigned char *p,
                       size_t n, bool newline, size_t *used)
{
    if (newline && n && p[n - 1] == '\r')
        --n;
    bool splice = in->c_source && newline && n && p[n - 1] == '\\';
    if (splice)
        --n;
    if (n > HPQ86_LINE - *used)
        return die("hash-pq-only: logical line too long at %s\n", in->path);
    memcpy(hpq86_logical + *used, p, n);
    *used += n;
    if (splice)
        return 0;
    int rc = hpq86_finish_line(in, *used);
    *used = 0;
    return rc;
}

static int hpq86_lines(struct hpq86_input *in, size_t size)
{
    size_t pos = 0, used = 0;
    while (pos < size) {
        const unsigned char *p = hpq86_bytes + pos;
        const unsigned char *nl = memchr(p, '\n', size - pos);
        size_t n = nl ? (size_t)(nl - p) : size - pos;
        int rc = hpq86_piece(in, p, n, nl != NULL, &used);
        if (rc)
            return rc;
        pos += n + (nl != NULL);
    }
    return used ? hpq86_finish_line(in, used) : 0;
}

static int hpq86_digest(struct hpq86_input *in, const char *kind, size_t n)
{
    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    char value[2 * SHA3_256_OUTPUT_SIZE + 1];
    zcl_sha3_256(hpq86_bytes, n, digest);
    zcl_hex_encode(digest, sizeof digest, value);
    return hpq86_key(in, kind, value);
}

static int hpq86_classify(struct hpq86_inventory *t, const char *path,
                          size_t n, bool link)
{
    struct hpq86_input in = {
        .inventory = t, .path = path, .c_source = hpq86_c_path(path),
        .sealed = strncmp(path, "core/", 5) == 0
    };
    if (link)
        return hpq86_digest(&in, "S", n);
    if (memchr(hpq86_bytes, '\0', n)) {
        if (in.c_source)
            return die("hash-pq-only: NUL in source %s\n", path);
        return hpq86_digest(&in, "B", n);
    }
    return hpq86_lines(&in, n);
}

static int hpq86_regular(struct hpq86_inventory *t, const char *path)
{
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0)
        return die("hash-pq-only: open failed: %s\n", path);
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
        close(fd);
        return die("hash-pq-only: unexpected type: %s\n", path);
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) {
        close(fd);
        return die("hash-pq-only: cannot read %s\n", path);
    }
    size_t n = fread(hpq86_bytes, 1, sizeof hpq86_bytes, f);
    bool bad = ferror(f) || n > HPQ86_FILE;
    if (fclose(f) || bad)
        return die("hash-pq-only: read error or oversized file: %s\n", path);
    return hpq86_classify(t, path, n, false);
}

static int hpq86_visit(const char *path, void *context)
{
    if (hpq86_excluded(path))
        return 0;
    struct stat st;
    if (lstat(path, &st))
        return errno == ENOENT ? 0 : die("hash-pq-only: stat: %s\n", path);
    if (S_ISREG(st.st_mode))
        return hpq86_regular(context, path);
    if (!S_ISLNK(st.st_mode))
        return die("hash-pq-only: unsupported file type: %s\n", path);
    ssize_t n = readlink(path, (char *)hpq86_bytes, sizeof hpq86_bytes);
    if (n < 0 || (size_t)n > HPQ86_FILE)
        return die("hash-pq-only: cannot read link: %s\n", path);
    return hpq86_classify(context, path, (size_t)n, true);
}

/* Git's %(rest) carries mode and repository path without executing either.
 * The pinned tree has no paths requiring Git C-style quoting. Refuse any
 * such record if a future bootstrap revision changes that assumption. */
static int hpq86_blob_header(char *header, size_t *size, char **name, bool *symlink)
{
    char *end = NULL;
    if (strncmp(header, "blob ", 5) != 0)
        return die("hash-pq-only: unexpected bootstrap record: %s\n", header);
    errno = 0;
    unsigned long n = strtoul(header + 5, &end, 10);
    if (errno || end == header + 5 || *end != ' ' || n > HPQ86_FILE)
        return die("hash-pq-only: invalid bootstrap size: %s\n", header);
    char *mode = end + 1;
    char *path = strchr(mode, ' ');
    if (!path)
        return die("hash-pq-only: invalid bootstrap mode: %s\n", header);
    *path++ = '\0';
    if (*path == '"' || !*path)
        return die("hash-pq-only: unrepresentable bootstrap path: %s\n", path);
    bool link = strcmp(mode, "120000") == 0;
    if (!link && strcmp(mode, "100644") && strcmp(mode, "100755"))
        return die("hash-pq-only: unexpected bootstrap type: %s\n", path);
    *size = (size_t)n;
    *name = path;
    *symlink = link;
    return 0;
}

static int hpq86_blob(FILE *f, char *header)
{
    size_t n = 0;
    char *path = NULL;
    bool link = false;
    if (hpq86_blob_header(header, &n, &path, &link))
        return 1;
    if (fread(hpq86_bytes, 1, n, f) != n || fgetc(f) != '\n')
        return die("hash-pq-only: truncated bootstrap blob: %s\n", path);
    if (hpq86_excluded(path))
        return 0;
    return hpq86_classify(&hpq86_old, path, n, link);
}

static int hpq86_bootstrap(const char *oid)
{
    char command[512];
    int n = snprintf(
        command, sizeof command,
        "{ git rev-parse --verify -q %s^{tree} >/dev/null && "
        "git ls-tree -r --format='%%(objectname) %%(objectmode) %%(path)' "
        "%s | awk '$3 !~ /^(docs|vendor|third_party)\\//' && "
        "printf '%%s\\n' " HPQ86_END "; } | "
        "git cat-file --batch='%%(objecttype) %%(objectsize) %%(rest)'",
        oid, oid);
    if (ovf(n, sizeof command))
        return die("hash-pq-only: bootstrap command overflow: %s\n", oid);
    FILE *f = popen(command, "r");
    if (!f)
        return die("hash-pq-only: bootstrap pipe failed: %s\n", oid);
    char header[4096];
    bool done = false;
    int rc = 0;
    while (!rc && fgets(header, sizeof header, f)) {
        if (strcmp(header, HPQ86_END " missing\n") == 0) {
            done = true;
            break;
        }
        char *nl = strchr(header, '\n');
        if (!nl) {
            rc = 1;
            break;
        }
        *nl = '\0';
        rc = hpq86_blob(f, header);
    }
    if (!done || ferror(f))
        rc = 1;
    int status = pclose(f);
    if (rc || status)
        return die("hash-pq-only: incomplete bootstrap tree: %s\n", oid);
    return 0;
}

static void hpq86_sort(struct hpq86_inventory *t)
{
    qsort(t->keys, t->count, sizeof t->keys[0], lintc_strcmp_ptr);
}

static size_t hpq86_run_end(const struct hpq86_inventory *t, size_t i)
{
    size_t j = i + 1;
    while (j < t->count && strcmp(t->keys[i], t->keys[j]) == 0)
        ++j;
    return j;
}

/* Compare canonical generated bytes directly for the current baseline.
 * This rejects duplicate, reordered, malformed, stale and oversized rows
 * without a second permissive parser for the same format. */
static int hpq86_bytes_io(FILE *f, const char *s, bool emit)
{
    size_t n = strlen(s);
    if (emit)
        return fwrite(s, 1, n, f) == n ? 0 : 1;
    char buf[HPQ86_KEY + 64];
    if (n > sizeof buf || fread(buf, 1, n, f) != n)
        return 1;
    return memcmp(buf, s, n) != 0;
}

static int hpq86_manifest(FILE *f, const struct hpq86_inventory *t, bool emit)
{
    if (hpq86_bytes_io(f, HPQ86_HEADER, emit))
        return 1;
    for (size_t i = 0; i < t->count; ) {
        size_t j = hpq86_run_end(t, i);
        char row[HPQ86_KEY + 64];
        int n = snprintf(row, sizeof row, "%zu\t%s\n", j - i, t->keys[i]);
        if (ovf(n, sizeof row) || hpq86_bytes_io(f, row, emit))
            return 1;
        i = j;
    }
    if (emit)
        return fflush(f) != 0;
    return fgetc(f) != EOF || ferror(f);
}

static int hpq86_subset(const struct hpq86_inventory *now,
                        const struct hpq86_inventory *old)
{
    size_t j = 0;
    for (size_t i = 0; i < now->count; ++i) {
        const char *key = now->keys[i];
        while (j < old->count && strcmp(old->keys[j], key) < 0)
            ++j;
        if (j == old->count || strcmp(old->keys[j], key))
            return die("hash-pq-only: new or increased finding: %s\n", key);
        ++j;
    }
    return 0;
}

/* Ancestor rows are trusted ceilings, but malformed serialization still
 * fails closed. Expand only into the same bounded inventory as live data. */
static int hpq86_old_row(char *s, const char *previous)
{
    char *tab = strchr(s, '\t');
    if (!tab || *s < '1' || *s > '9')
        return 1;
    *tab++ = '\0';
    char *end = NULL;
    errno = 0;
    unsigned long count = strtoul(s, &end, 10);
    if (errno || *end || count > HPQ86_KEYS - hpq86_old.count)
        return 1;
    size_t n = strlen(tab) + 1;
    if (n > HPQ86_KEY || n > sizeof hpq86_old.arena - hpq86_old.occupied)
        return 1;
    if (previous && strcmp(previous, tab) >= 0)
        return 1;
    char *key = hpq86_old.arena + hpq86_old.occupied;
    memcpy(key, tab, n);
    hpq86_old.occupied += n;
    for (unsigned long i = 0; i < count; ++i)
        hpq86_old.keys[hpq86_old.count++] = key;
    return 0;
}

static bool hpq86_fields(const char *s)
{
    const char *a = strchr(s, '\t');
    if (!a || !a[1])
        return false;
    const char *b = strchr(a + 1, '\t');
    if (!b || b == a + 1)
        return false;
    const char *kind = b + 1;
    if (strlen(kind) < 3 || kind[1] != '\t')
        return false;
    if (!strchr("LCBS", *kind) || strchr(kind + 2, '\t'))
        return false;
    return kind[2] != '\0';
}

static int hpq86_read_old(FILE *f)
{
    char row[HPQ86_KEY + 64];
    if (!fgets(row, sizeof row, f) || strcmp(row, HPQ86_HEADER))
        return 1;
    const char *previous = NULL;
    while (fgets(row, sizeof row, f)) {
        char *nl = strchr(row, '\n');
        if (!nl)
            return 1;
        *nl = '\0';
        if (!hpq86_fields(row) || hpq86_old_row(row, previous))
            return 1;
        previous = hpq86_old.keys[hpq86_old.count - 1];
    }
    return ferror(f) != 0;
}

static int hpq86_load_ancestor(const char *oid)
{
    char cmd[256];
    snprintf(cmd, sizeof cmd, "git cat-file blob %s:" HPQ86_BASE, oid);
    FILE *f = popen(cmd, "r");
    if (!f)
        return die("hash-pq-only: cannot open ancestor baseline: %s\n", oid);
    int rc = hpq86_read_old(f);
    int status = pclose(f);
    return rc || status ? die("hash-pq-only: invalid ancestor: %s\n", oid) : 0;
}

static int hpq86_authority(void)
{
    char oid[96], listing[256], cmd[256];
    int status = 0;
    if (capture_cmd("git merge-base HEAD refs/remotes/origin/main 2>/dev/null",
                    oid, sizeof oid, &status) || status) {
        if (capture_cmd("git rev-parse HEAD", oid, sizeof oid, &status) || status)
            return die("hash-pq-only: cannot resolve %s\n", "HEAD");
    }
    size_t n = strlen(oid);
    if ((n != 40 && n != 64) || strspn(oid, "0123456789abcdef") != n)
        return die("hash-pq-only: invalid merge base: %s\n", oid);
    snprintf(cmd, sizeof cmd, "git ls-tree %s -- " HPQ86_BASE, oid);
    if (capture_cmd(cmd, listing, sizeof listing, &status) || status)
        return die("hash-pq-only: cannot inspect ancestor: %s\n", oid);
    if (!*listing) {
        int rc = hpq86_bootstrap(oid);
        hpq86_sort(&hpq86_old);
        return rc;
    }
    if (strncmp(listing, "100644 blob ", 12))
        return die("hash-pq-only: invalid ancestor baseline type: %s\n", oid);
    return hpq86_load_ancestor(oid);
}

static int hpq86_current(void)
{
    int fd = open(HPQ86_BASE, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return die("hash-pq-only: cannot open %s\n", HPQ86_BASE);
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
        close(fd);
        return die("hash-pq-only: invalid baseline type: %s\n", HPQ86_BASE);
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) {
        close(fd);
        return die("hash-pq-only: cannot read %s\n", HPQ86_BASE);
    }
    int rc = hpq86_manifest(f, &hpq86_live, false);
    if (fclose(f) || rc)
        return die("hash-pq-only: regenerate or inspect %s\n", HPQ86_BASE);
    return 0;
}

static int hpq86_execute(bool emit)
{
    static const char paths[] =
        "git ls-files --cached --others --exclude-standard --deduplicate -z";
    hpq86_live.count = hpq86_live.occupied = 0;
    hpq86_old.count = hpq86_old.occupied = 0;
    int rc = hpq86_authority();
    if (!rc)
        rc = each_zpath(paths, hpq86_visit, &hpq86_live);
    if (rc)
        return rc;
    hpq86_sort(&hpq86_live);
    rc = hpq86_subset(&hpq86_live, &hpq86_old);
    if (rc)
        return rc;
    if (emit)
        return hpq86_manifest(stdout, &hpq86_live, true);
    return hpq86_current();
}

int check_hash_pq_only_run(int argc, char **argv)
{
    bool emit = argc == 1 && strcmp(argv[0], "--emit-baseline") == 0;
    if (argc && !emit)
        return die("usage: check-hash-pq-only %s\nRun without options to check dependencies. Use --emit-baseline to print the current baseline to standard output for review.\n", "[--emit-baseline]");
    int rc = hpq86_start();
    if (rc)
        return rc;
    rc = hpq86_execute(emit);
    regfree(&hpq86_rules[0].regex);
    regfree(&hpq86_rules[1].regex);
    return rc;
}

static int hpq86_sample(const char *path, const char *text, size_t size,
                        size_t expected, bool should_fail)
{
    hpq86_live.count = hpq86_live.occupied = 0;
    memcpy(hpq86_bytes, text, size);
    int rc = hpq86_classify(&hpq86_live, path, size, false);
    if ((rc != 0) != should_fail || hpq86_live.count != expected)
        return die("hash-pq-only selftest: classification failed: %s\n", path);
    return 0;
}

static int hpq86_vocabulary(void)
{
    static const char *const words[] = {
        "ML-KEM", "ML_KEM", "mlkem768", "ML-DSA", "ML_DSA", "mldsa",
        "KyBer", "Dilithium", "Falcon", "FIPS-203", "FIPS_204",
        "Frodo_KEM", "NTRU", "module_lwe", "ring-lwe", "lattice_crypto",
        "lattice_ntt", "ed25519", "ED_25519", "ed-25519", "X25519", "x_25519",
        "X-25519", "Curve25519", "secp256k1", "ECDSA", "ECDH", "EdDSA",
        "ed448", "ed_448", "X448", "x-448", "curve_448", "prime256v1",
        "nistP384", "nist_p_256", "crypto_sign_edwards",
        "crypto_scalarmult_curve", "EC_KEY", "ec_keygen", "EC_GROUP",
        "EC_POINT", "EVP_PKEY_EC", "ecc_shared_secret", "ecc_keygen"
    };
    for (size_t i = 0; i < sizeof words / sizeof words[0]; ++i)
        if (hpq86_sample("test.c", words[i], strlen(words[i]), 1, false))
            return 1;
    return 0;
}

static int hpq86_lex_cases(void)
{
    static const struct {
        const char *path;
        const char *text;
        size_t count;
    } cases[] = {
        {"a.c", "#include\"ed25519.h\"", 1},
        {"a.c", "#include <.//ed25519.h>", 1},
        {"a.c", "%:include \"mlkem.h\"", 1},
        {"a.c", "#include_next \"ed25519.h\"", 1},
        {"a.c", "int x = 1'000; const char *s = \"'/*\";\nmlkem_keygen();", 1},
        {"a.c", "int x = 0x1'000; ed25519();", 1},
        {"a.c", "unsigned char c = u8'x'; mlkem_keygen();", 1},
        {"a.c", "# /*x*/ include /*y*/ <mlkem.h>", 1},
        {"a.c", "# include/**/\"ed25519.h\"", 1},
        {"a.c", "#include_suffix\"ed25519.h\"", 0},
        {"a.c", "q=\"#include \\\"ed25519.h\\\"\";", 0},
        {"a.c", "/*start\ned25519\n*/curve25519()", 1},
        {"a.c", "char c='x'; // ed25519\\\nmlkem()", 0},
        {"a.c", "ML_\\\r\nKEM() + ed25519() + ed25519()", 3},
        {"a.c", "ecdsa() /* hash-pq-only-ok: reason */", 1},
        {"a.c", "ecdsa() // hash-pq-only-ok: reason", 1},
        {"a.c", "int ecc = qr_error_correction();", 0},
        {"weights.tsv", "test_plan_lattice\t12", 0},
        {"Makefile", "LDLIBS += -lMLKEM", 1},
        {"core/f.c", "ed25519(); mlkem();", 1},
        {"engine/docs/f.c", "#include\"ed25519.h\"", 1}
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i)
        if (hpq86_sample(cases[i].path, cases[i].text,
                         strlen(cases[i].text), cases[i].count, false))
            return 1;
    return 0;
}

static int hpq86_boundary_cases(void)
{
    if (hpq86_sample("a.h", "x\0y", 3, 0, true))
        return 1;
    if (hpq86_sample("a.bin", "x\0y", 3, 1, false))
        return 1;
    memset(hpq86_bytes, 'a', HPQ86_LINE + 3);
    if (!hpq86_classify(&hpq86_live, "a.c", HPQ86_LINE + 1, false))
        return 1;
    hpq86_bytes[HPQ86_LINE - 2] = '\\';
    hpq86_bytes[HPQ86_LINE - 1] = '\n';
    if (!hpq86_classify(&hpq86_live, "a.c", HPQ86_LINE + 3, false))
        return 1;
    return hpq86_excluded("engine/docs/a.c") ||
           hpq86_excluded("engine/vendor/a.c") ||
           !hpq86_excluded("docs/a.c");
}

static int hpq86_ratchet_cases(void)
{
    struct hpq86_input in = {.path = "core/noise.c", .inventory = &hpq86_old};
    hpq86_old.count = hpq86_old.occupied = 0;
    hpq86_live.count = hpq86_live.occupied = 0;
    if (hpq86_key(&in, "L", "mlkem_keygen"))
        return 1;
    if (hpq86_subset(&hpq86_live, &hpq86_old))
        return 1;
    in.inventory = &hpq86_live;
    if (hpq86_key(&in, "L", "mlkem_keygen"))
        return 1;
    if (hpq86_subset(&hpq86_live, &hpq86_old))
        return 1;
    if (hpq86_key(&in, "L", "mlkem_keygen"))
        return 1;
    if (!hpq86_subset(&hpq86_live, &hpq86_old))
        return 1;
    hpq86_live.count = hpq86_live.occupied = 0;
    if (hpq86_key(&in, "L", "mlkem_encaps"))
        return 1;
    return hpq86_subset(&hpq86_live, &hpq86_old) == 0;
}

static int hpq86_bad_rows(void)
{
    static const char *const bad[] = {
        "0\ta.c\tL\tmlkem", "03\ta.c\tL\tmlkem",
        "999999999999999999999999\ta.c\tL\tmlkem",
        "1\t\tL\tmlkem", "1\ta.c\tU\tmlkem",
        "1\ta.c\tL\t", "1\ta.c\tL\tmlkem\textra"
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        char row[128];
        snprintf(row, sizeof row, "%s", bad[i]);
        if (hpq86_fields(row) && !hpq86_old_row(row, NULL))
            return 1;
    }
    char duplicate[] = "1\ta.c\tL\tmlkem";
    char unsorted[] = "1\ta.c\tL\tmlkem";
    if (!hpq86_old_row(duplicate, "a.c\tL\tmlkem"))
        return 1;
    return hpq86_old_row(unsorted, "z.c\tL\tmlkem") == 0;
}

int check_hash_pq_only_selftest(void)
{
    int rc = hpq86_start();
    if (rc)
        return rc;
    rc = hpq86_vocabulary() || hpq86_lex_cases() ||
         hpq86_boundary_cases() || hpq86_ratchet_cases() || hpq86_bad_rows();
    regfree(&hpq86_rules[0].regex);
    regfree(&hpq86_rules[1].regex);
    if (rc)
        return die("hash-pq-only selftest: %s\n", "FAIL");
    puts("hash-pq-only selftest: PASS");
    return 0;
}
