/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: ops.release.sign - the fleet release signer. A dedicated release
 *          key signs LANDED MAIN ONLY: the leaf writes a ZRS1 v2 hybrid doc
 *          (Ed25519 + SLH-DSA-SHAKE-128s) beside a release's bytes, and only
 *          when every one of these holds:
 *            1. `commit` is 40 lowercase hex and an ancestor of the fetched
 *               origin/main of `repo` (RELEASE_NOT_LANDED);
 *            2. MANIFEST.sha256 in `release_dir` re-derives: every listed
 *               file is a plain file in that directory and its sha256 matches
 *               (RELEASE_MANIFEST_MISMATCH);
 *            3. <release_dir>/z23-<commit12>.v2.zid does not exist
 *               (RELEASE_DOC_EXISTS), and `datadir` exists for the receipt.
 *          Only a complete and verified document is published.
 *
 * MANIFEST ROOT. The doc's manifest_root is the vcs package root
 * (vcs_package_manifest_root, zcl.package_manifest.v1) of the package whose
 * files are the ones MANIFEST.sha256 lists PLUS MANIFEST.sha256 itself, each
 * at its path, with mode 0100755 when any exec bit is set and 0100644
 * otherwise, and ordered 1 MiB SHA3-256 chunk hashes. It is exactly the
 * `package_root` that `ops slot install`, `zcode release verify
 * --package_root` and the pin gate compare against, and the manifest
 * `zcode package` stores for that root. Changing one byte of any listed file,
 * of MANIFEST.sha256, or a mode bit changes the root.
 *
 * VERSION. A release doc's version field is at most 32 printable characters
 * (a frozen wire field), so version is the first 32 hex characters of the
 * commit (128 bits); the file name and the receipt carry the first 12.
 *
 * SECRETS. Seeds come from owner-only 0600/0400 files without symlinks,
 * are wiped after use, and never reach argv,
 * the reply, a log or a receipt. The reply carries public keys only.
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "command/native_command.h"
#include "command/native_slot_common.h"
#include "command/release_pin.h"

#include "encoding/utilstrencodings.h"
#include "base/safe_alloc.h"
#include "crypto/sha256.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "support/cleanse.h"
#include "vcs/package_manifest.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
static void ors_execute(const struct zcl_command_request *request,
                        struct zcl_command_reply *reply)
{
    (void)request;
    if (reply)
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "UNSUPPORTED_PLATFORM",
                               "normalize", false, false,
                               "release signing needs POSIX file semantics",
                               "ops.release.sign");
}
#else

#include "platform/fd_path.h"
#include "platform/file_sync.h"
#include "util/authority_receipt.h"
#include "util/spawn.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#define ORS_CMD "ops.release.sign"
#define ORS_MANIFEST "MANIFEST.sha256"
#define ORS_MANIFEST_MAX 65536u
#define ORS_FILES_MAX 64u
#define ORS_GIT_MS 20000
#define ORS_SCHEMA "z23.release_sign.v1"
#define ORS_PATH_MAX 1100u

static void ors_fail(struct zcl_command_reply *reply, int exit_code,
                     const char *code, const char *phase, bool mutated,
                     const char *message, const char *evidence)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, exit_code, code,
                           phase, false, mutated, message, evidence);
    reply->error.human_action_required = true;
}

static bool ors_lower_hex(const char *hex, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (!strchr("0123456789abcdef", hex[i]) || hex[i] == '\0')
            return false;
    }
    return true;
}

static bool ors_commit_ok(const char *c)
{
    return c && strlen(c) == 40u && ors_lower_hex(c, 40u);
}

static bool ors_equal(const void *a, const void *b, size_t len)
{
    const uint8_t *left = a, *right = b;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++)
        diff |= left[i] ^ right[i];
    return diff == 0;
}

/* Resolve each directory component without following links. Keep the opened
 * release directory across inspection, staging and publication. */
static int ors_open_dir(const char *path)
{
    char copy[ORS_PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(copy))
        return -1;
    memcpy(copy, path, len + 1u);
    const int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
    int fd = open(path[0] == '/' ? "/" : ".", flags);
    char *save = NULL;
    for (char *part = strtok_r(copy, "/", &save); fd >= 0 && part;
         part = strtok_r(NULL, "/", &save)) {
        int next = openat(fd, part, flags);
        close(fd);
        fd = next;
    }
    return fd;
}

static int ors_open_output_dir(const char *path)
{
    int fd = ors_open_dir(path);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_uid == geteuid() && !(st.st_mode & 0022u))
        return fd;
    close(fd);
    return -1;
}

/* Fill exactly len bytes, then confirm EOF on the same descriptor. */
static bool ors_read_exact(int fd, void *buf, size_t len)
{
    uint8_t *out = buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        got += (size_t)n;
    }
    uint8_t extra;
    ssize_t n;
    do {
        n = read(fd, &extra, 1u);
    } while (n < 0 && errno == EINTR);
    memory_cleanse(&extra, sizeof(extra));
    return n == 0;
}

/* ---- landed main -------------------------------------------------------- */

/* git -C <repo> <args...>; captured stdout, trailing newline stripped. The
 * exit status is not trusted (a reaped child can read as 0): callers judge
 * the captured text. */
static void ors_git(const char *repo, const char *const args[], char *out,
                    size_t cap)
{
    const char *argv[10];
    size_t n = 0;
    argv[n++] = "git";
    argv[n++] = "-C";
    argv[n++] = repo;
    for (size_t i = 0; args[i] && n + 1 < sizeof(argv) / sizeof(argv[0]); i++)
        argv[n++] = args[i];
    argv[n] = NULL;
    out[0] = '\0';
    (void)zcl_spawn_capture(argv, out, cap, ORS_GIT_MS);
    size_t len = strlen(out);
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r'))
        out[--len] = '\0';
}

/* The tip of the fetched origin/main, then merge-base(commit, tip): the
 * commit is landed iff the merge base is the commit itself. */
static bool ors_landed(const char *repo, const char *commit,
                       struct zcl_command_reply *reply)
{
    char tip[128], base[128];
    const char *rev[] = {"rev-parse", "--verify", "--quiet",
                         "refs/remotes/origin/main", NULL};
    ors_git(repo, rev, tip, sizeof(tip));
    if (!ors_commit_ok(tip)) {
        ors_fail(reply, ZCL_COMMAND_EXIT_FAILED, "RELEASE_ORIGIN_UNKNOWN",
                 "execute", false,
                 "repo has no fetched origin/main; fetch it first "
                 "(git fetch origin main) and sign again", repo);
        return false;
    }
    const char *mb[] = {"merge-base", commit, tip, NULL};
    ors_git(repo, mb, base, sizeof(base));
    if (strcmp(base, commit) != 0) {
        ors_fail(reply, ZCL_COMMAND_EXIT_FAILED, "RELEASE_NOT_LANDED",
                 "execute", false,
                 "commit is not an ancestor of the fetched origin/main (or "
                 "is unknown to repo); a release key signs landed main only",
                 commit);
        return false;
    }
    return true;
}

/* ---- the manifest ------------------------------------------------------- */

struct ors_entry {
    uint8_t sha[32];
    char name[VCS_PACKAGE_PATH_SEGMENT_MAX + 1u];
};

static bool ors_mismatch(struct zcl_command_reply *reply, const char *why,
                         const char *name)
{
    ors_fail(reply, ZCL_COMMAND_EXIT_FAILED, "RELEASE_MANIFEST_MISMATCH",
             "execute", false, why, name);
    return false;
}

/* Read a whole small file through dirfd without following a symlink. */
static bool ors_read_manifest(int dirfd, struct vcs_package_manifest *m,
                              char *buf, size_t cap)
{
    int fd = openat(dirfd, ORS_MANIFEST,
                    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
              st.st_size > 0 && (size_t)st.st_size < cap;
    size_t len = ok ? (size_t)st.st_size : 0;
    ok = ok && ors_read_exact(fd, buf, len);
    close(fd);
    if (!ok || memchr(buf, '\0', len) || buf[len - 1u] != '\n')
        return false;
    buf[len] = '\0';
    uint8_t hash[32];
    uint32_t mode = (st.st_mode & 0111u) ? VCS_PACKAGE_MODE_EXECUTABLE
                                         : VCS_PACKAGE_MODE_FILE;
    return vcs_package_chunk_hash((const uint8_t *)buf, len, hash) &&
           vcs_package_manifest_add(m, ORS_MANIFEST, mode, len, hash, 1u);
}

/* "<64 hex>  <name>" or "<64 hex> *<name>" lines, as sha256sum writes. */
static bool ors_parse(struct zcl_command_reply *reply, char *text,
                      struct ors_entry *ents, size_t *count)
{
    size_t n = 0;
    for (char *line = text; *line;) {
        if (n == ORS_FILES_MAX)
            return ors_mismatch(reply, "MANIFEST.sha256 lists too many files",
                                ORS_MANIFEST);
        char *end = strchr(line, '\n');
        if (!end || end - line < 67 || line[64] != ' ' ||
            (line[65] != ' ' && line[65] != '*'))
            return ors_mismatch(reply, "MANIFEST.sha256 line is not "
                                "'<sha256>  <name>'", ORS_MANIFEST);
        *end = '\0';
        line[64] = '\0';
        const char *name = line + 66;
        if (!ors_lower_hex(line, 64u) || ParseHex(line, ents[n].sha, 32u) != 32u ||
            strlen(name) > VCS_PACKAGE_PATH_SEGMENT_MAX ||
            strchr(name, '/') || !vcs_package_path_valid(name) ||
            strcmp(name, ORS_MANIFEST) == 0)
            return ors_mismatch(reply, "MANIFEST.sha256 line names a bad "
                                "digest or file name", ORS_MANIFEST);
        snprintf(ents[n].name, sizeof(ents[n].name), "%s", name);
        n++;
        line = end + 1;
    }
    if (n == 0)
        return ors_mismatch(reply, "MANIFEST.sha256 lists no files",
                            ORS_MANIFEST);
    *count = n;
    return true;
}

/* One pass over an open file: sha256 and the ordered SHA3-256 chunk hashes.
 * False on a short read or when the file grew while it was read. */
static bool ors_hash_fd(int fd, uint64_t size, uint32_t chunks,
                        uint8_t *hashes, uint8_t sha[32])
{
    uint8_t *buf = zcl_malloc(VCS_PACKAGE_CHUNK_BYTES, "ors.chunk");
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    bool ok = buf != NULL;
    uint64_t done = 0;
    for (uint32_t i = 0; ok && i < chunks; i++) {
        size_t want_n = size - done > VCS_PACKAGE_CHUNK_BYTES
                            ? VCS_PACKAGE_CHUNK_BYTES : (size_t)(size - done);
        size_t got = 0;
        for (ssize_t r; got < want_n &&
                        (r = read(fd, buf + got, want_n - got)) > 0;)
            got += (size_t)r;
        ok = got == want_n;
        if (ok) {
            sha256_write(&ctx, buf, got);
            ok = vcs_package_chunk_hash(buf, got, hashes + (size_t)i * 32u);
        }
        done += got;
    }
    uint8_t probe;
    ok = ok && read(fd, &probe, 1) == 0; /* grew while read */
    sha256_finalize(&ctx, sha);
    free(buf);
    return ok;
}

/* A plain, not-too-large file opened without following a symlink, or -1. */
static int ors_open_plain(int dirfd, const char *name, struct stat *st)
{
    int fd = openat(dirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0 && (fstat(fd, st) != 0 || !S_ISREG(st->st_mode) ||
                    (uint64_t)st->st_size > VCS_PACKAGE_MAX_FILE_BYTES)) {
        close(fd);
        fd = -1;
    }
    return fd;
}

/* Check one listed file against its digest and enter it into the manifest. */
static bool ors_add_file(struct zcl_command_reply *reply, int dirfd,
                         const char *name, const uint8_t *want,
                         struct vcs_package_manifest *m)
{
    struct stat st;
    int fd = ors_open_plain(dirfd, name, &st);
    if (fd < 0)
        return ors_mismatch(reply, "a listed file is missing, is not a "
                            "plain file or is too large", name);
    uint64_t size = (uint64_t)st.st_size;
    uint32_t chunks = (uint32_t)((size + VCS_PACKAGE_CHUNK_BYTES - 1u) /
                                 VCS_PACKAGE_CHUNK_BYTES);
    uint8_t *hashes = chunks ? zcl_malloc((size_t)chunks * 32u, "ors.hashes")
                             : NULL;
    uint8_t sha[32];
    bool read_ok = (chunks == 0 || hashes) &&
                   ors_hash_fd(fd, size, chunks, hashes, sha);
    close(fd);
    bool match = read_ok && ors_equal(sha, want, sizeof(sha));
    uint32_t mode = (st.st_mode & 0111u) ? VCS_PACKAGE_MODE_EXECUTABLE
                                         : VCS_PACKAGE_MODE_FILE;
    bool added = match &&
                 vcs_package_manifest_add(m, name, mode, size, hashes, chunks);
    free(hashes);
    if (added)
        return true;
    return ors_mismatch(reply,
                        !read_ok ? "a listed file could not be read stably"
                        : !match ? "a listed file's sha256 differs from "
                                   "MANIFEST.sha256"
                                 : "a listed file cannot enter the package "
                                   "manifest (duplicate name or limits)",
                        name);
}

static bool ors_member_check(struct zcl_command_reply *reply,
                             const struct ors_entry *ents, size_t count,
                             const char *member)
{
    if (!member) return true;
    for (size_t i = 0; i < count; i++)
        if (strcmp(ents[i].name, member) == 0) return true;
    ors_fail(reply, ZCL_COMMAND_EXIT_FAILED, "RELEASE_MEMBER_UNLISTED",
             "execute", false, "member is not listed in MANIFEST.sha256", member);
    return false;
}

/* Re-derive MANIFEST.sha256 and fold the package root. */
static bool ors_root(struct zcl_command_reply *reply, int dirfd,
                     uint8_t root[32], size_t *files, const char *member)
{
    char text[ORS_MANIFEST_MAX];
    struct ors_entry *ents = zcl_malloc(ORS_FILES_MAX * sizeof(*ents),
                                        "ors.entries");
    size_t count = 0;
    struct vcs_package_manifest m;
    vcs_package_manifest_init(&m);
    bool ok = ents != NULL;
    if (!ok)
        ors_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "OUT_OF_MEMORY", "execute",
                 false, "cannot allocate manifest entries", ORS_MANIFEST);
    if (ok && !ors_read_manifest(dirfd, &m, text, sizeof(text)))
        ok = ors_mismatch(reply, "expected a bounded, newline-terminated "
                          "MANIFEST.sha256 regular file without NULs", ORS_MANIFEST);
    ok = ok && ors_parse(reply, text, ents, &count);
    if (ok) ok = ors_member_check(reply, ents, count, member);
    for (size_t i = 0; ok && i < count; i++)
        ok = ors_add_file(reply, dirfd, ents[i].name, ents[i].sha, &m);
    if (ok && !vcs_package_manifest_root(&m, root))
        ok = ors_mismatch(reply, "package root could not be derived",
                          ORS_MANIFEST);
    *files = count;
    vcs_package_manifest_free(&m);
    free(ents);
    return ok;
}

/* ---- signing and publication ------------------------------------------- */

static int ors_open_seed(const char *path)
{
    char copy[ORS_PATH_MAX];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(copy) || path[len - 1u] == '/')
        return -1;
    memcpy(copy, path, len + 1u);
    char *slash = strrchr(copy, '/');
    const char *leaf = slash ? slash + 1 : copy;
    if (slash)
        *slash = '\0';
    int parent = ors_open_dir(!slash ? "." : slash == copy ? "/" : copy);
    if (parent < 0)
        return -1;
    int fd = openat(parent, leaf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    close(parent);
    return fd;
}

static bool ors_seed_size(const struct stat *st, size_t hex_len)
{
    mode_t perms = st->st_mode & 07777u;
    return S_ISREG(st->st_mode) && st->st_uid == geteuid() &&
           (perms == 0600u || perms == 0400u) &&
           (st->st_size == (off_t)hex_len || st->st_size == (off_t)(hex_len + 1u));
}

static uint32_t ors_seed_nibble(uint32_t c, uint32_t *invalid)
{
    uint32_t digit = c - '0', letter = c - 'a';
    /* For byte inputs, these high bits mark the two inclusive ranges. */
    uint32_t is_digit = (digit - 10u) >> 31u;
    uint32_t is_letter = (letter - 6u) >> 31u;
    is_digit &= (digit >> 31u) ^ 1u;
    is_letter &= (letter >> 31u) ^ 1u;
    *invalid |= (is_digit | is_letter) ^ 1u;
    return (digit & (0u - is_digit)) | ((letter + 10u) & (0u - is_letter));
}

static bool ors_decode_seed(const char *hex, uint8_t *seed, size_t len)
{
    uint32_t invalid = 0;
    for (size_t i = 0; i < len; i++) {
        uint32_t high = ors_seed_nibble((unsigned char)hex[2u * i], &invalid);
        uint32_t low = ors_seed_nibble((unsigned char)hex[2u * i + 1u], &invalid);
        seed[i] = (uint8_t)((high << 4u) | low);
    }
    return invalid == 0;
}

static bool ors_read_seed(struct zcl_command_reply *reply, const char *path,
                          uint8_t *seed, size_t len, const char *code)
{
    char hex[2u * ZRS1_PQ_SEED_SIZE + 1u];
    size_t hex_len = 2u * len;
    int fd = ors_open_seed(path);
    struct stat st;
    bool ok = fd >= 0 && fstat(fd, &st) == 0 && ors_seed_size(&st, hex_len) &&
              ors_read_exact(fd, hex, (size_t)st.st_size);
    if (fd >= 0)
        close(fd);
    if (ok) {
        bool decoded = ors_decode_seed(hex, seed, len);
        bool ending = st.st_size == (off_t)hex_len || hex[hex_len] == '\n';
        ok = decoded & ending;
    }
    memory_cleanse(hex, sizeof(hex));
    if (!ok)
        ors_fail(reply, ZCL_COMMAND_EXIT_INVALID, code, "normalize", false,
                 "expected an owned 0600 or 0400 regular seed file with exactly "
                 "the required lowercase hex and at most one trailing newline", path);
    return ok;
}

/* Everything the sign-and-write step needs, checked before the first write. */
struct ors_plan {
    const char *dir, *commit, *seed_file, *pq_seed_file, *datadir;
    uint8_t root[32];
    size_t files;
    int64_t seq, expiry;
};

struct ors_job {
    struct zid_doc_v2 doc;
    uint8_t wire[ZID_DOC_V2_MAX];
    size_t wire_len;
    char hex[ZID_DOC_V2_MAX * 2u + 2u]; /* newline and NUL */
};

static bool ors_sign(struct zcl_command_reply *reply, struct ors_job *job,
                     const struct ors_plan *p, const struct zid_release *rel)
{
    uint8_t ed_seed[32], pq_seed[ZRS1_PQ_SEED_SIZE];
    bool ok = ors_read_seed(reply, p->seed_file, ed_seed, sizeof(ed_seed),
                            "BAD_SEED_FILE") &&
              ors_read_seed(reply, p->pq_seed_file, pq_seed, sizeof(pq_seed),
                            "BAD_PQ_SEED_FILE");
    bool signed_ok = ok && zid_hybrid_release_sign(&job->doc, rel,
                        (uint64_t)p->seq, (uint64_t)p->expiry, ed_seed, pq_seed);
    memory_cleanse(ed_seed, sizeof(ed_seed));
    memory_cleanse(pq_seed, sizeof(pq_seed));
    if (!ok)
        return false;
    if (!signed_ok) {
        ors_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "SIGN_FAILED", "execute",
                 false, "hybrid release signing failed", ORS_CMD);
        return false;
    }
    job->wire_len = zid_hybrid_encode(job->wire, sizeof(job->wire), &job->doc);
    if (job->wire_len == 0) {
        ors_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "ENCODE_FAILED", "serialize",
                 false, "could not encode the hybrid release document", ORS_CMD);
        return false;
    }
    HexStr(job->wire, job->wire_len, false, job->hex, sizeof(job->hex));
    job->hex[2u * job->wire_len] = '\n';
    return true;
}

/* Verify the exact on-disk bytes against the canonical lowercase encoding
 * before decoding and checking both signatures on that same object. */
static const char *ors_verify_staged(int fd, const struct ors_job *job,
                                     const uint8_t root[32])
{
    char text[sizeof(job->hex)];
    size_t len = 2u * job->wire_len + 1u;
    if (lseek(fd, 0, SEEK_SET) != 0 || !ors_read_exact(fd, text, len) ||
        !ors_equal(text, job->hex, len))
        return "RELEASE_READBACK_MISMATCH";
    uint8_t wire[ZID_DOC_V2_MAX];
    text[len - 1u] = '\0';
    if (ParseHex(text, wire, sizeof(wire)) != job->wire_len)
        return "BAD_DOC_HEX";

    struct zid_doc_v2 doc;
    enum zid_hybrid_status status = zid_hybrid_decode(&doc, wire, job->wire_len);
    if (status != ZID_HYBRID_OK)
        return zid_hybrid_status_code(status);
    uint8_t digest[32];
    sha3_256(doc.pq_pk, sizeof(doc.pq_pk), digest);
    bool ed_matches = ors_equal(doc.master_pubkey, job->doc.master_pubkey,
                                 sizeof(doc.master_pubkey));
    bool pq_matches = ors_equal(doc.pq_pk, job->doc.pq_pk, sizeof(doc.pq_pk));
    bool digest_matches = ors_equal(digest, doc.pq_pk_digest, sizeof(digest));
    if (!(ed_matches & pq_matches & digest_matches))
        return "RELEASE_KEY_MISMATCH";

    struct zid_release rel;
    status = zid_hybrid_release_verify(&doc, job->doc.pq_pk, &rel,
                                       (uint64_t)platform_time_wall_unix());
    if (status != ZID_HYBRID_OK)
        return zid_hybrid_status_code(status);
    return ors_equal(rel.manifest_root, root, sizeof(rel.manifest_root))
               ? NULL : "RELEASE_ROOT_MISMATCH";
}

static bool ors_output_absent(struct zcl_command_reply *reply, int dirfd,
                              const char *leaf, const char *code)
{
    struct stat st;
    if (fstatat(dirfd, leaf, &st, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT)
        return true;
    ors_fail(reply, ZCL_COMMAND_EXIT_FAILED, code, "execute", false,
             "output already exists or could not be checked", leaf);
    return false;
}

static bool ors_same_inode(int fd, int dirfd, const char *name, int flags)
{
    struct stat opened, named;
    return fstat(fd, &opened) == 0 && fstatat(dirfd, name, &named, flags) == 0 &&
           opened.st_dev == named.st_dev && opened.st_ino == named.st_ino;
}

static int ors_open_unnamed(int dirfd, char proc_path[32])
{
#if defined(__linux__) && defined(O_TMPFILE)
    int fd = openat(dirfd, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (fd >= 0) {
        if (platform_fd_path(proc_path, 32, fd, NULL) &&
            ors_same_inode(fd, AT_FDCWD, proc_path, 0))
            return fd;
        close(fd);
    }
#else
    (void)dirfd;
    (void)proc_path;
#endif
    return -1;
}

static const char *ors_retire_stage(int fd, int dirfd, const char *stage)
{
    if (!ors_same_inode(fd, dirfd, stage, AT_SYMLINK_NOFOLLOW))
        return "staging inode changed or could not be checked during cleanup";
    if (unlinkat(dirfd, stage, 0) != 0)
        return "could not unlink the staging file during cleanup";
    return NULL;
}

static const char *ors_stage_bytes(int fd, const void *bytes, size_t len)
{
    ssize_t written = write(fd, bytes, len);
    if (written > 0 && written < (ssize_t)len)
        return "partial write to the staging file";
    if (written != (ssize_t)len || platform_authority_sync(fd) != 0)
        return "could not write and flush the complete staging file";
    return NULL;
}

static int ors_publish(int fd, int dirfd, const char *leaf, const char *stage,
                       const char *proc_path)
{
    if (!stage)
        return linkat(AT_FDCWD, proc_path, dirfd, leaf, AT_SYMLINK_FOLLOW);
    if (!ors_same_inode(fd, dirfd, stage, AT_SYMLINK_NOFOLLOW)) {
        errno = EIO;
        return -1;
    }
    return linkat(dirfd, stage, dirfd, leaf, 0);
}

static bool ors_finish_stage(struct zcl_command_reply *reply, int fd, int dirfd,
                             const char *stage, const char *leaf, const char *code,
                             const char *why)
{
    const char *cleanup = stage ? ors_retire_stage(fd, dirfd, stage) : NULL;
    close(fd);
    bool published = why == NULL;
    if ((published || stage) && fsync(dirfd) != 0 && !cleanup)
        cleanup = "could not flush the output directory";
    if (cleanup || why) {
        ors_fail(reply, ZCL_COMMAND_EXIT_FAILED, code, "execute", published || cleanup,
                 cleanup ? cleanup : why, leaf);
        return false;
    }
    return true;
}

/* Keep partial bytes unnamed where supported. Publish only after flush and
 * optional hybrid readback, and never overwrite an existing destination. */
static bool ors_save(struct zcl_command_reply *reply, int dirfd, const char *leaf,
                     const void *bytes, size_t len, const struct ors_job *job,
                     const uint8_t *root)
{
    char stage_name[96], proc_path[32];
    snprintf(stage_name, sizeof(stage_name), "%s.staging", leaf);
    const char *write_code = job ? "RELEASE_WRITE_FAILED" : "RECEIPT_FAILED";
    const char *exists_code = job ? "RELEASE_DOC_EXISTS" : "RELEASE_RECEIPT_EXISTS";
    if (!ors_output_absent(reply, dirfd, stage_name, write_code))
        return false;

    const char *stage = NULL;
    int fd = ors_open_unnamed(dirfd, proc_path);
    if (fd < 0) {
        stage = stage_name;
        fd = openat(dirfd, stage,
                    O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    }
    if (fd < 0) {
        ors_fail(reply, ZCL_COMMAND_EXIT_FAILED, write_code, "execute", false,
                 "could not exclusively create the staging file", stage_name);
        return false;
    }

    const char *code = write_code;
    const char *why = ors_stage_bytes(fd, bytes, len);
    if (!why && job) {
        const char *verify = ors_verify_staged(fd, job, root);
        if (verify) {
            code = verify;
            why = "staged document failed hybrid verification";
        }
    }
    if (!why && ors_publish(fd, dirfd, leaf, stage, proc_path) != 0) {
        code = errno == EEXIST ? exists_code : write_code;
        why = "could not publish the verified staging inode without overwriting";
    }
    return ors_finish_stage(reply, fd, dirfd, stage, leaf, code, why);
}

static bool ors_receipt(struct zcl_command_reply *reply, int dirfd, const char *leaf,
                        const struct ors_plan *p, const struct ors_job *job)
{
    struct authority_receipt_header h = { .schema = ORS_SCHEMA };
    memcpy(h.artifact_digest, p->root, sizeof(h.artifact_digest));
    sha3_256((const unsigned char *)p->commit, 40u, h.context_anchor);
    sha3_256(job->wire, job->wire_len, h.detail_digest);
    if (!authority_receipt_running_binary_digest(h.verifier_binary_digest)) {
        ors_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "RECEIPT_FAILED", "authorize",
                 true, "could not hash the verifier binary for the receipt", leaf);
        return false;
    }
    authority_receipt_header_digest(&h, h.receipt_digest);
    uint8_t wire[AUTHORITY_RECEIPT_HEADER_BYTES];
    authority_receipt_header_serialize(&h, wire);
    return ors_save(reply, dirfd, leaf, wire, sizeof(wire), NULL, NULL);
}

static bool ors_inputs(const struct zcl_command_request *request,
                       struct zcl_command_reply *reply, const char **dir,
                       const char **commit, const char **seed,
                       const char **pq_seed)
{
    const struct json_value *in = request->input;
    *dir = slot_json_str(in, "release_dir");
    *commit = slot_json_str(in, "commit");
    *seed = slot_json_str(in, "seed_file");
    *pq_seed = slot_json_str(in, "pq_seed_file");
    if (!*dir || !*commit || !*seed || !*pq_seed) {
        slot_refuse(reply, "MISSING_INPUT",
                    "ops release sign needs release_dir, commit (40 hex), "
                    "seed_file and pq_seed_file", ORS_CMD);
        return false;
    }
    if (!ors_commit_ok(*commit)) {
        slot_refuse(reply, "BAD_COMMIT",
                    "commit must be 40 lowercase hex characters", ORS_CMD);
        return false;
    }
    if (strlen(*dir) + 64u >= ORS_PATH_MAX) {
        slot_refuse(reply, "BAD_RELEASE_DIR", "release_dir path too long",
                    ORS_CMD);
        return false;
    }
    return true;
}

static void ors_sign_write(struct zcl_command_reply *reply,
                           struct ors_job *job, const struct ors_plan *p,
                           int release_fd, int data_fd)
{
    char leaf[64], receipt[64];
    snprintf(leaf, sizeof(leaf), "z23-%.12s.v2.zid", p->commit);
    snprintf(receipt, sizeof(receipt), "release-sign-%.12s.receipt", p->commit);
    if (!ors_output_absent(reply, release_fd, leaf, "RELEASE_DOC_EXISTS") ||
        !ors_output_absent(reply, data_fd, receipt, "RELEASE_RECEIPT_EXISTS"))
        return;
    struct zid_release rel = {0};
    snprintf(rel.name, sizeof(rel.name), "z23");
    snprintf(rel.version, sizeof(rel.version), "%.32s", p->commit);
    memcpy(rel.manifest_root, p->root, 32);
    if (!ors_sign(reply, job, p, &rel) ||
        !ors_save(reply, release_fd, leaf, job->hex, 2u * job->wire_len + 1u,
                  job, p->root))
        return;
    if (!ors_receipt(reply, data_fd, receipt, p, job)) {
        reply->error.mutated = true;
        return;
    }
    char final_path[ORS_PATH_MAX], rpath[ORS_PATH_MAX], root_hex[65];
    snprintf(final_path, sizeof(final_path), "%s/%s", p->dir, leaf);
    snprintf(rpath, sizeof(rpath), "%s/%s", p->datadir, receipt);
    HexStr(p->root, sizeof(p->root), false, root_hex, sizeof(root_hex));
    char master_hex[65], pq_hex[ZRS1_PQ_PK_SIZE * 2 + 1], pin_line[256];
    HexStr(job->doc.master_pubkey, sizeof(job->doc.master_pubkey), false,
           master_hex, sizeof(master_hex));
    HexStr(job->doc.pq_pk, sizeof(job->doc.pq_pk), false, pq_hex, sizeof(pq_hex));
    snprintf(pin_line, sizeof(pin_line), "%s %s 0 %s", RELEASE_PIN_PAIR_TAG,
             master_hex, pq_hex);
    json_push_kv_str(&reply->data, "doc_path", final_path);
    json_push_kv_str(&reply->data, "receipt_path", rpath);
    json_push_kv_str(&reply->data, "commit", p->commit);
    json_push_kv_str(&reply->data, "name", rel.name);
    json_push_kv_str(&reply->data, "version", rel.version);
    json_push_kv_str(&reply->data, "package_root", root_hex);
    json_push_kv_int(&reply->data, "files", (int64_t)p->files);
    json_push_kv_str(&reply->data, "master_pubkey", master_hex);
    json_push_kv_str(&reply->data, "pq_pubkey", pq_hex);
    json_push_kv_str(&reply->data, "pin_line", pin_line);
    json_push_kv_int(&reply->data, "seq", p->seq);
    json_push_kv_int(&reply->data, "expiry", p->expiry);
    json_push_kv_int(&reply->data, "doc_bytes", (int64_t)job->wire_len);
    json_push_kv_int(&reply->data, "doc_version", ZID_DOC_VERSION_V2);
    json_push_kv_bool(&reply->data, "verified", true);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
}

static void ors_execute_in_dirs(struct zcl_command_reply *reply, struct ors_plan *p,
                                int release_fd, int data_fd)
{
    if (!ors_root(reply, release_fd, p->root, &p->files, NULL))
        return;
    struct ors_job *job = zcl_malloc(sizeof(*job), "ors.job");
    if (!job) {
        ors_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "OUT_OF_MEMORY", "execute",
                 false, "cannot allocate the signing buffers", ORS_CMD);
        return;
    }
    ors_sign_write(reply, job, p, release_fd, data_fd);
    memory_cleanse(job, sizeof(*job));
    free(job);
}

static void ors_execute(const struct zcl_command_request *request,
                        struct zcl_command_reply *reply)
{
    const struct json_value *in = request->input;
    struct ors_plan p;
    memset(&p, 0, sizeof(p));
    if (!ors_inputs(request, reply, &p.dir, &p.commit, &p.seed_file,
                    &p.pq_seed_file))
        return;
    const char *repo = slot_json_str(in, "repo");
    p.datadir = slot_json_str(in, "datadir");
    if (!repo)
        repo = ".";
    if (!p.datadir)
        p.datadir = zcl_native_command_datadir();
    int64_t now = platform_time_wall_unix();
    p.seq = json_get_int_or(in, "seq", now);
    p.expiry = json_get_int_or(in, "expiry", now + 365 * 86400);
    if (p.seq < 0 || p.expiry <= now) {
        slot_refuse(reply, "BAD_SEQ_OR_EXPIRY",
                    "seq must be >= 0 and expiry a future unix time", ORS_CMD);
        return;
    }
    if (!ors_landed(repo, p.commit, reply))
        return;

    int release_fd = ors_open_output_dir(p.dir);
    if (release_fd < 0) {
        slot_refuse(reply, "BAD_RELEASE_DIR",
                    "release_dir must be link-free and owned by the signer "
                    "without group or other write permission", p.dir);
        return;
    }
    int data_fd = strlen(p.datadir) + 64u < ORS_PATH_MAX
                      ? ors_open_output_dir(p.datadir) : -1;
    if (data_fd < 0) {
        slot_refuse(reply, "RELEASE_NO_DATADIR",
                    "receipt datadir must be link-free and owned by the signer "
                    "without group or other write permission", p.datadir);
    } else {
        ors_execute_in_dirs(reply, &p, release_fd, data_fd);
        close(data_fd);
    }
    close(release_fd);
}
#endif /* _WIN32 */

void zcl_native_handle_ops_release_inspect(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
#if defined(_WIN32)
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_FAILED, "UNSUPPORTED_PLATFORM",
                           "normalize", false, false,
                           "release inspection needs POSIX file semantics",
                           "ops.release.inspect");
#else
    const char *dir = slot_json_str(request->input, "release_dir");
    const char *member = slot_json_str(request->input, "member");
    const struct json_value *member_value = json_get(request->input, "member");
    if (member_value && (!member || !*member)) {
        slot_refuse(reply, "BAD_INPUT", "member must be a nonempty filename",
                    "ops.release.inspect");
        return;
    }
    if (!dir || !*dir) {
        slot_refuse(reply, "MISSING_INPUT", "release_dir is required",
                    "ops.release.inspect");
        return;
    }
    if (strlen(dir) + 64u >= ORS_PATH_MAX) {
        slot_refuse(reply, "BAD_RELEASE_DIR", "release_dir path too long",
                    "ops.release.inspect");
        return;
    }
    uint8_t root[32];
    size_t files = 0;
    int dirfd = ors_open_dir(dir);
    if (dirfd < 0) {
        slot_refuse(reply, "BAD_RELEASE_DIR",
                    "release_dir must be an existing directory without symlinks", dir);
        return;
    }
    bool ok = ors_root(reply, dirfd, root, &files, member);
    close(dirfd);
    if (!ok)
        return;
    char root_hex[65];
    HexStr(root, sizeof(root), false, root_hex, sizeof(root_hex));
    if (!json_push_kv_str(&reply->data, "package_root", root_hex) ||
        !json_push_kv_int(&reply->data, "files", (int64_t)files) ||
        (member && !json_push_kv_str(&reply->data, "member", member))) {
        ors_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "OUT_OF_MEMORY", "execute",
                 false, "cannot construct inspection reply", "ops.release.inspect");
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
#endif
}
void zcl_native_handle_ops_release_sign(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
    ors_execute(request, reply);
}
