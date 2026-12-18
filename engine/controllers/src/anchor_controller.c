/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ZCL Anchors (ZANC) RPC controller — anchor software/package digests into
 * the chain via OP_RETURN and verify a file/digest against the immutable
 * on-chain record. Follows the name_controller (ZNAM) compose+return shape:
 * with a wallet loaded, anchor_publish composes and broadcasts a tx carrying
 * the ZANC OP_RETURN; with no wallet it returns the OP_RETURN hex for manual
 * inclusion (the branch the unit tests exercise — no broadcast). */

#include "controllers/anchor_controller.h"
#include "controllers/strong_params.h"
#include "models/zanc.h"
#include "zanc/zanc.h"
#include "json/json.h"
#include "encoding/utilstrencodings.h"
#include "crypto/sha256.h"
#include "crypto/sha3.h"
#include "wallet/wallet.h"
#include "validation/txmempool.h"
#include "chain/chainparams.h"
#include "services/zslp_command_service.h"
#include "jobs/reducer_frontier.h"
#include "util/log_macros.h"
#include "platform/os_proc.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <io.h>
#endif

/* ── Context ────────────────────────────────────────────────────── */

static struct node_db *g_anchor_ndb = NULL;
static struct wallet *g_anchor_wallet = NULL;
static struct tx_mempool *g_anchor_mempool = NULL;
static struct main_state *g_anchor_main_state = NULL;
static struct coins_view_cache *g_anchor_coins_tip = NULL;

void rpc_anchor_set_state(struct node_db *ndb)
{
    g_anchor_ndb = ndb;
}

void rpc_anchor_set_wallet(struct wallet *w, struct tx_mempool *mp,
                           struct main_state *main_state,
                           struct coins_view_cache *coins_tip)
{
    g_anchor_wallet = w;
    g_anchor_mempool = mp;
    g_anchor_main_state = main_state;
    g_anchor_coins_tip = coins_tip;
}

/* ── Input helpers (object-or-positional) ───────────────────────── */

/* Read a string field: params[0] as a JSON object {key: ...} (the --input
 * form) if present, else the positional arg at idx. Returns NULL if absent. */
static const struct json_value *anchor_raw_field(const struct json_value *params,
                                                 size_t idx, const char *key)
{
    if (!params) return NULL;
    const struct json_value *p0 = json_size(params) > 0 ? json_at(params, 0)
                                                        : NULL;
    if (p0 && p0->type == JSON_OBJ)
        return json_get(p0, key);
    return json_size(params) > idx ? json_at(params, idx) : NULL;
}

static const char *anchor_str_field(const struct json_value *params,
                                    size_t idx, const char *key)
{
    const struct json_value *v = anchor_raw_field(params, idx, key);
    return (v && v->type == JSON_STR) ? json_get_str(v) : NULL;
}

static int64_t anchor_parse_json_i64(const struct json_value *v, int64_t def)
{
    if (!v) return def;
    if (v->type == JSON_INT) return json_get_int(v);
    if (v->type != JSON_STR) return def;
    const char *s = json_get_str(v);
    const char *digits = s;
    if (*digits == '-') digits++;
    if (!*digits) return def;
    for (const char *p = digits; *p; p++)
        if (*p < '0' || *p > '9') return def;
    errno = 0;
    char *end = NULL;
    int64_t n = strtoll(s, &end, 10);
    return errno == ERANGE || !end || *end ? def : n;
}

static int64_t anchor_int_field(const struct json_value *params,
                                  size_t idx, const char *key, int64_t def)
{
    if (!params) return def;
    const struct json_value *p0 = json_at(params, 0);
    const struct json_value *v = p0 && p0->type == JSON_OBJ
                                    ? json_get(p0, key) : json_at(params, idx);
    return anchor_parse_json_i64(v, def);
}

/* "sha2"/"sha2-256"/"1" → SHA2, "sha3"/"sha3-256"/"2" → SHA3, else 0. */
static uint8_t parse_hash_type(const char *s)
{
    if (!s || !s[0]) return 0;
    if (strcmp(s, "sha2") == 0 || strcmp(s, "sha2-256") == 0 ||
        strcmp(s, "sha256") == 0 || strcmp(s, "1") == 0)
        return ZANC_HASH_SHA2_256;
    if (strcmp(s, "sha3") == 0 || strcmp(s, "sha3-256") == 0 ||
        strcmp(s, "2") == 0)
        return ZANC_HASH_SHA3_256;
    return 0;
}

/* True when hex is exactly 64 hex characters and decodes to the 32 bytes
 * written to digest. */
static bool parse_digest_hex(const char *hex, uint8_t digest[32])
{
    return strlen(hex) == 64 && IsHex(hex) &&
           ParseHex(hex, digest, 32) == 32;
}

/* ── Digest helpers ─────────────────────────────────────────────── */

/* SHA2-256 and SHA3-256 of a file, computed in one streaming pass. Reads
 * through an fd (race-free: the open image is hashed, not a re-resolved
 * path). Returns false and fills err on any I/O failure. */
static bool hash_fd(int fd, uint8_t sha2[32], uint8_t sha3[32])
{
    struct sha256_ctx c2;
    struct sha3_256_ctx c3;
    sha256_init(&c2);
    sha3_256_init(&c3);
    uint8_t buf[32768];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) {
            sha256_write(&c2, buf, (size_t)n);
            sha3_256_write(&c3, buf, (size_t)n);
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        return false;
    }
    sha256_finalize(&c2, sha2);
    sha3_256_finalize(&c3, sha3);
    return true;
}

static bool hash_file(const char *path, uint8_t sha2[32], uint8_t sha3[32])
{
    if (!path || !path[0]) return false;
#if defined(_WIN32)
    wchar_t wide[32768];
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1,
                                    wide, 32768);
    if (count <= 0) return false;
    HANDLE handle = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL);
    if (handle == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(handle, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                                  FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        CloseHandle(handle);
        return false;
    }
    int fd = _open_osfhandle((intptr_t)handle, _O_RDONLY | _O_BINARY);
    if (fd < 0) CloseHandle(handle);
#else
    /* O_NONBLOCK keeps open() on a FIFO from hanging the RPC thread; the
     * fstat below then refuses anything but a regular file. */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    struct stat file_st;
    if (fd >= 0 && (fstat(fd, &file_st) != 0 || !S_ISREG(file_st.st_mode))) {
        close(fd);
        LOG_RETURN(false, "zanc", "hash_file: %s is not a regular file",
                   path);
    }
#endif
    if (fd < 0)
        LOG_RETURN(false, "zanc", "hash_file: open %s failed: %s",
                   path, strerror(errno));
    bool ok = hash_fd(fd, sha2, sha3);
    close(fd);
    return ok;
}

/* SHA2-256 and SHA3-256 of the exact running executable image. */
static bool hash_self_exe(uint8_t sha2[32], uint8_t sha3[32])
{
    FILE *image = os_proc_open_self_exe();
    if (!image)
        LOG_RETURN(false, "zanc", "hash_self_exe: open failed: %s",
                   strerror(errno));
    bool ok = hash_fd(fileno(image), sha2, sha3);
    fclose(image);
    return ok;
}

static int64_t anchor_confirmations(int32_t anchor_height)
{
    int32_t tip = reducer_frontier_provable_tip_cached();
    if (tip < 0 || tip < anchor_height) return 0;
    return (int64_t)(tip - anchor_height + 1);
}

static void anchor_to_json(const struct zanc_anchor *a, struct json_value *obj)
{
    json_set_object(obj);
    char hex[65];
    HexStr(a->txid, 32, false, hex, sizeof(hex));
    json_push_kv_str(obj, "txid", hex);
    json_push_kv_int(obj, "height", a->height);
    json_push_kv_int(obj, "confirmations", anchor_confirmations(a->height));
    json_push_kv_int(obj, "hash_type", a->hash_type);
    json_push_kv_str(obj, "hash_type_name", zanc_hash_type_name(a->hash_type));
    HexStr(a->digest, 32, false, hex, sizeof(hex));
    json_push_kv_str(obj, "digest", hex);
    json_push_kv_str(obj, "label", a->label);
}

/* Emit a hit/miss verification record for one (hash_type,digest) pair. */
static void emit_lookup(uint8_t hash_type, const uint8_t digest[32],
                        struct json_value *obj)
{
    json_set_object(obj);
    json_push_kv_int(obj, "hash_type", hash_type);
    json_push_kv_str(obj, "hash_type_name", zanc_hash_type_name(hash_type));
    char hex[65];
    HexStr(digest, 32, false, hex, sizeof(hex));
    json_push_kv_str(obj, "digest", hex);

    struct zanc_anchor a;
    if (g_anchor_ndb && db_zanc_find_by_digest(g_anchor_ndb, hash_type,
                                               digest, &a)) {
        json_push_kv_bool(obj, "anchored", true);
        HexStr(a.txid, 32, false, hex, sizeof(hex));
        json_push_kv_str(obj, "txid", hex);
        json_push_kv_int(obj, "height", a.height);
        json_push_kv_int(obj, "confirmations", anchor_confirmations(a.height));
        json_push_kv_str(obj, "label", a.label);
    } else {
        json_push_kv_bool(obj, "anchored", false);
    }
}

/* ── anchor_publish ─────────────────────────────────────────────── */

/* The "hash_type" argument of anchor_publish: the parsed field when one is
 * given, the documented SHA3-256 default otherwise. */
static uint8_t anchor_publish_hash_type(const struct json_value *params)
{
    /* A present but non-string hash_type (e.g. 1) must not silently fall
     * back to SHA3 and anchor the wrong digest family. */
    const struct json_value *raw = anchor_raw_field(params, 3, "hash_type");
    if (raw && raw->type != JSON_STR && raw->type != JSON_NULL)
        return 0;
    const char *ht_str = anchor_str_field(params, 3, "hash_type");
    return ht_str ? parse_hash_type(ht_str) : ZANC_HASH_SHA3_256;
}

/* True when a wallet and mempool are loaded, so anchor_publish can compose
 * and broadcast a transaction instead of returning OP_RETURN hex. */
static bool anchor_wallet_ready(void)
{
    return g_anchor_wallet && g_anchor_mempool;
}

/* Resolve the digest to anchor from the "file"/"digest" arguments: hash the
 * file (keeping the digest selected by hash_type) or parse the hex digest.
 * Returns NULL on success with digest filled in, else the RPC error
 * message. */
static const char *anchor_publish_digest(const struct json_value *params,
                                         uint8_t hash_type,
                                         uint8_t digest[32])
{
    const char *file = anchor_str_field(params, 0, "file");
    const char *digest_hex = anchor_str_field(params, 1, "digest");
    if (file) {
        uint8_t sha2[32], sha3[32];
        if (!hash_file(file, sha2, sha3))
            return "Failed to read/hash file";
        memcpy(digest, hash_type == ZANC_HASH_SHA2_256 ? sha2 : sha3, 32);
        return NULL;
    }
    if (!digest_hex)
        return "Missing file or digest";
    if (!parse_digest_hex(digest_hex, digest))
        return "Invalid digest (need 64 hex chars)";
    return NULL;
}

/* The leading hash_type/digest/label fields of the anchor_publish result
 * object, shared by the broadcast and no-wallet result shapes. */
static void anchor_publish_result_header(struct json_value *result,
                                         uint8_t hash_type,
                                         const char *digest_out,
                                         const char *label)
{
    json_set_object(result);
    json_push_kv_str(result, "hash_type", zanc_hash_type_name(hash_type));
    json_push_kv_str(result, "digest", digest_out);
    json_push_kv_str(result, "label", label ? label : "");
}

static bool rpc_anchor_publish(const struct json_value *params, bool help,
                               struct json_value *result)
{
    if (help) {
        json_set_str(result,
            "anchor_publish {\"file\":path | \"digest\":hex, "
            "\"hash_type\":\"sha3\"|\"sha2\", \"label\":\"name@version\"}\n"
            "\nAnchor a software/package digest into the chain via OP_RETURN.\n"
            "Give a file to hash, or a 64-hex-char digest. hash_type defaults\n"
            "to sha3. With no wallet loaded, returns the OP_RETURN hex.\n");
        return true;
    }

    uint8_t hash_type = anchor_publish_hash_type(params);
    if (hash_type == 0) {
        json_set_str(result, "Invalid hash_type (use sha2 or sha3)");
        return false;
    }

    const char *label = anchor_str_field(params, 2, "label");
    if (label && !zanc_label_valid(label, strlen(label))) {
        json_set_str(result,
            "Invalid label (<=32 bytes, printable UTF-8)");
        return false;
    }

    uint8_t digest[32];
    const char *input_error = anchor_publish_digest(params, hash_type,
                                                    digest);
    if (input_error) {
        json_set_str(result, input_error);
        return false;
    }

    uint8_t script[128];
    size_t script_len = zanc_build_anchor(script, sizeof(script), hash_type,
                                          digest, label);
    if (script_len == 0) {
        json_set_str(result, "Failed to build OP_RETURN script");
        return false;
    }

    char digest_out[65];
    HexStr(digest, 32, false, digest_out, sizeof(digest_out));

    if (anchor_wallet_ready()) {
        struct wallet_tx wtx;
        memset(&wtx, 0, sizeof(wtx));
        int64_t fee_paid = 0;
        const char *tx_error = NULL;
        if (!zslp_command_build_genesis_base_tx(g_anchor_wallet, &wtx,
                                                &fee_paid, &tx_error).ok) {
            json_set_str(result, tx_error ? tx_error :
                         "Failed to build transaction");
            return false;
        }
        struct wallet_tx_admission admission = {
            .mempool = g_anchor_mempool,
            .coins_tip = g_anchor_coins_tip,
            .main_state = g_anchor_main_state,
            .params = chain_params_get(),
        };
        struct zcl_result commit = zslp_command_commit_with_op_return(
            g_anchor_wallet, &wtx, &admission, script, script_len);
        if (!commit.ok) {
            json_set_str(result, commit.message);
            transaction_free(&wtx.tx);
            LOG_FAIL("zanc", "anchor_publish: commit failed (code=%d): %s",
                     commit.code, commit.message);
        }

        anchor_publish_result_header(result, hash_type, digest_out, label);
        char txid_hex[65];
        uint256_get_hex(&wtx.tx.hash, txid_hex);
        json_push_kv_str(result, "txid", txid_hex);
        json_push_kv_int(result, "fee", fee_paid);
        json_push_kv_str(result, "status", "broadcast");
        return true;
    }

    anchor_publish_result_header(result, hash_type, digest_out, label);
    char hex[257];
    HexStr(script, script_len, false, hex, sizeof(hex));
    json_push_kv_str(result, "op_return_hex", hex);
    json_push_kv_int(result, "op_return_size", (int64_t)script_len);
    json_push_kv_str(result, "status", "ready");
    json_push_kv_str(result, "note",
        "Wallet not loaded. Include this OP_RETURN as vout[0] manually.");
    return true;
}

/* ── anchor_verify ──────────────────────────────────────────────── */

/* Report a hashed file's SHA2-256/SHA3-256 digests on result and append the
 * two lookup records to matches; *anchored is true when either digest is
 * anchored on-chain. */
static void anchor_push_file_records(const uint8_t sha2[32],
                                     const uint8_t sha3[32],
                                     struct json_value *result,
                                     struct json_value *matches,
                                     bool *anchored)
{
    char hex[65];
    HexStr(sha2, 32, false, hex, sizeof(hex));
    json_push_kv_str(result, "sha2_256", hex);
    HexStr(sha3, 32, false, hex, sizeof(hex));
    json_push_kv_str(result, "sha3_256", hex);
    struct json_value m2 = {0}, m3 = {0};
    emit_lookup(ZANC_HASH_SHA2_256, sha2, &m2);
    emit_lookup(ZANC_HASH_SHA3_256, sha3, &m3);
    const struct json_value *a2 = json_get(&m2, "anchored");
    const struct json_value *a3 = json_get(&m3, "anchored");
    *anchored = (a2 && json_get_bool(a2)) || (a3 && json_get_bool(a3));
    json_push_back(matches, &m2);
    json_push_back(matches, &m3);
    json_free(&m2);
    json_free(&m3);
}

/* Append one lookup record per hash type (skipping every type but the
 * requested one when want is nonzero) and set *any_anchored on a hit. */
static void anchor_digest_lookup_records(uint8_t want,
                                         const uint8_t digest[32],
                                         struct json_value *matches,
                                         bool *any_anchored)
{
    for (uint8_t t = ZANC_HASH_SHA2_256; t <= ZANC_HASH_SHA3_256; t++) {
        if (want && t != want) continue;
        struct json_value m = {0};
        emit_lookup(t, digest, &m);
        const struct json_value *an = json_get(&m, "anchored");
        if (an && json_get_bool(an)) *any_anchored = true;
        json_push_back(matches, &m);
        json_free(&m);
    }
}

static bool rpc_anchor_verify(const struct json_value *params, bool help,
                              struct json_value *result)
{
    if (help) {
        json_set_str(result,
            "anchor_verify {\"file\":path | \"digest\":hex "
            "[, \"hash_type\":\"sha3\"|\"sha2\"]}\n"
            "\nRecompute a file's SHA2-256 and SHA3-256 (or take a digest) and\n"
            "report whether it is anchored on-chain, with txid/height/confs.\n");
        return true;
    }

    const char *file = anchor_str_field(params, 0, "file");
    const char *digest_hex = anchor_str_field(params, 1, "digest");
    const char *ht_str = anchor_str_field(params, 2, "hash_type");

    json_set_object(result);
    struct json_value matches = {0};
    json_set_array(&matches);
    bool any_anchored = false;

    if (file) {
        uint8_t sha2[32], sha3[32];
        if (!hash_file(file, sha2, sha3)) {
            json_free(&matches);
            json_set_str(result, "Failed to read/hash file");
            return false;
        }
        anchor_push_file_records(sha2, sha3, result, &matches,
                                 &any_anchored);
    } else if (digest_hex) {
        uint8_t digest[32];
        if (!parse_digest_hex(digest_hex, digest)) {
            json_free(&matches);
            json_set_str(result, "Invalid digest (need 64 hex chars)");
            return false;
        }
        uint8_t want = ht_str ? parse_hash_type(ht_str) : 0;
        anchor_digest_lookup_records(want, digest, &matches, &any_anchored);
    } else {
        json_free(&matches);
        json_set_str(result, "Missing file or digest");
        return false;
    }

    json_push_kv_bool(result, "anchored", any_anchored);
    json_push_kv(result, "matches", &matches);
    json_free(&matches);
    return true;
}

/* ── anchor_list ────────────────────────────────────────────────── */

#define ANCHOR_LIST_CAP 100

static bool rpc_anchor_list(const struct json_value *params, bool help,
                            struct json_value *result)
{
    if (help) {
        json_set_str(result,
            "anchor_list [{\"limit\":N}]\n"
            "\nList recent ZANC anchors, newest first (limit<=100).\n");
        return true;
    }

    int64_t limit = anchor_int_field(params, 0, "limit", 20);
    if (limit < 1) limit = 1;
    if (limit > ANCHOR_LIST_CAP) limit = ANCHOR_LIST_CAP;

    struct zanc_anchor rows[ANCHOR_LIST_CAP];
    int count = g_anchor_ndb ? db_zanc_list(g_anchor_ndb, rows, (size_t)limit)
                             : 0;

    json_set_object(result);
    json_push_kv_int(result, "limit", limit);
    struct json_value arr = {0};
    json_set_array(&arr);
    for (int i = 0; i < count; i++) {
        struct json_value e = {0};
        anchor_to_json(&rows[i], &e);
        json_push_back(&arr, &e);
        json_free(&e);
    }
    json_push_kv(result, "anchors", &arr);
    json_push_kv_int(result, "count", count);
    json_free(&arr);
    return true;
}

/* ── anchor_self ────────────────────────────────────────────────── */

static bool rpc_anchor_self(const struct json_value *params, bool help,
                            struct json_value *result)
{
    (void)params;
    if (help) {
        json_set_str(result,
            "anchor_self\n"
            "\nDigest the exact running executable with SHA2-256 and\n"
            "SHA3-256 and report whether it is anchored on-chain.\n");
        return true;
    }

    uint8_t sha2[32], sha3[32];
    if (!hash_self_exe(sha2, sha3)) {
        json_set_str(result, "Failed to digest running binary");
        return false;
    }

    json_set_object(result);
    char hex[65];
    HexStr(sha2, 32, false, hex, sizeof(hex));
    json_push_kv_str(result, "sha2_256", hex);
    HexStr(sha3, 32, false, hex, sizeof(hex));
    json_push_kv_str(result, "sha3_256", hex);

    struct json_value matches = {0};
    json_set_array(&matches);
    struct json_value m2 = {0}, m3 = {0};
    emit_lookup(ZANC_HASH_SHA2_256, sha2, &m2);
    emit_lookup(ZANC_HASH_SHA3_256, sha3, &m3);
    const struct json_value *a2 = json_get(&m2, "anchored");
    const struct json_value *a3 = json_get(&m3, "anchored");
    bool anchored = (a2 && json_get_bool(a2)) || (a3 && json_get_bool(a3));
    json_push_back(&matches, &m2);
    json_push_back(&matches, &m3);
    json_free(&m2);
    json_free(&m3);

    json_push_kv_bool(result, "anchored", anchored);
    json_push_kv(result, "matches", &matches);
    json_free(&matches);
    return true;
}

/* ── Registration ───────────────────────────────────────────────── */

void register_anchor_rpc_commands(struct rpc_table *t)
{
    struct rpc_command cmds[] = {
        { "anchor", "anchor_publish", rpc_anchor_publish, true },
        { "anchor", "anchor_verify",  rpc_anchor_verify,  true },
        { "anchor", "anchor_list",    rpc_anchor_list,    true },
        { "anchor", "anchor_self",    rpc_anchor_self,    true },
    };
    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++)
        rpc_table_must_append(t, &cmds[i]);
}
