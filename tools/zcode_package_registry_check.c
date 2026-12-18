/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: rederive and verify the checked-in ZCODE package root projection. */

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "json/json.h"
#include "platform/directory_compat.h"
#include "platform/path_replace.h"
#include "vcs/package_prepare.h"

#include <secp256k1.h>
#include <secp256k1_recovery.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

struct registry_row {
    const char *name, *dir;
    uint64_t sequence;
    const char *content, *release, *recipe, *lock, *capsule, *publisher;
    const char *signature;
};

#define ZCODE_PACKAGE(name, dir, sequence, content, release, recipe, lock, capsule, publisher, signature) \
    {name, dir, sequence, content, release, recipe, lock, capsule, publisher, signature},
static const struct registry_row rows[] = {
#include "../engine/composition/zcode_package_registry.def"
#include "../engine/composition/zcode_c23_commons_app.def"
};
#undef ZCODE_PACKAGE

static secp256k1_context *registry_fixture_context(void)
{
    return secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
}

static bool root_equal(const uint8_t root[32], const char *expected)
{
    uint8_t decoded[32];
    return zcl_hex_decode_lower(expected, decoded, sizeof(decoded)) &&
           memcmp(root, decoded, sizeof(decoded)) == 0;
}

static void print_derived_roots(const struct vcs_package_prepared *prepared)
{
    char content[65], release[65], recipe[65], lock[65], capsule[65];
    zcl_hex_encode(prepared->package_root, 32, content);
    zcl_hex_encode(prepared->signing_digest, 32, release);
    zcl_hex_encode(prepared->recipe_root, 32, recipe);
    zcl_hex_encode(prepared->lock_root, 32, lock);
    zcl_hex_encode(prepared->capsule_root, 32, capsule);
    fprintf(stderr,
            "  derived content=%s release=%s recipe=%s lock=%s capsule=%s\n",
            content, release, recipe, lock, capsule);
}

/* This key is the public alpha fixture identity already embedded in the
 * checked projection. It has no owner, wallet, or stable-release authority. */
static bool derive_fixture_signature(secp256k1_context *ctx,
                                     const uint8_t digest[32], char out[129])
{
    uint8_t secret[32], compact[64];
    memset(secret, 0x47, sizeof(secret));
    secp256k1_ecdsa_recoverable_signature signature;
    int recovery_id = -1;
    bool ok = ctx && secp256k1_ec_seckey_verify(ctx, secret) == 1 &&
        secp256k1_ecdsa_sign_recoverable(ctx, &signature, digest, secret,
            secp256k1_nonce_function_rfc6979, NULL) == 1 &&
        secp256k1_ecdsa_recoverable_signature_serialize_compact(
            ctx, compact, &recovery_id, &signature) == 1 && recovery_id >= 0;
    memset(secret, 0, sizeof(secret));
    if (!ok)
        return false;
    zcl_hex_encode(compact, sizeof(compact), out);
    memset(compact, 0, sizeof(compact));
    return true;
}

static bool derive_fixture_public(secp256k1_context *ctx, uint8_t out[33])
{
    uint8_t secret[32];
    memset(secret, 0x47, sizeof(secret));
    secp256k1_pubkey public_key;
    size_t out_len = 33;
    bool ok = ctx && secp256k1_ec_pubkey_create(ctx, &public_key, secret) == 1 &&
        secp256k1_ec_pubkey_serialize(ctx, out, &out_len, &public_key,
                                     SECP256K1_EC_COMPRESSED) == 1 &&
        out_len == 33;
    memset(secret, 0, sizeof(secret));
    return ok;
}

static bool registry_fixture_public(uint8_t out[33])
{
    secp256k1_context *ctx = registry_fixture_context();
    bool ok = derive_fixture_public(ctx, out);
    if (ctx) secp256k1_context_destroy(ctx);
    return ok;
}

static bool print_derived_row(const char *name,
                              const struct vcs_package_prepared *prepared,
                              secp256k1_context *ctx)
{
    char content[65], release[65], recipe[65], lock[65], capsule[65];
    char publisher[67], signature[129];
    zcl_hex_encode(prepared->package_root, 32, content);
    zcl_hex_encode(prepared->signing_digest, 32, release);
    zcl_hex_encode(prepared->recipe_root, 32, recipe);
    zcl_hex_encode(prepared->lock_root, 32, lock);
    zcl_hex_encode(prepared->capsule_root, 32, capsule);
    zcl_hex_encode(prepared->release.publisher_pubkey, 33, publisher);
    if (!derive_fixture_signature(ctx, prepared->signing_digest, signature))
        return false;
    printf("%s content=%s release=%s recipe=%s lock=%s capsule=%s "
           "publisher=%s signature=%s\n", name, content, release,
           recipe, lock, capsule, publisher, signature);
    return true;
}

static enum vcs_package_prepare_error prepare_directory(
    const char *dir, const uint8_t pubkey[33], struct vcs_package_prepared *prepared,
    char *detail, size_t detail_size)
{
    struct vcs_package_prepare_options options = {
        .dir = dir, .publisher_sequence = 1,
        .reward_address = "", .chain_id = "zclassic-main",
    };
    memcpy(options.publisher_pubkey, pubkey, sizeof(options.publisher_pubkey));
    return vcs_package_prepare(&options, prepared, detail, detail_size);
}

static int derive_directory(const char *dir, bool quiet)
{
    secp256k1_context *ctx = registry_fixture_context();
    uint8_t pubkey[33];
    if (!derive_fixture_public(ctx, pubkey)) {
        if (ctx) secp256k1_context_destroy(ctx);
        return 1;
    }
    struct vcs_package_prepared prepared;
    char detail[256] = {0};
    enum vcs_package_prepare_error err = prepare_directory(
        dir, pubkey, &prepared, detail, sizeof(detail));
    if (err != VCS_PACKAGE_PREPARE_OK) {
        fprintf(stderr, "zcode package derive failed: %s (%s: %s)\n", dir,
                vcs_package_prepare_error_string(err), detail);
        secp256k1_context_destroy(ctx);
        return 1;
    }
    bool ok = print_derived_row(prepared.release.name, &prepared, ctx);
    for (size_t i = 0; ok && !quiet && i + 1u < prepared.lock.count; i++) {
        char root[65];
        zcl_hex_encode(prepared.lock.nodes[i].root, 32, root);
        printf("dependency name=%s root=%s\n",
               prepared.lock.nodes[i].name, root);
    }
    vcs_package_prepared_free(&prepared);
    secp256k1_context_destroy(ctx);
    return ok ? 0 : 1;
}

static bool row_roots_match(struct vcs_package_prepared *prepared,
                            const struct registry_row *row)
{
    return strcmp(prepared->release.name, row->name) == 0 &&
           root_equal(prepared->package_root, row->content) &&
           root_equal(prepared->signing_digest, row->release) &&
           root_equal(prepared->recipe_root, row->recipe) &&
           root_equal(prepared->lock_root, row->lock) &&
           root_equal(prepared->capsule_root, row->capsule) &&
           zcl_hex_decode_lower(row->signature, prepared->release.signature,
                                sizeof(prepared->release.signature)) &&
           vcs_package_release_verify(&prepared->release) ==
               VCS_PACKAGE_RELEASE_OK;
}

static bool lock_dag_matches(const struct vcs_package_prepared *prepared,
                             size_t row_index)
{
    bool ok = prepared->lock.count >= 1 &&
        prepared->lock.nodes[prepared->lock.count - 1u].depth == 0 &&
        prepared->lock.nodes[prepared->lock.count - 1u].direct_deps ==
            prepared->lock.count - 1u;
    for (size_t d = 0; ok && d + 1u < prepared->lock.count; d++) {
        bool found = false;
        for (size_t p = 0; p < row_index; p++)
            found = found || root_equal(
                prepared->lock.nodes[d].root, rows[p].content);
        ok = found && prepared->lock.nodes[d].depth >= 1 &&
             prepared->lock.nodes[d].depth <=
                 VCS_PACKAGE_LOCK_MAX_DEPTH;
    }
    return ok;
}

static void report_registry_mismatch(const struct registry_row *row,
                                     struct vcs_package_prepared *prepared,
                                     enum vcs_package_prepare_error err,
                                     const char *detail)
{
    fprintf(stderr, "zcode registry mismatch: %s (%s: %s)\n",
            row->name, vcs_package_prepare_error_string(err), detail);
    if (err == VCS_PACKAGE_PREPARE_OK)
        print_derived_roots(prepared);
    if (err == VCS_PACKAGE_PREPARE_OK && prepared->lock.count > 0) {
        const size_t root = prepared->lock.count - 1u;
        fprintf(stderr,
                "  release_verify=%d lock_count=%zu root_depth=%u "
                "root_direct_deps=%u\n",
                (int)vcs_package_release_verify(&prepared->release),
                prepared->lock.count,
                (unsigned)prepared->lock.nodes[root].depth,
                (unsigned)prepared->lock.nodes[root].direct_deps);
    }
    /* Naming the values is not enough to act on: this row's new
     * content root is ALSO pinned in dependencies[].root of every
     * dependent's zcode-package.json, and rewriting those moves
     * their own roots in turn. Fixing one row by hand therefore
     * never terminates -- point at the tool that iterates the
     * cascade to a fixpoint. */
    fprintf(stderr,
            "  fix: tools/scripts/zcode_registry_rederive.sh\n"
            "  (re-derives this row AND every dependent's pinned\n"
            "   copy of it, iterating to a fixpoint)\n");
}

static int check_registry_row(size_t i, bool derive, bool *derived)
{
    secp256k1_context *ctx = derive ? registry_fixture_context() : NULL;
    uint8_t pubkey[33];
    bool has_pubkey = derive ? derive_fixture_public(ctx, pubkey) :
        zcl_hex_decode_lower(rows[i].publisher, pubkey, sizeof(pubkey));
    if (!has_pubkey) {
        if (ctx) secp256k1_context_destroy(ctx);
        return 1;
    }
    struct vcs_package_prepare_options options = {
        .dir = rows[i].dir, .publisher_sequence = rows[i].sequence,
        .reward_address = "", .chain_id = "zclassic-main",
    };
    memcpy(options.publisher_pubkey, pubkey, sizeof(pubkey));
    struct vcs_package_prepared prepared; char detail[256] = {0};
    enum vcs_package_prepare_error err = vcs_package_prepare(
        &options, &prepared, detail, sizeof(detail));
    bool ok = err == VCS_PACKAGE_PREPARE_OK &&
        row_roots_match(&prepared, &rows[i]);
    if (ok)
        ok = lock_dag_matches(&prepared, i);
    if (derive && err == VCS_PACKAGE_PREPARE_OK) {
        *derived = print_derived_row(rows[i].name, &prepared, ctx);
    }
    if (!ok && !derive) {
        report_registry_mismatch(&rows[i], &prepared, err, detail);
        vcs_package_prepared_free(&prepared);
        return 1;
    }
    vcs_package_prepared_free(&prepared);
    if (ctx) secp256k1_context_destroy(ctx);
    return 0;
}

static int check_all_rows(bool derive, const char *derive_name, bool *derived)
{
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        if (derive && strcmp(rows[i].name, derive_name) != 0)
            continue;
        if (check_registry_row(i, derive, derived) != 0)
            return 1;
    }
    return 0;
}

/* A bounded, per-invocation projection; never a durable registry authority. */
#define CORPUS_MAX 1024u
#define CORPUS_OUTPUT_MAX (16u * 1024u * 1024u)
struct corpus_item {
    const char *manifest;
    char name[VCS_PACKAGE_RELEASE_NAME_MAX + 1u];
    uint8_t root[32];
    struct vcs_package_lock_node *deps;
    size_t count;
};
static bool corpus_component_valid(const char *start, const char *end)
{
    size_t len = (size_t)(end - start);
    return len && !(len == 1 && start[0] == '.') &&
           !(len == 2 && start[0] == '.' && start[1] == '.');
}
static bool corpus_components_valid(const char *path)
{
    const char *component = path;
    for (const unsigned char *p = (const unsigned char *)path; ; ++p) {
        if (*p && (*p < 32 || *p == 127 || *p == '\\')) return false;
        if (*p == '/' || !*p) {
            if (!corpus_component_valid(component, (const char *)p)) return false;
            if (!*p) return true;
            component = (const char *)p + 1;
        }
    }
}
static bool corpus_path(const char *path, size_t *dirlen)
{
    static const char suffix[] = "/zcode-package.json";
    size_t n = strlen(path), s = sizeof(suffix) - 1u;
    if (n <= s || n >= 4096 || path[0] == '/' || strcmp(path + n - s, suffix)) return false;
    if (!corpus_components_valid(path)) return false;
    *dirlen = n - s;
    return true;
}
static void corpus_free(struct corpus_item *items, size_t count)
{
    if (!items) return;
    for (size_t i = 0; i < count; ++i) free(items[i].deps);
    free(items);
}
static bool corpus_prepare(struct corpus_item *item, const char *root,
                           const char *manifest, const uint8_t pubkey[33])
{
    size_t dirlen;
    char dir[8192];
    if (!corpus_path(manifest, &dirlen)) {
        fprintf(stderr, "invalid corpus manifest: %s\n", manifest);
        return false;
    }
    int n = snprintf(dir, sizeof(dir), "%s/%.*s", root, (int)dirlen, manifest);
    if (n < 0 || (size_t)n >= sizeof(dir)) {
        fprintf(stderr, "corpus path too long: %s\n", manifest);
        return false;
    }
    struct vcs_package_prepare_options options = {
        .dir = dir, .publisher_sequence = 1, .reward_address = "", .chain_id = "zclassic-main"};
    memcpy(options.publisher_pubkey, pubkey, 33);
    struct vcs_package_prepared prepared;
    vcs_package_prepared_init(&prepared);
    char detail[256] = {0};
    enum vcs_package_prepare_error err = vcs_package_prepare(&options, &prepared, detail, sizeof(detail));
    if (err != VCS_PACKAGE_PREPARE_OK || !prepared.lock.count) {
        fprintf(stderr, "corpus prepare failed: %s (%s: %s)\n", manifest,
                vcs_package_prepare_error_string(err), detail);
        vcs_package_prepared_free(&prepared);
        return false;
    }
    item->manifest = manifest;
    memcpy(item->name, prepared.release.name, sizeof(item->name));
    memcpy(item->root, prepared.package_root, 32);
    item->count = prepared.lock.count - 1u;
    if (item->count) {
        item->deps = zcl_malloc(item->count * sizeof(*item->deps), "corpus.dependencies");
        if (item->deps) memcpy(item->deps, prepared.lock.nodes, item->count * sizeof(*item->deps));
    }
    vcs_package_prepared_free(&prepared);
    if (item->count && !item->deps) fprintf(stderr, "corpus dependency allocation failed: %s\n", manifest);
    return !item->count || item->deps;
}
static bool corpus_unique(const struct corpus_item *items, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        for (size_t k = 0; k < i; ++k) {
            if (!strcmp(items[i].name, items[k].name)) {
                fprintf(stderr, "duplicate corpus package: %s\n", items[i].name);
                return false;
            }
        }
    }
    return true;
}
static bool corpus_mismatch(struct json_value *array, const struct corpus_item *item,
                            const struct vcs_package_lock_node *dep, const uint8_t expected[32], size_t *used)
{
    char pinned[65], actual[65];
    zcl_hex_encode(dep->root, 32, pinned);
    zcl_hex_encode(expected, 32, actual);
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    bool ok = row.type == JSON_OBJ && json_push_kv_str(&row, "manifest", item->manifest) &&
        json_push_kv_str(&row, "name", dep->name) && json_push_kv_str(&row, "pinned", pinned) &&
        json_push_kv_str(&row, "expected", actual);
    size_t n = ok ? json_write(&row, NULL, 0) : 0;
    ok = n && *used < CORPUS_OUTPUT_MAX && n < CORPUS_OUTPUT_MAX - *used;
    if (ok) ok = json_push_back(array, &row);
    if (ok) *used += n + 1u;
    json_free(&row);
    return ok;
}
static bool corpus_compare(struct corpus_item *items, size_t count, struct json_value *mismatches)
{
    size_t used = 256u; /* Includes the fixed envelope, count, separators and newline. */
    for (size_t i = 0; i < count; ++i) {
        for (size_t d = 0; d < items[i].count; ++d) {
            size_t k = 0;
            while (k < count && strcmp(items[k].name, items[i].deps[d].name)) ++k;
            if (k == count) {
                fprintf(stderr, "missing corpus dependency: %s\n", items[i].deps[d].name);
                return false;
            }
            if (memcmp(items[i].deps[d].root, items[k].root, 32) &&
                !corpus_mismatch(mismatches, &items[i], &items[i].deps[d], items[k].root, &used)) return false;
        }
    }
    return true;
}
static bool corpus_emit(struct json_value *mismatches, size_t count)
{
    struct json_value obj;
    json_init(&obj);
    json_set_object(&obj);
    bool ok = obj.type == JSON_OBJ && json_push_kv_str(&obj, "schema", "zcl.package_corpus.v1") &&
        json_push_kv_int(&obj, "manifest_count", (int64_t)count) && json_push_kv(&obj, "mismatches", mismatches);
    size_t len = ok ? json_write(&obj, NULL, 0) : 0;
    char *wire = len && len < CORPUS_OUTPUT_MAX ? zcl_malloc(len + 1u, "corpus.output") : NULL;
    ok = ok && wire && json_write(&obj, wire, len + 1u) == len &&
        fwrite(wire, 1, len, stdout) == len && putchar('\n') != EOF;
    free(wire);
    json_free(&obj);
    return ok;
}
static int corpus_run(const char *root, char **manifests, size_t count)
{
    if (!root || !root[0] || !count || count > CORPUS_MAX) {
        fprintf(stderr, "invalid corpus inputs\n");
        return 2;
    }
    struct corpus_item *items = zcl_calloc(count, sizeof(*items), "corpus.items");
    uint8_t pubkey[33];
    bool ok = items && registry_fixture_public(pubkey);
    for (size_t i = 0; ok && i < count; ++i) ok = corpus_prepare(&items[i], root, manifests[i], pubkey);
    struct json_value mismatches;
    json_init(&mismatches);
    json_set_array(&mismatches);
    ok = ok && mismatches.type == JSON_ARR && corpus_unique(items, count) &&
        corpus_compare(items, count, &mismatches) && corpus_emit(&mismatches, count);
    if (!ok) fprintf(stderr, "corpus comparison failed\n");
    json_free(&mismatches);
    corpus_free(items, count);
    return ok ? 0 : 1;
}

struct sync_pin {
    char name[VCS_PACKAGE_RELEASE_NAME_MAX + 1u];
    char root[65];
    bool matched;
    bool occupied;
};

struct sync_edit {
    char *text;
    const char *original;
    size_t len;
};

static bool sync_derive_pin(struct sync_pin *pin, const char *dir,
                            const uint8_t pubkey[33])
{
    struct vcs_package_prepared prepared;
    char detail[256] = {0};
    enum vcs_package_prepare_error err = prepare_directory(
        dir, pubkey, &prepared, detail, sizeof(detail));
    if (err != VCS_PACKAGE_PREPARE_OK) {
        fprintf(stderr, "zcode package sync-pins: prepare failed: %s (%s: %s)\n",
                dir, vcs_package_prepare_error_string(err), detail);
        return false;
    }
    memcpy(pin->name, prepared.release.name, sizeof(pin->name));
    zcl_hex_encode(prepared.package_root, 32, pin->root);
    vcs_package_prepared_free(&prepared);
    return true;
}

static bool sync_derive_pins(struct sync_pin *pins, char **dirs, size_t count)
{
    uint8_t pubkey[33];
    bool ok = registry_fixture_public(pubkey);
    for (size_t i = 0; ok && i < count; i++) {
        ok = sync_derive_pin(&pins[i], dirs[i], pubkey);
        for (size_t j = 0; ok && j < i; j++) {
            if (strcmp(pins[i].name, pins[j].name) == 0) {
                fprintf(stderr, "zcode package sync-pins: duplicate package: %s\n",
                        pins[i].name);
                ok = false;
            }
        }
    }
    return ok;
}

static struct sync_pin *sync_find_pin(struct sync_pin *pins, size_t count,
                                     const char *name)
{
    size_t len = strlen(name);
    for (size_t i = 0; i < count; i++) {
        const char *slash = strchr(pins[i].name, '/');
        if (strcmp(name, pins[i].name) == 0 ||
            (slash && (size_t)(slash - pins[i].name) == len &&
             strncmp(name, pins[i].name, len) == 0 && strcmp(name, slash + 1) == 0))
            return &pins[i];
    }
    return NULL;
}

/* json_read validates the whole document and supplies decoded keys and names.
 * This cursor walks its original bytes to locate values without reserialization. */
static char *sync_skip_string(char *p)
{
    while (*++p != '"') {
        if (*p == '\\')
            p++;
    }
    return p + 1;
}

static char *sync_skip_value(char *p)
{
    size_t depth = 0;
    do {
        switch (*p) {
        case '"': p = sync_skip_string(p); break;
        case '{': case '[': depth++; p++; break;
        case '}': case ']':
            if (!depth) return p;
            depth--;
            p++;
            break;
        case ',':
            if (!depth) return p;
            p++;
            break;
        default: p++; break;
        }
    } while (depth);
    return p + strcspn(p, " \t\r\n,]}");
}

static char *sync_member_value(char *key)
{
    char *colon = sync_skip_string(key);
    colon += strspn(colon, " \t\r\n");
    return colon + 1u + strspn(colon + 1u, " \t\r\n");
}

static char *sync_next_value(char *value)
{
    char *end = sync_skip_value(value);
    return end + strspn(end, " \t\r\n,");
}

static bool sync_valid_root(char *root, const char *decoded_root)
{
    uint8_t decoded[32];
    return root && *root == '"' && sync_skip_string(root) - root == 66 &&
        zcl_hex_decode_lower(decoded_root, decoded, sizeof(decoded));
}

static bool sync_plan_pin(struct sync_pin *pins, size_t count, const char *name,
                          char *raw_root, const char *root, bool *changed)
{
    struct sync_pin *pin = sync_find_pin(pins, count, name);
    if (pin) {
        if (pin->matched) return false;
        pin->matched = true;
        if (memcmp(raw_root + 1, pin->root, 64) != 0) {
            memcpy(raw_root + 1, pin->root, 64);
            *changed = true;
        }
        return true;
    }
    for (size_t i = 0; i < count; i++) {
        if (strcmp(pins[i].root, root) == 0) pins[i].occupied = true;
    }
    return true;
}

static bool sync_dependency(char *raw, const struct json_value *dep,
                            struct sync_pin *pins, size_t count, bool *changed)
{
    if (dep->type != JSON_OBJ)
        return false;
    char *key = raw + 1u + strspn(raw + 1u, " \t\r\n");
    const char *name = NULL;
    const char *decoded_root = NULL;
    char *root = NULL;
    for (size_t i = 0; i < dep->num_children; i++) {
        char *value = sync_member_value(key);
        if (strcmp(dep->keys[i], "name") == 0) {
            if (name) return false;
            name = json_get_str(&dep->children[i]);
            if (!name || !*name) return false;
        }
        if (strcmp(dep->keys[i], "root") == 0 ||
            strcmp(dep->keys[i], "content_root") == 0) {
            if (root) return false;
            root = value;
            decoded_root = json_get_str(&dep->children[i]);
        }
        key = sync_next_value(value);
    }
    if (!name || !sync_valid_root(root, decoded_root))
        return false;
    return !pins || sync_plan_pin(pins, count, name, root, decoded_root, changed);
}

static bool sync_dependencies(char *raw, const struct json_value *array,
                              struct sync_pin *pins, size_t count, bool *changed)
{
    if (array->type != JSON_ARR)
        return false;
    for (size_t i = 0; i < count; i++) {
        pins[i].matched = false;
        pins[i].occupied = false;
    }
    char *item = raw + 1u + strspn(raw + 1u, " \t\r\n");
    for (size_t i = 0; i < array->num_children; i++) {
        if (!sync_dependency(item, &array->children[i], pins, count, changed))
            return false;
        item = sync_next_value(item);
    }
    for (size_t i = 0; i < count; i++) {
        if (pins[i].matched && pins[i].occupied)
            return false;
    }
    return true;
}

static bool sync_manifest(char *text, const struct json_value *obj,
                          struct sync_pin *pins, size_t count, bool *changed)
{
    if (obj->type != JSON_OBJ)
        return false;
    char *raw = text + strspn(text, " \t\r\n");
    char *key = raw + 1u + strspn(raw + 1u, " \t\r\n");
    bool seen = false;
    for (size_t i = 0; i < obj->num_children; i++) {
        char *value = sync_member_value(key);
        if (strcmp(obj->keys[i], "dependencies") == 0) {
            if (seen || !sync_dependencies(value, &obj->children[i], pins, count, changed))
                return false;
            seen = true;
        }
        key = sync_next_value(value);
    }
    return true;
}

static bool sync_read(const char *path, char *text, size_t len)
{
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    bool ok = fread(text, 1, len + 1u, file) == len && feof(file) && !ferror(file);
    if (fclose(file) != 0) ok = false;
    text[len] = '\0';
    return ok;
}

static bool sync_read_edit(const char *path, uint64_t size, struct sync_edit *edit,
                           struct sync_pin *pins, size_t count)
{
    if (size > VCS_PACKAGE_DEPS_META_MAX_BYTES) {
        fprintf(stderr, "zcode package sync-pins: manifest too large: %s\n", path);
        return false;
    }
    size_t len = (size_t)size;
    char *text = zcl_malloc(2u * (len + 1u), "sync-pins.manifest");
    struct json_value obj;
    json_init(&obj);
    bool changed = false;
    char *original = text ? text + len + 1u : NULL;
    bool ok = text && sync_read(path, original, len) && json_read(&obj, original, len);
    if (ok) {
        memcpy(text, original, len + 1u);
        ok = sync_manifest(text, &obj, NULL, 0, &changed) &&
            sync_manifest(text, &obj, pins, count, &changed);
    }
    json_free(&obj);
    if (ok && changed)
        *edit = (struct sync_edit){ .text = text, .original = original, .len = len };
    else
        free(text);
    if (!ok)
        fprintf(stderr, "zcode package sync-pins: unreadable or invalid manifest: %s\n", path);
    return ok;
}

static bool sync_still_current(const char *path, const struct sync_edit *edit)
{
    char *current = zcl_malloc(edit->len + 1u, "sync-pins.current");
    bool ok = current && sync_read(path, current, edit->len) &&
        memcmp(current, edit->original, edit->len) == 0;
    free(current);
    if (!ok) fprintf(stderr, "zcode package sync-pins: could not confirm scan snapshot: %s\n", path);
    return ok;
}

static FILE *sync_open_stage(const char *path)
{
#if defined(_WIN32)
    return fopen(path, "wbx");
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return NULL;
    FILE *file = fdopen(fd, "wb");
    if (!file) {
        perror(path);
        close(fd);
        if (remove(path) != 0) perror(path);
    }
    return file;
#endif
}

static bool sync_publish(const char *staged, const char *dest)
{
#if !defined(_WIN32)
    struct stat st;
    if (stat(dest, &st) != 0 || chmod(staged, st.st_mode & 07777) != 0) {
        perror(dest);
        return false;
    }
#endif
    if (platform_path_replace(staged, dest) == 0) return true;
    perror(dest);
    return false;
}

static bool sync_write_staged(const char *path, const struct sync_edit *edit)
{
    char temp[8192];
    int n = snprintf(temp, sizeof(temp), "%s.sync-pins.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(temp)) return false;
    FILE *file = sync_open_stage(temp);
    if (!file) {
        perror(temp);
        return false;
    }
    bool ok = fwrite(edit->text, 1, edit->len, file) == edit->len;
    if (fclose(file) != 0) ok = false;
    if (ok && sync_still_current(path, edit) && sync_publish(temp, path))
        return true;
    if (remove(temp) != 0) perror(temp);
    return false;
}

#if !defined(_WIN32)
static int sync_open_lock(const char *path)
{
    /* Package preparation excludes .zvcs. Keep the lock inode for waiters. */
    char control[8192];
    int parent_len = (int)(strrchr(path, '/') - path);
    int n = snprintf(control, sizeof(control), "%.*s/.zvcs", parent_len, path);
    if (n < 0 || (size_t)n >= sizeof(control)) return -1;
    if (mkdir(control, 0700) != 0 && errno != EEXIST) return -1;
    int dir = open(control, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dir < 0) return -1;
    int fd = openat(dir, "zcode-package.json.sync.lock",
                    O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    int saved_errno = errno;
    close(dir);
    errno = saved_errno;
    return fd;
}
#endif

static bool sync_write(const char *path, const struct sync_edit *edit)
{
#if defined(_WIN32)
    return sync_write_staged(path, edit);
#else
    int fd = sync_open_lock(path);
    if (fd < 0) {
        perror(path);
        return false;
    }
    int rc;
    do {
        rc = flock(fd, LOCK_EX);
    } while (rc != 0 && errno == EINTR);
    if (rc != 0) perror(path);
    bool ok = rc == 0 && sync_write_staged(path, edit);
    close(fd);
    return ok;
#endif
}

static const char sync_manifest_name[] = "zcode-package.json";

static bool sync_scan_directory(const char *dir, struct sync_edit *edit,
                                struct sync_pin *pins, size_t count, size_t *scanned)
{
    struct platform_directory_list files;
    if (!platform_directory_list_regular_sorted(dir, &files))
        return false;
    bool ok = true;
    for (size_t i = 0; i < files.count; i++) {
        if (strcmp(files.entries[i].name, sync_manifest_name) == 0) {
            char path[8192];
            int n = snprintf(path, sizeof(path), "%s/%s", dir, sync_manifest_name);
            ok = n >= 0 && (size_t)n < sizeof(path) &&
                sync_read_edit(path, files.entries[i].size, edit, pins, count);
            if (ok) (*scanned)++;
            break;
        }
    }
    platform_directory_list_free(&files);
    return ok;
}

static bool sync_apply_edits(const char *root, const struct platform_directory_list *dirs,
                             const struct sync_edit *edits, size_t *updated)
{
    for (size_t i = 0; i < dirs->count; i++) {
        if (!edits[i].text) continue;
        char path[8192];
        int n = snprintf(path, sizeof(path), "%s/%s/%s", root,
                         dirs->entries[i].name, sync_manifest_name);
        if (n < 0 || (size_t)n >= sizeof(path) || !sync_write(path, &edits[i])) {
            fprintf(stderr, "zcode package sync-pins: could not replace %s/%s/%s\n",
                    root, dirs->entries[i].name, sync_manifest_name);
            return false;
        }
        (*updated)++;
    }
    return true;
}

static bool sync_scan(const char *root, struct sync_pin *pins, size_t count)
{
    struct platform_directory_list dirs;
    if (!platform_directory_list_real_sorted(root, &dirs))
        return false;
    struct sync_edit *edits = zcl_calloc(dirs.count, sizeof(*edits), "sync-pins.edits");
    bool ok = dirs.count == 0 || edits;
    size_t scanned = 0, updated = 0;
    for (size_t i = 0; ok && i < dirs.count; i++) {
        char dir[8192];
        int n = snprintf(dir, sizeof(dir), "%s/%s", root, dirs.entries[i].name);
        ok = n >= 0 && (size_t)n < sizeof(dir) &&
            sync_scan_directory(dir, &edits[i], pins, count, &scanned);
        if (!ok)
            fprintf(stderr, "zcode package sync-pins: scan failed: %s/%s\n",
                    root, dirs.entries[i].name);
    }
    if (ok) ok = sync_apply_edits(root, &dirs, edits, &updated);
    if (edits) {
        for (size_t i = 0; i < dirs.count; i++) free(edits[i].text);
        free(edits);
    }
    platform_directory_list_free(&dirs);
    if (ok)
        printf("zcode package sync-pins: derived=%zu scanned=%zu updated=%zu\n",
               count, scanned, updated);
    return ok;
}

static int sync_pins(const char *root, char **dirs, size_t count)
{
    struct sync_pin *pins = zcl_calloc(count, sizeof(*pins), "sync-pins.roots");
    bool ok = pins && sync_derive_pins(pins, dirs, count) && sync_scan(root, pins, count);
    free(pins);
    if (!ok)
        fprintf(stderr, "zcode package sync-pins: failed for %s\n", root);
    return ok ? 0 : 1;
}

static int run_registry_rows(const char *derive_name, bool quiet)
{
    if (sizeof(rows) / sizeof(rows[0]) < 8)
        return 1;
    bool derived = false;
    if (check_all_rows(derive_name != NULL, derive_name, &derived) != 0)
        return 1;
    if (derive_name)
        return derived ? 0 : 1;
    if (!quiet)
        printf("zcode package registry: %zu roots and exact dependency DAG rederived\n",
               sizeof(rows) / sizeof(rows[0]));
    return 0;
}

static int run_registry_check(int argc, char **argv, bool quiet)
{
    if (argc == 1)
        return run_registry_rows(NULL, quiet);
    if (argc >= 4 && strcmp(argv[1], "--corpus") == 0)
        return corpus_run(argv[2], argv + 3, (size_t)argc - 3u);
    if (argc == 3 && strcmp(argv[1], "--derive") == 0)
        return run_registry_rows(argv[2], quiet);
    if (argc == 3 && strcmp(argv[1], "--derive-dir") == 0)
        return derive_directory(argv[2], quiet);
    if (argc >= 4 && strcmp(argv[1], "--sync-pins") == 0)
        return sync_pins(argv[2], argv + 3, (size_t)argc - 3u);
    fprintf(stderr, "usage: zcode-package-registry-check "
            "[-q|--quiet] [--derive NAME|--derive-dir DIR|"
            "--corpus ROOT MANIFEST...|--sync-pins ROOT DIR...]\n");
    return 2;
}

int main(int argc, char **argv)
{
    bool quiet = argc > 1 &&
        (!strcmp(argv[1], "-q") || !strcmp(argv[1], "--quiet"));
    int status = quiet ? run_registry_check(argc - 1, argv + 1, true) :
                         run_registry_check(argc, argv, false);
    if (fflush(stdout) == EOF || ferror(stdout)) {
        fprintf(stderr, "zcode package registry: could not write complete output\n");
        return status ? status : 1;
    }
    return status;
}
