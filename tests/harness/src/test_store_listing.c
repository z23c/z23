/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Typed store listing: the merchant half of MVP criterion #5.
 *
 * Proves `app.store.list-product` / `app.store.products`
 * (engine/controllers/src/store_native_handlers.c) are a real, agent-drivable
 * writer of the SAME product record the storefront serves:
 *
 *   1. a listed product is visible to the /store surface with NO restart —
 *      the assertion runs store_handle_request() in the same process, right
 *      after the command returns
 *   2. the stored content hash is SHA3-256 of the FILE BYTES: the test hashes
 *      the file itself and compares, then loads the blob back through the
 *      model and compares the bytes one by one (a hash of the path or the
 *      size fails both halves)
 *   3. a duplicate token_id is refused, and refused WITHOUT writing — the
 *      product count is re-counted after the refusal
 *   4. an unreadable content_path is refused, likewise without writing
 *   5. price and initialisation failures come back as distinct typed codes,
 *      not one generic error
 *   6. the products.json loader still works on a datadir the command never
 *      touched, and app.store.products reads those rows back — one record,
 *      two writers
 *   7. when a second process holds the node.db owner lease, the shipped
 *      list-product handler does not report STORE_NOT_INITIALISED — it
 *      proxies storesell_list_product and names STORE_NODE_UNREACHABLE
 *      when that node does not answer
 *
 * No live node, no wallet: every case is a fixture datadir under ./test-tmp.
 * The live-lease case forks a holder process; RPC is stubbed at the client
 * hook so a host node is never contacted. */

#include "test/test_core.h"

#include "command/native_command.h"
#include "controllers/rpc_client.h"
#include "controllers/store_controller.h"
#include "controllers/store_sell_controller.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "models/database.h"
#include "models/database_owner_lease.h"
#include "models/store.h"
#include "models/store_blob.h"
#include "rpc/server.h"
#include "views/store_internal.h"
#include "views/explorer_pages_loading_view.h"

#include <time.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/wait.h>
#endif

#define SL_CHECK(name, expr) do {                                      \
    printf("store_listing: %s... ", (name));                           \
    if (expr) { printf("OK\n"); }                                      \
    else { printf("FAIL\n"); failures++; }                             \
} while (0)

/* The payload a buyer must eventually receive. It carries an embedded NUL and
 * high bytes so a hash taken over anything but the real bytes cannot match by
 * accident. */
static const uint8_t SL_FILE[] = {
    'f','i','e','l','d',' ','g','u','i','d','e', 0x00,
    0xC0, 0xFF, 0xEE, 0x01, 0x02, 0x03
};

/* ── fixture ──────────────────────────────────────────────────────── */

/* Create <dir> with a migrated node.db inside it. */
static bool sl_mk_datadir(char *dir, size_t dir_size, const char *tag)
{
    test_make_tmpdir(dir, dir_size, "store_listing", tag);
    char path[512];
    snprintf(path, sizeof(path), "%s/node.db", dir);
    struct node_db ndb;
    if (!node_db_open(&ndb, path))
        return false;
    node_db_close(&ndb);
    return true;
}

static bool sl_write_file(const char *path, const uint8_t *bytes, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    size_t w = len ? fwrite(bytes, 1, len, f) : 0;
    fclose(f);
    return w == len;
}

/* Run one handler and hand the reply back; the caller owns both. */
static void sl_call(void (*fn)(const struct zcl_command_request *,
                               struct zcl_command_reply *),
                    struct json_value *input,
                    struct zcl_command_reply *reply)
{
    struct zcl_command_request request = { .input = input };
    zcl_command_reply_init(reply, "zcl.test.v1");
    fn(&request, reply);
}

static void sl_input_open(struct json_value *input, const char *dir)
{
    json_init(input);
    json_set_object(input);
    if (dir)
        (void)json_push_kv_str(input, "datadir", dir);
}

static const char *sl_str(const struct zcl_command_reply *reply,
                          const char *key)
{
    const char *s = json_get_str(json_get(&reply->data, key));
    return s ? s : "";
}

/* Is there a node.db in this fixture at all? node_db_open_runtime CREATES
 * one, so the count helper below cannot answer this — it would manufacture
 * the very file the assertion is checking for. */
static bool sl_has_node_db(const char *dir)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/node.db", dir);
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

/* Count every product row (active or not) in the fixture. Used to prove a
 * refusal wrote NOTHING, so the model's own counter is the witness rather
 * than the handler's word for it. */
static int sl_product_count(const char *dir)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/node.db", dir);
    struct node_db ndb;
    if (!node_db_open_runtime(&ndb, path, "test.store_listing.count"))
        return -1;
    int n = db_store_product_count(&ndb);
    node_db_close(&ndb);
    return n;
}

/* Post one minimal, valid listing. `extra_key`/`extra_str` optionally add a
 * single string field (used for content_path). */
static void sl_list_product(const char *dir, const char *name,
                            const char *token, double price_zcl,
                            const char *extra_key, const char *extra_str,
                            struct zcl_command_reply *reply)
{
    struct json_value input;
    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "name", name);
    (void)json_push_kv_str(&input, "token_id", token);
    (void)json_push_kv_real(&input, "price_zcl", price_zcl);
    if (extra_key && extra_str)
        (void)json_push_kv_str(&input, extra_key, extra_str);
    sl_call(zcl_native_handle_store_list_product, &input, reply);
    json_free(&input);
}

/* Rows the 2026-10-12 rename stored with the engine/ prefix are served back
 * as the real IANA type. */
static int t_legacy_blob_content_type(void)
{
    int failures = 0;
    char dir[256], db_path[512];
    struct node_db ndb;
    struct db_store_blob got;
    uint8_t h[STORE_BLOB_HASH_LEN];
    static const uint8_t data[] = "legacy-ctype";

    SL_CHECK("legacy ctype: fixture datadir",
             sl_mk_datadir(dir, sizeof(dir), "legacyct"));
    snprintf(db_path, sizeof(db_path), "%s/node.db", dir);
    memset(&got, 0, sizeof(got));
    if (node_db_open_runtime(&ndb, db_path, "test.store_listing")) {
        bool ok = db_store_blob_put(&ndb, data, sizeof(data),
                                    "engine/application/octet-stream", NULL, h) &&
                  db_store_blob_find(&ndb, h, &got);
        SL_CHECK("legacy ctype: engine/application row served as real type",
                 ok && strcmp(got.content_type,
                              "application/octet-stream") == 0);
        db_store_blob_free(&got);
        node_db_close(&ndb);
    } else {
        SL_CHECK("legacy ctype: node.db opens", false);
    }
    test_rm_rf(dir);
    return failures;
}

/* ── (1) list a product with a file, and see it on /store ─────────── */

static int t_list_and_serve(void)
{
    int failures = 0;
    char dir[256];
    SL_CHECK("fixture datadir", sl_mk_datadir(dir, sizeof(dir), "serve"));

    char file[512];
    snprintf(file, sizeof(file), "%s/guide.bin", dir);
    SL_CHECK("fixture payload file",
             sl_write_file(file, SL_FILE, sizeof(SL_FILE)));

    struct json_value input;
    struct zcl_command_reply reply;
    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "name", "Field Guide");
    (void)json_push_kv_str(&input, "description", "A short field guide.");
    (void)json_push_kv_str(&input, "token_id", "guide");   /* lowercase in */
    (void)json_push_kv_real(&input, "price_zcl", 0.25);
    (void)json_push_kv_int(&input, "tokens_per_purchase", 2);
    (void)json_push_kv_str(&input, "content_path", file);
    (void)json_push_kv_str(&input, "content_type", "application/octet-stream");
    (void)json_push_kv_str(&input, "content_filename", "guide.bin");
    sl_call(zcl_native_handle_store_list_product, &input, &reply);
    json_free(&input);

    SL_CHECK("list-product: exit OK", reply.exit_code == ZCL_COMMAND_EXIT_OK);
    SL_CHECK("list-product: reports a mutation", reply.error.mutated);
    int64_t product_id = json_get_int(json_get(&reply.data, "id"));
    SL_CHECK("list-product: assigned a product id", product_id > 0);
    SL_CHECK("list-product: token_id upcased",
             strcmp(sl_str(&reply, "token_id"), "GUIDE") == 0);
    SL_CHECK("list-product: price converted to zatoshi",
             json_get_int(json_get(&reply.data, "price_zatoshi")) == 25000000);
    SL_CHECK("list-product: tokens_per_purchase echoed from the row",
             json_get_int(json_get(&reply.data,
                                   "tokens_per_purchase")) == 2);
    SL_CHECK("list-product: has_content",
             json_get_bool(json_get(&reply.data, "has_content")));
    SL_CHECK("list-product: content_bytes is the real file size",
             json_get_int(json_get(&reply.data, "content_bytes")) ==
                 (int64_t)sizeof(SL_FILE));

    /* The content hash must be SHA3-256 of the FILE BYTES. Hash the payload
     * independently here; a hash of the path or of "path:size" cannot match. */
    uint8_t want[32];
    zcl_sha3_256(SL_FILE, sizeof(SL_FILE), want);
    char want_hex[65];
    for (int i = 0; i < 32; i++)
        snprintf(want_hex + i * 2, 3, "%02x", want[i]);
    SL_CHECK("list-product: content_hash is SHA3-256 of the file bytes",
             strcmp(sl_str(&reply, "content_hash"), want_hex) == 0);
    zcl_command_reply_free(&reply);

    /* THE no-restart assertion: the same process, no reboot, no
     * store_ensure_schema seeding — just the storefront's own request path. */
    uint8_t page[65536];
    size_t n = store_handle_request("GET", "/store", NULL, 0, page,
                                    sizeof(page), dir);
    page[n < sizeof(page) ? n : sizeof(page) - 1] = '\0';
    SL_CHECK("store surface: serves a page", n > 0);
    SL_CHECK("store surface: the listed product is visible with no restart",
             strstr((char *)page, "Field Guide") != NULL);
    /* store_ensure_schema seeds three demo products only into an EMPTY
     * products table; the listing must have pre-empted that. */
    SL_CHECK("store surface: demo seed did not run over the listing",
             strstr((char *)page, "ZCL23 Access Token") == NULL);

    /* The payload the storefront would deliver, resolved the way the gated
     * download does: token -> product -> blob. */
    char db_path[512];
    snprintf(db_path, sizeof(db_path), "%s/node.db", dir);
    struct node_db ndb;
    bool opened = node_db_open_runtime(&ndb, db_path, "test.store_listing");
    SL_CHECK("blob check: reopened node.db", opened);
    if (opened) {
        struct db_store_product byname;
        bool found = db_store_product_find_by_token(&ndb, "GUIDE", &byname);
        SL_CHECK("blob check: token resolves to the product", found);
        SL_CHECK("blob check: product carries content", found &&
                 byname.has_content);
        struct db_store_blob blob;
        memset(&blob, 0, sizeof(blob));
        bool got = found && byname.has_content &&
                   db_store_blob_find(&ndb, byname.content_hash, &blob);
        SL_CHECK("blob check: blob loads under its content hash", got);
        SL_CHECK("blob check: stored bytes are byte-exact",
                 got && blob.data_len == sizeof(SL_FILE) &&
                 memcmp(blob.data, SL_FILE, sizeof(SL_FILE)) == 0);
        SL_CHECK("blob check: filename round-tripped",
                 got && strcmp(blob.filename, "guide.bin") == 0);
        db_store_blob_free(&blob);
        node_db_close(&ndb);
    }

    /* app.store.products reads the same row back. */
    struct json_value pin;
    struct zcl_command_reply preply;
    sl_input_open(&pin, dir);
    sl_call(zcl_native_handle_store_products, &pin, &preply);
    json_free(&pin);
    SL_CHECK("products: exit OK", preply.exit_code == ZCL_COMMAND_EXIT_OK);
    SL_CHECK("products: exactly the one listed product",
             json_get_int(json_get(&preply.data, "returned")) == 1);
    const struct json_value *arr = json_get(&preply.data, "products");
    const struct json_value *first = arr ? json_at(arr, 0) : NULL;
    SL_CHECK("products: name matches",
             first && json_get_str(json_get(first, "name")) &&
             strcmp(json_get_str(json_get(first, "name")),
                    "Field Guide") == 0);
    SL_CHECK("products: reports the attached payload",
             first && json_get_bool(json_get(first, "has_content")));
    zcl_command_reply_free(&preply);

    test_rm_rf(dir);
    return failures;
}

/* ── (1b) catalog and product detail name token_id and content hash ─
 *
 * A remote buyer must discover both without an out-of-band copy. The
 * catalog used to render token_id only as the word "tokens" in prose;
 * content_hash used to appear only on the too-large-to-inline page. */

static int t_storefront_identity(void)
{
    int failures = 0;
    char dir[256];
    SL_CHECK("identity fixture datadir", sl_mk_datadir(dir, sizeof(dir),
                                                       "identity"));

    char file[512];
    snprintf(file, sizeof(file), "%s/guide.bin", dir);
    SL_CHECK("identity payload file",
             sl_write_file(file, SL_FILE, sizeof(SL_FILE)));

    struct json_value input;
    struct zcl_command_reply reply;
    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "name", "Field Guide");
    (void)json_push_kv_str(&input, "token_id", "guide");
    (void)json_push_kv_real(&input, "price_zcl", 0.25);
    (void)json_push_kv_str(&input, "content_path", file);
    sl_call(zcl_native_handle_store_list_product, &input, &reply);
    json_free(&input);

    SL_CHECK("identity: list-product OK",
             reply.exit_code == ZCL_COMMAND_EXIT_OK);
    int64_t product_id = json_get_int(json_get(&reply.data, "id"));
    SL_CHECK("identity: assigned a product id", product_id > 0);
    zcl_command_reply_free(&reply);

    uint8_t want[32];
    zcl_sha3_256(SL_FILE, sizeof(SL_FILE), want);
    char want_hex[65];
    for (int i = 0; i < 32; i++)
        snprintf(want_hex + i * 2, 3, "%02x", want[i]);

    uint8_t page[65536];
    size_t n = store_handle_request("GET", "/store", NULL, 0, page,
                                    sizeof(page), dir);
    page[n < sizeof(page) ? n : sizeof(page) - 1] = '\0';
    SL_CHECK("identity catalog: token_id is machine-readable",
             strstr((char *)page, "class='token-id'>GUIDE") != NULL);

    char show_path[64];
    snprintf(show_path, sizeof(show_path), "/store/products/%lld",
             (long long)product_id);
    n = store_handle_request("GET", show_path, NULL, 0, page,
                             sizeof(page), dir);
    page[n < sizeof(page) ? n : sizeof(page) - 1] = '\0';
    SL_CHECK("identity detail: serves a page", n > 0);
    SL_CHECK("identity detail: token_id is machine-readable",
             strstr((char *)page, "class='token-id'>GUIDE") != NULL);
    SL_CHECK("identity detail: data-token-id names the access token",
             strstr((char *)page, "data-token-id='GUIDE'") != NULL);
    SL_CHECK("identity detail: content_hash is SHA3-256 of the file bytes",
             strstr((char *)page, want_hex) != NULL);
    SL_CHECK("identity detail: data-content-hash carries the same digest",
             strstr((char *)page, "data-content-hash='") != NULL &&
             strstr((char *)page, want_hex) != NULL);

    test_rm_rf(dir);
    return failures;
}

/* ── (1c) GET-only JSON catalog names the same identity ─────────────
 *
 * Onion fetch is GET-only. A remote buyer that cannot POST still has to
 * discover token_id and the payload SHA3-256 from the store itself. */
static const char *sl_http_body(char *page)
{
    char *p = strstr(page, "\r\n\r\n");
    return p ? p + 4 : page;
}

static int t_storefront_json(void)
{
    int failures = 0;
    char dir[256];
    SL_CHECK("json identity fixture datadir",
             sl_mk_datadir(dir, sizeof(dir), "identity-json"));

    char file[512];
    snprintf(file, sizeof(file), "%s/guide.bin", dir);
    SL_CHECK("json identity payload file",
             sl_write_file(file, SL_FILE, sizeof(SL_FILE)));

    struct json_value input;
    struct zcl_command_reply reply;
    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "name", "Field Guide");
    (void)json_push_kv_str(&input, "token_id", "guide");
    (void)json_push_kv_real(&input, "price_zcl", 0.25);
    (void)json_push_kv_str(&input, "content_path", file);
    sl_call(zcl_native_handle_store_list_product, &input, &reply);
    json_free(&input);

    SL_CHECK("json identity: list-product OK",
             reply.exit_code == ZCL_COMMAND_EXIT_OK);
    int64_t product_id = json_get_int(json_get(&reply.data, "id"));
    SL_CHECK("json identity: assigned a product id", product_id > 0);
    zcl_command_reply_free(&reply);

    uint8_t want[32];
    zcl_sha3_256(SL_FILE, sizeof(SL_FILE), want);
    char want_hex[65];
    for (int i = 0; i < 32; i++)
        snprintf(want_hex + i * 2, 3, "%02x", want[i]);

    uint8_t page[65536];
    size_t n = store_handle_request("GET", "/store.json", NULL, 0, page,
                                    sizeof(page), dir);
    page[n < sizeof(page) ? n : sizeof(page) - 1] = '\0';
    SL_CHECK("json catalog: Content-Type is JSON",
             strstr((char *)page, "Content-Type: application/json") != NULL);

    struct json_value cat;
    json_init(&cat);
    SL_CHECK("json catalog: body parses with identity",
             json_read(&cat, sl_http_body((char *)page),
                       strlen(sl_http_body((char *)page))) &&
             strstr(sl_http_body((char *)page), "\"token_id\":\"GUIDE\"") &&
             strstr(sl_http_body((char *)page), want_hex) != NULL);
    json_free(&cat);

    char show_path[80];
    snprintf(show_path, sizeof(show_path), "/store/products/%lld.json",
             (long long)product_id);
    n = store_handle_request("GET", show_path, NULL, 0, page,
                             sizeof(page), dir);
    page[n < sizeof(page) ? n : sizeof(page) - 1] = '\0';
    SL_CHECK("json detail: Content-Type is JSON",
             strstr((char *)page, "Content-Type: application/json") != NULL);

    struct json_value detail;
    json_init(&detail);
    SL_CHECK("json detail: body parses with identity",
             json_read(&detail, sl_http_body((char *)page),
                       strlen(sl_http_body((char *)page))) &&
             strcmp(json_get_str(json_get(&detail, "token_id")),
                    "GUIDE") == 0 &&
             strcmp(json_get_str(json_get(&detail, "content_hash")),
                    want_hex) == 0 &&
             json_get_bool(json_get(&detail, "has_content")));
    json_free(&detail);

    n = store_handle_request("GET", "/store/products/99999.json", NULL, 0,
                             page, sizeof(page), dir);
    page[n < sizeof(page) ? n : sizeof(page) - 1] = '\0';
    SL_CHECK("json missing: 404 not_found",
             strstr((char *)page, "404 Not Found") != NULL &&
             strstr((char *)page, "not_found") != NULL);

    test_rm_rf(dir);
    return failures;
}

/* ── (2) refusals write nothing ───────────────────────────────────── */

static int t_refusals(void)
{
    int failures = 0;
    char dir[256];
    SL_CHECK("refusal fixture datadir",
             sl_mk_datadir(dir, sizeof(dir), "refuse"));

    struct zcl_command_reply reply;

    /* Seed one real product so the duplicate case has something to collide
     * with (and so the count baseline is non-zero). */
    sl_list_product(dir, "First", "DUPE", 0.5, NULL, NULL, &reply);
    SL_CHECK("refusal fixture: seed listing succeeded",
             reply.exit_code == ZCL_COMMAND_EXIT_OK);
    zcl_command_reply_free(&reply);
    int baseline = sl_product_count(dir);
    SL_CHECK("refusal fixture: one product on record", baseline == 1);

    /* duplicate token id */
    sl_list_product(dir, "Second", "dupe", 1.0, NULL, NULL, &reply);
    SL_CHECK("duplicate token: refused",
             reply.exit_code != ZCL_COMMAND_EXIT_OK);
    SL_CHECK("duplicate token: typed DUPLICATE_TOKEN_ID",
             strcmp(reply.error.code, "DUPLICATE_TOKEN_ID") == 0);
    SL_CHECK("duplicate token: names the colliding product",
             strstr(reply.error.evidence, "DUPE") != NULL);
    zcl_command_reply_free(&reply);
    SL_CHECK("duplicate token: wrote nothing",
             sl_product_count(dir) == baseline);

    /* unreadable content_path */
    char missing[512];
    snprintf(missing, sizeof(missing), "%s/not-here.bin", dir);
    sl_list_product(dir, "Ghost", "GHOST", 0.5, "content_path", missing,
                    &reply);
    SL_CHECK("unreadable content: refused",
             reply.exit_code != ZCL_COMMAND_EXIT_OK);
    SL_CHECK("unreadable content: typed CONTENT_UNREADABLE",
             strcmp(reply.error.code, "CONTENT_UNREADABLE") == 0);
    zcl_command_reply_free(&reply);
    SL_CHECK("unreadable content: wrote nothing",
             sl_product_count(dir) == baseline);

    /* empty file */
    char empty[512];
    snprintf(empty, sizeof(empty), "%s/empty.bin", dir);
    SL_CHECK("empty-file fixture", sl_write_file(empty, NULL, 0));
    sl_list_product(dir, "Nothing", "EMPTYP", 0.5, "content_path", empty,
                    &reply);
    SL_CHECK("empty content: typed CONTENT_EMPTY",
             strcmp(reply.error.code, "CONTENT_EMPTY") == 0);
    zcl_command_reply_free(&reply);

    /* over the inline-serve cap */
    char big_path[512];
    snprintf(big_path, sizeof(big_path), "%s/big.bin", dir);
    size_t big_len = (size_t)STORE_BLOB_INLINE_MAX + 1;
    uint8_t *big = malloc(big_len);
    SL_CHECK("oversize fixture: alloc", big != NULL);
    if (big) {
        memset(big, 'x', big_len);
        SL_CHECK("oversize fixture: written",
                 sl_write_file(big_path, big, big_len));
        free(big);
        sl_list_product(dir, "Too Big", "TOOBIG", 0.5, "content_path",
                        big_path, &reply);
        SL_CHECK("oversize content: typed CONTENT_TOO_LARGE",
                 strcmp(reply.error.code, "CONTENT_TOO_LARGE") == 0);
        zcl_command_reply_free(&reply);
    }
    SL_CHECK("content refusals: still wrote nothing",
             sl_product_count(dir) == baseline);

    test_rm_rf(dir);
    return failures;
}

/* ── (3) typed input errors ───────────────────────────────────────── */

static int t_input_errors(void)
{
    int failures = 0;
    char dir[256];
    SL_CHECK("input-error fixture datadir",
             sl_mk_datadir(dir, sizeof(dir), "input"));

    struct json_value input;
    struct zcl_command_reply reply;

    /* no price at all */
    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "name", "Priceless");
    (void)json_push_kv_str(&input, "token_id", "NOPRICE");
    sl_call(zcl_native_handle_store_list_product, &input, &reply);
    json_free(&input);
    SL_CHECK("no price: typed MISSING_PRICE",
             strcmp(reply.error.code, "MISSING_PRICE") == 0);
    zcl_command_reply_free(&reply);

    /* both units at once */
    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "name", "Two Units");
    (void)json_push_kv_str(&input, "token_id", "TWOUNIT");
    (void)json_push_kv_real(&input, "price_zcl", 0.5);
    (void)json_push_kv_int(&input, "price_zatoshi", 50000000);
    sl_call(zcl_native_handle_store_list_product, &input, &reply);
    json_free(&input);
    SL_CHECK("two price units: typed PRICE_CONFLICT",
             strcmp(reply.error.code, "PRICE_CONFLICT") == 0);
    zcl_command_reply_free(&reply);

    /* a price carrying a currency, i.e. the wrong unit spelled out */
    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "name", "Wrong Currency");
    (void)json_push_kv_str(&input, "token_id", "WRONGCUR");
    (void)json_push_kv_str(&input, "price_zcl", "0.5 BTC");
    sl_call(zcl_native_handle_store_list_product, &input, &reply);
    json_free(&input);
    SL_CHECK("currency suffix: typed BAD_PRICE",
             strcmp(reply.error.code, "BAD_PRICE") == 0);
    zcl_command_reply_free(&reply);

    /* zero / negative */
    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "name", "Free");
    (void)json_push_kv_str(&input, "token_id", "FREE");
    (void)json_push_kv_real(&input, "price_zcl", 0.0);
    sl_call(zcl_native_handle_store_list_product, &input, &reply);
    json_free(&input);
    SL_CHECK("zero price: typed PRICE_OUT_OF_RANGE",
             strcmp(reply.error.code, "PRICE_OUT_OF_RANGE") == 0);
    zcl_command_reply_free(&reply);

    /* missing name / token */
    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "token_id", "NONAME");
    (void)json_push_kv_real(&input, "price_zcl", 0.5);
    sl_call(zcl_native_handle_store_list_product, &input, &reply);
    json_free(&input);
    SL_CHECK("no name: typed MISSING_NAME",
             strcmp(reply.error.code, "MISSING_NAME") == 0);
    zcl_command_reply_free(&reply);

    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "name", "Tokenless");
    (void)json_push_kv_real(&input, "price_zcl", 0.5);
    sl_call(zcl_native_handle_store_list_product, &input, &reply);
    json_free(&input);
    SL_CHECK("no token_id: typed MISSING_TOKEN_ID",
             strcmp(reply.error.code, "MISSING_TOKEN_ID") == 0);
    zcl_command_reply_free(&reply);

    /* a token id that would not survive a /store/access query string */
    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "name", "Spacey");
    (void)json_push_kv_str(&input, "token_id", "BAD TOKEN&x");
    (void)json_push_kv_real(&input, "price_zcl", 0.5);
    sl_call(zcl_native_handle_store_list_product, &input, &reply);
    json_free(&input);
    SL_CHECK("bad token charset: typed BAD_TOKEN_ID",
             strcmp(reply.error.code, "BAD_TOKEN_ID") == 0);
    zcl_command_reply_free(&reply);

    /* tokens_per_purchase out of range */
    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "name", "Too Many");
    (void)json_push_kv_str(&input, "token_id", "TOOMANY");
    (void)json_push_kv_real(&input, "price_zcl", 0.5);
    (void)json_push_kv_int(&input, "tokens_per_purchase", 999999);
    sl_call(zcl_native_handle_store_list_product, &input, &reply);
    json_free(&input);
    SL_CHECK("tokens_per_purchase: typed BAD_TOKENS_PER_PURCHASE",
             strcmp(reply.error.code, "BAD_TOKENS_PER_PURCHASE") == 0);
    zcl_command_reply_free(&reply);

    SL_CHECK("input errors: nothing was written", sl_product_count(dir) == 0);

    /* price_zatoshi is the exact-unit path and must accept a whole number */
    sl_input_open(&input, dir);
    (void)json_push_kv_str(&input, "name", "Exact");
    (void)json_push_kv_str(&input, "token_id", "EXACT");
    (void)json_push_kv_int(&input, "price_zatoshi", 1234567);
    sl_call(zcl_native_handle_store_list_product, &input, &reply);
    json_free(&input);
    SL_CHECK("price_zatoshi: accepted",
             reply.exit_code == ZCL_COMMAND_EXIT_OK);
    SL_CHECK("price_zatoshi: stored verbatim",
             json_get_int(json_get(&reply.data, "price_zatoshi")) == 1234567);
    /* No description was supplied. db_store_product_validate used to reject
     * that as "contains non-printable characters" (an empty string is not
     * printable), which silently dropped products.json rows with no
     * description too — see the empty-string escape in store.c. */
    SL_CHECK("no description: a product lists without one",
             strcmp(sl_str(&reply, "description"), "") == 0);
    zcl_command_reply_free(&reply);

    test_rm_rf(dir);

    /* store not initialised: a directory with no node.db in it */
    char bare[256];
    test_make_tmpdir(bare, sizeof(bare), "store_listing", "bare");
    SL_CHECK("bare fixture: starts with no node.db", !sl_has_node_db(bare));
    sl_list_product(bare, "Orphan", "ORPHAN", 0.5, NULL, NULL, &reply);
    SL_CHECK("no node.db: typed STORE_NOT_INITIALISED",
             strcmp(reply.error.code, "STORE_NOT_INITIALISED") == 0);
    SL_CHECK("no node.db: BLOCKED, not a plain failure",
             reply.exit_code == ZCL_COMMAND_EXIT_BLOCKED);
    zcl_command_reply_free(&reply);
    SL_CHECK("no node.db: the command did not create one",
             !sl_has_node_db(bare));
    test_rm_rf(bare);

    /* no datadir at all */
    struct json_value nodd;
    json_init(&nodd);
    json_set_object(&nodd);
    (void)json_push_kv_str(&nodd, "name", "Nowhere");
    (void)json_push_kv_str(&nodd, "token_id", "NOWHERE");
    (void)json_push_kv_real(&nodd, "price_zcl", 0.5);
    sl_call(zcl_native_handle_store_list_product, &nodd, &reply);
    json_free(&nodd);
    /* zcl_native_command_datadir() is empty in the test process, so this is
     * the no-default branch; if a default were ever set, the command would
     * legitimately reach the DB instead. */
    SL_CHECK("no datadir: typed MISSING_DATADIR or a store-level refusal",
             strcmp(reply.error.code, "MISSING_DATADIR") == 0 ||
             strcmp(reply.error.code, "STORE_NOT_INITIALISED") == 0);
    zcl_command_reply_free(&reply);

    return failures;
}

/* ── (4) the products.json path still works ──────────────────────── */

static int t_json_path_still_works(void)
{
    int failures = 0;
    char dir[256];
    SL_CHECK("json fixture datadir", sl_mk_datadir(dir, sizeof(dir), "json"));

    char store_dir[512];
    snprintf(store_dir, sizeof(store_dir), "%s/store", dir);
    mkdir(store_dir, 0755);
    char json_path[600];
    snprintf(json_path, sizeof(json_path), "%s/products.json", store_dir);
    FILE *f = fopen(json_path, "w");
    SL_CHECK("json fixture: products.json created", f != NULL);
    if (f) {
        fprintf(f, "[{\"name\":\"Legacy JSON Product\","
                   "\"description\":\"Dropped in as a file\","
                   "\"price_zcl\":0.75,"
                   "\"token_id\":\"LEGACYJSON\","
                   "\"tokens_per_purchase\":4}]");
        fclose(f);
    }

    /* The loader fires on the first /store request against an empty products
     * table — unchanged by this lane. */
    uint8_t page[65536];
    size_t n = store_handle_request("GET", "/store", NULL, 0, page,
                                    sizeof(page), dir);
    page[n < sizeof(page) ? n : sizeof(page) - 1] = '\0';
    SL_CHECK("json path: product reaches the storefront",
             n > 0 && strstr((char *)page, "Legacy JSON Product") != NULL);

    /* And the typed read sees exactly the same record — one product shape,
     * two writers. */
    struct json_value pin;
    struct zcl_command_reply reply;
    sl_input_open(&pin, dir);
    sl_call(zcl_native_handle_store_products, &pin, &reply);
    json_free(&pin);
    SL_CHECK("json path: products read OK",
             reply.exit_code == ZCL_COMMAND_EXIT_OK);
    const struct json_value *arr = json_get(&reply.data, "products");
    const struct json_value *first = arr ? json_at(arr, 0) : NULL;
    SL_CHECK("json path: typed read reports the JSON-loaded product",
             first && json_get_str(json_get(first, "name")) &&
             strcmp(json_get_str(json_get(first, "name")),
                    "Legacy JSON Product") == 0);
    SL_CHECK("json path: token_id upcased by the same model hook",
             first && json_get_str(json_get(first, "token_id")) &&
             strcmp(json_get_str(json_get(first, "token_id")),
                    "LEGACYJSON") == 0);
    zcl_command_reply_free(&reply);

    /* The typed writer can then add to a JSON-seeded store. */
    struct zcl_command_reply add;
    sl_list_product(dir, "Added By Command", "ADDEDCMD", 0.1, NULL, NULL,
                    &add);
    SL_CHECK("json path: typed listing joins the JSON-seeded catalog",
             add.exit_code == ZCL_COMMAND_EXIT_OK);
    zcl_command_reply_free(&add);
    SL_CHECK("json path: both products on record", sl_product_count(dir) == 2);

    unlink(json_path);
    rmdir(store_dir);
    test_rm_rf(dir);
    return failures;
}


/* ── (5) the node-side listing surface ────────────────────────────────
 *
 * A booted node holds a single-owner lease on node.db, so the merchant CLI
 * cannot open it and `app.store.list-product` proxies storesell_list_product
 * into the node instead. These cases exercise the in-node half by name: the
 * method is looked up in a real rpc_table built by the same registration
 * function boot_frontend_services.c calls, and invoked through the table's
 * function pointer — a renamed or unregistered method fails here, not in
 * production. No socket and no node: the method runs in-process against the
 * fixture datadir, which is exactly what it does inside a node. */

/* params for storesell_list_product: [ {product}, "<datadir>" ]. */
static void sl_sell_params(struct json_value *params, const char *datadir,
                           const char *name, const char *token,
                           double price_zcl)
{
    struct json_value product;
    json_init(&product);
    json_set_object(&product);
    (void)json_push_kv_str(&product, "name", name);
    (void)json_push_kv_str(&product, "token_id", token);
    (void)json_push_kv_real(&product, "price_zcl", price_zcl);

    struct json_value dd;
    json_init(&dd);
    json_set_str(&dd, datadir);

    json_init(params);
    json_set_array(params);
    (void)json_push_back(params, &product);
    (void)json_push_back(params, &dd);
    json_free(&product);
    json_free(&dd);
}

static const char *sl_res_str(const struct json_value *result, const char *key)
{
    const char *s = json_get_str(json_get(result, key));
    return s ? s : "";
}

static bool sl_res_ok(const struct json_value *result)
{
    const struct json_value *v = json_get(result, "ok");
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static int t_node_side_rpc(void)
{
    int failures = 0;
    char dir[256];
    SL_CHECK("node rpc: fixture datadir", sl_mk_datadir(dir, sizeof(dir),
                                                        "nodeside"));

    struct rpc_table table;
    rpc_table_init(&table);
    register_store_sell_rpc_commands(&table);
    const struct rpc_command *cmd =
        rpc_table_find(&table, "storesell_list_product");
    SL_CHECK("node rpc: storesell_list_product is registered", cmd != NULL);
    if (!cmd) {
        test_rm_rf(dir);
        return failures;
    }
    rpc_store_sell_set_state(dir);

    /* (a) the listing a running node performs on the merchant's behalf */
    struct json_value params;
    sl_sell_params(&params, dir, "Node Side Guide", "nodeside", 0.25);

    struct json_value result;
    json_init(&result);
    SL_CHECK("node rpc: call answered", cmd->actor(&params, false, &result));
    SL_CHECK("node rpc: ok", sl_res_ok(&result));
    SL_CHECK("node rpc: reports the mutation",
             json_get_bool(json_get(&result, "mutated")));
    SL_CHECK("node rpc: token_id normalized exactly as the CLI route does",
             strcmp(sl_res_str(&result, "token_id"), "NODESIDE") == 0);
    SL_CHECK("node rpc: the product is on record", sl_product_count(dir) == 1);
    json_free(&result);

    /* (b) the SAME refusal wording the in-process route produces, carried as
     *     a successful call reporting a refusal — and nothing written. */
    json_init(&result);
    SL_CHECK("node rpc: duplicate call answered",
             cmd->actor(&params, false, &result));
    SL_CHECK("node rpc: duplicate token_id refused",
             strcmp(sl_res_str(&result, "code"), "DUPLICATE_TOKEN_ID") == 0);
    SL_CHECK("node rpc: a refusal is ok:false, not an RPC error",
             !sl_res_ok(&result));
    SL_CHECK("node rpc: refusal carries the typed exit code",
             json_get_int(json_get(&result, "exit")) ==
                 (int64_t)ZCL_COMMAND_EXIT_INVALID);
    SL_CHECK("node rpc: the refusal wrote nothing",
             sl_product_count(dir) == 1);
    json_free(&result);
    json_free(&params);

    /* (c) a node serves exactly one store: a call naming another datadir is
     *     refused rather than served this node's database. */
    char other[256];
    SL_CHECK("node rpc: second fixture datadir",
             sl_mk_datadir(other, sizeof(other), "nodeside-other"));
    sl_sell_params(&params, other, "Elsewhere", "elsewhere", 0.25);
    json_init(&result);
    SL_CHECK("node rpc: foreign datadir answered",
             cmd->actor(&params, false, &result));
    SL_CHECK("node rpc: foreign datadir refused",
             strcmp(sl_res_str(&result, "code"), "DATADIR_MISMATCH") == 0);
    SL_CHECK("node rpc: foreign datadir wrote nothing there",
             sl_product_count(other) == 0);
    SL_CHECK("node rpc: foreign datadir wrote nothing here",
             sl_product_count(dir) == 1);
    json_free(&result);
    json_free(&params);

    /* (d) a malformed call is refused by name, not crashed through. */
    json_init(&params);
    json_set_array(&params);
    json_init(&result);
    SL_CHECK("node rpc: empty params answered",
             cmd->actor(&params, false, &result));
    SL_CHECK("node rpc: empty params refused",
             strcmp(sl_res_str(&result, "code"), "INVALID_ARGS") == 0);
    json_free(&result);
    json_free(&params);

    rpc_store_sell_set_state("");
    test_rm_rf(other);
    test_rm_rf(dir);
    return failures;
}

/* ── (6) the CLI leaf never opens a database another process owns ────
 *
 * The lease probe is the whole repair: with no owner the leaf writes in
 * process (cases 1-4 above all rely on that), and with an owner it must NOT
 * open node.db. This pins the idle half; t_live_lease_lists_through_node
 * holds a real lease in a child and drives the shipped handler in the parent.
 */
static int t_idle_datadir_is_written_in_process(void)
{
    int failures = 0;
    char dir[256];
    SL_CHECK("lease: fixture datadir", sl_mk_datadir(dir, sizeof(dir),
                                                     "lease-idle"));
    char path[512];
    snprintf(path, sizeof(path), "%s/node.db", dir);
    SL_CHECK("lease: an idle fixture is unowned",
             node_db_owner_lease_probe(path) == NODE_DB_OWNER_LEASE_UNOWNED);

    struct zcl_command_reply reply;
    sl_list_product(dir, "Idle Datadir", "IDLE", 0.25, NULL, NULL, &reply);
    SL_CHECK("lease: an unowned datadir is still listed in-process",
             reply.exit_code == ZCL_COMMAND_EXIT_OK);
    zcl_command_reply_free(&reply);
    SL_CHECK("lease: the product is on record", sl_product_count(dir) == 1);

    test_rm_rf(dir);
    return failures;
}

/* ── (7) a LIVE owner lease is proxied, never STORE_NOT_INITIALISED ── */

static bool sl_touch(const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f)
        return false;
    int rc = fputc('R', f);
    return fclose(f) == 0 && rc != EOF;
}

static bool sl_wait_file(const char *path)
{
    for (int i = 0; i < 200; i++) {
        struct stat st;
        if (stat(path, &st) == 0 && st.st_size > 0)
            return true;
#if defined(_WIN32)
        Sleep(20);
#else
        struct timespec tick = { .tv_sec = 0, .tv_nsec = 20000000L };
        nanosleep(&tick, NULL); /* real-clock: bounded wait for a child process file, no timing asserted */
#endif
    }
    return false;
}

#ifdef ZCL_TESTING
/* Shape the HTTP client actually returns when the node cookie is missing.
 * Installing this hook is mandatory isolation: the unhooked client would
 * resolve this host's real node cookie. */
static char *sl_rpc_cookie_missing(const char *method, const char *params)
{
    (void)method;
    (void)params;
    const char *body =
        "{\"error\":{\"code\":-32603,\"message\":"
        "\"cannot read RPC auth cookie — is the node running and is the "
        "selected datadir correct?\"}}";
    size_t n = strlen(body);
    char *out = malloc(n + 1);
    if (!out)
        return NULL;
    memcpy(out, body, n + 1);
    return out;
}
#endif

#if defined(_WIN32)
static int sl_win_hold_lease_role(void)
{
    const char *path = getenv("ZCL_STORE_LISTING_CHILD_DB");
    const char *ready = getenv("ZCL_STORE_LISTING_READY");
    if (!path || !path[0] || !ready || !ready[0])
        return 1;
    struct node_db ndb = {0};
    if (!node_db_open(&ndb, path))
        return 2;
    if (!sl_touch(ready)) {
        node_db_close(&ndb);
        return 3;
    }
    for (;;)
        Sleep(250);
    return 0;
}

static void *sl_spawn_hold_lease(const char *dir, const char *path,
                                 const char *ready)
{
    char log_path[600];
    snprintf(log_path, sizeof(log_path), "%s/hold-lease.log", dir);
    if (_putenv_s("ZCL_STORE_LISTING_CHILD_DB", path) != 0)
        return NULL;
    if (_putenv_s("ZCL_STORE_LISTING_READY", ready) != 0)
        return NULL;
    return test_spawn_self_with_role("test_store_listing", "hold-lease",
                                     log_path);
}
#else
static void sl_posix_hold_lease(const char *db_path, const char *ready_path,
                                int wait_fd)
{
    struct node_db ndb = {0};
    if (!node_db_open(&ndb, db_path))
        _exit(2);
    if (!sl_touch(ready_path)) {
        node_db_close(&ndb);
        _exit(3);
    }
    char b = 0;
    if (read(wait_fd, &b, 1) != 1) {
        node_db_close(&ndb);
        _exit(4);
    }
    node_db_close(&ndb);
    _exit(0);
}
#endif

static int sl_assert_live_reply(const struct zcl_command_reply *reply,
                                bool *unreachable, bool *listed)
{
    int failures = 0;
    *unreachable = strcmp(reply->error.code, "STORE_NODE_UNREACHABLE") == 0;
    *listed = reply->exit_code == ZCL_COMMAND_EXIT_OK;
    SL_CHECK("live lease: not STORE_NOT_INITIALISED",
             strcmp(reply->error.code, "STORE_NOT_INITIALISED") != 0);
    SL_CHECK("live lease: listed through the node or named UNREACHABLE",
             *unreachable || *listed);
    if (*unreachable)
        SL_CHECK("live lease: UNREACHABLE is TRANSIENT",
                 reply->exit_code == ZCL_COMMAND_EXIT_TRANSIENT);
    else if (*listed)
        SL_CHECK("live lease: token_id normalized",
                 strcmp(sl_str(reply, "token_id"), "LIVELEASE") == 0);
    return failures;
}

static int t_live_lease_lists_through_node(void)
{
    int failures = 0;
    char dir[256];
    SL_CHECK("live lease: fixture datadir",
             sl_mk_datadir(dir, sizeof(dir), "lease-live"));
    char path[512], ready[512];
    snprintf(path, sizeof(path), "%s/node.db", dir);
    snprintf(ready, sizeof(ready), "%s/lease.ready", dir);

#ifdef ZCL_TESTING
    node_rpc_client_set_test_hook(sl_rpc_cookie_missing);
#endif

#if defined(_WIN32)
    void *hp = sl_spawn_hold_lease(dir, path, ready);
    SL_CHECK("live lease: child spawned", hp != NULL);
#else
    int done[2] = { -1, -1 };
    pid_t child = -1;
    bool piped = pipe(done) == 0;
    SL_CHECK("live lease: done pipe", piped);
    if (piped) {
        child = fork();
        if (child == 0) {
            close(done[1]);
            sl_posix_hold_lease(path, ready, done[0]);
        }
        close(done[0]);
        done[0] = -1;
    }
    SL_CHECK("live lease: fork", child > 0);
#endif

    SL_CHECK("live lease: child acquired the owner lock", sl_wait_file(ready));
    SL_CHECK("live lease: probe is LIVE",
             node_db_owner_lease_probe(path) == NODE_DB_OWNER_LEASE_LIVE);

    struct zcl_command_reply reply;
    sl_list_product(dir, "Live Lease", "LIVELEASE", 0.25, NULL, NULL, &reply);
    bool unreachable = false, listed = false;
    failures += sl_assert_live_reply(&reply, &unreachable, &listed);
    zcl_command_reply_free(&reply);

#if defined(_WIN32)
    if (hp) {
        test_self_child_kill(hp);
        (void)test_self_child_wait(hp);
    }
    _putenv_s("ZCL_STORE_LISTING_CHILD_DB", "");
    _putenv_s("ZCL_STORE_LISTING_READY", "");
#else
    if (child > 0 && done[1] >= 0) {
        char d = 'D';
         TEST_DISCARD(write(done[1], &d, 1));
        int status = 0;
        SL_CHECK("live lease: child released",
                 waitpid(child, &status, 0) == child && WIFEXITED(status) &&
                     WEXITSTATUS(status) == 0);
    }
    if (done[1] >= 0)
        close(done[1]);
#endif

#ifdef ZCL_TESTING
    node_rpc_client_set_test_hook(NULL);
#endif

    if (unreachable)
        SL_CHECK("live lease: wrote nothing while the node was down",
                 sl_product_count(dir) == 0);
    else if (listed)
        SL_CHECK("live lease: product is on record", sl_product_count(dir) == 1);

    test_rm_rf(dir);
    return failures;
}

static int t_store_loading_render(void)
{
    int failures = 0;
    char page[32768], safe_title[128];
    html_escape(safe_title, sizeof(safe_title), "<Guide> & \"tokens\"");
    int n = html_body_start(page, sizeof(page), safe_title);
    SL_CHECK("store chrome renders", n > 0);
    SL_CHECK("store title escapes markup",
             strstr(page, "<title>&lt;Guide&gt; &amp; &quot;tokens&quot;</title>") != NULL);
    SL_CHECK("store title has no raw markup", strstr(page, "<Guide>") == NULL);
    const char *links[] = { "href='/explorer'", "href='/zcode'", "href='/wiki/start'" };
    for (size_t i = 0; i < sizeof(links) / sizeof(links[0]); i++)
        SL_CHECK("store navigation", strstr(page, links[i]) != NULL);
    size_t len = explorer_view_tokens_loading((uint8_t *)page, sizeof(page));
    SL_CHECK("loading response fits", len < sizeof(page));
    SL_CHECK("loading hero", strstr(page, "class='hero'") != NULL);
    SL_CHECK("loading lead", strstr(page, "class='lead'") != NULL);
    SL_CHECK("loading theme", strstr(page, "color:var(--muted,#97a3b6)") != NULL);
    SL_CHECK("loading closes document", strstr(page, "</main><footer>") != NULL);
    for (size_t i = 0; i < sizeof(links) / sizeof(links[0]); i++)
        SL_CHECK("loading navigation", strstr(page, links[i]) != NULL);
    return failures;
}

int test_store_listing(void)
{
#if defined(_WIN32)
    const char *fork_role = getenv("ZCL_TEST_FORK_ROLE");
    if (fork_role && fork_role[0]) {
        if (strcmp(fork_role, "hold-lease") == 0)
            return sl_win_hold_lease_role();
        fprintf(stderr, "test_store_listing: unknown fork role '%s'\n",
                fork_role);
        return 1;
    }
#endif
    int failures = 0;
    printf("\n=== Store listing (typed merchant surface) ===\n");
    failures += t_store_loading_render();
    failures += t_list_and_serve();
    failures += t_legacy_blob_content_type();
    failures += t_storefront_identity();
    failures += t_storefront_json();
    failures += t_refusals();
    failures += t_input_errors();
    failures += t_json_path_still_works();
    failures += t_node_side_rpc();
    failures += t_idle_datadir_is_written_in_process();
    failures += t_live_lease_lists_through_node();
    printf("Store listing: %d failures\n", failures);
    return failures;
}
