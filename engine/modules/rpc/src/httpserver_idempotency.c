/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Bounded process-local REST retry suppression. */
#include "httpserver_request.h"
#include "sha3/sha3.h"
#include "platform/time_compat.h"
#include "support/cleanse.h"
#include "util/safe_alloc.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define IDEM_SLOTS 64u
#define IDEM_BODY_MAX (64u * 1024u)
#define IDEM_TTL_MS 600000
#define IDEM_TEXT_MAX 128u

struct idem_entry {
    bool used;
    bool pending;
    bool replayable;
    size_t token;
    int64_t completed;
    unsigned char identity[32];
    unsigned char request[32];
    int status;
    size_t length;
    char status_text[IDEM_TEXT_MAX];
    char content_type[IDEM_TEXT_MAX];
    char body[IDEM_BODY_MAX];
};

static pthread_mutex_t idem_lock = PTHREAD_MUTEX_INITIALIZER;
static struct idem_entry idem_entries[IDEM_SLOTS];
static size_t idem_serial;

static void idem_bytes(struct sha3_256_ctx *hash, const void *data, size_t len)
{
    sha3_256_write(hash, (const unsigned char *)&len, sizeof(len));
    if (len)
        sha3_256_write(hash, data, len);
}

static void idem_text(struct sha3_256_ctx *hash, const char *text)
{
    idem_bytes(hash, text, text ? strlen(text) : 0);
}

static void idem_digest(const struct rpc_http_rest_request *req, const char *key,
                        unsigned char identity[32], unsigned char request[32])
{
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    idem_bytes(&hash, &req->principal, sizeof(req->principal));
    if (req->principal == RPC_REST_PRINCIPAL_PEERCRED)
        idem_bytes(&hash, &req->peer_uid, sizeof(req->peer_uid));
    idem_bytes(&hash, req->agent_id, sizeof(req->agent_id));
    idem_text(&hash, req->datadir);
    idem_text(&hash, req->method);
    idem_text(&hash, req->path);
    idem_text(&hash, key);
    sha3_256_finalize(&hash, identity);
    sha3_256_init(&hash);
    idem_bytes(&hash, &req->caps, sizeof(req->caps));
    idem_text(&hash, req->query);
    idem_text(&hash, req->content_type);
    idem_text(&hash, req->x_z23_title);
    idem_text(&hash, req->x_z23_card);
    idem_bytes(&hash, req->body, req->body_len);
    sha3_256_finalize(&hash, request);
    memory_cleanse(&hash, sizeof(hash));
}

static int idem_replay(const struct idem_entry *entry,
                        struct rpc_http_rest_response *resp)
{
    if (!entry->replayable)
        return 503;
    size_t status_len = strlen(entry->status_text) + 1;
    size_t type_len = strlen(entry->content_type) + 1;
    char *body = zcl_malloc(entry->length + 1 + status_len + type_len,
                            "rpc.rest.idempotency.replay");
    if (!body)
        return 503;
    memcpy(body, entry->body, entry->length);
    body[entry->length] = '\0';
    char *status = body + entry->length + 1;
    memcpy(status, entry->status_text, status_len);
    char *type = status + status_len;
    memcpy(type, entry->content_type, type_len);
    *resp = (struct rpc_http_rest_response){
        .status_code = entry->status, .status_text = status,
        .content_type = type, .body = body, .body_len = entry->length,
    };
    return 200;
}

static int idem_lookup(const unsigned char identity[32],
                        const unsigned char request[32], int64_t now,
                        struct rpc_http_rest_response *resp, size_t *slot)
{
    size_t available = IDEM_SLOTS;
    for (size_t i = 0; i < IDEM_SLOTS; i++) {
        struct idem_entry *entry = &idem_entries[i];
        /* An in-flight request never expires: it still owns execution. */
        if (entry->used && !entry->pending && now >= entry->completed &&
            now - entry->completed >= IDEM_TTL_MS)
            memory_cleanse(entry, sizeof(*entry));
        if (!entry->used) {
            available = i;
            continue;
        }
        if (memcmp(entry->identity, identity, 32) != 0)
            continue;
        if (memcmp(entry->request, request, 32) != 0)
            return 409;
        return entry->pending ? 503 : idem_replay(entry, resp);
    }
    if (available == IDEM_SLOTS || idem_serial >= SIZE_MAX / IDEM_SLOTS - 1)
        return 503;
    struct idem_entry *entry = &idem_entries[available];
    entry->used = true;
    entry->pending = true;
    entry->token = ++idem_serial * IDEM_SLOTS + available;
    memcpy(entry->identity, identity, 32);
    memcpy(entry->request, request, 32);
    *slot = entry->token;
    return 0;
}

int rpc_http_idempotency_begin(const struct rpc_http_rest_request *req,
    const char *key, struct rpc_http_rest_response *resp, size_t *slot)
{
    int64_t now = platform_time_monotonic_ms();
    if (!slot)
        return 503;
    *slot = SIZE_MAX;
    if (!req || !key || !*key || !resp ||
        (req->body_len && !req->body) || now < 0)
        return 503;
    unsigned char identity[32], request[32];
    idem_digest(req, key, identity, request);
    pthread_mutex_lock(&idem_lock);
    int result = idem_lookup(identity, request, now, resp, slot);
    pthread_mutex_unlock(&idem_lock);
    memory_cleanse(identity, sizeof(identity));
    memory_cleanse(request, sizeof(request));
    return result;
}

static void idem_store_response(struct idem_entry *entry,
                                const struct rpc_http_rest_response *resp)
{
    const char *type = resp->content_type ? resp->content_type :
                        "application/json; charset=utf-8";
    if (!resp->body || !resp->status_text || resp->body_len > IDEM_BODY_MAX ||
        strlen(resp->status_text) >= IDEM_TEXT_MAX || strlen(type) >= IDEM_TEXT_MAX)
        return;
    entry->status = resp->status_code;
    entry->length = resp->body_len;
    memcpy(entry->body, resp->body, resp->body_len);
    memcpy(entry->status_text, resp->status_text, strlen(resp->status_text) + 1);
    memcpy(entry->content_type, type, strlen(type) + 1);
    entry->replayable = true;
}

void rpc_http_idempotency_finish(size_t slot, const struct rpc_http_rest_response *resp)
{
    int64_t now = platform_time_monotonic_ms();
    bool timed = now >= 0;
    pthread_mutex_lock(&idem_lock);
    struct idem_entry *entry = &idem_entries[slot % IDEM_SLOTS];
    if (entry->used && entry->pending && entry->token == slot && timed) {
        entry->pending = false;
        entry->completed = now;
        if (resp)
            idem_store_response(entry, resp);
    }
    pthread_mutex_unlock(&idem_lock);
}

/* The HTTP owner calls this only after all request workers have joined. */
void rpc_http_idempotency_clear(void)
{
    pthread_mutex_lock(&idem_lock);
    memory_cleanse(idem_entries, sizeof(idem_entries));
    pthread_mutex_unlock(&idem_lock);
}
