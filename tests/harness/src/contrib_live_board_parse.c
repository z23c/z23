/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: direct checks for live-board and offline contrib post lists. */
#include "command/native_contrib_next_priv.h"

#include <stdio.h>
#include <string.h>

#define LB_PIN "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define LB_OTHER "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
#define LB_NOW 1700000000LL

static void lb_hid(char *dst, int n)
{
    size_t i;
    for (i = 0; i < 64; i++) dst[i] = 'd';
    dst[62] = "0123456789abcdef"[(n >> 4) & 15];
    dst[63] = "0123456789abcdef"[n & 15];
    dst[64] = '\0';
}

static int lb_parse(const char *text, struct cn_post *posts, size_t *n,
                    int64_t *now, struct json_value *bodies)
{
    struct json_value doc;
    int ok;
    json_init(&doc);
    json_init(bodies);
    json_set_array(bodies);
    ok = json_read(&doc, text, strlen(text)) &&
         zcl_contrib_next_posts(&doc, posts, ZCL_CONTRIB_NEXT_POSTS_MAX, n, now,
                                bodies);
    if (!ok) json_free(bodies);
    json_free(&doc);
    return ok;
}

static int lb_kept(const struct cn_post *posts, size_t n, int64_t now,
                   const char *held)
{
    const char *card;
    if (n != 3 || now != LB_NOW) return 0;
    if (strcmp(posts[0].kind, "need") != 0) return 0;
    if (strcmp(posts[0].author, LB_PIN) != 0) return 0;
    if (strcmp(posts[1].kind, "claim") != 0) return 0;
    if (strcmp(posts[1].ref, held) != 0) return 0;
    if (strcmp(posts[1].author, LB_OTHER) != 0 || !posts[1].body) return 0;
    card = json_get_str(json_get(posts[1].body, "card_id"));
    if (!card || strcmp(card, "card-held") != 0) return 0;
    if (strcmp(posts[2].kind, "need") != 0 || !posts[2].body) return 0;
    card = json_get_str(json_get(posts[2].body, "card_id"));
    return card && strcmp(card, "card-good") == 0;
}

int contrib_live_board_direct(const char *text, const char *held)
{
    struct json_value doc, bodies;
    struct cn_post posts[ZCL_CONTRIB_NEXT_POSTS_MAX];
    size_t n = 0;
    int64_t now = -1;
    int ok;
#ifdef ZCL_TESTING
    size_t before = json_test_live_blocks();
#endif
    json_init(&doc);
    json_init(&bodies);
    json_set_array(&bodies);
    ok = text && json_read(&doc, text, strlen(text));
    if (ok)
        ok = zcl_contrib_next_posts(&doc, posts, ZCL_CONTRIB_NEXT_POSTS_MAX, &n,
                                    &now, &bodies);
    if (ok) ok = lb_kept(posts, n, now, held);
    json_free(&bodies);
    json_free(&doc);
#ifdef ZCL_TESTING
    if (ok && json_test_live_blocks() != before) return 0;
#endif
    return ok;
}

static int lb_reject(const char *text, struct cn_post *posts)
{
    struct json_value bodies;
    size_t n = 0;
    int64_t now = 0;
    return !lb_parse(text, posts, &n, &now, &bodies);
}

int contrib_live_board_offline(void)
{
    struct json_value bodies;
    struct cn_post posts[4];
    char note[65], need[65], text[700];
    size_t n = 0;
    int64_t now = 0;
    int nprint;
    lb_hid(note, 11);
    lb_hid(need, 12);
    nprint = snprintf(text, sizeof text,
                      "{\"now\":5,\"posts\":[{\"id\":\"%s\",\"kind\":\"note\","
                      "\"author_pubkey\":\"%s\",\"created_at\":1,\"body\":{}}]}",
                      note, LB_PIN);
    if (nprint <= 0 || (size_t)nprint >= sizeof text) return 0;
    if (!lb_reject(text, posts)) return 0;
    nprint = snprintf(text, sizeof text,
                      "{\"now\":5,\"posts\":[{\"id\":\"%s\",\"kind\":\"need\","
                      "\"author_pubkey\":\"%s\",\"created_at\":1,\"body\":{\"k\":1}}]}",
                      need, LB_PIN);
    if (nprint <= 0 || (size_t)nprint >= sizeof text) return 0;
    if (!lb_parse(text, posts, &n, &now, &bodies)) return 0;
    if (n != 1 || now != 5 || bodies.num_children != 0) {
        json_free(&bodies);
        return 0;
    }
    json_free(&bodies);
    if (!lb_reject("{\"posts\":[]}", posts)) return 0;
    if (!lb_reject("{\"now\":0,\"posts\":[]}", posts)) return 0;
    return lb_reject("{\"now\":-3,\"posts\":[]}", posts);
}
