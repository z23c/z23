/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bounded, local search over the installed or checkout wiki docs. */

#include "command/native_wiki_priv.h"
#include "json/json.h"
#include "retrieval/retrieval.h"
#include "util/safe_alloc.h"

#include <stdio.h>
#include <string.h>

/* The limits bound an on-demand index, not a persistent authority. */
enum {
    DS_FILES_MAX = 512,
    DS_DIRS_MAX = 128,
    DS_DEPTH_MAX = 12,
    DS_FILE_BYTES = 262144,
    DS_TOTAL_BYTES = 8388608,
    DS_PREFIX_COPIES = 12,
    DS_PREFIX_BYTES = DS_PREFIX_COPIES * (WK_REL_MAX + WK_TEXT_MAX + 4),
    DS_QUERY_MAX = 256,
    DS_HITS_MAX = 3,
    DS_PASSAGES_MAX = 8192,
};

struct ds_file {
    char rel[WK_REL_MAX + 1];
    char real[WK_PATH_MAX];
};

struct ds_pass { size_t file; size_t offset; };

struct ds_scan {
    struct wk_docs *docs;
    struct ds_file *files;
    char (*dirs)[WK_PATH_MAX];
    size_t files_n;
    size_t dirs_n;
    bool partial;
};

static bool ds_join(char *out, size_t cap, const char *parent, const char *name)
{
    int n = snprintf(out, cap, "%s%s%s", parent, parent[0] ? "/" : "", name);
    return n >= 0 && (size_t)n < cap;
}

static bool ds_seen_dir(const struct ds_scan *s, const char *real)
{
    for (size_t i = 0; i < s->dirs_n; i++)
        if (strcmp(s->dirs[i], real) == 0)
            return true;
    return false;
}

static bool ds_excluded(const struct ds_scan *s, const char *real)
{
    size_t n = strlen(s->docs->root);
    if (strncmp(real, s->docs->root, n) || real[n] != '/')
        return false;
    const char *p = real + n + 1;
    return (!strncmp(p, "archive", 7) && (p[7] == '\0' || p[7] == '/')) ||
           (!strncmp(p, "experiments", 11) && (p[11] == '\0' || p[11] == '/'));
}

static void ds_add_file(struct ds_scan *s, const char *rel)
{
    char real[WK_PATH_MAX];
    if (wk_resolve(s->docs, rel, real, sizeof(real)) != WK_OK || !wk_is_file(real)) {
        s->partial = true;
        return;
    }
    if (ds_excluded(s, real))
        return;
    for (size_t i = 0; i < s->files_n; i++)
        if (strcmp(s->files[i].real, real) == 0)
            return;
    if (s->files_n == DS_FILES_MAX) {
        s->partial = true;
        return;
    }
    snprintf(s->files[s->files_n].rel, sizeof(s->files[s->files_n].rel), "%s", rel);
    snprintf(s->files[s->files_n].real, sizeof(s->files[s->files_n].real), "%s", real);
    s->files_n++;
}

static void ds_walk(struct ds_scan *s, const char *rel, unsigned depth)
{
    char real[WK_PATH_MAX], entry[WK_REL_MAX + 1];
    struct wk_children kids = {0};
    if (wk_resolve(s->docs, rel, real, sizeof(real)) != WK_OK) {
        s->partial = true;
        return;
    }
    if (ds_excluded(s, real))
        return;
    if (ds_seen_dir(s, real))
        return;
    if (depth > DS_DEPTH_MAX || s->dirs_n == DS_DIRS_MAX) {
        s->partial = true;
        return;
    }
    snprintf(s->dirs[s->dirs_n++], WK_PATH_MAX, "%s", real);
    if (!ds_join(entry, sizeof(entry), rel, "README.md")) {
        s->partial = true;
        return;
    }
    ds_add_file(s, entry);
    enum wk_status st = wk_children_list(s->docs, real, &kids);
    if (st != WK_OK) {
        s->partial = true;
        wk_children_free(&kids);
        return;
    }
    for (size_t i = 0; i < kids.n; i++) {
        if (!rel[0] && kids.v[i].topic &&
            (!strcmp(kids.v[i].name, "archive") ||
             !strcmp(kids.v[i].name, "experiments")))
            continue;
        if (!ds_join(entry, sizeof(entry), rel, kids.v[i].name)) {
            s->partial = true;
            continue;
        }
        if (kids.v[i].topic)
            ds_walk(s, entry, depth + 1);
        else
            ds_add_file(s, entry);
    }
    wk_children_free(&kids);
}

static int ds_file_cmp(const void *a, const void *b)
{
    return strcmp(((const struct ds_file *)a)->rel, ((const struct ds_file *)b)->rel);
}

static bool ds_token(const char *token, void *context)
{
    (void)token;
    *(bool *)context = true;
    return true;
}

/* Every passage starts at a retrieval token boundary. Reuse that alignment
 * when cutting ASCII runs; bound UTF-8 adjustment even for invalid input. */
static bool ds_alnum(unsigned char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z');
}

static size_t ds_ascii_boundary(const char *body, size_t start, size_t pos,
                                size_t len, bool forward)
{
    size_t run = pos;
    while (run > start && ds_alnum((unsigned char)body[run - 1]))
        run--;
    size_t n = pos - run;
    size_t cut = run + (n / ZCL_RETRIEVAL_TOKEN_MAX) * ZCL_RETRIEVAL_TOKEN_MAX;
    if (forward && cut < pos) {
        size_t target = cut + ZCL_RETRIEVAL_TOKEN_MAX;
        cut = pos;
        while (cut < target && cut < len && ds_alnum((unsigned char)body[cut]))
            cut++;
    }
    return cut;
}

static size_t ds_boundary(const char *body, size_t start, size_t pos,
                          size_t len, bool forward)
{
    if (pos <= start || pos >= len)
        return pos;
    if (ds_alnum((unsigned char)body[pos]) &&
        ds_alnum((unsigned char)body[pos - 1]))
        return ds_ascii_boundary(body, start, pos, len, forward);
    for (size_t i = 0; i < 3 && pos > start && pos < len &&
         ((unsigned char)body[pos] & 0xc0) == 0x80; i++) {
        if (forward)
            pos++;
        else
            pos--;
    }
    return pos;
}

static size_t ds_end(const char *body, size_t start, size_t len)
{
    size_t end = start + 4096;
    return end >= len ? len : ds_boundary(body, start, end, len, false);
}

static size_t ds_advance(const char *body, size_t start, size_t end)
{
    size_t next = end - 512;
    if (next < start + 2048)
        next = start + 2048;
    return ds_boundary(body, start, next, end, true);
}

static bool ds_add_passages(struct ds_scan *s, struct zcl_retrieval *r,
                            struct ds_pass *passes, size_t *passages,
                            size_t file, const char *body, size_t got, char *buf)
{
    struct wk_meta meta;
    wk_meta_scan(body, got, &meta);
    size_t prefix = 0;
    for (size_t copy = 0; copy < DS_PREFIX_COPIES; copy++) {
        int n = snprintf(buf + prefix, DS_PREFIX_BYTES - prefix,
                         "%s %s\n", s->files[file].rel, meta.title);
        if (n < 0 || (size_t)n >= DS_PREFIX_BYTES - prefix)
            return false;
        prefix += (size_t)n;
    }
    size_t start = 0;
    do {
        if (*passages >= DS_PASSAGES_MAX) {
            s->partial = true;
            break;
        }
        /* Page metadata locates the introduction, not a short tail passage. */
        if (start > 0)
            prefix = 0;
        size_t end = ds_end(body, start, got);
        memcpy(buf + prefix, body + start, end - start);
        buf[prefix + end - start] = '\0';
        uint32_t id = zcl_retrieval_add(r, s->files[file].rel, buf);
        if (!id || id > DS_PASSAGES_MAX)
            return false;
        passes[id].file = file;
        passes[id].offset = start;
        (*passages)++;
        if (end == got)
            break;
        start = ds_advance(body, start, end);
    } while (start < got);
    return true;
}

static bool ds_index(struct ds_scan *s, struct zcl_retrieval *r, size_t *indexed,
                     struct ds_pass *passes)
{
    char *body = zcl_malloc(DS_FILE_BYTES + 4, "docs_search_body");
    char *buf = zcl_malloc(DS_FILE_BYTES + DS_PREFIX_BYTES + 4, "docs_search_text");
    size_t total = 0, passages = 0;
    if (!buf || !body) {
        free(buf); free(body);
        return false;
    }
    qsort(s->files, s->files_n, sizeof(*s->files), ds_file_cmp);
    for (size_t i = 0; i < s->files_n; i++) {
        size_t got = 0;
        int64_t size = 0;
        if (total >= DS_TOTAL_BYTES || passages >= DS_PASSAGES_MAX) {
            s->partial = true;
            break;
        }
        size_t want = DS_FILE_BYTES;
        if (want > DS_TOTAL_BYTES - total)
            want = DS_TOTAL_BYTES - total;
        if (!wk_read_at(s->files[i].real, 0, want, body, &got, &size)) {
            s->partial = true;
            continue;
        }
        if (got > want)
            got = want;
        if ((uint64_t)size > got)
            s->partial = true;
        total += got;
        char *nul = memchr(body, '\0', got);
        if (nul) {
            s->partial = true;
            got = (size_t)(nul - body);
        }
        body[got] = '\0';
        if (!ds_add_passages(s, r, passes, &passages, i, body, got, buf))
            goto fail;
        (*indexed)++;
    }
    free(buf); free(body);
    return true;
fail:
    free(buf); free(body);
    return false;
}

static bool ds_passage_summary(const char *real, size_t offset, struct wk_meta *meta)
{
    char passage[4096 + 4];
    size_t passage_len = 0;
    int64_t size = 0;
    struct wk_meta passage_meta;
    if (!wk_read_at(real, (int64_t)offset, 4096, passage, &passage_len, &size))
        return false;
    wk_meta_scan(passage, passage_len, &passage_meta);
    if (passage_meta.summary[0])
        snprintf(meta->summary, sizeof(meta->summary), "%s", passage_meta.summary);
    return true;
}

static bool ds_read_input(struct json_value *args, const char *path,
                          const char *docsdir, size_t offset)
{
    return json_push_kv_str(args, "page", path) &&
           json_push_kv_int(args, "offset", (int64_t)offset) &&
           json_push_kv_int(args, "bytes", 4096) &&
           (!docsdir || !docsdir[0] || json_push_kv_str(args, "docsdir", docsdir));
}

static bool ds_hit(struct json_value *arr, const struct wk_docs *docs, const char *path,
                   const char *docsdir, size_t offset)
{
    char real[WK_PATH_MAX], head[WK_HEAD_MAX + 1];
    struct wk_meta meta;
    struct json_value row, action, read_args;
    size_t len = 0;
    if (wk_resolve(docs, path, real, sizeof(real)) != WK_OK ||
        !wk_head(real, head, sizeof(head), &len))
        return false;
    wk_meta_scan(head, len, &meta);
    if (!ds_passage_summary(real, offset, &meta))
        return false;
    if (!meta.title[0])
        wk_plain(meta.title, sizeof(meta.title), path, strlen(path));
    json_init(&row); json_set_object(&row);
    json_init(&action); json_set_object(&action);
    json_init(&read_args); json_set_object(&read_args);
    bool ok = ds_read_input(&read_args, path, docsdir, offset) &&
              json_push_kv_str(&action, "command", "discover.read") &&
              json_push_kv(&action, "input", &read_args) &&
              json_push_kv_str(&row, "page", path) &&
              json_push_kv_str(&row, "title", meta.title) &&
              json_push_kv_str(&row, "summary", meta.summary) &&
              json_push_kv(&row, "read", &action) && json_push_back(arr, &row);
    json_free(&read_args); json_free(&action); json_free(&row);
    return ok;
}

static bool ds_next(struct zcl_command_reply *reply, const char *path,
                    const char *docsdir, size_t offset)
{
    struct json_value read_args;
    char wire[512];
    json_init(&read_args); json_set_object(&read_args);
    bool ok = ds_read_input(&read_args, path, docsdir, offset);
    size_t n = ok ? json_write(&read_args, wire, sizeof(wire)) : sizeof(wire);
    json_free(&read_args);
    return n < sizeof(wire) &&
           zcl_command_reply_add_next(reply, "discover.read", wire, "read the best matching page");
}

static bool ds_validate(const char *query, const char *docsdir,
                        struct zcl_command_reply *reply)
{
    bool token = false;
    if (!query || strlen(query) > DS_QUERY_MAX ||
        !zcl_retrieval_tokenize(query, ds_token, &token) || !token) {
        wk_fail(reply, "BAD_QUERY", "Enter a search query of at most 256 bytes containing an ASCII word or number, such as 'code'.", "query");
        return false;
    }
    if (docsdir && strlen(docsdir) > WK_REL_MAX) {
        wk_fail(reply, "BAD_DOCSDIR", "The documentation directory path is too long. Use --docsdir with a path of at most 512 bytes.", "docsdir");
        return false;
    }
    return true;
}

static bool ds_limits(struct json_value *data)
{
    return json_push_kv_int(data, "max_files", DS_FILES_MAX) &&
           json_push_kv_int(data, "max_dirs", DS_DIRS_MAX) &&
           json_push_kv_int(data, "max_depth", DS_DEPTH_MAX) &&
           json_push_kv_int(data, "max_file_bytes", DS_FILE_BYTES) &&
           json_push_kv_int(data, "max_total_bytes", DS_TOTAL_BYTES);
}

static bool ds_render(struct zcl_command_reply *reply, struct ds_scan *s,
                      struct zcl_retrieval *r, struct zcl_retrieval_hit *hits,
                      struct ds_pass *passes, size_t count, size_t indexed, const char *docsdir)
{
    struct json_value rows;
    json_init(&rows); json_set_array(&rows);
    bool ok = true;
    for (size_t i = 0; i < count; i++) {
        const char *path = zcl_retrieval_name(r, hits[i].doc);
        if (!path || !ds_hit(&rows, s->docs, path, docsdir, passes[hits[i].doc].offset)) {
            ok = false;
            break;
        }
    }
    bool next_unavailable = count > 0 &&
        !ds_next(reply, zcl_retrieval_name(r, hits[0].doc), docsdir,
                 passes[hits[0].doc].offset);
    ok = ok && json_push_kv_int(&reply->data, "count", (int64_t)count) &&
         json_push_kv_int(&reply->data, "indexed", (int64_t)indexed) &&
         json_push_kv_bool(&reply->data, "partial", s->partial) &&
         json_push_kv_bool(&reply->data, "next_unavailable", next_unavailable) &&
         json_push_kv_str(&reply->data, "scope", "wiki-visible Markdown; excludes archive and experiments") &&
         ds_limits(&reply->data) &&
         json_push_kv(&reply->data, "matches", &rows);
    json_free(&rows);
    return ok;
}

static size_t ds_unique_hits(struct zcl_retrieval_hit *hits, size_t count,
                             const struct ds_pass *passes)
{
    size_t unique = 0;
    for (size_t i = 0; i < count && unique < DS_HITS_MAX; i++) {
        bool seen = false;
        for (size_t j = 0; j < unique; j++)
            if (passes[hits[j].doc].file == passes[hits[i].doc].file)
                seen = true;
        if (!seen)
            hits[unique++] = hits[i];
    }
    return unique;
}

void zcl_native_handle_discover_docs(const struct zcl_command_request *request,
                                     struct zcl_command_reply *reply)
{
    const char *query = json_get_str(json_get(request->input, "query"));
    const char *docsdir = json_get_str(json_get(request->input, "docsdir"));
    struct wk_docs docs;
    struct ds_scan s = {0};
    struct zcl_retrieval *r = NULL;
    struct zcl_retrieval_hit *hits = NULL;
    struct ds_pass *passes = NULL;
    size_t count = 0, indexed = 0;
    bool ok = false;
    if (!ds_validate(query, docsdir, reply) || !wk_docs_open(request, &docs, reply))
        return;
    s.docs = &docs;
    s.files = zcl_calloc(DS_FILES_MAX, sizeof(*s.files), "docs_search_files");
    s.dirs = zcl_calloc(DS_DIRS_MAX, sizeof(*s.dirs), "docs_search_dirs");
    r = zcl_retrieval_create();
    hits = zcl_calloc(DS_PASSAGES_MAX, sizeof(*hits), "docs_search_hits");
    passes = zcl_calloc(DS_PASSAGES_MAX + 1, sizeof(*passes), "docs_search_passes");
    if (!s.files || !s.dirs || !r || !hits || !passes)
        goto done;
    ds_walk(&s, "", 0);
    if (!ds_index(&s, r, &indexed, passes) ||
        !zcl_retrieval_query_checked(r, query, hits, DS_PASSAGES_MAX, &count))
        goto done;
    if (!indexed) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "DOCS_UNREADABLE",
                               "search", false, false,
                               "no documentation pages could be indexed", "docsdir");
        ok = true;
        goto done;
    }
    size_t unique = ds_unique_hits(hits, count, passes);
    ok = ds_render(reply, &s, r, hits, passes, unique, indexed, docsdir);
done:
    if (!ok)
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "DOCS_SEARCH_FAILED",
                               "search", false, false,
                               "documentation search could not be completed", "query");
    zcl_retrieval_destroy(r);
    free(s.files); free(s.dirs); free(hits); free(passes);
}
