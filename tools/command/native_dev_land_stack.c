/* purpose: identify landed stack tips and construct their bounded replay base. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "command/native_dev_land_internal.h"
#include "base/safe_alloc.h"
#include "json/json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { DL_STACK_STREAM = 65536, DL_STACK_CANDIDATES = DL_STACK_STREAM / 41,
       DL_STACK_LINE = 32768, DL_STACK_MAX = 32 };

struct dl_stack_ids {
    char ids[DL_STACK_CANDIDATES][80];
    bool landed[DL_STACK_CANDIDATES];
    size_t n;
    bool tip_landed;
};

static bool dl_stack_oid(const char *s)
{
    size_t n = s ? strlen(s) : 0;
    if (n != 40 && n != 64) return false;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') ||
              (s[i] >= 'a' && s[i] <= 'f'))) return false;
    return true;
}

static bool dl_stack_capture_oid(char *s, size_t cap)
{
    size_t n = strlen(s);
    if (!n || n + 1 >= cap || s[n - 1] != '\n') return false;
    s[n - 1] = '\0';
    return dl_stack_oid(s);
}

static bool dl_stack_candidates(dl_stack_git_fn run, void *ctx,
                                const char *mb, const char *tip,
                                struct dl_stack_ids *ids)
{
    char range[176], stream[DL_STACK_STREAM];
    const char *args[] = { "--no-replace-objects", "rev-list", "--no-merges",
                           "--topo-order", "--reverse", range, NULL };
    (void)snprintf(range, sizeof(range), "%s..%s", mb, tip);
    if (run(ctx, args, stream, sizeof(stream)) != 0) return false;
    size_t len = strlen(stream);
    if (len + 1 >= sizeof(stream) || (len && stream[len - 1] != '\n'))
        return false;
    for (char *p = stream; *p;) {
        char *end = strchr(p, '\n');
        if (!end) return false;
        *end = '\0';
        if (!dl_stack_oid(p) || ids->n == DL_STACK_CANDIDATES) return false;
        (void)snprintf(ids->ids[ids->n++], 80, "%s", p);
        p = end + 1;
    }
    return true;
}

static bool dl_stack_unique_keys(const struct json_value *doc)
{
    size_t tips = 0, states = 0;
    for (size_t i = 0; i < doc->num_children; i++) {
        if (!strcmp(doc->keys[i], "tip")) tips++;
        if (!strcmp(doc->keys[i], "state")) states++;
    }
    return tips == 1 && states == 1;
}

static bool dl_stack_state(const char *state)
{
    static const char *const states[] = {
        "queued", "inflight", "landed", "failed", "conflict", "fenced", "cancelled"
    };
    if (!state) return false;
    for (size_t i = 0; i < sizeof(states) / sizeof(states[0]); i++)
        if (!strcmp(state, states[i])) return true;
    return false;
}

static bool dl_stack_line(struct dl_stack_ids *ids, const char *tip,
                          const char *line, size_t len)
{
    struct json_value doc;
    json_init(&doc);
    bool ok = json_read(&doc, line, len) && doc.type == JSON_OBJ &&
              dl_stack_unique_keys(&doc);
    const char *state = json_get_str(json_get(&doc, "state"));
    const char *oid = json_get_str(json_get(&doc, "tip"));
    ok = ok && dl_stack_state(state) && dl_stack_oid(oid);
    if (ok && !strcmp(state, "landed")) {
        if (!strcmp(oid, tip)) ids->tip_landed = true;
        for (size_t i = 0; i < ids->n; i++)
            if (!strcmp(oid, ids->ids[i])) ids->landed[i] = true;
    }
    json_free(&doc);
    return ok;
}

static bool dl_stack_ledger(const char *dir, const char *tip,
                            struct dl_stack_ids *ids)
{
    char path[4096 + 32], line[DL_STACK_LINE];
    if (snprintf(path, sizeof(path), "%s/outcomes.jsonl", dir) >= (int)sizeof(path))
        return false;
    FILE *f = fopen(path, "r");
    if (!f) return false;
    bool ok = true;
    while (fgets(line, sizeof(line), f)) {
        size_t n = strlen(line);
        if (!n || n + 1 >= sizeof(line) || line[n - 1] != '\n' ||
            !dl_stack_line(ids, tip, line, n)) { ok = false; break; }
    }
    if (ferror(f)) ok = false;
    if (fclose(f) != 0) ok = false;
    return ok;
}

static bool dl_stack_collect(const struct dl_stack_ids *ids, char cuts[][80],
                             size_t max, size_t *n)
{
    for (size_t i = 0; i < ids->n; i++) {
        if (!ids->landed[i]) continue;
        if (*n >= max || *n >= DL_STACK_MAX) return false;
        (void)snprintf(cuts[(*n)++], 80, "%s", ids->ids[i]);
    }
    return true;
}

int dl_stack_cuts(dl_stack_git_fn run, void *ctx, const char *land_dir,
                  const char *mb, const char *tip, char cuts[][80],
                  size_t max, size_t *n);
int dl_stack_cuts(dl_stack_git_fn run, void *ctx, const char *land_dir,
                  const char *mb, const char *tip, char cuts[][80],
                  size_t max, size_t *n)
{
    *n = 0;
    if (!land_dir || !land_dir[0]) return 0;
    if (!run || !dl_stack_oid(mb) || !dl_stack_oid(tip)) return -1;
    struct dl_stack_ids *ids = zcl_calloc(1, sizeof(*ids), "dev.land.stack.ids");
    if (!ids) return -1;
    bool ok = dl_stack_candidates(run, ctx, mb, tip, ids) &&
              dl_stack_ledger(land_dir, tip, ids);
    if (ok && !ids->tip_landed) ok = dl_stack_collect(ids, cuts, max, n);
    free(ids);
    if (!ok) { *n = 0; return -1; }
    return *n ? 1 : 0;
}

static int dl_stack_fold(dl_stack_git_fn run, void *ctx, const char *current,
                         const char *cut, char tree[80])
{
    char mb[80], spec[96], attr[96], output[4096];
    const char *base_args[] = { "--no-replace-objects", "merge-base",
                                current, cut, NULL };
    if (run(ctx, base_args, mb, sizeof(mb)) != 0 ||
        !dl_stack_capture_oid(mb, sizeof(mb))) return -1;
    (void)snprintf(spec, sizeof(spec), "--merge-base=%s", mb);
    (void)snprintf(attr, sizeof(attr), "--attr-source=%s", current);
    const char *merge_args[] = { "--no-replace-objects", attr, "merge-tree",
        "--write-tree", "--no-messages", spec, current, cut, NULL };
    int rc = run(ctx, merge_args, output, sizeof(output));
    if (rc == 1) return 0;
    if (rc != 0 || !dl_stack_capture_oid(output, sizeof(output))) return -1;
    (void)snprintf(tree, 80, "%s", output);
    return 1;
}

int dl_stack_base(dl_stack_git_fn run, void *ctx, dl_stack_commit_fn commit,
                  void *commit_ctx, const char *mb, const dl_stack_oid_t cuts[],
                  size_t n, char base[80], char *why, size_t why_cap);
int dl_stack_base(dl_stack_git_fn run, void *ctx, dl_stack_commit_fn commit,
                  void *commit_ctx, const char *mb, const dl_stack_oid_t cuts[],
                  size_t n, char base[80], char *why, size_t why_cap)
{
    char current[80], tree[80];
    const char *parents[DL_STACK_MAX + 1];
    base[0] = '\0';
    if (!n || n > DL_STACK_MAX || !dl_stack_oid(mb)) return -1;
    (void)snprintf(current, sizeof(current), "%s", mb);
    for (size_t i = 0; i < n; i++) {
        int rc = dl_stack_fold(run, ctx, current, cuts[i], tree);
        if (rc != 1) {
            (void)snprintf(why, why_cap, "%s", rc == 0 ?
                           "stack fold conflicts" : "stack fold git failed");
            return rc;
        }
        const char *parent[] = { mb };
        if (i + 1 < n && !commit(commit_ctx, tree, parent, 1, current)) {
            (void)snprintf(why, why_cap, "%s", "stack intermediate commit failed");
            return -1;
        }
    }
    parents[0] = mb;
    for (size_t i = 0; i < n; i++) parents[i + 1] = cuts[i];
    if (!commit(commit_ctx, tree, parents, n + 1, base)) {
        (void)snprintf(why, why_cap, "%s", "stack base commit failed");
        return -1;
    }
    return 1;
}

bool dl_stack_write(void *ctx, const char *tree, const char *const *parents,
                    size_t count, char out[80]);
bool dl_stack_write(void *ctx, const char *tree, const char *const *parents,
                    size_t count, char out[80])
{
    struct dl_stack_writer *writer = ctx;
    const char *args[80];
    size_t n = 0;
    if (!writer || !writer->run || count > DL_STACK_MAX + 1) return false;
    args[n++] = "--no-replace-objects";
    if (writer->fixture_identity) {
        args[n++] = "-c"; args[n++] = "user.name=dev.land";
        args[n++] = "-c"; args[n++] = "user.email=dev.land@localhost";
    }
    args[n++] = "commit-tree";
    args[n++] = writer->sign ? "-S" : "--no-gpg-sign";
    args[n++] = tree;
    for (size_t i = 0; i < count; i++) {
        args[n++] = "-p"; args[n++] = parents[i];
    }
    args[n++] = "-m"; args[n++] = writer->message ? writer->message :
                                 "dev.land stack base (never published)";
    args[n] = NULL;
    return writer->run(writer->ctx, args, out, 80) == 0 &&
           dl_stack_capture_oid(out, 80);
}

int dl_stack_origin(dl_stack_git_fn run, void *ctx, const char *land_dir,
                    const char *mb, const char *tip, struct dl_stack_writer *writer,
                    char base[80], size_t *count, char *why, size_t why_cap);
int dl_stack_origin(dl_stack_git_fn run, void *ctx, const char *land_dir,
                    const char *mb, const char *tip, struct dl_stack_writer *writer,
                    char base[80], size_t *count, char *why, size_t why_cap)
{
    char cuts[DL_STACK_MAX][80];
    *count = 0;
    base[0] = '\0';
    int rc = dl_stack_cuts(run, ctx, land_dir, mb, tip, cuts, DL_STACK_MAX, count);
    if (rc < 0) {
        (void)snprintf(why, why_cap, "%s", "stack cut scan unavailable");
        return -1;
    }
    if (!rc) return 0;
    rc = dl_stack_base(run, ctx, dl_stack_write, writer, mb,
                       cuts, *count, base, why, why_cap);
    if (rc != 1) { *count = 0; base[0] = '\0'; }
    return rc;
}

size_t dl_stack_append(const char *base, long long count, char *out,
                       size_t cap, size_t size);
size_t dl_stack_append(const char *base, long long count, char *out,
                       size_t cap, size_t size)
{
    char member[160];
    if (!dl_stack_oid(base) || count < 1 || count > DL_STACK_MAX || size < 2)
        return size;
    int n = snprintf(member, sizeof(member),
                     ",\"stack_base\":\"%s\",\"stack_cuts\":%lld}\n",
                     base, count);
    if (n <= 0 || n >= (int)sizeof(member) || (size_t)n >= cap - (size - 2))
        return size;
    memcpy(out + size - 2, member, (size_t)n + 1);
    return size - 2 + (size_t)n;
}

bool dl_stack_status(struct json_value *obj, const char *base, long long count);
bool dl_stack_status(struct json_value *obj, const char *base, long long count)
{
    if (!dl_stack_oid(base) || count < 1 || count > DL_STACK_MAX) return true;
    return json_push_kv_str(obj, "stack_base", base) &&
           json_push_kv_int(obj, "stack_cuts", count);
}
