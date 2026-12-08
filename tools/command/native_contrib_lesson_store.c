/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: JSONL store of zcl_contrib_lesson_v1 and the Top-3 guardrail bridge. */
#include "command/native_contrib_lesson_store.h"
#include "json/json.h"
#include "platform/private_file.h"
#include "util/log_macros.h"
#include <stdio.h>
#include <string.h>
enum { LS_BAD = 0, LS_ABSENT = 1, LS_READY = 2, LS_LINE = 1024 };
static bool ls_fail(const char *msg){
    LOG_WARN("contrib.lesson_store", "%s", msg ? msg : "refused");
    return false;
}
static bool ls_area_char(char c){
    if (c >= 'a' && c <= 'z') return true;
    if (c >= '0' && c <= '9') return true;
    return c == '_' || c == '-' || c == '/';
}
static bool ls_area_arg(const char *area){
    size_t i = 0;
    if (!area || area[0] == '\0') return false;
    if (area[0] == '*' && area[1] == '\0') return true;
    while (area[i] != '\0') {
        if (!ls_area_char(area[i]) || i >= 47) return false;
        i++;
    }
    return true;
}
static bool ls_path_bytes(const char *path, size_t *len_out){
    size_t n = 0;
    if (!path || !len_out) return false;
    while (path[n] != '\0') {
        unsigned char c = (unsigned char)path[n];
        if (c < 0x20 || c > 0x7E || c == (unsigned char)'`' || n >= 511)
            return false;
        n++;
    }
    if (n == 0) return false;
    *len_out = n;
    return true;
}
static bool ls_path_shape(const char *path){
    size_t i, start = 0, len = 0;
    if (!ls_path_bytes(path, &len)) return false;
    for (i = 0; i <= len; i++) {
        char c = path[i];
        if (c != '/' && c != '\\' && c != '\0') continue;
        if (i - start == 2 && path[start] == '.' && path[start + 1] == '.')
            return false;
        if (c == '\0') return i > start;
        start = i + 1;
    }
    return false;
}
static bool ls_refuses_link(const char *path){
    struct platform_private_file file;
    if (platform_private_path_absent(path)) return false;
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(path, &file)) return true;
    platform_private_file_close(&file);
    return false;
}
static int ls_open_existing(const char *path, struct platform_private_file *file,
                            uint64_t *size){
    *size = 0;
    if (ls_refuses_link(path)) return LS_BAD;
    if (platform_private_path_absent(path)) return LS_ABSENT;
    platform_private_file_init(file);
    if (!platform_private_file_open_observation(path, file)) return LS_BAD;
    if (!platform_private_file_validate_owner_private(file)
        || !platform_private_file_size(file, size)
        || *size > (uint64_t)ZCL_CONTRIB_LESSON_STORE_MAX_RECORDS * 1024u) {
        platform_private_file_close(file);
        return LS_BAD;
    }
    return LS_READY;
}
static int ls_pull_line(struct platform_private_file *file, uint64_t size,
                        uint64_t *off, char *line, size_t cap, size_t *len){
    *len = 0;
    if (*off >= size) return 0;
    while (*off < size) {
        char ch = 0;
        if (!platform_private_file_read_at(file, &ch, 1, *off)) return -1;
        *off += 1;
        if (ch == '\n') return 1;
        if (ch == '\r') continue;
        if (*len + 1 >= cap) return -1;
        if ((unsigned char)ch < 0x20 || (unsigned char)ch > 0x7E || ch == '`')
            return -1;
        line[(*len)++] = ch;
    }
    return *len > 0 ? 1 : 0;
}
static bool ls_blank(const char *line, size_t len){
    size_t i;
    for (i = 0; i < len; i++)
        if (line[i] != ' ') return false;
    return true;
}
static bool ls_take_u32(const struct json_value *obj, const char *key,
                        uint32_t limit, uint32_t *out){
    const struct json_value *v = json_get(obj, key);
    int64_t n;
    if (!v || v->type != JSON_INT) return false;
    n = v->val.i;
    if (n < 0 || (uint64_t)n > (uint64_t)limit) return false;
    *out = (uint32_t)n;
    return true;
}
static bool ls_take_str(const struct json_value *obj, const char *key,
                        char *dst, size_t cap){
    const struct json_value *v = json_get(obj, key);
    const char *s = v ? json_get_str(v) : NULL;
    size_t n;
    if (!s) return false;
    n = strlen(s);
    if (n == 0 || n + 1 > cap) return false;
    memcpy(dst, s, n + 1);
    return true;
}
static bool ls_fill(const struct json_value *obj, struct zcl_contrib_lesson_v1 *out){
    uint32_t code = 0, mask = 0, hits = 0, bps = 0;
    const struct json_value *schema = json_get(obj, "schema");
    const char *s = schema ? json_get_str(schema) : NULL;
    if (!s || strcmp(s, ZCL_CONTRIB_LESSON_STORE_SCHEMA) != 0) return false;
    if (!ls_take_u32(obj, "code", (uint32_t)ZCL_LESSON_COUNT - 1u, &code))
        return false;
    if (!ls_take_u32(obj, "target_os_mask", ZCL_LESSON_OS_ALL, &mask) || mask == 0)
        return false;
    if (!ls_take_u32(obj, "hits_7d", UINT32_MAX, &hits)) return false;
    if (!ls_take_u32(obj, "prevented_est_bps", UINT16_MAX, &bps)) return false;
    memset(out, 0, sizeof *out);
    out->code = (enum zcl_contrib_lesson_code)code;
    out->target_os_mask = (uint8_t)mask;
    out->hits_7d = hits;
    out->prevented_est_bps = (uint16_t)bps;
    if (!ls_take_str(obj, "lesson_id", out->lesson_id, sizeof out->lesson_id))
        return false;
    if (!ls_take_str(obj, "area_prefix", out->area_prefix, sizeof out->area_prefix))
        return false;
    if (!ls_take_str(obj, "guardrail_ascii", out->guardrail_ascii,
                     sizeof out->guardrail_ascii))
        return false;
    return zcl_contrib_lesson_validate(out);
}
static bool ls_parse_lesson(const char *line, size_t len,
                            struct zcl_contrib_lesson_v1 *out){
    struct json_value root;
    bool ok;
    json_init(&root);
    if (!json_read(&root, line, len) || root.type != JSON_OBJ) {
        json_free(&root);
        return false;
    }
    ok = ls_fill(&root, out);
    json_free(&root);
    return ok;
}
static size_t ls_find(const struct zcl_contrib_lesson_v1 *rows, size_t n,
                      const struct zcl_contrib_lesson_v1 *lesson){
    size_t i;
    for (i = 0; i < n; i++)
        if (strcmp(rows[i].area_prefix, lesson->area_prefix) == 0
            && strcmp(rows[i].lesson_id, lesson->lesson_id) == 0)
            return i;
    return n;
}
static void ls_drop_front(struct zcl_contrib_lesson_v1 *rows, size_t *n){
    if (*n == 0) return;
    memmove(rows, rows + 1, (*n - 1) * sizeof *rows);
    *n -= 1;
}
static void ls_merge_load(struct zcl_contrib_lesson_v1 *rows, size_t *n,
                          size_t cap, const struct zcl_contrib_lesson_v1 *lesson){
    size_t at;
    if (cap == 0 || rows == NULL || lesson == NULL || n == NULL) return;
    at = ls_find(rows, *n, lesson);
    if (at < *n) {
        if (lesson->hits_7d >= rows[at].hits_7d) rows[at] = *lesson;
        return;
    }
    if (*n >= cap) ls_drop_front(rows, n);
    if (*n < cap) rows[(*n)++] = *lesson;
}
static bool ls_consume(struct platform_private_file *file, uint64_t size,
                       struct zcl_contrib_lesson_v1 *out, size_t cap, size_t *n){
    uint64_t off = 0;
    *n = 0;
    while (off < size) {
        char line[LS_LINE];
        size_t len = 0;
        struct zcl_contrib_lesson_v1 one;
        int rc = ls_pull_line(file, size, &off, line, sizeof line, &len);
        if (rc < 0) return false;
        if (rc == 0) return true;
        if (len == 0 || ls_blank(line, len)) continue;
        memset(&one, 0, sizeof one);
        if (!ls_parse_lesson(line, len, &one)) return false;
        ls_merge_load(out, n, cap, &one);
    }
    return true;
}
static void ls_merge_record(struct zcl_contrib_lesson_v1 *rows, size_t *n,
                            const struct zcl_contrib_lesson_v1 *lesson){
    size_t at = ls_find(rows, *n, lesson);
    struct zcl_contrib_lesson_v1 merged = *lesson;
    uint32_t add;
    uint64_t sum;
    if (at < *n) {
        add = lesson->hits_7d == 0 ? 1u : lesson->hits_7d;
        sum = (uint64_t)rows[at].hits_7d + add;
        if (sum > UINT32_MAX) sum = UINT32_MAX;
        merged.hits_7d = (uint32_t)sum;
        rows[at] = merged;
        return;
    }
    if (*n >= ZCL_CONTRIB_LESSON_STORE_MAX_RECORDS) ls_drop_front(rows, n);
    rows[(*n)++] = merged;
}
static bool ls_emit(const struct zcl_contrib_lesson_v1 *l, char *buf, size_t cap,
                    size_t *n){
    struct json_value obj;
    size_t w;
    bool ok = true;
    json_init(&obj);
    json_set_object(&obj);
    ok = ok && json_push_kv_str(&obj, "schema", ZCL_CONTRIB_LESSON_STORE_SCHEMA);
    ok = ok && json_push_kv_int(&obj, "code", (int64_t)l->code);
    ok = ok && json_push_kv_str(&obj, "lesson_id", l->lesson_id);
    ok = ok && json_push_kv_str(&obj, "area_prefix", l->area_prefix);
    ok = ok && json_push_kv_int(&obj, "target_os_mask", (int64_t)l->target_os_mask);
    ok = ok && json_push_kv_int(&obj, "hits_7d", (int64_t)l->hits_7d);
    ok = ok && json_push_kv_int(&obj, "prevented_est_bps", (int64_t)l->prevented_est_bps);
    ok = ok && json_push_kv_str(&obj, "guardrail_ascii", l->guardrail_ascii);
    w = ok ? json_write(&obj, buf, cap) : 0;
    json_free(&obj);
    if (!ok || w == 0 || w + 1 >= cap) return false;
    *n = w;
    return true;
}
static bool ls_write_rows(struct platform_private_file *file,
                          const struct zcl_contrib_lesson_v1 *rows, size_t n){
    uint64_t off = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        char line[LS_LINE];
        size_t ln = 0;
        if (!ls_emit(&rows[i], line, sizeof line - 1, &ln)) return false;
        line[ln] = '\n';
        if (!platform_private_file_write_at(file, line, ln + 1, off)) return false;
        off += (uint64_t)ln + 1u;
    }
    return platform_private_file_truncate(file, off);
}
static bool ls_leaf_of(const char *resolved, char *leaf, size_t cap){
    const char *s = resolved;
    const char *start = resolved;
    size_t n;
    if (!resolved || !leaf) return false;
    while (*s != '\0') {
        if (*s == '/' || *s == '\\') start = s + 1;
        s++;
    }
    n = strlen(start);
    if (n == 0 || n + 5 >= cap) return false;
    memcpy(leaf, start, n + 1);
    return true;
}
static bool ls_stage_replace(const char *parent, const char *leaf,
                             const struct zcl_contrib_lesson_v1 *rows, size_t n){
    char tmp[256];
    struct platform_private_staging st;
    int wrote = snprintf(tmp, sizeof tmp, "%s.tmp", leaf);
    bool ok;
    if (wrote < 0 || (size_t)wrote >= sizeof tmp) return false;
    platform_private_staging_init(&st);
    if (!platform_private_staging_create(&st, parent, tmp)) return false;
    ok = ls_write_rows(&st.file, rows, n) && platform_private_staging_replace(&st, leaf);
    if (!ok) (void)platform_private_staging_retire(&st);
    platform_private_staging_close(&st);
    return ok;
}
static bool ls_write_all(const char *path, const struct zcl_contrib_lesson_v1 *rows,
                         size_t n){
    char resolved[1024], parent[1024], leaf[240];
    if (ls_refuses_link(path)) return ls_fail("write refuses symlink");
    if (!platform_private_destination_resolve(path, resolved, sizeof resolved,
                                              parent, sizeof parent))
        return ls_fail("write resolve refused");
    if (ls_refuses_link(resolved) || !ls_leaf_of(resolved, leaf, sizeof leaf))
        return ls_fail("write leaf refused");
    if (!ls_stage_replace(parent, leaf, rows, n))
        return ls_fail("write replace refused");
    return true;
}
bool zcl_contrib_lesson_store_load(const char *path,
                                   struct zcl_contrib_lesson_v1 *out_lessons,
                                   size_t max_lessons, size_t *count_out){
    struct platform_private_file file;
    uint64_t size = 0;
    size_t cap, n = 0;
    int opened;
    if (count_out) *count_out = 0;
    if (!count_out || !ls_path_shape(path)) return ls_fail("load path refused");
    cap = max_lessons;
    if (cap > ZCL_CONTRIB_LESSON_STORE_MAX_RECORDS)
        cap = ZCL_CONTRIB_LESSON_STORE_MAX_RECORDS;
    if (cap > 0 && out_lessons == NULL) return ls_fail("load buffer refused");
    opened = ls_open_existing(path, &file, &size);
    if (opened == LS_BAD) return ls_fail("load open refused");
    if (opened == LS_ABSENT) return true;
    if (!ls_consume(&file, size, out_lessons, cap, &n)) {
        platform_private_file_close(&file);
        return ls_fail("load parse refused");
    }
    platform_private_file_close(&file);
    *count_out = n;
    return true;
}
bool zcl_contrib_lesson_store_record(const char *path,
                                     const struct zcl_contrib_lesson_v1 *lesson){
    struct zcl_contrib_lesson_v1 rows[ZCL_CONTRIB_LESSON_STORE_MAX_RECORDS];
    size_t n = 0;
    memset(rows, 0, sizeof rows);
    if (!ls_path_shape(path) || lesson == NULL || !zcl_contrib_lesson_validate(lesson))
        return ls_fail("record input refused");
    if (!platform_private_path_absent(path)
        && !zcl_contrib_lesson_store_load(path, rows,
                                          ZCL_CONTRIB_LESSON_STORE_MAX_RECORDS, &n))
        return false;
    ls_merge_record(rows, &n, lesson);
    return ls_write_all(path, rows, n);
}
static size_t ls_keep_area(struct zcl_contrib_lesson_v1 *rows, size_t n,
                           const char *area){
    size_t i, m = 0;
    for (i = 0; i < n; i++) {
        if (strcmp(rows[i].area_prefix, area) != 0) continue;
        if (m != i) rows[m] = rows[i];
        m++;
    }
    return m;
}
static bool ls_top3_format(struct zcl_contrib_lesson_v1 *rows, size_t n,
                           const char *area, char *out, size_t cap,
                           size_t *written_out){
    char block[541];
    size_t m = ls_keep_area(rows, n, area), wr = 0;
    bool win32 = strcmp(area, "win32-portability") == 0;
    if (m == 0) return true;
    if (!zcl_contrib_lesson_format_top3(rows, m, area, win32, block, sizeof block, &wr))
        return ls_fail("top3 format refused");
    if (wr + 1 > cap) return ls_fail("top3 buffer refused");
    memcpy(out, block, wr + 1);
    *written_out = wr;
    return true;
}
bool zcl_contrib_lesson_store_top3_for_area(const char *path, const char *area,
                                            int64_t now_unix, char *out_block,
                                            size_t out_cap, size_t *written_out){
    struct zcl_contrib_lesson_v1 rows[ZCL_CONTRIB_LESSON_STORE_MAX_RECORDS];
    size_t n = 0;
    (void)now_unix;
    if (written_out) *written_out = 0;
    if (out_block != NULL && out_cap > 0) out_block[0] = '\0';
    if (!written_out || out_block == NULL || out_cap == 0)
        return ls_fail("top3 buffer missing");
    if (!ls_area_arg(area) || !ls_path_shape(path))
        return ls_fail("top3 path refused");
    if (platform_private_path_absent(path)) return true;
    memset(rows, 0, sizeof rows);
    if (!zcl_contrib_lesson_store_load(path, rows,
                                       ZCL_CONTRIB_LESSON_STORE_MAX_RECORDS, &n))
        return false;
    return ls_top3_format(rows, n, area, out_block, out_cap, written_out);
}
