/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcollab/zcollab.h"

#include <string.h>

static bool valid_key(const char *key)
{
    if (!key) return false;
    unsigned separators = 0;
    bool segment = false;
    for (size_t i = 0; i <= ZCOL_KEY_MAX; ++i) {
        unsigned char c = (unsigned char)key[i];
        if (!c) return segment && separators >= 2;
        if (c < 32 || c > 126) return false;
        if (c == '/') {
            if (!segment) return false;
            ++separators;
        }
        segment = c != '/';
    }
    return false;
}

static uint64_t mix(uint64_t hash, uint8_t byte)
{
    return (hash ^ byte) * UINT64_C(1099511628211);
}

uint64_t zcol_digest(const zcol_doc *doc)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    if (!doc) return 0;
    for (size_t i = 0; i < doc->count; ++i) {
        const zcol_entry *entry = &doc->entries[i];
        const zcol_value *v = &entry->value;
        for (const char *p = entry->key; *p; ++p)
            hash = mix(hash, (uint8_t)*p);
        hash = mix(mix(mix(hash, 0), v->type), v->size);
        for (size_t j = 0; j < v->size; ++j)
            hash = mix(hash, v->bytes[j]);
    }
    return hash;
}

const zcol_value *zcol_get(const zcol_doc *doc, const char *key)
{
    if (!doc || !valid_key(key)) return NULL;
    for (size_t i = 0; i < doc->count; ++i)
        if (!strcmp(doc->entries[i].key, key)) return &doc->entries[i].value;
    return NULL;
}

bool zcol_fork(zcol_draft *draft, const zcol_doc *base)
{
    if (!draft || !base) return false;
    *draft = (zcol_draft){.base_version = base->version, .base_digest = zcol_digest(base)};
    return true;
}

static bool record(zcol_draft *draft, const char *key, zcol_value value)
{
    if (!draft || !valid_key(key)) return false;
    size_t i = 0;
    zcol_entry *edits = draft->edits;
    while (i < draft->count && strcmp(edits[i].key, key) < 0) ++i;
    if (i < draft->count && !strcmp(edits[i].key, key)) {
        edits[i].value = value;
        return true;
    }
    if (draft->count == ZCOL_CAPACITY) return false;
    memmove(edits + i + 1, edits + i, (draft->count - i) * sizeof(*edits));
    edits[i] = (zcol_entry){.value = value};
    memcpy(edits[i].key, key, strlen(key) + 1);
    ++draft->count;
    return true;
}

bool zcol_set(zcol_draft *draft, const char *key, uint8_t type,
              const void *bytes, size_t size)
{
    if (size > ZCOL_VALUE_MAX || (size && !bytes)) return false;
    zcol_value value = {.present = true, .type = type, .size = (uint8_t)size};
    if (size) memcpy(value.bytes, bytes, size);
    return record(draft, key, value);
}

bool zcol_delete(zcol_draft *draft, const char *key)
{
    return record(draft, key, (zcol_value){0});
}

static bool same(zcol_value a, zcol_value b)
{
    return a.present == b.present && a.type == b.type && a.size == b.size &&
           !memcmp(a.bytes, b.bytes, a.size);
}

typedef struct {
    const zcol_entry *next;
    size_t remaining;
} stream;

static const char *least(stream s, const char *key)
{
    if (s.remaining && (!key || strcmp(s.next->key, key) < 0)) return s.next->key;
    return key;
}

static zcol_value take(stream *s, const char *key, zcol_value fallback)
{
    if (!s->remaining || strcmp(s->next->key, key)) return fallback;
    --s->remaining;
    return (s->next++)->value;
}

static zcol_value resolve(zcol_conflict *row, zcol_policy policy,
                          zcol_conflict *items, size_t capacity, zcol_report *report)
{
    if (same(row->ours, row->theirs) || same(row->base, row->theirs))
        return row->ours;
    if (same(row->base, row->ours)) return row->theirs;

    row->kind = ZCOL_MODIFY_MODIFY;
    if (!row->ours.present) row->kind = ZCOL_DELETE_MODIFY;
    if (!row->theirs.present) row->kind = ZCOL_MODIFY_DELETE;
    ++report->conflicts;
    if (report->recorded < capacity) items[report->recorded++] = *row;
    return policy == ZCOL_POLICY_PREFER_THEIRS ? row->theirs : row->ours;
}

/* Walk the sorted union once. Continue counting conflicts even after overflow. */
static bool combine(stream base, stream ours, stream theirs, zcol_policy policy,
                    zcol_doc *next, zcol_conflict *items, size_t capacity, zcol_report *report)
{
    bool fits = true;
    const char *key;
    while ((key = least(base, least(ours, least(theirs, NULL)))) != NULL) {
        zcol_conflict row = {0};
        memcpy(row.key, key, strlen(key) + 1);
        row.base = take(&base, key, (zcol_value){0});
        row.ours = take(&ours, key, row.base);
        row.theirs = take(&theirs, key, row.base);
        zcol_value value = resolve(&row, policy, items, capacity, report);
        if (!same(value, row.base)) ++report->changes;
        if (!value.present) continue;
        if (next->count == ZCOL_CAPACITY) {
            fits = false;
            continue;
        }
        zcol_entry *entry = &next->entries[next->count++];
        memcpy(entry->key, row.key, sizeof(row.key));
        entry->value = value;
    }
    return fits;
}

static bool pinned(const zcol_draft *draft, const zcol_report *report)
{
    return draft->base_version == report->version && draft->base_digest == report->digest;
}

static zcol_status check_result(bool fits, zcol_policy policy, const zcol_report *report)
{
    if (report->recorded < report->conflicts) return ZCOL_FULL;
    if (report->conflicts && policy == ZCOL_POLICY_FAIL_ON_CONFLICT) return ZCOL_CONFLICT;
    if (!fits) return ZCOL_FULL;
    if (report->changes && report->version == UINT64_MAX) return ZCOL_VERSION_LIMIT;
    return ZCOL_OK;
}

zcol_status zcol_merge(const zcol_doc *base, const zcol_draft *ours,
                       const zcol_draft *theirs, zcol_policy policy,
                       zcol_doc *out, zcol_conflict *items, size_t capacity,
                       zcol_report *report)
{
    if (!report) return ZCOL_INVALID;
    *report = (zcol_report){.status = ZCOL_INVALID, .items = items};
    if (!base || !ours || !theirs || !out || (capacity && !items) ||
        (unsigned)policy > ZCOL_POLICY_PREFER_THEIRS) return ZCOL_INVALID;
    report->version = base->version;
    report->digest = zcol_digest(base);
    if (!pinned(ours, report) || !pinned(theirs, report)) {
        report->status = ZCOL_STALE;
        return report->status;
    }

    zcol_doc next = {.version = base->version};
    bool fits = combine((stream){base->entries, base->count},
                        (stream){ours->edits, ours->count},
                        (stream){theirs->edits, theirs->count},
                        policy, &next, items, capacity, report);
    report->status = check_result(fits, policy, report);
    if (report->status == ZCOL_OK) {
        if (report->changes) ++next.version;
        report->version = next.version;
        report->digest = zcol_digest(&next);
        *out = next;
    } else {
        report->changes = 0;
    }
    return report->status;
}

typedef struct {
    char *out;
    size_t capacity, used;
} json_buffer;

static void emit(json_buffer *b, char c)
{
    if (b->used < b->capacity) b->out[b->used] = c;
    ++b->used;
}

static void literal(json_buffer *b, const char *s)
{
    while (*s) emit(b, *s++);
}

static void number(json_buffer *b, uint64_t n)
{
    char digits[20];
    size_t count = 0;
    do {
        digits[count++] = (char)('0' + n % 10);
        n /= 10;
    } while (n);
    while (count) emit(b, digits[--count]);
}

static void snapshot(json_buffer *b, const zcol_value *value)
{
    static const char hex[] = "0123456789abcdef";
    if (!value->present) {
        literal(b, "null");
        return;
    }
    literal(b, "{\"type\":");
    number(b, value->type);
    literal(b, ",\"hex\":\"");
    for (size_t i = 0; i < value->size; ++i) {
        emit(b, hex[value->bytes[i] >> 4]);
        emit(b, hex[value->bytes[i] & 15]);
    }
    literal(b, "\"}");
}

static void conflict_json(json_buffer *b, const zcol_conflict *item)
{
    static const char *const kinds[] = {"MODIFY_MODIFY", "MODIFY_DELETE", "DELETE_MODIFY"};
    literal(b, "{\"key\":\"");
    for (const char *p = item->key; *p; ++p) {
        if (*p == '"' || *p == '\\') emit(b, '\\');
        emit(b, *p);
    }
    literal(b, "\",\"kind\":\"");
    literal(b, kinds[item->kind]);
    literal(b, "\",\"base\":");
    snapshot(b, &item->base);
    literal(b, ",\"ours\":");
    snapshot(b, &item->ours);
    literal(b, ",\"theirs\":");
    snapshot(b, &item->theirs);
    emit(b, '}');
}

size_t zcol_report_json(const zcol_report *report, char *out, size_t capacity)
{
    static const char *const names[] = {
        "ok", "invalid", "stale", "conflict", "full", "version_limit"
    };
    json_buffer b = {.out = out, .capacity = out ? capacity : 0};
    if (!report) return 0;
    literal(&b, "{\"status\":\"");
    literal(&b, names[report->status]);
    literal(&b, "\",\"version\":");
    number(&b, report->version);
    literal(&b, ",\"digest\":\"");
    number(&b, report->digest);
    literal(&b, "\",\"changes\":");
    number(&b, report->changes);
    literal(&b, ",\"conflicts\":");
    number(&b, report->conflicts);
    literal(&b, ",\"items\":[");
    for (size_t i = 0; i < report->recorded; ++i) {
        if (i) emit(&b, ',');
        conflict_json(&b, &report->items[i]);
    }
    literal(&b, "]}");
    if (b.capacity) out[b.used < b.capacity ? b.used : 0] = '\0';
    return b.used;
}
