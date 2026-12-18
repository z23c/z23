/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcollab/zcollab.h"

#include <assert.h>
#include <string.h>

static const char a[] = "gate/lock/state";
static const char b[] = "hero/body/x";
static const char c[] = "lamp/light/\"\\";
static const uint8_t data[] = {0, 255, 16};

static zcol_doc seed(void)
{
    zcol_doc doc = {0};
    zcol_draft left, right;
    zcol_report r;
    assert(zcol_digest(&doc) == UINT64_C(14695981039346656037));
    assert(zcol_fork(&left, &doc));
    assert(zcol_fork(&right, &doc));
    assert(zcol_set(&left, c, 2, data, sizeof(data)));
    assert(zcol_set(&left, a, 0, NULL, 0));
    assert(zcol_set(&right, b, 1, "x", 1));
    assert(zcol_set(&right, c, 2, data, sizeof(data)));
    assert(!doc.count && !zcol_get(&doc, a));
    zcol_doc reverse;
    assert(zcol_merge(&doc, &right, &left, ZCOL_POLICY_FAIL_ON_CONFLICT,
                      &reverse, NULL, 0, &r) == ZCOL_OK);
    assert(zcol_merge(&doc, &left, &right, ZCOL_POLICY_FAIL_ON_CONFLICT,
                      &doc, NULL, 0, &r) == ZCOL_OK);
    assert(r.changes == 3 && !r.conflicts && doc.version == 1);
    assert(r.digest == zcol_digest(&reverse));
    assert(doc.count == 3 && zcol_get(&doc, a)->present);
    assert(!memcmp(zcol_get(&doc, c)->bytes, data, sizeof(data)));
    return doc;
}

static void check_json(const zcol_report *r)
{
    char json[2048];
    size_t n = zcol_report_json(r, NULL, 0);
    assert(n && n < sizeof(json));
    json[n] = '!';
    assert(zcol_report_json(r, json, n) == n);
    assert(!json[0] && json[n] == '!');
    assert(zcol_report_json(r, json, n + 1) == n);
    assert(strlen(json) == n);
    assert(strstr(json, "\"key\":\"lamp/light/\\\"\\\\\""));
    assert(strstr(json, "\"type\":2,\"hex\":\"00ff10\""));
    assert(strstr(json, "\"ours\":null"));
    assert(strstr(json, "\"conflicts\":3"));
}

static void conflicts(void)
{
    zcol_doc doc = seed(), out = {.version = 42};
    zcol_draft l, t;
    zcol_conflict items[3];
    zcol_report r;
    assert(zcol_fork(&l, &doc));
    assert(zcol_fork(&t, &doc));
    assert(zcol_set(&l, c, 3, data, sizeof(data)));
    assert(zcol_set(&t, c, 4, data, sizeof(data)));
    assert(zcol_delete(&l, b));
    assert(zcol_set(&t, b, 1, "y", 1));
    assert(zcol_set(&l, a, 1, "z", 1));
    assert(zcol_delete(&t, a));
    assert(zcol_merge(&doc, &l, &t, ZCOL_POLICY_PREFER_OURS, &out, items, 1, &r) == ZCOL_FULL);
    assert(r.conflicts == 3 && r.recorded == 1 && out.version == 42);
    assert(zcol_merge(&doc, &l, &t, ZCOL_POLICY_FAIL_ON_CONFLICT,
                      &out, items, 3, &r) == ZCOL_CONFLICT);
    assert(out.version == 42 && r.recorded == 3 && !r.changes);
    assert(items[0].kind == ZCOL_MODIFY_DELETE && !strcmp(items[0].key, a));
    assert(items[0].base.present && !items[0].theirs.present);
    assert(items[1].kind == ZCOL_DELETE_MODIFY && items[1].theirs.bytes[0] == 'y');
    assert(items[2].kind == ZCOL_MODIFY_MODIFY && items[2].base.type == 2);
    check_json(&r);
    assert(zcol_merge(&doc, &l, &t, ZCOL_POLICY_PREFER_OURS, &out, items, 3, &r) == ZCOL_OK);
    assert(!zcol_get(&out, b) && zcol_get(&out, c)->type == 3);
    assert(zcol_merge(&doc, &l, &t, ZCOL_POLICY_PREFER_THEIRS, &doc, items, 3, &r) == ZCOL_OK);
    assert(!zcol_get(&doc, a) && zcol_get(&doc, c)->type == 4);
    assert(doc.version == 2 && r.changes == 3 && r.conflicts == 3);
}

static void stale_and_noops(void)
{
    zcol_doc doc = seed();
    zcol_draft l, t;
    zcol_report r;
    assert(zcol_fork(&l, &doc));
    assert(zcol_fork(&t, &doc));
    assert(zcol_delete(&l, b));
    assert(zcol_set(&l, b, 1, "x", 1));
    assert(l.count == 1);
    assert(zcol_merge(&doc, &l, &t, ZCOL_POLICY_FAIL_ON_CONFLICT, &doc, NULL, 0, &r) == ZCOL_OK);
    assert(!r.changes && doc.version == 1);
    assert(zcol_delete(&t, b));
    assert(zcol_delete(&t, c));
    assert(zcol_delete(&l, c));
    assert(zcol_merge(&doc, &l, &t, ZCOL_POLICY_FAIL_ON_CONFLICT, &doc, NULL, 0, &r) == ZCOL_OK);
    assert(doc.count == 1 && r.changes == 2);
    assert(zcol_fork(&t, &doc));
    l.base_version = t.base_version;
    assert(zcol_merge(&doc, &l, &t, ZCOL_POLICY_PREFER_OURS, &doc, NULL, 0, &r) == ZCOL_STALE);
    l = t;
    --t.base_version;
    assert(zcol_merge(&doc, &l, &t, ZCOL_POLICY_PREFER_THEIRS, &doc, NULL, 0, &r) == ZCOL_STALE);
    assert(doc.version == 2);
}

static void bounds(void)
{
    zcol_doc doc = {0};
    zcol_draft l, t;
    zcol_report r;
    assert(zcol_fork(&l, &doc));
    assert(zcol_fork(&t, &doc));
    assert(!zcol_delete(&l, "x//y"));
    assert(!zcol_set(&l, a, 0, NULL, 1));
    assert(!zcol_set(&l, a, 0, data, ZCOL_VALUE_MAX + 1));
    char key[] = "z/y/A";
    for (size_t i = 0; i < ZCOL_CAPACITY; ++i) {
        key[4] = (char)('A' + i);
        assert(zcol_set(&l, key, 0, NULL, 0));
    }
    assert(!zcol_delete(&l, a));
    assert(zcol_set(&t, a, 0, NULL, 0));
    assert(zcol_merge(&doc, &l, &t, ZCOL_POLICY_PREFER_OURS, &doc, NULL, 0, &r) == ZCOL_FULL);
    assert(!doc.count);
    assert(zcol_merge(&doc, &l, &l, ZCOL_POLICY_PREFER_OURS, &doc, NULL, 0, &r) == ZCOL_OK);
    doc.version = UINT64_MAX;
    assert(zcol_fork(&l, &doc));
    assert(zcol_delete(&l, key));
    assert(zcol_merge(&doc, &l, &l, ZCOL_POLICY_PREFER_OURS,
                      &doc, NULL, 0, &r) == ZCOL_VERSION_LIMIT);
    assert(doc.count == ZCOL_CAPACITY && doc.version == UINT64_MAX);
}

int main(void)
{
    conflicts();
    stale_and_noops();
    bounds();
    return 0;
}
