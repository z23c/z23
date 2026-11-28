/* purpose: Prove guarded projection ordering and comparator sensitivity. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef PGI_INCLUDED
typedef int pgi_separate_translation_unit;
#endif
#if defined(PGI_INCLUDED) && defined(ZCL_TESTING)

/* Snapshot while the worker is at its held, committed batch yield. */
static bool pgi_live_snapshot(struct pu_fixture *f, struct node_db *ref,
                              char *path, size_t size)
{
    if (snprintf(path, size, "%s/active-reference.db", f->dir) >= (int)size)
        return false;
    return node_db_open(ref, path) && pu_clone_db(ref, &f->ndb);
}

static bool pgi_live_unchanged(struct pu_fixture *f, struct node_db *ref,
                               const char *path)
{
    if (!pu_base_pair_equal(f, ref, path) ||
        !pu_attach_reference(&f->ndb, path))
        return false;
    bool same = pu_table_equal(&f->ndb, "node_state");
    (void)sqlite3_exec(f->ndb.db, "DETACH DATABASE ref", NULL, NULL, NULL);
    return same;
}

/* A changed, retained block row must be noticed by the very comparator used
 * in base/hook parity; the preceding check proves the copies begin equal. */
static int pgi_test_block_comparator(void)
{
    int failures = 0;
    struct pu_fixture f = {0};
    struct node_db ref = {0};
    char path[640];
    bool opened = pu_open(&f, "block-comparator");
    PU_CHECK("block comparator fixture opens", opened);
    if (!opened) { pu_close(&f); return failures; }
    snprintf(path, sizeof(path), "%s/reference.db", f.dir);
    bool ready = pu_pair_seed(&f, &ref, path);
    PU_CHECK("block comparator copies initially equal", ready &&
             pu_base_pair_equal(&f, &ref, path));
    bool changed = ready && sqlite3_exec(ref.db,
        "UPDATE blocks SET time=time+1 WHERE height=2", NULL, NULL, NULL) == SQLITE_OK &&
        sqlite3_changes(ref.db) == 1;
    PU_CHECK("block comparator detects changed historical row", changed &&
             !pu_base_pair_equal(&f, &ref, path));
    if (ref.open) node_db_close(&ref);
    pu_close(&f);
    return failures;
}
#endif
