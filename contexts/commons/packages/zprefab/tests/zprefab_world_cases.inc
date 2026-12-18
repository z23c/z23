/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * World cases for test_zprefab.c: registry validation, inheritance,
 * cycles, depth, the dependency graph and deterministic digests. Included
 * by the driver, not compiled alone.
 */

enum { T_TRANSFORM = 1, T_MESH = 2, T_MATERIAL = 3, T_PAINT = 4, T_DAMAGE = 5 };

static void test_inheritance(void)
{
    static const uint8_t hash[ZPFB_ASSET_HASH_LEN] = {1, 2, 3};
    static const zpfb_component toolong[] = {{1, ZPFB_BLOB_MAX + 1u, hash}};
    static const zpfb_component nodata[] = {{1, 1, NULL}};
    static const zpfb_component dup[] = {{1, 1, hash}, {1, 1, hash}};
    zpfb_component base[] = {COMP(T_TRANSFORM, "origin"), COMP(T_MESH, "chair"), COMP(T_MATERIAL, "wood")};
    zpfb_component painted[] = {COMP(T_MATERIAL, "red"), COMP(T_PAINT, "paint.lua")};
    zpfb_component broken[] = {COMP(T_MESH, "broken_chair"), COMP(T_DAMAGE, "damage.lua")};
    zpfb_prefab slots[4];
    zpfb_registry reg;
    uint32_t chain[8], n;
    zpfb_component out[8];
    CHECK_EQ(zpfb_reg_init(&reg, slots, 4), ZPFB_OK);
    CHECK_EQ(zpfb_reg_add(&reg, 10, NULL, NULL, base, 3), ZPFB_ERR_ARGS);   /* NULL asset hash */
    CHECK_EQ(zpfb_reg_add(&reg, 10, NULL, hash, base, 9), ZPFB_ERR_BOUNDS); /* nine components */
    CHECK_EQ(zpfb_reg_add(&reg, 10, NULL, hash, toolong, 1), ZPFB_ERR_BOUNDS); /* blob over ZPFB_BLOB_MAX */
    CHECK_EQ(zpfb_reg_add(&reg, 10, NULL, hash, nodata, 1), ZPFB_ERR_ARGS); /* length without data */
    CHECK_EQ(zpfb_reg_add(&reg, 10, NULL, hash, dup, 2), ZPFB_ERR_EXISTS);  /* repeated component type */
    CHECK_EQ(reg.count, 0);                                                /* nothing stored on failure */
    CHECK_EQ(add_prefab(&reg, 10, 0, 0, base, 3), ZPFB_OK);     /* BaseChair */
    CHECK_EQ(add_prefab(&reg, 20, 1, 10, painted, 2), ZPFB_OK); /* PaintedChair */
    CHECK_EQ(add_prefab(&reg, 30, 1, 20, broken, 2), ZPFB_OK);  /* BrokenPaintedChair */
    CHECK_EQ(add_prefab(&reg, 10, 0, 0, NULL, 0), ZPFB_ERR_EXISTS); /* duplicate id */
    CHECK(zpfb_reg_find(&reg, 99) == NULL); CHECK(zpfb_reg_find(NULL, 10) == NULL);
    CHECK(zpfb_reg_find(&reg, 20) == &slots[1]); CHECK_EQ(slots[1].parent_prefab_id, 10u);
    CHECK_EQ(slots[1].asset_hash[31], 0xa5);
    CHECK_EQ(zpfb_reg_resolve_chain(&reg, 30, chain, 8, &n), ZPFB_OK); /* root first */
    CHECK_EQ(n, 3); CHECK_EQ(chain[0], 10u); CHECK_EQ(chain[1], 20u); CHECK_EQ(chain[2], 30u);
    CHECK_EQ(zpfb_reg_resolve_chain(&reg, 10, chain, 8, &n), ZPFB_OK); CHECK_EQ(n, 1); CHECK_EQ(chain[0], 10u);
    CHECK_EQ(zpfb_reg_resolve_chain(&reg, 30, chain, 2, &n), ZPFB_ERR_BOUNDS);
    CHECK_EQ(zpfb_reg_resolve_chain(&reg, 99, chain, 8, &n), ZPFB_ERR_MISSING);
    CHECK_EQ(zpfb_reg_resolve(&reg, 30, out, 8, &n), ZPFB_OK);
    CHECK_EQ(n, 5); /* every type along the chain, sorted by type */
    IS(out[0], T_TRANSFORM, "origin");  /* inherited from the base */
    IS(out[1], T_MESH, "broken_chair"); /* overridden by the leaf */
    IS(out[2], T_MATERIAL, "red");      /* overridden by the middle */
    IS(out[3], T_PAINT, "paint.lua");   /* inherited from the middle */
    IS(out[4], T_DAMAGE, "damage.lua"); /* own */
    CHECK_EQ(zpfb_reg_resolve(&reg, 20, out, 8, &n), ZPFB_OK); CHECK_EQ(n, 4);
    IS(out[1], T_MESH, "chair"); IS(out[2], T_MATERIAL, "red");
    CHECK_EQ(zpfb_reg_resolve(&reg, 10, out, 8, &n), ZPFB_OK); CHECK_EQ(n, 3); IS(out[2], T_MATERIAL, "wood");
    CHECK_EQ(zpfb_reg_resolve(&reg, 30, out, 4, &n), ZPFB_ERR_BOUNDS); /* needs 5 */
    CHECK_EQ(zpfb_reg_resolve(&reg, 99, out, 8, &n), ZPFB_ERR_MISSING);
    CHECK_EQ(zpfb_reg_resolve(&reg, 30, NULL, 8, &n), ZPFB_ERR_ARGS);
}

static void test_inheritance_cycle_and_depth(void)
{
    zpfb_prefab slots[ZPFB_MAX_DEPTH + 3];
    zpfb_registry reg;
    uint32_t chain[ZPFB_MAX_DEPTH + 2], n, i;
    zpfb_component out[2];
    CHECK_EQ(zpfb_reg_init(&reg, slots, 3), ZPFB_OK);
    CHECK_EQ(add_prefab(&reg, 1, 1, 2, NULL, 0), ZPFB_OK); /* A -> B before B exists */
    CHECK_EQ(add_prefab(&reg, 2, 1, 1, NULL, 0), ZPFB_OK); /* B -> A closes the cycle */
    CHECK_EQ(add_prefab(&reg, 3, 1, 3, NULL, 0), ZPFB_OK); /* self-parent */
    CHECK_EQ(add_prefab(&reg, 4, 0, 0, NULL, 0), ZPFB_ERR_FULL);
    CHECK_EQ(zpfb_reg_resolve_chain(&reg, 1, chain, 4, &n), ZPFB_ERR_CYCLE);
    CHECK_EQ(zpfb_reg_resolve_chain(&reg, 2, chain, 4, &n), ZPFB_ERR_CYCLE);
    CHECK_EQ(zpfb_reg_resolve_chain(&reg, 3, chain, 4, &n), ZPFB_ERR_CYCLE);
    CHECK_EQ(zpfb_reg_resolve(&reg, 2, out, 2, &n), ZPFB_ERR_CYCLE);
    CHECK_EQ(zpfb_reg_init(&reg, slots, ZPFB_MAX_DEPTH + 2), ZPFB_OK);
    for (i = 0; i < ZPFB_MAX_DEPTH + 2; i++)
        CHECK_EQ(add_prefab(&reg, 100u + i, i != 0, 99u + i, NULL, 0), ZPFB_OK);
    /* 100 + ZPFB_MAX_DEPTH sits ZPFB_MAX_DEPTH hops below the root: the deepest legal chain */
    CHECK_EQ(zpfb_reg_resolve_chain(&reg, 100u + ZPFB_MAX_DEPTH, chain, ZPFB_MAX_DEPTH + 1, &n), ZPFB_OK);
    CHECK_EQ(n, ZPFB_MAX_DEPTH + 1); CHECK_EQ(chain[0], 100u); CHECK_EQ(chain[n - 1], 100u + ZPFB_MAX_DEPTH);
    CHECK_EQ(zpfb_reg_resolve_chain(&reg, 101u + ZPFB_MAX_DEPTH, chain, ZPFB_MAX_DEPTH + 2, &n), ZPFB_ERR_DEPTH);
    CHECK_EQ(zpfb_reg_resolve(&reg, 101u + ZPFB_MAX_DEPTH, out, 2, &n), ZPFB_ERR_DEPTH);
    chain[0] = 0xdead; /* too small a chain buffer is left untouched */
    CHECK_EQ(zpfb_reg_resolve_chain(&reg, 100u + ZPFB_MAX_DEPTH, chain, ZPFB_MAX_DEPTH, &n), ZPFB_ERR_BOUNDS);
    CHECK_EQ(chain[0], 0xdead);
}

/* A(4) is inherited by B(2) and C(3); D(1) inherits B and, through the caller
 * edge C -> D, must also follow C: a diamond. */
static void build_diamond(zpfb_registry *reg, zpfb_prefab *slots)
{
    zpfb_reg_init(reg, slots, 4);
    add_prefab(reg, 4, 0, 0, NULL, 0);
    add_prefab(reg, 2, 1, 4, NULL, 0);
    add_prefab(reg, 3, 1, 4, NULL, 0);
    add_prefab(reg, 1, 1, 2, NULL, 0);
}

static void test_graph(void)
{
    zpfb_prefab slots[4];
    zpfb_registry reg;
    uint32_t work[4], order[4], n;
    zpfb_edge e = {3, 1}; /* C before D */
    build_diamond(&reg, slots);
    CHECK_EQ(zpfb_graph_toposort(&reg, &e, 1, work, 4, order, 4, &n), ZPFB_OK);
    CHECK_EQ(n, 4); CHECK_EQ(order[0], 4u); CHECK_EQ(order[1], 2u); CHECK_EQ(order[2], 3u); CHECK_EQ(order[3], 1u);
    /* without the edge D(1) only waits for B(2): smallest ready id first */
    CHECK_EQ(zpfb_graph_toposort(&reg, NULL, 0, work, 4, order, 4, &n), ZPFB_OK);
    CHECK_EQ(n, 4); CHECK_EQ(order[0], 4u); CHECK_EQ(order[1], 2u); CHECK_EQ(order[2], 1u); CHECK_EQ(order[3], 3u);
    CHECK_EQ(zpfb_graph_toposort(&reg, NULL, 0, work, 3, order, 4, &n), ZPFB_ERR_BOUNDS);
    CHECK_EQ(zpfb_graph_toposort(&reg, NULL, 0, work, 4, order, 3, &n), ZPFB_ERR_BOUNDS);
    CHECK_EQ(zpfb_graph_toposort(&reg, NULL, 0, NULL, 4, order, 4, &n), ZPFB_ERR_ARGS);
    CHECK_EQ(zpfb_graph_toposort(&reg, NULL, 1, work, 4, order, 4, &n), ZPFB_ERR_ARGS);
    CHECK_EQ(zpfb_graph_toposort(NULL, NULL, 0, work, 4, order, 4, &n), ZPFB_ERR_ARGS);
    e.before = 99; CHECK_EQ(zpfb_graph_toposort(&reg, &e, 1, work, 4, order, 4, &n), ZPFB_ERR_MISSING);
    e.before = 3; e.after = 99;
    CHECK_EQ(zpfb_graph_toposort(&reg, &e, 1, work, 4, order, 4, &n), ZPFB_ERR_MISSING);
    e.before = 2; e.after = 4; /* D's ancestor B now waits for A's child: a cycle */
    CHECK_EQ(zpfb_graph_toposort(&reg, &e, 1, work, 4, order, 4, &n), ZPFB_ERR_CYCLE);
    e.before = 4; e.after = 4; /* self loop */
    CHECK_EQ(zpfb_graph_toposort(&reg, &e, 1, work, 4, order, 4, &n), ZPFB_ERR_CYCLE);
    zpfb_reg_init(&reg, slots, 2);
    add_prefab(&reg, 1, 1, 2, NULL, 0); add_prefab(&reg, 2, 1, 1, NULL, 0); /* inheritance cycle */
    CHECK_EQ(zpfb_graph_toposort(&reg, NULL, 0, work, 2, order, 2, &n), ZPFB_ERR_CYCLE);
    zpfb_reg_init(&reg, slots, 1);
    add_prefab(&reg, 3, 1, 99, NULL, 0); /* unregistered parent */
    CHECK_EQ(zpfb_graph_toposort(&reg, NULL, 0, work, 1, order, 1, &n), ZPFB_ERR_MISSING);
    zpfb_reg_init(&reg, NULL, 0); /* an empty registry sorts to nothing */
    CHECK_EQ(zpfb_graph_toposort(&reg, NULL, 0, NULL, 0, order, 4, &n), ZPFB_OK); CHECK_EQ(n, 0);
    e.before = 1; e.after = 2; /* dangling edge, empty registry: fail closed */
    CHECK_EQ(zpfb_graph_toposort(&reg, &e, 1, NULL, 0, order, 4, &n), ZPFB_ERR_MISSING);
}

static void test_digest_determinism(void)
{
    zpfb_prefab sa[3], sb[3];
    zpfb_registry a, b;
    char blob[] = "y";
    zpfb_component c1 = COMP(1, "x");
    zpfb_component c2 = {2, 1, (const uint8_t *)blob};
    uint64_t d;
    uint8_t b1[64], b2[64];
    uint32_t work[3], o1[3], o2[3], n1, n2;
    CHECK_EQ(zpfb_fnv1a64("", 0), 0xcbf29ce484222325ULL); CHECK_EQ(zpfb_fnv1a64(NULL, 0), ZPFB_FNV_BASIS);
    CHECK_EQ(zpfb_fnv1a64("a", 1), 0xaf63dc4c8601ec8cULL); CHECK_EQ(zpfb_fnv1a64("foobar", 6), 0x85944171f73967e8ULL);
    CHECK_EQ(zpfb_fnv1a64_update(zpfb_fnv1a64_update(ZPFB_FNV_BASIS, "foo", 3), "bar", 3), 0x85944171f73967e8ULL);
    zpfb_reg_init(&a, sa, 3); zpfb_reg_init(&b, sb, 3);
    CHECK_EQ(zpfb_digest(NULL), ZPFB_FNV_BASIS); CHECK_EQ(zpfb_digest(&a), ZPFB_FNV_BASIS);
    CHECK_EQ(add_prefab(&a, 1, 0, 0, &c1, 1), ZPFB_OK); CHECK_EQ(add_prefab(&a, 2, 1, 1, &c2, 1), ZPFB_OK);
    CHECK_EQ(add_prefab(&b, 2, 1, 1, &c2, 1), ZPFB_OK); CHECK_EQ(add_prefab(&b, 1, 0, 0, &c1, 1), ZPFB_OK);
    d = zpfb_digest(&a);
    CHECK_EQ(zpfb_digest(&b), d); /* insertion order never changes the digest */
    CHECK_EQ(zpfb_digest(&a), d);
    blob[0] = 'z'; CHECK(zpfb_digest(&a) != d); blob[0] = 'y'; CHECK_EQ(zpfb_digest(&a), d);
    sb[0].has_parent = 0; CHECK(zpfb_digest(&b) != d); sb[0].has_parent = 1; CHECK_EQ(zpfb_digest(&b), d);
    n1 = make_record(b1, sizeof b1, 0xdeadbeefu, "payload", 7); /* bit-exact records */
    n2 = make_record(b2, sizeof b2, 0xdeadbeefu, "payload", 7);
    CHECK_EQ(n1, n2); CHECK(memcmp(b1, b2, n1) == 0);
    CHECK_EQ(zpfb_graph_toposort(&a, NULL, 0, work, 3, o1, 3, &n1), ZPFB_OK);
    CHECK_EQ(zpfb_graph_toposort(&b, NULL, 0, work, 3, o2, 3, &n2), ZPFB_OK);
    CHECK_EQ(n1, n2); CHECK(memcmp(o1, o2, (size_t)n1 * sizeof o1[0]) == 0); /* same order */
}
