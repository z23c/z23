/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPK_TEST_AUDIT_CODES_H
#define ZPK_TEST_AUDIT_CODES_H

static void expect_audit(const zpk_project *p, zpk_violation_code code)
{
    zpk_audit_report audit;
    assert(zpk_audit(p, &audit) == ZPK_ERR_AUDIT && audit.violation.code == code);
}

static void direct_audit(void)
{
    zpk_project valid, p;
    make_project(&valid, false);
    p = valid;
    p.descriptor.engine_abi_major = 0;
    expect_audit(&p, ZPK_VIOLATION_INVALID_DESCRIPTOR);
    p = valid;
    memcpy(p.dependencies[0].semver_range, "1.02.3", sizeof "1.02.3");
    expect_audit(&p, ZPK_VIOLATION_INVALID_SEMVER);
    p = valid;
    p.dependencies[p.dependency_count++] = p.dependencies[0];
    expect_audit(&p, ZPK_VIOLATION_DUPLICATE_DEPENDENCY);
    p = valid;
    p.assets[0].path[0] = '\0';
    expect_audit(&p, ZPK_VIOLATION_INVALID_ASSET);
    p = valid;
    p.assets[p.asset_count++] = p.assets[0];
    expect_audit(&p, ZPK_VIOLATION_DUPLICATE_ASSET);
    p = valid;
    p.modules[p.module_count++] = p.modules[0];
    expect_audit(&p, ZPK_VIOLATION_DUPLICATE_MODULE);

    p = valid;
    p.edges[p.edge_count++] = (zpk_dependency_edge){.parent = "base/types",
                                                   .child = "city/world"};
    expect_audit(&p, ZPK_VIOLATION_DEPENDENCY_CYCLE);
    p = valid;
    p.dependencies[p.dependency_count] = p.dependencies[0];
    ++p.dependencies[p.dependency_count].content_hash;
    ++p.dependency_count;
    expect_audit(&p, ZPK_VIOLATION_CONFLICTING_PIN);
    p = valid;
    p.edges[p.edge_count++] = p.edges[0];
    expect_audit(&p, ZPK_VIOLATION_DUPLICATE_EDGE);
    p = valid;
    p.modules[0].content_hash = 0;
    expect_audit(&p, ZPK_VIOLATION_INVALID_MODULE);

    p = valid;
    memcpy(p.modules[0].path, "world/city.mesh", sizeof "world/city.mesh");
    expect_audit(&p, ZPK_VIOLATION_DUPLICATE_EXPORT_PATH);
    memcpy(p.modules[0].path, "world/City.mesh", sizeof "world/City.mesh");
    expect_audit(&p, ZPK_VIOLATION_DUPLICATE_EXPORT_PATH);
    memcpy(p.modules[0].path, "build/Dependency.lock", sizeof "build/Dependency.lock");
    expect_audit(&p, ZPK_VIOLATION_DUPLICATE_EXPORT_PATH);
    memcpy(p.modules[0].path, "build/Provenance.ledger", sizeof "build/Provenance.ledger");
    expect_audit(&p, ZPK_VIOLATION_DUPLICATE_EXPORT_PATH);

    p = valid;
    memset(p.dependencies[0].name, 'x', sizeof p.dependencies[0].name);
    zpk_audit_report audit;
    assert(zpk_audit(&p, &audit) == ZPK_ERR_AUDIT);
    assert(audit.violation.code == ZPK_VIOLATION_INVALID_DEPENDENCY);
    assert(!memcmp(audit.violation.subject, p.dependencies[0].name,
                   sizeof p.dependencies[0].name));
    assert(audit.violation.subject[sizeof p.dependencies[0].name] == 0);
}

#endif
