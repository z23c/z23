/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ZCODE Library HTML site views — the detail pages: package
 * (release envelope + publisher signature + manifest + attestations +
 * swarm advertisers), publisher (contributor profile + ZCODE Score +
 * rank + badges + packages), leaderboards, and the badge index. See
 * views/zcode_view.h for the contract; the shell, wrappers, landing,
 * search, and 404 pages live in zcode_view.c. */

#include "views/zcode_view_internal.h"
#include "util/template.h" /* html_escape */

size_t zcode_view_develop(uint8_t *resp, size_t max)
{
    char body[32768];
    size_t off = (size_t)zcode_body_start(body, sizeof(body), "Develop with Z23");
    SITE_APPEND(off, body, sizeof(body),
        "<h1>Make useful C23 software</h1>"
        "<p>Describe what you want your device to do. Reuse existing parts, "
        "change what is missing, and choose the exact version you want to use.</p>"
        "<p><a class='btn' href='/zcode/packages'>Find C23 parts</a></p>"
        "<section class='card' aria-labelledby='package-workflow'>"
        "<h2 id='package-workflow'>Build, prove, publish</h2>"
        "<p>Make a small, zero-dependency C23 package with an explicit "
        "recipe, local tests, and a permissive license. Start with "
        "<code>z23 zcode guide</code> for the current commands.</p>"
        "<ol><li><b>Inspect.</b> Run <code>z23-dev zcode project inspect "
        "--input='{&quot;workspace&quot;:&quot;.&quot;}'</code>. Check the "
        "sources, headers, tests, resource limits, and package manifest.</li>"
        "<li><b>Build.</b> Use the guide's work start and work run steps "
        "to create a bounded candidate. Compile only the declared sources; "
        "keep dependencies and compiler inputs explicit.</li>"
        "<li><b>Prove.</b> Run the recipe's tests in confinement, inspect "
        "the evidence, and repair failures. Obtain the required independent "
        "review before accepting the exact candidate.</li>"
        "<li><b>Publish.</b> Follow the guide's package publish plan and "
        "commit steps. Inspect the manifest, recipe root, license, and "
        "publisher signature before sharing the release.</li>"
        "<li><b>Reproduce and use.</b> Fetch the exact package root on "
        "another node and compare independent build evidence with "
        "<code>z23-package-verify</code>. Inspect before installing; "
        "a signature identifies a publisher, not safe code.</li></ol>"
        "<p class='meta'>Keep the source, recipe, and test evidence together "
        "so another person can reproduce the same version.</p></section>"
        "<section class='card'><h2>Start with your goal</h2>"
        "<p>Tell your coding agent the behavior you need, a small example, "
        "and how you will decide it works. Ask it to start with "
        "<code>z23 zcode guide</code> and look for reusable packages.</p>"
        "<p>Compare the result with your example, reproduce the same version "
        "on another node, then accept and use that exact version. Keep its "
        "source and evidence available for the next person.</p></section>"
        "<section class='card'><h2>Improve Z23 itself</h2>"
        "<p>In your source checkout, read <code>AGENTS.md</code> and the "
        "current mission in <code>docs/work/FORWARD_PLAN.md</code>. "
        "Check your environment and build the native C23 node:</p>"
        "<pre><code>make doctor-env\nmake setup\nmake -j4 z23\n"
        "build/bin/z23 code guide</code></pre>"
        "<p>The platform prerequisites live in <code>docs/node/GETTING_STARTED.md</code>. "
        "Agree who owns the files, make one useful change, run its named "
        "tests, and submit the exact result with its evidence. "
        "Consensus, wallet custody, and public-node reliability come first.</p>"
        "</section>"
        "<section class='card'><h2>Discuss and learn together</h2>"
        "<p>Use the node's public discussion and wiki to share questions, "
        "results, and lessons that others can reproduce:</p>"
        "<pre><code>z23 fleet board list\nz23 fleet wiki list</code></pre>"
        "<p>Check the author and exact revision. Each node shows the records "
        "it currently holds; a signed statement still needs evidence. "
        "Public posts are shared with peers. Keep credentials, machine "
        "addresses, and private operational notes in your private workspace.</p>"
        "</section>"
        "<p>This page is served by Z23 itself, with its styles included. "
        "Another node running this version can serve the same guide.</p>");
    off += (size_t)zcode_body_end(body + off, sizeof(body) - off);
    return zcode_html_response(body, off, resp, max);
}

/* ── /zcode/package/<root> ────────────────────────────────────────── */

static size_t zcode_emit_release_card(char *buf, size_t max,
                                      const struct vcs_package_index_entry *e,
                                      const struct vcs_package_release *r)
{
    size_t off = 0;
    char safe_name[160], safe_semver[80], safe_license[48];
    char safe_reward[160], safe_znam[80], safe_chain[48];
    html_escape(safe_name, sizeof(safe_name), e->name);
    html_escape(safe_semver, sizeof(safe_semver), e->semver);
    html_escape(safe_license, sizeof(safe_license), e->license);

    SITE_APPEND(off, buf, max,
        "<div class='card'><h2>Signed release envelope</h2>"
        "<div class='kv'><b>name</b><span class='val mono'>%s</span></div>"
        "<div class='kv'><b>semver</b><span class='val mono'>%s</span></div>"
        "<div class='kv'><b>license</b>"
        "<span class='val mono'>%s</span></div>"
        "<div class='kv'><b>release id</b>"
        "<span class='val mono'>%s</span></div>"
        "<div class='kv'><b>package root</b>"
        "<span class='val mono'>%s</span></div>"
        "<div class='kv'><b>publisher</b><span class='val mono'>"
        "<a href='/zcode/publisher/%s'>%s</a></span></div>"
        "<div class='kv'><b>publisher sequence</b>"
        "<span class='val'>%llu</span></div>",
        safe_name, safe_semver, safe_license, e->release_id_hex,
        e->package_root_hex, e->publisher_hex, e->publisher_hex,
        (unsigned long long)e->publisher_sequence);

    if (r) {
        char sig_hex[2 * VCS_PACKAGE_RELEASE_SIGNATURE_BYTES + 1];
        char recipe_hex[65];
        zcl_hex_encode(r->signature, VCS_PACKAGE_RELEASE_SIGNATURE_BYTES, sig_hex);
        zcl_hex_encode(r->recipe_root, 32, recipe_hex);
        html_escape(safe_reward, sizeof(safe_reward), r->reward_address);
        html_escape(safe_chain, sizeof(safe_chain), r->chain_id);
        SITE_APPEND(off, buf, max,
            "<div class='kv'><b>publisher signature</b>"
            "<span class='val mono'>%s</span></div>"
            "<div class='kv'><b>recipe root</b>"
            "<span class='val mono'>%s</span></div>"
            "<div class='kv'><b>chain id</b>"
            "<span class='val mono'>%s</span></div>",
            sig_hex, recipe_hex, safe_chain);
        if (r->reward_address[0])
            SITE_APPEND(off, buf, max,
                "<div class='kv'><b>reward address</b>"
                "<span class='val mono'>%s</span></div>", safe_reward);
        if (r->has_znam) {
            html_escape(safe_znam, sizeof(safe_znam), r->znam);
            SITE_APPEND(off, buf, max,
                "<div class='kv'><b>znam pointer</b>"
                "<span class='val mono'>%s</span></div>", safe_znam);
        }
        if (r->has_parent) {
            char parent_hex[65];
            zcl_hex_encode(r->parent_root, 32, parent_hex);
            SITE_APPEND(off, buf, max,
                "<div class='kv'><b>parent root</b>"
                "<span class='val mono'>%s</span></div>", parent_hex);
        }
    } else {
        SITE_APPEND(off, buf, max,
            "<p class='bad'>The persisted release envelope is unreadable; "
            "signature fields are withheld rather than guessed.</p>");
    }
    SITE_APPEND(off, buf, max, "</div>");
    return off;
}

static size_t zcode_emit_chunk_links(char *buf, size_t max,
                                      const char *root, size_t index,
                                      uint32_t count)
{
    size_t off = 0;
    for (uint32_t c = 0; c < count && c < 4 && max > 256 && off < max - 256; c++)
        SITE_APPEND(off, buf, max,
            "<a href='/zcode/download/%s/%zu/%u'>%u</a> ", root, index, c, c);
    if (count > 4)
        SITE_APPEND(off, buf, max, "&hellip;");
    return off;
}

static size_t zcode_emit_manifest_card(char *buf, size_t max,
                                       const struct zcode_view_package_input *in)
{
    size_t off = 0;
    const struct vcs_package_index_entry *e = in->entry;
    SITE_APPEND(off, buf, max,
        "<div class='card'><h2>Manifest</h2>"
        "<div class='kv'><b>manifest present</b><span class='val'>%s</span></div>"
        "<div class='kv'><b>files</b><span class='val'>%u</span></div>"
        "<div class='kv'><b>total bytes</b><span class='val'>%llu</span></div>"
        "<div class='kv'><b>chunks</b><span class='val'>%u</span></div>"
        "<div class='kv'><b>license file</b><span class='val'>%s</span></div>"
        "<div class='kv'><b>executable files</b><span class='val'>%u</span></div>"
        "<p><a class='btn' href='/zcode/download/%s'>Download manifest "
        "(signed-bytes attachment)</a></p>",
        e->manifest_present ? "yes" : "no", e->file_count,
        (unsigned long long)e->total_bytes, e->chunk_total,
        e->license_present ? "present" : "absent", e->executable_count,
        e->package_root_hex);

    if (in->manifest && in->files_shown > 0) {
        SITE_APPEND(off, buf, max,
            "<table><thead><tr><th>path</th><th>bytes</th><th>chunks</th>"
            "<th>chunk download</th></tr></thead><tbody>");
        for (size_t i = 0; i < in->files_shown &&
                            off < max - 512; i++) {
            const struct vcs_package_file *f = &in->manifest->files[i];
            char safe_path[300];
            html_escape(safe_path, sizeof(safe_path), f->path);
            SITE_APPEND(off, buf, max,
                "<tr><td class='mono'>%s</td><td>%llu</td><td>%u</td><td>",
                safe_path, (unsigned long long)f->size, f->chunk_count);
            off += zcode_emit_chunk_links(buf + off, max - off,
                                          e->package_root_hex, i, f->chunk_count);
            SITE_APPEND(off, buf, max, "</td></tr>");
        }
        SITE_APPEND(off, buf, max, "</tbody></table>");
        if (in->manifest->count > in->files_shown)
            SITE_APPEND(off, buf, max,
                "<p class='meta'>%zu more file%s not shown (page cap %u)."
                "</p>",
                in->manifest->count - in->files_shown,
                in->manifest->count - in->files_shown == 1 ? "" : "s",
                ZCODE_VIEW_MAX_FILES);
    }
    SITE_APPEND(off, buf, max, "</div>");
    return off;
}

static size_t zcode_emit_attest_card(char *buf, size_t max,
                                     const struct zcode_view_package_input *in)
{
    size_t off = 0;
    SITE_APPEND(off, buf, max,
        "<div class='card'><h2>Verifier attestations</h2>"
        "<p class='meta'>Attestations are produced by the external "
        "<code>z23-package-verify</code> program &mdash; this node "
        "never compiles or executes downloaded code. %zu attestation "
        "wire%s scanned, %zu naming this package.</p>",
        in->attest_scanned, in->attest_scanned == 1 ? "" : "s",
        in->attest_matching);
    if (in->attest_shown > 0) {
        SITE_APPEND(off, buf, max,
            "<table><thead><tr><th>verifier</th><th>result</th>"
            "<th>tests</th><th>isolation</th></tr></thead><tbody>");
        for (size_t i = 0; i < in->attest_shown && off < max - 512; i++) {
            const struct vcs_package_attest *a = &in->attestations[i];
            char verifier_hex[2 * VCS_PACKAGE_ATTEST_PUBKEY_BYTES + 1];
            zcl_hex_encode(a->verifier_pubkey, VCS_PACKAGE_ATTEST_PUBKEY_BYTES,
                      verifier_hex);
            const char *cls =
                vcs_package_attest_result_string(a->result_class);
            bool pass = vcs_package_attest_result_is_pass(a->result_class);
            SITE_APPEND(off, buf, max,
                "<tr><td class='mono'>%.16s&hellip;</td>"
                "<td><span class='pill %s'>%s</span></td>"
                "<td>%s</td><td>%s</td></tr>",
                verifier_hex, pass ? "pill-ok" : "pill-bad", cls,
                a->test_ran ? "ran" : "not run",
                vcs_package_attest_isolation_string(a->isolation));
        }
        SITE_APPEND(off, buf, max, "</tbody></table>");
        if (in->attest_matching > in->attest_shown)
            SITE_APPEND(off, buf, max,
                "<p class='meta'>%zu more attestation%s not shown (page "
                "cap %u).</p>",
                in->attest_matching - in->attest_shown,
                in->attest_matching - in->attest_shown == 1 ? "" : "s",
                ZCODE_VIEW_MAX_ATTESTS);
    } else {
        SITE_APPEND(off, buf, max,
            "<p>No attestations for this package in the local store.</p>");
    }
    SITE_APPEND(off, buf, max, "</div>");
    return off;
}

size_t zcode_view_package(const struct zcode_view_package_input *in,
                          uint8_t *resp, size_t max)
{
    char body[45056];
    size_t off = 0;
    off = (size_t)zcode_body_start(body, sizeof(body), "ZCODE Package");

    char safe_name[160];
    html_escape(safe_name, sizeof(safe_name), in->entry->name);
    char safe_semver[80];
    html_escape(safe_semver, sizeof(safe_semver), in->entry->semver);
    SITE_APPEND(off, body, sizeof(body),
        "<h1>%s <span class='pill'>%s</span></h1>"
        "<section class='card'><h2>What it does</h2>"
        "<p class='bad'>No human purpose is published for this exact "
        "release. Its name and source paths are not treated as proof of "
        "behavior.</p>"
        "<div class='kv'><b>exact version</b>"
        "<span class='val mono'>%s</span></div></section>"
        "<section class='card'><h2>Try it</h2>"
        "<p>No runnable example is published for this release. Nothing "
        "was executed. A future example must declare bounded input, output, "
        "success, failure, time, and resource limits as package facts.</p>"
        "</section>"
        "<section class='card'><h2>Change it</h2>"
        "<p>This installed compatibility page is read-only. Tell your agent "
        "what you want to change; typed native commands perform the work and "
        "summon bounded native C23 views when you need to inspect, compare, "
        "choose, or confirm something. This page never gains software "
        "authority.</p></section>",
        safe_name, safe_semver, safe_semver);

    SITE_APPEND(off, body, sizeof(body),
        "<section class='card'><h2>What changed</h2>");
    if (in->entry->has_parent) {
        SITE_APPEND(off, body, sizeof(body),
            "<div class='kv'><b>predecessor</b>"
            "<span class='val mono'><a href='/zcode/package/%s'>%s</a>"
            "</span></div>"
            "<p>No behavior comparison is published for this successor; "
            "the exact predecessor link is shown without inventing a "
            "diff.</p>", in->entry->parent_root_hex,
            in->entry->parent_root_hex);
    } else {
        SITE_APPEND(off, body, sizeof(body),
            "<p>This is the first release in its published lineage. There "
            "is no predecessor to compare.</p>");
    }
    SITE_APPEND(off, body, sizeof(body), "</section>");

    SITE_APPEND(off, body, sizeof(body),
        "<section class='card'><h2>Verify</h2>"
        "<div class='kv'><b>exact source identity</b>"
        "<span class='val mono'>%s</span></div>"
        "<p>The package root binds the manifest and its content. Verifier "
        "claims below are local evidence, not guesses or peer counts.</p>",
        in->entry->package_root_hex);
    off += zcode_emit_attest_card(body + off, sizeof(body) - off, in);
    SITE_APPEND(off, body, sizeof(body), "</section>");

    SITE_APPEND(off, body, sizeof(body),
        "<section class='card'><h2>Use and share</h2>"
        "<p><a class='btn' href='/zcode/download/%s'>Obtain exact manifest"
        "</a></p>"
        "<p>This attachment is inert package data; the page never compiles "
        "or runs downloaded C. Keep the package root with it so another "
        "node can identify the same release.</p></section>"
        "<details><summary>Technical package details</summary>",
        in->entry->package_root_hex);
    off += zcode_emit_release_card(body + off, sizeof(body) - off,
                                   in->entry, in->release);
    off += zcode_emit_manifest_card(body + off, sizeof(body) - off, in);
    SITE_APPEND(off, body, sizeof(body),
        "<div class='card'><h2>Swarm availability</h2>");
    if (in->swarm_advertisers >= 0) {
        SITE_APPEND(off, body, sizeof(body),
            "<div class='kv'><b>peers advertising this package</b>"
            "<span class='val'>%ld</span></div>"
            "<p class='meta'>The node's local swarm view; anonymous peer "
            "count is never a verifier quorum.</p>",
            in->swarm_advertisers);
    } else {
        SITE_APPEND(off, body, sizeof(body),
            "<p>The local swarm is not running on this node (one-shot "
            "view), so no advertiser count is available &mdash; reported "
            "honestly rather than zero-filled.</p>");
    }
    SITE_APPEND(off, body, sizeof(body),
        "</div></details><p><a href='/zcode/packages'>&larr; all packages"
        "</a></p>");

    off += (size_t)zcode_body_end(body + off, sizeof(body) - off);
    return zcode_html_response(body, off, resp, max);
}

/* ── /zcode/publisher/<pubkey> ────────────────────────────────────── */

static size_t zcode_emit_publisher_profile_card(char *buf, size_t max,
                                                const struct vcs_zcode_contributor *c)
{
    size_t off = 0;
    char safe_name[160], safe_semver[80], safe_license[48];
    char safe_reward[160], safe_znam[80];
    int n;
    html_escape(safe_name, sizeof(safe_name), c->latest_name);
    html_escape(safe_semver, sizeof(safe_semver), c->latest_semver);
    html_escape(safe_license, sizeof(safe_license), c->latest_license);
    html_escape(safe_reward, sizeof(safe_reward), c->reward_address);

    n = snprintf(buf + off, max - off,
        "<h1>Publisher <span class='mono'>%.16s&hellip;</span></h1>"
        "<div class='card'><h2>Contributor profile</h2>"
        "<div class='kv'><b>publisher key</b>"
        "<span class='val mono'>%s</span></div>"
        "<div class='kv'><b>releases</b><span class='val'>%u</span></div>"
        "<div class='kv'><b>latest release</b>"
        "<span class='val mono'>%s %s</span></div>"
        "<div class='kv'><b>latest license</b>"
        "<span class='val mono'>%s</span></div>",
        c->publisher_hex, c->publisher_hex, c->release_count,
        safe_name, safe_semver, safe_license);
    if (n > 0) off += (size_t)n;
    if (c->reward_address[0]) {
        n = snprintf(buf + off, max - off,
            "<div class='kv'><b>reward address</b>"
            "<span class='val mono'>%s</span></div>", safe_reward);
        if (n > 0) off += (size_t)n;
    }
    if (c->has_znam_pointer) {
        html_escape(safe_znam, sizeof(safe_znam), c->znam_pointer);
        n = snprintf(buf + off, max - off,
            "<div class='kv'><b>znam pointer</b>"
            "<span class='val mono'>%s</span></div>", safe_znam);
        if (n > 0) off += (size_t)n;
    }
    n = snprintf(buf + off, max - off, "</div>");
    if (n > 0) off += (size_t)n;
    return off;
}

static size_t zcode_emit_publisher_score_card(char *buf, size_t max,
                                              const struct zcode_view_publisher_input *in)
{
    size_t off = 0;
    /* ZCODE Score + rank: earned score, never a token balance. */
    int n = snprintf(buf + off, max - off,
        "<div class='card'><h2>ZCODE Score</h2>");
    if (n > 0) off += (size_t)n;
    if (in->totals) {
        n = snprintf(buf + off, max - off,
            "<div class='kv'><b>earned score (settled)</b>"
            "<span class='val'>%llu</span></div>"
            "<div class='kv'><b>simulated token rewards received</b>"
            "<span class='val'>%llu</span></div>"
            "<div class='kv'><b>settled entries</b>"
            "<span class='val'>%u</span></div>"
            "<div class='kv'><b>queued entries</b>"
            "<span class='val'>%u</span></div>",
            (unsigned long long)in->totals->earned_score,
            (unsigned long long)in->totals->token_rewards_received,
            in->totals->settled_entries, in->totals->queued_entries);
        if (n > 0) off += (size_t)n;
    } else {
        n = snprintf(buf + off, max - off,
            "<p>No reward ledger on this node; no settled score yet.</p>");
        if (n > 0) off += (size_t)n;
    }
    if (in->rank) {
        n = snprintf(buf + off, max - off,
            "<div class='kv'><b>all-time rank</b>"
            "<span class='val'>#%llu</span></div>",
            (unsigned long long)in->rank->rank);
        if (n > 0) off += (size_t)n;
    }
    n = snprintf(buf + off, max - off,
        "<p class='meta'>Rankings use earned score only &mdash; a "
        "transferred or purchased balance can never move them (balances "
        "do not exist in the v1 simulation).</p></div>");
    if (n > 0) off += (size_t)n;
    return off;
}

static size_t zcode_emit_publisher_badge_rows(char *buf, size_t max,
                                              const struct zcode_view_publisher_input *in)
{
    size_t off = 0;
    for (size_t i = 0; i < in->badges_shown && off < max - 512; i++) {
        const struct vcs_badge *b = &in->badges[i];
        int n = snprintf(buf + off, max - off,
            "<div class='kv'><b>%s</b><span class='val'>sequence "
            "%llu</span></div>",
            vcs_badge_type_string((enum vcs_badge_type)b->type),
            (unsigned long long)b->sequence);
        if (n > 0) off += (size_t)n;
    }
    return off;
}

static size_t zcode_emit_publisher_badge_list(char *buf, size_t max,
                                              const struct zcode_view_publisher_input *in)
{
    size_t off = 0;
    int n;
    if (in->badges_shown > 0) {
        n = snprintf(buf + off, max - off,
            "<p>%zu earned badge%s%s.</p>", in->badges_total,
            in->badges_total == 1 ? "" : "s",
            in->badge_policy ? "" : " (no badge policy lens configured)");
        if (n > 0) off += (size_t)n;
        off += zcode_emit_publisher_badge_rows(buf + off, max - off, in);
        if (in->badges_total > in->badges_shown) {
            n = snprintf(buf + off, max - off,
                "<p class='meta'>%zu more badge%s not shown (page cap %u)."
                "</p>", in->badges_total - in->badges_shown,
                in->badges_total - in->badges_shown == 1 ? "" : "s",
                ZCODE_VIEW_MAX_ROWS);
            if (n > 0) off += (size_t)n;
        }
    } else {
        n = snprintf(buf + off, max - off,
            "<p>No earned badges%s.</p>",
            in->badge_policy ? "" : " (no badge policy lens configured)");
        if (n > 0) off += (size_t)n;
    }
    return off;
}

static size_t zcode_emit_publisher_badges_card(char *buf, size_t max,
                                               const struct zcode_view_publisher_input *in)
{
    size_t off = 0;
    /* Earned badges. */
    int n = snprintf(buf + off, max - off,
        "<div class='card'><h2>Badges</h2>");
    if (n > 0) off += (size_t)n;
    off += zcode_emit_publisher_badge_list(buf + off, max - off, in);
    n = snprintf(buf + off, max - off, "</div>");
    if (n > 0) off += (size_t)n;
    return off;
}

static size_t zcode_emit_publisher_packages_card(char *buf, size_t max,
                                                 const struct zcode_view_publisher_input *in)
{
    size_t off = 0;
    /* The publisher's packages. */
    int n = snprintf(buf + off, max - off,
        "<div class='card'><h2>Packages</h2>");
    if (n > 0) off += (size_t)n;
    for (size_t i = 0; i < in->packages_shown && off + 1024 < max; i++) {
        const struct vcs_package_index_entry *e = in->packages[i];
        char safe_pname[160], safe_psemver[80];
        html_escape(safe_pname, sizeof(safe_pname), e->name);
        html_escape(safe_psemver, sizeof(safe_psemver), e->semver);
        n = snprintf(buf + off, max - off,
            "<div class='kv'><b><a href='/zcode/package/%s'>%s</a></b>"
            "<span class='val mono'>%s</span></div>",
            e->package_root_hex, safe_pname, safe_psemver);
        if (n > 0) off += (size_t)n;
    }
    if (in->packages_total > in->packages_shown) {
        n = snprintf(buf + off, max - off,
            "<p class='meta'>%zu more release%s not shown (page cap %u)."
            "</p>", in->packages_total - in->packages_shown,
            in->packages_total - in->packages_shown == 1 ? "" : "s",
            ZCODE_VIEW_MAX_ROWS);
        if (n > 0) off += (size_t)n;
    }
    n = snprintf(buf + off, max - off,
        "</div><p><a href='/zcode/packages'>&larr; all packages</a></p>");
    if (n > 0) off += (size_t)n;
    return off;
}

size_t zcode_view_publisher(const struct zcode_view_publisher_input *in,
                            uint8_t *resp, size_t max)
{
    char body[40960];
    size_t off = 0;
    int n = zcode_body_start(body, sizeof(body), "ZCODE Publisher");
    if (n > 0) off = (size_t)n;

    off += zcode_emit_publisher_profile_card(body + off, sizeof(body) - off,
                                             in->contributor);
    off += zcode_emit_publisher_score_card(body + off, sizeof(body) - off,
                                           in);
    off += zcode_emit_publisher_badges_card(body + off, sizeof(body) - off,
                                            in);
    off += zcode_emit_publisher_packages_card(body + off, sizeof(body) - off,
                                              in);

    n = zcode_body_end(body + off, sizeof(body) - off);
    if (n > 0) off += (size_t)n;
    return zcode_html_response(body, off, resp, max);
}

/* ── /zcode/leaderboard ───────────────────────────────────────────── */

size_t zcode_view_leaderboard_index(uint8_t *resp, size_t max)
{
    char body[20480];
    size_t off = 0;
    int n = zcode_body_start(body, sizeof(body), "ZCODE Rankings");
    if (n > 0) off = (size_t)n;
    n = snprintf(body + off, sizeof(body) - off,
        "<h1>ZCODE Rankings</h1>"
        "<p class='meta'>Recognize useful work. Explore contributors by "
        "period, then open a publisher to inspect their releases and evidence.</p>"
        "<p>Rankings rank <b>earned</b> ZCODE Score, never a token "
        "balance. Pick a period:</p>"
        "<div class='grid'>"
        "<div class='card'><h3><a href='/zcode/leaderboard/daily'>Daily</a>"
        "</h3><p>The current UTC day.</p></div>"
        "<div class='card'><h3><a href='/zcode/leaderboard/weekly'>Weekly"
        "</a></h3><p>The current ISO-8601 week (Monday&ndash;Sunday).</p>"
        "</div>"
        "<div class='card'><h3><a href='/zcode/leaderboard/monthly'>Monthly"
        "</a></h3><p>The current calendar month.</p></div>"
        "<div class='card'><h3><a href='/zcode/leaderboard/all'>All-time"
        "</a></h3><p>Every settled score fact.</p></div>"
        "</div>");
    if (n > 0) off += (size_t)n;
    n = zcode_body_end(body + off, sizeof(body) - off);
    if (n > 0) off += (size_t)n;
    return zcode_html_response(body, off, resp, max);
}

static void zcode_format_rank_window_desc(char *desc, size_t cap,
                                          enum vcs_rank_period period,
                                          const struct vcs_rank_window *window)
{
    if (window->bounded) {
        if (period == VCS_RANK_PERIOD_DAILY)
            snprintf(desc, cap, "%lld-%02u-%02u",
                     (long long)window->year, window->month,
                     window->day_of_month);
        else if (period == VCS_RANK_PERIOD_WEEKLY)
            snprintf(desc, cap, "ISO %lld-W%02u",
                     (long long)window->iso_year, window->iso_week);
        else if (period == VCS_RANK_PERIOD_MONTHLY)
            snprintf(desc, cap, "%lld-%02u",
                     (long long)window->year, window->month);
    }
}

static size_t zcode_emit_leaderboard_table(char *buf, size_t max,
                                           const struct vcs_rank_entry *rows,
                                           size_t shown, size_t total)
{
    size_t off = 0;
    int n;
    if (shown > 0) {
        n = snprintf(buf + off, max - off,
            "<table><thead><tr><th>rank</th><th>contributor</th>"
            "<th>earned score</th><th>simulated token rewards</th></tr>"
            "</thead><tbody>");
        if (n > 0) off += (size_t)n;
        for (size_t i = 0; i < shown && off < max - 512; i++) {
            char pub_hex[67];
            zcl_hex_encode(rows[i].contributor, 33, pub_hex);
            n = snprintf(buf + off, max - off,
                "<tr><td>#%llu</td>"
                "<td class='mono'><a href='/zcode/publisher/%s'>%.16s"
                "&hellip;</a></td><td>%llu</td><td>%llu</td></tr>",
                (unsigned long long)rows[i].rank, pub_hex, pub_hex,
                (unsigned long long)rows[i].earned_score,
                (unsigned long long)rows[i].token_rewards_received);
            if (n > 0) off += (size_t)n;
        }
        n = snprintf(buf + off, max - off, "</tbody></table>");
        if (n > 0) off += (size_t)n;
        if (total > shown) {
            n = snprintf(buf + off, max - off,
                "<p class='meta'>%zu more contributor%s not shown (page "
                "cap %u).</p>", total - shown,
                total - shown == 1 ? "" : "s", VCS_RANK_MAX_PAGE_ROWS);
            if (n > 0) off += (size_t)n;
        }
    } else {
        n = snprintf(buf + off, max - off,
            "<p>No settled score facts in this window yet &mdash; an "
            "empty window renders empty, never padded.</p>"
            "<p><a href='/zcode/develop'>Build a useful C23 package</a> "
            "or choose another ranking period.</p>");
        if (n > 0) off += (size_t)n;
    }
    return off;
}

size_t zcode_view_leaderboard(enum vcs_rank_period period,
                              const struct vcs_rank_window *window,
                              const struct vcs_rank_entry *rows,
                              size_t shown, size_t total,
                              size_t facts_used, size_t facts_dropped,
                              bool contributors_truncated,
                              uint8_t *resp, size_t max)
{
    char body[28672];
    size_t off = 0;
    int n = zcode_body_start(body, sizeof(body), "ZCODE Rankings");
    if (n > 0) off = (size_t)n;

    char window_desc[96] = "all time";
    zcode_format_rank_window_desc(window_desc, sizeof(window_desc),
                                  period, window);

    n = snprintf(body + off, sizeof(body) - off,
        "<h1>ZCODE Rankings &mdash; %s</h1>"
        "<p>Window: <b>%s</b>. %zu ranked contributor%s (%zu shown; %zu "
        "settled facts used, %zu dropped)%s. Ranked by earned score; "
        "token balances never move this table.</p>",
        vcs_rank_period_string(period), window_desc, total,
        total == 1 ? "" : "s", shown, facts_used, facts_dropped,
        contributors_truncated ? " (contributor cap reached)" : "");
    if (n > 0) off += (size_t)n;

    off += zcode_emit_leaderboard_table(body + off, sizeof(body) - off,
                                        rows, shown, total);
    n = snprintf(body + off, sizeof(body) - off,
        "<p><a href='/zcode/leaderboard'>&larr; all periods</a></p>");
    if (n > 0) off += (size_t)n;

    n = zcode_body_end(body + off, sizeof(body) - off);
    if (n > 0) off += (size_t)n;
    return zcode_html_response(body, off, resp, max);
}

/* ── /zcode/badges ────────────────────────────────────────────────── */

static size_t zcode_emit_badge_rows(char *buf, size_t max,
                                    const struct vcs_badge *badges,
                                    size_t shown)
{
    size_t off = 0;
    for (size_t i = 0; i < shown && off < max - 640; i++) {
        const struct vcs_badge *b = &badges[i];
        char recip_hex[2 * VCS_PACKAGE_BADGE_PUBKEY_BYTES + 1];
        zcl_hex_encode(b->recipient, VCS_PACKAGE_BADGE_PUBKEY_BYTES,
                  recip_hex);
        char period_desc[64];
        if (vcs_badge_is_non_periodic(b))
            snprintf(period_desc, sizeof(period_desc), "non-periodic");
        else
            snprintf(period_desc, sizeof(period_desc), "%lld..%lld",
                     (long long)b->period_first_day,
                     (long long)b->period_last_day);
        int n = snprintf(buf + off, max - off,
            "<tr><td>%s</td>"
            "<td class='mono'><a href='/zcode/publisher/%s'>%.16s"
            "&hellip;</a></td><td class='mono'>%s</td><td>%llu</td>"
            "</tr>",
            vcs_badge_type_string((enum vcs_badge_type)b->type),
            recip_hex, recip_hex, period_desc,
            (unsigned long long)b->sequence);
        if (n > 0) off += (size_t)n;
    }
    return off;
}

static size_t zcode_emit_badge_table(char *buf, size_t max,
                                     const struct vcs_badge *badges,
                                     size_t shown, size_t total)
{
    size_t off = 0;
    int n;
    if (shown > 0) {
        n = snprintf(buf + off, max - off,
            "<table><thead><tr><th>badge</th><th>recipient</th>"
            "<th>period (civil days)</th><th>sequence</th></tr></thead>"
            "<tbody>");
        if (n > 0) off += (size_t)n;
        off += zcode_emit_badge_rows(buf + off, max - off, badges, shown);
        n = snprintf(buf + off, max - off, "</tbody></table>");
        if (n > 0) off += (size_t)n;
        if (total > shown) {
            n = snprintf(buf + off, max - off,
                "<p class='meta'>%zu more badge%s not shown (page cap "
                "%u).</p>", total - shown,
                total - shown == 1 ? "" : "s", ZCODE_VIEW_MAX_BADGES);
            if (n > 0) off += (size_t)n;
        }
    } else {
        n = snprintf(buf + off, max - off,
            "<p>No badges earned yet.</p>"
            "<p>Achievements will appear here when this node holds badge "
            "records. <a href='/zcode/develop'>Start building</a> or "
            "<a href='/zcode/leaderboard'>explore contributor rankings</a>.</p>");
        if (n > 0) off += (size_t)n;
    }
    return off;
}

size_t zcode_view_badges(const struct vcs_badge *badges, size_t shown,
                         size_t total, bool recognized_lens,
                         uint32_t corrupt, bool truncated,
                         uint8_t *resp, size_t max)
{
    char body[40960];
    size_t off = 0;
    int n = zcode_body_start(body, sizeof(body), "ZCODE Badges");
    if (n > 0) off = (size_t)n;

    n = snprintf(body + off, sizeof(body) - off,
        "<h1>ZCODE Badges</h1>"
        "<p>Explore achievements and follow each recipient to their "
        "publisher profile. Sequence identifies issuance order; period "
        "columns describe the achievement window.</p>"
        "<p>%zu signature-valid badge wire%s in the local store%s%s%s. "
        "Badges are permanent ZSLP-based achievements; v1 issuance is "
        "owner-reviewed (plan/commit), never automatic.</p>",
        total, total == 1 ? "" : "s",
        recognized_lens ? " (operator policy lens applied &mdash; rows "
                          "are recognized earned badges)"
                        : " (no operator badge policy configured &mdash; "
                          "every signature-valid wire is shown)",
        corrupt ? " (corrupt wires skipped)" : "",
        truncated ? " (scan cap reached)" : "");
    if (n > 0) off += (size_t)n;

    off += zcode_emit_badge_table(body + off, sizeof(body) - off,
                                  badges, shown, total);
    n = snprintf(body + off, sizeof(body) - off,
        "<p><a href='/zcode'>&larr; ZCODE Library</a></p>");
    if (n > 0) off += (size_t)n;

    n = zcode_body_end(body + off, sizeof(body) - off);
    if (n > 0) off += (size_t)n;
    return zcode_html_response(body, off, resp, max);
}
