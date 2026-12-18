# zcollab

Two agents can edit a shared scene independently in ISO C23. The caller
owns the documents, drafts, conflict records and JSON buffer. No external
dependencies or shared mutable state are needed.

## Editing a scene

Start with a zero-initialized `zcol_doc`. Call `zcol_fork` twice on the
same stable document, then give each agent its own draft. A fork pins the
version and digest. It stores only edits. A draft holds 32 distinct keys,
and the last SET or DELETE for a key wins. To seed a scene, merge a populated
draft with an empty fork. See [the demo](app/main.c).

Keys are case-sensitive printable ASCII paths up to 95 bytes with at least
three nonempty slash-separated segments, such as `hero/transform/x`.
SET copies an application-defined byte tag and up to 64 opaque bytes.
A present zero-length value differs from absence. Use a consistent encoding
for numeric properties across machines. Lookup returns a borrowed pointer
valid until the document changes. Keep initialized fields read-only and
synchronize access to the base during fork and merge.

## Merge contract

Pass the base, both completed drafts, policy, output document, conflict
array, its element capacity and a report to `zcol_merge`. Output may be
the base itself. Keep all other storage disjoint. Either mismatched pin
returns ZCOL_STALE. For each key the merge takes the changed side if the
other equals the base, and accepts identical results including deletions.
Otherwise it records both values and the base, with absence explicit.

FAIL_ON_CONFLICT rejects the entire merge. PREFER_OURS and PREFER_THEIRS
select only disputed properties. All policies report conflicts in bytewise
key order. Reserve ZCOL_CAPACITY records for the worst case. For a short
array, ZCOL_FULL reports the total and retains the first `recorded` items.
A null array is valid at capacity zero. A result above 32 keys also returns
ZCOL_FULL. Every failure preserves the output. A changed result increments
the version once, rejecting wrap with ZCOL_VERSION_LIMIT. A no-op preserves
the version. The merge uses one temporary document on the stack.

The state digest is FNV-1a-64 over sorted entries, each encoded as key bytes,
a zero delimiter, tag byte, length byte and payload. Version is separate.
Keep conflict storage valid until JSON rendering finishes. Call
`zcol_report_json(&report, NULL, 0)` for the required size excluding the
terminator. Short nonempty buffers get an empty string. Snapshots use hex
bytes or JSON null. The digest is a decimal string to preserve precision.

## Build and run

From this directory, run the tests and demo with a C23 compiler.

```sh
cc -std=c23 -Iinclude src/zcollab.c tests/test_zcollab.c -o test_zcollab
./test_zcollab
cc -std=c23 -Iinclude src/zcollab.c app/main.c -o demo
./demo
```

Licensed under Apache-2.0.
