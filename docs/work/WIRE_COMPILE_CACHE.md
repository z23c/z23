<!-- Copyright 2026 Rhett Creighton - Apache License 2.0 -->

# Share compiled C23 objects across nodes

Use the Commons compile cache when two machines build the same package.
The first machine exports compiled objects and their sidecars in a
content.v2 package. The second machine verifies the transfer, reuses
matching objects and recompiles any misses. The receiver controls builds,
tests and installation.

<!-- claim: symbol-present vcs_fastobj_carrier_export contexts/commons/modules/vcs/src/fastobj_carrier.c -->
<!-- claim: symbol-present fastobj_carrier_windows_refused contexts/commons/modules/vcs/src/fastobj_carrier_windows.c -->

## Transfer a compile cache

Use separate data directories for the builder and receiver. Replace the
example paths and identifiers below. Use a completed `zcl.fastobj.v1` cache.
Native Windows currently refuses object transfer.

1. On the builder, export when the hosting node is not writing to the same
   store. Save the returned `package_root` as the **carrier root**.
   Check `possession.public_shape` and `possession.serve_rule` before expecting
   another machine to fetch it. Export does not announce a provider.

   ```sh
   z23 zcode package fastobj export --input='{"datadir":"/tmp/builder","cache_dir":"/tmp/objects"}'
   ```

2. On the receiver, fetch from a willing peer advertising the carrier root.
   If both `live` and `already_complete` are false, the one-shot command
   queued the request. The receiver's package host resumes it on its next
   startup. Check for completion before admitting any objects.

   ```sh
   z23 zcode package fetch --input='{"datadir":"/tmp/receiver","root":"<carrier-root>"}'
   ```

3. Admit into a private cache on the receiver. Repeating an identical entry
   is safe. A conflicting entry stops admission. Earlier verified pairs can
   remain in the cache after a refusal.

   ```sh
   z23 zcode package fastobj admit --input='{"datadir":"/tmp/receiver","package_root":"<carrier-root>","cache_dir":"/tmp/imported-objects"}'
   ```

4. To check reuse, reproduce an **installed source package** by its own
   name or root. Pass the local cache directory. In the `fast_cache` object,
   inspect `hits`, `misses`, `reused_bytes` and `admission`. Omit `fast_cache` for a cold
   comparison. Only a distinct receipt with matching outputs establishes
   reproduction under the [package format](../spec/c23-package-format.md).

   ```sh
   z23 zcode package reproduce --input='{"datadir":"/tmp/receiver","name_or_root":"alice/ringbuffer","fast_cache":"/tmp/imported-objects"}'
   ```

<!-- claim: symbol-present zcl_native_handle_zcode_package_fastobj_export tools/command/native_zcode_swarm_command.c -->
<!-- claim: symbol-present zw_fetch_push_inert_note tools/command/native_zcode_swarm_command.c -->
<!-- claim: symbol-present zcl_native_handle_zcode_package_fastobj_admit tools/command/native_zcode_swarm_command.c -->
<!-- claim: symbol-present zcl_native_handle_zcode_package_reproduce tools/command/native_zcode_add_command.c -->

## What the receiver verifies

The receiver re-derives the manifest root, checks the ordered pair layout
and verifies chunks at their exact coordinates. It recomputes the compile
key from the sidecar and compares the object's SHA3-256 digest with the
sidecar. The confined build worker checks a hit again after materialization.
Fetching and admitting objects run no code from the carrier.

A different toolchain capsule, target, profile, normalized compiler argument
list or preprocessed translation unit changes the key. A header change can
therefore cause a miss even when the C source is unchanged. See
[`fastobj_carrier.h`](../../contexts/commons/modules/vcs/include/vcs/fastobj_carrier.h)
for the layout and [the format specification](../spec/c23-package-format.md)
for the authoritative receipt and content rules.

<!-- claim: symbol-present fc_carrier_apply contexts/commons/modules/vcs/src/fastobj_carrier.c -->
<!-- claim: symbol-present vcs_fastobj_sidecar_verify contexts/commons/modules/vcs/src/fastobj.c -->

## Design and qualification

The transfer design uses the existing package store and swarm. The items
below describe the original milestones and longer-term proposals.

1. **BLAKE3 primitive.** A portable C23 implementation in `core/modules/crypto/`
   beside blake2b/blake2s, pinned to the official test vectors. No consumer
   yet; it is the foundation of the transfer-verification layer below.
2. **Object-set carrier (offline proof).** A builder's cached objects plus
   sidecars exported as an ordinary content.v2 package — the
   transport-carrier pattern: no new CAS object, no new wire frame, and a
   deterministic root for identical object bytes. Proven first between two
   local cache directories with a C23 helper (no daemon): export, fetch by
   root, admit into the second cache, build there with zero compiler spawns,
   and identical receipt bytes.
3. **Live wiring.** The package build path opts into the shared cache;
   the commons journey acceptance grows the "second node never compiles"
   observation, and the publisher-vanish topology from the multihost
   acceptance is reused for the artifact shelf.
4. **Discovery and economics.** A DHT PROVIDER record namespace for object
   sets (requesters derive the same fastobj keys locally — the toolchain
   capsule root is stable across ordinary hosts because assembler identity
   is the GNU as version string). Serving nodes earn the existing verified
   upload credit through the existing service book; tiers, quotas, and the
   FREE allowance are unchanged.
5. **Swarm wire v2 (measured, not assumed).** BLAKE3 streaming verification
   for large transfers — sub-chunk early abort, parallel verification,
   cheap bad-peer pruning — as an explicit new wire schema version anchored
   to the frozen SHA3-256 chunk identity. Adopted only if measurement shows
   verification throughput or wasted-bytes-per-bad-peer actually binds; old
   evidence is never relabeled.

## Invariants

- **A fastobj key identifies the inputs.** Admission establishes consistency
  between the object, its sidecar and the carrier. A later build rehashes
  outputs for the `ZCLBLD` receipt. Reproduction compares build receipts.
- **BLAKE3 is a transfer hash, never an identity hash.** Stored identity
  stays content.v2 SHA3-256; consensus hashes are untouched. A BLAKE3
  commitment is transport-local and disposable.
- **The blockchain wins.** Object transfer is package activity: bounded,
  quota'd, asynchronous, and never ahead of consensus or peer health.
- **No second source of truth.** Objects ride the existing CAS, swarm, DHT
  record, receipt, and credit authorities. This lane adds carriers and
  records, not parallel machinery.
