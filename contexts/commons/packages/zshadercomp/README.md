# zshadercomp

Standalone C23 reflection and precaching for typed shader declarations.
The caller supplies declarations and compiled bytes. Link src/*.c with include/.

* zsc_reflect accepts up to 64 members. Use count 1 and array false for a
  single value. Stride is zero for non-arrays. Matrices have four 16-byte
  columns. Output changes only on success.
* zsc_link accepts vertex plus fragment or compute alone. List shared bindings
  once with combined stage bits. Each required push range must fit one target
  range. Ranges are disjoint, four-byte aligned and bounded by 128 bytes.
  Each list holds at most 64 entries. Targets may expose extra stages and bindings.
* HASH_PQ_ONLY uses SHA3-256. Shader keys hash ASCII ZSC, byte 1, source and
  defines digests, little-endian 32-bit profile and driver ABI digest. Include
  stage and entry point in source identity. Pipeline keys hash ASCII ZSP,
  byte 1, stage mask byte, vertex or compute key, fragment key (32 zero bytes
  for compute), and a caller digest of canonical pipeline state including
  layout, attachment formats and fixed functions.
* Initialize a cache with a separate caller slab split into 1 to 64 equal
  slots. Tail bytes are ignored. Use shader or pipeline keys for zsc_put and
  zsc_get. Hits borrow bytes until replacement, eviction or reinitialization.
  Serialize access and keep cache metadata trusted. Checksums detect blob
  changes and provide no authentication. Use separate output buffers.
  zsc_manifest validates every blob before writing key/checksum pairs in
  ascending key order, independent of recency.

The app demonstrates a compute pipeline with sample bytes. License is Apache-2.0.
