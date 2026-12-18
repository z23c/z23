# zgamemodule

A standalone C23 frame-boundary swap protocol using zcontract. The caller
owns all memory, verifies the actual image against its sealed digest, keeps
code resident through retirement and supplies trusted, non-reentrant callbacks.
The verdict is an in-process record, not an authentication mechanism. Callbacks
must honor const inputs and buffer sizes. This library provides no isolation
for hostile code.

1. Initialize a host with three or more slots and two disjoint aligned buffers.
   Use separate storage for metadata, replay inputs, clock and retirement
   contexts, shadow state and outputs. Keep host internals read-only except
   for active simulation state and the pending timings.
2. Verify against a stable snapshot. Boot with a null snapshot and zero
   source fields. Supply at least one frame, positive finite seconds per step
   and a monotonic microsecond clock. The budget covers step and validation.
   Use a verdict only on success. Frame digests fold as little-endian u64s.
3. Stage the verified manifest. Serialize all host calls with the simulation
   owner. At the frame boundary commit prepares the latest live state again,
   then publishes in that critical section. Shadow progress is discarded.
   A failed migration consumes the stage and may dirty inactive scratch.
4. Pin a slot before dispatching a reader and balance each acquisition with
   one release. Synchronize state writes separately. Report monotonic GPU
   completions. Roll back at the next frame before the prior generation drains.
   Rollback cancels any pending stage. A new commit waits for both the fence
   and all readers before reusing the second buffer. Generations increase
   across rollback. Staged images remain the caller's responsibility.
5. Supply measured stages in host.timings before publication. Commit and
   rollback copy and clear these counters. Add later measurements to the
   receipt and refresh its digest with zgm_receipt_digest. FNV-1a-64 covers
   the eight little-endian u64 counters in declaration order then one boolean
   byte. Regression flags use a strict ratio and any attributable dropped frame.

The demo prints the receipt fingerprint for a compile regression and one
dropped frame. The lifecycle test also pins the 120-frame replay fingerprint.
