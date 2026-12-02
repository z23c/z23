<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0. -->

# Async manual review: isolated two-host observations

Date: 2026-12-02 UTC. These observations used private regtest fixtures and
independent requester and reviewer processes. They do not authorize acceptance,
installation, publication, or production deployment.

The first trial used development binary SHA-256
`bb1a937bb17fd14953a96328726590dc82846469f1d92cf057790af7b8f33f55`.
The independent reviewer received the bound source and proof, submitted an
approval, and the requester counted two valid receipts including review root
`68edd04c774729ef490be65c0c5909b609064cab1ecc8e3c26a9404cb795b904`.
After the requester restarted with the reviewer stopped, its native work view
still reported the approval and two valid receipts. The retained R1 evidence is
`~/.cache/development-scratch/z23/review-dispatch-1202.WrbS39DD/`, including
`slot.json`, `complete.json`, `observed.json`, and `reopened.json`.

A separate recovery trial used development binary SHA-256
`42da8228ae6e849743e5ecb76f4c1545e65ff573c44fa31bbbefb26e53e7102f`.
The requester was terminated after the received review record was persisted
and before its in-memory queue entry was removed. After restart with the
reviewer available, it recovered an approval and exactly two valid receipts,
including review root
`78ee2f22b7ec3145cc5715c17368a5f1704fe622e1de26c359d33e5aff61c551`.
The retained R1 evidence is
`~/.cache/development-scratch/z23/factory-crash-B-1202.lCPvIciW/`, including
`debugger.log`, `complete.json`, `recovered.json`, and `trial.sh`.

The first observation proves recovery after receipt projection. The second
proves the particular post-persistence, pre-dequeue crash point. Neither proves
recovery if the requester stops before persistence or the reviewer stops before
an acknowledgement. Those boundaries require separate tests and a durable
request, admission, result, and acknowledgement protocol.

A third trial using the same recovery binary terminated the requester after carrier import and before the
receipt transaction, then stopped the reviewer before requester restart. The
requester recovered a `request_changes` verdict with two valid receipts and
zero positive review receipts. The signed work receipt was
`29c64ebf3761da3649ad98bcea7425dec70dfa5112444fc9b7a62f58592b1fe0`.
Evidence is retained on R1 under
`~/.cache/development-scratch/z23/factory-crash-C-1202.VR4n6Wge/` in
`debugger.log`, `complete.json`, and `negative-recovered.json`. The trial
harness expected a positive review and timed out. A separate R1-only clean
process check, with the reviewer offline, exited zero and confirmed the same
verdict and receipt counts; `offline-verdict.sh`, `offline.log`, and
`offline.json` retain that result. The quick profile still offered confirmation after this
verdict, which requires a separate presentation repair.

A post-commit trial stopped the requester after the receipt transaction and
before clearing its pending record. With the earlier recovery binary and the
reviewer offline, six consecutive observations retained a 1,322-byte pending
record. Development binary SHA-256
`69f24d171799b937dfafd411e887742be2ca0dcfa3f7a0bb26121df8fad89da5`
reconciled the exact committed result on an offline requester restart: the
strict database query reported zero pending records, one matching receipt, and
one `RECEIPT_VERIFIED` event. The signed receipt root begins
`e18e8075`; the work view reported approval and two valid receipts. Retained R1
evidence is `~/.cache/development-scratch/z23/factory-postcommit-1202.ygV5YFpT/`,
including `debugger.log`, `before.json`, `pending-before-6.json`,
the counts.json and observed.json files in its reconciler-probe directory.

A worker-side fault test used binary `42da8228` and stopped the reviewer at
entry to `vcs_zcode_work_node_publish_review_result`, after sealing the review
and receipt but before enqueue or command success. After worker restart, eight
observations showed no retained review submission; the requester still showed
the original build/test evidence and no review. This is a failure witness,
not proof of durable worker delivery. R1 retained evidence is
`~/.cache/development-scratch/z23/factory-worker-restart-1202.eDZCeyr8/`,
including `fault-observed.log`, `requester-8.json`, `reviewer-8.json`, and
`trial.sh`.
