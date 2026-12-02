<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# A model-authored C23 change built on a second host

On 2026-12-02 UTC, a language model edited one C23 file on the requester.
A second Linux host built and tested that candidate. After the worker stopped
and the requester restarted, the requester revalidated the same signed receipt.

## Conditions

Both hosts reported AMD Ryzen 9 7950X3D processors and distinct Linux boot
identities. Both ran the same node image built from
`5514c639b5d91cc6a89af5da0e6e1a4d90bce532`. The worker reported GCC 14.2.0
for x86_64-linux-gnu and toolchain capsule
`af4c2c271b2cf268a4b20921eaec43d5930d2aea6c24f5e56af383100208c142`.

The experiment used the isolated two-host Commons journey through proof
readiness. At its manual adapter handoff, a model received the native packet
and supplied the missing longest-line calculation in `src/wordcount.c`.
The trial ended before acceptance. The requester ran without a build worker.
The operator-approved test signer was the worker that returned the result.

## Observations

| Observation | Result |
|---|---|
| Changed scope | One file, zero reported scope violations |
| Model submission to candidate admission | 1.520 s |
| Model submission to first observed confirmation-ready result | 6.035 s, including polling and signer approval |
| Remote result | One valid receipt covering compilation and the declared tests |
| Restart | A fresh requester process serving the original node ledger revalidated the same receipt with the worker stopped |
| Independent source review | Approved the changed file. The requester recorded zero review receipts. |

Times are from one run, measured at the requester. An offline status query
could locate the receipt but could not verify the package output with the
node stopped. Restarting the node restored verification.

| Object | Exact root |
|---|---|
| Candidate | `dcc56a1af3b43c10591dc3b1c70940bb3214c0802d6b6cf543acaf64178b1242` |
| Build action | `4f15515a1cba84a896dbc8a0485daddc0441375c7bd13aa93f7cfd6738bb0cca` |
| Signed work receipt | `75ae5d17345cc6f1ffe3bc258b05c530d5fba2c113a4e11984b8ef34a98d377b` |
| Requester proof set | `54c83912d399d19b0721e79fed0a10c5d7b97de54f2609dd9f84bbd9dd8c6ebc` |

The worker retained the exact candidate and build receipt. Its workspace
lacked the requester's proof-set object. The remaining review experiment is
to deliver that verified set to a separately approved reviewer, return a
signed review receipt, and revalidate both receipts after requester restart.
