<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->
# Signed package reproduction observation, 2026-12-02

Two independent workers built the same package action in isolated fixtures. A
subsequent local submission reproduced the remote package result. After the
requester restarted, its read-only receipt query showed two distinct signer
keys and signed receipts for the same action and output:

- Action: `9d93b76b23411db5388a2c6da720ee24937dc6e631c20f9bdfd110cb61a5a7e2`
- Output: `97c18a7cfd423365923794be46fcafa7e757405eebe3012f6e370ee53c87bf6d`
- Receipts: `522c6d3c646859f6609d82269e61506727de4d5fc0ed31c494ef1d3eb9a67fdb` and `daa896f8853e151d88774bac21bcd890d47cea1b4c71956f6189716df6714d63`
- Signer keys: `566083e063a805d37400957c556376208ae269e560216c21a4d170f00188ef37` and `24ed17dba963b6f9bbb32dfb5906f118338a0ea9089a4108fb4765fb6bb64768`

The reopened work status reported two valid receipts, two test receipts and
one compile receipt. Both receipt rows had empty physical-observation fields;
status reported no clean shadow. The quick profile was satisfied with one
compile receipt. The observation does not establish a physical clean shadow,
a stronger profile, human acceptance or publication. The proof window was
limited to one hour.

The package-build report identifies its exact outputs by ordered path, size
and SHA3. The proof evaluator validates the signed receipt and the bound
package report before comparing the canonical report identity. This evidence
can establish matching approved package observations without asserting the
physical read/write observations required for a clean shadow.

<!-- claim: symbol-present vcs_package_build_id contexts/commons/modules/vcs/src/package_build.c # canonical package build report identity -->
<!-- claim: symbol-present build_fabric_clean_shadow_compare engine/services/src/build_fabric_admission.c # physical clean-shadow comparison -->
