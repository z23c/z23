<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Evidence and safety gates

Z23 follows **VERIFY, DON'T TRUST**. Describe evidence at the scope it records:

| Evidence | What it establishes |
|---|---|
| Hash | Byte identity |
| Signature | A statement made by a signing key |
| Build or test receipt | The declared observation under bound inputs |
| Reproduction receipt | Another signer's declared result under bound inputs |

Acceptance still depends on the receiver's policy. Fetching source grants no
execution, wallet, consensus or deployment authority.

## Use the current gates

```sh
build/bin/z23-lint run --list
make lint-fast
```

Use the applicable preflight for the edited area. The native land proof runs
full lint on its candidate; the installed pre-push hook checks receipts rather
than running lint. [Developing](../dev/DEVELOPING.md#4-receive-fast-local-feedback)
owns the procedure. [Defensive coding](../DEFENSIVE_CODING.md) owns the rules
and claim-marker syntax; avoid copying their catalog here.

<!-- claim: symbol-present lint-fast Makefile # fast feedback target -->
<!-- claim: symbol-present dl_submit tools/command/native_dev_land.c # native landing entry -->

Claim markers bind specific assertions to source files or symbols. A passing
marker check does not establish every semantic claim in a document. Check the
source, exact inputs and receipts before relying on a claim.

## Evidence scope and regression fixtures

Use the smallest behaviorally faithful public fixture that reaches the observed
failure. Preserve ordering, boundaries, return codes and state transitions;
replace unrelated identifiers and sensitive bytes. Register it in the owning
group, demonstrate the intended failure with a controlled mutation, restore the
source and run the same fixture green. Record the exact mutation, inputs and
verdict. A zero-test run is not a pass; a single injected failure does not
prove all failure modes.

Report exact candidate, base, command, fixture, executed and reused counts,
skips, failures and receipt locations. A focused test, lint, exact proof and
publication establish different claims. Missing, stale or incomplete evidence
is not a pass; a queued request is not publication. Report receiver-qualified
exact reuse separately from freshly executed work. An unavailable activation
path does not authorize pathname execution or a weaker gate. Review fixtures and
receipts for sensitive material before sharing them.

## Recovery evidence

Recovery work uses isolated datadir copies. `make repro-on-copy` is the
copy-prove harness; check its current options and source before a run. A
successful boot is not a progress witness: the relevant symptom must improve
under the declared acceptance condition. Canonical database surgery requires
the explicit authority in [AGENTS.md](../../AGENTS.md#authority-and-safety).

<!-- claim: symbol-present repro-on-copy Makefile # isolated recovery harness -->

## Gate design

- Refuse empty or broken scan sets instead of reporting success.
- Bind the observation to exact source and action inputs.
- Measure a remedy's outcome independently of its own success flag.
- Keep signature, reproduction and acceptance claims separate.
- Preserve refusal paths; never weaken a threshold to make a candidate pass.

The older gate narratives and incident examples remain in
[Git history](https://github.com/z23c/z23/blob/75b6366834ef81efc79215da8607e754160266d2/docs/agent/AI_SAFETY_GATES.md).
