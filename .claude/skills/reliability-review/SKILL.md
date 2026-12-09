---
name: reliability-review
description: "Use when reviewing a pull request, branch or diff of this repository (Starknet L1). Gives the repository's own review checks, each chosen by what the diff touches, such as transaction and header encodings, validity and execution rules, exact arithmetic on amounts and gas, stored records, undo of blocks, secret-holding types, parsing of untrusted bytes, peer messages, and changes to gates and instruction files."
---

# Reviewing a change to this repository

A change to this repository merges once the automated gates pass, so the reviewers and the tests
are the defence.
Apply the checks below on top of your usual review; they do not replace it.

1. Read `docs/agents/RELIABILITY_CHECKLIST.md`. For every row whose trigger matches the diff, check
   what the row asks. Report a check the change does not meet as a finding, and name the row.
   Rows whose trigger does not match are not findings.
2. `docs/agents/WORKING_DESIGN.md` is the protocol as the code implements it. A rule, formula,
   field, encoding or message that differs from it is a defect unless the same change updates
   it. Cite the item or section.
3. Tests follow `.claude/rules/testing.md`, which is the authority where this summary and it
   differ. Report a test that cannot fail, a test that was skipped, weakened or deleted without
   a stated reason, a test that retries until it passes, and a test that sleeps for a fixed time
   and then asserts that something happened. A fixed wait that shows something has not
   happened, with a comment saying so, is allowed.
4. Code follows `.claude/rules/code-style.md`; report a departure only where it can cause a
   defect (unchecked input lengths, `unwrap` on input-derived data, a plausible value in place
   of a case that should not happen, a secret type that can be printed), not as a matter of
   taste.

Read these files at the base of the change, not at its head. A change to any of them, to
`AGENTS.md`, to a CI workflow, to a gate script or to `deny.toml` is itself review material:
check that it does not make a check weaker for the code in the same change.
