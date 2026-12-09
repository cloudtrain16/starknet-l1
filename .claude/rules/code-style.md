# Code style

## Naming

- A name says what the value is, readable on its own line: `public_key_bytes`, not `pk_b` or `data`.
- No standalone adjectives (`pending`, `valid`); pair them with the noun (`pending_signatures`).
- No single-letter locals, except short closure params and names that mirror the spec's math (`k`,
  `eta`, `rho` in an ML-KEM routine). When mirroring a spec, cite the section in a comment.
- Distinguish counts from collections: `num_coefficients` vs `coefficients`.
- One term per concept across the codebase. A rename is applied everywhere in the same PR.

## Layout

- `lib.rs` holds the crate doc, `mod` declarations and re-exports only; code goes in modules.
- A module file is named after the main thing it defines (`batch_prover.rs` for `BatchProver`),
  not a generic word like `types.rs` or `mock.rs`.

## Types and errors

- Encode invariants in types: fixed-size arrays or newtypes for keys, signatures, and seeds, not
  `Vec<u8>`.
- Library code returns `Result` with a typed error. No `unwrap` or `expect` on input-derived data;
  `expect` is allowed only for invariants the code itself guarantees, with the reason in the message.
- Secret-holding types do not derive `Debug`, `Display`, or `Clone` without a reason, and are
  zeroized on drop.

## Untrusted input

- Treat every external byte string as adversarial. Check lengths before parsing, and cap
  allocations derived from input with explicit constants.
- Prefer rejecting non-canonical encodings to normalizing them.

## Out-of-range values

- A value is checked where it enters: a transaction, a block, a peer message, a stored row or a
  configuration. One out of range is refused there with a typed error, against a named bound
  that keeps every later computation on it in range (`MAX_DELAY_BOUND_SECONDS` in
  `AccountDelays::new`). A request whose release point could pass `u64::MAX` is refused
  when it is made; it does not wait for a time that never comes.
- Code that relies on a bound takes a type that only the checking constructor builds
  (`DelayParams`), not a bare integer it would clamp.
- Past the entry point, a case the code guarantees cannot happen is a typed error that names the
  broken invariant (`TxFailure::NoSlotOfAction`), or an `expect` that names the guarantee. It is
  never a plausible substitute: `false`, `0`, `MAX`, a default, `None` meaning "never", a
  skipped item, a saturated, clamped, wrapped or truncated value, or an error dropped or
  reported as another. No doc comment promises one.
- Release builds do not check overflow. Where only a bound rules out an overflow, write
  `checked_*(..).expect("<the bound>")`, not a bare `+`, `-` or `*`.
- Exceptions, each with a comment that names it: arithmetic that is modular by its
  specification; metrics and log fields; local timers, deadlines and backoff, which decide no
  block and no state; a local bound on a cache, a queue or an allocation, where the substitute
  is the safe side; and a `min`, `max` or `unwrap_or` that is itself the rule (an account with no
  row is the empty record). A row the code itself writes and requires is never read as empty:
  its absence is a broken invariant.

## Documentation

- Doc comments use the exact parameter names and state what the type does not say: units,
  inclusive or exclusive bounds, what `None` means, and which spec section is implemented.
