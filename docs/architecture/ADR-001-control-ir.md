# ADR-001: Typed Control Intermediate Representation (Control IR)

## Status
Accepted

## Context
Translating natural-language audit policies directly into LLM-generated SQL hides policy semantics inside opaque query text, makes automated validation brittle, and prevents deterministic boundary/completeness testing before execution.

## Decision
All policies are compiled into a strict, typed Pydantic `ControlIR` before any test planning or SQL generation occurs. Raw SQL fragments are explicitly forbidden inside `ControlIR` fields.

## Alternatives Considered
- **Direct LLM Policy-to-SQL:** Faster to prototype, but impossible to inspect semantically (`C1`–`C7`), prone to silent join/threshold bugs, and difficult to verify independently.

## Trade-offs & Reconsideration
- Adds a grammar maintenance cost for new control families.
- Unsupported rules explicitly resolve to `UNSUPPORTED_CONTROL` rather than silently miscompiling. Revisit only if grammar coverage stalls real P2P/India controls after Phase 12.
